import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, operatorFetch } from '../lib/api';
import {
  STATE_BADGE_STYLE,
  STATE_PENDING_REVIEW,
  directionLabel,
  formatSize,
  reviewReasonLabel,
  waitingTime,
} from '../lib/format';

/**
 * One row of `GET /api/v1/operator/transfer-cases`. The backend flattens the
 * CRD for us (spec + status merged), so the console never unwraps unstructured
 * Kubernetes objects itself.
 */
interface TransferCaseRow {
  id: string;
  namespace: string;
  user: string;
  fileName: string;
  direction: string;
  state: string;
  sizeBytes?: number;
  reviewReason?: string;
  startedAt?: string;
  scanSignature?: string;
  message?: string;
}

const POLL_INTERVAL_MS = 5000;

const ALREADY_DECIDED_MESSAGE = 'Cette demande a déjà été traitée par un autre opérateur.';

// Longer than the backend's own fileTransferTimeout (5 min, the ceiling on an
// approve's pod-exec move) so a legitimate large transfer is never cut off
// client-side before the server would have given up on its own.
const DECISION_TIMEOUT_MS = 6 * 60 * 1000;

/**
 * A case is identified by its namespace *and* its name: `metadata.name` is only
 * unique within a namespace, so keying anything on `id` alone would let a row
 * in one user's namespace disable — or drop — a same-named row in another's.
 */
function rowKey(row: Pick<TransferCaseRow, 'namespace' | 'id'>): string {
  return `${row.namespace}/${row.id}`;
}

function caseEndpoint(row: TransferCaseRow, decision: 'approve' | 'reject'): string {
  return `/api/v1/operator/transfer-cases/${encodeURIComponent(row.namespace)}/${encodeURIComponent(row.id)}/${decision}`;
}

/**
 * The state a 409 says the case actually reached, when the backend knew it.
 * Absent when another operator merely holds the case mid-decision.
 */
function decidedState(err: ApiError): string | undefined {
  const state = err.details.state;
  return typeof state === 'string' && state !== '' ? state : undefined;
}

export default function InboxQueue() {
  const [rows, setRows] = useState<TransferCaseRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  /** Keys of rows with a decision request in flight — both their buttons are disabled. */
  const [pendingKeys, setPendingKeys] = useState<string[]>([]);
  const [rejecting, setRejecting] = useState<TransferCaseRow | null>(null);
  const [rejectReason, setRejectReason] = useState('');

  // Kept in a ref so the polling effect never has to re-subscribe when a
  // decision is in flight, which would restart the 5 s timer.
  const pendingKeysRef = useRef<string[]>([]);
  useEffect(() => {
    pendingKeysRef.current = pendingKeys;
  }, [pendingKeys]);

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const data = await operatorFetch<TransferCaseRow[]>(
        `/api/v1/operator/transfer-cases?state=${encodeURIComponent(STATE_PENDING_REVIEW)}&order=asc`,
        { signal }
      );
      if (signal?.aborted) return;
      setRows(data ?? []);
      setError(null);
    } catch (err) {
      if (signal?.aborted) return;
      setError(err instanceof ApiError ? err.message : 'Impossible de charger la file de revue.');
    } finally {
      if (!signal?.aborted) setLoaded(true);
    }
  }, []);

  useEffect(() => {
    // One AbortController per tick, so a slow response can never overwrite a
    // fresher one (same convention as the user portal's ledger).
    let controller = new AbortController();
    load(controller.signal);

    const timer = setInterval(() => {
      // Don't refresh under an operator who is mid-decision: it would swap the
      // row out from under the button they are about to release.
      if (pendingKeysRef.current.length > 0) return;
      controller.abort();
      controller = new AbortController();
      load(controller.signal);
    }, POLL_INTERVAL_MS);

    return () => {
      clearInterval(timer);
      controller.abort();
    };
  }, [load]);

  const decide = useCallback(
    async (row: TransferCaseRow, decision: 'approve' | 'reject', reason?: string) => {
      const key = rowKey(row);
      setPendingKeys((keys) => [...keys, key]);
      setNotice(null);
      setError(null);
      try {
        await operatorFetch(caseEndpoint(row, decision), {
          method: 'POST',
          body: JSON.stringify(reason ? { reason } : {}),
          signal: AbortSignal.timeout(DECISION_TIMEOUT_MS),
        });
        setNotice(
          decision === 'approve'
            ? `Transfert « ${row.fileName} » approuvé.`
            : `Transfert « ${row.fileName} » refusé.`
        );
        // Drop the row immediately; the next poll confirms against the server.
        setRows((current) => current.filter((r) => rowKey(r) !== key));
      } catch (err) {
        if (err instanceof ApiError && err.status === 409) {
          const state = decidedState(err);
          setError(err.message || ALREADY_DECIDED_MESSAGE);
          if (state) {
            // Show what the other operator made of it rather than making the
            // row vanish unexplained: it stays, badged with its real state and
            // no longer actionable, until the next poll drops it from the
            // pending filter.
            setRows((current) => current.map((r) => (rowKey(r) === key ? { ...r, state } : r)));
          } else {
            // Someone is mid-decision and the case is still pending — a plain
            // refresh is all we can show.
            await load();
          }
        } else {
          setError(err instanceof ApiError ? err.message : 'La décision n’a pas pu être enregistrée.');
          await load();
        }
      } finally {
        setPendingKeys((keys) => keys.filter((k) => k !== key));
      }
    },
    [load]
  );

  const closeRejectModal = useCallback(() => {
    setRejecting(null);
    setRejectReason('');
  }, []);

  const submitRejection = useCallback(async () => {
    if (!rejecting) return;
    const reason = rejectReason.trim();
    if (!reason) return;
    const row = rejecting;
    closeRejectModal();
    await decide(row, 'reject', reason);
  }, [rejecting, rejectReason, closeRejectModal, decide]);

  return (
    <div className="card-panel" id="view-inbox">
      <h2 className="panel-title">Boîte de réception</h2>

      {error && (
        <p role="alert" style={{ color: 'var(--error)', fontSize: '0.9rem' }}>
          {error}
        </p>
      )}
      {notice && (
        <p role="status" style={{ color: 'var(--success)', fontSize: '0.9rem' }}>
          {notice}
        </p>
      )}

      {!loaded && <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>Chargement…</p>}

      {loaded && rows.length === 0 && (
        <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem', lineHeight: 1.5 }}>
          Aucune demande en attente.
        </p>
      )}

      {rows.length > 0 && (
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.9rem' }}>
          <thead>
            <tr style={{ textAlign: 'left', color: 'var(--text-muted)' }}>
              <th style={{ padding: '0.5rem' }}>Demande</th>
              <th style={{ padding: '0.5rem' }}>Fichier</th>
              <th style={{ padding: '0.5rem' }}>Utilisateur</th>
              <th style={{ padding: '0.5rem' }}>Sens</th>
              <th style={{ padding: '0.5rem' }}>Taille</th>
              <th style={{ padding: '0.5rem' }}>Motif</th>
              <th style={{ padding: '0.5rem' }}>Attente</th>
              <th style={{ padding: '0.5rem' }}>État</th>
              <th style={{ padding: '0.5rem' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              // Also locked once a row is known to be decided: a 409 leaves it
              // on screen with its real state, and it must not be re-submitted.
              const busy = pendingKeys.includes(rowKey(row)) || row.state !== STATE_PENDING_REVIEW;
              return (
                <tr key={rowKey(row)} style={{ borderTop: '1px solid var(--border)' }}>
                  <td
                    style={{
                      padding: '0.5rem',
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.75rem',
                      color: 'var(--text-muted)',
                    }}
                    title={row.id}
                  >
                    {row.id}
                  </td>
                  <td style={{ padding: '0.5rem', fontFamily: 'var(--font-mono)' }}>{row.fileName}</td>
                  <td style={{ padding: '0.5rem' }}>{row.user}</td>
                  <td style={{ padding: '0.5rem' }}>{directionLabel(row.direction)}</td>
                  <td style={{ padding: '0.5rem' }}>{formatSize(row.sizeBytes)}</td>
                  <td style={{ padding: '0.5rem' }}>{reviewReasonLabel(row.reviewReason) || '—'}</td>
                  <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }} title={row.startedAt}>
                    {waitingTime(row.startedAt)}
                  </td>
                  <td style={{ padding: '0.5rem' }}>
                    <span
                      style={{
                        ...STATE_BADGE_STYLE[row.state],
                        padding: '0.15rem 0.5rem',
                        borderRadius: 'var(--radius-sm)',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {row.state}
                    </span>
                  </td>
                  <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={busy}
                      onClick={() => decide(row, 'approve')}
                    >
                      Approuver
                    </button>{' '}
                    <button
                      type="button"
                      className="btn-danger"
                      disabled={busy}
                      onClick={() => {
                        setRejectReason('');
                        setRejecting(row);
                      }}
                    >
                      Refuser
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {rejecting && (
        <div className="modal-backdrop" role="presentation" onClick={closeRejectModal}>
          <div
            className="modal-content"
            role="dialog"
            aria-modal="true"
            aria-labelledby="reject-modal-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h3 id="reject-modal-title">Refuser le transfert</h3>
            </div>
            <div className="modal-body">
              <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>
                Le fichier « {rejecting.fileName} » de {rejecting.user} sera supprimé de la
                quarantaine. Le motif est communiqué à l’utilisateur.
              </p>
              <label htmlFor="reject-reason" style={{ display: 'block', marginBottom: '0.25rem' }}>
                Motif du refus
              </label>
              <textarea
                id="reject-reason"
                value={rejectReason}
                onChange={(e) => setRejectReason(e.target.value)}
                rows={4}
                style={{ width: '100%' }}
              />
            </div>
            <div className="modal-actions">
              <button type="button" className="btn-secondary" onClick={closeRejectModal}>
                Annuler
              </button>
              <button
                type="button"
                className="btn-danger"
                disabled={rejectReason.trim() === ''}
                onClick={submitRejection}
              >
                Confirmer le refus
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
