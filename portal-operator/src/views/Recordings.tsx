import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, operatorFetch, operatorFetchEnvelope } from '../lib/api';
import { formatDate, formatSize } from '../lib/format';

/** One row of `GET /api/v1/operator/recordings`. */
interface RecordingRow {
  id: string;
  namespace: string;
  session: string;
  username: string;
  filename: string;
  sizeBytes: number;
  durationSeconds?: number;
  sha256: string;
  uploadedAt: string;
}

interface RecordingURL {
  url: string;
  expiresAt: string;
  ttlSeconds: number;
  action: 'view' | 'download';
}

const PAGE_SIZE = 50;

/** Duration in seconds → "m s" / "h m s", French wording. */
export function formatDuration(seconds?: number): string {
  if (seconds === undefined || Number.isNaN(seconds)) return '—';
  const total = Math.max(0, Math.round(seconds));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h} h ${m} min ${s} s`;
  if (m > 0) return `${m} min ${s} s`;
  return `${s} s`;
}

/** ISO date → the value an <input type="date"> expects (local day). */
function toDateInput(iso?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toISOString().slice(0, 10);
}

export default function Recordings() {
  const [rows, setRows] = useState<RecordingRow[]>([]);
  const [nextToken, setNextToken] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [userId, setUserId] = useState('');
  const [session, setSession] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');

  const [player, setPlayer] = useState<{ row: RecordingRow; url: string } | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(
    async (pageToken?: string) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const signal = controller.signal;

      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams({ limit: String(PAGE_SIZE) });
        if (userId.trim()) params.set('userId', userId.trim());
        if (session.trim()) params.set('session', session.trim());
        if (from) params.set('from', new Date(`${from}T00:00:00Z`).toISOString());
        if (to) params.set('to', new Date(`${to}T23:59:59Z`).toISOString());
        if (pageToken) params.set('pageToken', pageToken);

        const res = await operatorFetchEnvelope<RecordingRow[]>(
          `/api/v1/operator/recordings?${params.toString()}`,
          { signal }
        );
        if (signal.aborted) return;
        const data = Array.isArray(res.data) ? res.data : [];
        setRows((prev) => (pageToken ? [...prev, ...data] : data));
        setNextToken(res.nextToken ?? '');
      } catch (err) {
        if (signal.aborted) return;
        setError(
          err instanceof ApiError ? err.message : 'Impossible de charger les enregistrements.'
        );
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    },
    [userId, session, from, to]
  );

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load]);

  const requestURL = useCallback(async (row: RecordingRow, action: 'view' | 'download') => {
    setActionError(null);
    try {
      const data = await operatorFetch<RecordingURL>(
        `/api/v1/operator/recordings/${row.id}/url?action=${action}`
      );
      return data.url;
    } catch (err) {
      setActionError(
        err instanceof ApiError ? err.message : "Impossible d'obtenir l'URL de l'enregistrement."
      );
      return null;
    }
  }, []);

  const handleView = useCallback(
    async (row: RecordingRow) => {
      const url = await requestURL(row, 'view');
      if (url) setPlayer({ row, url });
    },
    [requestURL]
  );

  const handleDownload = useCallback(
    async (row: RecordingRow) => {
      const url = await requestURL(row, 'download');
      if (!url) return;
      // A plain anchor click keeps the browser's own download UI and never
      // needs the Authorization header: the signed URL carries it.
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = row.filename;
      anchor.rel = 'noopener';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
    },
    [requestURL]
  );

  return (
    <div className="card-panel" id="view-recordings">
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '1rem',
          flexWrap: 'wrap',
          gap: '0.5rem',
        }}
      >
        <h2 className="panel-title" style={{ margin: 0 }}>
          Enregistrements de session
        </h2>
        <button type="button" className="btn-secondary" onClick={() => load()} disabled={loading}>
          Actualiser
        </button>
      </div>

      <p style={{ color: 'var(--text-muted)', fontSize: '0.8rem', marginBottom: '1rem' }}>
        Consultation réservée aux opérateurs. Chaque lecture et chaque téléchargement sont
        journalisés (SNDS §7) ; les URL signées expirent au bout de 5 minutes.
      </p>

      <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '1rem' }}>
        <label style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
          Utilisateur
          <input
            id="recordings-filter-user"
            type="text"
            value={userId}
            onChange={(e) => setUserId(e.target.value)}
            placeholder="identifiant (sub OIDC)"
            style={{
              padding: '0.35rem 0.6rem',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border)',
              background: 'var(--bg-input, transparent)',
              color: 'inherit',
              fontSize: '0.85rem',
            }}
          />
        </label>
        <label style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
          Session
          <input
            id="recordings-filter-session"
            type="text"
            value={session}
            onChange={(e) => setSession(e.target.value)}
            placeholder="nom de session"
            style={{
              padding: '0.35rem 0.6rem',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border)',
              background: 'var(--bg-input, transparent)',
              color: 'inherit',
              fontFamily: 'var(--font-mono)',
              fontSize: '0.85rem',
            }}
          />
        </label>
        <label style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
          Du
          <input
            id="recordings-filter-from"
            type="date"
            value={from}
            onChange={(e) => setFrom(e.target.value)}
            style={{
              padding: '0.35rem 0.6rem',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border)',
              background: 'var(--bg-input, transparent)',
              color: 'inherit',
              fontSize: '0.85rem',
            }}
          />
        </label>
        <label style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
          Au
          <input
            id="recordings-filter-to"
            type="date"
            value={to}
            onChange={(e) => setTo(e.target.value)}
            style={{
              padding: '0.35rem 0.6rem',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border)',
              background: 'var(--bg-input, transparent)',
              color: 'inherit',
              fontSize: '0.85rem',
            }}
          />
        </label>
      </div>

      {error && (
        <p role="alert" style={{ color: 'var(--error)', fontSize: '0.9rem', marginBottom: '1rem' }}>
          {error}
        </p>
      )}
      {actionError && (
        <p role="alert" style={{ color: 'var(--error)', fontSize: '0.85rem', marginBottom: '1rem' }}>
          {actionError}
        </p>
      )}
      {loading && <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>Chargement…</p>}

      {!loading && !error && rows.length === 0 && (
        <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>
          Aucun enregistrement pour ces critères.
        </p>
      )}

      {player && (
        <div
          style={{
            border: '1px solid var(--border)',
            borderRadius: 'var(--radius-sm)',
            padding: '0.75rem',
            marginBottom: '1rem',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
            <span style={{ fontSize: '0.85rem', fontFamily: 'var(--font-mono)' }}>
              {player.row.filename}
            </span>
            <button type="button" className="btn-secondary" onClick={() => setPlayer(null)}>
              Fermer le lecteur
            </button>
          </div>
          {/* The signed URL is read-only and expires in 300 s; the <video>
              element needs no Authorization header. */}
          <video
            id="recordings-player"
            src={player.url}
            controls
            preload="metadata"
            style={{ width: '100%', maxHeight: '480px', background: '#000' }}
          />
        </div>
      )}

      {rows.length > 0 && (
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
            <thead>
              <tr style={{ textAlign: 'left', color: 'var(--text-muted)', borderBottom: '1px solid var(--border)' }}>
                <th style={{ padding: '0.5rem' }}>Date</th>
                <th style={{ padding: '0.5rem' }}>Utilisateur</th>
                <th style={{ padding: '0.5rem' }}>Session</th>
                <th style={{ padding: '0.5rem' }}>Durée</th>
                <th style={{ padding: '0.5rem' }}>Taille</th>
                <th style={{ padding: '0.5rem' }}>Fichier</th>
                <th style={{ padding: '0.5rem' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.id} style={{ borderTop: '1px solid var(--border)' }}>
                  <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>
                    {formatDate(row.uploadedAt) || toDateInput(row.uploadedAt)}
                  </td>
                  <td style={{ padding: '0.5rem' }} title={row.namespace}>
                    {row.username || '—'}
                  </td>
                  <td style={{ padding: '0.5rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                    {row.session}
                  </td>
                  <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>
                    {formatDuration(row.durationSeconds)}
                  </td>
                  <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>{formatSize(row.sizeBytes)}</td>
                  <td
                    style={{
                      padding: '0.5rem',
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.78rem',
                      maxWidth: '220px',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                    title={`${row.filename} — sha256 ${row.sha256}`}
                  >
                    {row.filename}
                  </td>
                  <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>
                    <div style={{ display: 'flex', gap: '0.4rem' }}>
                      <button type="button" className="btn-secondary" onClick={() => handleView(row)}>
                        Lire
                      </button>
                      <button type="button" className="btn-secondary" onClick={() => handleDownload(row)}>
                        Télécharger
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {nextToken && (
        <div style={{ marginTop: '1rem' }}>
          <button type="button" className="btn-secondary" onClick={() => load(nextToken)} disabled={loading}>
            Charger plus
          </button>
        </div>
      )}
    </div>
  );
}
