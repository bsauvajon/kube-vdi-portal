import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, operatorFetchEnvelope } from '../lib/api';
import type { CsvColumn } from '../lib/csv';
import { downloadCsv, formatAuditCsvFilename, toCsv } from '../lib/csv';
import {
  STATE_BADGE_STYLE,
  directionLabel,
  formatDate,
  formatSize,
  reviewReasonLabel,
} from '../lib/format';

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
  completedAt?: string;
  reviewedBy?: string;
  reviewDecisionReason?: string;
  reviewedAt?: string;
  message?: string;
  scanSignature?: string;
}

/**
 * A case is "decided by a human" only once it leaves the pending state. AC1
 * attributes an operator and a justification to cases a *human* settled; a
 * claimed-but-still-pending case (a claim writes reviewedBy/reviewedAt without
 * changing state) must not show an attribution that the claim flow can still
 * release.
 */
function isDecided(state?: string): boolean {
  return state === 'APPROUVÉ' || state === 'REJETÉ';
}

const AUDIT_COLUMNS: CsvColumn<TransferCaseRow>[] = [
  { key: 'id', label: 'Demande' },
  { key: 'direction', label: 'Sens', getValue: (r) => directionLabel(r.direction) },
  {
    key: 'fileName',
    label: 'Fichier',
    // AC3 promises "exactly the rows currently displayed": mirror the table's
    // cell value, which includes the size the table renders.
    getValue: (r) => `${r.fileName} (${formatSize(r.sizeBytes)})`,
  },
  { key: 'user', label: 'Utilisateur' },
  {
    key: 'reviewedBy',
    label: 'Opérateur',
    getValue: (r) => (isDecided(r.state) ? r.reviewedBy || '' : ''),
  },
  { key: 'state', label: 'Statut' },
  {
    // Computed column: the key is derivation-only and not a TransferCaseRow
    // field, so it carries no `key` (CsvColumn requires a real field there).
    label: 'Horodatage',
    // Compliance exports carry unambiguous ISO-8601 (RFC3339) timestamps; the
    // fr-FR presentation format belongs to the table, not the CSV.
    getValue: (r) => r.completedAt || r.startedAt || '',
  },
  {
    key: 'reviewDecisionReason',
    label: 'Motif',
    getValue: (r) => (isDecided(r.state) ? r.reviewDecisionReason || '' : ''),
  },
  {
    key: 'reviewReason',
    label: 'Cause de rétention',
    getValue: (r) => reviewReasonLabel(r.reviewReason) || '',
  },
];

export default function AuditLogs() {
  const [rows, setRows] = useState<TransferCaseRow[]>([]);
  const [truncated, setTruncated] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('');

  // One AbortController is shared across the mount-time load and every manual
  // refresh, so a refresh (or unmount) always cancels the previous in-flight
  // request and its response can never resolve into an unmounted component.
  const abortRef = useRef<AbortController | null>(null);

  const loadData = useCallback(async (searchQuery?: string) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const signal = controller.signal;
    setLoading(true);
    setError(null);
    try {
      const q = searchQuery?.trim() || '';
      let url = '/api/v1/operator/transfer-cases?order=desc';
      if (q) {
        url += `&q=${encodeURIComponent(q)}`;
      }
      const res = await operatorFetchEnvelope<TransferCaseRow[]>(url, { signal });
      if (signal.aborted) return;
      setRows(Array.isArray(res.data) ? res.data : []);
      setTruncated(Boolean(res.truncated));
    } catch (err) {
      if (signal.aborted) return;
      setError(
        err instanceof ApiError ? err.message : 'Impossible de charger le journal d’audit.'
      );
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
    return () => abortRef.current?.abort();
  }, [loadData]);

  // If the server response was truncated, re-query the backend when the filter changes
  // so that search can find records beyond the initial 500-item cutoff.
  useEffect(() => {
    if (!truncated && !filter.trim()) return;
    const timer = setTimeout(() => {
      loadData(filter);
    }, 300);
    return () => clearTimeout(timer);
  }, [filter, loadData, truncated]);

  const filteredRows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter(
      (r) =>
        (r.user ?? '').toLowerCase().includes(q) ||
        (r.id ?? '').toLowerCase().includes(q)
    );
  }, [rows, filter]);

  const handleExport = useCallback(() => {
    const csvContent = toCsv(filteredRows, AUDIT_COLUMNS, { truncated });
    const filename = formatAuditCsvFilename();
    downloadCsv(filename, csvContent);
  }, [filteredRows, truncated]);

  return (
    <div className="card-panel" id="view-audit">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.5rem' }}>
        <h2 className="panel-title" style={{ margin: 0 }}>Journal d'audit</h2>
        <div style={{ display: 'flex', gap: '0.5rem' }}>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => loadData(filter)}
            disabled={loading}
          >
            Actualiser
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={handleExport}
            disabled={loading || filteredRows.length === 0}
          >
            Exporter (CSV)
          </button>
        </div>
      </div>

      {truncated && (
        <div
          role="status"
          style={{
            background: 'var(--warning-bg)',
            color: 'var(--warning)',
            border: '1px solid var(--warning)',
            borderRadius: 'var(--radius-sm)',
            padding: '0.75rem 1rem',
            marginBottom: '1rem',
            fontSize: '0.9rem',
          }}
        >
          {rows.length} cas affichés — historique tronqué, affinez le filtre.
        </div>
      )}

      {error && (
        <p role="alert" style={{ color: 'var(--error)', fontSize: '0.9rem', marginBottom: '1rem' }}>
          {error}
        </p>
      )}

      <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', marginBottom: '1rem', flexWrap: 'wrap' }}>
        <div style={{ flex: '1 1 250px', display: 'flex', gap: '0.5rem' }}>
          <input
            id="audit-filter"
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filtrer par utilisateur ou identifiant..."
            aria-label="Filtrer par utilisateur ou identifiant"
            style={{
              flex: 1,
              padding: '0.4rem 0.75rem',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border)',
              background: 'var(--bg-input, transparent)',
              color: 'inherit',
              fontSize: '0.9rem',
            }}
          />
          {filter && (
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setFilter('')}
              style={{ padding: '0.4rem 0.75rem' }}
            >
              Effacer
            </button>
          )}
        </div>
        <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
          {filter.trim() !== ''
            ? `${filteredRows.length} cas sur ${rows.length}`
            : `${rows.length} cas`}
        </div>
      </div>

      {loading && (
        <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>Chargement…</p>
      )}

      {!loading && !error && filteredRows.length === 0 && (
        <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem', lineHeight: 1.5 }}>
          {rows.length === 0 ? 'Aucune demande enregistrée.' : 'Aucun cas ne correspond au filtre.'}
        </p>
      )}

      {!loading && filteredRows.length > 0 && (
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem', tableLayout: 'fixed' }}>
            <thead>
              <tr style={{ textAlign: 'left', color: 'var(--text-muted)', borderBottom: '1px solid var(--border)' }}>
                <th style={{ padding: '0.5rem', width: '120px' }}>Demande</th>
                <th style={{ padding: '0.5rem', width: '80px' }}>Sens</th>
                <th style={{ padding: '0.5rem', width: '160px' }}>Fichier</th>
                <th style={{ padding: '0.5rem', width: '120px' }}>Utilisateur</th>
                <th style={{ padding: '0.5rem', width: '110px' }}>Opérateur</th>
                <th style={{ padding: '0.5rem', width: '130px' }}>Statut</th>
                <th style={{ padding: '0.5rem', width: '140px' }}>Horodatage</th>
                <th style={{ padding: '0.5rem', width: '150px' }}>Motif</th>
                <th style={{ padding: '0.5rem', width: '140px' }}>Cause de rétention</th>
              </tr>
            </thead>
            <tbody>
              {filteredRows.map((row) => {
                const gatingReason = reviewReasonLabel(row.reviewReason);
                return (
                  <tr key={`${row.namespace}/${row.id}`} style={{ borderTop: '1px solid var(--border)' }}>
                    <td
                      style={{
                        padding: '0.5rem',
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.75rem',
                        color: 'var(--text-muted)',
                        maxWidth: '120px',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={row.id}
                    >
                      {row.id}
                    </td>
                    <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>{directionLabel(row.direction)}</td>
                    <td
                      style={{
                        padding: '0.5rem',
                        fontFamily: 'var(--font-mono)',
                        maxWidth: '160px',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={row.fileName}
                    >
                      {row.fileName} ({formatSize(row.sizeBytes)})
                    </td>
                    <td
                      style={{
                        padding: '0.5rem',
                        maxWidth: '140px',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={row.user}
                    >
                      {row.user}
                    </td>
                    <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>
                      {isDecided(row.state) ? row.reviewedBy || '—' : '—'}
                    </td>
                    <td style={{ padding: '0.5rem' }}>
                      <span
                        style={{
                          ...STATE_BADGE_STYLE[row.state],
                          padding: '0.15rem 0.4rem',
                          borderRadius: 'var(--radius-sm)',
                          fontSize: '0.75rem',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {row.state}
                      </span>
                    </td>
                    <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>
                      {formatDate(row.completedAt || row.startedAt)}
                    </td>
                    <td
                      style={{
                        padding: '0.5rem',
                        maxWidth: '180px',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={row.reviewDecisionReason || '—'}
                    >
                      {isDecided(row.state) ? row.reviewDecisionReason || '—' : '—'}
                    </td>
                    <td style={{ padding: '0.5rem', whiteSpace: 'nowrap', color: 'var(--text-muted)' }}>
                      {gatingReason || '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
