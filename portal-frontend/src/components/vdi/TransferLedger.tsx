import React, { useCallback, useEffect, useState } from 'react';

interface TransferCaseItem {
  id: string;
  fileName: string;
  direction: string;
  state: string;
  sizeBytes?: number;
  reviewReason?: string;
  scanSignature?: string;
  message?: string;
  startedAt?: string;
}

interface TransferLedgerProps {
  getToken: () => string;
  userId: string;
}

const formatSize = (bytes?: number): string => {
  if (bytes === undefined) return '—';
  if (bytes < 1024) return `${bytes} o`;
  const units = ['Ko', 'Mo', 'Go', 'To'];
  let value = bytes / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(1)} ${units[unitIndex]}`;
};

const formatDate = (iso?: string): string => {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('fr-FR');
};

const STATE_BADGE_STYLE: Record<string, React.CSSProperties> = {
  'ANALYSE EN COURS': { background: 'var(--warning-bg, #78350f)', color: 'var(--warning-fg, #fbbf24)' },
  'APPROUVÉ': { background: 'var(--success-bg, #14532d)', color: 'var(--success-fg, #4ade80)' },
  'ATTENTE VALIDATION': { background: 'var(--surface-muted, #374151)', color: 'var(--text-muted, #d1d5db)' },
  'REJETÉ': { background: 'var(--danger-bg, #7f1d1d)', color: 'var(--danger-fg, #f87171)' },
};

const reviewReasonLabel = (reason?: string): string => {
  if (reason === 'size') return 'taille dépassée';
  if (reason === 'pattern') return 'nom de fichier sensible';
  return '';
};

export const TransferLedger: React.FC<TransferLedgerProps> = ({ getToken, userId }) => {
  const [cases, setCases] = useState<TransferCaseItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await fetch('/api/v1/transfer-cases', {
        signal,
        headers: { Authorization: `Bearer ${getToken()}`, 'X-User-Id': userId },
      });
      if (!res.ok) return;
      const body = await res.json();
      const rawItems: Record<string, unknown>[] = Array.isArray(body?.data) ? body.data : [];
      const normalized: TransferCaseItem[] = rawItems.map((item) => {
        // k8s VdiTransferCase object
        if (item.metadata) {
          const meta = item.metadata as Record<string, unknown>;
          const spec = (item.spec || {}) as Record<string, unknown>;
          const status = (item.status || {}) as Record<string, unknown>;
          return {
            id: meta.name as string,
            fileName: (spec.fileName as string) || '',
            direction: (spec.direction as string) || '',
            state: (status.state as string) || 'ANALYSE EN COURS',
            sizeBytes: status.sizeBytes as number | undefined,
            reviewReason: status.reviewReason as string | undefined,
            scanSignature: status.scanSignature as string | undefined,
            message: status.message as string | undefined,
            startedAt: status.startedAt as string | undefined,
          };
        }
        // mock object (flat)
        return {
          id: item.name as string,
          fileName: (item.fileName as string) || '',
          direction: (item.direction as string) || '',
          state: (item.state as string) || 'ANALYSE EN COURS',
          sizeBytes: item.sizeBytes as number | undefined,
          reviewReason: item.reviewReason as string | undefined,
          scanSignature: item.scanSignature as string | undefined,
          message: item.message as string | undefined,
          startedAt: item.startedAt as string | undefined,
        };
      });
      normalized.sort((a, b) => (b.startedAt || '').localeCompare(a.startedAt || ''));
      setCases(normalized);
      setError(null);
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') return;
      setError(err instanceof Error ? err.message : 'Erreur inconnue.');
    }
  }, [getToken, userId]);

  useEffect(() => {
    let activeController = new AbortController();
    void load(activeController.signal);
    const interval = setInterval(() => {
      activeController.abort();
      activeController = new AbortController();
      void load(activeController.signal);
    }, 5000);
    return () => {
      activeController.abort();
      clearInterval(interval);
    };
  }, [load]);

  if (cases.length === 0 && !error) {
    return null;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', width: '100%' }}>
      <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Historique des transferts</span>
      {error && <div style={{ color: 'var(--danger, #ef4444)', fontSize: '0.85rem' }}>{error}</div>}
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
        <thead>
          <tr style={{ textAlign: 'left', color: 'var(--text-muted)', borderBottom: '1px solid var(--border-color, #333)' }}>
            <th style={{ padding: '6px 8px' }}>Fichier</th>
            <th style={{ padding: '6px 8px' }}>Sens</th>
            <th style={{ padding: '6px 8px' }}>Taille</th>
            <th style={{ padding: '6px 8px' }}>Statut</th>
            <th style={{ padding: '6px 8px' }}>Démarré le</th>
          </tr>
        </thead>
        <tbody>
          {cases.map((tc) => (
            <tr key={tc.id} style={{ borderBottom: '1px solid var(--border-color, #222)' }}>
              <td style={{ padding: '6px 8px' }}>{tc.fileName}</td>
              <td style={{ padding: '6px 8px' }}>{tc.direction === 'UPLOAD' ? 'Envoi' : 'Réception'}</td>
              <td style={{ padding: '6px 8px' }}>{formatSize(tc.sizeBytes)}</td>
              <td style={{ padding: '6px 8px' }}>
                <span
                  style={{
                    padding: '2px 8px',
                    borderRadius: '999px',
                    fontSize: '0.75rem',
                    ...(STATE_BADGE_STYLE[tc.state] || {}),
                  }}
                >
                  {tc.state}
                  {tc.state === 'ATTENTE VALIDATION' && tc.reviewReason
                    ? ` (${reviewReasonLabel(tc.reviewReason)})`
                    : ''}
                </span>
                {tc.state === 'REJETÉ' && (
                  <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginTop: '4px' }}>
                    {tc.message || 'Contactez le support (helpdesk@corp.internal).'}
                    {tc.scanSignature ? ` — signature : ${tc.scanSignature}` : ''}
                  </div>
                )}
              </td>
              <td style={{ padding: '6px 8px' }}>{formatDate(tc.startedAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};
