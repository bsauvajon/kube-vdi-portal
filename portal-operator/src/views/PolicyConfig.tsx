import { useCallback, useEffect, useState } from 'react';
import { ApiError, operatorFetch } from '../lib/api';

interface GPOPolicy {
  clipboardEnabled: boolean;
  printingEnabled: boolean;
  microphoneEnabled: boolean;
  webcamEnabled: boolean;
  audioEnabled: boolean;
  recordingEnabled: boolean;
  autoApproveMaxSizeBytes: number;
  sensitiveFilePatterns: string[];
  policyHash: string;
}

interface GPOSyncStateRow {
  namespace: string;
  user: string;
  name: string;
  state: string;
  lastActiveTime?: string;
  appliedPolicyHash?: string;
  policySyncedAt?: string;
}

interface GPOSyncState {
  sessions: GPOSyncStateRow[];
  policyHash: string;
}

const BYTES_PER_MIB = 1024 * 1024;
const MAX_THRESHOLD_MIB = (10 * 1024 * 1024 * 1024) / BYTES_PER_MIB; // AC1: 10 GiB ceiling
// AC4: a session whose last heartbeat is older than this is "Hors ligne"
// regardless of its reported hash — matches the backend's documented
// gpoSyncStateFreshnessWindow (operator_gpo.go).
const OFFLINE_THRESHOLD_MS = 3 * 60 * 1000;
const SYNC_STATE_POLL_MS = 10 * 1000;

function bytesToMiB(bytes: number): string {
  return String(bytes / BYTES_PER_MIB);
}

type SyncBadge = 'synced' | 'pending' | 'offline';

function computeBadge(row: GPOSyncStateRow, currentHash: string): SyncBadge {
  const lastActive = row.lastActiveTime ? Date.parse(row.lastActiveTime) : NaN;
  if (Number.isNaN(lastActive) || Date.now() - lastActive > OFFLINE_THRESHOLD_MS) {
    return 'offline';
  }
  if (row.appliedPolicyHash && row.appliedPolicyHash === currentHash) {
    return 'synced';
  }
  return 'pending';
}

const BADGE_LABELS: Record<SyncBadge, string> = {
  synced: 'Synchronisé',
  pending: 'En attente',
  offline: 'Hors ligne',
};

const BADGE_STYLES: Record<SyncBadge, { background: string; color: string; border: string }> = {
  synced: { background: 'var(--success-bg)', color: 'var(--success)', border: '1px solid var(--success)' },
  pending: { background: 'var(--warning-bg)', color: 'var(--warning)', border: '1px solid var(--warning)' },
  offline: { background: 'var(--error-bg)', color: 'var(--error)', border: '1px solid var(--error)' },
};

function SyncBadgePill({ state }: { state: SyncBadge }) {
  return (
    <span
      style={{
        ...BADGE_STYLES[state],
        borderRadius: 'var(--radius-sm)',
        padding: '0.15rem 0.5rem',
        fontSize: '0.75rem',
        whiteSpace: 'nowrap',
      }}
    >
      {BADGE_LABELS[state]}
    </span>
  );
}

export default function PolicyConfig() {
  const [policy, setPolicy] = useState<GPOPolicy | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // blockClipboard is the console's own framing ("Bloquer le presse-papier
  // entrant"); the backend field is the inverse (clipboardEnabled = allowed).
  const [blockClipboard, setBlockClipboard] = useState(false);
  const [printingEnabled, setPrintingEnabled] = useState(false);
  const [microphoneEnabled, setMicrophoneEnabled] = useState(false);
  const [webcamEnabled, setWebcamEnabled] = useState(false);
  const [audioEnabled, setAudioEnabled] = useState(false);
  // Chantier 3: the backend field is the GPO recordingEnabled policy; the
  // built-in default is true (an unconfigured deployment records).
  const [recordingEnabled, setRecordingEnabled] = useState(true);
  const [thresholdMiB, setThresholdMiB] = useState('');
  const [patterns, setPatterns] = useState<string[]>([]);
  const [newPattern, setNewPattern] = useState('');

  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [syncState, setSyncState] = useState<GPOSyncState>({ sessions: [], policyHash: '' });
  const [syncError, setSyncError] = useState<string | null>(null);

  const applyPolicyToForm = (data: GPOPolicy) => {
    setPolicy(data);
    setBlockClipboard(!data.clipboardEnabled);
    setPrintingEnabled(Boolean(data.printingEnabled));
    setMicrophoneEnabled(Boolean(data.microphoneEnabled));
    setWebcamEnabled(Boolean(data.webcamEnabled));
    setAudioEnabled(Boolean(data.audioEnabled));
    setRecordingEnabled(Boolean(data.recordingEnabled));
    setThresholdMiB(bytesToMiB(data.autoApproveMaxSizeBytes));
    setPatterns(data.sensitiveFilePatterns ?? []);
  };

  const loadPolicy = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await operatorFetch<GPOPolicy>('/api/v1/operator/gpo');
      applyPolicyToForm(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Impossible de charger les politiques globales.');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadSyncState = useCallback(async () => {
    try {
      const data = await operatorFetch<GPOSyncState>('/api/v1/operator/gpo/sync-state');
      setSyncState({
        sessions: Array.isArray(data.sessions) ? data.sessions : [],
        policyHash: data.policyHash ?? '',
      });
      setSyncError(null);
    } catch (err) {
      setSyncError(err instanceof ApiError ? err.message : "Impossible de charger l'état de synchronisation.");
    }
  }, []);

  useEffect(() => {
    loadPolicy();
    loadSyncState();
  }, [loadPolicy, loadSyncState]);

  useEffect(() => {
    const id = setInterval(loadSyncState, SYNC_STATE_POLL_MS);
    return () => clearInterval(id);
  }, [loadSyncState]);

  const addPattern = () => {
    const trimmed = newPattern.trim();
    if (!trimmed || patterns.includes(trimmed)) {
      setNewPattern('');
      return;
    }
    setPatterns((p) => [...p, trimmed]);
    setNewPattern('');
  };

  const removePattern = (index: number) => {
    setPatterns((p) => p.filter((_, i) => i !== index));
  };

  const handleSave = async () => {
    setFormError(null);
    const raw = thresholdMiB.trim();
    // Mirrors the backend's own AC1 rules client-side (non-integer/negative/above
    // 10 GiB) so the operator sees the problem before the round trip.
    if (!/^[0-9]+(\.[0-9]+)?$/.test(raw)) {
      setFormError('Le seuil doit être un nombre positif, en Mio.');
      return;
    }
    const mib = Number(raw);
    if (mib > MAX_THRESHOLD_MIB) {
      setFormError('Le seuil ne doit pas dépasser 10 Gio (10 485 760 Mio).');
      return;
    }
    const bytes = Math.round(mib * BYTES_PER_MIB);

    setSaving(true);
    try {
      const data = await operatorFetch<GPOPolicy>('/api/v1/operator/gpo', {
        method: 'PUT',
        body: JSON.stringify({
          clipboardEnabled: !blockClipboard,
          printingEnabled,
          microphoneEnabled,
          webcamEnabled,
          audioEnabled,
          recordingEnabled,
          autoApproveMaxSizeBytes: bytes,
          sensitiveFilePatterns: patterns,
        }),
      });
      applyPolicyToForm(data);
      await loadSyncState();
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : "Échec de l'enregistrement des politiques.");
    } finally {
      setSaving(false);
    }
  };

  const thresholdBytesPreview = (() => {
    const raw = thresholdMiB.trim();
    if (!/^[0-9]+(\.[0-9]+)?$/.test(raw)) return null;
    return Math.round(Number(raw) * BYTES_PER_MIB);
  })();

  return (
    <div className="card-panel" id="view-policies">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.5rem' }}>
        <h2 className="panel-title" style={{ margin: 0 }}>Politiques GPO globales</h2>
        <button
          type="button"
          className="btn-secondary"
          onClick={() => {
            loadPolicy();
            loadSyncState();
          }}
          disabled={loading}
        >
          Actualiser
        </button>
      </div>

      {error && <p role="alert" style={{ color: 'var(--error)', fontSize: '0.9rem', marginBottom: '1rem' }}>{error}</p>}
      {loading && <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>Chargement…</p>}

      {!loading && policy && (
        <>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', maxWidth: '480px', marginBottom: '1.5rem' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.9rem' }}>
              <input
                type="checkbox"
                checked={blockClipboard}
                onChange={(e) => setBlockClipboard(e.target.checked)}
              />
              Bloquer le presse-papier entrant
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.9rem' }}>
              <input
                type="checkbox"
                checked={printingEnabled}
                onChange={(e) => setPrintingEnabled(e.target.checked)}
              />
              Activer l'impression
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.9rem' }}>
              <input
                type="checkbox"
                checked={microphoneEnabled}
                onChange={(e) => setMicrophoneEnabled(e.target.checked)}
              />
              Activer le microphone
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.9rem' }}>
              <input
                type="checkbox"
                checked={webcamEnabled}
                onChange={(e) => setWebcamEnabled(e.target.checked)}
              />
              Activer la caméra
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.9rem' }}>
              <input
                type="checkbox"
                checked={audioEnabled}
                onChange={(e) => setAudioEnabled(e.target.checked)}
              />
              Activer l'audio
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.9rem' }}>
              <input
                id="policy-recording"
                type="checkbox"
                checked={recordingEnabled}
                onChange={(e) => setRecordingEnabled(e.target.checked)}
              />
              Enregistrement des sessions
            </label>

            <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)', margin: 0 }}>
              Capacité effective seulement si la VM/le poste la supporte.
            </p>

            <label style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
              Seuil d'approbation automatique des transferts (Mio)
              <input
                type="text"
                value={thresholdMiB}
                onChange={(e) => setThresholdMiB(e.target.value)}
                style={{
                  padding: '0.4rem 0.6rem',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border)',
                  background: 'var(--bg-input, transparent)',
                  color: 'inherit',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.85rem',
                }}
              />
              <span style={{ fontSize: '0.72rem' }}>
                {thresholdBytesPreview !== null
                  ? `= ${thresholdBytesPreview.toLocaleString('fr-FR')} octets (maximum 10 Gio)`
                  : 'Nombre de Mio invalide'}
              </span>
            </label>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
              Motifs de fichiers sensibles (transfert bloqué / refusé automatiquement)
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                {patterns.map((pattern, i) => (
                  <span
                    key={`${pattern}-${i}`}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.35rem',
                      padding: '0.15rem 0.5rem',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border)',
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.78rem',
                      color: 'var(--text)',
                    }}
                  >
                    {pattern}
                    <button
                      type="button"
                      onClick={() => removePattern(i)}
                      aria-label={`Retirer ${pattern}`}
                      style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', padding: 0, fontSize: '0.9rem', lineHeight: 1 }}
                    >
                      ×
                    </button>
                  </span>
                ))}
                {patterns.length === 0 && <span style={{ fontStyle: 'italic' }}>Aucun motif défini.</span>}
              </div>
              <div style={{ display: 'flex', gap: '0.4rem' }}>
                <input
                  type="text"
                  value={newPattern}
                  onChange={(e) => setNewPattern(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addPattern();
                    }
                  }}
                  placeholder="*.pem, *.key, secrets.env…"
                  style={{
                    flex: 1,
                    padding: '0.35rem 0.6rem',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border)',
                    background: 'var(--bg-input, transparent)',
                    color: 'inherit',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '0.82rem',
                  }}
                />
                <button type="button" className="btn-secondary" onClick={addPattern}>
                  Ajouter
                </button>
              </div>
            </div>

            {formError && <p role="alert" style={{ color: 'var(--error)', fontSize: '0.85rem', margin: 0 }}>{formError}</p>}

            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <button type="button" className="btn-primary" onClick={handleSave} disabled={saving}>
                {saving ? 'Application…' : 'Appliquer les politiques'}
              </button>
              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Hash actuel : <code style={{ fontFamily: 'var(--font-mono)' }}>{policy.policyHash}</code>
              </span>
            </div>
          </div>

          <h3 style={{ fontSize: '1rem', margin: '0 0 0.5rem' }}>État de synchronisation de la flotte</h3>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.8rem', marginBottom: '0.75rem' }}>
            Actualisé toutes les 10 secondes. Après un changement de politique, chaque session active
            doit repasser à « Synchronisé » en moins de 45 secondes.
          </p>

          {syncError && <p role="alert" style={{ color: 'var(--error)', fontSize: '0.85rem', marginBottom: '0.75rem' }}>{syncError}</p>}

          {syncState.sessions.length === 0 && !syncError && (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>Aucune session active.</p>
          )}

          {syncState.sessions.length > 0 && (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
                <thead>
                  <tr style={{ textAlign: 'left', color: 'var(--text-muted)', borderBottom: '1px solid var(--border)' }}>
                    <th style={{ padding: '0.5rem' }}>Utilisateur</th>
                    <th style={{ padding: '0.5rem' }}>Session</th>
                    <th style={{ padding: '0.5rem' }}>État</th>
                    <th style={{ padding: '0.5rem' }}>Dernière activité</th>
                    <th style={{ padding: '0.5rem' }}>Synchronisation</th>
                  </tr>
                </thead>
                <tbody>
                  {syncState.sessions.map((row) => (
                    <tr key={`${row.namespace}/${row.name}`} style={{ borderTop: '1px solid var(--border)' }}>
                      <td style={{ padding: '0.5rem' }}>{row.user || '—'}</td>
                      <td style={{ padding: '0.5rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{row.name}</td>
                      <td style={{ padding: '0.5rem' }}>{row.state || '—'}</td>
                      <td style={{ padding: '0.5rem', color: 'var(--text-muted)' }}>
                        {row.lastActiveTime ? new Date(row.lastActiveTime).toLocaleString('fr-FR') : '—'}
                      </td>
                      <td style={{ padding: '0.5rem' }}>
                        <SyncBadgePill state={computeBadge(row, syncState.policyHash)} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
