import type { CSSProperties } from 'react';

/**
 * Presentation helpers shared by the operator console views.
 *
 * These are a deliberate duplicate of their counterparts in
 * `portal-frontend/src/components/vdi/TransferLedger.tsx`: ADR-05 forbids any
 * import across the two bundles, so the admin console carries its own copy.
 * Keep the French wording identical to the user portal's — an operator and a
 * user reading the same case must see the same words.
 */

/** Human-readable byte size, French units. */
export function formatSize(bytes?: number): string {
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
}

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

/** Localised date, falling back to the raw string when it isn't parseable. */
export function formatDate(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('fr-FR');
}

/**
 * Badge colours per `status.state`. Unlike the user portal's copy — which
 * references `--warning-fg`/`--danger-bg`/`--surface-muted`, vars that were
 * never declared, so only its hex fallbacks ever applied — these use the
 * variables the operator console's `index.css` actually defines.
 */
export const STATE_BADGE_STYLE: Record<string, CSSProperties> = {
  'ANALYSE EN COURS': { background: 'var(--info-bg)', color: 'var(--info)' },
  'APPROUVÉ': { background: 'var(--success-bg)', color: 'var(--success)' },
  'ATTENTE VALIDATION': { background: 'var(--warning-bg)', color: 'var(--warning)' },
  'REJETÉ': { background: 'var(--error-bg)', color: 'var(--error)' },
};

/** Transfer direction, worded exactly as the user portal's ledger words it. */
export function directionLabel(direction?: string): string {
  if (direction === 'UPLOAD') return 'Envoi';
  if (direction === 'DOWNLOAD') return 'Réception';
  return direction || '—';
}

/**
 * How long a case has been waiting for a decision, in coarse French units.
 * `now` is injectable so the unit tests don't depend on wall-clock time.
 */
export function waitingTime(startedAt?: string, now: Date = new Date()): string {
  if (!startedAt) return '—';
  const start = new Date(startedAt);
  if (Number.isNaN(start.getTime())) return '—';
  const minutes = Math.floor((now.getTime() - start.getTime()) / 60000);
  if (minutes < 1) return 'à l’instant';
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h`;
  return `${Math.floor(hours / 24)} j`;
}

/**
 * Why the pipeline gated the transfer for manual review. This is the
 * machine-set `status.reviewReason`, never the operator's own justification.
 */
export function reviewReasonLabel(reason?: string): string {
  if (reason === 'size') return 'taille dépassée';
  if (reason === 'pattern') return 'nom de fichier sensible';
  return '';
}

/** The state a case must be in for an operator decision to be accepted. */
export const STATE_PENDING_REVIEW = 'ATTENTE VALIDATION';
