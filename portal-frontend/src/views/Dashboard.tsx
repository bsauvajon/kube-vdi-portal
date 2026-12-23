import { useState, useEffect, useRef, useCallback } from 'react';
import type { VdiSession, VdiBatchJob } from '../types/shared';
import {
  VdiSessionStatusBuilding,
  VdiSessionStatusRunning,
  VdiSessionStatusStopped,
} from '../types/sessionStatus';
import CustomizationForm from './CustomizationForm';
import { Console } from '../components/vdi/Console';
import { FileExplorer } from '../components/vdi/FileExplorer';
import UserMenu, { type UserIdentity } from '../components/UserMenu';
import { useAuth } from '../auth/useAuth';
import { isLocalMode } from '../auth/oidcConfig';

interface VdiSecret {
  name: string;
  type: 'ssh' | 'env';
  createdAt: string;
  value?: string;
}

// GitAccessStatus mirrors the token-free shape GET/POST/DELETE
// /api/v1/vdi-sessions/:id/git-token return (internal/api/git_token_handler.go's
// gitGrantStatusJSON) - the token itself never appears here, only in the
// heartbeat leg delivered straight to the VM (CAP-25, D2).
interface GitAccessStatus {
  sessionId: string;
  username?: string;
  status: 'ACTIVE' | 'NONE';
  expiresAt?: string;
  remainingSeconds?: number;
  deliveredToGuest?: boolean;
}

interface CustomImageItem {
  id: string;
  displayName: string;
  profileName: string;
  baseImage: string;
  status: string;
  builtImage?: string;
  aptPackages: string[];
  pipPackages: string[];
  envVariables: Record<string, string>;
}

// A tier from GET /api/v1/size-profiles (Story 7.4): the single source of truth
// for the T-shirt resource table. The tier set is now data, so `name` is the
// stable DNS label (light/standard/gpu) and displayName is what the UI shows.
interface SizeProfileItem {
  name: string;
  displayName: string;
  description?: string;
  cpu: string;
  ram: string;
  gpu?: string;
  order?: number;
}

interface RawSessionItem {
  id?: string;
  kind?: string;
  apiVersion?: string;
  user?: string;
  displayName?: string;
  profileName?: string;
  resources?: { cpu: string; ram: string; gpu?: string };
  running?: boolean;
  status?: string;
  ip?: string;
  vncPort?: number;
  vncToken?: string;
  nodeName?: string;
  resourceTier?: string;
  lastActiveTime?: string;
}


const renderSpinner = () => (
  <svg 
    style={{
      animation: 'spin 1s linear infinite',
      width: '14px',
      height: '14px',
      display: 'inline-block',
      marginRight: '6px',
      verticalAlign: 'middle'
    }} 
    xmlns="http://www.w3.org/2000/svg" 
    fill="none" 
    viewBox="0 0 24 24"
  >
    <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" style={{ opacity: 0.25 }}></circle>
    <path fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" style={{ opacity: 0.75 }}></path>
  </svg>
);

const getInactivityMinutesRemaining = (deadline: string | undefined): number | null => {
  if (!deadline) return null;
  const deadlineTs = new Date(deadline).getTime();
  if (!Number.isFinite(deadlineTs)) return null;
  const ms = deadlineTs - Date.now();
  return Math.max(0, Math.floor(ms / 60000));
};

function useBatchJobsPolling(
  activeTab: string,
  authLoading: boolean,
  fetchBatchJobs: (signal?: AbortSignal) => Promise<void>,
  fetchCustomImages: (signal?: AbortSignal) => Promise<void>
) {
  useEffect(() => {
    // Wait for the OIDC user to resolve so the first request carries a real
    // bearer token instead of an empty one.
    if (authLoading) return;
    if (activeTab !== 'batch' && activeTab !== 'vdi') return;
    const controller = new AbortController();
    fetchBatchJobs(controller.signal);
    if (activeTab === 'batch') {
      fetchCustomImages(controller.signal);
    }
    const interval = setInterval(() => fetchBatchJobs(controller.signal), 5000);
    return () => {
      clearInterval(interval);
      controller.abort();
    };
  }, [activeTab, authLoading, fetchBatchJobs, fetchCustomImages]);
}

export default function Dashboard() {
  const [localUserId, setLocalUserId] = useState(localStorage.getItem('vdi_user_id') || 'demo');
  const { getToken, userId: currentUser, loading: authLoading } = useAuth(localUserId);

  // Server-authorised identity for the header profile menu (Story: "afficher
  // les informations du profil utilisateur"). Fetched from /api/v1/whoami —
  // the same principle as the operator console: display what the backend
  // actually authenticated, not claims the browser could edit. While the fetch
  // is pending or failed the header falls back to the raw identifier, so a
  // whoami outage never blanks the navigation.
  const [identity, setIdentity] = useState<UserIdentity | null>(null);

  const fetchIdentity = useCallback(async (signal?: AbortSignal) => {
    try {
      const response = await fetch('/api/v1/whoami', {
        signal,
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (!response.ok) {
        setIdentity(null);
        return;
      }
      const res = await response.json();
      if (res && res.data) {
        setIdentity(res.data as UserIdentity);
      }
    } catch (err) {
      const error = err as Error;
      if (error.name === 'AbortError') return;
      console.error('Error fetching identity:', err);
    }
  }, [getToken, currentUser]);

  useEffect(() => {
    // Wait for the OIDC user to resolve so the request carries a real bearer
    // token. Re-runs on currentUser change (local-mode user switch) — reset
    // first so the header never keeps showing the previous user's identity
    // (name/email/uid) while the new one is in flight or if it fails.
    if (authLoading) return;
    setIdentity(null);
    const controller = new AbortController();
    fetchIdentity(controller.signal);
    return () => controller.abort();
  }, [authLoading, fetchIdentity]);

  // Mints a short-lived, single-purpose stream token so log-stream EventSource URLs
  // never carry the real OIDC access token in a query string (it'd leak into browser
  // history / proxy access logs otherwise).
  const mintLogStreamToken = async (mintPath: string): Promise<string> => {
    const res = await fetch(mintPath, {
      method: 'POST',
      headers: { Authorization: `Bearer ${getToken()}`, 'X-User-Id': currentUser },
    });
    if (!res.ok) {
      throw new Error(`Failed to mint stream token (${res.status})`);
    }
    const data = await res.json();
    return data.token as string;
  };
  const [activeTab, setActiveTab] = useState<'vdi' | 'batch' | 'build' | 'config' | 'files'>('vdi');
  const [customizationProfile, setCustomizationProfile] = useState<string>('golang-dev-standard');
  const [sessions, setSessions] = useState<VdiSession[]>([]);
  const [loadingSessions, setLoadingSessions] = useState<Record<string, string>>({}); // name -> action
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [buildProgress, setBuildProgress] = useState<{ [key: string]: number }>({});
  const [buildLogs, setBuildLogs] = useState<{ [key: string]: string[] }>({});
  const eventSourcesRef = useRef<{ [key: string]: EventSource }>({});
  const pendingImageLogMintsRef = useRef<Set<string>>(new Set());

  // useEffect moved below

  // States for NFS Quota and Resource Tier modifications
  const [quotaData, setQuotaData] = useState<{ used: number; quota: number }>({ used: 0, quota: 50 * 1024 * 1024 * 1024 });
  const [selectedSession, setSelectedSession] = useState<VdiSession | null>(null);
  const [selectedTier, setSelectedTier] = useState<string>('standard');
  const [showTierSheet, setShowTierSheet] = useState(false);
  const [savingTier, setSavingTier] = useState(false);
  const [showRestartModal, setShowRestartModal] = useState(false);
  const [deletingSession, setDeletingSession] = useState<Record<string, boolean>>({});
  const [deletingBatchJob, setDeletingBatchJob] = useState<Record<string, boolean>>({});
  const [sessionStatusPanel, setSessionStatusPanel] = useState<string | null>(null);
  const [sessionStatusData, setSessionStatusData] = useState<Record<string, unknown> | null>(null);
  const [loadingSessionStatus, setLoadingSessionStatus] = useState(false);

  // States for new session modal
  const [showNewSessionModal, setShowNewSessionModal] = useState(false);
  const [newSessionName, setNewSessionName] = useState('');
  const [newSessionProfile, setNewSessionProfile] = useState('');
  const [newSessionTier, setNewSessionTier] = useState<string>('standard');
  const [newSessionCustomImage, setNewSessionCustomImage] = useState('');
  const [creatingSession, setCreatingSession] = useState(false);
  const [newSessionError, setNewSessionError] = useState<string | null>(null);
  const [profiles, setProfiles] = useState<Array<{ name: string; displayName: string }>>([]);
  // Size profiles (Story 7.4): fetched once alongside profiles and used to
  // render the tier sheet, the create-session selector and the batch presets.
  const [sizeProfiles, setSizeProfiles] = useState<SizeProfileItem[]>([]);
  const [sizeProfilesError, setSizeProfilesError] = useState<string | null>(null);

  // States for custom images (build tab)
  const [customImages, setCustomImages] = useState<CustomImageItem[]>([]);
  const [showBuildForm, setShowBuildForm] = useState(false);
  const [selectedImage, setSelectedImage] = useState<CustomImageItem | null>(null);
  const [imageLogs, setImageLogs] = useState<string[]>([]);
  const [imageLogStatus, setImageLogStatus] = useState<string>('');
  const [deletingImage, setDeletingImage] = useState(false);
  const [deleteImageError, setDeleteImageError] = useState<string | null>(null);
  const imageLogEsRef = useRef<EventSource | null>(null);

  // States for secrets management
  const [secrets, setSecrets] = useState<VdiSecret[]>([]);
  const [loadingSecrets, setLoadingSecrets] = useState(false);
  const [secretName, setSecretName] = useState('');
  const [secretValue, setSecretValue] = useState('');
  const [secretType, setSecretType] = useState<'ssh' | 'env'>('ssh');
  const [submittingSecret, setSubmittingSecret] = useState(false);
  const [deletingSecret, setDeletingSecret] = useState<Record<string, boolean>>({});
  const [secretError, setSecretError] = useState<string | null>(null);
  const [secretSuccess, setSecretSuccess] = useState<string | null>(null);

  // States for the transient Git access panel (CAP-25)
  const [gitAccess, setGitAccess] = useState<Record<string, GitAccessStatus>>({});
  const [selectedGitSessionId, setSelectedGitSessionId] = useState('');
  const [gitAccessBusy, setGitAccessBusy] = useState(false);
  const [gitAccessError, setGitAccessError] = useState<string | null>(null);
  const [gitTickNow, setGitTickNow] = useState(() => Date.now());

  // Batch jobs state
  const [batchJobs, setBatchJobs] = useState<VdiBatchJob[]>([]);
  const [stopConfirmSession, setStopConfirmSession] = useState<string | null>(null);
  const [stopConfirmBatchCount, setStopConfirmBatchCount] = useState(0);
  const [showBatchModal, setShowBatchModal] = useState(false);
  const [batchJobName, setBatchJobName] = useState('');
  const [batchDisplayName, setBatchDisplayName] = useState('');
  const [batchCommand, setBatchCommand] = useState('');
  const [batchCustomImage, setBatchCustomImage] = useState('');
  const [batchResourcePreset, setBatchResourcePreset] = useState<string>('standard');
  const [batchScheduledAt, setBatchScheduledAt] = useState('');
  // La borne min du picker (maintenant + 5 min) est recalculée à chaque
  // ouverture de la modale : une valeur figée au montage du composant
  // deviendrait obsolète si l'onglet reste ouvert longtemps (review CAP-10).
  const [batchScheduledAtMin, setBatchScheduledAtMin] = useState(() => new Date(Date.now() + 5 * 60 * 1000).toISOString().slice(0, 16));
  const refreshBatchScheduledAtMin = () => setBatchScheduledAtMin(new Date(Date.now() + 5 * 60 * 1000).toISOString().slice(0, 16));
  const [creatingBatch, setCreatingBatch] = useState(false);
  const [batchError, setBatchError] = useState<string | null>(null);
  const [batchLogJobId, setBatchLogJobId] = useState<string | null>(null);
  const [batchLogLines, setBatchLogLines] = useState<string[]>([]);
  const [batchLogError, setBatchLogError] = useState<string | null>(null);
  const batchLogEsRef = useRef<EventSource | null>(null);
  // P15: tick every 30s so preemption countdown re-renders without relying on other state changes
  const [tickNow, setTickNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setTickNow(Date.now()), 30_000);
    return () => clearInterval(id);
  }, []);

  const loadingRef = useRef<Record<string, string>>({});
  useEffect(() => {
    loadingRef.current = loadingSessions;
  }, [loadingSessions]);

  const isMountedRef = useRef(true);
  const actionAbortRef = useRef<AbortController | null>(null);

  const bytesToGiB = (bytes: number) => {
    return (bytes / (1024 * 1024 * 1024)).toFixed(1);
  };

  const getSessionTier = (session: VdiSession): string => {
    if (session.spec?.resourceTier) {
      return session.spec.resourceTier;
    }
    // Legacy sessions created before spec.resourceTier existed: fall back to
    // status.resourceTier for backward compatibility.
    if (session.status?.resourceTier) {
      return session.status.resourceTier;
    }
    // Legacy sessions created before status.resourceTier existed: fall back to
    // the session's own spec.resources. No CPU-count inference — the tier set
    // is data now. resources is optional on very old sessions, hence the guard.
    return session.spec?.resources?.cpu ?? '';
  };

  const fetchProfiles = useCallback(async () => {
    try {
      const response = await fetch('/api/v1/vdi-profiles', {
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (!response.ok) return;
      const res = await response.json();
      if (res && Array.isArray(res.data)) {
        const parsed = res.data
          .map((p: Record<string, unknown>) => {
            const meta = p.metadata as Record<string, string> | undefined;
            const spec = p.spec as Record<string, string> | undefined;
            const name = meta?.name || (p.name as string) || '';
            const displayName = spec?.displayName || name;
            return { name, displayName };
          })
          .filter((p: { name: string }) => p.name);
        setProfiles(parsed);
        if (parsed.length > 0) {
          setNewSessionProfile(prev => prev || parsed[0].name);
        }
      }
    } catch (err) {
      console.error('Error fetching profiles:', err);
    }
  }, [currentUser, getToken]);

  const fetchSizeProfiles = useCallback(async () => {
    try {
      const response = await fetch('/api/v1/size-profiles', {
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (!response.ok) {
        // Set empty profiles and surface the failure, but don't fail completely:
        // the rest of the dashboard stays usable, only tier selection is blocked.
        setSizeProfiles([]);
        setSizeProfilesError('Impossible de charger les tailles disponibles.');
        console.error('Failed to fetch size profiles:', response.status, response.statusText);
        return;
      }
      const res = await response.json();
      if (res && Array.isArray(res.data)) {
        const parsed: SizeProfileItem[] = res.data
          .map((p: Record<string, unknown>) => ({
            name: String(p.name ?? ''),
            displayName: String(p.displayName ?? ''),
            description: p.description ? String(p.description) : undefined,
            cpu: String(p.cpu ?? ''),
            ram: String(p.ram ?? ''),
            gpu: p.gpu ? String(p.gpu) : undefined,
            order: typeof p.order === 'number' ? p.order : undefined,
          }))
          .filter((p: SizeProfileItem) => p.name && p.displayName);
        setSizeProfiles(parsed);
        setSizeProfilesError(parsed.length > 0 ? null : 'Aucune taille n\'est configurée sur ce cluster.');
        if (parsed.length > 0) {
          // The 'standard' initial value is only a placeholder: the tier set is
          // data, and a cluster is free not to define a tier by that name. Move
          // any selector still pointing at a tier the cluster does not expose
          // onto the first available one, without clobbering a deliberate pick.
          const fallback = parsed[0].name;
          const reconcile = (prev: string) =>
            parsed.some(p => p.name === prev.toLowerCase()) ? prev : fallback;
          setNewSessionTier(reconcile);
          setSelectedTier(reconcile);
          setBatchResourcePreset(reconcile);
        }
      }
    } catch (err) {
      setSizeProfilesError('Impossible de charger les tailles disponibles.');
      console.error('Error fetching size profiles:', err);
    }
  }, [currentUser, getToken]);

  const fetchCustomImages = useCallback(async (signal?: AbortSignal) => {
    try {
      const response = await fetch('/api/v1/custom-images', {
        signal,
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (!response.ok) return;
      const res = await response.json();
      if (res && Array.isArray(res.data)) {
        const normalized: CustomImageItem[] = res.data.map((item: Record<string, unknown>) => {
          // k8s object
          if (item.metadata) {
            const meta = item.metadata as Record<string, unknown>;
            const annotations = (meta.annotations || {}) as Record<string, string>;
            const spec = (item.spec || {}) as Record<string, unknown>;
            const status = (item.status || {}) as Record<string, unknown>;
            return {
              id: meta.name as string,
              displayName: annotations['vdi.corp.internal/display-name'] || (meta.name as string),
              profileName: spec.profileName as string || '',
              baseImage: spec.baseImage as string || '',
              status: status.status as string || 'Pending',
              builtImage: status.builtImage as string | undefined,
              aptPackages: (spec.aptPackages as string[]) || [],
              pipPackages: (spec.pipPackages as string[]) || [],
              envVariables: (spec.envVariables as Record<string, string>) || {},
            };
          }
          // mock object
          return {
            id: item.id as string,
            displayName: (item.displayName as string) || (item.id as string),
            profileName: item.profileName as string || '',
            baseImage: item.baseImage as string || '',
            status: item.status as string || 'Pending',
            builtImage: item.builtImage as string | undefined,
            aptPackages: (item.aptPackages as string[]) || [],
            pipPackages: (item.pipPackages as string[]) || [],
            envVariables: (item.envVariables as Record<string, string>) || {},
          };
        });
        setCustomImages(normalized);
      }
    } catch (err) {
      const error = err as Error;
      if (error.name === 'AbortError') return;
      console.error('Error fetching custom images:', err);
    }
  }, [currentUser, getToken]);

  useEffect(() => {
    if (showNewSessionModal) {
      fetchProfiles();
      fetchSizeProfiles();
      fetchCustomImages();
    }
  }, [showNewSessionModal, fetchProfiles, fetchSizeProfiles, fetchCustomImages]);

  // Size profiles are also needed by the tier sheet and the batch modal, which
  // can open without the new-session modal ever having been shown, so fetch
  // them once on mount (Story 7.4). Waits for the OIDC user to resolve so
  // this first request carries a real bearer token instead of an empty one.
  useEffect(() => {
    if (authLoading) return;
    fetchSizeProfiles();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authLoading]);

  useEffect(() => {
    if (activeTab === 'build') {
      fetchCustomImages();
      const interval = setInterval(fetchCustomImages, 5000);
      return () => {
        clearInterval(interval);
        if (imageLogEsRef.current) {
          imageLogEsRef.current.close();
          imageLogEsRef.current = null;
        }
      };
    } else {
      setSelectedImage(null);
      setImageLogs([]);
    }
  }, [activeTab, fetchCustomImages]);

  const openImageDetail = async (img: CustomImageItem) => {
    if (imageLogEsRef.current) {
      imageLogEsRef.current.close();
      imageLogEsRef.current = null;
    }
    setSelectedImage(img);
    setImageLogs([]);
    setImageLogStatus(img.status);
    setDeleteImageError(null);

    let streamToken: string;
    try {
      streamToken = await mintLogStreamToken(`/api/v1/custom-images/${img.id}/log-token`);
    } catch {
      setImageLogs(['[ERROR] Impossible d\'ouvrir le flux de logs (jeton).']);
      return;
    }
    const url = `/api/v1/custom-images/${img.id}/logs?token=${streamToken}`;
    const es = new EventSource(url);
    imageLogEsRef.current = es;

    es.addEventListener('status', (e: MessageEvent) => {
      try {
        const data = JSON.parse(e.data);
        if (data.status) setImageLogStatus(data.status);
        if (data.status === 'Completed' || data.status === 'Built' || data.status === 'Failed') {
          es.close();
          imageLogEsRef.current = null;
          fetchCustomImages();
        }
      } catch { /* ignore */ }
    });
    es.addEventListener('log', (e: MessageEvent) => {
      setImageLogs(prev => [...prev, e.data]);
    });
    es.addEventListener('error', () => {
      es.close();
      imageLogEsRef.current = null;
    });
  };

  const MAX_BATCH_LOG_LINES = 500;

  const openBatchJobLogs = async (jobId: string) => {
    if (batchLogEsRef.current) {
      batchLogEsRef.current.close();
      batchLogEsRef.current = null;
    }
    if (batchLogJobId === jobId) {
      setBatchLogJobId(null);
      setBatchLogLines([]);
      return;
    }
    setBatchLogJobId(jobId);
    setBatchLogLines([]);
    setBatchLogError(null);
    let streamToken: string;
    try {
      streamToken = await mintLogStreamToken(`/api/v1/batch-jobs/${jobId}/log-token`);
    } catch {
      setBatchLogError('Impossible d\'ouvrir le flux de logs (jeton).');
      return;
    }
    const url = `/api/v1/batch-jobs/${jobId}/logs?token=${streamToken}`;
    const es = new EventSource(url);
    batchLogEsRef.current = es;
    es.addEventListener('log', (e: MessageEvent) => {
      setBatchLogLines(prev => {
        const next = [...prev, e.data];
        return next.length > MAX_BATCH_LOG_LINES ? next.slice(-MAX_BATCH_LOG_LINES) : next;
      });
    });
    es.addEventListener('status', (e: MessageEvent) => {
      try {
        const payload = JSON.parse(e.data) as { status?: string };
        const newStatus = payload.status;
        if (newStatus) {
          setBatchJobs(prev => prev.map(j =>
            j.metadata?.name === jobId
              ? { ...j, status: { ...j.status, status: newStatus } }
              : j
          ));
          // Close the stream once the job reaches a terminal state.
          if (newStatus === 'Completed' || newStatus === 'Failed') {
            es.close();
            batchLogEsRef.current = null;
          }
        }
      } catch { /* ignore malformed status event */ }
    });
    es.addEventListener('error', (e: Event) => {
      if (e instanceof MessageEvent) {
        // Server-sent "event: error" SSE frame — close to prevent auto-reconnect accumulating dupes (P11)
        setBatchLogError((e.data as string) || 'Erreur lors de la récupération des logs.');
        es.close();
        batchLogEsRef.current = null;
      } else if (es.readyState === EventSource.CLOSED) {
        // Network-level connection lost
        setBatchLogError('Connexion aux logs interrompue.');
        batchLogEsRef.current = null;
      } else {
        // P10: CONNECTING state — browser is retrying; surface error and cancel to avoid infinite loop
        setBatchLogError('Connexion aux logs interrompue.');
        es.close();
        batchLogEsRef.current = null;
      }
    });
  };

  const closeImageDetail = () => {
    if (imageLogEsRef.current) {
      imageLogEsRef.current.close();
      imageLogEsRef.current = null;
    }
    setSelectedImage(null);
    setImageLogs([]);
    setDeleteImageError(null);
  };

  const handleDeleteImage = async (id: string) => {
    setDeletingImage(true);
    setDeleteImageError(null);
    try {
      const response = await fetch(`/api/v1/custom-images/${id}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser,
        },
      });
      const res = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error((res as { error?: { message?: string } }).error?.message || 'Erreur lors de la suppression.');
      }
      closeImageDetail();
      await fetchCustomImages();
    } catch (err) {
      setDeleteImageError((err as Error).message || 'Impossible de supprimer l\'image.');
    } finally {
      setDeletingImage(false);
    }
  };

  const handleCreateSession = async (e: React.FormEvent) => {
    e.preventDefault();
    setNewSessionError(null);

    const nameRegex = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
    if (!newSessionName || !nameRegex.test(newSessionName) || newSessionName.length > 63) {
      setNewSessionError('Le nom doit être un identifiant DNS valide (minuscules, chiffres et tirets, max 63 caractères).');
      return;
    }

    setCreatingSession(true);
    try {
      const response = await fetch('/api/v1/vdi-sessions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        },
        body: JSON.stringify({
          name: newSessionName,
          profileName: newSessionProfile,
          resourceTier: newSessionTier,
          ...(newSessionCustomImage ? { customImageName: newSessionCustomImage } : {})
        })
      });
      const res = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error((res as { error?: { message?: string } }).error?.message || 'Erreur lors de la création de la session.');
      }
      setShowNewSessionModal(false);
      setNewSessionName('');
      setNewSessionTier('standard');
      setNewSessionCustomImage('');
      await fetchSessions();
    } catch (err) {
      const error = err as Error;
      if (isMountedRef.current) {
        setNewSessionError(error.message || 'Erreur inconnue.');
      }
    } finally {
      if (isMountedRef.current) {
        setCreatingSession(false);
      }
    }
  };

  const fetchQuota = useCallback(async (signal?: AbortSignal) => {
    try {
      const response = await fetch('/api/v1/nfs-quota', {
        signal,
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (!response.ok) {
        throw new Error('Erreur lors de la récupération du quota.');
      }
      const res = await response.json();
      if (!isMountedRef.current) return;
      if (res && res.data) {
        setQuotaData({
          used: res.data.used,
          quota: res.data.quota
        });
      }
    } catch (err) {
      const error = err as Error;
      if (error.name === 'AbortError') return;
      console.error('Error fetching quota:', error);
    }
  }, [currentUser, getToken]);

  const fetchSessions = useCallback(async (signal?: AbortSignal) => {
    try {
      const response = await fetch('/api/v1/vdi-sessions', {
        signal,
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (!response.ok) {
        throw new Error('Erreur lors de la récupération des sessions.');
      }
      const res = await response.json();
      if (!isMountedRef.current) return;
      if (res && Array.isArray(res.data)) {
        const normalized: VdiSession[] = res.data.map((item: RawSessionItem) => {
          if (!item) return null;
          if (item.kind === 'VdiSession') {
            return item as unknown as VdiSession;
          }
          return {
            kind: 'VdiSession',
            apiVersion: 'vdi.corp.internal/v1alpha1',
            metadata: { name: item.id || '', namespace: item.user ? `vdi-${item.user}` : '' },
            spec: {
              user: item.user || '',
              displayName: item.displayName || item.id || '',
              profileName: item.profileName || '',
              resources: item.resources || { cpu: '4', ram: '16Gi' },
              running: item.running ?? (item.status === VdiSessionStatusRunning)
            },
            status: {
              status: item.status || VdiSessionStatusStopped,
              ip: item.ip,
              vncPort: item.vncPort,
              vncToken: item.vncToken,
              nodeName: item.nodeName,
              resourceTier: item.resourceTier,
              lastActiveTime: item.lastActiveTime
            }
          } as unknown as VdiSession;
        }).filter(Boolean) as VdiSession[];

        setSessions(prevSessions => {
          return normalized.map(item => {
            const name = item.metadata?.name;
            if (name && loadingRef.current[name]) {
              const existing = prevSessions.find(s => s.metadata?.name === name);
              if (existing) {
                return {
                  ...item,
                  status: {
                    ...item.status,
                    status: existing.status?.status || VdiSessionStatusStopped
                  }
                };
              }
            }
            return item;
          });
        });
      }
    } catch (err) {
      const error = err as Error;
      if (error.name === 'AbortError') return;
      if (!isMountedRef.current) return;
      console.error(error);
      setErrorMsg(error.message || 'Impossible de se connecter au serveur API.');
    }
  }, [currentUser, getToken]);

  // Clean up all EventSources on unmount only
  useEffect(() => {
    return () => {
      Object.values(eventSourcesRef.current).forEach((es) => es.close());
      eventSourcesRef.current = {};
    };
  }, []);

  useEffect(() => {
    const compilingSessions = sessions.filter(
      (s) => (s.status?.status || VdiSessionStatusStopped) === VdiSessionStatusBuilding && s.spec.customImageName
    );

    const compilingImageNames = new Set(compilingSessions.map((s) => s.spec.customImageName));
    Object.keys(eventSourcesRef.current).forEach((imgName) => {
      if (!compilingImageNames.has(imgName)) {
        if (eventSourcesRef.current[imgName]) {
          eventSourcesRef.current[imgName].close();
        }
        delete eventSourcesRef.current[imgName];
      }
    });

    compilingSessions.forEach((session) => {
      const imgName = session.spec.customImageName!;
      if (eventSourcesRef.current[imgName] || pendingImageLogMintsRef.current.has(imgName)) {
        return;
      }
      pendingImageLogMintsRef.current.add(imgName);

      setBuildProgress((prev) => ({ ...prev, [imgName]: prev[imgName] ?? 0 }));
      setBuildLogs((prev) => ({ ...prev, [imgName]: prev[imgName] ?? [] }));

      mintLogStreamToken(`/api/v1/custom-images/${imgName}/log-token`)
        .then((streamToken) => {
          pendingImageLogMintsRef.current.delete(imgName);
          if (eventSourcesRef.current[imgName]) {
            return;
          }
          const url = `/api/v1/custom-images/${imgName}/logs?token=${streamToken}`;
          const es = new EventSource(url);
          eventSourcesRef.current[imgName] = es;

          es.addEventListener('status', (e: MessageEvent) => {
            try {
              const data = JSON.parse(e.data);
              if (data.progress !== undefined) {
                setBuildProgress((prev) => ({ ...prev, [imgName]: data.progress }));
              }
              if (data.status === 'Completed' || data.status === 'Failed') {
                es.close();
                delete eventSourcesRef.current[imgName];
                fetchSessions();
              }
            } catch (err) {
              console.error('Failed to parse SSE status event', err);
            }
          });

          es.addEventListener('log', (e: MessageEvent) => {
            setBuildLogs((prev) => ({
              ...prev,
              [imgName]: [...(prev[imgName] || []), e.data],
            }));
          });

          es.addEventListener('error', (err) => {
            console.error(`SSE error for ${imgName}`, err);
            es.close();
            delete eventSourcesRef.current[imgName];
          });
        })
        .catch((err) => {
          pendingImageLogMintsRef.current.delete(imgName);
          console.error(`Failed to mint log stream token for ${imgName}`, err);
        });
    });
  }, [sessions, currentUser, fetchSessions, getToken]);

  const fetchSecrets = useCallback(async (signal?: AbortSignal) => {
    setLoadingSecrets(true);
    try {
      const response = await fetch('/api/v1/user-secrets', {
        signal,
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (!response.ok) {
        throw new Error('Erreur lors de la récupération des secrets.');
      }
      const res = await response.json();
      if (!isMountedRef.current) return;
      if (res && Array.isArray(res.data)) {
        setSecrets(res.data);
      }
    } catch (err) {
      const error = err as Error;
      if (error.name === 'AbortError') return;
      console.error('Error fetching secrets:', error);
    } finally {
      if (isMountedRef.current) {
        setLoadingSecrets(false);
      }
    }
  }, [currentUser, getToken]);

  // CAP-25: GET never carries the token itself, only status/expiry - the
  // token is delivered straight to the VM over the heartbeat leg.
  const fetchGitAccessStatus = useCallback(async (sessionId: string, signal?: AbortSignal) => {
    if (!sessionId) return;
    try {
      const response = await fetch(`/api/v1/vdi-sessions/${sessionId}/git-token`, {
        signal,
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (!response.ok) return;
      const res = await response.json();
      if (!isMountedRef.current) return;
      if (res && res.data) {
        setGitAccess(prev => ({ ...prev, [sessionId]: res.data as GitAccessStatus }));
      }
    } catch (err) {
      const error = err as Error;
      if (error.name === 'AbortError') return;
      console.error('Error fetching git access status:', error);
    }
  }, [currentUser, getToken]);

  const handleActivateGitAccess = async () => {
    if (!selectedGitSessionId) return;
    setGitAccessBusy(true);
    setGitAccessError(null);
    try {
      const response = await fetch(`/api/v1/vdi-sessions/${selectedGitSessionId}/git-token`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      const res = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(res.error?.message || "Erreur lors de l'activation de l'accès Git.");
      }
      if (isMountedRef.current && res.data) {
        setGitAccess(prev => ({ ...prev, [selectedGitSessionId]: res.data as GitAccessStatus }));
      }
    } catch (err) {
      if (isMountedRef.current) {
        setGitAccessError((err as Error).message || 'Erreur inconnue.');
      }
    } finally {
      if (isMountedRef.current) {
        setGitAccessBusy(false);
      }
    }
  };

  const handleRevokeGitAccess = async () => {
    if (!selectedGitSessionId) return;
    setGitAccessBusy(true);
    setGitAccessError(null);
    try {
      const response = await fetch(`/api/v1/vdi-sessions/${selectedGitSessionId}/git-token`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      const res = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(res.error?.message || "Erreur lors de la révocation de l'accès Git.");
      }
      if (isMountedRef.current) {
        setGitAccess(prev => ({ ...prev, [selectedGitSessionId]: { sessionId: selectedGitSessionId, status: 'NONE' } }));
      }
    } catch (err) {
      if (isMountedRef.current) {
        setGitAccessError((err as Error).message || 'Erreur inconnue.');
      }
    } finally {
      if (isMountedRef.current) {
        setGitAccessBusy(false);
      }
    }
  };

  const fetchBatchJobs = useCallback(async (signal?: AbortSignal) => {
    try {
      const response = await fetch('/api/v1/batch-jobs', {
        signal,
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });
      if (response.status === 401 || response.status === 403) {
        console.error(`fetchBatchJobs: accès refusé (${response.status})`);
        return;
      }
      if (!response.ok) return;
      const res = await response.json();
      if (!isMountedRef.current) return;
      if (res && Array.isArray(res.data)) {
        const normalized: VdiBatchJob[] = res.data.map((item: Record<string, unknown>) => {
          if (item.metadata) {
            return item as unknown as VdiBatchJob;
          }
          return {
            kind: 'VdiBatchJob',
            apiVersion: 'vdi.corp.internal/v1alpha1',
            metadata: { name: item.id as string, namespace: '' },
            spec: {
              user: item.user as string || '',
              displayName: (item.displayName as string) || (item.id as string) || '',
              customImageName: item.customImageName as string || '',
              command: item.command as string || '',
              resources: (item.resources as { cpu: string; ram: string; gpu?: string }) || { cpu: '4', ram: '16Gi' },
              scheduledAt: item.scheduledAt as string | undefined,
            },
            status: {
              status: item.status as string || 'Pending',
              logSummary: item.logSummary as string | undefined,
              startTime: item.startTime as string | undefined,
              completionTime: item.completionTime as string | undefined,
            }
          } as VdiBatchJob;
        });
        setBatchJobs(normalized);
      }
    } catch (err) {
      const error = err as Error;
      if (error.name === 'AbortError') return;
      console.error('Error fetching batch jobs:', err);
    }
  }, [currentUser, getToken]);

  const handleCreateBatchJob = async (e: React.FormEvent) => {
    e.preventDefault();
    setBatchError(null);

    const nameRegex = /^(?!.*--)[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
    if (!batchJobName || !nameRegex.test(batchJobName) || batchJobName.length > 63) {
      setBatchError('Le nom doit être un identifiant DNS valide (minuscules, chiffres et tirets, max 63 caractères).');
      return;
    }
    if (!batchCommand.trim()) {
      setBatchError('La commande est obligatoire.');
      return;
    }

    // Story 7.4: resolve resources server-side by sending the tier label from
    // the fetched size profiles (single source of truth) instead of a client
    // hard-coded cpu/ram/gpu table.
    const presetObj = sizeProfiles.find(p => p.name === batchResourcePreset);
    if (!presetObj) {
      setBatchError('Catégorie de ressources introuvable.');
      return;
    }

    setCreatingBatch(true);
    try {
      const payload: Record<string, unknown> = {
          name: batchJobName,
          displayName: batchDisplayName || batchJobName,
          command: batchCommand,
          customImageName: batchCustomImage || undefined,
          resourceTier: presetObj.name,
        };
      if (batchScheduledAt) {
        payload.scheduledAt = new Date(batchScheduledAt).toISOString();
      }
      const response = await fetch('/api/v1/batch-jobs', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        },
        body: JSON.stringify(payload),
      });
      const res = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error((res as { error?: { message?: string } }).error?.message || 'Erreur lors de la soumission du job.');
      }
      setShowBatchModal(false);
      setBatchJobName('');
      setBatchDisplayName('');
      setBatchCommand('');
      setBatchCustomImage('');
      setBatchResourcePreset('standard');
      setBatchScheduledAt('');
      actionAbortRef.current?.abort();
      actionAbortRef.current = new AbortController();
      await fetchBatchJobs(actionAbortRef.current.signal);
    } catch (err) {
      if (isMountedRef.current) {
        setBatchError((err as Error).message || 'Erreur inconnue.');
      }
    } finally {
      if (isMountedRef.current) {
        setCreatingBatch(false);
      }
    }
  };

  const handleSubmitSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!secretName || !secretValue) {
      setSecretError('Veuillez remplir tous les champs.');
      return;
    }

    const nameRegex = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
    if (!nameRegex.test(secretName)) {
      setSecretError('Le nom du secret doit être un nom DNS valide (lettres minuscules, chiffres et tirets uniquement).');
      return;
    }

    setSubmittingSecret(true);
    setSecretError(null);
    setSecretSuccess(null);

    try {
      const response = await fetch('/api/v1/user-secrets', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        },
        body: JSON.stringify({
          name: secretName,
          value: secretValue,
          type: secretType
        })
      });

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.error?.message || 'Erreur lors de la création du secret.');
      }

      if (isMountedRef.current) {
        setSecretSuccess('Secret enregistré avec succès.');
        setSecretName('');
        setSecretValue('');
      }
      await fetchSecrets();
    } catch (err) {
      const error = err as Error;
      if (isMountedRef.current) {
        setSecretError(error.message || 'Impossible d\'enregistrer le secret.');
      }
    } finally {
      if (isMountedRef.current) {
        setSubmittingSecret(false);
      }
    }
  };

  const handleDeleteSecret = async (name: string) => {
    setDeletingSecret(prev => ({ ...prev, [name]: true }));
    setSecretError(null);
    setSecretSuccess(null);

    try {
      const response = await fetch(`/api/v1/user-secrets/${name}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.error?.message || 'Erreur lors de la suppression.');
      }

      if (isMountedRef.current) {
        setSecretSuccess('Secret supprimé avec succès.');
      }
      await fetchSecrets();
    } catch (err) {
      const error = err as Error;
      if (isMountedRef.current) {
        setSecretError(error.message || 'Impossible de supprimer le secret.');
      }
    } finally {
      if (isMountedRef.current) {
        setDeletingSecret(prev => ({ ...prev, [name]: false }));
      }
    }
  };

  useEffect(() => {
    if (activeTab === 'config') {
      const controller = new AbortController();
      const timer = setTimeout(() => {
        fetchSecrets(controller.signal);
      }, 0);
      return () => {
        clearTimeout(timer);
        controller.abort();
      };
    }
  }, [activeTab, fetchSecrets]);

  // Default the Git access panel's session picker to the first Running
  // session once the Config tab is open, without fighting the user's own
  // selection afterwards (review fix): when the selected session leaves the
  // Running set (stopped/failed), the <select> would visually fall back to
  // the first option while the buttons still targeted the stale session
  // (503 SESSION_NOT_RUNNING) - reset the selection instead.
  useEffect(() => {
    if (activeTab !== 'config') return;
    const running = sessions.filter(s => s.status?.status === VdiSessionStatusRunning);
    if (running.length === 0) {
      if (selectedGitSessionId) setSelectedGitSessionId('');
      return;
    }
    const stillRunning = running.some(s => s.metadata?.name === selectedGitSessionId);
    if (!stillRunning) {
      setSelectedGitSessionId(running[0].metadata?.name ?? '');
    }
  }, [activeTab, sessions, selectedGitSessionId]);

  // Git access status: an immediate fetch plus a 30s resync (one heartbeat
  // cycle) so a revocation or expiry the backend already knows about shows
  // up here without a page reload.
  useEffect(() => {
    if (activeTab !== 'config' || !selectedGitSessionId) return;
    const controller = new AbortController();
    const timer = setTimeout(() => fetchGitAccessStatus(selectedGitSessionId, controller.signal), 0);
    const interval = setInterval(() => fetchGitAccessStatus(selectedGitSessionId, controller.signal), 30_000);
    return () => {
      clearTimeout(timer);
      clearInterval(interval);
      controller.abort();
    };
  }, [activeTab, selectedGitSessionId, fetchGitAccessStatus]);

  // Local 1s ticker so the "expires in Nmin" countdown moves smoothly
  // between the 30s resyncs above, scoped to the Config tab only.
  useEffect(() => {
    if (activeTab !== 'config') return;
    const interval = setInterval(() => setGitTickNow(Date.now()), 1000);
    return () => clearInterval(interval);
  }, [activeTab]);

  // Batch jobs are polled for both the 'batch' tab (its own list) and the
  // 'vdi' tab (per-session running-job counts) — a single shared hook call
  // avoids two independent 5s interval loops racing the same endpoint.
  useBatchJobsPolling(activeTab, authLoading, fetchBatchJobs, fetchCustomImages);

  const handleUserChange = (newUser: string) => {
    setLocalUserId(newUser);
    localStorage.setItem('vdi_user_id', newUser);
  };

  useEffect(() => {
    // Wait for the OIDC user to resolve so the first request carries a real
    // bearer token instead of an empty one.
    if (authLoading) return;

    isMountedRef.current = true;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      fetchSessions(controller.signal);
      fetchQuota(controller.signal);
    }, 0);
    const interval = setInterval(() => {
      fetchSessions(controller.signal);
      fetchQuota(controller.signal);
    }, 5000);
    return () => {
      isMountedRef.current = false;
      clearTimeout(timer);
      controller.abort();
      actionAbortRef.current?.abort();
      clearInterval(interval);
      if (batchLogEsRef.current) {
        batchLogEsRef.current.close();
        batchLogEsRef.current = null; // P12: null after close to avoid dangling reference
      }
    };
  }, [fetchSessions, fetchQuota, authLoading]);

  useEffect(() => {
    if (!stopConfirmSession) return;
    const session = sessions.find(s => s.metadata?.name === stopConfirmSession);
    if (session && session.status?.status !== VdiSessionStatusRunning) {
      setStopConfirmSession(null);
    }
  }, [sessions, stopConfirmSession]);

  const handleSessionAction = async (sessionName: string, action: 'start' | 'stop' | 'restart') => {
    setLoadingSessions(prev => ({ ...prev, [sessionName]: action }));
    if (isMountedRef.current) {
      setErrorMsg(null);
    }

    const previousSession = sessions.find(s => s.metadata?.name === sessionName);
    const originalStatus = previousSession?.status?.status || (action === 'stop' ? VdiSessionStatusRunning : VdiSessionStatusStopped);
    const targetStatus = action === 'stop' ? VdiSessionStatusStopped : VdiSessionStatusRunning;

    setSessions(prev =>
      prev.map(s =>
        s.metadata?.name === sessionName
          ? {
              ...s,
              status: { ...s.status, status: targetStatus }
            }
          : s
      )
    );

    try {
      const response = await fetch(`/api/v1/vdi-sessions/${sessionName}/${action}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        }
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        const errMsg = errorData.error?.message || `L'action de ${action} a échoué.`;
        throw new Error(errMsg);
      }

      await fetchSessions();
    } catch (err) {
      const error = err as Error;
      console.error(error);
      if (isMountedRef.current) {
        setErrorMsg(error.message || `Une erreur est survenue lors de l'exécution de l'action.`);
        setSessions(prev =>
          prev.map(s =>
            s.metadata?.name === sessionName
              ? {
                  ...s,
                  status: { ...s.status, status: originalStatus }
                }
              : s
          )
        );
      }
    } finally {
      if (isMountedRef.current) {
        setLoadingSessions(prev => {
          const copy = { ...prev };
          delete copy[sessionName];
          return copy;
        });
      }
    }
  };

  const fetchSessionStatus = async (sessionName: string) => {
    if (sessionStatusPanel === sessionName) {
      setSessionStatusPanel(null);
      setSessionStatusData(null);
      return;
    }
    setSessionStatusPanel(sessionName);
    setSessionStatusData(null);
    setLoadingSessionStatus(true);
    try {
      const response = await fetch(`/api/v1/vdi-sessions/${sessionName}/status`, {
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        },
      });
      const res = await response.json().catch(() => ({}));
      setSessionStatusData(res.data || null);
    } catch (err) {
      console.error(err);
    } finally {
      setLoadingSessionStatus(false);
    }
  };

  const handleDeleteSession = async (sessionName: string) => {
    setDeletingSession(prev => ({ ...prev, [sessionName]: true }));
    setErrorMsg(null);
    try {
      const response = await fetch(`/api/v1/vdi-sessions/${sessionName}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        },
      });
      const res = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error((res as { error?: { message?: string } }).error?.message || 'Erreur lors de la suppression.');
      }
      await fetchSessions();
    } catch (err) {
      if (isMountedRef.current) {
        setErrorMsg((err as Error).message || 'Impossible de supprimer la session.');
      }
    } finally {
      if (isMountedRef.current) {
        setDeletingSession(prev => { const c = { ...prev }; delete c[sessionName]; return c; });
      }
    }
  };

  const handleDeleteBatchJob = async (jobId: string) => {
    if (!jobId) return;
    setDeletingBatchJob(prev => ({ ...prev, [jobId]: true }));
    setErrorMsg(null);
    try {
      const response = await fetch(`/api/v1/batch-jobs/${jobId}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        },
      });
      const res = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error((res as { error?: { message?: string } }).error?.message || 'Erreur lors de la suppression.');
      }
      if (batchLogJobId === jobId) {
        setBatchLogJobId(null);
        setBatchLogLines([]);
      }
      await fetchBatchJobs();
    } catch (err) {
      if (isMountedRef.current) {
        setErrorMsg((err as Error).message || 'Impossible de supprimer la tâche batch.');
      }
    } finally {
      if (isMountedRef.current) {
        setDeletingBatchJob(prev => { const c = { ...prev }; delete c[jobId]; return c; });
      }
    }
  };

  const handleSaveTier = async (sessionName: string, tier: string, restart: boolean) => {
    setSavingTier(true);
    if (isMountedRef.current) {
      setErrorMsg(null);
    }
    try {
      const response = await fetch(`/api/v1/vdi-sessions/${sessionName}/tier`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getToken()}`,
          'X-User-Id': currentUser
        },
        body: JSON.stringify({ resourceTier: tier })
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        const errMsg = errorData.error?.message || "Impossible de mettre à jour le profil matériel.";
        throw new Error(errMsg);
      }

      if (restart) {
        // Trigger restart endpoint
        const restartResponse = await fetch(`/api/v1/vdi-sessions/${sessionName}/restart`, {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${getToken()}`,
            'X-User-Id': currentUser
          }
        });
        if (!restartResponse.ok) {
          const errorData = await restartResponse.json().catch(() => ({}));
          const errMsg = errorData.error?.message || "Mise à jour réussie, mais échec du redémarrage.";
          throw new Error(errMsg);
        }
      }

      await fetchSessions();
      setShowTierSheet(false);
      setShowRestartModal(false);
    } catch (err) {
      const error = err as Error;
      console.error(error);
      if (isMountedRef.current) {
        setErrorMsg(error.message || "Une erreur est survenue lors de la mise à jour de la catégorie de ressources.");
      }
    } finally {
      if (isMountedRef.current) {
        setSavingTier(false);
      }
    }
  };



  const usedGiB = bytesToGiB(quotaData.used);
  const quotaGiB = bytesToGiB(quotaData.quota);
  const usedPercent = quotaData.quota > 0 ? Math.min(100, Math.round((quotaData.used / quotaData.quota) * 100)) : 0;
  const isFull = quotaData.used >= quotaData.quota;

  return (
    <div className="app-container">
      {/* Regulatory Compliance Warning Banner (UX-DR6) */}
      <div className="compliance-banner" id="compliance-banner">
        <svg className="compliance-banner-icon" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z"/>
        </svg>
        <span>
          <strong>AVERTISSEMENT RÉGLEMENTAIRE :</strong> Cet outil est réservé à un usage interne strict. Le transfert ou l'exfiltration de données non autorisés feront l'objet de poursuites disciplinaires. Presse-papier désactivé par défaut.
        </span>
      </div>

      {/* Global Error Banner */}
      {errorMsg && (
        <div style={{
          backgroundColor: 'rgba(239, 68, 68, 0.1)',
          border: '1px solid var(--error)',
          color: 'var(--error)',
          padding: '12px 16px',
          borderRadius: 'var(--radius-md)',
          margin: '0 24px 20px 24px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          fontSize: '0.85rem'
        }}>
          <span>{errorMsg}</span>
          <button 
            onClick={() => setErrorMsg(null)}
            style={{
              background: 'none',
              border: 'none',
              color: 'var(--error)',
              cursor: 'pointer',
              fontWeight: 'bold',
              fontSize: '1rem'
            }}
          >
            ✕
          </button>
        </div>
      )}

      {/* Main Header (UX-DR1) */}
      <header className="main-header">
        <div className="brand-section">
          <div className="user-avatar" style={{ backgroundColor: '#fafafa', color: '#09090b', fontWeight: 'bold' }}>KV</div>
          <h1 className="brand-logo">Kube-VDI Portal</h1>
        </div>

        {/* Navigation Tabs */}
        <nav className="main-nav">
          <button 
            id="tab-vdi"
            className={`nav-link ${activeTab === 'vdi' ? 'active' : ''}`} 
            onClick={() => setActiveTab('vdi')}
          >
            Sessions VDI
          </button>
          <button 
            id="tab-batch"
            className={`nav-link ${activeTab === 'batch' ? 'active' : ''}`} 
            onClick={() => setActiveTab('batch')}
          >
            Tâches Batch
          </button>
          <button 
            id="tab-build"
            className={`nav-link ${activeTab === 'build' ? 'active' : ''}`} 
            onClick={() => setActiveTab('build')}
          >
            Personnalisation
          </button>
          <button
            id="tab-config"
            className={`nav-link ${activeTab === 'config' ? 'active' : ''}`}
            onClick={() => setActiveTab('config')}
          >
            Configuration
          </button>
          <button
            id="tab-files"
            className={`nav-link ${activeTab === 'files' ? 'active' : ''}`}
            onClick={() => setActiveTab('files')}
          >
            Fichiers
          </button>
        </nav>

        {/* User profile section (Story: afficher les informations du profil utilisateur) */}
        <div className="user-profile" style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          {isLocalMode && (
            <select
              value={localUserId}
              onChange={(e) => handleUserChange(e.target.value)}
              style={{
                backgroundColor: '#121214',
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius-sm)',
                padding: '4px 8px',
                color: 'var(--text)',
                fontSize: '0.85rem',
                outline: 'none',
                cursor: 'pointer'
              }}
            >
              <option value="demo">Demo</option>
              <option value="lucas">Lucas</option>
              <option value="sophie">Sophie</option>
            </select>
          )}
          {identity ? (
            <UserMenu identity={identity} triggerId="user-identity" />
          ) : (
            <>
              <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>{currentUser}</span>
              <div className="user-avatar" style={{ textTransform: 'uppercase' }}>{currentUser[0]}</div>
            </>
          )}
        </div>
      </header>

      {/* Dashboard Content Workspace */}
      <main className="dashboard-content">
        {activeTab === 'vdi' && (
          <div className="dashboard-grid">
            {/* Left Column: Interactive Sessions List */}
            <section className="card-panel" style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
              <div className="panel-title">
                <h2>Vos Sessions Virtuelles Interactives</h2>
                <button
                  onClick={() => { setNewSessionError(null); setShowNewSessionModal(true); }}
                  style={{
                    backgroundColor: 'var(--primary)',
                    color: 'var(--primary-foreground)',
                    border: 'none',
                    borderRadius: 'var(--radius-md)',
                    padding: '8px 16px',
                    fontWeight: '600',
                    fontSize: '0.85rem',
                    cursor: 'pointer'
                  }}
                >
                  + Nouvelle Session
                </button>
              </div>

              {/* Session cards list */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                {sessions.length === 0 ? (
                  <div style={{
                    padding: '24px',
                    textAlign: 'center',
                    color: 'var(--text-muted)',
                    border: '1px dashed var(--border)',
                    borderRadius: 'var(--radius-md)',
                    fontSize: '0.9rem'
                  }}>
                    Aucune session VDI trouvée. Cliquez sur "+ Nouvelle Session" pour commencer.
                  </div>
                ) : (
                  sessions.map((session, idx) => {
                    const name = session.metadata?.name || '';
                    const status = session.status?.status || VdiSessionStatusStopped;
                    const isLoading = !!loadingSessions[name];
                    const currentAction = loadingSessions[name];

                    return (
                      <div key={name || idx} style={{
                        border: '1px solid var(--border)',
                        borderRadius: 'var(--radius-md)',
                        padding: '20px',
                        backgroundColor: 'rgba(255, 255, 255, 0.01)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '12px'
                      }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <h3 style={{ fontSize: '1rem', fontWeight: '600' }}>{session.spec.displayName}</h3>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                            <span className={`pulse-dot ${status === VdiSessionStatusStopped ? 'stopped' : ''} ${status === VdiSessionStatusBuilding ? 'compiling' : ''}`}></span>
                            <span style={{
                              fontSize: '0.75rem',
                              fontWeight: '600',
                              color: status === VdiSessionStatusRunning ? 'var(--success)' : status === VdiSessionStatusBuilding ? 'var(--warning)' : 'var(--text-muted)'
                            }}>
                              {status}
                            </span>
                          </div>
                        </div>

                        <div style={{ display: 'flex', gap: '24px', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                          <div>Profile : <strong style={{ color: 'var(--text)' }}>{session.spec.profileName}</strong></div>
                          <div>Processeurs : <strong style={{ color: 'var(--text)' }}>{session.spec.resources.cpu} vCPU</strong></div>
                          <div>Mémoire : <strong style={{ color: 'var(--text)' }}>{session.spec.resources.ram}</strong></div>
                          {session.spec.resources.gpu && (
                            <div>Carte GPU : <strong style={{ color: 'var(--text)' }}>{session.spec.resources.gpu}</strong></div>
                          )}
                        </div>

                        {/* Status detail panel */}
                        {sessionStatusPanel === name && (
                          <div style={{ marginTop: '8px', backgroundColor: '#0a0a0c', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '14px', fontSize: '0.78rem', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                            {loadingSessionStatus && !sessionStatusData ? (
                              <div style={{ color: 'var(--text-muted)' }}>{renderSpinner()} Chargement du statut...</div>
                            ) : sessionStatusData ? (() => {
                              const vmi = sessionStatusData.vmi as Record<string, unknown> | undefined;
                              const events = sessionStatusData.events as Array<{ reason: string; message: string; type: string; count: number; time: string }> | undefined;
                              const vmiErr = sessionStatusData.vmiError as string | undefined;
                              const vmiIP = Array.isArray(vmi?.interfaces) && vmi.interfaces.length > 0
                                ? (vmi.interfaces[0] as Record<string, unknown>).ipAddress as string | undefined
                                : undefined;
                              const note = sessionStatusData.note as string | undefined;

                              const renderConditions = (conditions: unknown) => {
                                if (!Array.isArray(conditions)) return null;
                                return conditions.map((rawC: unknown, i: number) => {
                                  const c = rawC as Record<string, string>;
                                  return (
                                    <div key={i} style={{ display: 'flex', gap: '8px', alignItems: 'baseline' }}>
                                      <span style={{ color: c.status === 'True' ? 'var(--success)' : 'var(--text-muted)', fontWeight: '600', minWidth: '8px' }}>
                                        {c.status === 'True' ? '✓' : '○'}
                                      </span>
                                      <span style={{ color: 'var(--text)' }}>{c.type}</span>
                                      {c.reason && <span style={{ color: 'var(--text-muted)' }}>— {c.reason}</span>}
                                      {c.message && <span style={{ color: c.status === 'True' ? 'var(--text-muted)' : '#fca5a5', fontStyle: 'italic' }}>{c.message}</span>}
                                    </div>
                                  );
                                });
                              };

                              return (
                                <>
                                  {note && <div style={{ color: 'var(--text-muted)', fontStyle: 'italic' }}>{note}</div>}

                                  {vmiErr && (
                                    <div>
                                      <div style={{ fontWeight: '600', color: 'var(--error)', marginBottom: '4px' }}>Erreur VMI</div>
                                      <div style={{ color: '#fca5a5', whiteSpace: 'pre-wrap' }}>{vmiErr}</div>
                                    </div>
                                  )}

                                  {vmi && (
                                    <div>
                                      <div style={{ fontWeight: '600', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '4px' }}>VMI</div>
                                      <div style={{ marginBottom: '4px' }}>
                                        Phase : <strong style={{ color: vmi.phase === 'Running' ? 'var(--success)' : 'var(--warning)' }}>{vmi.phase as string || '—'}</strong>
                                        {vmiIP ? <span style={{ color: 'var(--text-muted)', marginLeft: '12px' }}>IP : {String(vmiIP)}</span> : null}
                                        {vmi.nodeName ? <span style={{ color: 'var(--text-muted)', marginLeft: '12px' }}>Nœud : {String(vmi.nodeName)}</span> : null}
                                      </div>
                                      <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                                        {renderConditions(vmi.conditions)}
                                      </div>
                                    </div>
                                  )}

                                  {events && events.length > 0 && (
                                    <div>
                                      <div style={{ fontWeight: '600', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '4px' }}>Événements récents</div>
                                      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', maxHeight: '160px', overflowY: 'auto' }}>
                                        {events.map((e, i) => (
                                          <div key={i} style={{ display: 'flex', gap: '8px', alignItems: 'baseline' }}>
                                            <span style={{ color: e.type === 'Warning' ? '#fca5a5' : '#93c5fd', fontWeight: '600', minWidth: '6px' }}>
                                              {e.type === 'Warning' ? '⚠' : '●'}
                                            </span>
                                            <span style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{e.reason}</span>
                                            <span style={{ color: 'var(--text)', flexShrink: 1 }}>{e.message}</span>
                                            {e.count > 1 && <span style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>×{e.count}</span>}
                                          </div>
                                        ))}
                                      </div>
                                    </div>
                                  )}

                                  {events && events.length === 0 && !vmi && (
                                    <div style={{ color: 'var(--text-muted)' }}>Aucun événement — le conteneur n'a pas encore été créé.</div>
                                  )}
                                </>
                              );
                            })() : null}
                          </div>
                        )}

                        {status === VdiSessionStatusBuilding && (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '8px', width: '100%' }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                              <span>Compilation en cours...</span>
                              <strong style={{ color: 'var(--text)' }}>
                                {buildProgress[session.spec.customImageName || ''] ?? 0}%
                              </strong>
                            </div>
                            <div style={{
                              width: '100%',
                              backgroundColor: 'rgba(255, 255, 255, 0.05)',
                              borderRadius: 'var(--radius-sm)',
                              height: '8px',
                              overflow: 'hidden'
                            }}>
                              <div style={{
                                width: `${buildProgress[session.spec.customImageName || ''] ?? 0}%`,
                                backgroundColor: 'var(--warning)',
                                height: '100%',
                                transition: 'width 0.3s ease'
                              }}></div>
                            </div>
                            <Console logs={buildLogs[session.spec.customImageName || ''] ?? []} />
                          </div>
                        )}

                        {status === VdiSessionStatusRunning && (() => {
                          const runningBatchCount = batchJobs.filter(j => {
                            const s = j.status as { status?: string } | undefined;
                            return s?.status === 'Running';
                          }).length;
                          return (
                          <>
                          {session.status?.preemptionWarningTime && session.status?.preemptionDeadline && (() => {
                            const deadline = new Date(session.status!.preemptionDeadline!).getTime();
                            // P13: guard against invalid date (NaN) before rendering
                            if (isNaN(deadline)) return null;
                            // P2: spec prescribes floor; P15: use tickNow so countdown updates every 30s
                            const minutesLeft = Math.max(0, Math.floor((deadline - tickNow) / 60000));
                            return (
                              <div style={{
                                backgroundColor: 'rgba(251, 191, 36, 0.1)',
                                border: '1px solid rgba(251, 191, 36, 0.3)',
                                borderRadius: 'var(--radius-md)',
                                padding: '10px 14px',
                                marginTop: '8px',
                                fontSize: '0.8rem',
                                color: '#fbbf24',
                                display: 'flex',
                                alignItems: 'center',
                                gap: '8px'
                              }}>
                                <span>⚠</span>
                                <span>
                                  Votre session GPU sera arrêtée dans{' '}
                                  <strong>{minutesLeft} minute{minutesLeft !== 1 ? 's' : ''}</strong>{' '}
                                  pour libérer des ressources pour les tâches batch.
                                </span>
                              </div>
                            );
                          })()}
                          {session.status?.inactivityWarningTime && (() => {
                            const mins = getInactivityMinutesRemaining(session.status?.inactivityDeadline);
                            return (
                              <div style={{
                                backgroundColor: 'rgba(251, 191, 36, 0.1)',
                                border: '1px solid rgba(251, 191, 36, 0.3)',
                                borderRadius: 'var(--radius-sm)',
                                padding: '8px 12px',
                                marginTop: '8px',
                                fontSize: '0.78rem',
                                color: '#fbbf24',
                              }}>
                                {mins == null
                                  ? "⚠ Inactivité détectée. Votre session peut être arrêtée automatiquement."
                                  : mins === 0
                                    ? '⚠ Arrêt imminent...'
                                    : `⚠ Votre session sera arrêtée dans ${mins} min en raison d'inactivité.`}
                              </div>
                            );
                          })()}
                          <div style={{ display: 'flex', gap: '10px', marginTop: '8px' }}>
                            <button
                              onClick={async () => {
                                try {
                                  const response = await fetch(`/api/v1/vdi-sessions/${name}/vnc-token`, {
                                    method: 'POST',
                                    headers: {
                                      'Content-Type': 'application/json',
                                      'Authorization': `Bearer ${getToken()}`,
                                      'X-User-Id': currentUser
                                    }
                                  });
                                  if (!response.ok) {
                                    const errorData = await response.json().catch(() => ({}));
                                    throw new Error(errorData.error?.message || "Impossible de générer le jeton d'accès VNC.");
                                  }
                                  const res = await response.json();
                                  const token = res.data?.token;
                                  const selkiesToken = res.data?.selkiesToken;
                                  if (token && selkiesToken) {
                                    // Jeton visuel du portail en query (usage unique), jeton de session
                                    // Selkies en fragment : jamais envoyé au serveur ni journalisé.
                                    window.open(
                                      `/api/v1/vdi-sessions/${name}/vnc/?token=${encodeURIComponent(token)}#token=${encodeURIComponent(selkiesToken)}`,
                                      '_blank'
                                    );
                                  } else if (token) {
                                    const vncPath = encodeURIComponent(`api/v1/vdi-sessions/${name}/vnc/websockify`);
                                    window.open(`/api/v1/vdi-sessions/${name}/vnc/?token=${token}&path=${vncPath}`, '_blank');
                                  }
                                } catch (err) {
                                  const error = err as Error;
                                  console.error(error);
                                  setErrorMsg(error.message || "Une erreur est survenue lors du lancement du bureau.");
                                }
                              }}
                              disabled={isLoading || !session.status?.ip}
                              style={{
                                backgroundColor: 'var(--primary)',
                                color: 'var(--primary-foreground)',
                                border: 'none',
                                borderRadius: 'var(--radius-sm)',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                fontWeight: '600',
                                cursor: (isLoading || !session.status?.ip) ? 'not-allowed' : 'pointer',
                                opacity: (isLoading || !session.status?.ip) ? 0.5 : 1
                              }}
                            >
                              Lancer le bureau
                            </button>
                            <button
                              onClick={() => {
                                if (runningBatchCount > 0) {
                                  setStopConfirmBatchCount(runningBatchCount);
                                  setStopConfirmSession(name);
                                } else {
                                  handleSessionAction(name, 'stop');
                                }
                              }}
                              disabled={isLoading}
                              style={{
                                backgroundColor: 'transparent',
                                color: 'var(--error)',
                                border: '1px solid var(--error)',
                                borderRadius: 'var(--radius-sm)',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                fontWeight: '600',
                                cursor: isLoading ? 'not-allowed' : 'pointer',
                                opacity: isLoading ? 0.5 : 1
                              }}
                            >
                              {isLoading && currentAction === 'stop' && renderSpinner()}
                              {isLoading && currentAction === 'stop' ? 'Arrêt en cours...' : 'Arrêter'}
                            </button>
                            <button 
                              onClick={() => handleSessionAction(name, 'restart')}
                              disabled={isLoading}
                              style={{
                                backgroundColor: 'transparent',
                                color: 'var(--text)',
                                border: '1px solid var(--border)',
                                borderRadius: 'var(--radius-sm)',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                fontWeight: '600',
                                cursor: isLoading ? 'not-allowed' : 'pointer',
                                opacity: isLoading ? 0.5 : 1
                              }}
                            >
                              {isLoading && currentAction === 'restart' && renderSpinner()}
                              {isLoading && currentAction === 'restart' ? 'Redémarrage...' : 'Redémarrer'}
                            </button>
                            <button
                              onClick={() => {
                                setCustomizationProfile(session.spec.profileName);
                                setActiveTab('build');
                              }}
                              disabled={isLoading}
                              style={{
                                backgroundColor: 'transparent',
                                color: 'var(--text-muted)',
                                border: 'none',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                cursor: isLoading ? 'not-allowed' : 'pointer',
                                opacity: isLoading ? 0.5 : 1
                              }}
                            >
                              Personnaliser
                            </button>
                            <button
                              onClick={() => fetchSessionStatus(name)}
                              style={{
                                marginLeft: 'auto',
                                backgroundColor: 'transparent',
                                color: sessionStatusPanel === name ? 'var(--primary)' : 'var(--text-muted)',
                                border: `1px solid ${sessionStatusPanel === name ? 'var(--primary)' : 'var(--border)'}`,
                                borderRadius: 'var(--radius-sm)',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                cursor: 'pointer',
                              }}
                            >
                              {sessionStatusPanel === name ? 'Masquer' : 'Détails'}
                            </button>
                          </div>
                          {runningBatchCount > 0 && (
                            <div style={{ marginTop: '6px', fontSize: '0.75rem', color: '#f59e0b' }}>
                              {runningBatchCount} tâche{runningBatchCount > 1 ? 's' : ''} batch en cours — l'arrêt de la session ne les interrompra pas
                            </div>
                          )}
                          </>
                          );
                        })()}

                        {status === VdiSessionStatusStopped && (
                          <div style={{ display: 'flex', gap: '10px', marginTop: '8px', alignItems: 'center' }}>
                            <button
                              onClick={() => handleSessionAction(name, 'start')}
                              disabled={isLoading || !!deletingSession[name]}
                              style={{
                                backgroundColor: 'var(--accent)',
                                color: 'var(--text)',
                                border: '1px solid var(--border)',
                                borderRadius: 'var(--radius-sm)',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                fontWeight: '600',
                                cursor: (isLoading || deletingSession[name]) ? 'not-allowed' : 'pointer',
                                opacity: (isLoading || deletingSession[name]) ? 0.5 : 1
                              }}
                            >
                              {isLoading && currentAction === 'start' && renderSpinner()}
                              {isLoading && currentAction === 'start' ? 'Démarrage...' : 'Démarrer'}
                            </button>
                            <button
                              onClick={() => {
                                setSelectedSession(session);
                                setSelectedTier(getSessionTier(session));
                                setShowTierSheet(true);
                              }}
                              disabled={isLoading || !!deletingSession[name]}
                              style={{
                                backgroundColor: 'transparent',
                                color: 'var(--text-muted)',
                                border: 'none',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                cursor: (isLoading || deletingSession[name]) ? 'not-allowed' : 'pointer',
                                opacity: (isLoading || deletingSession[name]) ? 0.5 : 1
                              }}
                            >
                              Personnaliser
                            </button>
                            <button
                              onClick={() => fetchSessionStatus(name)}
                              style={{
                                backgroundColor: 'transparent',
                                color: sessionStatusPanel === name ? 'var(--primary)' : 'var(--text-muted)',
                                border: `1px solid ${sessionStatusPanel === name ? 'var(--primary)' : 'var(--border)'}`,
                                borderRadius: 'var(--radius-sm)',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                cursor: 'pointer',
                              }}
                            >
                              {sessionStatusPanel === name ? 'Masquer' : 'Détails'}
                            </button>
                            <button
                              onClick={() => handleDeleteSession(name)}
                              disabled={isLoading || !!deletingSession[name]}
                              style={{
                                marginLeft: 'auto',
                                backgroundColor: 'transparent',
                                color: 'var(--error)',
                                border: '1px solid var(--error)',
                                borderRadius: 'var(--radius-sm)',
                                padding: '6px 12px',
                                fontSize: '0.8rem',
                                fontWeight: '600',
                                cursor: (isLoading || deletingSession[name]) ? 'not-allowed' : 'pointer',
                                opacity: (isLoading || deletingSession[name]) ? 0.5 : 1
                              }}
                            >
                              {deletingSession[name] ? renderSpinner() : null}
                              {deletingSession[name] ? 'Suppression...' : 'Supprimer'}
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </section>

            {/* Right Column: Quota, Statistics and Quick settings */}
            <aside style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
              {/* Batch Jobs Compact Widget */}
              <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '16px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 style={{ fontSize: '0.9rem', fontWeight: '600' }}>Tâches Batch Récentes</h3>
                  <button
                    onClick={() => setActiveTab('batch')}
                    style={{ fontSize: '0.72rem', color: 'var(--text-muted)', background: 'none', border: 'none', cursor: 'pointer', textDecoration: 'underline' }}
                  >
                    Tout voir →
                  </button>
                </div>
                {batchJobs.length === 0 ? (
                  <div style={{ color: 'var(--text-muted)', fontSize: '0.8rem', fontStyle: 'italic' }}>
                    Aucune tâche batch en cours.
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {batchJobs.slice(0, 5).map((job) => {
                      const jobId = job.metadata?.name || '';
                      if (!jobId) return null;
                      const statusColor = job.status?.status === 'Running' ? 'var(--warning)'
                        : job.status?.status === 'Completed' ? 'var(--success)'
                        : job.status?.status === 'Failed' ? 'var(--error)'
                        : 'var(--info)';
                      const isLogOpen = batchLogJobId === jobId;
                      return (
                        <div key={jobId}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
                            <div style={{ flex: 1, minWidth: 0 }}>
                              <div style={{ fontWeight: '500', fontSize: '0.82rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {job.spec?.displayName}
                              </div>
                              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {job.spec?.command}
                              </div>
                            </div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexShrink: 0, marginLeft: '8px' }}>
                              <span style={{ color: statusColor, fontSize: '0.72rem', fontWeight: '600' }}>
                                {job.status?.status || 'Pending'}
                              </span>
                              <button
                                onClick={() => openBatchJobLogs(jobId)}
                                style={{
                                  fontSize: '0.7rem',
                                  padding: '2px 8px',
                                  backgroundColor: isLogOpen ? 'var(--info-bg)' : 'var(--accent)',
                                  border: '1px solid var(--border)',
                                  borderRadius: 'var(--radius-sm)',
                                  color: 'var(--text)',
                                  cursor: 'pointer'
                                }}
                              >
                                {isLogOpen ? 'Fermer les Logs' : 'Voir les Logs'}
                              </button>
                            </div>
                          </div>
                          {isLogOpen && (
                            <>
                              <Console logs={batchLogLines} label="Logs d'exécution batch :" />
                              {batchLogError && (
                                <div style={{ fontSize: '0.72rem', color: 'var(--error)', marginTop: '4px' }}>
                                  {batchLogError}
                                </div>
                              )}
                            </>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* NFS Persistent Storage Quota Widget */}
              <div className="card-panel">
                <h3 className="panel-title">Espace Disque NFS (/home)</h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.85rem' }}>
                    <span>Utilisé: {usedGiB} GiB</span>
                    <span style={{ color: 'var(--text-muted)' }}>Quota: {quotaGiB} GiB</span>
                  </div>
                  <div 
                    title={isFull ? "Stockage saturé. Impossible d'enregistrer de nouveaux fichiers." : `${usedPercent}% utilisé`}
                    style={{
                      height: '8px',
                      width: '100%',
                      backgroundColor: 'var(--accent)',
                      borderRadius: '4px',
                      overflow: 'hidden',
                      cursor: 'pointer'
                    }}
                  >
                    <div style={{
                      height: '100%',
                      width: `${usedPercent}%`,
                      backgroundColor: isFull ? 'var(--error)' : 'var(--success)',
                      borderRadius: '4px',
                      transition: 'width 0.3s ease'
                    }}></div>
                  </div>
                  <span style={{ 
                    fontSize: '0.75rem', 
                    color: isFull ? 'var(--error)' : 'var(--text-muted)',
                    fontWeight: isFull ? '600' : 'normal'
                  }}>
                    {isFull ? "Stockage saturé. Impossible d'enregistrer de nouveaux fichiers." : "Statut : Excellent (0 attachement de volume bloc)"}
                  </span>
                </div>
              </div>

              {/* System info */}
              <div className="card-panel">
                <h3 className="panel-title">Statut de l'Infrastructure</h3>
                <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '0.85rem' }}>
                  <li style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Cluster Actif</span>
                    <span>workload-par-01</span>
                  </li>
                  <li style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Version KubeVirt</span>
                    <span>v1.2.0</span>
                  </li>
                  <li style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Temps de réponse visual</span>
                    <span style={{ color: 'var(--success)' }}>Excellent (8ms)</span>
                  </li>
                </ul>
              </div>
            </aside>
          </div>
        )}

        {activeTab === 'batch' && (
          <div className="card-panel">
            <h2 className="panel-title">Gestionnaire de Calculs Batch</h2>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>
                  Lancez des tâches asynchrones répliquant exactement votre environnement VDI.
                </span>
                <button
                  onClick={() => { setBatchError(null); refreshBatchScheduledAtMin(); setShowBatchModal(true); }}
                  style={{
                    backgroundColor: 'var(--primary)',
                    color: 'var(--primary-foreground)',
                    border: 'none',
                    borderRadius: 'var(--radius-md)',
                    padding: '8px 16px',
                    fontWeight: '600',
                    fontSize: '0.85rem',
                    cursor: 'pointer'
                  }}
                >
                  Nouveau Calcul Batch
                </button>
              </div>

              <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                  <thead>
                    <tr style={{ backgroundColor: 'rgba(255, 255, 255, 0.02)', borderBottom: '1px solid var(--border)' }}>
                      <th style={{ padding: '12px 16px' }}>Nom / ID</th>
                      <th style={{ padding: '12px 16px' }}>Image Cible</th>
                      <th style={{ padding: '12px 16px' }}>Commande</th>
                      <th style={{ padding: '12px 16px' }}>Ressources</th>
                      <th style={{ padding: '12px 16px' }}>Statut</th>
                      <th style={{ padding: '12px 16px' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {batchJobs.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ padding: '24px', textAlign: 'center', color: 'var(--text-muted)', fontStyle: 'italic' }}>
                          Aucune tâche batch. Cliquez sur "Nouveau Calcul Batch" pour en soumettre une.
                        </td>
                      </tr>
                    ) : batchJobs.map((job, idx) => {
                      const isScheduled = job.status?.status === 'Scheduled';
                      const scheduledAt = (job.spec as unknown as { scheduledAt?: string })?.scheduledAt;
                      const statusColor = job.status?.status === 'Running' ? 'var(--warning)'
                        : job.status?.status === 'Completed' ? 'var(--success)'
                        : job.status?.status === 'Failed' ? 'var(--error)'
                        : isScheduled ? '#3b82f6'
                        : 'var(--info)';
                      const jobId = job.metadata?.name || '';
                      return (
                        <tr key={jobId || idx} style={{ borderBottom: '1px solid var(--border)' }}>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ fontWeight: '500' }}>{job.spec.displayName}</div>
                            <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{jobId}</div>
                          </td>
                          <td style={{ padding: '12px 16px', color: 'var(--text-muted)' }}>{job.spec.customImageName || '—'}</td>
                          <td style={{ padding: '12px 16px' }}>
                            <code style={{ fontFamily: 'var(--font-mono)', backgroundColor: 'var(--accent)', padding: '2px 6px', borderRadius: '4px', fontSize: '0.78rem' }}>
                              {job.spec.command}
                            </code>
                          </td>
                          <td style={{ padding: '12px 16px', color: 'var(--text-muted)', fontSize: '0.8rem' }}>
                            CPU: {job.spec.resources.cpu} / RAM: {job.spec.resources.ram}
                            {job.spec.resources.gpu && <div>GPU: {job.spec.resources.gpu}</div>}
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              {(job.status?.status === 'Running' || job.status?.status === 'Pending') && renderSpinner()}
                              <span style={{ color: statusColor, fontWeight: '600', fontSize: '0.82rem' }}>{job.status?.status || 'Pending'}</span>
                            </div>
                            {isScheduled && scheduledAt && (
                              <div style={{ fontSize: '0.72rem', color: '#3b82f6', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
                                <span>🕒</span> Planifié — {new Date(scheduledAt).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}
                              </div>
                            )}
                            {job.status?.logSummary && (
                              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                                {job.status.logSummary}
                              </div>
                            )}
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                              <button
                                onClick={() => openBatchJobLogs(jobId)}
                                disabled={isScheduled}
                                style={{
                                  backgroundColor: 'transparent',
                                  color: batchLogJobId === jobId ? 'var(--primary)' : 'var(--text-muted)',
                                  border: `1px solid ${batchLogJobId === jobId ? 'var(--primary)' : 'var(--border)'}`,
                                  borderRadius: 'var(--radius-sm)',
                                  padding: '4px 10px',
                                  fontSize: '0.75rem',
                                  cursor: isScheduled ? 'not-allowed' : 'pointer',
                                  opacity: isScheduled ? 0.5 : 1,
                                }}
                              >
                                {batchLogJobId === jobId ? 'Masquer Logs' : 'Logs'}
                              </button>
                              <button
                                onClick={() => handleDeleteBatchJob(jobId)}
                                disabled={deletingBatchJob[jobId]}
                                style={{
                                  backgroundColor: 'transparent',
                                  color: 'var(--error)',
                                  border: '1px solid var(--error)',
                                  borderRadius: 'var(--radius-sm)',
                                  padding: '4px 10px',
                                  fontSize: '0.75rem',
                                  cursor: deletingBatchJob[jobId] ? 'not-allowed' : 'pointer',
                                  opacity: deletingBatchJob[jobId] ? 0.5 : 1,
                                }}
                              >
                                {deletingBatchJob[jobId] ? 'Suppression...' : 'Supprimer'}
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'build' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
            {/* Existing custom images */}
            <div className="card-panel">
              <div className="panel-title" style={{ marginBottom: '16px' }}>
                <h2>Mes Images Personnalisées</h2>
                <button
                  onClick={() => setShowBuildForm(v => !v)}
                  style={{
                    backgroundColor: 'var(--primary)',
                    color: 'var(--primary-foreground)',
                    border: 'none',
                    borderRadius: 'var(--radius-md)',
                    padding: '8px 16px',
                    fontWeight: '600',
                    fontSize: '0.85rem',
                    cursor: 'pointer'
                  }}
                >
                  {showBuildForm ? '✕ Fermer' : '+ Nouvelle Recette'}
                </button>
              </div>

              {customImages.length === 0 ? (
                <div style={{ padding: '24px', textAlign: 'center', color: 'var(--text-muted)', border: '1px dashed var(--border)', borderRadius: 'var(--radius-md)', fontSize: '0.9rem' }}>
                  Aucune image personnalisée. Créez votre première recette.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {customImages.map((img) => {
                    const { id, displayName: name, status, profileName: profile } = img;
                    const statusColor = status === 'Built' || status === 'Completed' ? 'var(--success)'
                      : status === 'Failed' ? 'var(--error)'
                      : status === 'Building' ? 'var(--warning)'
                      : 'var(--text-muted)';
                    const statusLabel = status === 'Built' || status === 'Completed' ? 'Prête'
                      : status === 'Failed' ? 'Échec'
                      : status === 'Building' ? 'Construction...'
                      : 'En attente';
                    const isSelected = selectedImage?.id === id;

                    return (
                      <div
                        key={id}
                        onClick={() => openImageDetail(img)}
                        style={{
                          border: `1px solid ${isSelected ? 'var(--primary)' : 'var(--border)'}`,
                          borderRadius: 'var(--radius-md)',
                          padding: '16px',
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          backgroundColor: isSelected ? 'rgba(255,255,255,0.04)' : 'rgba(255,255,255,0.01)',
                          cursor: 'pointer',
                          transition: 'border-color 0.15s, background-color 0.15s',
                        }}
                      >
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                          <span style={{ fontWeight: '600', fontSize: '0.9rem' }}>{name}</span>
                          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                            {profile}{img.aptPackages.length + img.pipPackages.length > 0 ? ` · ${img.aptPackages.length + img.pipPackages.length} paquet(s)` : ''}
                          </span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          {(status === 'Building' || status === 'Pending') && renderSpinner()}
                          <span style={{ fontSize: '0.8rem', fontWeight: '600', color: statusColor }}>{statusLabel}</span>
                          <span style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>›</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Build form (collapsible) */}
            {showBuildForm && (
              <CustomizationForm
                key={customizationProfile}
                currentUser={currentUser}
                getToken={getToken}
                initialProfile={customizationProfile}
                onSuccess={() => {
                  setShowBuildForm(false);
                  fetchCustomImages();
                }}
              />
            )}

            {/* Image detail panel */}
            {selectedImage && (() => {
              const img = selectedImage;
              const usingSessions = sessions.filter(s => s.spec?.customImageName === img.id);
              const canDelete = usingSessions.length === 0;
              const statusColor = img.status === 'Built' || img.status === 'Completed' ? 'var(--success)'
                : img.status === 'Failed' ? 'var(--error)'
                : 'var(--warning)';

              return (
                <div className="card-panel" style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                  {/* Header */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      <h2 style={{ fontSize: '1.1rem', fontWeight: '600' }}>{img.displayName}</h2>
                      <code style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{img.id}</code>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                      <span style={{ fontSize: '0.8rem', fontWeight: '600', color: statusColor }}>
                        {imageLogStatus === 'Building' || imageLogStatus === 'Pending' ? renderSpinner() : null}
                        {imageLogStatus || img.status}
                      </span>
                      <button onClick={closeImageDetail} style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: '1.1rem' }}>✕</button>
                    </div>
                  </div>

                  {/* Configuration */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    <h3 style={{ fontSize: '0.85rem', fontWeight: '600', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', borderBottom: '1px solid var(--border)', paddingBottom: '6px' }}>Configuration</h3>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', fontSize: '0.85rem' }}>
                      <div>
                        <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '2px' }}>Profil de base</div>
                        <strong>{img.profileName}</strong>
                      </div>
                      <div>
                        <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '2px' }}>Image source</div>
                        <code style={{ fontSize: '0.75rem' }}>{img.baseImage || '—'}</code>
                      </div>
                    </div>
                    {img.aptPackages.length > 0 && (
                      <div>
                        <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '4px' }}>Paquets APT</div>
                        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                          {img.aptPackages.map(p => (
                            <span key={p} style={{ backgroundColor: 'rgba(59,130,246,0.1)', color: '#93c5fd', padding: '2px 8px', borderRadius: '100px', fontSize: '0.75rem', fontFamily: 'var(--font-mono)' }}>{p}</span>
                          ))}
                        </div>
                      </div>
                    )}
                    {img.pipPackages.length > 0 && (
                      <div>
                        <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '4px' }}>Paquets pip</div>
                        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                          {img.pipPackages.map(p => (
                            <span key={p} style={{ backgroundColor: 'rgba(16,185,129,0.1)', color: '#a7f3d0', padding: '2px 8px', borderRadius: '100px', fontSize: '0.75rem', fontFamily: 'var(--font-mono)' }}>{p}</span>
                          ))}
                        </div>
                      </div>
                    )}
                    {Object.keys(img.envVariables).length > 0 && (
                      <div>
                        <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '4px' }}>Variables d'environnement</div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                          {Object.entries(img.envVariables).map(([k, v]) => (
                            <code key={k} style={{ fontSize: '0.75rem', backgroundColor: 'var(--accent)', padding: '3px 8px', borderRadius: 'var(--radius-sm)' }}>{k}={v}</code>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Sessions using this image */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    <h3 style={{ fontSize: '0.85rem', fontWeight: '600', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', borderBottom: '1px solid var(--border)', paddingBottom: '6px' }}>
                      Sessions utilisant cette image ({usingSessions.length})
                    </h3>
                    {usingSessions.length === 0 ? (
                      <span style={{ fontSize: '0.82rem', color: 'var(--text-muted)', fontStyle: 'italic' }}>Aucune session active.</span>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                        {usingSessions.map(s => (
                          <div key={s.metadata?.name} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.82rem', padding: '8px 10px', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', backgroundColor: 'rgba(255,255,255,0.01)' }}>
                            <span style={{ fontWeight: '500' }}>{s.spec.displayName}</span>
                            <span style={{ color: 'var(--text-muted)' }}>{s.status?.status || VdiSessionStatusStopped}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Build logs */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    <h3 style={{ fontSize: '0.85rem', fontWeight: '600', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', borderBottom: '1px solid var(--border)', paddingBottom: '6px' }}>Logs de construction</h3>
                    {imageLogs.length === 0 ? (
                      <span style={{ fontSize: '0.82rem', color: 'var(--text-muted)', fontStyle: 'italic' }}>
                        {img.status === 'Pending' ? 'En attente de démarrage...' : img.status === 'Building' ? 'Connexion au flux de logs...' : 'Logs non disponibles (pod nettoyé).'}
                      </span>
                    ) : (
                      <div style={{ backgroundColor: '#0a0a0c', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '12px', maxHeight: '240px', overflowY: 'auto', fontFamily: 'var(--font-mono)', fontSize: '0.72rem', lineHeight: '1.6', display: 'flex', flexDirection: 'column', gap: '1px' }}>
                        {imageLogs.map((line, i) => (
                          <div key={i} style={{ color: line.includes('ERROR') || line.includes('error') ? '#fca5a5' : line.includes('INFO') ? '#93c5fd' : 'var(--text-muted)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{line}</div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Delete */}
                  <div style={{ borderTop: '1px solid var(--border)', paddingTop: '16px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    {deleteImageError && (
                      <span style={{ fontSize: '0.8rem', color: 'var(--error)' }}>{deleteImageError}</span>
                    )}
                    {!deleteImageError && <span />}
                    <button
                      onClick={() => handleDeleteImage(img.id)}
                      disabled={!canDelete || deletingImage}
                      title={!canDelete ? 'Supprimez d\'abord les sessions qui utilisent cette image.' : 'Supprimer cette image'}
                      style={{
                        backgroundColor: 'transparent',
                        color: canDelete ? 'var(--error)' : 'var(--text-muted)',
                        border: `1px solid ${canDelete ? 'var(--error)' : 'var(--border)'}`,
                        borderRadius: 'var(--radius-md)',
                        padding: '8px 16px',
                        fontSize: '0.82rem',
                        fontWeight: '600',
                        cursor: canDelete && !deletingImage ? 'pointer' : 'not-allowed',
                        opacity: canDelete ? 1 : 0.4,
                      }}
                    >
                      {deletingImage ? 'Suppression...' : 'Supprimer l\'image'}
                    </button>
                  </div>
                </div>
              );
            })()}
          </div>
        )}

        {activeTab === 'config' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
            <div className="card-panel">
              <h2 className="panel-title">Paramètres Globaux du Cluster</h2>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '16px', fontSize: '0.9rem' }}>
                <p style={{ color: 'var(--text-muted)' }}>
                  Visualisez la configuration globale de Kube-VDI.
                </p>
                <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '16px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  <div><strong>Domaine API :</strong> <code>api.vdi.corp.internal</code></div>
                  <div><strong>Registre local :</strong> <code>registry.local/vdi/</code></div>
                  <div><strong>NFS Server :</strong> <code>nfs-cluster-service.default.svc.cluster.local:/shares/vdi-homes</code></div>
                </div>
              </div>
            </div>

            <div className="card-panel">
              <h2 className="panel-title">Gestionnaire des Secrets (Secrets Manager)</h2>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                  Configurez vos identifiants sensibles (clés SSH Git, jetons API) de manière sécurisée. Ils seront projetés temporairement en mémoire lors du démarrage de vos machines virtuelles et tâches batch.
                </p>

                {secretError && (
                  <div style={{ padding: '10px 14px', backgroundColor: 'var(--error-bg)', border: '1px solid rgba(239, 68, 68, 0.2)', borderRadius: 'var(--radius-md)', color: '#fca5a5', fontSize: '0.8rem' }}>
                    {secretError}
                  </div>
                )}

                {secretSuccess && (
                  <div style={{ padding: '10px 14px', backgroundColor: 'var(--success-bg)', border: '1px solid rgba(16, 185, 129, 0.2)', borderRadius: 'var(--radius-md)', color: '#a7f3d0', fontSize: '0.8rem' }}>
                    {secretSuccess}
                  </div>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: '24px' }}>
                  {/* Form to add secret */}
                  <form onSubmit={handleSubmitSecret} style={{ display: 'flex', flexDirection: 'column', gap: '12px', borderRight: '1px solid var(--border)', paddingRight: '24px' }}>
                    <h3 style={{ fontSize: '0.95rem', fontWeight: '600' }}>Ajouter un Secret</h3>
                    
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                      <label style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Nom du Secret (Clé DNS)</label>
                      <input 
                        type="text" 
                        value={secretName} 
                        onChange={(e) => setSecretName(e.target.value.toLowerCase())}
                        placeholder="Ex: git-ssh-key"
                        disabled={submittingSecret}
                        style={{
                          backgroundColor: '#121214',
                          border: '1px solid var(--border)',
                          borderRadius: 'var(--radius-md)',
                          padding: '8px 12px',
                          color: 'var(--text)',
                          fontSize: '0.85rem'
                        }}
                      />
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                      <label style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Type de Secret</label>
                      <select 
                        value={secretType} 
                        onChange={(e) => setSecretType(e.target.value as 'ssh' | 'env')}
                        disabled={submittingSecret}
                        style={{
                          backgroundColor: '#121214',
                          border: '1px solid var(--border)',
                          borderRadius: 'var(--radius-md)',
                          padding: '8px 12px',
                          color: 'var(--text)',
                          fontSize: '0.85rem'
                        }}
                      >
                        <option value="ssh">Clé SSH (Clé privée)</option>
                        <option value="env">Variable d'environnement</option>
                      </select>
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                      <label style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Valeur / Contenu du Secret</label>
                      <textarea 
                        value={secretValue} 
                        onChange={(e) => setSecretValue(e.target.value)}
                        placeholder="Collez la clé SSH ou la valeur sensible ici..."
                        disabled={submittingSecret}
                        rows={4}
                        style={{
                          backgroundColor: '#121214',
                          border: '1px solid var(--border)',
                          borderRadius: 'var(--radius-md)',
                          padding: '8px 12px',
                          color: 'var(--text)',
                          fontSize: '0.85rem',
                          fontFamily: 'var(--font-mono)',
                          resize: 'vertical'
                        }}
                      />
                    </div>

                    <button 
                      type="submit" 
                      className="btn-primary" 
                      disabled={submittingSecret}
                      style={{ marginTop: '8px' }}
                    >
                      {submittingSecret ? (
                        <>
                          {renderSpinner()}
                          Enregistrement...
                        </>
                      ) : 'Enregistrer le secret'}
                    </button>
                  </form>

                  {/* List of active secrets */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    <h3 style={{ fontSize: '0.95rem', fontWeight: '600' }}>Secrets Actifs</h3>
                    {loadingSecrets ? (
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem', padding: '16px 0' }}>
                        Chargement des secrets...
                      </div>
                    ) : secrets.length === 0 ? (
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem', padding: '16px 0', fontStyle: 'italic' }}>
                        Aucun secret configuré pour le moment.
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', maxHeight: '340px', overflowY: 'auto' }}>
                        {secrets.map((sec) => (
                          <div 
                            key={sec.name}
                            style={{
                              border: '1px solid var(--border)',
                              borderRadius: 'var(--radius-md)',
                              padding: '12px',
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              backgroundColor: 'rgba(255,255,255,0.01)'
                            }}
                          >
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '2px' }}>
                              <div style={{ fontWeight: '500', fontSize: '0.85rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
                                <code>{sec.name}</code>
                                <span style={{
                                  fontSize: '0.65rem',
                                  padding: '2px 6px',
                                  borderRadius: '100px',
                                  backgroundColor: sec.type === 'ssh' ? 'rgba(59, 130, 246, 0.1)' : 'rgba(16, 185, 129, 0.1)',
                                  color: sec.type === 'ssh' ? '#93c5fd' : '#a7f3d0',
                                  fontWeight: '600'
                                }}>
                                  {sec.type === 'ssh' ? 'SSH' : 'ENV'}
                                </span>
                              </div>
                              <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                                Créé le : {new Date(sec.createdAt).toLocaleDateString('fr-FR', {
                                  hour: '2-digit',
                                  minute: '2-digit'
                                })}
                              </span>
                            </div>
                            <button 
                              className="btn-danger"
                              disabled={deletingSecret[sec.name]}
                              onClick={() => handleDeleteSecret(sec.name)}
                              style={{ padding: '4px 8px', fontSize: '0.75rem' }}
                            >
                              {deletingSecret[sec.name] ? '...' : 'Supprimer'}
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>

            <div className="card-panel">
              <h2 className="panel-title">Accès Git</h2>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                  Le jeton est délivré directement à votre VM, n'est jamais affiché ici ni écrit sur votre espace NFS, et expire au bout de 15 minutes.
                </p>

                {gitAccessError && (
                  <div style={{ padding: '10px 14px', backgroundColor: 'var(--error-bg)', border: '1px solid rgba(239, 68, 68, 0.2)', borderRadius: 'var(--radius-md)', color: '#fca5a5', fontSize: '0.8rem' }}>
                    {gitAccessError}
                  </div>
                )}

                {(() => {
                  const runningSessions = sessions.filter(s => s.status?.status === VdiSessionStatusRunning);
                  if (runningSessions.length === 0) {
                    return (
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem', fontStyle: 'italic' }}>
                        Démarrez une session VDI pour activer l'accès Git temporaire.
                      </div>
                    );
                  }

                  const status = gitAccess[selectedGitSessionId];
                  const isActive = status?.status === 'ACTIVE';
                  const remainingSeconds = isActive && status?.expiresAt
                    ? Math.max(0, Math.round((new Date(status.expiresAt).getTime() - gitTickNow) / 1000))
                    : 0;
                  const remainingMinutes = Math.floor(remainingSeconds / 60);
                  const remainingSecondsPart = remainingSeconds % 60;

                  return (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                      <div style={{ display: 'flex', gap: '12px', alignItems: 'center', flexWrap: 'wrap' }}>
                        <select
                          value={selectedGitSessionId}
                          onChange={(e) => setSelectedGitSessionId(e.target.value)}
                          disabled={gitAccessBusy}
                          style={{
                            backgroundColor: '#121214',
                            border: '1px solid var(--border)',
                            borderRadius: 'var(--radius-md)',
                            padding: '8px 12px',
                            color: 'var(--text)',
                            fontSize: '0.85rem'
                          }}
                        >
                          {runningSessions.map(s => (
                            <option key={s.metadata?.name} value={s.metadata?.name}>
                              {s.spec.displayName || s.metadata?.name}
                            </option>
                          ))}
                        </select>

                        <button
                          type="button"
                          className="btn-primary"
                          disabled={gitAccessBusy || !selectedGitSessionId}
                          onClick={handleActivateGitAccess}
                          style={{ padding: '8px 14px', fontSize: '0.8rem' }}
                        >
                          {gitAccessBusy ? '...' : (isActive ? 'Régénérer (15 min)' : 'Activer (15 min)')}
                        </button>

                        <button
                          type="button"
                          className="btn-danger"
                          disabled={gitAccessBusy || !isActive}
                          onClick={handleRevokeGitAccess}
                          style={{ padding: '8px 14px', fontSize: '0.8rem' }}
                        >
                          Révoquer
                        </button>
                      </div>

                      <div style={{ fontSize: '0.8rem', color: isActive ? '#a7f3d0' : 'var(--text-muted)' }}>
                        {isActive
                          ? `Actif — expire dans ${remainingMinutes}m ${remainingSecondsPart.toString().padStart(2, '0')}s${status?.deliveredToGuest ? '' : ' (en attente de livraison à la VM)'}`
                          : 'Aucun accès Git actif pour cette session.'}
                      </div>
                    </div>
                  );
                })()}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'files' && (
          <div style={{ padding: '24px' }}>
            <h2 style={{ fontSize: '1.1rem', marginBottom: '16px' }}>Explorateur de fichiers</h2>
            <FileExplorer getToken={getToken} userId={currentUser} />
          </div>
        )}
      </main>

      {showTierSheet && selectedSession && (
        <div className="sheet-backdrop" onClick={() => setShowTierSheet(false)}>
          <div className="sheet-content" onClick={(e) => e.stopPropagation()}>
            <div className="sheet-header">
              <h3 className="sheet-title">Personnaliser les ressources</h3>
              <button className="close-btn" onClick={() => setShowTierSheet(false)}>✕</button>
            </div>
            
            <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
              Configurez la catégorie de ressources pour la session <strong style={{ color: 'var(--text)' }}>{selectedSession.spec.displayName}</strong>.
            </div>

            <div className="tier-list">
              {sizeProfiles.length === 0 && (
                <div style={{ fontSize: '0.85rem', color: sizeProfilesError ? 'var(--error)' : 'var(--text-muted)' }}>
                  {sizeProfilesError || 'Chargement des tailles...'}
                </div>
              )}
              {sizeProfiles.map(profile => (
                <button
                  key={profile.name}
                  className={`tier-card ${selectedTier.toLowerCase() === profile.name ? 'selected' : ''}`}
                  onClick={() => setSelectedTier(profile.name)}
                >
                  <div className="tier-title">
                    <span>{profile.displayName} Tier</span>
                    {selectedTier.toLowerCase() === profile.name && <span>✓</span>}
                  </div>
                  <div className="tier-desc">{profile.description || 'Catégorie de ressources.'}</div>
                  <div className="tier-specs">{profile.cpu} vCPU / {profile.ram} RAM{profile.gpu ? ` / ${profile.gpu} GPU` : ''}</div>
                </button>
              ))}
            </div>

            <div style={{ marginTop: 'auto', display: 'flex', gap: '10px' }}>
              <button 
                className="btn-primary" 
                style={{ flex: 1 }}
                disabled={savingTier || sizeProfiles.length === 0}
                onClick={async () => {
                  const currentStatus = selectedSession.status?.status || VdiSessionStatusStopped;
                  if (currentStatus === VdiSessionStatusRunning) {
                    setShowRestartModal(true);
                  } else {
                    await handleSaveTier(selectedSession.metadata?.name || '', selectedTier, false);
                  }
                }}
              >
                {savingTier ? 'Enregistrement...' : 'Enregistrer'}
              </button>
              <button 
                className="btn-secondary" 
                onClick={() => setShowTierSheet(false)}
                disabled={savingTier}
              >
                Annuler
              </button>
            </div>
          </div>
        </div>
      )}

      {showNewSessionModal && (
        <div
          style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0,0,0,0.7)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000 }}
          onClick={() => { if (!creatingSession) setShowNewSessionModal(false); }}
        >
          <div
            style={{ backgroundColor: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)', padding: '28px', width: '440px', maxWidth: '90vw', display: 'flex', flexDirection: 'column', gap: '20px' }}
            onClick={e => e.stopPropagation()}
          >
            <h2 style={{ fontSize: '1.1rem', fontWeight: '600' }}>Nouvelle Session VDI</h2>

            {newSessionError && (
              <div style={{ backgroundColor: 'rgba(239,68,68,0.1)', border: '1px solid var(--error)', color: 'var(--error)', padding: '10px 14px', borderRadius: 'var(--radius-md)', fontSize: '0.83rem' }}>
                {newSessionError}
              </div>
            )}

            <form onSubmit={handleCreateSession} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Nom de la session</label>
                <input
                  type="text"
                  value={newSessionName}
                  onChange={e => setNewSessionName(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ''))}
                  placeholder="ma-session-dev"
                  disabled={creatingSession}
                  required
                  style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none' }}
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Profil VDI</label>
                <select
                  value={newSessionProfile}
                  onChange={e => setNewSessionProfile(e.target.value)}
                  disabled={creatingSession || profiles.length === 0}
                  style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none' }}
                >
                  {profiles.length === 0
                    ? <option value="">Chargement des profils...</option>
                    : profiles.map(p => <option key={p.name} value={p.name}>{p.displayName || p.name}</option>)
                  }
                </select>
              </div>

              {customImages.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Image personnalisée (optionnel)</label>
                  <select
                    value={newSessionCustomImage}
                    onChange={e => setNewSessionCustomImage(e.target.value)}
                    disabled={creatingSession}
                    style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none' }}
                  >
                    <option value="">— Profil de base —</option>
                    {customImages.map(img => {
                      const statusLabel = img.status === 'Built' || img.status === 'Completed' ? '' : img.status === 'Building' ? ' (construction...)' : ' (en attente)';
                      return <option key={img.id} value={img.id}>{img.displayName}{statusLabel}</option>;
                    })}
                  </select>
                </div>
              )}

              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Niveau de ressources</label>
                <select
                  value={newSessionTier}
                  onChange={e => setNewSessionTier(e.target.value)}
                  disabled={creatingSession || sizeProfiles.length === 0}
                  style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none' }}
                >
                  {sizeProfiles.length === 0
                    ? <option value="">{sizeProfilesError ? 'Tailles indisponibles' : 'Chargement des tailles...'}</option>
                    : sizeProfiles.map(profile => (
                      <option key={profile.name} value={profile.name}>
                        {profile.displayName} — {profile.cpu} vCPU / {profile.ram} RAM{profile.gpu ? ` + ${profile.gpu} GPU` : ''}
                      </option>
                    ))
                  }
                </select>
                {sizeProfilesError && (
                  <span style={{ fontSize: '0.75rem', color: 'var(--error)' }}>
                    {sizeProfilesError} Réessayez ou contactez un opérateur.
                  </span>
                )}
              </div>

              <div style={{ display: 'flex', gap: '12px', justifyContent: 'flex-end', marginTop: '4px' }}>
                <button
                  type="button"
                  onClick={() => setShowNewSessionModal(false)}
                  disabled={creatingSession}
                  style={{ background: 'none', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 16px', color: 'var(--text-muted)', cursor: 'pointer', fontSize: '0.85rem' }}
                >
                  Annuler
                </button>
                <button
                  type="submit"
                  disabled={creatingSession || !newSessionProfile || !newSessionName || sizeProfiles.length === 0}
                  style={{ backgroundColor: 'var(--primary)', color: 'var(--primary-foreground)', border: 'none', borderRadius: 'var(--radius-md)', padding: '8px 16px', fontWeight: '600', fontSize: '0.85rem', cursor: 'pointer', opacity: (creatingSession || !newSessionProfile || !newSessionName || sizeProfiles.length === 0) ? 0.6 : 1 }}
                >
                  {creatingSession ? 'Création...' : 'Créer la session'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showBatchModal && (
        <div
          style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0,0,0,0.7)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000 }}
          onClick={() => { if (!creatingBatch) setShowBatchModal(false); }}
        >
          <div
            style={{ backgroundColor: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)', padding: '28px', width: '480px', maxWidth: '90vw', display: 'flex', flexDirection: 'column', gap: '20px' }}
            onClick={e => e.stopPropagation()}
          >
            <h2 style={{ fontSize: '1.1rem', fontWeight: '600' }}>Nouveau Calcul Batch</h2>

            {batchError && (
              <div style={{ backgroundColor: 'rgba(239,68,68,0.1)', border: '1px solid var(--error)', color: 'var(--error)', padding: '10px 14px', borderRadius: 'var(--radius-md)', fontSize: '0.83rem' }}>
                {batchError}
              </div>
            )}

            <form onSubmit={handleCreateBatchJob} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div style={{ display: 'flex', gap: '12px' }}>
                <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Identifiant (DNS)</label>
                  <input
                    type="text"
                    value={batchJobName}
                    onChange={e => setBatchJobName(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ''))}
                    placeholder="train-resnet-v1"
                    disabled={creatingBatch}
                    required
                    style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none' }}
                  />
                </div>
                <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Nom d'affichage</label>
                  <input
                    type="text"
                    value={batchDisplayName}
                    onChange={e => setBatchDisplayName(e.target.value)}
                    placeholder="Entraînement ResNet v1"
                    disabled={creatingBatch}
                    style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none' }}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Commande d'exécution</label>
                <input
                  type="text"
                  value={batchCommand}
                  onChange={e => setBatchCommand(e.target.value)}
                  placeholder="python train.py --epochs 100"
                  disabled={creatingBatch}
                  required
                  style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none', fontFamily: 'var(--font-mono)' }}
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Image cible (optionnel)</label>
                <select
                  value={batchCustomImage}
                  onChange={e => setBatchCustomImage(e.target.value)}
                  disabled={creatingBatch}
                  style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none' }}
                >
                  <option value="">— Profil de base —</option>
                  {customImages.filter(img => img.status === 'Built' || img.status === 'Completed').map(img => (
                    <option key={img.id} value={img.id}>{img.displayName}</option>
                  ))}
                </select>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Ressources</label>
                <div style={{ display: 'flex', gap: '8px' }}>
                  {sizeProfiles.length === 0 && (
                    <div style={{ fontSize: '0.78rem', color: sizeProfilesError ? 'var(--error)' : 'var(--text-muted)' }}>
                      {sizeProfilesError || 'Chargement des tailles...'}
                    </div>
                  )}
                  {sizeProfiles.map(profile => (
                    <button
                      key={profile.name}
                      type="button"
                      onClick={() => setBatchResourcePreset(profile.name)}
                      style={{
                        flex: 1,
                        padding: '8px',
                        border: `1px solid ${batchResourcePreset === profile.name ? 'var(--primary)' : 'var(--border)'}`,
                        borderRadius: 'var(--radius-md)',
                        backgroundColor: batchResourcePreset === profile.name ? 'rgba(255,255,255,0.05)' : 'transparent',
                        color: batchResourcePreset === profile.name ? 'var(--text)' : 'var(--text-muted)',
                        cursor: 'pointer',
                        fontSize: '0.78rem',
                        textAlign: 'center',
                      }}
                    >
                      <div style={{ fontWeight: '600', textTransform: 'capitalize' }}>{profile.displayName}</div>
                      <div style={{ fontSize: '0.68rem', marginTop: '2px' }}>
                        {profile.cpu} vCPU / {profile.ram}{profile.gpu ? ` + ${profile.gpu} GPU` : ''}
                      </div>
                    </button>
                  ))}
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Planifier pour plus tard (optionnel)</label>
                <input
                  type="datetime-local"
                  value={batchScheduledAt}
                  min={batchScheduledAtMin}
                  onChange={e => setBatchScheduledAt(e.target.value)}
                  disabled={creatingBatch}
                  style={{ backgroundColor: '#121214', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text)', fontSize: '0.85rem', outline: 'none' }}
                />
                <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>Laisser vide pour exécution immédiate</span>
              </div>

              <div style={{ display: 'flex', gap: '12px', justifyContent: 'flex-end', marginTop: '4px' }}>
                <button
                  type="button"
                  onClick={() => {
                    setShowBatchModal(false);
                    setBatchJobName('');
                    setBatchDisplayName('');
                    setBatchCommand('');
                    setBatchCustomImage('');
                    setBatchScheduledAt('');
                    // Reset to a tier this cluster actually exposes, not a
                    // hard-coded 'standard' the size profiles may not define.
                    setBatchResourcePreset(sizeProfiles[0]?.name ?? '');
                    setBatchError(null);
                  }}
                  disabled={creatingBatch}
                  style={{ background: 'none', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 16px', color: 'var(--text-muted)', cursor: 'pointer', fontSize: '0.85rem' }}
                >
                  Annuler
                </button>
                <button
                  type="submit"
                  disabled={creatingBatch || !batchJobName || !batchCommand}
                  style={{ backgroundColor: 'var(--primary)', color: 'var(--primary-foreground)', border: 'none', borderRadius: 'var(--radius-md)', padding: '8px 16px', fontWeight: '600', fontSize: '0.85rem', cursor: 'pointer', opacity: (creatingBatch || !batchJobName || !batchCommand) ? 0.6 : 1 }}
                >
                  {creatingBatch ? 'Soumission...' : 'Soumettre le job'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {stopConfirmSession && (
        <div className="modal-backdrop">
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">Des tâches batch sont en cours</div>
            <div className="modal-body">
              {`Votre session VDI sera arrêtée, mais vos ${stopConfirmBatchCount} tâche${stopConfirmBatchCount > 1 ? 's' : ''} batch en cours continueront à s'exécuter et écriront leurs résultats dans votre répertoire /home.`}
            </div>
            <div className="modal-actions">
              <button
                className="btn-danger"
                onClick={() => {
                  const sessionName = stopConfirmSession;
                  setStopConfirmSession(null);
                  handleSessionAction(sessionName, 'stop');
                }}
              >
                Confirmer l'arrêt
              </button>
              <button
                className="btn-secondary"
                onClick={() => setStopConfirmSession(null)}
              >
                Annuler
              </button>
            </div>
          </div>
        </div>
      )}

      {showRestartModal && selectedSession && (
        <div className="modal-backdrop" onClick={() => setShowRestartModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">Confirmation de redémarrage</div>
            <div className="modal-body">
              La VM doit être redémarrée pour appliquer ce changement. Redémarrer maintenant ?
            </div>
            <div className="modal-actions">
              <button 
                className="btn-danger"
                disabled={savingTier}
                onClick={async () => {
                  await handleSaveTier(selectedSession.metadata?.name || '', selectedTier, true);
                }}
              >
                {savingTier ? 'Enregistrement...' : 'Oui, redémarrer'}
              </button>
              <button 
                className="btn-secondary"
                onClick={() => setShowRestartModal(false)}
                disabled={savingTier}
              >
                Non
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
