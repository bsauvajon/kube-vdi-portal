import React, { useCallback, useEffect, useState } from 'react';
import { TransferLedger } from './TransferLedger';

interface FileEntry {
  name: string;
  isDir: boolean;
  sizeBytes: number;
  modifiedAt: string;
}

interface ApiErrorBody {
  error?: { code?: string; message?: string };
}

const readErrorMessage = async (res: Response, fallback: string): Promise<string> => {
  try {
    const body: ApiErrorBody = await res.json();
    return body.error?.message ?? fallback;
  } catch {
    return fallback;
  }
};

interface FileExplorerProps {
  getToken: () => string;
  userId: string;
}

const formatSize = (bytes: number, isDir: boolean): string => {
  if (isDir) return '—';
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

const formatDate = (iso: string): string => {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('fr-FR');
};

export const FileExplorer: React.FC<FileExplorerProps> = ({ getToken, userId }) => {
  const [path, setPath] = useState<string>('');
  const [entries, setEntries] = useState<FileEntry[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [scanning, setScanning] = useState<boolean>(false);
  const [isDragOver, setIsDragOver] = useState<boolean>(false);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/v1/files?path=${encodeURIComponent(path)}`, {
        headers: { Authorization: `Bearer ${getToken()}`, 'X-User-Id': userId },
        signal,
      });
      if (!res.ok) {
        throw new Error(`Échec du chargement (${res.status})`);
      }
      const data: FileEntry[] = await res.json();
      setEntries(data);
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        return;
      }
      setError(err instanceof Error ? err.message : 'Erreur inconnue.');
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
      }
    }
  }, [path, getToken, userId]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => {
      controller.abort();
    };
  }, [load]);


  const openDir = (name: string) => {
    setPath((prev) => (prev ? `${prev}/${name}` : name));
  };

  const goUp = () => {
    setPath((prev) => {
      const parts = prev.split('/').filter(Boolean);
      parts.pop();
      return parts.join('/');
    });
  };

  const uploadFile = async (file: File) => {
    if (scanning) return;
    setScanning(true);
    setError(null);
    setNotice(null);
    try {
      const destination = path ? `${path}/${file.name}` : file.name;
      const res = await fetch(`/api/v1/files/upload?path=${encodeURIComponent(destination)}`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${getToken()}`,
          'X-User-Id': userId,
          'Content-Type': 'application/octet-stream',
        },
        body: file,
      });
      if (res.status === 202) {
        setNotice(`« ${file.name} » est en attente de validation par un opérateur avant transfert.`);
        return;
      }
      if (!res.ok) {
        setError(await readErrorMessage(res, `Échec du téléversement (${res.status})`));
        return;
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur inconnue.');
    } finally {
      setScanning(false);
    }
  };

  const handleDrop: React.DragEventHandler<HTMLDivElement> = (e) => {
    e.preventDefault();
    setIsDragOver(false);
    if (scanning) return;
    if (e.dataTransfer.files.length > 1) {
      setError("Le dépôt de fichiers multiples n'est pas pris en charge. Seul le premier fichier sera téléversé.");
    }
    const file = e.dataTransfer.files[0];
    if (!file) return;
    void uploadFile(file);
  };

  const downloadFile = async (entry: FileEntry) => {
    if (scanning) return;
    setScanning(true);
    setError(null);
    setNotice(null);
    try {
      const target = path ? `${path}/${entry.name}` : entry.name;
      const transferId = (typeof crypto?.randomUUID === 'function')
        ? crypto.randomUUID()
        : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
            const r = (Math.random() * 16) | 0;
            const v = c === 'x' ? r : (r & 0x3) | 0x8;
            return v.toString(16);
          });
      const res = await fetch(
        `/api/v1/transfers/${transferId}/download-token?path=${encodeURIComponent(target)}`,
        {
          method: 'POST',
          headers: { Authorization: `Bearer ${getToken()}`, 'X-User-Id': userId },
        },
      );
      if (res.status === 202) {
        setNotice(`« ${entry.name} » est en attente de validation par un opérateur avant transfert.`);
        return;
      }
      if (!res.ok) {
        setError(await readErrorMessage(res, `Échec du téléchargement (${res.status})`));
        return;
      }
      // The actual bytes are never buffered here: a plain browser navigation
      // to the token URL lets the browser stream the download straight to
      // disk instead of holding the whole file in a JS Blob.
      const { data }: { data: { token: string } } = await res.json();
      const a = document.createElement('a');
      a.href = `/api/v1/transfers/${transferId}/download?token=${encodeURIComponent(data.token)}`;
      a.download = entry.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur inconnue.');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div
      style={{ display: 'flex', flexDirection: 'column', gap: '12px', width: '100%' }}
      onDragOver={(e) => {
        e.preventDefault();
        if (!scanning) setIsDragOver(true);
      }}
      onDragLeave={() => setIsDragOver(false)}
      onDrop={handleDrop}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
        <button
          onClick={goUp}
          disabled={!path}
          style={{
            padding: '4px 10px',
            borderRadius: '6px',
            border: '1px solid var(--border-color, #333)',
            background: 'transparent',
            color: 'inherit',
            cursor: path ? 'pointer' : 'not-allowed',
          }}
        >
          ↑ Parent
        </button>
        <span>/home/{path}</span>
      </div>

      <div
        style={{
          border: `1px dashed ${isDragOver ? 'var(--accent, #6366f1)' : 'var(--border-color, #333)'}`,
          borderRadius: '8px',
          padding: '16px',
          textAlign: 'center',
          fontSize: '0.8rem',
          color: 'var(--text-muted)',
          opacity: scanning ? 0.6 : 1,
        }}
      >
        Glissez-déposez un fichier ici pour le téléverser (analyse antivirus automatique)
      </div>

      {scanning && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '8px 12px',
            borderRadius: '6px',
            background: 'var(--surface-muted, #1e293b)',
            fontSize: '0.85rem',
          }}
        >
          <svg
            style={{ animation: 'spin 1s linear infinite', width: '14px', height: '14px' }}
            viewBox="0 0 24 24"
            fill="none"
          >
            <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" opacity="0.25" />
            <path d="M12 2a10 10 0 0 1 10 10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
          </svg>
          <span>1 fichier en cours d&apos;analyse</span>
        </div>
      )}

      {loading && (
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '24px', justifyContent: 'center' }}>
          <svg
            style={{ animation: 'spin 1s linear infinite', width: '18px', height: '18px' }}
            viewBox="0 0 24 24"
            fill="none"
          >
            <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" opacity="0.25" />
            <path d="M12 2a10 10 0 0 1 10 10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
          </svg>
          <span style={{ color: 'var(--text-muted)' }}>Chargement du répertoire…</span>
        </div>
      )}

      {!loading && error && (
        <div style={{ color: 'var(--danger, #ef4444)', fontSize: '0.85rem' }}>{error}</div>
      )}

      {!loading && notice && (
        <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>{notice}</div>
      )}

      {!loading && !error && entries.length === 0 && (
        <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem', padding: '12px' }}>Ce répertoire est vide.</div>
      )}

      {!loading && !error && entries.length > 0 && (
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
          <thead>
            <tr style={{ textAlign: 'left', color: 'var(--text-muted)', borderBottom: '1px solid var(--border-color, #333)' }}>
              <th style={{ padding: '6px 8px' }}>Nom</th>
              <th style={{ padding: '6px 8px' }}>Taille</th>
              <th style={{ padding: '6px 8px' }}>Modifié le</th>
              <th style={{ padding: '6px 8px' }} />
            </tr>
          </thead>
          <tbody>
            {entries.map((entry) => (
              <tr
                key={entry.name}
                onClick={() => !scanning && entry.isDir && openDir(entry.name)}
                style={{
                  cursor: entry.isDir && !scanning ? 'pointer' : 'default',
                  borderBottom: '1px solid var(--border-color, #222)',
                  opacity: scanning ? 0.6 : 1,
                }}
              >
                <td style={{ padding: '6px 8px' }}>
                  {entry.isDir ? '📁' : '📄'} {entry.name}
                </td>
                <td style={{ padding: '6px 8px' }}>{formatSize(entry.sizeBytes, entry.isDir)}</td>
                <td style={{ padding: '6px 8px' }}>{formatDate(entry.modifiedAt)}</td>
                <td style={{ padding: '6px 8px' }}>
                  {!entry.isDir && (
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        void downloadFile(entry);
                      }}
                      disabled={scanning}
                      style={{
                        padding: '2px 8px',
                        borderRadius: '6px',
                        border: '1px solid var(--border-color, #333)',
                        background: 'transparent',
                        color: 'inherit',
                        cursor: scanning ? 'not-allowed' : 'pointer',
                        fontSize: '0.8rem',
                      }}
                    >
                      Télécharger
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <TransferLedger getToken={getToken} userId={userId} />
    </div>
  );
};
