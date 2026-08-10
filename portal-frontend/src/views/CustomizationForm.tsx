import { useState, useEffect, useRef } from 'react';
import type { VdiSnippet } from '../types/shared';
import SnippetGrid from '../components/vdi/SnippetGrid';

interface CustomizationFormProps {
  currentUser: string;
  initialProfile?: string;
  onSuccess?: () => void;
  getToken?: () => string;
}

interface EnvVar {
  id: string;
  key: string;
  value: string;
}

const sensitiveRegex = /PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL/i;

export default function CustomizationForm({ currentUser, initialProfile, onSuccess, getToken }: CustomizationFormProps) {
  const [profileName, setProfileName] = useState(initialProfile || '');
  const [displayName, setDisplayName] = useState('');
  const [profiles, setProfiles] = useState<Array<{ name: string; displayName: string }>>([]);
  const [snippets, setSnippets] = useState<VdiSnippet[]>([]);
  const [selectedSnippets, setSelectedSnippets] = useState<string[]>([]); // list of script values
  const [envVars, setEnvVars] = useState<EnvVar[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [envError, setEnvError] = useState<string | null>(null);

  const isMountedRef = useRef(true);
  const timeoutRef = useRef<number | null>(null);

  useEffect(() => {
    isMountedRef.current = true;

    const fetchData = async () => {
      try {
        const [profilesRes, snippetsRes] = await Promise.all([
          fetch('/api/v1/vdi-profiles', { headers: { 'Authorization': `Bearer ${getToken ? getToken() : `mock-token-${currentUser}`}`, 'X-User-Id': currentUser } }),
          fetch('/api/v1/approved-snippets', { headers: { 'Authorization': `Bearer ${getToken ? getToken() : `mock-token-${currentUser}`}`, 'X-User-Id': currentUser } })
        ]);

        if (isMountedRef.current && profilesRes.ok) {
          const res = await profilesRes.json();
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
              setProfileName(prev => prev || parsed[0].name);
            }
          }
        }

        if (isMountedRef.current && snippetsRes.ok) {
          const res = await snippetsRes.json();
          if (res && Array.isArray(res.data)) {
            setSnippets(res.data);
          }
        }
      } catch (err) {
        console.error(err);
        if (isMountedRef.current) {
          setErrorMsg('Impossible de charger les données de personnalisation.');
        }
      } finally {
        if (isMountedRef.current) {
          setLoading(false);
        }
      }
    };

    fetchData();
    return () => {
      isMountedRef.current = false;
      if (timeoutRef.current) {
        clearTimeout(timeoutRef.current);
      }
    };
  }, [currentUser, getToken]);

  const handleToggleSnippet = (_name: string, scriptValue: string) => {
    setSelectedSnippets((prev) => {
      if (prev.includes(scriptValue)) {
        return prev.filter((s) => s !== scriptValue);
      } else {
        return [...prev, scriptValue];
      }
    });
  };

  const handleAddEnvVar = () => {
    setEnvVars((prev) => [
      ...prev,
      { id: Math.random().toString(36).substring(2, 9), key: '', value: '' }
    ]);
  };

  const handleRemoveEnvVar = (id: string) => {
    setEnvVars((prev) => prev.filter((item) => item.id !== id));
    setEnvError(null);
  };

  const handleEnvVarChange = (id: string, field: 'key' | 'value', val: string) => {
    setEnvError(null);
    if (field === 'key') {
      const normalizedKey = val.toUpperCase().replace(/[^A-Z0-9_]/g, '');
      if (sensitiveRegex.test(normalizedKey)) {
        setEnvError(`Le mot-clé de la clé '${normalizedKey}' est considéré comme sensible. Veuillez utiliser le Secrets Manager.`);
      }
      val = normalizedKey;
    }
    setEnvVars((prev) =>
      prev.map((item) => (item.id === id ? { ...item, [field]: val } : item))
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);

    // Filter envVars and validate keys again
    const envVariables: Record<string, string> = {};
    for (const item of envVars) {
      if (!item.key) continue;
      if (sensitiveRegex.test(item.key)) {
        setErrorMsg(`La variable d'environnement '${item.key}' contient un mot-clé sensible. Les secrets doivent être configurés via la page de Configuration.`);
        return;
      }
      envVariables[item.key] = item.value;
    }

    // Split selected snippets into apt and pip lists
    const aptPackages = snippets
      .filter((s) => s.spec?.type === 'apt' && selectedSnippets.includes(s.spec?.script ?? ''))
      .map((s) => s.spec?.script ?? '');

    const pipPackages = snippets
      .filter((s) => s.spec?.type === 'pip' && selectedSnippets.includes(s.spec?.script ?? ''))
      .map((s) => s.spec?.script ?? '');

    setSubmitting(true);

    try {
      const response = await fetch('/api/v1/custom-images', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getToken ? getToken() : `mock-token-${currentUser}`}`,
          'X-User-Id': currentUser
        },
        body: JSON.stringify({
          displayName,
          profileName,
          aptPackages,
          pipPackages,
          envVariables,
          immediate: true
        })
      });

      const res = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(res.error?.message || 'Erreur lors de la sauvegarde de la recette.');
      }

      setSuccessMsg(`Recette "${displayName || res.data?.id}" enregistrée. La construction va démarrer.`);
      if (onSuccess) {
        timeoutRef.current = window.setTimeout(onSuccess, 1500);
      }
    } catch (err) {
      const error = err as Error;
      console.error(error);
      setErrorMsg(error.message || 'Impossible de sauvegarder la recette.');
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) {
    return (
      <div style={{ color: 'var(--text-muted)', fontSize: '0.9rem', padding: '24px', textAlign: 'center' }}>
        Chargement de l'environnement de personnalisation...
      </div>
    );
  }

  return (
    <div className="card-panel" style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div>
        <h2 style={{ fontSize: '1.25rem', fontWeight: '600', marginBottom: '4px' }}>Créer une Recette de Personnalisation</h2>
        <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
          Configurez votre environnement de travail en choisissant des paquets administratifs approuvés et des variables d'environnement.
        </p>
      </div>

      {successMsg && (
        <div style={{
          backgroundColor: 'var(--success-bg)',
          border: '1px solid rgba(16, 185, 129, 0.2)',
          color: '#a7f3d0',
          padding: '12px 16px',
          borderRadius: 'var(--radius-md)',
          fontSize: '0.85rem'
        }}>
          {successMsg}
        </div>
      )}

      {errorMsg && (
        <div style={{
          backgroundColor: 'var(--error-bg)',
          border: '1px solid rgba(239, 68, 68, 0.2)',
          color: '#fca5a5',
          padding: '12px 16px',
          borderRadius: 'var(--radius-md)',
          fontSize: '0.85rem'
        }}>
          {errorMsg}
        </div>
      )}

      <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
        {/* Core Profile Configurations */}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '20px' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Nom de la recette <span style={{ color: 'var(--error)' }}>*</span></label>
            <input
              type="text"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Ex : Python Data Science + PyTorch"
              disabled={submitting}
              required
              style={{
                backgroundColor: '#121214',
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius-md)',
                padding: '8px 12px',
                color: 'var(--text)',
                fontSize: '0.85rem',
                outline: 'none'
              }}
            />
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            <label style={{ fontSize: '0.75rem', fontWeight: '600', color: 'var(--text-muted)' }}>Profil VDI de Base</label>
            <select
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
              disabled={submitting || profiles.length === 0}
              style={{
                backgroundColor: '#121214',
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius-md)',
                padding: '8px 12px',
                color: 'var(--text)',
                fontSize: '0.85rem',
                outline: 'none'
              }}
            >
              {profiles.length === 0
                ? <option value="">Chargement des profils...</option>
                : profiles.map(p => <option key={p.name} value={p.name}>{p.displayName || p.name}</option>)
              }
            </select>
          </div>
        </div>

        {/* Snippet Toggle Grid */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <h3 style={{ fontSize: '0.9rem', fontWeight: '600', borderBottom: '1px solid var(--border)', paddingBottom: '8px' }}>
            Bibliothèques & Outils Approuvés (Whitelist)
          </h3>
          <SnippetGrid
            snippets={snippets}
            selectedSnippets={selectedSnippets}
            onToggle={handleToggleSnippet}
          />
        </div>

        {/* Env Variables Section */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--border)', paddingBottom: '8px' }}>
            <h3 style={{ fontSize: '0.9rem', fontWeight: '600' }}>Variables d'Environnement Non-Sensibles</h3>
            <button
              type="button"
              onClick={handleAddEnvVar}
              disabled={submitting}
              style={{
                background: 'none',
                border: 'none',
                color: 'var(--text-muted)',
                cursor: 'pointer',
                fontSize: '0.8rem',
                fontWeight: '600'
              }}
            >
              + Ajouter une variable
            </button>
          </div>

          {envError && (
            <div style={{ color: 'var(--warning)', fontSize: '0.75rem' }}>
              {envError}
            </div>
          )}

          {envVars.length === 0 ? (
            <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontStyle: 'italic', padding: '8px 0' }}>
              Aucune variable d'environnement personnalisée déclarée.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {envVars.map((item) => (
                <div key={item.id} style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                  <input
                    type="text"
                    value={item.key}
                    onChange={(e) => handleEnvVarChange(item.id, 'key', e.target.value)}
                    placeholder="CLE_VARIABLE"
                    disabled={submitting}
                    style={{
                      flex: 1,
                      backgroundColor: '#121214',
                      border: '1px solid var(--border)',
                      borderRadius: 'var(--radius-md)',
                      padding: '8px 12px',
                      color: 'var(--text)',
                      fontSize: '0.85rem',
                      fontFamily: 'var(--font-mono)'
                    }}
                  />
                  <span style={{ color: 'var(--text-muted)' }}>=</span>
                  <input
                    type="text"
                    value={item.value}
                    onChange={(e) => handleEnvVarChange(item.id, 'value', e.target.value)}
                    placeholder="valeur"
                    disabled={submitting}
                    style={{
                      flex: 1.5,
                      backgroundColor: '#121214',
                      border: '1px solid var(--border)',
                      borderRadius: 'var(--radius-md)',
                      padding: '8px 12px',
                      color: 'var(--text)',
                      fontSize: '0.85rem'
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => handleRemoveEnvVar(item.id)}
                    disabled={submitting}
                    style={{
                      background: 'none',
                      border: 'none',
                      color: 'var(--error)',
                      fontSize: '1.1rem',
                      cursor: 'pointer',
                      padding: '4px'
                    }}
                  >
                    ✕
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Submit Actions */}
        <div style={{ display: 'flex', gap: '10px', justifyContent: 'flex-end', borderTop: '1px solid var(--border)', paddingTop: '20px' }}>
          <button
            type="submit"
            disabled={submitting}
            className="btn-primary"
            style={{ minWidth: '160px' }}
          >
            {submitting ? 'Sauvegarde...' : 'Enregistrer la recette'}
          </button>
        </div>
      </form>
    </div>
  );
}
