import type { VdiSnippet } from '../../types/shared';

interface SnippetGridProps {
  snippets: VdiSnippet[];
  selectedSnippets: string[]; // List of spec.script values or metadata.name
  onToggle: (snippetName: string, scriptValue: string, type: string) => void;
}

export default function SnippetGrid({ snippets, selectedSnippets, onToggle }: SnippetGridProps) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))',
        gap: '16px'
      }}>
        {snippets.map((snip, idx) => {
          const name = snip.metadata?.name || '';
          const script = snip.spec?.script ?? '';
          const isSelected = selectedSnippets.includes(script);
          const type = snip.spec?.type ?? 'apt'; // "apt" | "pip" | "env"
          const displayName = snip.spec?.displayName ?? name ?? '';
          const description = snip.spec?.description ?? '';

          return (
            <div
              key={name || script || String(idx)}
              onClick={() => onToggle(name, script, type)}
              style={{
                border: isSelected ? '1px solid var(--primary)' : '1px solid var(--border)',
                borderRadius: 'var(--radius-md)',
                padding: '16px',
                backgroundColor: isSelected ? 'rgba(255, 255, 255, 0.03)' : 'rgba(255, 255, 255, 0.01)',
                cursor: 'pointer',
                transition: 'all var(--transition-fast)',
                display: 'flex',
                flexDirection: 'column',
                gap: '8px',
                boxShadow: isSelected ? '0 0 0 1px var(--primary)' : 'none'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontWeight: '600', fontSize: '0.9rem', color: 'var(--text)' }}>
                  {displayName}
                </span>
                <span style={{
                  fontSize: '0.65rem',
                  padding: '2px 8px',
                  borderRadius: '100px',
                  backgroundColor: type === 'apt' ? 'rgba(59, 130, 246, 0.15)' : 'rgba(16, 185, 129, 0.15)',
                  color: type === 'apt' ? '#93c5fd' : '#a7f3d0',
                  fontWeight: '600',
                  textTransform: 'uppercase'
                }}>
                  {type}
                </span>
              </div>
              <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', lineHeight: '1.4' }}>
                {description}
              </p>
              <div style={{
                fontSize: '0.75rem',
                fontFamily: 'var(--font-mono)',
                backgroundColor: 'rgba(0,0,0,0.2)',
                padding: '4px 8px',
                borderRadius: 'var(--radius-sm)',
                color: 'var(--text-muted)',
                marginTop: '4px',
                overflowX: 'auto',
                whiteSpace: 'nowrap'
              }}>
                <code>{type === 'apt' ? `apt install ${script}` : `pip install ${script}`}</code>
              </div>
            </div>
          );
        })}
      </div>

      {selectedSnippets.length > 0 && (
        <div style={{
          border: '1px solid var(--border)',
          borderRadius: 'var(--radius-md)',
          padding: '16px',
          backgroundColor: '#0c0c0e',
          display: 'flex',
          flexDirection: 'column',
          gap: '10px'
        }}>
          <h4 style={{ fontSize: '0.85rem', fontWeight: '600', color: 'var(--text-muted)' }}>
            Aperçu des scripts de recette sélectionnés (Lecture seule)
          </h4>
          <div style={{
            backgroundColor: 'rgba(0,0,0,0.3)',
            padding: '12px',
            borderRadius: 'var(--radius-sm)',
            fontFamily: 'var(--font-mono)',
            fontSize: '0.8rem',
            color: '#a7f3d0',
            maxHeight: '160px',
            overflowY: 'auto'
          }}>
            <pre style={{ margin: 0 }}>
              {`# Installation des paquets système (apt)\n`}
              {snippets
                .filter(s => s.spec?.type === 'apt' && selectedSnippets.includes(s.spec?.script ?? ''))
                .map(s => `sudo apt-get install -y ${s.spec?.script}`)
                .join('\n') || '# Aucun paquet système sélectionné'}
              {`\n\n# Installation des bibliothèques Python (pip)\n`}
              {snippets
                .filter(s => s.spec?.type === 'pip' && selectedSnippets.includes(s.spec?.script ?? ''))
                .map(s => `pip install ${s.spec?.script}`)
                .join('\n') || '# Aucune bibliothèque Python sélectionnée'}
            </pre>
          </div>
        </div>
      )}

      {/* Persistent security warning banner */}
      <div style={{
        fontSize: '0.75rem',
        color: 'var(--warning)',
        backgroundColor: 'var(--warning-bg)',
        padding: '8px 12px',
        borderRadius: 'var(--radius-sm)',
        border: '1px solid rgba(245, 158, 11, 0.2)',
        display: 'flex',
        alignItems: 'center',
        gap: '8px'
      }}>
        <svg style={{ width: '14px', height: '14px', fill: 'currentColor', flexShrink: 0 }} viewBox="0 0 24 24">
          <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/>
        </svg>
        <span>
          Pour des raisons de sécurité, les variables d'environnement contenant des secrets doivent être configurées via le Secrets Manager dans les Paramètres Globaux.
        </span>
      </div>
    </div>
  );
}
