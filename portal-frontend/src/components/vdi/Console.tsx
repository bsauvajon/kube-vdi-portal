import React, { useEffect, useRef, useState } from 'react';

interface ConsoleProps {
  logs: string[];
  label?: string;
}

export const Console: React.FC<ConsoleProps> = ({ logs, label }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [scrollLock, setScrollLock] = useState<boolean>(false);

  useEffect(() => {
    if (!scrollLock && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [logs, scrollLock]);

  const highlightLog = (line: string) => {
    if (/\[ERROR\]|ERROR:|error|failed|Exception|panic/i.test(line)) {
      return <span style={{ color: '#ef4444' }}>{line}</span>;
    }
    if (/\[WARN\]|WARNING:|warning|WARN:/.test(line)) {
      return <span style={{ color: '#f59e0b' }}>{line}</span>;
    }
    if (/RUN |RUN\b|exec |cmd\b|cd\b/.test(line)) {
      return <span style={{ color: '#fafafa', fontWeight: 'bold' }}>{line}</span>;
    }
    if (/\[INFO\]|INFO:|\[info\]/.test(line)) {
      return <span style={{ color: 'var(--info)' }}>{line}</span>;
    }
    return <span>{line}</span>;
  };

  return (
    <div style={{
      display: 'flex',
      flexDirection: 'column',
      gap: '8px',
      marginTop: '12px',
      width: '100%',
    }}>
      <div style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        fontSize: '0.75rem',
        color: 'var(--text-muted)',
      }}>
        <span>{label ?? 'Logs de compilation (Kaniko) :'}</span>
        <label style={{ display: 'flex', alignItems: 'center', gap: '4px', cursor: 'pointer' }}>
          <input 
            type="checkbox" 
            checked={scrollLock} 
            onChange={(e) => setScrollLock(e.target.checked)} 
            style={{ accentColor: 'var(--accent)' }}
          />
          Verrouiller le défilement (Scroll Lock)
        </label>
      </div>

      <div 
        ref={containerRef}
        style={{
          backgroundColor: '#020617',
          border: '1px solid #27272a',
          borderRadius: 'var(--radius-sm)',
          padding: '12px',
          height: '180px',
          overflowY: 'auto',
          fontFamily: 'JetBrains Mono, Menlo, Monaco, Consolas, Courier New, monospace',
          fontSize: '0.75rem',
          lineHeight: '1.4',
          color: '#d4d4d8',
          display: 'flex',
          flexDirection: 'column',
          gap: '4px',
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
        }}
      >
        {logs.length === 0 ? (
          <span style={{ color: 'var(--text-muted)', fontStyle: 'italic' }}>Aucun log reçu pour le moment...</span>
        ) : (
          logs.map((log, idx) => (
            <div key={idx} style={{ display: 'block' }}>
              {highlightLog(log)}
            </div>
          ))
        )}
      </div>
    </div>
  );
};
