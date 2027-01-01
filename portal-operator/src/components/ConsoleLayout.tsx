import { useState } from 'react';
import type { OperatorIdentity } from '../auth/OperatorGate';
import { isLocalMode } from '../auth/oidcConfig';
import { useAuth } from '../auth/useAuth';
import UserMenu from './UserMenu';
import AuditLogs from '../views/AuditLogs';
import InboxQueue from '../views/InboxQueue';
import PolicyConfig from '../views/PolicyConfig';
import Recordings from '../views/Recordings';
import SizeProfiles from '../views/SizeProfiles';

type ConsoleView = 'inbox' | 'audit' | 'policies' | 'sizeprofiles' | 'recordings';

// Nav ids are stable and part of the contract with the e2e specs, which select
// by id (the user portal does the same with #tab-batch and friends).
const NAV: { view: ConsoleView; id: string; label: string }[] = [
  { view: 'inbox', id: 'nav-inbox', label: 'Boîte de réception' },
  { view: 'audit', id: 'nav-audit', label: "Journal d'audit" },
  { view: 'policies', id: 'nav-policies', label: 'Politiques' },
  { view: 'sizeprofiles', id: 'nav-sizeprofiles', label: 'Profils de taille' },
  { view: 'recordings', id: 'nav-recordings', label: 'Enregistrements' },
];

export default function ConsoleLayout({ identity }: { identity: OperatorIdentity }) {
  const [view, setView] = useState<ConsoleView>('inbox');
  // The identity displayed comes from the server's whoami, not from the token:
  // it is the only value the backend actually authorised.
  const { logout } = useAuth(identity.userId);

  return (
    <div className="app-container">
      <header className="main-header">
        <div className="brand-section">
          <span className="brand-logo">Console d'Exploitation</span>
        </div>

        <nav className="main-nav">
          {NAV.map((entry) => (
            <button
              key={entry.view}
              id={entry.id}
              className={`nav-link${view === entry.view ? ' active' : ''}`}
              onClick={() => setView(entry.view)}
            >
              {entry.label}
            </button>
          ))}
        </nav>

        <div className="user-profile">
          {/* Name stays visible at a glance — knowing which account is acting
              matters on a console that approves transfer-cases and edits GPO.
              The dropdown (email, uid, gid) is still a click away. */}
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            {identity.displayName || identity.username || identity.userId}
          </span>
          <UserMenu identity={identity} />
          <button
            id="operator-logout"
            className="btn-secondary"
            // In local mode there is no IdP session to end, and useAuth's logout
            // is a silent no-op. Reload instead, matching OperatorGate's button.
            onClick={() => (isLocalMode ? window.location.reload() : logout())}
          >
            Se déconnecter
          </button>
        </div>
      </header>

      <main className="dashboard-content">
        {view === 'inbox' && <InboxQueue />}
        {view === 'audit' && <AuditLogs />}
        {view === 'policies' && <PolicyConfig />}
        {view === 'sizeprofiles' && <SizeProfiles />}
        {view === 'recordings' && <Recordings />}
      </main>
    </div>
  );
}
