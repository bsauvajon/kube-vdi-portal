import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import { isLocalMode, userManager } from './auth/oidcConfig.ts'

// import.meta.env.BASE_URL is '/operator/' (vite `base`) and always ends with a
// slash. The console's OIDC redirect URIs live under it, so the pre-render
// branches below must compare against the prefixed paths — a verbatim '/callback'
// check (as in portal-frontend) would never fire here.
const BASE = import.meta.env.BASE_URL

async function boot() {
  if (!isLocalMode && userManager && window.location.pathname === `${BASE}callback`) {
    try {
      await userManager.signinRedirectCallback()
    } catch (e) {
      console.error('OIDC callback error:', e)
    } finally {
      window.location.replace(BASE)
    }
    return
  }

  if (!isLocalMode && userManager && window.location.pathname === `${BASE}silent-renew`) {
    try {
      await userManager.signinSilentCallback()
    } catch (e) {
      console.error('OIDC silent renew callback error:', e)
    }
    return
  }

  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
}

boot()
