import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import { isLocalMode, userManager } from './auth/oidcConfig.ts'

async function boot() {
  // Handle OIDC redirect callback before rendering the app
  if (!isLocalMode && userManager && window.location.pathname === '/callback') {
    try {
      await userManager.signinRedirectCallback()
    } catch (e) {
      console.error('OIDC callback error:', e)
    } finally {
      window.location.replace('/')
    }
    return
  }

  // Runs inside the hidden iframe oidc-client-ts opens for automaticSilentRenew.
  // Must not render the app in the iframe, just report the result to the parent window.
  if (!isLocalMode && userManager && window.location.pathname === '/silent-renew') {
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
