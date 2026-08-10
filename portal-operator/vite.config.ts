import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tsconfigPaths from 'vite-tsconfig-paths'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tsconfigPaths(), tailwindcss()],
  // The console is served under a path prefix, not its own hostname (ADR-05 is
  // about *bundle* isolation, not DNS). Asset URLs and the OIDC callback paths
  // all derive from this base.
  base: '/operator/',
  // Deliberately not `dist/`: a distinct directory makes it obvious in CI and
  // in a grep that the operator bundle never lands in the user portal's output.
  build: { outDir: 'dist-operator' },
  server: {
    port: 5174,
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
        ws: true
      }
    }
  }
})
