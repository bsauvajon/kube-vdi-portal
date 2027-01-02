import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

// Vitest harness for the operator console (Story 7.3 decision: back the pure
// `csv.ts` helpers with real unit tests instead of an unsupported claim). The
// helpers under test are DOM-free, so the node environment suffices.
export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'node',
    include: ['src/**/*.test.{ts,tsx}'],
  },
})
