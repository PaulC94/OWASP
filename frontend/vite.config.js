import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Le front est servi EN MÊME ORIGINE que l'API par FastAPI :
//  - les assets sont servis sous /static/ (base),
//  - le build écrit directement dans app/static/ (servi par FastAPI).
// Aucune variable d'URL d'API : le front appelle des chemins relatifs (/auth/...),
// donc le cookie de session part tout seul et la CSP script-src 'self' est respectée.
export default defineConfig({
  plugins: [react()],
  base: '/static/',
  build: {
    outDir: '../app/static',
    emptyOutDir: true,
  },
})
