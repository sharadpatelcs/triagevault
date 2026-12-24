import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// base matches the GitHub Pages project URL (repo name)
export default defineConfig({
  base: '/triagevault/',
  plugins: [react()],
})
