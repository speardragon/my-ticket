import { fileURLToPath } from 'node:url'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
import { VitePWA } from 'vite-plugin-pwa'

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    VitePWA({
      // The app asks before swapping versions; a silent reload could drop what the user is typing.
      registerType: 'prompt',
      injectRegister: false,
      includeAssets: ['icons/apple-touch-icon.png', 'icons/icon.svg'],
      manifest: {
        name: 'my-ticket',
        short_name: 'my-ticket',
        description: '내 이슈와 봇 실행을 한곳에서 본다',
        lang: 'ko',
        id: '/',
        start_url: '/',
        scope: '/',
        display: 'standalone',
        // Same value as --background (oklch 0.16) so the status bar and splash screen match the app.
        background_color: '#0e0e0e',
        theme_color: '#0e0e0e',
        icons: [
          { src: '/icons/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
          { src: '/icons/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
          { src: '/icons/icon-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
        ],
      },
      workbox: {
        globPatterns: ['**/*.{js,css,html,woff2,png,svg,webmanifest}'],
        // Fall back to the app shell for any route except the API (which also carries the sync socket).
        navigateFallback: '/index.html',
        // Server pages outside the app: the OAuth consent page must reach the network.
        navigateFallbackDenylist: [/^\/(?:api|oauth|mcp|\.well-known)(?:\/|$)/],
        // Cyrillic and Vietnamese ranges are never used by this Korean/English UI, so they stay out of the install download.
        globIgnores: ['**/*-{cyrillic,cyrillic-ext,vietnamese}-*.woff2'],
        cleanupOutdatedCaches: true,
        // Push and notification click handlers (SPEC §11) live in a plain script next to the generated worker.
        importScripts: ['push-sw.js'],
      },
    }),
  ],
  build: {
    rolldownOptions: {
      output: {
        // React alone is ~190 kB; a separate long-lived chunk keeps the app chunk under the 500 kB budget.
        codeSplitting: { groups: [{ name: 'react', test: /node_modules[\\/](?:\.pnpm[\\/][^\\/]+[\\/]node_modules[\\/])?(?:react|react-dom|scheduler)[\\/]/ }] },
      },
    },
  },
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  server: {
    port: Number(process.env.WEB_PORT || 5173),
    strictPort: true,
    proxy: { '^/api(?:/|$)': { target: `http://localhost:${process.env.PORT || 8080}`, ws: true } },
  },
})
