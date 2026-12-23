// Serves this page on http://localhost:5173 and sends /auth to a backend on
// 127.0.0.1:8080, so the page and the backend share one origin. Start the
// backend with SDK_AUTH_PUBLIC_ORIGIN=http://localhost:5173 (see the guide).
export default {
  server: {
    port: 5173,
    strictPort: true,
    proxy: { '/auth': 'http://127.0.0.1:8080' },
  },
}
