// Cross-origin isolation for hosts that can't set response headers (GitHub Pages).
// Multi-threaded WebAssembly needs SharedArrayBuffer, which needs COOP/COEP on the page.
// Loaded as a page script, this file registers itself as a service worker and reloads once;
// running as that service worker, it adds the headers to every response it passes through.
// Only injected into GitHub Pages builds (see GITHUB_PAGES in vite.config.ts).
if (typeof window === 'undefined') {
  self.addEventListener('install', () => self.skipWaiting())
  self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()))
  self.addEventListener('fetch', (event) => {
    const request = event.request
    if (request.cache === 'only-if-cached' && request.mode !== 'same-origin') return
    event.respondWith(
      fetch(request).then((response) => {
        // Opaque responses can't be rebuilt (and have no headers to change)
        if (response.status === 0) return response
        const headers = new Headers(response.headers)
        headers.set('Cross-Origin-Opener-Policy', 'same-origin')
        headers.set('Cross-Origin-Embedder-Policy', 'require-corp')
        headers.set('Cross-Origin-Resource-Policy', 'cross-origin')
        return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
      }),
    )
  })
} else if (window.crossOriginIsolated) {
  sessionStorage.removeItem('coi-reloaded')
} else if (window.isSecureContext && navigator.serviceWorker) {
  navigator.serviceWorker.register(document.currentScript.src).then(() => {
    // One reload once the worker controls the page; the flag stops a loop if isolation still fails
    if (sessionStorage.getItem('coi-reloaded')) return
    const reload = () => {
      sessionStorage.setItem('coi-reloaded', '1')
      window.location.reload()
    }
    if (navigator.serviceWorker.controller) reload()
    else navigator.serviceWorker.addEventListener('controllerchange', reload, { once: true })
  })
}
