// SPDX-License-Identifier: Apache-2.0
// Offline air-gap shell for Airlock Protocol: network-first with a cache
// fallback for the handful of non-content-hashed URLs that can change release
// to release (the HTML shell, policy.wasm), cache-first for everything else
// (content-hashed JS/CSS, which can never go stale under their own URL).
// airlock.rego and airlock-mcp-proxy.mjs are never served paths at all --
// both are inlined at build time (see DropInArtifactsPanel.tsx's `?raw`
// imports), so there's nothing here to precache or strip per build variant.
//
// Build assets are content-hashed (unknown at the time this hand-written
// file ships), so there is no static precache manifest here -- instead the
// fetch handler caches every successful same-origin GET as it happens.
// Workflow: load the page once online (populates the cache), then toggle
// DevTools -> Network -> Offline and reload. The policy engine itself
// (WASM + ECDSA + OPFS ledger) keeps working with zero network; only the
// cross-origin Google Fonts request is out of scope and falls back to the
// system font.
const CACHE_NAME = 'airlock-cache-v3'
// The folder this worker is served from: '/' locally, '/airlock/' on the public site.
const BASE = new URL('./', self.location.href).pathname
// The shell is cached as BASE, never as index.html: the public host redirects index.html to its folder, and
// browsers refuse a redirected response as the answer to a navigation, which would break offline loading.
const PRECACHE_URLS = [BASE, `${BASE}policy.wasm`, `${BASE}favicon.svg`]

self.addEventListener('install', (event) => {
  // Per-URL, not a single cache.addAll(): addAll is all-or-nothing, so one
  // missing file would silently fail precaching for every other URL too.
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) =>
        Promise.all(
          PRECACHE_URLS.map((url) =>
            fetch(url)
              .then((response) => (response.ok ? cache.put(url, response) : null))
              .catch(() => null),
          ),
        ),
      )
      .then(() => self.skipWaiting()),
  )
})

// The page hands us its own actual (content-hashed) asset URLs right after
// this worker activates -- covers the first-ever visit, when this worker
// isn't controlling yet and so never sees those requests via 'fetch' below.
self.addEventListener('message', (event) => {
  if (event.data?.type === 'CACHE_URLS' && Array.isArray(event.data.urls)) {
    event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(event.data.urls)))
  }
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key.startsWith('airlock-cache-') && key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  )
})

// The HTML shell (navigations, '/', '/index.html') is NOT content-hashed, so
// it must be network-first: cache-first here would permanently pin a visitor
// to today's build, pointing at content-hashed asset files a future deploy
// removes. The SAME is true of /policy.wasm: its content changes release to
// release but its URL never does (unlike the hashed /assets/*.js|css Vite
// emits), so cache-first on it would silently pin a returning visitor to a
// stale compiled policy forever -- the one class of bug this project can
// least afford. Only genuinely content-hashed assets are safe to cache-first.
const MUTABLE_URLS = new Set([BASE, `${BASE}index.html`, `${BASE}policy.wasm`])

function isMutableRequest(request, url) {
  return request.mode === 'navigate' || MUTABLE_URLS.has(url.pathname)
}

self.addEventListener('fetch', (event) => {
  const { request } = event
  if (request.method !== 'GET') return

  const url = new URL(request.url)
  if (url.origin !== self.location.origin) return // cross-origin (fonts): network-only, not cached

  if (isMutableRequest(request, url)) {
    const cacheKey = request.mode === 'navigate' ? BASE : url.pathname
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok) {
            const copy = response.clone()
            void caches.open(CACHE_NAME).then((cache) => cache.put(cacheKey, copy))
          }
          return response
        })
        .catch(() => caches.match(cacheKey, { ignoreVary: true })),
    )
    return
  }

  event.respondWith(
    caches.match(request, { ignoreVary: true }).then((cached) => {
      if (cached) return cached

      return fetch(request)
        .then((response) => {
          if (response.ok) {
            const copy = response.clone()
            void caches.open(CACHE_NAME).then((cache) => cache.put(request, copy))
          }
          return response
        })
        .catch(() => new Response('', { status: 504, statusText: 'Offline and not cached' }))
    }),
  )
})
