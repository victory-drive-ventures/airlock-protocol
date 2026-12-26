// SPDX-License-Identifier: Apache-2.0
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)

if (import.meta.env.PROD && 'serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker
      .register(`${import.meta.env.BASE_URL}sw.js`)
      .then((registration) => {
        // Build assets are content-hashed -- sw.js can't know their names
        // ahead of time, and on a visitor's very first load the SW isn't
        // controlling the page yet, so its fetch handler never sees these
        // requests at all. Read the *actual* URLs this document just loaded
        // and hand them to the SW directly once it's active, so even a
        // single visit (load once, then go offline) has everything cached.
        const urls = Array.from(
          document.querySelectorAll<HTMLScriptElement | HTMLLinkElement>(
            'script[src], link[rel="stylesheet"][href]',
          ),
        )
          .map((el) => ('src' in el ? el.src : el.href))
          .filter((url) => url && new URL(url, location.href).origin === location.origin)

        function sendUrls(worker: ServiceWorker | null) {
          worker?.postMessage({ type: 'CACHE_URLS', urls })
        }

        if (registration.active) {
          sendUrls(registration.active)
        } else if (registration.installing) {
          const installing = registration.installing
          installing.addEventListener('statechange', function onChange() {
            if (installing.state === 'activated') {
              sendUrls(installing)
              installing.removeEventListener('statechange', onChange)
            }
          })
        }
      })
      .catch(() => {})
  })
}
