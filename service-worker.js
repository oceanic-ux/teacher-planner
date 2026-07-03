// Teacher Planner — Service Worker
// Version: bump this string to force cache refresh on all clients
const CACHE_VERSION = 'planner-v1';

// Files to cache immediately on install
const PRECACHE_ASSETS = [
  './',
  './index.html',
  './service-worker.js',
];

// ── INSTALL ─────────────────────────────────────────────────────────────────
// Cache the shell assets as soon as the SW is installed
self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_VERSION)
      .then(cache => cache.addAll(PRECACHE_ASSETS))
      .then(() => self.skipWaiting()) // activate immediately, don't wait
  );
});

// ── ACTIVATE ─────────────────────────────────────────────────────────────────
// Delete any old caches from previous versions
self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys
          .filter(key => key !== CACHE_VERSION)
          .map(key => caches.delete(key))
      )
    ).then(() => self.clients.claim()) // take control of all open tabs
  );
});

// ── FETCH ────────────────────────────────────────────────────────────────────
// Strategy:
//   • App shell (HTML/JS/CSS) → Cache-first, fall back to network
//   • Google APIs / OAuth    → Network-only (never cache auth traffic)
//   • Everything else        → Network-first, fall back to cache
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);

  // Never intercept Google OAuth / API calls
  if (
    url.hostname.includes('accounts.google.com') ||
    url.hostname.includes('googleapis.com') ||
    url.hostname.includes('google.com')
  ) {
    return; // let the browser handle it normally
  }

  // App shell: cache-first
  if (PRECACHE_ASSETS.some(asset => url.pathname.endsWith(asset.replace('./', '')) || url.pathname === '/')) {
    event.respondWith(
      caches.match(event.request).then(cached => {
        if (cached) return cached;
        return fetch(event.request).then(response => {
          const clone = response.clone();
          caches.open(CACHE_VERSION).then(cache => cache.put(event.request, clone));
          return response;
        });
      })
    );
    return;
  }

  // Everything else: network-first with cache fallback
  event.respondWith(
    fetch(event.request)
      .then(response => {
        const clone = response.clone();
        caches.open(CACHE_VERSION).then(cache => cache.put(event.request, clone));
        return response;
      })
      .catch(() => caches.match(event.request))
  );
});

// ── BACKGROUND SYNC ──────────────────────────────────────────────────────────
// When the browser comes back online, replay any queued Drive syncs.
// The main app posts a message here via navigator.serviceWorker.ready
// with { type: 'QUEUE_SYNC', payload: { ... } }
const syncQueue = [];

self.addEventListener('message', event => {
  if (event.data?.type === 'QUEUE_SYNC') {
    syncQueue.push(event.data.payload);
  }
  if (event.data?.type === 'GET_VERSION') {
    event.source.postMessage({ type: 'VERSION', version: CACHE_VERSION });
  }
});

// Background Sync API (supported in Chrome/Edge; Safari falls back gracefully)
self.addEventListener('sync', event => {
  if (event.tag === 'drive-sync') {
    event.waitUntil(flushSyncQueue());
  }
});

async function flushSyncQueue() {
  // Notify all open clients to retry their Drive upload
  const clients = await self.clients.matchAll({ type: 'window' });
  clients.forEach(client => client.postMessage({ type: 'RETRY_SYNC' }));
}
