const CACHE = 'vesper-mail-shell-v10';
const SHELL = ['/app.js?v=10', '/app.css?v=10', '/crypto-worker.js?v=10', '/manifest.json?v=10'];
self.addEventListener('install', event => event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener('activate', event => event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key !== CACHE).map(key => caches.delete(key)))).then(() => self.clients.claim())));
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin || url.pathname.startsWith('/api/') || url.pathname === '/' || url.pathname === '/vesper.wasm' || url.pathname === '/sw.js') return;
  event.respondWith(caches.match(event.request).then(cached => cached || fetch(event.request)));
});
