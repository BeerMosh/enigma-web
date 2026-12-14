// Service worker de Enigma web: guarda SOLO los archivos de la aplicación para que abra sin conexión.
// Nunca guarda datos de la bóveda ni respuestas de Microsoft/OneDrive (otros orígenes no se tocan).
const CACHE = 'enigma-web-web-62019be282';
const ASSETS = ["./","app-movil.js","config.js","icons/apple-touch-icon.png","icons/icon-192.png","icons/icon-512.png","icons/icon-maskable-512.png","manifest.webmanifest","movil.css","onedrive-auth.js","shared/cloud-sync.js","shared/license-crypto.js","shared/onedrive-store.js","shared/vault-crypto.js","shared/vault-merge.js","index.html"];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(ASSETS)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k.startsWith('enigma-web-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) return;
  // Volviendo de Microsoft la URL lleva ?code=…: se sirve la página sin guardar esa respuesta.
  const lookup = url.search ? new Request(url.origin + url.pathname) : event.request;
  event.respondWith(caches.match(lookup).then(hit => hit || fetch(event.request)));
});
