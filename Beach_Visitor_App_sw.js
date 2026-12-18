// Save My Beach - offline support. The app and the AI model are saved on the phone.
const CACHE = "smb-v50";
// only the small files at install (fast first visit); the AI model and tf.min.js are saved the first time they are used
const FILES = ["./", "index.html", "manifest.webmanifest", "images/hero.jpg", "lib/qrcode.js", "icons/icon-192.png", "icons/icon-512.png", "icons/icon-180.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(CACHE).then(c => Promise.all(FILES.map(f => c.add(f).catch(() => {})))).then(() => self.skipWaiting())); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x)))).then(() => self.clients.claim())); });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin) return;          // server calls always go to the internet
  if (u.pathname.includes("/station/")) return;                                      // the desktop guard app is not cached here
  if (!u.pathname.endsWith("/") && !u.pathname.endsWith("index.html") && u.pathname.endsWith(".html")) return;   // guard page etc.: always online
  if (e.request.mode === "navigate" || u.pathname.endsWith("index.html")) {         // the page: newest when online, saved copy when offline
    e.respondWith(fetch(e.request).then(r => { const c = r.clone(); caches.open(CACHE).then(x => x.put("index.html", c)); return r; }).catch(() => caches.match("index.html")));
    return;
  }
  e.respondWith(caches.match(e.request).then(r => r || fetch(e.request).then(res => {   // model, libraries, icons: from the phone
    if (res.ok && (u.pathname.includes("/model/") || u.pathname.includes("/lib/") || u.pathname.includes("/images/") || u.pathname.endsWith(".js"))) { const c = res.clone(); caches.open(CACHE).then(x => x.put(e.request, c)); }
    return res;                                                                       // new model files (after retraining) are saved too
  })));
});
