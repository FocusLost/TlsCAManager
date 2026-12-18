// Service Worker des TlsCAManager, wie beim SmartEnergyManager.
//
// Er macht nur eines: Ist der Server nicht erreichbar, zeigt er statt der Fehlerseite des Browsers
// eine eigene Seite (offline.html). Seiten, Zertifikate, Schlüssel oder Sicherungen werden bewusst
// NIE zwischengespeichert.
const CACHE = "tlsca-offline-v1";
const OFFLINE_URL = "offline.html";

self.addEventListener("install", (event) => {
    event.waitUntil(
        caches.open(CACHE)
            // "reload": nicht aus dem HTTP-Cache des Browsers, sondern frisch vom Server
            .then((cache) => cache.add(new Request(OFFLINE_URL, { cache: "reload" })))
            .then(() => self.skipWaiting())
    );
});

self.addEventListener("activate", (event) => {
    event.waitUntil(
        caches.keys()
            .then((names) => Promise.all(names.filter((n) => n !== CACHE).map((n) => caches.delete(n))))
            .then(() => self.clients.claim())
    );
});

self.addEventListener("fetch", (event) => {
    // Nur das Laden einer Seite. Alles andere (Skripte, Formulare, WebSocket-Aushandlung) bleibt Sache des Browsers.
    if (event.request.mode !== "navigate" || event.request.method !== "GET") {
        return;
    }

    event.respondWith(
        fetch(event.request).catch(() => caches.match(OFFLINE_URL))
    );
});
