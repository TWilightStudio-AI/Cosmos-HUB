// Installable PWA shell. Search results and files are never cached.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("fetch", () => {});
