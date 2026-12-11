/* Decrypting service worker. Every site file is published only as an encrypted blob under c/.
   With the session key, a request for any site path
   is answered by fetching its blob, decrypting it, and returning the plain file.
   Without a key, navigations get the login page. */
importScripts("crypto-core.js");

var SCOPE = new URL(self.registration.scope);
var PUBLIC = { "sw.js": 1, "crypto-core.js": 1, "keyring.js": 1, "config.json": 1, "404.html": 1, "robots.txt": 1, ".nojekyll": 1 };
var TYPES = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8", json: "application/json",
  svg: "image/svg+xml", png: "image/png", jpg: "image/jpeg", woff2: "font/woff2", woff: "font/woff", ttf: "font/ttf", txt: "text/plain; charset=utf-8", md: "text/markdown; charset=utf-8" };
var keys = null, keysExp = 0, configP = null;   // keys and their expiry (ms since epoch)

self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (e) { e.waitUntil(self.clients.claim()); });

function config() {
  if (!configP) configP = fetch(new URL("config.json", SCOPE), { cache: "no-cache" }).then(function (r) { return r.json(); })
    .catch(function (err) { configP = null; throw err; });
  return configP;
}
async function setMaster(session) {
  if (!session || !session.m || !(session.exp > Date.now())) return false;
  var k = await PieCrypto.keysFromMaster(PieCrypto.unb64(session.m));
  if (!(await PieCrypto.verifyCheck(k, (await config()).check))) return false;
  keys = k; keysExp = session.exp;
  return true;
}
function dropKeys() { keys = null; keysExp = 0; }

// The key lives in the tab's sessionStorage. If this worker was restarted and lost it,
// ask the open pages of this site for it.
function askClients() {
  return self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(function (list) {
    if (!list.length) return null;
    return new Promise(function (resolve) {
      var left = list.length, done = false;
      var timer = setTimeout(function () { if (!done) { done = true; resolve(null); } }, 1500);
      list.forEach(function (c) {
        var ch = new MessageChannel();
        ch.port1.onmessage = function (ev) {
          left--;
          if (!done && ev.data) { done = true; clearTimeout(timer); resolve(ev.data); }
          else if (!left && !done) { done = true; clearTimeout(timer); resolve(null); }
        };
        c.postMessage({ pie: "need-key" }, [ch.port2]);
      });
    });
  });
}
async function ensureKeys() {
  if (keys && Date.now() >= keysExp) dropKeys();          // session expired
  if (keys) return true;
  var b = await askClients();
  return b ? setMaster(b) : false;
}

self.addEventListener("message", function (e) {
  var d = e.data || {};
  var reply = function (v) { if (e.ports[0]) e.ports[0].postMessage(v); };
  if (d.pie === "key") setMaster(d.session).then(reply, function () { reply(false); });
  else if (d.pie === "forget") { dropKeys(); reply(true); }
  else if (d.pie === "exp") reply(keys && Date.now() < keysExp ? keysExp : null);
});

function relPath(url) {
  var p = decodeURIComponent(url.pathname.slice(SCOPE.pathname.length));
  if (p === "" || p.slice(-1) === "/") p += "index.html";
  return p;
}
function injectKeyring(html) {
  var tag = '<script src="' + SCOPE.pathname + 'keyring.js"></script>';
  var m = html.match(/<head[^>]*>/i);
  return m ? html.replace(m[0], m[0] + tag) : tag + html;
}

async function serve(req, path) {
  var name = await PieCrypto.blobName(keys, path);
  var res = await fetch(new URL("c/" + name, SCOPE));
  if (!res.ok) return new Response("Not found", { status: 404, headers: { "content-type": "text/plain" } });
  var plain = await PieCrypto.decrypt(keys, path, await res.arrayBuffer());
  var ext = (path.split(".").pop() || "").toLowerCase();
  var type = TYPES[ext] || "application/octet-stream";
  var body = plain;
  if (ext === "html") body = injectKeyring(new TextDecoder().decode(plain));
  return new Response(body, { status: 200, headers: { "content-type": type, "cache-control": "no-store" } });
}

self.addEventListener("fetch", function (e) {
  var req = e.request;
  var url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== SCOPE.origin || url.pathname.indexOf(SCOPE.pathname) !== 0) return;
  var path = relPath(url);
  if (PUBLIC[path] || path.indexOf("c/") === 0) return;           // public files: straight from the network
  e.respondWith((async function () {
    var ok = await ensureKeys().catch(function () { return false; });
    if (ok) {
      try { return await serve(req, path); }
      catch (err) { dropKeys(); }                                   // stale key (site redeployed): log in again
    }
    if (req.mode === "navigate") {
      if (path === "index.html") return fetch(new URL("index.html", SCOPE), { cache: "no-cache" });   // the login page
      return Response.redirect(SCOPE.href + "?next=" + encodeURIComponent(path), 302);
    }
    return new Response("Locked", { status: 401, headers: { "content-type": "text/plain" } });
  })());
});
