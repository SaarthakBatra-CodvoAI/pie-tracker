/* Shared by the build (Node) and the browser (login page and service worker).
   Password -> PBKDF2-SHA256 -> 32-byte master secret -> HKDF -> two keys:
     - AES-256-GCM key that encrypts every file (the file path is bound as additional data)
     - HMAC-SHA256 key that turns a file path into an opaque blob name
   Only the master secret is kept in the browser session; never the password. */
(function (g) {
  "use strict";
  var subtle = (g.crypto || require("node:crypto").webcrypto).subtle;
  var getRandom = function (n) { var a = new Uint8Array(n); (g.crypto || require("node:crypto").webcrypto).getRandomValues(a); return a; };
  var te = new TextEncoder(), td = new TextDecoder();
  var ITERATIONS = 600000;
  var CHECK = "pie-tracker-ok";

  function b64(buf) {
    var bytes = new Uint8Array(buf), s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function unb64(str) {
    var s = atob(str), out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  function hex(buf) {
    return Array.prototype.map.call(new Uint8Array(buf), function (x) { return ("0" + x.toString(16)).slice(-2); }).join("");
  }

  async function masterFromPassword(password, saltB64, iterations) {
    var base = await subtle.importKey("raw", te.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
    return subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64(saltB64), iterations: iterations || ITERATIONS }, base, 256);
  }
  async function keysFromMaster(master) {
    var hk = await subtle.importKey("raw", master, "HKDF", false, ["deriveKey"]);
    var zero = new Uint8Array(32);
    var enc = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: zero, info: te.encode("pie-tracker/enc/v1") }, hk, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    var mac = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: zero, info: te.encode("pie-tracker/name/v1") }, hk, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]);
    return { enc: enc, mac: mac };
  }
  async function blobName(keys, path) {
    var sig = await subtle.sign("HMAC", keys.mac, te.encode(path));
    return hex(sig).slice(0, 32) + ".bin";
  }
  async function encrypt(keys, path, data) {
    var iv = getRandom(12);
    var ct = await subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: te.encode(path) }, keys.enc, data);
    var out = new Uint8Array(12 + ct.byteLength);
    out.set(iv, 0); out.set(new Uint8Array(ct), 12);
    return out;
  }
  async function decrypt(keys, path, blob) {
    var bytes = new Uint8Array(blob);
    return subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12), additionalData: te.encode(path) }, keys.enc, bytes.slice(12));
  }
  async function makeCheck(keys) { return b64(await encrypt(keys, "__check__", te.encode(CHECK))); }
  async function verifyCheck(keys, checkB64) {
    try { return td.decode(await decrypt(keys, "__check__", unb64(checkB64))) === CHECK; } catch (e) { return false; }
  }

  var api = { ITERATIONS: ITERATIONS, b64: b64, unb64: unb64, getRandom: getRandom, masterFromPassword: masterFromPassword,
    keysFromMaster: keysFromMaster, blobName: blobName, encrypt: encrypt, decrypt: decrypt, makeCheck: makeCheck, verifyCheck: verifyCheck };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else g.PieCrypto = api;
})(typeof self !== "undefined" ? self : globalThis);
