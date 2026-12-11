/* Added to every decrypted page (and the login page). The session key is kept in this tab's
   sessionStorage as {m: master secret, exp: expiry time}. It is gone when the browser closes,
   and it expires 2 hours after login. This script hands it to the service worker when the
   worker restarts, sends the page back to login when it expires, and provides log out. */
(function () {
  "use strict";
  var KEY = "pie-tracker-master";
  var root = (document.currentScript && new URL(".", document.currentScript.src).href) || "/";
  function clear() { try { sessionStorage.removeItem(KEY); } catch (e) { /* ignore */ } }
  function stored() {
    try {
      var v = JSON.parse(sessionStorage.getItem(KEY) || "null");
      if (!v || !v.m || !(v.exp > Date.now())) { clear(); return null; }
      return v;
    } catch (e) { clear(); return null; }
  }
  window.pieSession = stored;

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.addEventListener("message", function (e) {
      if (e.data && e.data.pie === "need-key" && e.ports[0]) e.ports[0].postMessage(stored());
    });
  }

  function forgetInWorker(then) {
    var sw = navigator.serviceWorker && navigator.serviceWorker.controller;
    if (!sw) return then();
    var ch = new MessageChannel(), called = false;
    var once = function () { if (!called) { called = true; then(); } };
    ch.port1.onmessage = once;
    sw.postMessage({ pie: "forget" }, [ch.port2]);
    setTimeout(once, 800);
  }

  // Logging out in one tab logs out every tab of this site in this browser.
  var bc = "BroadcastChannel" in window ? new BroadcastChannel("pie-tracker") : null;
  if (bc) bc.onmessage = function (e) {
    if (e.data === "logout" && window === window.top) {
      clear();
      if (!document.getElementById("pie-login")) location.replace(root);
    }
  };
  window.pieLogout = function () {
    clear();
    if (bc) bc.postMessage("logout");
    forgetInWorker(function () { window.top.location.replace(root); });
  };

  // Session expiry: when the 2 hours are up, return this tab to the login page.
  function expireAt(exp) {
    setTimeout(function () {
      clear();
      if (bc) bc.postMessage("logout");
      forgetInWorker(function () { location.replace(root + "?expired=1"); });
    }, Math.max(0, exp - Date.now()));
  }
  // Only on a decrypted top-level page (the login page shares the same address, so check the DOM).
  if (window === window.top) {
    document.addEventListener("DOMContentLoaded", function () {
      if (document.getElementById("pie-login")) return;
      var s = stored();
      if (s) return expireAt(s.exp);
      // This tab was opened while another tab was logged in: take the expiry from the worker.
      var sw = navigator.serviceWorker && navigator.serviceWorker.controller;
      if (!sw) return;
      var ch = new MessageChannel();
      ch.port1.onmessage = function (e) { if (e.data) expireAt(e.data); };
      sw.postMessage({ pie: "exp" }, [ch.port2]);
    });
  }
})();
