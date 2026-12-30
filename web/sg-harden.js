/*! sg-harden.js — runtime security harden for DevAssist420SGHv119
 * Apply: add <script src="sg-harden.js"></script> before </body>
 * Or paste into console once for immediate effect.
 */
(function () {
  "use strict";
  if (window.__SG_HARDEN_APPLIED__) return;
  window.__SG_HARDEN_APPLIED__ = true;

  var _origApply = window.applyPatch;
  if (typeof _origApply === "function") {
    window.applyPatch = function (code, pid, fromBridge) {
      if (fromBridge && !window._sgOwnerAllowLivePatch) {
        try {
          if (typeof auditEntry === "function")
            auditEntry("PATCH_DENIED", { id: pid, reason: "fromBridge_no_owner_flag" });
          if (typeof log === "function")
            log("warn", "Patch denied from bridge: " + pid);
        } catch (e) {}
        return false;
      }
      return _origApply.apply(this, arguments);
    };
  }

  var _origHandle = window.handleMsg;
  if (typeof _origHandle === "function") {
    window.handleMsg = function (msg) {
      if (!msg || typeof msg !== "object") return _origHandle.apply(this, arguments);
      if (msg.type === "agent_config") {
        var _c = msg.config || {};
        var _allow = ["theme", "mode", "patchSandbox", "maxErrorLog", "autoRepair"];
        var CFG = window.CFG;
        if (CFG) {
          _allow.forEach(function (k) {
            if (_c[k] !== undefined) CFG[k] = _c[k];
          });
          function _loop(u) {
            try {
              var x = new URL(u, location.href);
              return x.hostname === "127.0.0.1" || x.hostname === "localhost" || x.hostname === "::1";
            } catch (e) {
              return false;
            }
          }
          if (_c.bridgeWsUrl && _loop(_c.bridgeWsUrl)) CFG.bridgeWsUrl = _c.bridgeWsUrl;
          if (_c.bridgeHttpUrl && _loop(_c.bridgeHttpUrl)) CFG.bridgeHttpUrl = _c.bridgeHttpUrl;
          try {
            if (typeof saveCFG === "function") saveCFG();
          } catch (e) {}
        }
        return;
      }
      if (msg.type === "agent_patch" && msg.code) {
        if (!window._sgOwnerAllowLivePatch) {
          try {
            if (typeof auditEntry === "function")
              auditEntry("PATCH_DENIED", { reason: "bridge_without_owner_flag" });
          } catch (e) {}
          return;
        }
      }
      return _origHandle.apply(this, arguments);
    };
  }

  function relabel() {
    var map = [
      [/GPT-4o/g, "OpenAI"],
      [/GPT-4\.1/g, "openai-live"],
      [/GPT-4 Turbo/g, "OpenAI-legacy-4T"],
      [/GPT-4/g, "OpenAI-legacy-4"],
      [/gpt-4\.1/g, "openai-live"],
      [/gpt-4o/gi, "openai"]
    ];
    var walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
    var n;
    while ((n = walk.nextNode())) {
      var t = n.nodeValue;
      if (!t || (t.indexOf("GPT") === -1 && t.indexOf("gpt") === -1)) continue;
      var nt = t;
      map.forEach(function (p) {
        nt = nt.replace(p[0], p[1]);
      });
      if (nt !== t) n.nodeValue = nt;
    }
    document.querySelectorAll("option, [id*='sgccm'], button").forEach(function (el) {
      var h = el.innerHTML || el.textContent || "";
      if (/GPT-4|gpt-4/i.test(h)) {
        var nh = h;
        map.forEach(function (p) {
          nh = nh.replace(p[0], p[1]);
        });
        if (el.innerHTML !== undefined) el.innerHTML = nh;
        else el.textContent = nh;
      }
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", relabel);
  } else {
    relabel();
  }
  setTimeout(relabel, 1500);

  try {
    if (typeof auditEntry === "function")
      auditEntry("SG_HARDEN", { version: "1.0", source: "sg-harden.js" });
  } catch (e) {}
  console.log("[sg-harden] applied — bridge gated, GPT-4 labels stripped");
})();
