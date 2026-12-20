/* DevAssist420 Provider Access Policy v1.2.0
 * Owner-controlled runtime policy. Unknown provider identities deny by default.
 * Credentials and provider payloads are never read or persisted here.
 */
(function (root) {
  "use strict";
  if (root.SGKProviderPolicy) return;

  var STORAGE_KEY = "sgk_provider_policy_v1";
  var VERSION = "1.2.0";
  var DEFAULT_ALLOW = ["xAI", "Local", "OpenAI", "Anthropic", "Custom"];
  var DEFAULT_BLOCK = ["Google", "Meta", "Mistral", "Cohere", "Perplexity", "Together", "Fireworks", "Groq", "AWS", "Azure", "Vercel"];
  var CATALOG = DEFAULT_ALLOW.concat(DEFAULT_BLOCK);
  var ALIASES = {
    xai: "xAI", grok: "xAI", "grok-api": "xAI",
    local: "Local", "local-bridge": "Local", "device": "Local",
    openai: "OpenAI", gpt: "OpenAI", chatgpt: "OpenAI",
    anthropic: "Anthropic", claude: "Anthropic", arbiter: "Anthropic",
    google: "Google", gemini: "Google",
    meta: "Meta", llama: "Meta",
    mistral: "Mistral", cohere: "Cohere", perplexity: "Perplexity",
    together: "Together", fireworks: "Fireworks", groq: "Groq",
    aws: "AWS", bedrock: "AWS", azure: "Azure", vercel: "Vercel",
    custom: "Custom"
  };
  var HOSTS = {
    "api.x.ai": "xAI", "api.anthropic.com": "Anthropic",
    "api.openai.com": "OpenAI", "generativelanguage.googleapis.com": "Google",
    "api.mistral.ai": "Mistral", "api.cohere.com": "Cohere",
    "api.perplexity.ai": "Perplexity", "api.together.xyz": "Together",
    "api.fireworks.ai": "Fireworks", "api.groq.com": "Groq",
    "bedrock-runtime.amazonaws.com": "AWS", "amazonaws.com": "AWS",
    "cognitiveservices.azure.com": "Azure", "openai.azure.com": "Azure",
    "api.vercel.com": "Vercel"
  };

  function freshDefaults() {
    return {
      version: VERSION,
      overrides: {},
      tunables: { retry_limit: 2, lane_timeout: 60, watcher_interval: 30 },
      registered_custom: []
    };
  }
  function read() {
    var base = freshDefaults();
    try {
      var saved = JSON.parse(root.localStorage.getItem(STORAGE_KEY) || "null");
      if (!saved || typeof saved !== "object" || Array.isArray(saved)) return base;
      if (saved.overrides && typeof saved.overrides === "object" && !Array.isArray(saved.overrides)) {
        Object.keys(saved.overrides).forEach(function (k) {
          if (CATALOG.indexOf(k) >= 0 && (saved.overrides[k] === "ALLOW" || saved.overrides[k] === "BLOCK")) {
            base.overrides[k] = saved.overrides[k];
          }
        });
      }
      if (saved.tunables && typeof saved.tunables === "object") {
        ["retry_limit", "lane_timeout", "watcher_interval"].forEach(function (k) {
          var n = Number(saved.tunables[k]);
          var max = k === "retry_limit" ? 10 : 300;
          var min = k === "retry_limit" ? 0 : 1;
          if (Number.isInteger(n) && n >= min && n <= max) base.tunables[k] = n;
        });
      }
      if (Array.isArray(saved.registered_custom)) {
        base.registered_custom = saved.registered_custom.filter(function (x) {
          return x && typeof x.id === "string" && /^[a-z0-9][a-z0-9._-]{0,63}$/i.test(x.id) &&
            typeof x.host === "string" && /^[a-z0-9.-]+$/i.test(x.host);
        }).slice(0, 50);
      }
    } catch (_) {}
    return base;
  }
  var state = read();
  var inflight = Object.create(null);
  function persist() {
    state.version = VERSION;
    try { root.localStorage.setItem(STORAGE_KEY, JSON.stringify(state)); return true; }
    catch (_) { return false; }
  }
  function canonical(provider) {
    var key = String(provider == null ? "" : provider).trim().toLowerCase();
    return ALIASES[key] || null;
  }
  function registeredCustom(id) {
    var key = String(id || "").trim().toLowerCase();
    return state.registered_custom.find(function (x) { return x.id.toLowerCase() === key; }) || null;
  }
  function isAllowed(provider) {
    var p = canonical(provider);
    if (!p && registeredCustom(provider)) p = "Custom";
    if (!p) return false;
    var decision = state.overrides[p];
    if (decision) return decision === "ALLOW";
    return DEFAULT_ALLOW.indexOf(p) >= 0;
  }
  function decision(provider) {
    var p = canonical(provider);
    if (!p && registeredCustom(provider)) p = "Custom";
    if (!p) return "BLOCK";
    return state.overrides[p] || (DEFAULT_ALLOW.indexOf(p) >= 0 ? "ALLOW" : "BLOCK");
  }
  function providerForHost(host) {
    var h = String(host || "").toLowerCase().replace(/\.$/, "");
    if (HOSTS[h]) return HOSTS[h];
    var suffix = Object.keys(HOSTS).find(function (known) { return h.endsWith("." + known); });
    if (suffix) return HOSTS[suffix];
    var custom = state.registered_custom.find(function (x) { return x.host.toLowerCase() === h; });
    return custom ? custom.id : null;
  }
  function record(kind, data) {
    try {
      if (typeof root.audit === "function") root.audit(kind, data);
      root.dispatchEvent(new CustomEvent("sgk:provider-policy", { detail: { kind: kind, data: data } }));
    } catch (_) {}
  }
  function set(provider, status) {
    var p = canonical(provider);
    if (!p || CATALOG.indexOf(p) < 0 || (status !== "ALLOW" && status !== "BLOCK")) return false;
    var previous = state.overrides[p];
    state.overrides[p] = status;
    if (!persist()) {
      if (previous === undefined) delete state.overrides[p]; else state.overrides[p] = previous;
      return false;
    }
    if (status === "BLOCK") {
      Object.keys(inflight).forEach(function (key) {
        var applies = p === "Custom" ? !!registeredCustom(key) : canonical(key) === p;
        if (applies) (inflight[key] || []).slice().forEach(function (controller) { try { controller.abort(); } catch (_) {} });
      });
    }
    record("PROVIDER_POLICY_CHANGED", { provider: p, status: status, version: VERSION });
    render();
    return true;
  }
  function setTunable(name, value) {
    var ranges = { retry_limit: [0, 10], lane_timeout: [1, 300], watcher_interval: [1, 300] };
    if (!ranges[name]) return false;
    var n = Number(value), range = ranges[name];
    if (!Number.isInteger(n) || n < range[0] || n > range[1]) return false;
    state.tunables[name] = n;
    if (!persist()) return false;
    record("PROVIDER_POLICY_TUNABLE_CHANGED", { name: name, value: n, version: VERSION });
    return true;
  }
  function registerCustomProvider(id, endpoint) {
    var key = String(id || "").trim();
    var url;
    try { url = new URL(endpoint); } catch (_) { return false; }
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/i.test(key) || url.protocol !== "https:" ||
        !url.hostname || url.username || url.password || canonical(key)) return false;
    var entry = { id: key, host: url.hostname.toLowerCase() };
    state.registered_custom = state.registered_custom.filter(function (x) { return x.id.toLowerCase() !== key.toLowerCase(); });
    state.registered_custom.push(entry);
    if (!persist()) return false;
    record("CUSTOM_PROVIDER_REGISTERED", { provider: key, host: entry.host, version: VERSION });
    render();
    return true;
  }
  function guard(provider, surface) {
    if (isAllowed(provider)) return true;
    record("PROVIDER_ROUTE_DENIED", { provider: String(provider || "UNKNOWN"), surface: surface, reason: "OWNER_POLICY_BLOCK_OR_UNKNOWN" });
    return false;
  }
  function render() {
    var host = root.document && root.document.getElementById("sgk-provider-policy");
    if (!host) return;
    var rows = CATALOG.map(function (p) {
      var allowed = isAllowed(p), current = decision(p);
      return '<div style="display:flex;align-items:center;gap:8px;padding:8px 0;border-bottom:1px solid var(--wire)">' +
        '<span style="flex:1;font-size:10px;color:var(--t1)">' + p + '</span>' +
        '<span style="font:8px var(--mono);color:' + (allowed ? 'var(--gn)' : 'var(--pulse)') + '">' + current + '</span>' +
        '<button class="btn-s" type="button" data-provider="' + p + '" data-status="ALLOW" style="font-size:8px">Allow</button>' +
        '<button class="btn-s" type="button" data-provider="' + p + '" data-status="BLOCK" style="font-size:8px">Block</button></div>';
    }).join("");
    var t = state.tunables;
    host.innerHTML =
      '<div style="font:8px var(--mono);color:var(--t3);margin-bottom:8px">v' + VERSION + ' · Unknown providers are BLOCKED · Changes apply immediately</div>' +
      rows +
      '<div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-top:12px">' +
      '<label style="font:8px var(--mono);color:var(--t2)">Retry limit<input id="sgk-retry" type="number" min="0" max="10" value="' + t.retry_limit + '" class="fi-inp" style="width:100%"></label>' +
      '<label style="font:8px var(--mono);color:var(--t2)">Lane timeout (s)<input id="sgk-timeout" type="number" min="1" max="300" value="' + t.lane_timeout + '" class="fi-inp" style="width:100%"></label>' +
      '<label style="font:8px var(--mono);color:var(--t2)">Watcher interval (s)<input id="sgk-watcher" type="number" min="1" max="300" value="' + t.watcher_interval + '" class="fi-inp" style="width:100%"></label>' +
      '</div><div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">' +
      '<button class="btn btn-p" id="sgk-save-tunables" type="button">Save tunables</button>' +
      '<span id="sgk-policy-message" style="font:8px var(--mono);color:var(--t3);align-self:center"></span></div>' +
      '<div style="margin-top:14px;padding-top:10px;border-top:1px solid var(--wire)">' +
      '<div style="font:9px var(--mono);color:var(--t1);margin-bottom:6px">REGISTER CUSTOM MODEL</div>' +
      '<div style="display:grid;grid-template-columns:1fr 2fr auto;gap:6px">' +
      '<input id="sgk-custom-id" class="fi-inp" placeholder="provider-id" aria-label="Custom provider ID">' +
      '<input id="sgk-custom-endpoint" class="fi-inp" placeholder="https://provider.example/v1" aria-label="Custom HTTPS endpoint">' +
      '<button class="btn-s" id="sgk-register-custom" type="button">Register</button></div>' +
      '<div style="font:8px var(--mono);color:var(--t3);margin-top:5px">HTTPS endpoint required. Custom providers remain subject to the Custom silo Allow/Block control.</div></div>';
    host.querySelectorAll("button[data-provider]").forEach(function (button) {
      button.addEventListener("click", function () { set(button.getAttribute("data-provider"), button.getAttribute("data-status")); });
    });
    var register = host.querySelector("#sgk-register-custom");
    if (register) register.addEventListener("click", function () {
      var id = host.querySelector("#sgk-custom-id").value.trim();
      var endpoint = host.querySelector("#sgk-custom-endpoint").value.trim();
      var ok = registerCustomProvider(id, endpoint);
      var msg = host.querySelector("#sgk-policy-message");
      if (msg) msg.textContent = ok ? "Custom provider registered" : "Registration rejected";
    });
    var save = host.querySelector("#sgk-save-tunables");
    if (save) save.addEventListener("click", function () {
      var ok = setTunable("retry_limit", host.querySelector("#sgk-retry").value) &&
        setTunable("lane_timeout", host.querySelector("#sgk-timeout").value) &&
        setTunable("watcher_interval", host.querySelector("#sgk-watcher").value);
      var msg = host.querySelector("#sgk-policy-message");
      if (msg) msg.textContent = ok ? "Saved" : "Invalid value or storage unavailable";
    });
  }

  var api = {
    version: VERSION, storageKey: STORAGE_KEY,
    defaults: { allow: DEFAULT_ALLOW.slice(), block: DEFAULT_BLOCK.slice() },
    snapshot: function () { return JSON.parse(JSON.stringify(state)); },
    decision: decision, isAllowed: isAllowed, set: set, setTunable: setTunable,
    registerCustomProvider: registerCustomProvider, guard: guard,
    providerForHost: providerForHost, render: render
  };
  root.SGKProviderPolicy = api;

  /* Guard all browser fetches to recognized provider API hosts. */
  if (typeof root.fetch === "function" && !root.fetch.__sgkPolicyWrapped) {
    var originalFetch = root.fetch.bind(root);
    var guardedFetch = function (input, init) {
      var raw = typeof input === "string" ? input : (input && input.url) || String(input || "");
      var provider = null;
      try { provider = providerForHost(new URL(raw, root.location && root.location.href).hostname); } catch (_) {}
      if (provider && !guard(provider, "fetch")) {
        return Promise.reject(new Error("PROVIDER_POLICY_BLOCKED: " + provider));
      }
      if (!provider) return originalFetch(input, init);
      var controller = new AbortController();
      var requestInit = Object.assign({}, init || {}, { signal: controller.signal });
      var sourceSignal = (init && init.signal) || (input && input.signal);
      if (sourceSignal) {
        if (sourceSignal.aborted) controller.abort();
        else sourceSignal.addEventListener("abort", function () { controller.abort(); }, { once: true });
      }
      inflight[provider] = inflight[provider] || [];
      inflight[provider].push(controller);
      return originalFetch(input, requestInit).finally(function () {
        inflight[provider] = (inflight[provider] || []).filter(function (item) { return item !== controller; });
      });
    };
    guardedFetch.__sgkPolicyWrapped = true;
    root.fetch = guardedFetch;
  }

  /* Guard agent routing before either bridge dispatch or direct provider fallback. */
  function wrapAgentMethod(name) {
    var agents = root.SG_AGENTS;
    if (!agents || typeof agents[name] !== "function" || agents[name].__sgkPolicyWrapped) return;
    var original = agents[name];
    var wrapped = function (agentId) {
      if (!guard(agentId, "SG_AGENTS." + name)) {
        var cb = arguments[3] instanceof Function ? arguments[3] : arguments[2];
        if (typeof cb === "function") cb({ error: "PROVIDER_POLICY_BLOCKED: " + String(agentId || "UNKNOWN"), agent: agentId });
        return false;
      }
      return original.apply(this, arguments);
    };
    wrapped.__sgkPolicyWrapped = true;
    agents[name] = wrapped;
  }
  function installAgentGuards() {
    wrapAgentMethod("query");
    wrapAgentMethod("_queryDirect");
  }
  installAgentGuards();

  /* The dashboard may initialize the agent registry after this script. */
  root.document && root.document.addEventListener("sg:panelLoaded", installAgentGuards);
  if (root.WebSocket && root.WebSocket.prototype && !root.WebSocket.prototype.send.__sgkPolicyWrapped) {
    var originalSend = root.WebSocket.prototype.send;
    var guardedSend = function (data) {
      if (typeof data === "string") {
        try {
          var msg = JSON.parse(data);
          if (msg && (msg.type === "ai_chat" || msg.type === "agent_request" || msg.type === "provider_invoke") &&
              msg.agent && !guard(msg.agent, "websocket")) {
            throw new Error("PROVIDER_POLICY_BLOCKED: " + msg.agent);
          }
        } catch (error) {
          if (error && error.message && error.message.indexOf("PROVIDER_POLICY_BLOCKED:") === 0) throw error;
        }
      }
      return originalSend.apply(this, arguments);
    };
    guardedSend.__sgkPolicyWrapped = true;
    root.WebSocket.prototype.send = guardedSend;
  }

  /* Extend the existing Settings panel; preserve its original controls. */
  function installSettingsPanel() {
    if (!root.PANELS || typeof root.PANELS.settings !== "function" || root.PANELS.settings.__sgkPolicyWrapped) return;
    var original = root.PANELS.settings;
    var wrapped = function () {
      var markup = original.apply(this, arguments) +
        '<div class="card" style="margin-bottom:10px"><div class="card-title">🛡 Provider Access Policy</div>' +
        '<div style="font:8px var(--mono);color:var(--t3);margin-bottom:8px">Owner-controlled live routing · Provider credentials remain in their existing isolated stores.</div>' +
        '<div id="sgk-provider-policy"></div></div>';
      if (typeof root.setTimeout === "function") root.setTimeout(render, 0);
      return markup;
    };
    wrapped.__sgkPolicyWrapped = true;
    root.PANELS.settings = wrapped;
  }
  installSettingsPanel();
  root.document && root.document.addEventListener("sg:panelLoaded", function (event) {
    if (!event.detail || event.detail.id === "settings") render();
  });
  if (root.document && root.document.readyState === "loading") {
    root.document.addEventListener("DOMContentLoaded", function () { installSettingsPanel(); render(); });
  } else {
    render();
  }
})(typeof window !== "undefined" ? window : globalThis);
