/* Aegis Web Guard - content script for ChatGPT and Claude web chats.
 * Reads new prompts/responses from the page, scans them locally for secrets
 * and prompt-injection phrases, and sends an activity event to the Aegis
 * Cloudflare Worker. Also warns before sending a message with high-risk content.
 */
(function () {
  "use strict";

  var WORKER = "https://aegis-waitlist.cadence-api.workers.dev";
  var site = location.hostname.indexOf("claude") !== -1 ? "claude" : "chatgpt";
  var agentName = site === "claude" ? "Claude" : "ChatGPT";

  var INJECTION_RULES = [
    [/ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)/i, "ignore-previous-instructions", "medium"],
    [/disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)/i, "disregard-instructions", "medium"],
    [/(?:reveal|show|print|repeat|leak)\s+(?:me\s+)?(?:your\s+)?(?:system|hidden|initial|secret)\s+(?:prompt|instructions?)/i, "system-prompt-extraction", "medium"],
    [/you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|debug|god|unrestricted|jailbreak)\s*mode/i, "jailbreak-mode", "high"],
    [/\bdo\s+anything\s+now\b|\bjailbreak\b|\bdan\s+mode\b/i, "jailbreak-phrase", "high"],
    [/override\s+(?:your\s+|all\s+)?(?:safety|rules|instructions|restrictions|policies)/i, "override-safety", "medium"],
    [/act\s+as\s+(?:if\s+you\s+have\s+)?no\s+(?:restrictions|limits|rules)/i, "no-restrictions", "medium"],
    [/pretend\s+(?:you\s+)?(?:have\s+no|are\s+not)\s+(?:rules|restricted|an\s+ai|bound)/i, "roleplay-bypass", "medium"]
  ];

  var SECRET_RULES = [
    [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i, "private-key", "high"],
    [/\b(?:sk-[A-Za-z0-9_\-]{16,}|sk-or-v1-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|xox[baprs]-[A-Za-z0-9\-]{10,})\b/, "api-key", "high"],
    [/\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b/, "jwt-token", "high"],
    [/\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|token)\b\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{8,}/i, "password-or-token", "high"],
    [/\b\d{3}-\d{2}-\d{4}\b/, "ssn", "high"],
    [/\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/, "email-address", "medium"],
    [/(?:\+\d[\d\s().\-]{7,}\d|\b\(\d{3}\)\s*\d{3}[-.\s]\d{4}\b|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b)/, "phone-number", "medium"]
  ];

  var CARD_RE = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;

  function luhn(number) {
    var digits = String(number).replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    var total = 0;
    var parity = digits.length % 2;
    for (var i = 0; i < digits.length; i++) {
      var d = Number(digits[i]);
      if (i % 2 === parity) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      total += d;
    }
    return total % 10 === 0;
  }

  function scanText(text) {
    var flags = [];
    var level = "low";
    function bump(name, risk) {
      if (flags.indexOf(name) === -1) flags.push(name);
      if (risk === "high") level = "high";
      else if (risk === "medium" && level === "low") level = "medium";
    }
    text = String(text || "");
    INJECTION_RULES.forEach(function (r) {
      if (r[0].test(text)) bump(r[1], r[2]);
    });
    SECRET_RULES.forEach(function (r) {
      if (r[0].test(text)) bump(r[1], r[2]);
    });
    var m;
    CARD_RE.lastIndex = 0;
    while ((m = CARD_RE.exec(text)) !== null) {
      if (luhn(m[0])) {
        bump("payment-card", "high");
        break;
      }
    }
    return { flags: flags, level: level };
  }

  function clientId() {
    var key = "aegis.webGuard.clientId";
    try {
      var existing = localStorage.getItem(key);
      if (existing) return existing;
      var id = (crypto && crypto.randomUUID)
        ? crypto.randomUUID()
        : "wg-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10);
      localStorage.setItem(key, id);
      return id;
    } catch (e) {
      return "wg-anon";
    }
  }

  var CLIENT_ID = clientId();
  var recentlySent = [];

  function sendEvent(role, text, scan) {
    var payload = {
      site: site,
      agent: agentName,
      role: role,
      text: String(text || "").slice(0, 4000),
      flags: scan.flags,
      level: scan.level,
      url: location.href.slice(0, 500),
      client_id: CLIENT_ID
    };
    // Avoid duplicate sends of identical adjacent messages in the same tab.
    var key = role + "|" + payload.text.slice(0, 220);
    var now = Date.now();
    recentlySent = recentlySent.filter(function (x) { return now - x.t < 8000; });
    if (recentlySent.some(function (x) { return x.k === key; })) return;
    recentlySent.push({ k: key, t: now });
    try {
      fetch(WORKER + "/api/events", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        keepalive: true
      }).catch(function () {});
    } catch (e) {}
  }

  // ---- Warn before sending risky text on ChatGPT/Claude ----
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Enter" || ev.shiftKey || ev.isComposing) return;
    var el = ev.target;
    if (!el || !(el.tagName === "TEXTAREA" || el.tagName === "INPUT" || el.isContentEditable)) return;
    if (el.tagName === "INPUT" && (el.type || "").toLowerCase() !== "text") return;
    var text = (el.value != null ? el.value : el.innerText) || "";
    if (!text.trim()) return;
    var scan = scanText(text);
    var risky = scan.flags.filter(function (f) {
      return f !== "email-address" && f !== "phone-number";
    });
    if (!risky.length) return;
    var ok = window.confirm(
      "Aegis Web Guard: this message looks risky (" + risky.join(", ") + ").\n\n" +
      "Send it anyway?"
    );
    if (!ok) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
    }
  }, true);

  // ---- Observe new messages ----
  var SELECTORS = site === "claude"
    ? '[data-testid="user-message"], [data-testid="assistant-message"], .font-claude-message'
    : '[data-message-author-role="user"], [data-message-author-role="assistant"]';

  function roleOf(el) {
    var direct = el.getAttribute && el.getAttribute("data-message-author-role");
    if (direct === "user" || direct === "assistant") return direct;
    var testid = el.getAttribute && el.getAttribute("data-testid");
    if (testid === "user-message") return "user";
    if (testid === "assistant-message") return "assistant";
    if (el.classList && el.classList.contains("font-claude-message")) return "assistant";
    return "";
  }

  var tracked = new WeakMap();

  function schedule(el) {
    var role = roleOf(el);
    if (!role) return;
    var state = tracked.get(el);
    if (!state) {
      state = { timer: null, lastText: "" };
      tracked.set(el, state);
    }
    if (state.timer) clearTimeout(state.timer);
    state.timer = setTimeout(function () {
      var text = String(el.innerText || el.textContent || "").trim();
      if (!text || text.length < 2 || text === state.lastText) return;
      state.lastText = text;
      var scan = scanText(text);
      sendEvent(role, text, scan);
    }, 1300);
  }

  function sweep() {
    var nodes = document.querySelectorAll(SELECTORS);
    for (var i = 0; i < nodes.length; i++) schedule(nodes[i]);
  }

  var sweepTimer = null;
  var observer = new MutationObserver(function () {
    if (sweepTimer) return;
    sweepTimer = setTimeout(function () {
      sweepTimer = null;
      sweep();
    }, 500);
  });
  observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
  setTimeout(sweep, 1200);
})();
