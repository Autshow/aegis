// Aegis waitlist backend - Cloudflare Worker + D1.
// Public: POST /api/waitlist {email, plan, message}
// Owner:  GET /api/waitlist, GET /api/waitlist.csv, GET /admin (token required)

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

const MAX_BODY = 32 * 1024;

function json(status, obj, extra) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...CORS,
      ...(extra || {}),
    },
  });
}

function emailOk(email) {
  return /^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/.test(email);
}

function authorized(request, env, url) {
  const expected = String(env.WAITLIST_ADMIN_TOKEN || "");
  if (!expected) return false;
  let supplied = url.searchParams.get("token") || "";
  const auth = request.headers.get("Authorization") || "";
  if (!supplied && auth.toLowerCase().startsWith("bearer ")) {
    supplied = auth.slice(7).trim();
  }
  if (supplied.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= supplied.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return diff === 0;
}

function csvCell(value) {
  const s = String(value == null ? "" : value);
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

async function handleSignup(request, env) {
  const raw = await request.text();
  if (raw.length > MAX_BODY) {
    return json(413, { ok: false, error: "Request body is too large" });
  }
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return json(400, { ok: false, error: "Body must be valid JSON" });
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return json(400, { ok: false, error: "Body must be a JSON object" });
  }
  const email = String(payload.email || "").trim().toLowerCase().slice(0, 254);
  const plan = String(payload.plan || "Not sure").trim().slice(0, 80) || "Not sure";
  const message = String(payload.message || "").trim().slice(0, 1500);
  if (!emailOk(email)) {
    return json(400, { ok: false, error: "Please enter a valid email address" });
  }
  const now = new Date().toISOString();
  // Honeypot field supplied by bots is ignored silently.
  if (payload.website) {
    return json(200, { ok: true, status: "added", message: "You're on the list." });
  }
  const existing = await env.aegis_waitlist
    .prepare("SELECT id FROM waitlist WHERE email = ?")
    .bind(email)
    .first();
  if (existing) {
    await env.aegis_waitlist
      .prepare("UPDATE waitlist SET ts = ?, plan = ?, message = ?, source = ? WHERE id = ?")
      .bind(now, plan, message, "website", existing.id)
      .run();
    return json(200, { ok: true, status: "updated", id: existing.id, message: "You're on the list." });
  }
  const result = await env.aegis_waitlist
    .prepare("INSERT INTO waitlist (ts, email, plan, message, source) VALUES (?, ?, ?, ?, ?)")
    .bind(now, email, plan, message, "website")
    .run();
  return json(200, {
    ok: true,
    status: "added",
    id: result.meta && result.meta.last_row_id,
    message: "You're on the list.",
  });
}

async function handleList(env, url) {
  const limitRaw = Number(url.searchParams.get("limit") || 200);
  const limit = Math.min(Math.max(Number.isFinite(limitRaw) ? Math.trunc(limitRaw) : 200, 1), 1000);
  const result = await env.aegis_waitlist
    .prepare("SELECT id, ts, email, plan, message, source FROM waitlist ORDER BY id DESC LIMIT ?")
    .bind(limit)
    .all();
  const count = await env.aegis_waitlist.prepare("SELECT COUNT(*) AS n FROM waitlist").first();
  return json(200, { total: count ? count.n : 0, waitlist: result.results || [] });
}

async function handleCsv(env) {
  const result = await env.aegis_waitlist
    .prepare("SELECT id, ts, email, plan, message, source FROM waitlist ORDER BY id")
    .all();
  const header = ["id", "timestamp", "email", "plan", "message", "source"];
  const lines = [header.join(",")];
  for (const row of result.results || []) {
    lines.push([
      csvCell(row.id), csvCell(row.ts), csvCell(row.email),
      csvCell(row.plan), csvCell(row.message), csvCell(row.source),
    ].join(","));
  }
  return new Response(lines.join("\r\n") + "\r\n", {
    status: 200,
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="aegis-waitlist.csv"',
      "Cache-Control": "no-store",
      ...CORS,
    },
  });
}

const EVENT_LEVELS = new Set(["high", "medium", "low"]);

async function handleEvent(request, env) {
  const raw = await request.text();
  if (raw.length > MAX_BODY) {
    return json(413, { ok: false, error: "Request body is too large" });
  }
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return json(400, { ok: false, error: "Body must be valid JSON" });
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return json(400, { ok: false, error: "Body must be a JSON object" });
  }
  const text = String(payload.text || "").trim().slice(0, 6000);
  if (!text) return json(400, { ok: false, error: "text is required" });
  const site = String(payload.site || "unknown").trim().toLowerCase().slice(0, 40) || "unknown";
  const agent = String(payload.agent || site).trim().slice(0, 60) || site;
  const role = payload.role === "assistant" ? "assistant" : "user";
  const flags = Array.isArray(payload.flags)
    ? payload.flags.slice(0, 12).map((f) => String(f || "").trim().slice(0, 80)).filter(Boolean)
    : [];
  const level = EVENT_LEVELS.has(payload.level) ? payload.level : (flags.length ? "medium" : "low");
  const url = String(payload.url || "").trim().slice(0, 500);
  const clientId = String(payload.client_id || "").trim().slice(0, 64);
  const now = new Date().toISOString();
  const result = await env.aegis_waitlist
    .prepare("INSERT INTO events (ts, site, agent, role, level, flags, text, url, client_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(now, site, agent, role, level, JSON.stringify(flags), text, url, clientId)
    .run();
  return json(200, { ok: true, id: result.meta && result.meta.last_row_id });
}

function parseFlags(raw) {
  try {
    const arr = JSON.parse(raw || "[]");
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

async function handleEvents(env, url) {
  const limitRaw = Number(url.searchParams.get("limit") || 200);
  const limit = Math.min(Math.max(Number.isFinite(limitRaw) ? Math.trunc(limitRaw) : 200, 1), 1000);
  const result = await env.aegis_waitlist
    .prepare("SELECT id, ts, site, agent, role, level, flags, text, url, client_id FROM events ORDER BY id DESC LIMIT ?")
    .bind(limit)
    .all();
  const count = await env.aegis_waitlist.prepare("SELECT COUNT(*) AS n FROM events").first();
  const rows = (result.results || []).map((r) => ({ ...r, flags: parseFlags(r.flags) }));
  return json(200, { total: count ? count.n : 0, events: rows });
}

async function handleEventsCsv(env) {
  const result = await env.aegis_waitlist
    .prepare("SELECT id, ts, site, agent, role, level, flags, text, url, client_id FROM events ORDER BY id")
    .all();
  const header = ["id", "timestamp", "site", "agent", "role", "level", "flags", "text", "url", "client_id"];
  const lines = [header.join(",")];
  for (const row of result.results || []) {
    lines.push([
      csvCell(row.id), csvCell(row.ts), csvCell(row.site), csvCell(row.agent),
      csvCell(row.role), csvCell(row.level), csvCell(parseFlags(row.flags).join("; ")),
      csvCell(row.text), csvCell(row.url), csvCell(row.client_id),
    ].join(","));
  }
  return new Response(lines.join("\r\n") + "\r\n", {
    status: 200,
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="aegis-web-events.csv"',
      "Cache-Control": "no-store",
      ...CORS,
    },
  });
}

const ADMIN_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegis Waitlist — Owner</title>
<style>
  :root{--bg:#080c11;--panel:#0e141c;--line:#1e2a38;--text:#e6edf5;--muted:#8fa3b8;--accent:#38e0a5;--red:#ff6b6b}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
  .wrap{max-width:1050px;margin:0 auto;padding:32px 22px}
  h1{font-size:22px;margin:0 0 4px;letter-spacing:.06em}.muted{color:var(--muted);font-size:13px}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:18px 0}
  input{flex:1;min-width:240px;background:#080d13;border:1px solid var(--line);border-radius:10px;padding:10px 12px;color:var(--text);font:inherit}
  button{background:var(--accent);color:#062017;border:0;border-radius:10px;padding:10px 16px;font:inherit;font-weight:700;cursor:pointer}
  button.ghost{background:transparent;color:var(--text);border:1px solid var(--line)}
  button:disabled{opacity:.5;cursor:default}
  table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden}
  th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top;font-size:13.5px}
  th{font-size:11.5px;text-transform:uppercase;letter-spacing:.07em;color:var(--muted)}
  tr:last-child td{border-bottom:0}.email{font-weight:600}.msg{color:var(--muted);white-space:pre-wrap}
  .badge{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:2px 9px;font-size:12px;color:var(--accent)}
  .err{color:var(--red);font-size:13.5px;min-height:20px}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}
</style></head><body><div class="wrap">
  <h1>AEGIS WAITLIST</h1>
  <div class="muted">Owner view · signups stored in Cloudflare D1 · <a href="/" style="color:var(--accent)">landing page</a></div>
  <div class="row">
    <input id="token" type="password" placeholder="Owner access token" autocomplete="off">
    <button id="load">Load waitlist</button>
    <button id="csv" class="ghost">Download CSV</button>
    <button id="logout" class="ghost">Forget token</button>
  </div>
  <div id="err" class="err"></div>
  <div id="summary" class="muted" style="margin-bottom:12px"></div>
  <div class="card" id="empty" hidden>No waitlist signups yet.</div>
  <div id="tableWrap"></div>

  <h1 style="margin-top:34px">WEB AI ACTIVITY</h1>
  <div class="muted">Prompts and responses logged by the Aegis Web Guard extension (ChatGPT / Claude)</div>
  <div class="row">
    <button id="loadEvents">Load web activity</button>
    <button id="eventsCsv" class="ghost">Download events CSV</button>
  </div>
  <div id="eventsErr" class="err"></div>
  <div id="eventsSummary" class="muted" style="margin-bottom:12px"></div>
  <div class="card" id="eventsEmpty" hidden>No web AI events yet. Install the Aegis Web Guard extension and open ChatGPT or Claude.</div>
  <div id="eventsWrap"></div>
</div>
<script>
(function(){
  var KEY = "aegis.waitlistToken";
  var tokenEl = document.getElementById("token");
  var errEl = document.getElementById("err");
  var sumEl = document.getElementById("summary");
  var tableWrap = document.getElementById("tableWrap");
  var emptyEl = document.getElementById("empty");
  var csvBtn = document.getElementById("csv");
  function esc(v){return String(v==null?"":v).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
  function getToken(){return (tokenEl.value || "").trim();}
  function saveToken(t){try{if(t)localStorage.setItem(KEY,t);else localStorage.removeItem(KEY);}catch(e){}}
  function showErr(m){errEl.textContent = m || "";}
  function fmt(ts){return ts ? String(ts).replace("T"," ").slice(0,16) : "";}
  document.addEventListener("DOMContentLoaded", function(){
    var q = new URLSearchParams(location.search).get("token");
    var saved = "";
    try { saved = localStorage.getItem(KEY) || ""; } catch(e) {}
    tokenEl.value = q || saved || "";
    if (tokenEl.value) { load(); loadEvents(); }
  });
  async function load(){
    showErr(""); sumEl.textContent = "Loading…"; emptyEl.hidden = true; tableWrap.innerHTML = "";
    var t = getToken();
    if (!t) { sumEl.textContent = ""; showErr("Enter the owner access token."); return; }
    saveToken(t);
    try {
      var res = await fetch("/api/waitlist?limit=1000", { headers: { "Authorization": "Bearer " + t } });
      var data = await res.json().catch(function(){return {};});
      if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
      var rows = data.waitlist || [];
      sumEl.textContent = (data.total || 0) + " signup" + ((data.total || 0) === 1 ? "" : "s") + " total";
      if (!rows.length) { emptyEl.hidden = false; return; }
      var html = '<table><thead><tr><th>#</th><th>When</th><th>Email</th><th>Plan</th><th>Message</th></tr></thead><tbody>';
      rows.forEach(function(r){
        html += '<tr><td>' + esc(r.id) + '</td><td class="muted" style="white-space:nowrap">' + esc(fmt(r.ts)) +
          '</td><td class="email">' + esc(r.email) + '</td><td><span class="badge">' + esc(r.plan || "Not sure") +
          '</span></td><td class="msg">' + esc(r.message || "") + '</td></tr>';
      });
      html += '</tbody></table>';
      tableWrap.innerHTML = html;
    } catch(e) {
      sumEl.textContent = "";
      showErr(e.message || "Could not load waitlist.");
    }
  }
  document.getElementById("load").addEventListener("click", load);
  tokenEl.addEventListener("keydown", function(e){ if (e.key === "Enter") load(); });
  document.getElementById("logout").addEventListener("click", function(){
    saveToken(""); tokenEl.value = ""; tableWrap.innerHTML = ""; sumEl.textContent = ""; emptyEl.hidden = true; showErr("");
  });
  csvBtn.addEventListener("click", async function(){
    showErr("");
    var t = getToken();
    if (!t) { showErr("Enter the owner access token."); return; }
    try {
      var res = await fetch("/api/waitlist.csv", { headers: { "Authorization": "Bearer " + t } });
      if (!res.ok) throw new Error("HTTP " + res.status);
      var blob = await res.blob();
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url; a.download = "aegis-waitlist.csv";
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
    } catch(e) { showErr("Could not download CSV: " + (e.message || "")); }
  });

  var evErr = document.getElementById("eventsErr");
  var evSum = document.getElementById("eventsSummary");
  var evWrap = document.getElementById("eventsWrap");
  var evEmpty = document.getElementById("eventsEmpty");
  function showEvErr(m){ evErr.textContent = m || ""; }
  function levelStyle(level){
    if (level === "high") return "color:var(--red);border-color:var(--red)";
    if (level === "medium") return "color:#ffb454;border-color:#ffb454";
    return "color:var(--accent)";
  }
  async function loadEvents(){
    if (!getToken()) return;
    showEvErr(""); evSum.textContent = "Loading…"; evEmpty.hidden = true; evWrap.innerHTML = "";
    try {
      var res = await fetch("/api/events?limit=200", { headers: { "Authorization": "Bearer " + getToken() } });
      var data = await res.json().catch(function(){return {};});
      if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
      var rows = data.events || [];
      evSum.textContent = (data.total || 0) + " event" + ((data.total || 0) === 1 ? "" : "s") + " total";
      if (!rows.length) { evEmpty.hidden = false; return; }
      var html = '<table><thead><tr><th>#</th><th>When</th><th>AI</th><th>Role</th><th>Risk</th><th>Flags</th><th>Message</th></tr></thead><tbody>';
      rows.forEach(function(r){
        var flags = Array.isArray(r.flags) ? r.flags : [];
        var message = String(r.text || "");
        if (message.length > 260) message = message.slice(0, 260) + "…";
        html += '<tr><td>' + esc(r.id) + '</td><td class="muted" style="white-space:nowrap">' + esc(fmt(r.ts)) +
          '</td><td><span class="badge">' + esc(r.agent || r.site || "") + '</span></td><td>' + esc(r.role || "") +
          '</td><td><span class="badge" style="' + levelStyle(r.level) + '">' + esc(r.level || "low") +
          '</span></td><td class="msg">' + esc(flags.join(", ") || "—") +
          '</td><td class="msg">' + esc(message) + '</td></tr>';
      });
      html += '</tbody></table>';
      evWrap.innerHTML = html;
    } catch(e) {
      evSum.textContent = "";
      showEvErr(e.message || "Could not load web activity.");
    }
  }
  document.getElementById("loadEvents").addEventListener("click", loadEvents);
  document.getElementById("eventsCsv").addEventListener("click", async function(){
    showEvErr("");
    if (!getToken()) { showEvErr("Enter the owner access token."); return; }
    try {
      var res = await fetch("/api/events.csv", { headers: { "Authorization": "Bearer " + getToken() } });
      if (!res.ok) throw new Error("HTTP " + res.status);
      var blob = await res.blob();
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url; a.download = "aegis-web-events.csv";
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
    } catch(e) { showEvErr("Could not download events CSV: " + (e.message || "")); }
  });
})();
</script></body></html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const route = url.pathname.replace(/\/+$/, "") || "/";
    try {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS });
      }
      if (route === "/health" && request.method === "GET") {
        return json(200, { status: "ok", service: "aegis-waitlist" });
      }
      if (route === "/" && request.method === "GET") {
        return json(200, { status: "ok", service: "aegis-waitlist", admin: "/admin" });
      }
      if (route === "/admin" && request.method === "GET") {
        return new Response(ADMIN_HTML, {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
        });
      }
      if (route === "/api/waitlist" && request.method === "POST") {
        return await handleSignup(request, env);
      }
      if (route === "/api/events" && request.method === "POST") {
        return await handleEvent(request, env);
      }
      if (route === "/api/events" && request.method === "GET") {
        if (!authorized(request, env, url)) return json(401, { ok: false, error: "Unauthorized" });
        return await handleEvents(env, url);
      }
      if (route === "/api/events.csv" && request.method === "GET") {
        if (!authorized(request, env, url)) return json(401, { ok: false, error: "Unauthorized" });
        return await handleEventsCsv(env);
      }
      // Owner endpoints require the token.
      if (route === "/api/waitlist" && request.method === "GET") {
        if (!authorized(request, env, url)) return json(401, { ok: false, error: "Unauthorized" });
        return await handleList(env, url);
      }
      if (route === "/api/waitlist.csv" && request.method === "GET") {
        if (!authorized(request, env, url)) return json(401, { ok: false, error: "Unauthorized" });
        return await handleCsv(env);
      }
      return json(404, { ok: false, error: "Not found" });
    } catch (err) {
      return json(500, { ok: false, error: "Server error" });
    }
  },
};
