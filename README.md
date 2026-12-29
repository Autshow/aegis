# Aegis — an AI firewall for companies

Two security products in one small local service, in plain stdlib Python:

1. **Guard** — puts a policy checkpoint between your AI agents and the model
   gateway (drox). It authenticates each agent, blocks prompt-injection,
   redacts secrets and PII, filters tools, requires human approval for risky
   tool calls, enforces daily limits, and writes every request to an audit log.
2. **Authentic** — scans images for AI-generation evidence and returns a
   transparent risk score with the reasons behind it. It is an evidence-based
   risk flag, **not** a lie detector.

The dashboard at `http://127.0.0.1:8790/` shows today's activity, pending
approvals (with Approve/Deny buttons), a drag-and-drop image scanner, the audit
log, and configured agents.

## Quick start

```bash
# 1. drox must be running (the gateway Aegis guards)
#    e.g. python3 ~/drox/drox.py serve

# 2. Create config + database; prints your agent token (keep it secret)
aegis init

# 3. Start Aegis (dashboard + API)
aegis serve
# open http://127.0.0.1:8790/

# 4. Scan an image from the CLI too
aegis scan photo.png
```

Point any OpenAI-compatible agent at Aegis instead of drox:

```bash
curl http://127.0.0.1:8790/v1/chat/completions \
  -H "Authorization: Bearer <agent token from aegis init>" \
  -H "Content-Type: application/json" \
  -d '{"model":"auto","messages":[{"role":"user","content":"Hello"}]}'
```

Requests carry the same OpenAI shape; responses include `X-Aegis-Agent`,
`X-Aegis-Audit-Id` and `X-Aegis-Status` headers plus the usual `X-Drox-*`
headers when the upstream returns them.

## Commands

| Command | What it does |
|---|---|
| `aegis init [--force]` | Write config + database, generate an agent token |
| `aegis serve [--host --port --verbose]` | Run dashboard + API server |
| `aegis status [--json]` | Today's totals, scans and pending approvals |
| `aegis agents` | Show each agent's policy and masked token |
| `aegis audit [--limit --agent --status --json]` | Show audit log rows |
| `aegis approvals [--status]` | List tool approval requests |
| `aegis approve <id> [--note]` / `aegis deny <id>` | Decide a pending tool call |
| `aegis scan <file> [--no-vision] [--model] [--no-store] [--json]` | Scan an image locally |
| `aegis --version` | Print version |

Global `--config <path>` goes before the subcommand (or set `AEGIS_CONFIG` is
not needed; default config is `~/.config/aegis/aegis.json`).

## Guard: what happens to a request

1. **Agent auth** — `Authorization: Bearer <agent token>`. Unknown or missing
   tokens get `401`. The agent token is never forwarded upstream; drox receives
   the system key from `upstream_api_key_env` (default `DROX_API_KEY`).
2. **Model allowlist** — `agents.<name>.models` (`["*"]` means any model).
3. **Daily limits** — requests, tokens and USD per day per agent. Over the
   limit returns `429 limit_exceeded` before any upstream call.
4. **Injection check** — 8 rule families detect common prompt-injection and
   system-prompt-extraction phrases. Policy `injection`: `block` (default),
   `warn` or `off`. Blocked requests return `403 prompt_injection_detected`.
5. **Redaction** — `secrets` (provider keys, private keys, JWTs, generic
   `key=...` values) and `pii` (emails, phones, SSNs, Luhn-valid cards) are
   replaced with `[REDACTED_*]` before forwarding. Counts are stored in the
   audit entry.
6. **Tool filtering** — offered tools in `tools.deny` are removed; if `allow`
   is non-empty, tools not listed in `allow` or `approval` are removed too.
   `stream: true` is refused when approval-gated tools are offered.
7. **Upstream call** — JSON and SSE streaming are both relayed to drox.
8. **Tool-call gate** — for non-stream responses, tool calls returned by the
   model are checked: `deny` → `403 tool_denied`; `approval` → reuse a previously
   approved grant for the exact tool+arguments (one use), or create a pending
   request and return `403 approval_required` with `approval_id`. Approve it in
   the dashboard or with `aegis approve <id>`, then retry the same request.
9. **Audit** — tokens, cost, latency, status, reasons and a short prompt
   preview are stored in SQLite (`~/.local/share/aegis/aegis.db`).

Admin endpoints (`/api/overview`, `/api/audit`, `/api/approvals`, `/api/scans`,
`/api/config`, `/api/scan`, `/api/approvals/<id>/decide`) are open on localhost
by default. Set `admin_token` in the config to require
`Authorization: Bearer <admin_token>`; the dashboard prompts for it in the
browser.

## Authentic: AI-image evidence scanner

`aegis scan file.png` or drag an image into the dashboard. Layers:

| Layer | Examples |
|---|---|
| Provenance | C2PA/Content Credentials markers, generator signatures, Stable Diffusion parameter blocks |
| Metadata | camera make/EXIF, generator software tags, missing EXIF, extension mismatch |
| Structure | common AI generator dimensions, header/format checks |
| Vision (optional) | drox vision-model opinion (`vision.model`, default `nemotron-super`) |

Signals add or subtract points; the result is **low / medium / high** risk
with the full evidence list and a disclaimer. Missing EXIF or a generator name
is a clue, not proof — AI detectors are an arms race and anime-style art is
especially hard. Treat it as a triage flag.

## Config reference

`~/.config/aegis/aegis.json` (see `aegis.example.json`):

```json
{
  "host": "127.0.0.1", "port": 8790,
  "db": "~/.local/share/aegis/aegis.db",
  "upstream_url": "http://127.0.0.1:8787",
  "upstream_api_key_env": "DROX_API_KEY",
  "admin_token": "",
  "vision": {"enabled": true, "model": "nemotron-super", "timeout_seconds": 60},
  "agents": {
    "assistant": {
      "token": "aeg_...",
      "models": ["*"],
      "tools": {"allow": [], "approval": ["send_email", "shell", "payment"], "deny": ["drop_database"]},
      "redact": ["secrets", "pii"],
      "injection": "block",
      "limits": {"requests_per_day": 500, "tokens_per_day": 500000, "cost_per_day_usd": 0}
    }
  }
}
```

A `cost_per_day_usd` or `tokens_per_day` of `0` disables that limit. Pricing is
passed to drox cost math via `pricing.default` / per-model overrides.

## Files

| Path | Purpose |
|---|---|
| `aegis.py` | CLI, HTTP server, Guard proxy |
| `aegis_core.py` | Config, SQLite schema, audit, approvals, redaction, limits |
| `guard.py` | Request inspection, tool filtering/gating |
| `authentic.py` | Image evidence scanner |
| `dashboard.html` | Self-contained dashboard UI |
| `test_aegis.py` | 24 offline tests |
| `PAYMENTS.md` | Plain-English plan for charging customers |

## Tests

```bash
cd ~/aegis && python3 -m unittest test_aegis
```

24 tests run offline against a mock upstream and pass in ~12 seconds.

## Roadmap

- Hosted cloud version with team accounts and Stripe billing
- More injection patterns, YAML policy profiles, signed audit export
- Optional C2PA verification library and OCR/batch folder scan
- Webhook alerts for high-risk scans and pending approvals
- Deep fake audio/video hashes and source attribution (later, harder)
