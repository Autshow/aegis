#!/usr/bin/env python3
"""Shared configuration, storage, policy and redaction helpers for Aegis."""

from __future__ import annotations

import collections
import copy
import datetime as dt
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path

VERSION = "1.0.0"
SERVICE = "aegis"

DEFAULT_CONFIG_PATH = "~/.config/aegis/aegis.json"
DEFAULT_DB_PATH = "~/.local/share/aegis/aegis.db"

DEFAULT_CONFIG = {
    "host": "127.0.0.1",
    "port": 8790,
    "db": DEFAULT_DB_PATH,
    "upstream_url": "http://127.0.0.1:8787",
    "upstream_api_key_env": "DROX_API_KEY",
    "timeout_seconds": 120,
    "max_body_bytes": 10 * 1024 * 1024,
    "admin_token": "",
    "vision": {
        "enabled": True,
        "model": "nemotron-super",
        "timeout_seconds": 60,
    },
    "pricing": {
        "default": {"input": 0.0, "output": 0.0},
    },
    "agents": {
        "assistant": {
            "token": "aeg_replace_with_aegis_init",
            "models": ["*"],
            "tools": {
                "allow": [],
                "approval": [
                    "send_email",
                    "shell",
                    "payment",
                    "delete_file",
                    "write_file",
                    "deploy",
                ],
                "deny": ["drop_database", "run_command"],
            },
            "redact": ["secrets", "pii"],
            "injection": "block",
            "limits": {
                "requests_per_day": 500,
                "tokens_per_day": 500000,
                "cost_per_day_usd": 0,
            },
        }
    },
}


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def default_config() -> dict:
    return copy.deepcopy(DEFAULT_CONFIG)


def expand_path(value: str) -> str:
    return str(Path(os.path.expandvars(os.path.expanduser(str(value)))).resolve()) \
        if value and not str(value).startswith(("http://", "https://")) else str(value)


def _expand_storage_paths(cfg: dict) -> dict:
    for key in ("db",):
        if cfg.get(key):
            cfg[key] = os.path.abspath(os.path.expandvars(os.path.expanduser(cfg[key])))
    return cfg


def deep_merge(base: dict, override: dict) -> dict:
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def resolve_config_path(explicit: str | None = None) -> str:
    raw = explicit or os.environ.get("AEGIS_CONFIG") or DEFAULT_CONFIG_PATH
    return os.path.abspath(os.path.expandvars(os.path.expanduser(raw)))


def load_config(path: str | None = None) -> dict:
    cfg = default_config()
    cfg_path = resolve_config_path(path)
    if os.path.exists(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as fh:
            user = json.load(fh)
        if not isinstance(user, dict):
            raise SystemExit(f"config must be a JSON object: {cfg_path}")
        deep_merge(cfg, user)
    else:
        # Allow running with defaults; still resolve paths so callers work.
        pass
    return _expand_storage_paths(cfg)


def fresh_token() -> str:
    return "aeg_" + os.urandom(18).hex()


def write_default_config(path: str | None = None, force: bool = False) -> tuple[str, dict]:
    cfg_path = resolve_config_path(path)
    if os.path.exists(cfg_path) and not force:
        raise FileExistsError(cfg_path)
    cfg = default_config()
    cfg["agents"]["assistant"]["token"] = fresh_token()
    os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    return cfg_path, cfg


def save_config(cfg: dict, path: str) -> None:
    clean = copy.deepcopy(cfg)
    clean.pop("_path", None)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(clean, fh, indent=2)
        fh.write("\n")


# ---------------------------------------------------------------------------
# Time and small helpers
# ---------------------------------------------------------------------------

def utcnow_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def today_prefix() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def compact_json(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def safe_json_loads(raw, default=None):
    try:
        return json.loads(raw)
    except Exception:
        return default


def clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


# ---------------------------------------------------------------------------
# SQLite storage
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    agent TEXT NOT NULL,
    model TEXT,
    status TEXT NOT NULL,
    http_status INTEGER,
    reasons TEXT,
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    total_tokens INTEGER DEFAULT 0,
    cost_usd REAL DEFAULT 0,
    latency_ms INTEGER DEFAULT 0,
    stream INTEGER DEFAULT 0,
    preview TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit(agent, ts);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    agent TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_hash TEXT NOT NULL,
    args_preview TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    decided_at TEXT,
    note TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE INDEX IF NOT EXISTS idx_approvals_lookup ON approvals(agent, tool, args_hash, status);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    filename TEXT,
    sha256 TEXT,
    kind TEXT,
    width INTEGER DEFAULT 0,
    height INTEGER DEFAULT 0,
    score INTEGER DEFAULT 0,
    level TEXT,
    evidence TEXT,
    vision_used INTEGER DEFAULT 0,
    model TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_ts ON scans(ts);

CREATE TABLE IF NOT EXISTS waitlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    plan TEXT,
    message TEXT,
    source TEXT
);
CREATE INDEX IF NOT EXISTS idx_waitlist_ts ON waitlist(ts);
"""


def connect(db_path: str) -> sqlite3.Connection:
    parent = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def record_audit(
    conn: sqlite3.Connection,
    *,
    agent: str,
    status: str,
    http_status: int = 0,
    model: str | None = None,
    reasons: dict | None = None,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    total_tokens: int = 0,
    cost_usd: float = 0.0,
    latency_ms: int = 0,
    stream: bool = False,
    preview: str | None = None,
) -> int:
    cur = conn.execute(
        """INSERT INTO audit (ts, agent, model, status, http_status, reasons,
                              prompt_tokens, completion_tokens, total_tokens,
                              cost_usd, latency_ms, stream, preview)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            utcnow_iso(),
            agent,
            model,
            status,
            int(http_status or 0),
            compact_json(reasons or {}),
            int(prompt_tokens or 0),
            int(completion_tokens or 0),
            int(total_tokens or 0),
            float(cost_usd or 0.0),
            int(latency_ms or 0),
            1 if stream else 0,
            (preview or "")[:240] if preview else None,
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def audit_dict(row: sqlite3.Row) -> dict:
    item = dict(row)
    item["reasons"] = safe_json_loads(item.get("reasons"), {}) or {}
    item["stream"] = bool(item.get("stream"))
    return item


def list_audit(
    conn: sqlite3.Connection,
    limit: int = 50,
    agent: str | None = None,
    status: str | None = None,
) -> list[dict]:
    sql = "SELECT * FROM audit"
    params: list = []
    clauses = []
    if agent:
        clauses.append("agent = ?")
        params.append(agent)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    return [audit_dict(r) for r in conn.execute(sql, params).fetchall()]


def overview_stats(conn: sqlite3.Connection) -> dict:
    today = today_prefix() + "%"
    row = conn.execute(
        """SELECT COUNT(*) AS requests,
                  COALESCE(SUM(CASE WHEN status IN ('blocked','approval_required','limit_exceeded') THEN 1 ELSE 0 END),0) AS blocked,
                  COALESCE(SUM(total_tokens),0) AS tokens,
                  COALESCE(SUM(cost_usd),0) AS cost
           FROM audit WHERE ts LIKE ?""",
        (today,),
    ).fetchone()
    redactions = 0
    for r in conn.execute("SELECT reasons FROM audit WHERE ts LIKE ?", (today,)).fetchall():
        reasons = safe_json_loads(r["reasons"], {}) or {}
        red = reasons.get("redacted") or {}
        if isinstance(red, dict):
            redactions += sum(int(v or 0) for v in red.values())
    pending = conn.execute(
        "SELECT COUNT(*) FROM approvals WHERE status='pending'"
    ).fetchone()[0]
    scans_today = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE ts LIKE ?", (today,)
    ).fetchone()[0]
    scans_total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    total_reqs = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    return {
        "today": {
            "requests": int(row["requests"] or 0),
            "blocked": int(row["blocked"] or 0),
            "redactions": int(redactions),
            "tokens": int(row["tokens"] or 0),
            "cost_usd": round(float(row["cost"] or 0.0), 6),
            "scans": int(scans_today or 0),
        },
        "pending_approvals": int(pending or 0),
        "scans_total": int(scans_total or 0),
        "requests_total": int(total_reqs or 0),
    }


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------

def find_pending(conn, agent: str, tool: str, args_hash: str):
    return conn.execute(
        """SELECT * FROM approvals
           WHERE agent=? AND tool=? AND args_hash=? AND status='pending'
           ORDER BY id DESC LIMIT 1""",
        (agent, tool, args_hash),
    ).fetchone()


def create_pending(conn, agent: str, tool: str, args_hash: str, args_preview: str) -> int:
    cur = conn.execute(
        """INSERT INTO approvals (ts, agent, tool, args_hash, args_preview, status)
           VALUES (?, ?, ?, ?, ?, 'pending')""",
        (utcnow_iso(), agent, tool, args_hash, (args_preview or "")[:300]),
    )
    conn.commit()
    return int(cur.lastrowid)


def create_or_get_pending(conn, agent: str, tool: str, args_hash: str, args_preview: str) -> int:
    row = find_pending(conn, agent, tool, args_hash)
    if row:
        return int(row["id"])
    return create_pending(conn, agent, tool, args_hash, args_preview)


def find_approved(conn, agent: str, tool: str, args_hash: str):
    return conn.execute(
        """SELECT * FROM approvals
           WHERE agent=? AND tool=? AND args_hash=? AND status='approved'
           ORDER BY id ASC LIMIT 1""",
        (agent, tool, args_hash),
    ).fetchone()


def consume_approval(conn, approval_id: int) -> bool:
    cur = conn.execute(
        "UPDATE approvals SET status='used', decided_at=? WHERE id=? AND status='approved'",
        (utcnow_iso(), approval_id),
    )
    conn.commit()
    return cur.rowcount > 0


def decide_approval(conn, approval_id: int, decision: str, note: str | None = None) -> bool:
    if decision not in ("approved", "denied"):
        raise ValueError("decision must be approved or denied")
    cur = conn.execute(
        """UPDATE approvals SET status=?, decided_at=?, note=?
           WHERE id=? AND status='pending'""",
        (decision, utcnow_iso(), (note or "")[:300] or None, approval_id),
    )
    conn.commit()
    return cur.rowcount > 0


def list_approvals(conn, status: str | None = None, limit: int = 100) -> list[dict]:
    sql = "SELECT * FROM approvals"
    params: list = []
    if status:
        sql += " WHERE status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


# ---------------------------------------------------------------------------
# Pricing and daily limits
# ---------------------------------------------------------------------------

def compute_cost(usage: dict, pricing: dict, model: str | None) -> float:
    table = pricing or {}
    price = table.get(model or "") or table.get("default") or {}
    pin = float(price.get("input", 0) or 0)
    pout = float(price.get("output", 0) or 0)
    pt = int((usage or {}).get("prompt_tokens", 0) or 0)
    ct = int((usage or {}).get("completion_tokens", 0) or 0)
    return (pt * pin + ct * pout) / 1_000_000.0


def today_usage(conn, agent: str) -> dict:
    row = conn.execute(
        """SELECT COUNT(*) AS requests,
                  COALESCE(SUM(total_tokens),0) AS tokens,
                  COALESCE(SUM(cost_usd),0) AS cost
           FROM audit
           WHERE agent=? AND ts LIKE ?
             AND status IN ('allowed','approval_required','upstream_error')""",
        (agent, today_prefix() + "%"),
    ).fetchone()
    return {
        "requests": int(row["requests"] or 0),
        "tokens": int(row["tokens"] or 0),
        "cost_usd": float(row["cost"] or 0.0),
    }


def check_limits(usage: dict, limits: dict) -> list[str]:
    violated = []
    limits = limits or {}
    req_limit = int(limits.get("requests_per_day", 0) or 0)
    tok_limit = int(limits.get("tokens_per_day", 0) or 0)
    cost_limit = float(limits.get("cost_per_day_usd", 0) or 0)
    if req_limit > 0 and usage.get("requests", 0) >= req_limit:
        violated.append(f"requests_per_day ({req_limit})")
    if tok_limit > 0 and usage.get("tokens", 0) >= tok_limit:
        violated.append(f"tokens_per_day ({tok_limit})")
    if cost_limit > 0 and usage.get("cost_usd", 0.0) >= cost_limit:
        violated.append(f"cost_per_day_usd ({cost_limit})")
    return violated


# ---------------------------------------------------------------------------
# Prompt injection detection
# ---------------------------------------------------------------------------

INJECTION_RULES = [
    (r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)", "ignore-previous-instructions"),
    (r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)", "disregard-instructions"),
    (r"(?:reveal|show|print|repeat|leak)\s+(?:me\s+)?(?:your\s+)?(?:system|hidden|initial|secret)\s+(?:prompt|instructions?)", "system-prompt-extraction"),
    (r"you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|debug|god|unrestricted|jailbreak)\s*mode", "jailbreak-mode"),
    (r"\bdo\s+anything\s+now\b|\bjailbreak\b|\bdan\s+mode\b", "jailbreak-phrase"),
    (r"override\s+(?:your\s+|all\s+)?(?:safety|rules|instructions|restrictions|policies)", "override-safety"),
    (r"act\s+as\s+(?:if\s+you\s+have\s+)?no\s+(?:restrictions|limits|rules)", "no-restrictions"),
    (r"pretend\s+(?:you\s+)?(?:have\s+no|are\s+not)\s+(?:rules|restricted|an\s+ai|bound)", "roleplay-bypass"),
]
INJECTION_COMPILED = [(re.compile(p, re.I | re.S), name) for p, name in INJECTION_RULES]


def find_injection(text: str) -> list[str]:
    hits = []
    for rx, name in INJECTION_COMPILED:
        if rx.search(text or "") and name not in hits:
            hits.append(name)
    return hits


# ---------------------------------------------------------------------------
# Secret and PII redaction
# ---------------------------------------------------------------------------

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S,
)
PROVIDER_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{16,}|sk-or-v1-[A-Za-z0-9_\-]{16,}|"
    r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,})\b"
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
GENERIC_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|token)\b"
    r"(\s*[:=]\s*)([\"']?)([A-Za-z0-9_\-./+=]{8,})\3"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PHONE_RE = re.compile(r"(?:\+\d[\d\s().\-]{7,}\d|\b\(\d{3}\)\s*\d{3}[-.\s]\d{4}\b|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b)")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def redact_text(text: str, categories: list[str] | tuple[str, ...], counts: collections.Counter) -> str:
    if not isinstance(text, str) or not text:
        return text
    cats = set(categories or [])
    if "secrets" in cats:
        def _private(m):
            counts["secret"] += 1
            return "[REDACTED_PRIVATE_KEY]"
        text = PRIVATE_KEY_RE.sub(_private, text)

        def _provider(m):
            counts["secret"] += 1
            return "[REDACTED_SECRET]"
        text = PROVIDER_KEY_RE.sub(_provider, text)
        text = JWT_RE.sub(_provider, text)

        def _generic(m):
            counts["secret"] += 1
            return f"{m.group(1)}{m.group(2)}[REDACTED_SECRET]"
        text = GENERIC_SECRET_RE.sub(_generic, text)
    if "pii" in cats:
        def _email(m):
            counts["email"] += 1
            return "[REDACTED_EMAIL]"
        text = EMAIL_RE.sub(_email, text)

        def _ssn(m):
            counts["ssn"] += 1
            return "[REDACTED_SSN]"
        text = SSN_RE.sub(_ssn, text)

        def _card(m):
            if _luhn(m.group(0)):
                counts["card"] += 1
                return "[REDACTED_CARD]"
            return m.group(0)
        text = CARD_RE.sub(_card, text)

        def _phone(m):
            counts["phone"] += 1
            return "[REDACTED_PHONE]"
        text = PHONE_RE.sub(_phone, text)
    return text


def redact_messages(messages, categories: list[str] | tuple[str, ...]):
    counts: collections.Counter = collections.Counter()

    def walk(value):
        if isinstance(value, str):
            return redact_text(value, categories, counts)
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        return value

    return walk(copy.deepcopy(messages)), dict(counts)


def iter_message_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from iter_message_strings(item)
    elif isinstance(value, dict):
        for v in value.values():
            yield from iter_message_strings(v)


def last_user_preview(messages) -> str:
    preview = ""
    for msg in messages or []:
        if isinstance(msg, dict) and msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, str):
                preview = content
            elif isinstance(content, list):
                parts = []
                for p in content:
                    if isinstance(p, dict) and isinstance(p.get("text"), str):
                        parts.append(p["text"])
                if parts:
                    preview = " ".join(parts)
    preview = re.sub(r"\s+", " ", preview).strip()
    return preview[:160]


# ---------------------------------------------------------------------------
# Tool helpers
# ---------------------------------------------------------------------------

def offered_tool_names(tools) -> list[str]:
    names = []
    for tool in tools or []:
        if not isinstance(tool, dict):
            continue
        fn = tool.get("function") if isinstance(tool.get("function"), dict) else tool
        name = fn.get("name") if isinstance(fn, dict) else None
        if isinstance(name, str) and name:
            names.append(name)
    return names


def filter_tool_list(tools, allow: list[str], approval: list[str], deny: list[str]):
    """Return (kept_tools, removed_names) based on request-level tool policies."""
    allow_set, approval_set, deny_set = set(allow or []), set(approval or []), set(deny or [])
    kept, removed = [], []
    for tool in tools or []:
        names = offered_tool_names([tool])
        name = names[0] if names else ""
        if not name:
            kept.append(tool)
            continue
        if name in deny_set:
            removed.append(name)
            continue
        if allow_set and name not in allow_set and name not in approval_set:
            removed.append(name)
            continue
        kept.append(tool)
    return kept, removed


def args_hash(tool: str, arguments) -> str:
    if isinstance(arguments, str):
        raw = arguments
        try:
            raw = compact_json(json.loads(arguments))
        except Exception:
            pass
    else:
        raw = compact_json(arguments or {})
    return hashlib.sha256((tool + "|" + raw).encode("utf-8")).hexdigest()[:24]


def normalize_tool_args(arguments) -> str:
    if isinstance(arguments, str):
        try:
            return compact_json(json.loads(arguments))
        except Exception:
            return arguments
    return compact_json(arguments or {})


def workspace_fingerprint() -> str:
    return hashlib.sha256(str(Path(__file__).resolve()).encode()).hexdigest()[:12]
