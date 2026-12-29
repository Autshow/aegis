#!/usr/bin/env python3
"""Aegis - an AI firewall for companies.

Two modules in one local service:
  * Guard      - authenticate AI agents, inspect/redact/sanitise requests,
                 route them through drox, gate tool calls behind approvals,
                 enforce daily limits and record everything in an audit log.
  * Authentic  - scan images for AI-generation evidence and return a
                 transparent risk score with the reasons behind it.

Zero third-party dependencies (Pillow is used only if installed).
"""

from __future__ import annotations

import argparse
import base64
import csv
import hmac
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis_core import (
    DEFAULT_CONFIG_PATH,
    VERSION,
    check_limits,
    compute_cost,
    connect,
    decide_approval,
    find_injection,
    list_approvals,
    list_audit,
    load_config,
    overview_stats,
    record_audit,
    resolve_config_path,
    today_usage,
    utcnow_iso,
    write_default_config,
)
from authentic import analyze_image, list_scans, scan_and_store, scan_stats
from guard import (
    authenticate_agent,
    evaluate_response_tools,
    extract_response_usage,
    model_allowed,
    prepare_request,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DASHBOARD_PATH = os.path.join(BASE_DIR, "dashboard.html")
AGENT_PUBLIC_FIELDS = ("models", "tools", "redact", "injection", "limits")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def err_body(code: str, message: str, **extra) -> dict:
    err = {"message": message, "type": "aegis_" + code, "code": code}
    err.update(extra)
    return {"error": err}


def elapsed_ms(start: float) -> int:
    return max(0, int((time.monotonic() - start) * 1000))


def mask_token(token: str) -> str:
    token = str(token or "")
    if len(token) <= 12:
        return token[:2] + "…" if token else ""
    return token[:10] + "…" + token[-4:]


def public_agent(name: str, policy: dict) -> dict:
    out = {"name": name}
    for field in AGENT_PUBLIC_FIELDS:
        out[field] = policy.get(field)
    out["token"] = mask_token(policy.get("token"))
    return out


def upstream_headers(cfg: dict) -> dict:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    env_name = str(cfg.get("upstream_api_key_env") or "")
    key = os.environ.get(env_name, "") if env_name else ""
    if key:
        headers["Authorization"] = "Bearer " + key
    return headers


def bearer_token(header_value: str | None) -> str:
    if not header_value:
        return ""
    parts = header_value.strip().split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


class BodyTooLarge(Exception):
    pass


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class AegisHandler(BaseHTTPRequestHandler):
    server_version = "Aegis/" + VERSION

    # -- plumbing ----------------------------------------------------------

    def log_message(self, fmt, *args):
        if getattr(self.server, "verbose", False):
            sys.stderr.write("[aegis] " + (fmt % args) + "\n")

    def _conn(self):
        return connect(self.server.cfg["db"])

    def _admin_ok(self) -> bool:
        expected = str(self.server.cfg.get("admin_token") or "")
        if not expected:
            return True
        token = bearer_token(self.headers.get("Authorization"))
        return bool(token) and hmac.compare_digest(expected, token)

    def _send_bytes(self, status: int, body: bytes, content_type: str,
                    headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (headers or {}).items():
            self.send_header(key, str(value))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_json(self, status: int, obj, headers: dict | None = None) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", headers)

    def _send_error_json(self, status: int, code: str, message: str,
                         headers: dict | None = None, **extra) -> None:
        self._send_json(status, err_body(code, message, **extra), headers)

    def _require_admin(self) -> bool:
        if self._admin_ok():
            return True
        self._send_error_json(401, "unauthorized",
                              "Missing or invalid admin token (Authorization: Bearer <admin_token>)")
        return False

    def _read_body(self, limit: int) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > limit:
            raise BodyTooLarge(f"request body exceeds {limit} bytes")
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _read_json(self, limit: int):
        raw = self._read_body(limit)
        if not raw:
            raise ValueError("empty request body")
        return json.loads(raw.decode("utf-8", "replace"))

    # -- GET ---------------------------------------------------------------

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path.rstrip("/") or "/"
        query = urllib.parse.parse_qs(parsed.query)
        cfg = self.server.cfg

        if route == "/health":
            self._send_json(200, {"status": "ok", "service": "aegis",
                                  "version": VERSION})
            return
        if route in ("/", "/index.html", "/dashboard"):
            try:
                with open(DASHBOARD_PATH, "r", encoding="utf-8") as fh:
                    html = fh.read()
            except OSError:
                html = "<h1>Aegis</h1><p>dashboard.html is missing.</p>"
            self._send_bytes(200, html.encode("utf-8"), "text/html; charset=utf-8")
            return
        if route == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        if route == "/v1/models":
            # Convenience: list the agent's configured model access.
            agent = authenticate_agent(cfg, self.headers.get("Authorization"))
            if not agent:
                self._send_error_json(401, "invalid_agent_token",
                                      "Missing or invalid agent token")
                return
            name, policy = agent
            models = policy.get("models") or ["*"]
            self._send_json(200, {"object": "list", "agent": name,
                                  "data": [{"id": m, "object": "model"} for m in models]})
            return

        if route == "/api/overview":
            if not self._require_admin():
                return
            conn = self._conn()
            try:
                payload = {
                    "service": "aegis",
                    "version": VERSION,
                    "config_path": self.server.config_path,
                    "upstream_url": cfg.get("upstream_url"),
                    "stats": overview_stats(conn),
                    "scans": scan_stats(conn),
                    "audit": list_audit(conn, limit=25),
                    "approvals": list_approvals(conn, status="pending", limit=25),
                    "recent_scans": list_scans(conn, limit=10),
                    "agents": [public_agent(n, p) for n, p in (cfg.get("agents") or {}).items()],
                }
            finally:
                conn.close()
            self._send_json(200, payload)
            return

        if route == "/api/audit":
            if not self._require_admin():
                return
            limit = _int_query(query, "limit", 50, 1, 500)
            agent = (query.get("agent") or [None])[0]
            status = (query.get("status") or [None])[0]
            conn = self._conn()
            try:
                rows = list_audit(conn, limit=limit, agent=agent, status=status)
            finally:
                conn.close()
            self._send_json(200, {"audit": rows})
            return

        if route == "/api/approvals":
            if not self._require_admin():
                return
            status = (query.get("status") or [None])[0]
            limit = _int_query(query, "limit", 100, 1, 500)
            conn = self._conn()
            try:
                rows = list_approvals(conn, status=status, limit=limit)
            finally:
                conn.close()
            self._send_json(200, {"approvals": rows})
            return

        if route == "/api/scans":
            if not self._require_admin():
                return
            limit = _int_query(query, "limit", 25, 1, 200)
            conn = self._conn()
            try:
                rows = list_scans(conn, limit=limit)
            finally:
                conn.close()
            self._send_json(200, {"scans": rows})
            return

        if route == "/api/config":
            if not self._require_admin():
                return
            self._send_json(200, {
                "service": "aegis",
                "version": VERSION,
                "config_path": self.server.config_path,
                "host": cfg.get("host"),
                "port": cfg.get("port"),
                "upstream_url": cfg.get("upstream_url"),
                "vision": cfg.get("vision"),
                "pricing": cfg.get("pricing"),
                "agents": [public_agent(n, p) for n, p in (cfg.get("agents") or {}).items()],
            })
            return

        if route in ("/site", "/landing"):
            landing = os.path.join(BASE_DIR, "docs", "index.html")
            try:
                with open(landing, "rb") as fh:
                    html = fh.read()
            except OSError:
                self._send_error_json(404, "not_found", "Landing page not installed")
                return
            self._send_bytes(200, html, "text/html; charset=utf-8")
            return

        if route == "/api/waitlist":
            if not self._require_admin():
                return
            limit = _int_query(query, "limit", 200, 1, 1000)
            conn = self._conn()
            try:
                rows = [dict(r) for r in conn.execute(
                    "SELECT id, ts, email, plan, message, source FROM waitlist "
                    "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
                total = int(conn.execute("SELECT COUNT(*) FROM waitlist").fetchone()[0])
            finally:
                conn.close()
            self._send_json(200, {"total": total, "waitlist": rows})
            return

        if route == "/api/waitlist.csv":
            if not self._require_admin():
                return
            conn = self._conn()
            try:
                rows = conn.execute(
                    "SELECT id, ts, email, plan, message, source FROM waitlist ORDER BY id").fetchall()
            finally:
                conn.close()
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["id", "timestamp", "email", "plan", "message", "source"])
            for row in rows:
                writer.writerow([row["id"], row["ts"], row["email"], row["plan"] or "",
                                 row["message"] or "", row["source"] or ""])
            self._send_bytes(200, buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8",
                             {"Content-Disposition": 'attachment; filename="aegis-waitlist.csv"'})
            return

        self._send_error_json(404, "not_found", f"No route for GET {parsed.path}")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- POST --------------------------------------------------------------

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path.rstrip("/") or "/"
        query = urllib.parse.parse_qs(parsed.query)
        cfg = self.server.cfg
        limit = int(cfg.get("max_body_bytes") or 10 * 1024 * 1024)

        if route in ("/v1/chat/completions", "/chat/completions"):
            self._handle_chat(cfg, limit)
            return
        if route in ("/v1/scan", "/api/scan", "/scan"):
            self._handle_scan(cfg, query, limit)
            return
        if route == "/api/waitlist":
            self._handle_waitlist_signup(limit)
            return
        if route == "/api/check":
            if not self._require_admin():
                return
            self._handle_check(cfg, limit)
            return
        match = re.match(r"^/api/approvals/(\d+)/(decide|approve|deny)$", route)
        if match:
            self._handle_decide(int(match.group(1)), match.group(2), limit)
            return

        self._send_error_json(404, "not_found", f"No route for POST {parsed.path}")

    # -- Guard proxy -------------------------------------------------------

    def _handle_chat(self, cfg: dict, limit: int) -> None:
        start = time.monotonic()
        agent_info = authenticate_agent(cfg, self.headers.get("Authorization"))
        if not agent_info:
            self._send_error_json(401, "invalid_agent_token",
                                  "Missing or invalid agent token. Send Authorization: Bearer <agent token>.")
            return
        agent, policy = agent_info
        conn = self._conn()
        try:
            try:
                payload = self._read_json(limit)
            except BodyTooLarge as exc:
                self._send_error_json(413, "body_too_large", str(exc))
                return
            except Exception:
                record_audit(conn, agent=agent, status="error", http_status=400,
                             reasons={"error": "invalid_json"}, latency_ms=elapsed_ms(start))
                self._send_error_json(400, "invalid_json", "Request body must be valid JSON")
                return
            if not isinstance(payload, dict):
                self._send_error_json(400, "invalid_request", "Request body must be a JSON object")
                return

            requested_model = str(payload.get("model") or "auto")
            stream = bool(payload.get("stream"))
            messages = payload.get("messages")
            preview = ""
            if isinstance(messages, list):
                # local import avoids a circular-friendly surface; helper is tiny
                from aegis_core import last_user_preview
                preview = last_user_preview(messages)

            if not model_allowed(policy, requested_model):
                reasons = {"model_not_allowed": requested_model}
                record_audit(conn, agent=agent, status="blocked", http_status=403,
                             model=requested_model, reasons=reasons,
                             latency_ms=elapsed_ms(start), stream=stream, preview=preview)
                self._send_error_json(403, "model_not_allowed",
                                      f"Agent '{agent}' is not allowed to use model '{requested_model}'",
                                      model=requested_model)
                return

            usage_now = today_usage(conn, agent)
            violated = check_limits(usage_now, policy.get("limits") or {})
            if violated:
                reasons = {"limits": violated, "usage": usage_now}
                record_audit(conn, agent=agent, status="limit_exceeded", http_status=429,
                             model=requested_model, reasons=reasons,
                             latency_ms=elapsed_ms(start), stream=stream, preview=preview)
                self._send_error_json(429, "limit_exceeded",
                                      "Daily limit reached: " + ", ".join(violated),
                                      limits=violated)
                return

            prepared = prepare_request(payload, policy, agent)
            reasons = dict(prepared.get("reasons") or {})
            preview = prepared.get("preview") or preview
            if prepared.get("blocked"):
                err = prepared["blocked"].get("error") or {}
                code = str(err.get("code") or "blocked")
                http_status = 400 if code == "invalid_request" else 403
                record_audit(conn, agent=agent, status="blocked", http_status=http_status,
                             model=requested_model, reasons=reasons,
                             latency_ms=elapsed_ms(start), stream=stream, preview=preview)
                self._send_json(http_status, prepared["blocked"])
                return

            sanitized = prepared["payload"]
            if stream:
                self._forward_stream(conn, cfg, sanitized, agent, policy,
                                     requested_model, preview, reasons, start)
            else:
                self._forward_json(conn, cfg, sanitized, agent, policy,
                                   requested_model, preview, reasons, start)
        finally:
            conn.close()

    def _upstream_request(self, cfg: dict, payload: dict):
        url = str(cfg.get("upstream_url") or "http://127.0.0.1:8787").rstrip("/") \
            + "/v1/chat/completions"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST",
                                     headers=upstream_headers(cfg))
        timeout = float(cfg.get("timeout_seconds") or 120)
        return urllib.request.urlopen(req, timeout=timeout)

    def _forward_json(self, conn, cfg, payload, agent, policy,
                      requested_model, preview, reasons, start) -> None:
        try:
            with self._upstream_request(cfg, payload) as resp:
                raw = resp.read()
                upstream_status = int(getattr(resp, "status", 200) or 200)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            try:
                err_raw = exc.read()[:8000]
            except Exception:
                err_raw = b""
            snippet = err_raw.decode("utf-8", "replace")[:500]
            rec_reasons = dict(reasons)
            rec_reasons.update({"upstream_status": exc.code, "upstream_error": snippet})
            rec_id = record_audit(conn, agent=agent, status="upstream_error",
                                  http_status=int(exc.code), model=requested_model,
                                  reasons=rec_reasons, latency_ms=elapsed_ms(start),
                                  stream=False, preview=preview)
            headers = {"X-Aegis-Agent": agent, "X-Aegis-Audit-Id": str(rec_id)}
            try:
                relay = json.loads(err_raw.decode("utf-8", "replace"))
            except Exception:
                relay = None
            if isinstance(relay, dict):
                self._send_json(int(exc.code), relay, headers)
            else:
                self._send_error_json(int(exc.code), "upstream_error",
                                      f"Upstream returned HTTP {exc.code}", headers)
            return
        except Exception as exc:
            rec_reasons = dict(reasons)
            rec_reasons["upstream_error"] = str(exc)[:300]
            rec_id = record_audit(conn, agent=agent, status="upstream_error",
                                  http_status=502, model=requested_model,
                                  reasons=rec_reasons, latency_ms=elapsed_ms(start),
                                  stream=False, preview=preview)
            self._send_error_json(502, "upstream_unreachable",
                                  f"Could not reach upstream gateway: {exc}",
                                  {"X-Aegis-Agent": agent,
                                   "X-Aegis-Audit-Id": str(rec_id)})
            return

        try:
            resp_obj = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            rec_id = record_audit(conn, agent=agent, status="allowed",
                                  http_status=upstream_status, model=requested_model,
                                  reasons=reasons, latency_ms=elapsed_ms(start),
                                  stream=False, preview=preview)
            self._send_bytes(upstream_status, raw,
                             resp_headers.get("content-type", "application/octet-stream"),
                             {"X-Aegis-Agent": agent, "X-Aegis-Audit-Id": str(rec_id)})
            return

        if not isinstance(resp_obj, dict):
            resp_obj = {"data": resp_obj}
        usage, returned_model = extract_response_usage(resp_obj)
        model_name = returned_model or requested_model
        tool_eval = evaluate_response_tools(resp_obj, agent, policy, conn)
        cost = compute_cost(usage, cfg.get("pricing") or {}, model_name)
        rec_reasons = dict(reasons)
        base_headers = {"X-Aegis-Agent": agent}
        for key in ("x-drox-provider", "x-drox-model", "x-drox-attempts", "x-drox-latency-ms"):
            if key in resp_headers:
                base_headers["-".join(p.capitalize() for p in key.split("-"))] = resp_headers[key]

        action = tool_eval.get("action")
        if action in ("denied", "approval"):
            rec_reasons.update(tool_eval.get("reasons") or {})
            is_denied = action == "denied"
            status_name = "tool_denied" if is_denied else "approval_required"
            rec_id = record_audit(
                conn, agent=agent, status=status_name, http_status=403, model=model_name,
                reasons=rec_reasons,
                prompt_tokens=usage["prompt_tokens"],
                completion_tokens=usage["completion_tokens"],
                total_tokens=usage["total_tokens"],
                cost_usd=cost, latency_ms=elapsed_ms(start), stream=False, preview=preview,
            )
            extra = {"tool": tool_eval.get("tool"), "audit_id": rec_id}
            if tool_eval.get("approval_id") is not None:
                extra["approval_id"] = tool_eval.get("approval_id")
            base_headers["X-Aegis-Audit-Id"] = str(rec_id)
            base_headers["X-Aegis-Status"] = status_name
            self._send_json(403, err_body(status_name, tool_eval.get("message") or status_name, **extra),
                            base_headers)
            return

        if tool_eval.get("reasons"):
            rec_reasons.update(tool_eval["reasons"])
        rec_id = record_audit(
            conn, agent=agent, status="allowed", http_status=upstream_status,
            model=model_name, reasons=rec_reasons,
            prompt_tokens=usage["prompt_tokens"],
            completion_tokens=usage["completion_tokens"],
            total_tokens=usage["total_tokens"], cost_usd=cost,
            latency_ms=elapsed_ms(start), stream=False, preview=preview,
        )
        base_headers.update({"X-Aegis-Audit-Id": str(rec_id), "X-Aegis-Status": "allowed"})
        self._send_json(upstream_status, resp_obj, base_headers)

    def _forward_stream(self, conn, cfg, payload, agent, policy,
                        requested_model, preview, reasons, start) -> None:
        try:
            resp = self._upstream_request(cfg, payload)
        except urllib.error.HTTPError as exc:
            try:
                err_raw = exc.read()[:8000]
            except Exception:
                err_raw = b""
            rec_reasons = dict(reasons)
            rec_reasons.update({"upstream_status": exc.code,
                                "upstream_error": err_raw.decode("utf-8", "replace")[:500]})
            rec_id = record_audit(conn, agent=agent, status="upstream_error",
                                  http_status=int(exc.code), model=requested_model,
                                  reasons=rec_reasons, latency_ms=elapsed_ms(start),
                                  stream=True, preview=preview)
            try:
                relay = json.loads(err_raw.decode("utf-8", "replace"))
            except Exception:
                relay = None
            headers = {"X-Aegis-Agent": agent, "X-Aegis-Audit-Id": str(rec_id)}
            if isinstance(relay, dict):
                self._send_json(int(exc.code), relay, headers)
            else:
                self._send_error_json(int(exc.code), "upstream_error",
                                      f"Upstream returned HTTP {exc.code}", headers)
            return
        except Exception as exc:
            rec_reasons = dict(reasons)
            rec_reasons["upstream_error"] = str(exc)[:300]
            rec_id = record_audit(conn, agent=agent, status="upstream_error",
                                  http_status=502, model=requested_model,
                                  reasons=rec_reasons, latency_ms=elapsed_ms(start),
                                  stream=True, preview=preview)
            self._send_error_json(502, "upstream_unreachable",
                                  f"Could not reach upstream gateway: {exc}",
                                  {"X-Aegis-Agent": agent,
                                   "X-Aegis-Audit-Id": str(rec_id)})
            return

        self.send_response(200)
        self.send_header("Content-Type", resp.headers.get("Content-Type", "text/event-stream"))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Aegis-Agent", agent)
        self.send_header("X-Aegis-Status", "allowed")
        self.send_header("Connection", "close")
        self.end_headers()

        usage: dict = {}
        model_returned = ""
        chars = 0
        stream_error = None
        interrupted = False
        try:
            for raw_line in resp:
                line = raw_line.decode("utf-8", "replace")
                if line.startswith("data:"):
                    data_part = line[5:].strip()
                    if data_part and data_part != "[DONE]":
                        try:
                            obj = json.loads(data_part)
                        except Exception:
                            obj = None
                        if isinstance(obj, dict):
                            if obj.get("model"):
                                model_returned = str(obj["model"])
                            if isinstance(obj.get("usage"), dict):
                                usage = obj["usage"]
                            for choice in obj.get("choices") or []:
                                if isinstance(choice, dict):
                                    delta = choice.get("delta") or {}
                                    content = delta.get("content")
                                    if isinstance(content, str):
                                        chars += len(content)
                try:
                    self.wfile.write(raw_line)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError) as exc:
                    interrupted = True
                    stream_error = str(exc)
                    break
        except Exception as exc:
            stream_error = str(exc)
        finally:
            try:
                resp.close()
            except Exception:
                pass

        prompt_tokens = int(usage.get("prompt_tokens", 0) or 0)
        completion_tokens = int(usage.get("completion_tokens", 0) or 0)
        total_tokens = int(usage.get("total_tokens", 0) or 0)
        estimated = False
        if completion_tokens <= 0 and chars > 0:
            completion_tokens = max(1, chars // 4)
            estimated = True
        if prompt_tokens <= 0:
            try:
                prompt_tokens = max(0, len(json.dumps(payload.get("messages") or [])) // 4)
            except Exception:
                prompt_tokens = 0
        if total_tokens <= 0:
            total_tokens = prompt_tokens + completion_tokens

        model_name = model_returned or requested_model
        cost = compute_cost({
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens,
        }, cfg.get("pricing") or {}, model_name)
        rec_reasons = dict(reasons)
        if estimated:
            rec_reasons["usage_estimated"] = True
        if stream_error:
            rec_reasons["stream_error"] = stream_error[:200]
        status = "allowed"
        if interrupted:
            status = "stream_interrupted"
        elif stream_error:
            status = "upstream_error"
        record_audit(
            conn, agent=agent, status=status, http_status=200, model=model_name,
            reasons=rec_reasons,
            prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
            total_tokens=total_tokens, cost_usd=cost,
            latency_ms=elapsed_ms(start), stream=True, preview=preview,
        )

    # -- Authentic ---------------------------------------------------------

    def _handle_scan(self, cfg: dict, query: dict, limit: int) -> None:
        if not self._require_admin():
            return
        try:
            raw = self._read_body(limit)
        except BodyTooLarge as exc:
            self._send_error_json(413, "body_too_large", str(exc))
            return
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        filename = self.headers.get("X-Filename") or (query.get("filename") or ["upload"])[0]
        use_vision = (query.get("vision") or ["1"])[0].lower() not in ("0", "false", "no", "off")
        vision_model = (query.get("model") or [None])[0]
        if ctype == "application/json":
            try:
                payload = json.loads(raw.decode("utf-8", "replace"))
                if not isinstance(payload, dict):
                    raise ValueError("JSON body must be an object")
                b64 = payload.get("image_base64") or payload.get("data")
                if not b64:
                    raise ValueError("image_base64 is required")
                data = base64.b64decode(b64)
                if payload.get("filename"):
                    filename = str(payload["filename"])
                if payload.get("vision") is False:
                    use_vision = False
                if payload.get("model"):
                    vision_model = str(payload["model"])
            except Exception as exc:
                self._send_error_json(400, "invalid_request", f"Invalid image payload: {exc}")
                return
        else:
            data = raw
        if not data:
            self._send_error_json(400, "empty_image", "No image bytes were provided")
            return
        filename = os.path.basename(str(filename or "upload"))[:120] or "upload"
        conn = self._conn()
        try:
            try:
                result = scan_and_store(conn, data, filename, cfg,
                                        use_vision=use_vision, vision_model=vision_model)
            except ValueError as exc:
                self._send_error_json(400, "scan_failed", str(exc))
                return
            except Exception as exc:
                self._send_error_json(500, "scan_failed", f"Scan failed: {exc}")
                return
        finally:
            conn.close()
        self._send_json(200, result)

    def _handle_waitlist_signup(self, limit: int) -> None:
        cors = {"Access-Control-Allow-Origin": "*"}
        try:
            payload = self._read_json(min(limit, 32 * 1024))
        except BodyTooLarge:
            self._send_json(413, err_body("body_too_large", "Request body is too large"), cors)
            return
        except Exception:
            self._send_json(400, err_body("invalid_json", "Body must be valid JSON"), cors)
            return
        if not isinstance(payload, dict):
            self._send_json(400, err_body("invalid_request", "Body must be a JSON object"), cors)
            return
        email = str(payload.get("email") or "").strip().lower()[:254]
        plan = str(payload.get("plan") or "Not sure").strip()[:80]
        message = str(payload.get("message") or "").strip()[:1500]
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$", email):
            self._send_json(400, err_body("invalid_email", "Please enter a valid email address"), cors)
            return
        conn = self._conn()
        try:
            existing = conn.execute("SELECT id FROM waitlist WHERE email=?", (email,)).fetchone()
            now = utcnow_iso()
            if existing:
                conn.execute(
                    "UPDATE waitlist SET ts=?, plan=?, message=? WHERE id=?",
                    (now, plan, message, int(existing["id"])),
                )
                status = "updated"
                entry_id = int(existing["id"])
            else:
                cur = conn.execute(
                    "INSERT INTO waitlist (ts, email, plan, message, source) VALUES (?,?,?,?,?)",
                    (now, email, plan, message, "website"),
                )
                status = "added"
                entry_id = int(cur.lastrowid)
            conn.commit()
        finally:
            conn.close()
        self._send_json(200, {"ok": True, "status": status, "id": entry_id,
                              "message": "You're on the list."}, cors)

    def _handle_check(self, cfg: dict, limit: int) -> None:
        try:
            payload = self._read_json(min(limit, 64 * 1024))
        except Exception:
            self._send_error_json(400, "invalid_json", "Body must be valid JSON")
            return
        message = str((payload or {}).get("message") or "").strip()
        if not message:
            self._send_error_json(400, "invalid_request", "message is required")
            return
        agents = cfg.get("agents") or {}
        if not agents:
            self._send_error_json(400, "no_agents", "No agents configured")
            return
        agent_name, policy = next(iter(agents.items()))
        test_payload = {
            "model": str((payload or {}).get("model") or "auto"),
            "messages": [{"role": "user", "content": message}],
            "stream": False,
        }
        prepared = prepare_request(test_payload, policy or {}, agent_name)
        blocked = prepared.get("blocked")
        sanitized = (prepared.get("payload") or {}).get("messages") or []
        clean_preview = ""
        if sanitized and isinstance(sanitized[-1], dict):
            clean_preview = str(sanitized[-1].get("content") or "")[:400]
        self._send_json(200, {
            "status": "blocked" if blocked else "allowed",
            "agent": agent_name,
            "reasons": prepared.get("reasons") or {},
            "blocked": blocked,
            "preview": clean_preview,
        })

    def _handle_decide(self, approval_id: int, action: str, limit: int) -> None:
        if not self._require_admin():
            return
        decision = {"approve": "approved", "deny": "denied"}.get(action, "")
        note = ""
        try:
            raw = self._read_body(limit)
            if raw:
                payload = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(payload, dict):
                    decision = str(payload.get("decision") or payload.get("status") or decision)
                    note = str(payload.get("note") or "")
        except Exception:
            self._send_error_json(400, "invalid_json", "Decision body must be valid JSON")
            return
        if decision not in ("approved", "denied"):
            self._send_error_json(400, "invalid_decision",
                                  "decision must be 'approved' or 'denied'")
            return
        conn = self._conn()
        try:
            ok = decide_approval(conn, approval_id, decision, note or None)
        finally:
            conn.close()
        if not ok:
            self._send_error_json(404, "approval_not_found",
                                  f"No pending approval #{approval_id}")
            return
        self._send_json(200, {"ok": True, "id": approval_id, "status": decision})


def _int_query(query: dict, name: str, default: int, low: int, high: int) -> int:
    try:
        value = int((query.get(name) or [default])[0])
    except (TypeError, ValueError):
        value = default
    return max(low, min(high, value))


class AegisHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, cfg, config_path, verbose=False):
        self.cfg = cfg
        self.config_path = config_path
        self.verbose = verbose
        super().__init__(addr, AegisHandler)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _print_stats(cfg_path: str, cfg: dict, conn) -> None:
    stats = overview_stats(conn)
    scans = scan_stats(conn)
    today = stats["today"]
    print(f"Aegis {VERSION}  config: {cfg_path}")
    print(f"Upstream gateway: {cfg.get('upstream_url')}")
    print()
    print(f"Today      {today['requests']} requests · {today['blocked']} blocked · "
          f"{today['redactions']} redactions · {today['tokens']} tokens · "
          f"${today['cost_usd']:.4f}")
    print(f"Scans      {scans['total']} total · {scans['high']} high · "
          f"{scans['medium']} medium · {scans['low']} low"
          f" ({today['scans']} today)")
    print(f"Approvals  {stats['pending_approvals']} pending")
    agents = cfg.get("agents") or {}
    print(f"Agents     {', '.join(agents.keys()) if agents else 'none configured'}")


def cmd_init(args) -> int:
    try:
        path, cfg = write_default_config(args.config, force=args.force)
    except FileExistsError as exc:
        print(f"aegis: config already exists: {exc}. Use --force to overwrite.", file=sys.stderr)
        return 1
    cfg = load_config(path)  # expand ~ paths before touching the database
    conn = connect(cfg["db"])
    conn.close()
    agent_name = next(iter(cfg.get("agents") or {"assistant": {}}))
    token = cfg["agents"][agent_name]["token"]
    host = cfg.get("host") or "127.0.0.1"
    port = cfg.get("port") or 8790
    print(f"Wrote {path}")
    print(f"Database: {cfg['db']}")
    print()
    print(f"Agent '{agent_name}' token: {token}")
    print("Keep this token secret - it is what your AI agents send to Aegis.")
    print()
    print("Next:")
    print(f"  1. aegis serve                       # dashboard at http://{host}:{port}/")
    print(f"  2. aegis scan image.png              # scan a file for AI-generation evidence")
    print("  3. Point your agent at "
          f"http://{host}:{port}/v1/chat/completions")
    print("     Authorization: Bearer " + token)
    print("     model: auto")
    print("  (drox should be running on " + str(cfg.get("upstream_url")) + ")")
    return 0


def cmd_serve(args) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(args.config)
    if not os.path.exists(cfg_path):
        print(f"aegis: no config at {cfg_path}. Run `aegis init` first.", file=sys.stderr)
        return 1
    host = args.host or cfg.get("host") or "127.0.0.1"
    port = int(args.port or cfg.get("port") or 8790)
    cfg["host"] = host
    cfg["port"] = port
    conn = connect(cfg["db"])
    conn.close()
    try:
        server = AegisHTTPServer((host, port), cfg, cfg_path, verbose=args.verbose)
    except OSError as exc:
        print(f"aegis: cannot bind {host}:{port}: {exc}", file=sys.stderr)
        return 1
    print(f"Aegis {VERSION} listening on http://{host}:{port}")
    print(f"Dashboard : http://{host}:{port}/")
    print(f"Agent API : http://{host}:{port}/v1/chat/completions")
    print(f"Upstream  : {cfg.get('upstream_url')}")
    print(f"Agents    : {', '.join((cfg.get('agents') or {}).keys())}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Aegis.")
    finally:
        server.server_close()
    return 0


def cmd_status(args) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(args.config)
    conn = connect(cfg["db"])
    try:
        if args.json:
            out = {"config_path": cfg_path, "upstream_url": cfg.get("upstream_url"),
                   "stats": overview_stats(conn), "scans": scan_stats(conn)}
            print(json.dumps(out, indent=2))
        else:
            _print_stats(cfg_path, cfg, conn)
    finally:
        conn.close()
    return 0


def cmd_agents(args) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(args.config)
    print(f"Config: {cfg_path}")
    for name, policy in (cfg.get("agents") or {}).items():
        print()
        print(f"{name}  token={mask_token(policy.get('token'))}")
        print(f"  models    : {', '.join(policy.get('models') or ['*'])}")
        print(f"  injection : {policy.get('injection', 'block')}")
        print(f"  redact    : {', '.join(policy.get('redact') or []) or 'none'}")
        tools = policy.get("tools") or {}
        for key in ("allow", "approval", "deny"):
            vals = tools.get(key) or []
            print(f"  tools.{key}: {', '.join(vals) if vals else '-'}")
        limits = policy.get("limits") or {}
        print("  limits    : " + ", ".join(f"{k}={v}" for k, v in limits.items()))
    return 0


def cmd_audit(args) -> int:
    cfg = load_config(args.config)
    conn = connect(cfg["db"])
    try:
        rows = list_audit(conn, limit=args.limit, agent=args.agent, status=args.status)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No audit entries.")
        return 0
    print(f"{'ID':>5}  {'TIME':<20}  {'AGENT':<12}  {'STATUS':<18}  {'HTTP':>4}  {'TOK':>7}  PREVIEW")
    for row in rows:
        preview = (row.get("preview") or "").replace("\n", " ")[:60]
        print(f"{row['id']:>5}  {str(row['ts'])[:19]:<20}  {str(row['agent'])[:12]:<12}  "
              f"{str(row['status'])[:18]:<18}  {row['http_status']:>4}  "
              f"{row['total_tokens']:>7}  {preview}")
    return 0


def cmd_approvals(args) -> int:
    cfg = load_config(args.config)
    conn = connect(cfg["db"])
    try:
        rows = list_approvals(conn, status=args.status, limit=args.limit)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No approvals.")
        return 0
    print(f"{'ID':>4}  {'TIME':<20}  {'AGENT':<12}  {'TOOL':<14}  {'STATUS':<9}  ARGS")
    for row in rows:
        print(f"{row['id']:>4}  {str(row['ts'])[:19]:<20}  {row['agent'][:12]:<12}  "
              f"{row['tool'][:14]:<14}  {row['status']:<9}  {str(row.get('args_preview') or '')[:60]}")
    return 0


def cmd_decide(args, decision: str) -> int:
    cfg = load_config(args.config)
    conn = connect(cfg["db"])
    try:
        ok = decide_approval(conn, args.id, decision, args.note)
    finally:
        conn.close()
    if not ok:
        print(f"aegis: no pending approval #{args.id}", file=sys.stderr)
        return 1
    print(f"Approval #{args.id} {decision}")
    return 0


def cmd_scan(args) -> int:
    cfg = load_config(args.config)
    try:
        with open(args.file, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print(f"aegis: cannot read {args.file}: {exc}", file=sys.stderr)
        return 1
    filename = os.path.basename(args.file)
    use_vision = not args.no_vision
    try:
        if args.no_store:
            result = analyze_image(data, filename, cfg, use_vision=use_vision,
                                   vision_model=args.model)
        else:
            conn = connect(cfg["db"])
            try:
                result = scan_and_store(conn, data, filename, cfg,
                                        use_vision=use_vision, vision_model=args.model)
            finally:
                conn.close()
    except ValueError as exc:
        print(f"aegis: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(f"{result['filename']}  ({result['kind']}, {result['width']}x{result['height']})")
    print(f"Risk: {result['level'].upper()}  score {result['score']}/100  - {result['verdict']}")
    print("Evidence:")
    for item in result.get("evidence") or []:
        weight = item.get("weight", 0)
        sign = "+" if int(weight) > 0 else ""
        detail = f" — {item['detail']}" if item.get("detail") else ""
        print(f"  [{item.get('layer')}] {item.get('finding')} ({sign}{weight}){detail}")
    if result.get("disclaimer"):
        print()
        print(result["disclaimer"])
    return 0


def cmd_version(args) -> int:
    print(f"aegis {VERSION}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Aegis - AI firewall: agent guardrails, approvals, audit log and AI-image evidence scanner.",
    )
    parser.add_argument("--config", default=None,
                        help=f"config file (default: {DEFAULT_CONFIG_PATH})")
    parser.add_argument("--version", action="version", version=f"aegis {VERSION}")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("init", help="create config and database, print agent token")
    p.add_argument("--force", action="store_true", help="overwrite existing config")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("serve", help="run the Aegis dashboard and API server")
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--verbose", action="store_true")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("status", help="show today's totals and pending approvals")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("agents", help="list configured agents and their policies")
    p.set_defaults(func=cmd_agents)

    p = sub.add_parser("audit", help="show recent audit log entries")
    p.add_argument("--limit", type=int, default=30)
    p.add_argument("--agent", default=None)
    p.add_argument("--status", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("approvals", help="list tool approval requests")
    p.add_argument("--status", default=None, help="pending, approved or denied")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_approvals)

    p = sub.add_parser("approve", help="approve a pending tool call request")
    p.add_argument("id", type=int)
    p.add_argument("--note", default=None)
    p.set_defaults(func=lambda a: cmd_decide(a, "approved"))

    p = sub.add_parser("deny", help="deny a pending tool call request")
    p.add_argument("id", type=int)
    p.add_argument("--note", default=None)
    p.set_defaults(func=lambda a: cmd_decide(a, "denied"))

    p = sub.add_parser("scan", help="scan an image for AI-generation evidence")
    p.add_argument("file")
    p.add_argument("--no-vision", action="store_true", help="skip the drox vision opinion")
    p.add_argument("--model", default=None, help="override vision model alias")
    p.add_argument("--no-store", action="store_true", help="do not save to the scan history")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"aegis: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
