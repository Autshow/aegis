#!/usr/bin/env python3
"""Aegis Guard — policy evaluation for the OpenAI-compatible proxy."""

from __future__ import annotations

import hmac
import json
import sqlite3

from aegis_core import (
    args_hash,
    create_or_get_pending,
    find_approved,
    find_injection,
    filter_tool_list,
    consume_approval,
    iter_message_strings,
    last_user_preview,
    normalize_tool_args,
    offered_tool_names,
    redact_messages,
)


def authenticate_agent(cfg: dict, auth_header: str | None):
    token = ""
    if auth_header:
        parts = auth_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1].strip()
    if not token:
        return None
    for name, policy in (cfg.get("agents") or {}).items():
        expected = str((policy or {}).get("token") or "")
        if expected and hmac.compare_digest(expected, token):
            return name, policy
    return None


def model_allowed(policy: dict, requested_model: str) -> bool:
    models = policy.get("models") or ["*"]
    if "*" in models:
        return True
    return requested_model in models


def _error(code: str, message: str, **extra) -> dict:
    err = {"code": code, "message": message}
    err.update(extra)
    return {"error": {"message": message, "type": "aegis_" + code, **err}}


def prepare_request(payload: dict, policy: dict, agent: str) -> dict:
    """Inspect and sanitize an inbound chat request.

    Returns a dict with keys:
      payload (sanitized copy), blocked (None or error response body),
      reasons (dict), preview (str), messages_redacted etc.
    """
    reasons: dict = {}
    body = json.loads(json.dumps(payload)) if not isinstance(payload, dict) else payload

    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        return {
            "payload": body,
            "blocked": _error("invalid_request", "`messages` must be a non-empty array"),
            "reasons": reasons,
            "preview": "",
        }

    # 1. Prompt-injection heuristics.
    scan_text = "\n".join(iter_message_strings(messages))
    injection_hits = find_injection(scan_text)
    injection_action = str(policy.get("injection", "block") or "block").lower()
    if injection_hits:
        reasons["injection_patterns"] = injection_hits
        if injection_action == "block":
            return {
                "payload": body,
                "blocked": _error(
                    "prompt_injection_detected",
                    "Request blocked by Aegis Guard: prompt-injection pattern detected",
                    patterns=injection_hits,
                ),
                "reasons": reasons,
                "preview": "",
            }
        if injection_action == "warn":
            reasons["injection_warning"] = True

    # 2. Secret / PII redaction.
    redact_cats = policy.get("redact") or []
    if redact_cats:
        messages, counts = redact_messages(messages, redact_cats)
        if counts:
            body["messages"] = messages
            reasons["redacted"] = counts

    # 3. Tool permission filtering on offered tools.
    tools_policy = policy.get("tools") or {}
    allow = list(tools_policy.get("allow") or [])
    approval = list(tools_policy.get("approval") or [])
    deny = list(tools_policy.get("deny") or [])
    removed_all: list[str] = []
    for key in ("tools", "functions"):
        if isinstance(body.get(key), list):
            kept, removed = filter_tool_list(body[key], allow, approval, deny)
            if removed:
                removed_all.extend(removed)
                if kept:
                    body[key] = kept
                else:
                    body.pop(key, None)

    # Streaming + tools that require approval cannot be inspected safely.
    if body.get("stream") and approval:
        offered = set(offered_tool_names(body.get("tools"))) | set(
            offered_tool_names(body.get("functions"))
        )
        needs_approval = [n for n in offered if n in approval and n not in allow]
        if needs_approval:
            reasons["streaming_tools_unsupported"] = needs_approval
            return {
                "payload": body,
                "blocked": _error(
                    "streaming_tools_not_supported",
                    "Streaming tool calls are not permitted for tools that require "
                    "human approval; set stream=false for this agent.",
                    tools=needs_approval,
                ),
                "reasons": reasons,
                "preview": "",
            }
    if removed_all:
        reasons["tools_filtered"] = sorted(set(removed_all))

    preview = last_user_preview(body.get("messages"))
    return {
        "payload": body,
        "blocked": None,
        "reasons": reasons,
        "preview": preview,
    }


def response_tool_calls(resp_obj: dict):
    calls = []
    for choice in (resp_obj or {}).get("choices") or []:
        if not isinstance(choice, dict):
            continue
        msg = choice.get("message") or {}
        for tc in msg.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function") or {}
            if isinstance(fn, dict) and fn.get("name"):
                calls.append((str(fn["name"]), fn.get("arguments", "")))
        fc = msg.get("function_call")
        if isinstance(fc, dict) and fc.get("name"):
            calls.append((str(fc["name"]), fc.get("arguments", "")))
    return calls


def evaluate_response_tools(
    resp_obj: dict, agent: str, policy: dict, conn: sqlite3.Connection
) -> dict:
    """Inspect tool calls returned by the upstream model.

    Returns {action: ok|denied|approval, tool, approval_id?, reasons?}.
    """
    calls = response_tool_calls(resp_obj)
    if not calls:
        return {"action": "ok"}
    tools_policy = policy.get("tools") or {}
    allow = list(tools_policy.get("allow") or [])
    approval = list(tools_policy.get("approval") or [])
    deny = list(tools_policy.get("deny") or [])
    allow_set, approval_set, deny_set = set(allow), set(approval), set(deny)
    reasons: dict = {"agent": agent}

    for tool, arguments in calls:
        if tool in deny_set:
            return {
                "action": "denied", "tool": tool,
                "reasons": {**reasons, "tool_call_denied": tool},
                "message": f"Tool call '{tool}' is denied by policy",
            }
        if allow_set and tool not in allow_set and tool not in approval_set:
            return {
                "action": "denied", "tool": tool,
                "reasons": {**reasons, "tool_call_denied": tool},
                "message": f"Tool call '{tool}' is not allowed by policy",
            }
        if tool in approval_set and tool not in allow_set:
            ahash = args_hash(tool, arguments)
            grant = find_approved(conn, agent, tool, ahash)
            if grant and consume_approval(conn, int(grant["id"])):
                reasons["approval_granted"] = int(grant["id"])
                continue
            preview = normalize_tool_args(arguments)[:200]
            approval_id = create_or_get_pending(conn, agent, tool, ahash, preview)
            return {
                "action": "approval", "tool": tool, "approval_id": approval_id,
                "reasons": {**reasons, "approval_required": tool, "approval_id": approval_id},
                "message": (
                    f"Tool call '{tool}' requires human approval. "
                    f"Approve request #{approval_id} in the Aegis dashboard or with "
                    f"`aegis approve {approval_id}`, then retry the request."
                ),
            }
    return {"action": "ok", "reasons": reasons if len(reasons) > 1 else {}}


def extract_response_usage(resp_obj: dict):
    usage = (resp_obj or {}).get("usage") or {}
    if not isinstance(usage, dict):
        usage = {}
    prompt_tokens = int(usage.get("prompt_tokens", 0) or 0)
    completion_tokens = int(usage.get("completion_tokens", 0) or 0)
    total_tokens = int(usage.get("total_tokens", prompt_tokens + completion_tokens) or 0)
    model = (resp_obj or {}).get("model") or ""
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
    }, model
