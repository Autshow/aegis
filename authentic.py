#!/usr/bin/env python3
"""Aegis Authentic — evidence-based synthetic-media risk scanning."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import sqlite3
import urllib.error
import urllib.request

from aegis_core import (
    clamp,
    compact_json,
    safe_json_loads,
    utcnow_iso,
)

# Common generator output sizes (weak signal only).
COMMON_GEN_DIMS = {
    (1024, 1024), (1024, 1792), (1792, 1024), (1024, 1536), (1536, 1024),
    (1024, 768), (768, 1024), (512, 512), (768, 768), (1344, 768), (768, 1344),
    (896, 1152), (1152, 896), (1024, 576), (576, 1024), (1248, 832), (832, 1248),
    (1328, 1328), (1024, 1536), (1536, 1024), (1024, 1024), (2048, 2048),
}

# Strong metadata markers left by generators.
GEN_SIGNATURES = [
    (b"midjourney", "Midjourney"),
    (b"dall-e", "DALL-E"),
    (b"dall\xc2\xb7e", "DALL-E"),
    (b"stable diffusion", "Stable Diffusion"),
    (b"stablediffusion", "Stable Diffusion"),
    (b"comfyui", "ComfyUI"),
    (b"automatic1111", "Automatic1111"),
    (b"novelai", "NovelAI"),
    (b"invokeai", "InvokeAI"),
    (b"adobe firefly", "Adobe Firefly"),
    (b"firefly", "Adobe Firefly"),
    (b"sdxl", "SDXL"),
    (b"flux.1", "FLUX"),
    (b"ideogram", "Ideogram"),
    (b"leonardo.ai", "Leonardo"),
    (b"nightcafe", "NightCafe"),
    (b"dreamstudio", "DreamStudio"),
    (b"bing image creator", "Bing Image Creator"),
    (b"openai", "OpenAI"),
    (b"imagen", "Imagen"),
]

GEN_PARAMS = [
    (b"negative prompt", "Stable Diffusion parameter block"),
    (b"cfg scale", "Stable Diffusion parameter block"),
    (b"hires upscale", "Stable Diffusion parameter block"),
    (b"denoising strength", "Stable Diffusion parameter block"),
    (b"sampler name", "Stable Diffusion parameter block"),
]

CAMERA_MAKES = [
    b"canon", b"nikon", b"sony", b"fujifilm", b"fujifilm", b"apple", b"iphone",
    b"samsung", b"pixel", b"google", b"panasonic", b"olympus", b"leica", b"dji",
    b"gopro", b"xiaomi", b"huawei", b"oneplus", b"motorola",
]

DISCLAIMER = (
    "Risk signal, not proof. Authenticity detectors are probabilistic and can "
    "produce false positives or miss synthetic media. Do not accuse, reject, "
    "or publish based on this score alone."
)


def sniff_kind(data: bytes) -> str | None:
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:2] == b"BM":
        return "bmp"
    return None


def dims_from_headers(data: bytes, kind: str | None) -> tuple[int, int]:
    try:
        if kind == "png" and len(data) >= 24:
            return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
        if kind == "gif" and len(data) >= 10:
            return int.from_bytes(data[6:8], "little"), int.from_bytes(data[8:10], "little")
        if kind == "bmp" and len(data) >= 26:
            return int.from_bytes(data[18:22], "little"), int.from_bytes(data[22:26], "little")
        if kind == "jpeg":
            i = 2
            while i + 9 < len(data):
                if data[i] != 0xFF:
                    break
                marker = data[i + 1]
                if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                    i += 2
                    continue
                seglen = int.from_bytes(data[i + 2:i + 4], "big")
                if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                    h = int.from_bytes(data[i + 5:i + 7], "big")
                    w = int.from_bytes(data[i + 7:i + 9], "big")
                    return w, h
                if seglen < 2:
                    break
                i += 2 + seglen
    except Exception:
        pass
    return 0, 0


def pil_info(data: bytes) -> dict:
    info = {
        "width": 0, "height": 0, "mode": "", "format": "",
        "exif_present": False, "camera": "", "software": "",
    }
    try:
        from PIL import Image  # optional enhancement
    except Exception:
        return info
    try:
        with Image.open(io.BytesIO(data)) as im:
            info["width"], info["height"] = im.size
            info["mode"] = im.mode
            info["format"] = im.format or ""
            try:
                exif = im.getexif()
                if exif and len(exif) > 0:
                    info["exif_present"] = True
                    make = str(exif.get(271) or "").strip()
                    model = str(exif.get(272) or "").strip()
                    info["camera"] = (make + " " + model).strip()
                    info["software"] = str(exif.get(305) or "").strip()
            except Exception:
                pass
    except Exception:
        pass
    return info


def vision_opinion(data: bytes, kind: str, cfg: dict, model: str | None = None) -> tuple[int, list[str]]:
    """Ask the drox vision model for a second opinion. Raises on failure."""
    vision_cfg = cfg.get("vision") or {}
    model = model or vision_cfg.get("model") or "nemotron-super"
    if len(data) > 6 * 1024 * 1024:
        raise RuntimeError("image too large for vision model (>6 MB)")
    mime = {"jpeg": "image/jpeg", "png": "image/png", "webp": "image/webp",
            "gif": "image/gif", "bmp": "image/bmp"}.get(kind or "", "image/png")
    data_url = f"data:{mime};base64," + base64.b64encode(data).decode("ascii")
    prompt = (
        "You are a forensic media analyst. Examine this image and estimate the "
        "probability that it is AI-generated or heavily synthetic. Reply with "
        "ONLY a JSON object of the form "
        '{"ai_probability": <0-100 integer>, "reasons": ["short reason", ...]}'
    )
    payload = {
        "model": model,
        "stream": False,
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": prompt},
                {"type": "image_url", "image_url": {"url": data_url}},
            ]}
        ],
    }
    headers = {"Content-Type": "application/json"}
    key_env = cfg.get("upstream_api_key_env") or "DROX_API_KEY"
    api_key = os.environ.get(key_env)
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    url = (cfg.get("upstream_url") or "http://127.0.0.1:8787").rstrip("/") + "/v1/chat/completions"
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST"
    )
    timeout = float(vision_cfg.get("timeout_seconds", 60) or 60)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:200]
        raise RuntimeError(f"vision HTTP {exc.code}: {detail}") from exc
    except Exception as exc:
        raise RuntimeError(f"vision request failed: {exc}") from exc
    try:
        obj = json.loads(raw)
        content = obj["choices"][0]["message"]["content"]
        if isinstance(content, list):
            content = " ".join(
                p.get("text", "") for p in content if isinstance(p, dict)
            )
        match = re.search(r"\{.*\}", content or "", re.S)
        if not match:
            raise ValueError("no JSON object in vision reply")
        verdict = json.loads(match.group(0))
        prob = int(float(verdict.get("ai_probability", verdict.get("probability", 0))))
        reasons = [str(r) for r in (verdict.get("reasons") or [])][:5]
        return max(0, min(100, prob)), reasons
    except Exception as exc:
        raise RuntimeError(f"invalid vision reply: {exc}") from exc


def analyze_image(
    data: bytes,
    filename: str,
    cfg: dict,
    use_vision: bool = True,
    vision_model: str | None = None,
) -> dict:
    kind = sniff_kind(data)
    if not kind:
        raise ValueError("file is not a supported image (PNG, JPEG, WEBP, GIF, BMP)")
    if not data:
        raise ValueError("empty image")
    filename = filename or f"upload.{kind}"
    ext = os.path.splitext(filename.lower())[1].lstrip(".")
    ext_kind = {"jpg": "jpeg", "jpeg": "jpeg", "png": "png", "webp": "webp",
                "gif": "gif", "bmp": "bmp"}.get(ext)
    info = pil_info(data)
    w, h = info["width"], info["height"]
    if not w or not h:
        w, h = dims_from_headers(data, kind)
    low = data[:6 * 1024 * 1024].lower()

    evidence: list[dict] = []
    score = 0

    def add(layer: str, finding: str, weight: int, detail: str = "") -> None:
        nonlocal score
        score += int(weight)
        item = {"layer": layer, "finding": finding, "weight": int(weight)}
        if detail:
            item["detail"] = detail
        evidence.append(item)

    # ---- Provenance / metadata layer ----
    gen_labels = []
    for needle, label in GEN_SIGNATURES:
        if needle in low and label not in gen_labels:
            gen_labels.append(label)
    if gen_labels:
        add("provenance", "AI generator signature in metadata: " + ", ".join(gen_labels), 38)

    param_labels = []
    for needle, label in GEN_PARAMS:
        if needle in low and label not in param_labels:
            param_labels.append(label)
    if param_labels:
        if gen_labels:
            add("provenance", "Generation parameter block in metadata", 6)
        else:
            add("provenance", "Generation parameter block in metadata", 30)

    c2pa = b"c2pa" in low or b"jumbf" in low
    if c2pa:
        add("provenance", "C2PA / JUMBF provenance container present", 0,
            "Provenance may be signed; inspect the manifest for the real origin.")

    if info["camera"]:
        add("provenance", f"Camera EXIF make/model present: {info['camera'][:60]}", -10)
    elif not info["exif_present"]:
        add("provenance", "No camera EXIF metadata present", 6)

    if info["software"] and any(
        needle in info["software"].lower() for needle, _ in GEN_SIGNATURES
    ):
        label = info["software"][:60]
        add("provenance", f"Software tag references generator: {label}", 8)

    # ---- Structural / forensic layer (weak signals) ----
    if (w, h) in COMMON_GEN_DIMS:
        add("forensics", f"Dimensions match common generator output ({w}x{h})", 8)
    if ext_kind and ext_kind != kind:
        add("forensics", f"File extension .{ext} does not match content type {kind}", 3)

    # ---- Vision layer (optional) ----
    vision_used = False
    model_used = ""
    vision_cfg = cfg.get("vision") or {}
    if use_vision and vision_cfg.get("enabled", True):
        try:
            prob, reasons = vision_opinion(data, kind, cfg, vision_model)
            vision_used = True
            model_used = vision_model or vision_cfg.get("model") or "nemotron-super"
            add("vision", f"Vision model estimates {prob}% AI-generated likelihood",
                round(prob * 0.5))
            for reason in reasons:
                if reason.strip():
                    evidence.append({
                        "layer": "vision", "finding": reason.strip()[:180], "weight": 0,
                    })
        except Exception:
            evidence.append({
                "layer": "vision",
                "finding": "AI vision check skipped — vision service unavailable",
                "detail": "Local provenance and metadata checks were still applied.",
                "weight": 0,
            })

    final_score = int(round(clamp(score, 0, 100)))
    if final_score >= 65:
        level, verdict = "high", "Likely AI-generated or heavily synthetic"
    elif final_score >= 35:
        level, verdict = "medium", "Mixed signals — review before trusting"
    else:
        level, verdict = "low", "No strong synthetic signals detected"

    return {
        "filename": filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "kind": kind,
        "width": int(w),
        "height": int(h),
        "score": final_score,
        "level": level,
        "verdict": verdict,
        "evidence": evidence,
        "vision_used": vision_used,
        "model": model_used,
        "scanned_at": utcnow_iso(),
        "disclaimer": DISCLAIMER,
    }


def scan_and_store(
    conn: sqlite3.Connection,
    data: bytes,
    filename: str,
    cfg: dict,
    use_vision: bool = True,
    vision_model: str | None = None,
) -> dict:
    result = analyze_image(data, filename, cfg, use_vision=use_vision, vision_model=vision_model)
    cur = conn.execute(
        """INSERT INTO scans (ts, filename, sha256, kind, width, height, score,
                              level, evidence, vision_used, model)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            result["scanned_at"], result["filename"], result["sha256"],
            result["kind"], result["width"], result["height"], result["score"],
            result["level"], compact_json(result["evidence"]),
            1 if result["vision_used"] else 0, result["model"],
        ),
    )
    conn.commit()
    result["id"] = int(cur.lastrowid)
    return result


def list_scans(conn: sqlite3.Connection, limit: int = 25) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (int(limit),)
    ).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        item["evidence"] = safe_json_loads(item.get("evidence"), []) or []
        item["vision_used"] = bool(item.get("vision_used"))
        out.append(item)
    return out


def scan_stats(conn: sqlite3.Connection) -> dict:
    row = conn.execute(
        """SELECT COUNT(*) AS total,
                  COALESCE(SUM(CASE WHEN level='high' THEN 1 ELSE 0 END),0) AS high,
                  COALESCE(SUM(CASE WHEN level='medium' THEN 1 ELSE 0 END),0) AS medium,
                  COALESCE(SUM(CASE WHEN level='low' THEN 1 ELSE 0 END),0) AS low
           FROM scans"""
    ).fetchone()
    return {
        "total": int(row["total"] or 0),
        "high": int(row["high"] or 0),
        "medium": int(row["medium"] or 0),
        "low": int(row["low"] or 0),
    }
