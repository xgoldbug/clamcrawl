"""triage.py — Optional local AI triage helper for REVIEW_NEEDED findings only.

HARD SECURITY INVARIANT:
  This module NEVER downgrades a deterministic FAIL finding (ClamAV signature hit,
  dangerous pickle opcode, SSTI RCE payload). It ONLY inspects REVIEW_NEEDED text
  excerpts (unusual Jinja templates, unlisted pickle globals, trailing metadata)
  to attach a human-readable audit note via a user-supplied local endpoint.
"""
from __future__ import annotations

import json
import sys
import urllib.request
from typing import Optional

MAX_TRIAGE_RESPONSE_BYTES = 1_048_576  # 1 MiB cap on HTTP triage response
MAX_TRIAGE_ITEMS = 10


def _post_json(url: str, payload: dict, timeout: float = 20.0) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(MAX_TRIAGE_RESPONSE_BYTES + 1)
        if len(raw) > MAX_TRIAGE_RESPONSE_BYTES:
            raise ValueError(f"triage endpoint response exceeded {MAX_TRIAGE_RESPONSE_BYTES} bytes")
        return json.loads(raw.decode("utf-8", errors="replace"))


def _trim_finding(item: dict) -> dict:
    """Bound payload size sent to local triage endpoints."""
    out = {}
    for k, v in list(item.items())[:12]:
        s = v if isinstance(v, (int, float, bool, type(None))) else str(v)[:400]
        out[str(k)[:64]] = s
    return out


def triage_review_items(
    reviews: list[dict],
    decision_url: Optional[str] = None,
    llm_url: Optional[str] = None,
    llm_model: Optional[str] = None,
    max_items: int = MAX_TRIAGE_ITEMS,
) -> list[dict]:
    """Attach optional local Decision/LLM triage notes to REVIEW_NEEDED items (never touches FAILs)."""
    if not reviews or (not decision_url and not llm_url):
        return []
    if llm_url and not llm_model:
        sys.stderr.write("[clamcrawl] warning: --llm-url supplied without --llm-model; skipping LLM notes\n")

    criteria = {
        "likely_benign": "Standard framework rebuild symbol, normal chat template formatting, or benign model metadata.",
        "needs_human_review": "Ambiguous custom code, unusual template logic, trailing bytes, or unfamiliar module requiring manual inspection.",
        "suspicious_block": "Obfuscation, network access, shell execution, credential/file access, or template injection attempt.",
    }
    notes = []
    cap = max(1, int(max_items))
    for item in reviews[:cap]:
        trimmed = _trim_finding(item)
        entry = {"item": item}
        if decision_url:
            try:
                dec = _post_json(
                    decision_url,
                    {
                        "state": trimmed,
                        "instructions": "Classify the security risk of this model-scan REVIEW_NEEDED finding.",
                        "criteria": criteria,
                    },
                    timeout=10.0,
                )
                entry["decision_triage"] = {
                    "choice": dec.get("choice"),
                    "confidence": dec.get("confidence"),
                    "ms": dec.get("ms"),
                }
            except Exception as e:
                entry["decision_triage"] = {"error": f"{type(e).__name__}: {e}"[:140]}

        if llm_url and llm_model:
            try:
                prompt = (
                    "You are a concise AI model security auditor. Explain in 2-3 bullet lines what this "
                    "flagged artifact is and whether a human reviewer should inspect it before loading.\n\n"
                    f"FINDING:\n{json.dumps(trimmed, ensure_ascii=False)[:1500]}"
                )
                if llm_url.rstrip("/").endswith("/api/generate"):
                    resp = _post_json(
                        llm_url,
                        {"model": llm_model, "prompt": prompt, "stream": False, "options": {"temperature": 0.0, "num_predict": 160}},
                        timeout=30.0,
                    )
                    entry["llm_note"] = str(resp.get("response") or "").strip()
                else:
                    resp = _post_json(
                        llm_url,
                        {"model": llm_model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.0, "max_tokens": 160},
                        timeout=30.0,
                    )
                    choices = resp.get("choices") or []
                    first = choices[0] if (isinstance(choices, list) and choices and isinstance(choices[0], dict)) else {}
                    msg = first.get("message") if isinstance(first.get("message"), dict) else {}
                    entry["llm_note"] = str(msg.get("content") or "").strip()
            except Exception as e:
                entry["llm_note"] = f"triage_error: {type(e).__name__}: {e}"[:140]
        notes.append(entry)

    if len(reviews) > cap:
        notes.append({"truncated_reviews": len(reviews) - cap, "limit": cap})
    return notes
