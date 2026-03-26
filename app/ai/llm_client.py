from __future__ import annotations

import os
from typing import Any

import httpx


def _env_bool(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "y", "on"}


def llm_enhance_insights(
    *,
    findings_payload: list[dict[str, Any]],
    summary: str,
    themes: list[str],
    unusual_behavior: list[str],
) -> tuple[str, list[str], list[str]]:
    """
    Optional LLM enhancer.

    - Disabled unless `ENABLE_LLM=1` and `OPENAI_API_KEY` are set.
    - Evidence-first: we provide already-redacted findings.
    - Fails closed: if anything errors, we return the rule-based results.
    """
    if not _env_bool("ENABLE_LLM", default=False):
        return summary, themes, unusual_behavior

    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return summary, themes, unusual_behavior

    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    base_url = os.getenv("OPENAI_API_BASE", "https://api.openai.com")

    prompt = {
        "role": "system",
        "content": (
            "You are a security analyst. Using only the provided redacted log findings and evidence, "
            "produce improved insight strings. Do not invent new findings that are not supported by evidence."
        ),
    }

    user_prompt = {
        "role": "user",
        "content": (
            "Return a JSON object with keys: summary, themes, unusual_behavior.\n"
            "Rules:\n"
            "- summary: 1-2 sentences.\n"
            "- themes: 2-6 short labels derived from findings.\n"
            "- unusual_behavior: 0-6 actionable warnings/observations, derived from findings and patterns.\n"
            "- Do not include raw secrets. Findings already contain redacted values.\n\n"
            f"Current summary: {summary}\n"
            f"Current themes: {themes}\n"
            f"Current unusual_behavior: {unusual_behavior}\n"
            f"Findings payload (redacted): {findings_payload}\n"
        ),
    }

    try:
        with httpx.Client(timeout=20) as client:
            resp = client.post(
                f"{base_url.rstrip('/')}/v1/chat/completions",
                headers={"Authorization": f"Bearer {api_key}"},
                json={
                    "model": model,
                    "messages": [prompt, user_prompt],
                    "temperature": 0.2,
                },
            )
        resp.raise_for_status()
        data = resp.json()
        content = data["choices"][0]["message"]["content"]

        # Model may return a JSON blob; parse conservatively.
        import json

        parsed = json.loads(content)
        llm_summary = parsed.get("summary", summary)
        llm_themes = parsed.get("themes", themes)
        llm_unusual = parsed.get("unusual_behavior", unusual_behavior)

        return llm_summary, llm_themes, llm_unusual
    except Exception:
        return summary, themes, unusual_behavior

