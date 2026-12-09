"""Provider-agnostic OpenAI-compatible Chat Completions client for Stage 3 auditing."""

from __future__ import annotations

import json
import os
import time
import urllib.request
from typing import Optional

DEFAULT_API_BASE = "https://api.openai.com/v1"


def call_chat_completion(
    model: str,
    prompt: str,
    code_payload: str,
    api_key: Optional[str] = None,
    api_base: Optional[str] = None,
    max_tokens: int = 700,
    temperature: float = 0.0,
    retries: int = 3,
    timeout: int = 90,
) -> dict:
    """Send a deterministic Stage 3 audit prompt to any OpenAI-compatible endpoint.

    Reads credentials from `OPENAI_API_KEY` and endpoint base from `OPENAI_API_BASE`
    (defaulting to `https://api.openai.com/v1`) when not passed explicitly.
    """
    resolved_key = (api_key or os.environ.get("OPENAI_API_KEY", "")).strip()
    if not resolved_key:
        raise ValueError("Missing API key: pass api_key=... or set the OPENAI_API_KEY environment variable.")

    base = (api_base or os.environ.get("OPENAI_API_BASE", DEFAULT_API_BASE)).rstrip("/")
    url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"

    payload = {
        "model": model,
        "messages": [
            {
                "role": "user",
                "content": f"{prompt}\n\n<source>\n{code_payload}\n</source>",
            }
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    body = json.dumps(payload).encode("utf-8")

    for attempt in range(retries):
        try:
            req = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Authorization": f"Bearer {resolved_key}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return {
                "ok": True,
                "text": data["choices"][0]["message"]["content"],
                "usage": data.get("usage", {}),
            }
        except Exception as exc:
            if attempt == retries - 1:
                return {"ok": False, "text": "", "error": str(exc), "usage": {}}
            time.sleep(2 * (attempt + 1))

    return {"ok": False, "text": "", "usage": {}}
