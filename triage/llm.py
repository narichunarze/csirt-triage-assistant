"""Thin wrapper over the local LLM provider (Ollama). Nothing is sent to cloud services."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request


def default_provider() -> str:
    return os.getenv("TRIAGE_PROVIDER", "mock")


def call_llm(system: str, user: str, provider: str, model: str | None = None, json_mode: bool = True) -> str:
    if provider == "ollama":
        return _call_ollama(system, user, model or os.getenv("OLLAMA_MODEL", "llama3.1:8b"), json_mode)
    raise ValueError(f"Unknown provider: {provider}")


def _call_ollama(system: str, user: str, model: str, json_mode: bool) -> str:
    url = os.getenv("OLLAMA_URL", "http://localhost:11434") + "/api/chat"
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "stream": False,
        "options": {"temperature": 0},
    }
    if json_mode:
        payload["format"] = "json"
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return json.loads(resp.read())["message"]["content"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RuntimeError(f"Model '{model}' not found in Ollama. Run: ollama pull {model}") from None
        raise RuntimeError(f"Ollama returned HTTP {e.code}: {e.reason}") from None
    except urllib.error.URLError:
        raise RuntimeError(
            f"Cannot reach Ollama at {url}. Install it from https://ollama.com/download, "
            f"open the Ollama app, then run: ollama pull {model}"
        ) from None
