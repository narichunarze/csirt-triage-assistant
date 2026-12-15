"""Append-only audit log of analyst decisions (JSON Lines).

Stores a SHA-256 of the report instead of the report itself, so the log can be
shared for metrics without exposing incident details.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

LOG_PATH = Path(__file__).resolve().parent.parent / "audit_log.jsonl"


def log_decision(
    report_text: str,
    suggested: dict,
    final: dict,
    decision: str,
    analyst: str,
    provider: str,
    path: Path = LOG_PATH,
) -> dict:
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "report_sha256": hashlib.sha256(report_text.encode("utf-8")).hexdigest(),
        "provider": provider,
        "analyst": analyst or "unknown",
        "decision": decision,  # "approved" | "corrected"
        "suggested": suggested,
        "final": final,
    }
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def read_log(path: Path = LOG_PATH) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
