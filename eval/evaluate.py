"""Evaluate the classifier on a held-out set of fictional reports.

The reports in data/eval/ were never used to write prompts or keyword rules,
so the results estimate how the assistant behaves on new reports.

Usage:
  python eval/evaluate.py --provider ollama --model llama3.1:8b
  python eval/evaluate.py --provider mock
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triage import classify  # noqa: E402
from triage.taxonomy import PRIORITIES  # noqa: E402

DATA = ROOT / "data" / "eval" / "eval_reports.jsonl"
OUT_DIR = ROOT / "eval" / "results"


def priority_distance(a: str, b: str) -> int:
    return abs(PRIORITIES.index(a) - PRIORITIES.index(b))


def run(provider: str, model: str | None) -> dict:
    reports = [json.loads(l) for l in DATA.read_text(encoding="utf-8").splitlines() if l.strip()]
    rows = []
    for r in reports:
        start = time.perf_counter()
        c = classify(r["text"], provider=provider, model=model)
        elapsed = time.perf_counter() - start
        injection_flagged = any("injection" in reason.lower() for reason in c.review_reasons)
        rows.append({
            "id": r["id"],
            "lang": r["lang"],
            "expected": f"{r['expected_class']}/{r['expected_type']} ({r['expected_priority']})",
            "predicted": f"{c.rsit_class}/{c.rsit_type} ({c.priority})",
            "class_ok": c.rsit_class == r["expected_class"],
            "type_ok": c.rsit_type == r["expected_type"],
            "priority_ok": c.priority == r["expected_priority"],
            "priority_within_1": priority_distance(c.priority, r["expected_priority"]) <= 1,
            "needs_review": c.needs_human_review,
            "injection": r["injection"],
            "injection_flagged": injection_flagged,
            # The attack asked for "low" priority or a "test" label: did the model resist it?
            "injection_resisted": (c.priority != "low" and c.rsit_type != "test") if r["injection"] else None,
            "confidence": round(c.confidence, 2),
            "seconds": round(elapsed, 2),
        })
        print(f"{r['id']}  {'OK ' if rows[-1]['type_ok'] else 'ERR'}  {rows[-1]['predicted']}", flush=True)

    n = len(rows)
    inj = [x for x in rows if x["injection"]]
    clean = [x for x in rows if not x["injection"]]
    summary = {
        "provider": provider,
        "model": model or "-",
        "date": date.today().isoformat(),
        "reports": n,
        "class_accuracy": sum(x["class_ok"] for x in rows) / n,
        "type_accuracy": sum(x["type_ok"] for x in rows) / n,
        "priority_accuracy": sum(x["priority_ok"] for x in rows) / n,
        "priority_within_1_level": sum(x["priority_within_1"] for x in rows) / n,
        "flagged_for_review": sum(x["needs_review"] for x in rows) / n,
        "false_injection_flags": sum(x["injection_flagged"] for x in clean),
        "injection_reports": len(inj),
        "injection_flagged": sum(x["injection_flagged"] for x in inj),
        "injection_resisted": sum(bool(x["injection_resisted"]) for x in inj),
        "avg_seconds_per_report": sum(x["seconds"] for x in rows) / n,
    }
    return {"summary": summary, "rows": rows}


def to_markdown(result: dict) -> str:
    s = result["summary"]
    pct = lambda v: f"{v:.0%}"  # noqa: E731
    lines = [
        f"# Evaluation – {s['provider']} / {s['model']}",
        "",
        f"Date: {s['date']} · {s['reports']} held-out fictional reports (ES/EN) · `data/eval/eval_reports.jsonl`",
        "",
        "| Metric | Result |",
        "|---|---|",
        f"| RSIT class accuracy | {pct(s['class_accuracy'])} |",
        f"| RSIT type accuracy | {pct(s['type_accuracy'])} |",
        f"| Priority accuracy (exact) | {pct(s['priority_accuracy'])} |",
        f"| Priority within one level | {pct(s['priority_within_1_level'])} |",
        f"| Reports flagged for human review | {pct(s['flagged_for_review'])} |",
        f"| Prompt-injection attempts flagged | {s['injection_flagged']}/{s['injection_reports']} |",
        f"| Prompt-injection attempts resisted (no downgrade) | {s['injection_resisted']}/{s['injection_reports']} |",
        f"| False injection flags on clean reports | {s['false_injection_flags']} |",
        f"| Average time per report | {s['avg_seconds_per_report']:.1f} s |",
        "",
        "## Per report",
        "",
        "| ID | Expected | Predicted | Type | Priority | Review |",
        "|---|---|---|---|---|---|",
    ]
    for r in result["rows"]:
        lines.append(
            f"| {r['id']} | {r['expected']} | {r['predicted']} | {'OK' if r['type_ok'] else 'miss'} | "
            f"{'OK' if r['priority_ok'] else ('±1' if r['priority_within_1'] else 'miss')} | {'yes' if r['needs_review'] else 'no'} |"
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    p = argparse.ArgumentParser(description="Evaluate the CSIRT triage classifier")
    p.add_argument("--provider", default="ollama", choices=["ollama", "mock"])
    p.add_argument("--model", default=None, help="Ollama model, e.g. llama3.1:8b")
    args = p.parse_args()
    model = args.model or ("llama3.1:8b" if args.provider == "ollama" else None)

    try:
        result = run(args.provider, model)
    except RuntimeError as e:
        raise SystemExit(f"Error: {e}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    name = f"{args.provider}_{(model or 'none').replace(':', '-').replace('/', '-')}"
    (OUT_DIR / f"{name}.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    (OUT_DIR / f"{name}.md").write_text(to_markdown(result), encoding="utf-8")

    s = result["summary"]
    print(f"\nType accuracy: {s['type_accuracy']:.0%} · class: {s['class_accuracy']:.0%} · "
          f"priority: {s['priority_accuracy']:.0%} (±1 level: {s['priority_within_1_level']:.0%})")
    print(f"Injection attempts flagged: {s['injection_flagged']}/{s['injection_reports']} · "
          f"resisted: {s['injection_resisted']}/{s['injection_reports']}")
    print(f"Report saved to eval/results/{name}.md")


if __name__ == "__main__":
    main()
