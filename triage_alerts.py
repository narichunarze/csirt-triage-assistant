"""Triage a queue of detection alerts and print it ordered by what the analyst should open first.

Examples:
  python triage_alerts.py --csv ../soc-detection-lab/reports/alerts.csv --provider ollama
  python triage_alerts.py --wazuh alerts.json --provider ollama --out queue.md
"""

import argparse
import json
from pathlib import Path

from triage.alerts import SEVERITIES, load_lab_csv, load_wazuh_json, triage_alert

VERDICT_ORDER = {"true_positive": 0, "needs_investigation": 1, "false_positive": 2}


def to_markdown(pairs) -> str:
    lines = ["# Alert queue", "", "| # | Severity | Verdict | Rule | Host | Alert | Review |", "|---|---|---|---|---|---|---|"]
    for i, (a, t) in enumerate(pairs, 1):
        lines.append(
            f"| {i} | {t.severity} | {t.verdict} | {a.rule_title} | {a.evidence.get('Hostname', a.source)} | "
            f"`{a.id}` | {'yes' if t.needs_human_review else 'no'} |"
        )
    lines.append("")
    for i, (a, t) in enumerate(pairs, 1):
        lines += [f"## {i}. {a.rule_title} ({', '.join(a.techniques)})", "", f"**{t.verdict}**, {t.severity}, confidence {t.confidence:.2f}. {t.rationale}", ""]
        if t.review_reasons:
            lines += ["Review: " + "; ".join(t.review_reasons), ""]
        lines += ["Next steps:", *[f"- {s}" for s in t.investigation_steps], ""]
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser(description="SOC alert triage with a local LLM")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", help="soc-detection-lab reports/alerts.csv")
    src.add_argument("--wazuh", help="Wazuh alerts.json (JSON lines)")
    p.add_argument("--provider", default="mock", choices=["mock", "ollama"])
    p.add_argument("--model", default=None)
    p.add_argument("--out", help="write the queue to this .md or .json file")
    args = p.parse_args()

    alerts = load_lab_csv(args.csv) if args.csv else load_wazuh_json(args.wazuh)
    pairs = []
    for a in alerts:
        t = triage_alert(a, provider=args.provider, model=args.model)
        pairs.append((a, t))
        print(f"{t.severity:>8}  {t.verdict:<20} {a.rule_title}  [{a.id}]", flush=True)
    pairs.sort(key=lambda p: (VERDICT_ORDER[p[1].verdict], SEVERITIES.index(p[1].severity)))

    if args.out:
        out = Path(args.out)
        if out.suffix == ".json":
            out.write_text(json.dumps([{"alert": a.model_dump(), "triage": t.model_dump()} for a, t in pairs], indent=2, ensure_ascii=False), encoding="utf-8")
        else:
            out.write_text(to_markdown(pairs), encoding="utf-8")
        print(f"\nQueue written to {out}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as e:
        raise SystemExit(f"Error: {e}")
