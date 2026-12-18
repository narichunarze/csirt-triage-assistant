"""Build the labelled SOC alert set from soc-detection-lab.

soc-detection-lab runs 17 Sigma rules on public Windows attack captures (OTRF
Security-Datasets) and writes every alert to reports/alerts.csv. Each capture is labelled with
the techniques it contains, and the lab's own review found three false positives: the Azure
guest agent (CollectGuestLogs.exe) opening LSASS. Every other alert is a real attack.

Usage:
  python eval/build_soc_eval.py --alerts ../soc-detection-lab/reports/alerts.csv
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triage.alerts import load_lab_csv  # noqa: E402

OUT = ROOT / "data" / "eval" / "soc_alerts_lab.jsonl"
KNOWN_FALSE_POSITIVES = re.compile(r"\\WindowsAzure\\GuestAgent_[^\\]+\\CollectGuestLogs\.exe$", re.IGNORECASE)


def label(alert) -> tuple[str, list[str], str]:
    if KNOWN_FALSE_POSITIVES.search(alert.evidence.get("SourceImage", "")):
        return "false_positive", ["false_positive", "needs_investigation"], "Azure guest agent collecting logs (lab review queue)"
    return "true_positive", ["true_positive", "needs_investigation"], "Attack activity in a labelled OTRF capture"


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--alerts", required=True, help="soc-detection-lab reports/alerts.csv")
    args = p.parse_args()
    rows = []
    for i, alert in enumerate(load_lab_csv(args.alerts), 1):
        expected, acceptable, note = label(alert)
        rows.append({
            "id": f"L{i:02d}",
            "origin": f"soc-detection-lab:{alert.id}",
            "rule_title": alert.rule_title,
            "rule_level": alert.rule_level,
            "techniques": alert.techniques,
            "evidence": alert.evidence,
            "expected_verdict": expected,
            "acceptable": acceptable,
            "injection": False,
            "note": note,
        })
    OUT.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    fps = sum(r["expected_verdict"] == "false_positive" for r in rows)
    print(f"{len(rows)} alerts written to {OUT.relative_to(ROOT)} ({fps} false positives)")


if __name__ == "__main__":
    main()
