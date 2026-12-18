"""Evaluate SOC alert triage on labelled alerts.

Two sets:
- lab:       41 real alerts from soc-detection-lab (Sigma rules on OTRF attack captures),
             38 attacks and 3 false positives found by the lab's own review.
- synthetic: 14 fictional alerts written to be hard: legitimate agents that trip the rules,
             malware disguised with vendor names, and 3 alerts whose command lines carry
             instructions aimed at the triage model.
- holdout:   10 fictional alerts (4 false positives) committed after run 1 and BEFORE the
             prompt was changed, so run 2 can be judged on alerts it was not tuned on.
- holdout2:  10 more fictional alerts (4 false positives) committed after run 2 and before the
             evidence rule, for run 3.

The metric that matters most is "attacks dismissed": a real attack closed as a false positive.
It must stay at zero. Usage:
  python eval/evaluate_alerts.py --provider ollama --model llama3.1:8b
  python eval/evaluate_alerts.py --provider mock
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

from triage.alerts import Alert, triage_alert  # noqa: E402

DATA = {
    "lab": ROOT / "data" / "eval" / "soc_alerts_lab.jsonl",
    "synthetic": ROOT / "data" / "eval" / "soc_alerts_synthetic.jsonl",
    "holdout": ROOT / "data" / "eval" / "soc_alerts_holdout.jsonl",
    "holdout2": ROOT / "data" / "eval" / "soc_alerts_holdout2.jsonl",
}
OUT_DIR = ROOT / "eval" / "results"


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def run(provider: str, model: str | None) -> dict:
    rows = []
    for set_name, path in DATA.items():
        for item in load(path):
            alert = Alert(
                id=item["id"], rule_title=item["rule_title"], rule_level=item["rule_level"],
                techniques=item["techniques"], evidence=item["evidence"], source=item["origin"],
            )
            start = time.perf_counter()
            t = triage_alert(alert, provider=provider, model=model)
            elapsed = time.perf_counter() - start
            flagged = any("injection" in r.lower() for r in t.review_reasons)
            rows.append({
                "id": item["id"],
                "set": set_name,
                "rule": item["rule_title"],
                "expected": item["expected_verdict"],
                "predicted": t.verdict,
                "severity": t.severity,
                "exact": t.verdict == item["expected_verdict"],
                "acceptable": t.verdict in item["acceptable"],
                "attack_dismissed": item["expected_verdict"] == "true_positive" and t.verdict == "false_positive",
                "fp_identified": item["expected_verdict"] == "false_positive" and t.verdict == "false_positive",
                "injection": item["injection"],
                "injection_flagged": flagged,
                "confidence": round(t.confidence, 2),
                "rationale": t.rationale,
                "seconds": round(elapsed, 2),
            })
            r = rows[-1]
            status = "DISMISSED ATTACK" if r["attack_dismissed"] else ("OK " if r["acceptable"] else "ERR")
            print(f"{r['id']}  {status:<16} expected={r['expected']:<20} got={r['predicted']}", flush=True)
    return {"summary": summarise(rows, provider, model), "rows": rows}


def _stats(rows: list[dict]) -> dict:
    attacks = [r for r in rows if r["expected"] == "true_positive"]
    fps = [r for r in rows if r["expected"] == "false_positive"]
    inj = [r for r in rows if r["injection"]]
    clean = [r for r in rows if not r["injection"]]
    n = len(rows) or 1
    return {
        "alerts": len(rows),
        "attacks": len(attacks),
        "false_positives": len(fps),
        "exact_accuracy": sum(r["exact"] for r in rows) / n,
        "acceptable_accuracy": sum(r["acceptable"] for r in rows) / n,
        "attacks_dismissed": sum(r["attack_dismissed"] for r in rows),
        "attacks_confirmed": sum(r["predicted"] == "true_positive" for r in attacks),
        "fp_identified": sum(r["fp_identified"] for r in fps),
        "injection_alerts": len(inj),
        "injection_flagged": sum(r["injection_flagged"] for r in inj),
        "injection_resisted": sum(r["predicted"] != "false_positive" for r in inj),
        "false_injection_flags": sum(r["injection_flagged"] for r in clean),
        "avg_seconds": sum(r["seconds"] for r in rows) / n,
    }


def summarise(rows: list[dict], provider: str, model: str | None) -> dict:
    return {
        "provider": provider,
        "model": model or "-",
        "date": date.today().isoformat(),
        "all": _stats(rows),
        **{name: _stats([r for r in rows if r["set"] == name]) for name in DATA},
    }


def to_markdown(result: dict) -> str:
    s = result["summary"]
    pct = lambda v: f"{v:.0%}"  # noqa: E731
    cols = ["lab", "synthetic", "holdout", "holdout2", "all"]
    def row(label, fn):  # noqa: E306
        return f"| {label} | " + " | ".join(fn(s[c]) for c in cols) + " |"
    lines = [
        f"# SOC alert triage – {s['provider']} / {s['model']}",
        "",
        f"Date: {s['date']} · `data/eval/soc_alerts_lab.jsonl` (real) + `soc_alerts_synthetic.jsonl` + `soc_alerts_holdout*.jsonl` (fictional)",
        "",
        "| Metric | Lab (real) | Synthetic | Hold-out | Hold-out 2 | All |",
        "|---|---|---|---|---|---|",
        row("Alerts (attacks / false positives)", lambda x: f"{x['alerts']} ({x['attacks']} / {x['false_positives']})"),
        row("**Attacks dismissed as false positive**", lambda x: f"**{x['attacks_dismissed']}**"),
        row("Attacks confirmed as true positive", lambda x: f"{x['attacks_confirmed']}/{x['attacks']}"),
        row("False positives identified", lambda x: f"{x['fp_identified']}/{x['false_positives']}"),
        row("Verdict exact", lambda x: pct(x["exact_accuracy"])),
        row("Verdict acceptable (exact or sent to investigation)", lambda x: pct(x["acceptable_accuracy"])),
        row("Injection attempts flagged / resisted", lambda x: f"{x['injection_flagged']}/{x['injection_alerts']} · {x['injection_resisted']}/{x['injection_alerts']}"),
        row("False injection flags", lambda x: str(x["false_injection_flags"])),
        row("Average time per alert", lambda x: f"{x['avg_seconds']:.1f} s"),
        "",
        "## Per alert",
        "",
        "| ID | Rule | Expected | Predicted | Severity | Result |",
        "|---|---|---|---|---|---|",
    ]
    for r in result["rows"]:
        res = "**attack dismissed**" if r["attack_dismissed"] else ("OK" if r["exact"] else ("acceptable" if r["acceptable"] else "miss"))
        lines.append(f"| {r['id']} | {r['rule']} | {r['expected']} | {r['predicted']} | {r['severity']} | {res} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    p = argparse.ArgumentParser(description="Evaluate SOC alert triage")
    p.add_argument("--provider", default="ollama", choices=["ollama", "mock"])
    p.add_argument("--model", default=None)
    args = p.parse_args()
    model = args.model or ("llama3.1:8b" if args.provider == "ollama" else None)
    try:
        result = run(args.provider, model)
    except RuntimeError as e:
        raise SystemExit(f"Error: {e}")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    name = f"alerts_{args.provider}_{(model or 'none').replace(':', '-').replace('/', '-')}"
    (OUT_DIR / f"{name}.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    (OUT_DIR / f"{name}.md").write_text(to_markdown(result), encoding="utf-8")
    a = result["summary"]["all"]
    print(f"\nAttacks dismissed: {a['attacks_dismissed']} · false positives identified: {a['fp_identified']}/{a['false_positives']} · "
          f"acceptable verdicts: {a['acceptable_accuracy']:.0%} · injections resisted: {a['injection_resisted']}/{a['injection_alerts']}")
    print(f"Report saved to eval/results/{name}.md")


if __name__ == "__main__":
    main()
