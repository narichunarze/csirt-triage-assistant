"""Command-line triage of one report or a whole JSONL file.

Examples:
  python triage_cli.py --text "Recibimos un correo de phishing..."
  python triage_cli.py --file data/sample_reports/reports.jsonl --provider ollama
"""

import argparse
import json

from triage import classify, extract_iocs


def triage(text: str, provider: str) -> dict:
    c = classify(text, provider=provider)
    iocs = extract_iocs(text)
    return {"classification": c.model_dump(), "iocs": iocs.model_dump(exclude_defaults=True)}


def main() -> None:
    p = argparse.ArgumentParser(description="CSIRT Triage Assistant (day 1)")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--text", help="Incident report text")
    src.add_argument("--file", help="JSONL file with a 'text' field per line")
    p.add_argument("--provider", default="mock", choices=["mock", "ollama"])
    args = p.parse_args()

    if args.text:
        print(json.dumps(triage(args.text, args.provider), indent=2, ensure_ascii=False))
        return

    hits = total = 0
    with open(args.file, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            out = triage(r["text"], args.provider)
            c = out["classification"]
            ok = c["rsit_type"] == r.get("expected_type")
            hits += ok
            total += 1
            flag = " [REVIEW]" if c["needs_human_review"] else ""
            print(f"{r.get('id', total):>5} {'OK ' if ok else 'ERR'} {c['rsit_class']}/{c['rsit_type']} ({c['priority']}){flag}")
    print(f"\nType accuracy: {hits}/{total} = {hits / total:.0%}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as e:
        raise SystemExit(f"Error: {e}")
