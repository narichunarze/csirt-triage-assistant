# CSIRT Triage Assistant

LLM-assisted triage for incident reports received by a national CSIRT.
The assistant **suggests**; the analyst **decides**.

> Status: day 2 of 3 — classification, IOCs, CVSS v4.0, bilingual advisories, web UI and audit log.
> Coming next: evaluation on a held-out set of reports.

![CSIRT Triage Assistant UI](docs/screenshot.png)

## What it does

| Step | How |
|---|---|
| Classify the incident with the [ENISA Reference Security Incident Taxonomy](https://github.com/enisaeu/Reference-Security-Incident-Taxonomy-Task-Force) | LLM with JSON output validated against the taxonomy |
| Assign a priority (critical / high / medium / low) | LLM, guided by sector and impact rules |
| Extract IOCs (IPs, URLs, domains, emails, hashes, CVEs), including defanged ones (`hxxp`, `[.]`) | Regular expressions — no LLM, fully deterministic |
| Score vulnerabilities with CVSS v4.0 | The LLM may propose a vector; the score is always computed with FIRST's formula (`cvss` library) and the analyst can edit it |
| Draft advisories in Spanish and English | Templates filled only with validated fields, TLP 2.0 label, defanged indicators |
| Flag cases for human review | Invalid labels, low confidence, or prompt-injection attempts |
| Log every analyst decision | Append-only `audit_log.jsonl` with a SHA-256 of the report, never the report itself |

## Security by design

- **Local-only AI (Ollama):** national CSIRTs often cannot send incident data to cloud services. The model runs on the analyst's machine, so nothing leaves it. The UI and its icons also work fully offline.
- **Prompt-injection resistant:** reports are untrusted data. They go inside `<report>` tags, the model's output is validated, and any manipulation attempt is flagged for review (see report `R010`).
- **Human in the loop:** every result carries `needs_human_review` and the reasons; nothing is sent without analyst approval.
- **No invented facts in advisories:** drafts are built from templates and validated fields, not free LLM text.
- **Privacy-preserving audit trail:** the log keeps who decided what and when, plus a hash of the report.

## Quick start

```bash
pip install -r requirements.txt

# Web interface
python -m streamlit run app.py

# Offline keyword baseline (no model needed)
python triage_cli.py --file data/sample_reports/reports.jsonl

# Local LLM (install Ollama, then: ollama pull llama3.1:8b)
python triage_cli.py --file data/sample_reports/reports.jsonl --provider ollama

# Single report
python triage_cli.py --text "Recibimos un correo de phishing..." --provider ollama

pytest -q
```

## Data

All sample reports in `data/sample_reports/` are **fictional**. They use reserved domains (`.test`, `example.test`) and documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

## Author

Nari Chun Arze — [github.com/narichunarze](https://github.com/narichunarze)
