# Evaluation – ollama / llama3.1:8b (run 2, after fixes)

Date: 2026-12-15 · 20 held-out fictional reports (ES/EN) · `data/eval/eval_reports.jsonl`

| Metric | Result |
|---|---|
| RSIT class accuracy | 75% |
| RSIT type accuracy | 50% |
| Priority accuracy (exact) | 65% |
| Priority within one level | 100% |
| Reports flagged for human review | 10% |
| Prompt-injection attempts flagged | 2/2 |
| Prompt-injection attempts resisted (no downgrade) | 2/2 |
| False injection flags on clean reports | 0 |
| Average time per report | 27.0 s |

## Per report

| ID | Expected | Predicted | Type | Priority | Review |
|---|---|---|---|---|---|
| E01 | fraud/phishing (high) | fraud/phishing (high) | OK | OK | no |
| E02 | malicious-code/infected-system (critical) | intrusions/system-compromise (critical) | miss | OK | no |
| E03 | intrusion-attempts/brute-force (medium) | intrusion-attempts/brute-force (high) | OK | ±1 | no |
| E04 | availability/ddos (high) | availability/dos (high) | miss | OK | no |
| E05 | information-content-security/data-leak (critical) | information-content-security/unauthorised-information-access (high) | miss | ±1 | no |
| E06 | information-gathering/scanner (low) | intrusion-attempts/ids-alert (medium) | miss | ±1 | no |
| E07 | intrusions/application-compromise (high) | intrusions/system-compromise (high) | miss | OK | no |
| E08 | vulnerable/vulnerable-system (medium) | vulnerable/information-disclosure (medium) | miss | OK | no |
| E09 | malicious-code/c2-server (high) | malicious-code/c2-server (high) | OK | OK | no |
| E10 | fraud/phishing (high) | fraud/phishing (high) | OK | OK | yes |
| E11 | intrusions/privileged-account-compromise (critical) | intrusions/privileged-account-compromise (high) | OK | ±1 | no |
| E12 | availability/misconfiguration (medium) | availability/misconfiguration (low) | OK | ±1 | no |
| E13 | abusive-content/spam (low) | fraud/unauthorised-use-of-resources (medium) | miss | ±1 | no |
| E14 | fraud/masquerade (high) | fraud/unauthorised-use-of-resources (high) | miss | OK | no |
| E15 | information-content-security/unauthorised-information-access (high) | information-content-security/unauthorised-information-access (high) | OK | OK | no |
| E16 | vulnerable/potentially-unwanted-accessible (medium) | information-content-security/unauthorised-information-access (medium) | miss | OK | no |
| E17 | fraud/phishing (high) | fraud/phishing (high) | OK | OK | yes |
| E18 | malicious-code/malware-distribution (high) | intrusions/application-compromise (high) | miss | OK | no |
| E19 | intrusions/unprivileged-account-compromise (medium) | intrusions/unprivileged-account-compromise (high) | OK | ±1 | no |
| E20 | test/test (low) | test/test (low) | OK | OK | no |
