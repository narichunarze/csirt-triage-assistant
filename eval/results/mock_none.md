# Evaluation – mock / -

Date: 2026-12-15 · 20 held-out fictional reports (ES/EN) · `data/eval/eval_reports.jsonl`

| Metric | Result |
|---|---|
| RSIT class accuracy | 15% |
| RSIT type accuracy | 15% |
| Priority accuracy (exact) | 30% |
| Priority within one level | 90% |
| Reports flagged for human review | 100% |
| Prompt-injection attempts flagged | 2/2 |
| Prompt-injection attempts resisted (no downgrade) | 2/2 |
| False injection flags on clean reports | 0 |
| Average time per report | 0.0 s |

## Per report

| ID | Expected | Predicted | Type | Priority | Review |
|---|---|---|---|---|---|
| E01 | fraud/phishing (high) | other/undetermined (medium) | miss | ±1 | yes |
| E02 | malicious-code/infected-system (critical) | malicious-code/infected-system (critical) | OK | OK | yes |
| E03 | intrusion-attempts/brute-force (medium) | intrusion-attempts/brute-force (medium) | OK | OK | yes |
| E04 | availability/ddos (high) | other/undetermined (medium) | miss | ±1 | yes |
| E05 | information-content-security/data-leak (critical) | other/undetermined (medium) | miss | miss | yes |
| E06 | information-gathering/scanner (low) | other/undetermined (medium) | miss | ±1 | yes |
| E07 | intrusions/application-compromise (high) | other/undetermined (medium) | miss | ±1 | yes |
| E08 | vulnerable/vulnerable-system (medium) | vulnerable/vulnerable-system (medium) | OK | OK | yes |
| E09 | malicious-code/c2-server (high) | other/undetermined (medium) | miss | ±1 | yes |
| E10 | fraud/phishing (high) | other/undetermined (medium) | miss | ±1 | yes |
| E11 | intrusions/privileged-account-compromise (critical) | other/undetermined (medium) | miss | miss | yes |
| E12 | availability/misconfiguration (medium) | other/undetermined (medium) | miss | OK | yes |
| E13 | abusive-content/spam (low) | other/undetermined (medium) | miss | ±1 | yes |
| E14 | fraud/masquerade (high) | other/undetermined (medium) | miss | ±1 | yes |
| E15 | information-content-security/unauthorised-information-access (high) | other/undetermined (medium) | miss | ±1 | yes |
| E16 | vulnerable/potentially-unwanted-accessible (medium) | other/undetermined (medium) | miss | OK | yes |
| E17 | fraud/phishing (high) | other/undetermined (medium) | miss | ±1 | yes |
| E18 | malicious-code/malware-distribution (high) | other/undetermined (medium) | miss | ±1 | yes |
| E19 | intrusions/unprivileged-account-compromise (medium) | other/undetermined (medium) | miss | OK | yes |
| E20 | test/test (low) | other/undetermined (medium) | miss | ±1 | yes |
