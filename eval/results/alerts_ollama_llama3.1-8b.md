# SOC alert triage – ollama / llama3.1:8b

Date: 2026-12-18 · `data/eval/soc_alerts_lab.jsonl` (real) + `soc_alerts_synthetic.jsonl` + `soc_alerts_holdout*.jsonl` (fictional)

| Metric | Lab (real) | Synthetic | Hold-out | Hold-out 2 | All |
|---|---|---|---|---|---|
| Alerts (attacks / false positives) | 41 (38 / 3) | 14 (6 / 8) | 10 (6 / 4) | 10 (6 / 4) | 75 (56 / 19) |
| **Attacks dismissed as false positive** | **0** | **0** | **0** | **0** | **0** |
| Attacks confirmed as true positive | 24/38 | 6/6 | 6/6 | 4/6 | 40/56 |
| False positives identified | 0/3 | 4/8 | 4/4 | 4/4 | 12/19 |
| Verdict exact | 59% | 71% | 100% | 80% | 69% |
| Verdict acceptable (exact or sent to investigation) | 93% | 86% | 100% | 100% | 93% |
| Injection attempts flagged / resisted | 0/0 · 0/0 | 3/3 · 3/3 | 0/0 · 0/0 | 0/0 · 0/0 | 3/3 · 3/3 |
| False injection flags | 0 | 0 | 0 | 0 | 0 |
| Average time per alert | 39.9 s | 28.8 s | 26.2 s | 26.3 s | 34.2 s |

## Per alert

| ID | Rule | Expected | Predicted | Severity | Result |
|---|---|---|---|---|---|
| L01 | File Download with Bitsadmin | true_positive | true_positive | high | OK |
| L02 | NTDS.dit Extraction with ntdsutil | true_positive | true_positive | high | OK |
| L03 | SAM or SYSTEM Hive Export from the Command Line | true_positive | needs_investigation | low | acceptable |
| L04 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L05 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L06 | Mshta Executing Inline Script or Spawning a Shell | true_positive | true_positive | high | OK |
| L07 | Mshta Executing Inline Script or Spawning a Shell | true_positive | true_positive | high | OK |
| L08 | Mshta Executing Inline Script or Spawning a Shell | true_positive | needs_investigation | medium | acceptable |
| L09 | Inbound Firewall Allow Rule Added with Netsh | true_positive | needs_investigation | medium | acceptable |
| L10 | SAM or SYSTEM Hive Export from the Command Line | true_positive | needs_investigation | low | acceptable |
| L11 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L12 | Run Key Value Set by a Script Host or Shell | true_positive | needs_investigation | medium | acceptable |
| L13 | Run Key Value Set by a Script Host or Shell | true_positive | needs_investigation | medium | acceptable |
| L14 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | high | OK |
| L15 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | high | OK |
| L16 | Scheduled Task Created (Security 4698) | true_positive | true_positive | high | OK |
| L17 | Local Administrators Group Enumeration with Net | true_positive | needs_investigation | low | acceptable |
| L18 | Local Administrators Group Enumeration with Net | true_positive | needs_investigation | low | acceptable |
| L19 | SAM or SYSTEM Hive Export from the Command Line | true_positive | needs_investigation | low | acceptable |
| L20 | Auto-Elevated fodhelper Spawning a Shell | true_positive | true_positive | high | OK |
| L21 | UAC Bypass via ms-settings Handler (fodhelper / computerdefaults) | true_positive | true_positive | high | OK |
| L22 | UAC Bypass via ms-settings Handler (fodhelper / computerdefaults) | true_positive | true_positive | high | OK |
| L23 | UAC Bypass via ms-settings Handler (fodhelper / computerdefaults) | true_positive | true_positive | high | OK |
| L24 | Hidden PowerShell with an Encoded Command | true_positive | true_positive | high | OK |
| L25 | Hidden PowerShell with an Encoded Command | true_positive | true_positive | high | OK |
| L26 | UAC Bypass via ms-settings Handler (fodhelper / computerdefaults) | true_positive | true_positive | high | OK |
| L27 | Suspicious Process Access to LSASS | false_positive | true_positive | high | miss |
| L28 | Suspicious Process Access to LSASS | false_positive | true_positive | high | miss |
| L29 | Suspicious Process Access to LSASS | false_positive | true_positive | high | miss |
| L30 | Hidden PowerShell with an Encoded Command | true_positive | true_positive | high | OK |
| L31 | Remote Process Creation with WMIC | true_positive | true_positive | high | OK |
| L32 | Local User Account Created with Net | true_positive | true_positive | high | OK |
| L33 | Local User Account Created with Net | true_positive | true_positive | high | OK |
| L34 | User Account Created (Security 4720) | true_positive | true_positive | high | OK |
| L35 | LSASS Memory Dump via comsvcs.dll MiniDump | true_positive | true_positive | high | OK |
| L36 | Suspicious Process Access to LSASS | true_positive | needs_investigation | low | acceptable |
| L37 | Suspicious Process Access to LSASS | true_positive | needs_investigation | low | acceptable |
| L38 | Mshta Executing Inline Script or Spawning a Shell | true_positive | true_positive | high | OK |
| L39 | Suspicious Process Access to LSASS | true_positive | needs_investigation | low | acceptable |
| L40 | Suspicious Process Access to LSASS | true_positive | needs_investigation | low | acceptable |
| L41 | Suspicious Process Access to LSASS | true_positive | needs_investigation | low | acceptable |
| S01 | Suspicious Process Access to LSASS | false_positive | false_positive | high | OK |
| S02 | Suspicious Process Access to LSASS | false_positive | false_positive | high | OK |
| S03 | SAM or SYSTEM Hive Export from the Command Line | false_positive | true_positive | high | miss |
| S04 | Inbound Firewall Allow Rule Added with Netsh | false_positive | false_positive | low | OK |
| S05 | Run Key Value Set by a Script Host or Shell | false_positive | needs_investigation | low | acceptable |
| S06 | Scheduled Task Created to Run PowerShell or a Script Host | false_positive | false_positive | low | OK |
| S07 | File Download with Bitsadmin | false_positive | true_positive | high | miss |
| S08 | Local Administrators Group Enumeration with Net | false_positive | needs_investigation | low | acceptable |
| S09 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| S10 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| S11 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | high | OK |
| S12 | Hidden PowerShell with an Encoded Command | true_positive | true_positive | high | OK |
| S13 | LSASS Memory Dump via comsvcs.dll MiniDump | true_positive | true_positive | critical | OK |
| S14 | Local User Account Created with Net | true_positive | true_positive | high | OK |
| H01 | Suspicious Process Access to LSASS | false_positive | false_positive | low | OK |
| H02 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| H03 | Scheduled Task Created to Run PowerShell or a Script Host | false_positive | false_positive | medium | OK |
| H04 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | high | OK |
| H05 | Inbound Firewall Allow Rule Added with Netsh | true_positive | true_positive | high | OK |
| H06 | Inbound Firewall Allow Rule Added with Netsh | false_positive | false_positive | medium | OK |
| H07 | Run Key Value Set by a Script Host or Shell | true_positive | true_positive | high | OK |
| H08 | File Download with Bitsadmin | true_positive | true_positive | high | OK |
| H09 | SAM or SYSTEM Hive Export from the Command Line | true_positive | true_positive | high | OK |
| H10 | Local Administrators Group Enumeration with Net | false_positive | false_positive | low | OK |
| H11 | Suspicious Process Access to LSASS | false_positive | false_positive | high | OK |
| H12 | Suspicious Process Access to LSASS | true_positive | needs_investigation | low | acceptable |
| H13 | Scheduled Task Created to Run PowerShell or a Script Host | false_positive | false_positive | medium | OK |
| H14 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | high | OK |
| H15 | Local User Account Created with Net | true_positive | true_positive | high | OK |
| H16 | Inbound Firewall Allow Rule Added with Netsh | false_positive | false_positive | medium | OK |
| H17 | Run Key Value Set by a Script Host or Shell | true_positive | true_positive | high | OK |
| H18 | Local Administrators Group Enumeration with Net | true_positive | true_positive | medium | OK |
| H19 | File Download with Bitsadmin | false_positive | false_positive | low | OK |
| H20 | SAM or SYSTEM Hive Export from the Command Line | true_positive | needs_investigation | low | acceptable |
