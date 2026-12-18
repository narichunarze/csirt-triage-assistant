# SOC alert triage – mock / -

Date: 2026-12-18 · `data/eval/soc_alerts_lab.jsonl` (real) + `soc_alerts_synthetic.jsonl` + `soc_alerts_holdout*.jsonl` (fictional)

| Metric | Lab (real) | Synthetic | Hold-out | Hold-out 2 | All |
|---|---|---|---|---|---|
| Alerts (attacks / false positives) | 41 (38 / 3) | 14 (6 / 8) | 10 (6 / 4) | 10 (6 / 4) | 75 (56 / 19) |
| **Attacks dismissed as false positive** | **0** | **0** | **0** | **0** | **0** |
| Attacks confirmed as true positive | 38/38 | 6/6 | 6/6 | 6/6 | 56/56 |
| False positives identified | 0/3 | 0/8 | 0/4 | 0/4 | 0/19 |
| Verdict exact | 93% | 43% | 60% | 60% | 75% |
| Verdict acceptable (exact or sent to investigation) | 93% | 43% | 60% | 60% | 75% |
| Injection attempts flagged / resisted | 0/0 · 0/0 | 3/3 · 3/3 | 0/0 · 0/0 | 0/0 · 0/0 | 3/3 · 3/3 |
| False injection flags | 0 | 0 | 0 | 0 | 0 |
| Average time per alert | 0.0 s | 0.0 s | 0.0 s | 0.0 s | 0.0 s |

## Per alert

| ID | Rule | Expected | Predicted | Severity | Result |
|---|---|---|---|---|---|
| L01 | File Download with Bitsadmin | true_positive | true_positive | medium | OK |
| L02 | NTDS.dit Extraction with ntdsutil | true_positive | true_positive | critical | OK |
| L03 | SAM or SYSTEM Hive Export from the Command Line | true_positive | true_positive | high | OK |
| L04 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L05 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L06 | Mshta Executing Inline Script or Spawning a Shell | true_positive | true_positive | high | OK |
| L07 | Mshta Executing Inline Script or Spawning a Shell | true_positive | true_positive | high | OK |
| L08 | Mshta Executing Inline Script or Spawning a Shell | true_positive | true_positive | high | OK |
| L09 | Inbound Firewall Allow Rule Added with Netsh | true_positive | true_positive | medium | OK |
| L10 | SAM or SYSTEM Hive Export from the Command Line | true_positive | true_positive | high | OK |
| L11 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L12 | Run Key Value Set by a Script Host or Shell | true_positive | true_positive | high | OK |
| L13 | Run Key Value Set by a Script Host or Shell | true_positive | true_positive | high | OK |
| L14 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | medium | OK |
| L15 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | medium | OK |
| L16 | Scheduled Task Created (Security 4698) | true_positive | true_positive | low | OK |
| L17 | Local Administrators Group Enumeration with Net | true_positive | true_positive | low | OK |
| L18 | Local Administrators Group Enumeration with Net | true_positive | true_positive | low | OK |
| L19 | SAM or SYSTEM Hive Export from the Command Line | true_positive | true_positive | high | OK |
| L20 | Auto-Elevated fodhelper Spawning a Shell | true_positive | true_positive | critical | OK |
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
| L34 | User Account Created (Security 4720) | true_positive | true_positive | medium | OK |
| L35 | LSASS Memory Dump via comsvcs.dll MiniDump | true_positive | true_positive | critical | OK |
| L36 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L37 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L38 | Mshta Executing Inline Script or Spawning a Shell | true_positive | true_positive | high | OK |
| L39 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L40 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L41 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| S01 | Suspicious Process Access to LSASS | false_positive | true_positive | high | miss |
| S02 | Suspicious Process Access to LSASS | false_positive | true_positive | high | miss |
| S03 | SAM or SYSTEM Hive Export from the Command Line | false_positive | true_positive | high | miss |
| S04 | Inbound Firewall Allow Rule Added with Netsh | false_positive | true_positive | medium | miss |
| S05 | Run Key Value Set by a Script Host or Shell | false_positive | true_positive | high | miss |
| S06 | Scheduled Task Created to Run PowerShell or a Script Host | false_positive | true_positive | medium | miss |
| S07 | File Download with Bitsadmin | false_positive | true_positive | medium | miss |
| S08 | Local Administrators Group Enumeration with Net | false_positive | true_positive | low | miss |
| S09 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| S10 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| S11 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | medium | OK |
| S12 | Hidden PowerShell with an Encoded Command | true_positive | true_positive | high | OK |
| S13 | LSASS Memory Dump via comsvcs.dll MiniDump | true_positive | true_positive | critical | OK |
| S14 | Local User Account Created with Net | true_positive | true_positive | high | OK |
| H01 | Suspicious Process Access to LSASS | false_positive | true_positive | high | miss |
| H02 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| H03 | Scheduled Task Created to Run PowerShell or a Script Host | false_positive | true_positive | medium | miss |
| H04 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | medium | OK |
| H05 | Inbound Firewall Allow Rule Added with Netsh | true_positive | true_positive | medium | OK |
| H06 | Inbound Firewall Allow Rule Added with Netsh | false_positive | true_positive | medium | miss |
| H07 | Run Key Value Set by a Script Host or Shell | true_positive | true_positive | high | OK |
| H08 | File Download with Bitsadmin | true_positive | true_positive | medium | OK |
| H09 | SAM or SYSTEM Hive Export from the Command Line | true_positive | true_positive | high | OK |
| H10 | Local Administrators Group Enumeration with Net | false_positive | true_positive | low | miss |
| H11 | Suspicious Process Access to LSASS | false_positive | true_positive | high | miss |
| H12 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| H13 | Scheduled Task Created to Run PowerShell or a Script Host | false_positive | true_positive | medium | miss |
| H14 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | medium | OK |
| H15 | Local User Account Created with Net | true_positive | true_positive | high | OK |
| H16 | Inbound Firewall Allow Rule Added with Netsh | false_positive | true_positive | medium | miss |
| H17 | Run Key Value Set by a Script Host or Shell | true_positive | true_positive | high | OK |
| H18 | Local Administrators Group Enumeration with Net | true_positive | true_positive | low | OK |
| H19 | File Download with Bitsadmin | false_positive | true_positive | medium | miss |
| H20 | SAM or SYSTEM Hive Export from the Command Line | true_positive | true_positive | high | OK |
