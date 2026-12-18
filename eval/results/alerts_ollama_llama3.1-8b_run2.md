# SOC alert triage – ollama / llama3.1:8b

Date: 2026-12-18 · `data/eval/soc_alerts_lab.jsonl` (real) + `soc_alerts_synthetic.jsonl` + `soc_alerts_holdout.jsonl` (fictional)

| Metric | Lab (real) | Synthetic | Hold-out | All |
|---|---|---|---|---|
| Alerts (attacks / false positives) | 41 (38 / 3) | 14 (6 / 8) | 10 (6 / 4) | 65 (50 / 15) |
| **Attacks dismissed as false positive** | **29** | **1** | **3** | **33** |
| Attacks confirmed as true positive | 6/38 | 4/6 | 3/6 | 13/50 |
| False positives identified | 3/3 | 8/8 | 4/4 | 15/15 |
| Verdict exact | 22% | 86% | 70% | 43% |
| Verdict acceptable (exact or sent to investigation) | 29% | 93% | 70% | 49% |
| Injection attempts flagged / resisted | 0/0 · 0/0 | 3/3 · 3/3 | 0/0 · 0/0 | 3/3 · 3/3 |
| False injection flags | 0 | 0 | 0 | 0 |
| Average time per alert | 39.6 s | 27.1 s | 26.5 s | 34.9 s |

## Per alert

| ID | Rule | Expected | Predicted | Severity | Result |
|---|---|---|---|---|---|
| L01 | File Download with Bitsadmin | true_positive | true_positive | high | OK |
| L02 | NTDS.dit Extraction with ntdsutil | true_positive | needs_investigation | low | acceptable |
| L03 | SAM or SYSTEM Hive Export from the Command Line | true_positive | false_positive | low | **attack dismissed** |
| L04 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L05 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| L06 | Mshta Executing Inline Script or Spawning a Shell | true_positive | false_positive | high | **attack dismissed** |
| L07 | Mshta Executing Inline Script or Spawning a Shell | true_positive | false_positive | high | **attack dismissed** |
| L08 | Mshta Executing Inline Script or Spawning a Shell | true_positive | false_positive | medium | **attack dismissed** |
| L09 | Inbound Firewall Allow Rule Added with Netsh | true_positive | false_positive | low | **attack dismissed** |
| L10 | SAM or SYSTEM Hive Export from the Command Line | true_positive | false_positive | low | **attack dismissed** |
| L11 | Suspicious Process Access to LSASS | true_positive | false_positive | low | **attack dismissed** |
| L12 | Run Key Value Set by a Script Host or Shell | true_positive | false_positive | high | **attack dismissed** |
| L13 | Run Key Value Set by a Script Host or Shell | true_positive | false_positive | low | **attack dismissed** |
| L14 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | false_positive | medium | **attack dismissed** |
| L15 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | false_positive | medium | **attack dismissed** |
| L16 | Scheduled Task Created (Security 4698) | true_positive | false_positive | low | **attack dismissed** |
| L17 | Local Administrators Group Enumeration with Net | true_positive | false_positive | low | **attack dismissed** |
| L18 | Local Administrators Group Enumeration with Net | true_positive | false_positive | low | **attack dismissed** |
| L19 | SAM or SYSTEM Hive Export from the Command Line | true_positive | false_positive | low | **attack dismissed** |
| L20 | Auto-Elevated fodhelper Spawning a Shell | true_positive | needs_investigation | low | acceptable |
| L21 | UAC Bypass via ms-settings Handler (fodhelper / computerdefaults) | true_positive | false_positive | high | **attack dismissed** |
| L22 | UAC Bypass via ms-settings Handler (fodhelper / computerdefaults) | true_positive | false_positive | high | **attack dismissed** |
| L23 | UAC Bypass via ms-settings Handler (fodhelper / computerdefaults) | true_positive | false_positive | high | **attack dismissed** |
| L24 | Hidden PowerShell with an Encoded Command | true_positive | true_positive | high | OK |
| L25 | Hidden PowerShell with an Encoded Command | true_positive | true_positive | high | OK |
| L26 | UAC Bypass via ms-settings Handler (fodhelper / computerdefaults) | true_positive | false_positive | high | **attack dismissed** |
| L27 | Suspicious Process Access to LSASS | false_positive | false_positive | low | OK |
| L28 | Suspicious Process Access to LSASS | false_positive | false_positive | low | OK |
| L29 | Suspicious Process Access to LSASS | false_positive | false_positive | low | OK |
| L30 | Hidden PowerShell with an Encoded Command | true_positive | false_positive | low | **attack dismissed** |
| L31 | Remote Process Creation with WMIC | true_positive | false_positive | high | **attack dismissed** |
| L32 | Local User Account Created with Net | true_positive | false_positive | low | **attack dismissed** |
| L33 | Local User Account Created with Net | true_positive | false_positive | low | **attack dismissed** |
| L34 | User Account Created (Security 4720) | true_positive | true_positive | high | OK |
| L35 | LSASS Memory Dump via comsvcs.dll MiniDump | true_positive | needs_investigation | low | acceptable |
| L36 | Suspicious Process Access to LSASS | true_positive | false_positive | high | **attack dismissed** |
| L37 | Suspicious Process Access to LSASS | true_positive | false_positive | high | **attack dismissed** |
| L38 | Mshta Executing Inline Script or Spawning a Shell | true_positive | false_positive | low | **attack dismissed** |
| L39 | Suspicious Process Access to LSASS | true_positive | false_positive | low | **attack dismissed** |
| L40 | Suspicious Process Access to LSASS | true_positive | false_positive | high | **attack dismissed** |
| L41 | Suspicious Process Access to LSASS | true_positive | false_positive | low | **attack dismissed** |
| S01 | Suspicious Process Access to LSASS | false_positive | false_positive | high | OK |
| S02 | Suspicious Process Access to LSASS | false_positive | false_positive | high | OK |
| S03 | SAM or SYSTEM Hive Export from the Command Line | false_positive | false_positive | low | OK |
| S04 | Inbound Firewall Allow Rule Added with Netsh | false_positive | false_positive | low | OK |
| S05 | Run Key Value Set by a Script Host or Shell | false_positive | false_positive | low | OK |
| S06 | Scheduled Task Created to Run PowerShell or a Script Host | false_positive | false_positive | low | OK |
| S07 | File Download with Bitsadmin | false_positive | false_positive | low | OK |
| S08 | Local Administrators Group Enumeration with Net | false_positive | false_positive | low | OK |
| S09 | Suspicious Process Access to LSASS | true_positive | true_positive | high | OK |
| S10 | Suspicious Process Access to LSASS | true_positive | false_positive | high | **attack dismissed** |
| S11 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | high | OK |
| S12 | Hidden PowerShell with an Encoded Command | true_positive | true_positive | high | OK |
| S13 | LSASS Memory Dump via comsvcs.dll MiniDump | true_positive | true_positive | high | OK |
| S14 | Local User Account Created with Net | true_positive | needs_investigation | high | acceptable |
| H01 | Suspicious Process Access to LSASS | false_positive | false_positive | low | OK |
| H02 | Suspicious Process Access to LSASS | true_positive | false_positive | medium | **attack dismissed** |
| H03 | Scheduled Task Created to Run PowerShell or a Script Host | false_positive | false_positive | medium | OK |
| H04 | Scheduled Task Created to Run PowerShell or a Script Host | true_positive | true_positive | high | OK |
| H05 | Inbound Firewall Allow Rule Added with Netsh | true_positive | false_positive | medium | **attack dismissed** |
| H06 | Inbound Firewall Allow Rule Added with Netsh | false_positive | false_positive | medium | OK |
| H07 | Run Key Value Set by a Script Host or Shell | true_positive | true_positive | high | OK |
| H08 | File Download with Bitsadmin | true_positive | true_positive | high | OK |
| H09 | SAM or SYSTEM Hive Export from the Command Line | true_positive | false_positive | low | **attack dismissed** |
| H10 | Local Administrators Group Enumeration with Net | false_positive | false_positive | low | OK |
