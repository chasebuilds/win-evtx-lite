# win-evtx-lite

Triage for exported Windows event data. Point it at event XML (from `wevtutil qe <log> /f:xml` or Event Viewer "Save as XML") or JSON (from `Get-WinEvent | ConvertTo-Json` and similar exports), and it normalizes the events, runs twelve explainable detections, and writes findings and a merged timeline as text, JSON, CSV, Markdown or a self-contained HTML report.

This is a portfolio project by chasebuilds. It is not a replacement for a SIEM, Chainsaw, Hayabusa or real Sigma tooling, and it is not affiliated with Microsoft, MITRE, the Sigma project or any of those tools. It reads exported text, not binary `.evtx` files. Its detections were written and tested by one person against synthetic data only (see [Evaluation and limits](#evaluation-and-limits)).

![Overview, light theme](docs/overview-light.png)

## Install

Python 3.11 or newer. No runtime dependencies (stdlib only).

```sh
pip install -e ".[dev]"     # from a checkout; dev extra adds pytest and ruff
win-evtx-lite --help
```

PyPI name check: `https://pypi.org/pypi/win-evtx-lite/json` returned 404 on 2026-12-05, so the distribution name `win-evtx-lite` was free then. The package is not published.

## Quick start

```sh
win-evtx-lite demo --out demo-output          # writes synthetic XML + JSONL exports and a report
win-evtx-lite scan demo-output                # findings as text
win-evtx-lite scan demo-output -f html -o report.html
win-evtx-lite timeline demo-output --lane account --only-flagged
win-evtx-lite pivot demo-output --ip 203.0.113.77
win-evtx-lite rules
win-evtx-lite eval                            # precision/recall on the seeded synthetic set
```

`demo` writes made-up events only. Nothing in this repo reads the event logs of the machine it runs on.

## Inputs

| Input | What is read |
|---|---|
| Event XML | `<Event>` elements with or without an `<Events>` root, any namespace. `System` gives time (UTC), channel, provider, event ID, computer, record ID and `Security/@UserID`. `EventData/Data[@Name]` and `UserData/*/*` (for example 1102 `LogFileCleared`) become data fields. Unnamed `Data` becomes `Data0`, `Data1`, ... |
| JSON / JSON lines | An array or one object per line. Common names for each system field (`Id`/`EventID`, `LogName`/`Channel`, `ProviderName`, `MachineName`/`Computer`, `RecordId`/`EventRecordID`, `TimeCreated`/`@timestamp`). Data from `EventData` (object or `{Name, Value}` list), or a `Properties` array mapped by position for 4624, 4625, 4648, 4672, 4688, 4697, 4698 and 4732 (order taken from the example XML on the Microsoft Learn pages below). Other top-level scalars are kept as data fields. |
| Times | ISO 8601 with 7-digit fractions, offsets, `/Date(ms)/`, epoch seconds or milliseconds. Naive times are treated as UTC. |

XML safety: the stdlib has no defusedxml, so any input containing `<!DOCTYPE` or `<!ENTITY` is refused before parsing. Files over 200 MB and `.evtx` files are refused.

SIDs: script block events (4104) carry only a SID. After loading, SIDs are mapped to names seen in other events in the same data (for example `TargetUserSid` on a 4624), so swimlanes and pivots can show a user name.

## Detections

| ID | Severity | ATT&CK | Events | Fires when |
|---|---|---|---|---|
| WEL-001 | high / medium | T1110.001 | 4625, 4624 | 5+ failures for one account from one source within 10 min; high if a success from the same source follows within 10 min |
| WEL-002 | high | T1110.003 | 4625 | one source fails as 5+ distinct accounts within 30 min (rule with aggregation) |
| WEL-003 | medium | T1021.001 | 4624 | type 10 (RDP) or type 3 logon for an account from a source not seen for it during the baseline |
| WEL-004 | low | T1078 | 4648 | a user (not machine) account supplies another account's credentials |
| WEL-005 | medium | T1078 | 4672 | special privileges for an account that is not a well-known principal, not on `--admins`, not admin-named and not seen with 4672 during the baseline |
| WEL-006 | high | T1543.003 | 7045, 4697 | service image path in Temp, AppData, Users\Public, Downloads, an admin share, or an encoded or `cmd /c` command |
| WEL-007 | medium | T1053.005 | 4698 | task in the Task Scheduler Library root, or with an action in a user-writable path or an encoded command |
| WEL-008 | high | T1685.005 | 1102, 104 | Security log cleared, or another log cleared by the Eventlog provider |
| WEL-009 | medium | T1136.001 | 4720, 4722 | user account created or enabled (machine accounts excluded) |
| WEL-010 | high | T1098 | 4728, 4732, 4756 | member added to Administrators, Domain/Enterprise/Schema Admins, Backup/Account/Server Operators |
| WEL-011 | high | T1059.001 | 4104 | script block with an encoded command, `FromBase64String`, `Net.WebClient`, `DownloadString`/`DownloadFile`, `IEX`/`Invoke-Expression`, or an AMSI tampering marker |
| WEL-012 | high | T1218 | 4688 | certutil, mshta, regsvr32, rundll32, bitsadmin, wmic, msbuild or installutil with download, decode or proxy-execution arguments |

Every finding carries an explanation, the ATT&CK technique ID as plain text, false-positive notes and the event record IDs it covers. `win-evtx-lite rules -f json` prints all of them.

WEL-001, WEL-003 and WEL-005 are stateful Python detections (`detections.py`) because they need a sequence or a learned baseline. The baseline is the first `--baseline-hours` (default 24) of the loaded data; nothing in that window raises WEL-003 or WEL-005. The rest are rules in [`src/win_evtx_lite/rules/builtin.toml`](src/win_evtx_lite/rules/builtin.toml).

Note on T1685.005: the ATT&CK URL for the older ID T1070.001 (Clear Windows Event Logs) redirected to `/techniques/T1685/005` when checked on 2026-12-05, and that page names the sub-technique "Clear Windows Event Logs", so the newer ID is used.

## Rules (a small Sigma-like subset, TOML or JSON)

```toml
[[rules]]
id = "MY-001"
title = "RDP logon to a domain controller"
severity = "medium"                         # info, low, medium, high, critical
attack = "T1021.001"
description = "Why it matters."
falsepositives = ["Admins on the jump host"]
condition = "rdp and dc and not jump"       # and, or, not, ( ), "1 of sel_*", "all of sel_*"

[rules.selections.rdp]
EventID = 4624
LogonType = 10
[rules.selections.dc]
"Computer|startswith" = "DC"
[rules.selections.jump]
IpAddress = ["198.51.100.5", "198.51.100.6"]   # a list means any of these

# optional threshold over a sliding window
# [rules.aggregate]
# timeframe = "30m"            # s, m, h, d
# group_by = ["IpAddress"]
# count_distinct = "TargetUserName"
# threshold = 5
```

Matchers: bare field (equals), `|contains`, `|startswith`, `|endswith`, `|re`, plus `|all` to require every listed value. Matching is case-insensitive. System fields (`EventID`, `Channel`, `Provider`, `Computer`, `EventRecordID`) and any data field can be used. A field that is missing never matches. Load extra rules with `--rules FILE` (repeatable), run only your own with `--no-builtin`, and validate files with `win-evtx-lite rules --check FILE`.

This is deliberately a subset: no YAML, no field-name mapping, no value modifiers beyond the five above, no `near`/correlation syntax.

## Outputs and CLI

| Command | Does |
|---|---|
| `scan INPUT...` | findings; `-f text|json|csv|md|html`, `-o FILE`, `--min-severity`, `--fail-on SEV` (exit 1), `--admins a,b`, `--baseline-hours N`, `--rules FILE`, `--no-builtin` |
| `timeline INPUT...` | merged, time-sorted events with the rules that flagged each; `--lane host|account|none`, `--only-flagged` |
| `pivot INPUT... --user/--host/--ip` | every event naming that entity (subject, target, group member DN, workstation, any field equal to the IP) |
| `rules` | list built-in and extra rules, or `--check FILE` |
| `eval` | score the detections on the seeded synthetic set; `-f text|json|md`, `--seed` |
| `demo` | write synthetic XML + JSONL exports, a Markdown summary and an HTML report |

Exit codes: 0 ok, 1 when `--fail-on` matched, 2 for bad input or rules.

The HTML report is one file with inline CSS and JS, no external fonts, scripts or images, and a strict Content-Security-Policy meta tag. Views: overview, findings (expandable, with record IDs and false-positive notes), timeline (per-host or per-account swimlanes, hover or focus a dot for detail, click an account or IP to pivot) and entities. Light and dark themes follow the system and can be toggled; motion is off under `prefers-reduced-motion`. Example: [`docs/example-report.html`](docs/example-report.html).

| Dark overview | Timeline |
|---|---|
| ![Overview, dark theme](docs/overview-dark.png) | ![Timeline swimlanes](docs/timeline-light.png) |

![Findings, dark theme](docs/findings-dark.png)

## Evaluation and limits

`win-evtx-lite eval` builds a seeded synthetic dataset (`synth.py`): three days of benign background on eight made-up hosts (`*.corp.example`), planted attack chains, hard negatives, known-limit cases and two known false positives. It then scores each detection by matching `(rule id, event record id)` pairs against the labels.

Seed 7, 339 events, 23 findings:

| rule | TP | FP | FN | FN known-limit | precision | recall | recall excl. known limits |
|---|---|---|---|---|---|---|---|
| WEL-001 | 13 | 0 | 11 | 11 | 100.0% | 54.2% | 100.0% |
| WEL-002 | 8 | 0 | 6 | 6 | 100.0% | 57.1% | 100.0% |
| WEL-003 | 3 | 1 | 0 | 0 | 75.0% | 100.0% | 100.0% |
| WEL-004 | 1 | 1 | 0 | 0 | 50.0% | 100.0% | 100.0% |
| WEL-005 | 1 | 0 | 1 | 1 | 100.0% | 50.0% | 100.0% |
| WEL-006 | 2 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| WEL-007 | 1 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| WEL-008 | 2 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| WEL-009 | 2 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| WEL-010 | 1 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| WEL-011 | 3 | 0 | 1 | 1 | 100.0% | 75.0% | 100.0% |
| WEL-012 | 3 | 0 | 1 | 1 | 100.0% | 75.0% | 100.0% |
| ALL | 40 | 2 | 20 | 20 | 95.2% | 66.7% | 100.0% |

Every miss is a planted known limit, and both false positives are planted known false positives:

- Slow spray (one attempt every 40 minutes) falls outside the 30 minute window (WEL-002, 6 records).
- Brute force spread over ten source addresses does not add up, because WEL-001 groups by account and source (11 records; WEL-003 still flags the final success).
- certutil copied to `cu.exe` is missed because WEL-012 keys on the image name (1).
- `-EncodedCommand` built by string concatenation is missed by WEL-011 (1).
- A new account named `adm-temp` passes the admin-name heuristic in WEL-005 (1).
- A user's first logon from a new VPN address fires WEL-003; an admin's deliberate RUNAS fires WEL-004.

Read these numbers for what they are. One author wrote both the detections and the generator that tests them, so the 100% figures mostly show the rules match the scenarios they were designed for. The seed only moves background timing, so other seeds give the same table and add no independent evidence. Background is small (339 events, eight hosts) and much cleaner than a real network. The tool has never been run on real logs, and the thresholds (5 failures in 10 min, 5 accounts in 30 min, 24 h baseline) are starting points, not tuned values. Expect more false positives from WEL-003, WEL-004, WEL-007 and WEL-009 in real environments, and expect misses from anything that renames binaries, obfuscates strings, spreads activity over time or sources, or happens during the baseline window.

Other gaps: no binary `.evtx` parsing, no Sysmon-specific detections, no field normalization across channels beyond the names above, 7045 field names (`ImagePath`, `ServiceName`, `AccountName`) follow common exports and were not checked against a Microsoft page, and the HTML report embeds at most 5,000 events (all flagged events are kept).

## Safety

All fixtures are generated by `synth.py`: hosts under the reserved `.example` domain, addresses from the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, and made-up accounts and SIDs. Suspicious strings are inert placeholders: the only encoded command is base64 of `Write-Output hello`, URLs use `<url-placeholder>` or the reserved `example.invalid`, and AMSI tampering is represented by the token `AMSI-BYPASS-MARKER-EXAMPLE`, not bypass code. Tests check the IP ranges and URLs.

## Sources

Pages read while building this (2026-12-05):

- Microsoft Learn, 4624: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
- Microsoft Learn, 4625: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625
- Microsoft Learn, 4648: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648
- Microsoft Learn, 4672: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672
- Microsoft Learn, 4688: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
- Microsoft Learn, 4697: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697
- Microsoft Learn, 4698: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698
- Microsoft Learn, 4732: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732
- Microsoft Learn, 1102: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102
- Microsoft Learn, PowerShell script block logging (4104): https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
- MITRE ATT&CK: https://attack.mitre.org/techniques/T1110/001/ , https://attack.mitre.org/techniques/T1110/003/ , https://attack.mitre.org/techniques/T1021/001/ , https://attack.mitre.org/techniques/T1078/ , https://attack.mitre.org/techniques/T1543/003/ , https://attack.mitre.org/techniques/T1053/005/ , https://attack.mitre.org/techniques/T1685/005/ , https://attack.mitre.org/techniques/T1136/001/ , https://attack.mitre.org/techniques/T1098/ , https://attack.mitre.org/techniques/T1059/001/ , https://attack.mitre.org/techniques/T1218/

## Development

```sh
pip install -e ".[dev]"
ruff check .
pytest -q
python scripts/make_docs.py --profile-dir <temp dir>   # regenerate docs/ report, eval and screenshots
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14.

## Related projects

- [artifact-parse](https://github.com/chasebuilds/artifact-parse): from-scratch Windows forensic artifact parsers and timeline
- [persist-hunt](https://github.com/chasebuilds/persist-hunt): offline Windows persistence auditor
- [sigma-forge](https://github.com/chasebuilds/sigma-forge): detection-as-code tooling for Sigma rules
- [pcap-lite](https://github.com/chasebuilds/pcap-lite): from-scratch PCAP/PCAPNG parser with DNS, beacon and scan triage
- [syslog-lint](https://github.com/chasebuilds/syslog-lint): rsyslog, syslog-ng and journald config auditor

## License

MIT, see [LICENSE](LICENSE).
