# CloudLog security and detection review, January 2027

I reviewed the code, tested the rules with evasion tricks and with harmless look-alikes, and loaded the dashboard in Chrome at desktop and phone width. Every fixed item has a check in `tests/audit_fixes.js` that failed before the fix.

The sample log lines used in testing are synthetic. The recall figures come from my labelled lab corpus `praharsh_siem_logs_3000.json`, which is not in the repo.

## Result on the labelled corpus

| | Before | After |
|---|---|---|
| Precision | 100.0% | 100.0% |
| Recall | 97.1% | 97.1% |

On four other log sets, rule hit counts changed only in the Wazuh and Sentinel exports:

- T1003 Credential Dumping: 141 to 108 on Wazuh. The 33 lost hits were DNS tunnelling, C2 and process injection events, so they were false positives.
- T1059.001 PowerShell: 64 to 81 (Wazuh) and 47 to 64 (Sentinel). The new hits are Wazuh 4104 events that the source already labels T1059.001.
- T1110 Brute Force: 212 to 0 (Wazuh) and 200 to 0 (Sentinel). The rule now needs 3 failures within 15 minutes. In those files the closest 3 failures from one source are 21 and 61 minutes apart. The per-event rules T1110.001 and T1110.003 still catch those events, so recall does not change.

The Apache, HTTP and GuardDuty sets did not change.

## Fixed

| # | Severity | Problem | How I showed it | Fix |
|---|---|---|---|---|
| 1 | High | A shared Sigma file could run JavaScript. The rule title, description and false-positive text went into the Detections tab as HTML. The page CSP allows inline script, so it did not stop this. | A Sigma title `<img src=x onerror=...>` ran in Chrome | Detection cards escape all rule text. Imported Sigma text and custom-rule names have `<` and `>` removed on import |
| 2 | High | A YARA regex from an imported file froze the browser. YARA strings skipped the ReDoS guard that custom rules use. | `/(a+)+$/` against a 29-character line was still running after 180 seconds | YARA regexes go through `regexLooksDangerous` and are compiled once. Rejected strings are marked |
| 3 | High | The "redacted" AI summary was not redacted. It sent the 8 most common `action` strings, and for syslog or unknown formats that is the raw log line. | The payload contained `alice.sharma`, the full IP `203.0.113.7`, and `patient_id=MRN-…`, a name and a date of birth | Only counts and fixed CloudLog labels are sent. Accounts become `account-1` to `account-5` |
| 4 | Medium | YARA conditions were evaluated wrongly. `$a and not $b` required `$b` to match. `$a and ($b or $c)` required all three. | Probe results | A small parser for `and`, `or`, `not`, brackets and `N of them`. Anything else (filesize, `#count`) returns no match instead of a guess |
| 5 | Medium | URL text triggered host rules. `GET /docs/t1055.html` fired Process Injection. `/ransomware-awareness-training` fired Ransomware. `/downloads/lsass-explained.pdf` fired Credential Dumping. The December noise fix covered verdict words only, not rule regexes. | Probe results | 18 host-technique rules read `hostText()`, which skips the URL, referrer and user-agent. This is the same field list the verdict fix uses. Web-attack signatures still read the URL |
| 6 | Medium | The bare word `lsass` counted as credential dumping, so a normal `lsass.exe` start or a Defender scan message fired a "high-fidelity" alert. | Probe results | The word match is gone. Instead the rule checks a process opening LSASS with a dumping access mask (0x1010, 0x1410, 0x1438, 0x143a). It also now catches `comsvcs.dll #24` and `ntdsutil … ifm` |
| 7 | Medium | Brute Force had no time window. 3 failed logins spread over a month fired "high", although the description said "short window". IPv6 sources were ignored. | 10 failures one hour apart fired. 20 IPv6 failures did not | 3 failures within 15 minutes, IPv4 or IPv6 |
| 8 | Medium | Event Log Cleared missed the event itself. Real Security 1102 and System 104 records have no English message text, so the keyword regex missed them. | Probe results | Matches 1102 (Security) and 104 (System, Eventlog provider) |
| 9 | Medium | PowerShell evasion and false positives. `-ec`, `-e^nc`, `/enc`, `pwsh` and `iwr http…` were missed. `-NoProfile -File backup.ps1` fired because `-nop` matched `-noprofile`, and any "hidden" anywhere counted. | Probe results | Any prefix of `-EncodedCommand` with an argument, caret removal, `pwsh`, and download cmdlets. Bare `-nop` and "hidden" removed |
| 10 | Medium | Kerberoasting and privileged group changes were keyword-only. A real 4769 with RC4 (0x17) or a 4732 add to Administrators did not fire. | Probe results | Field checks added. Machine accounts, krbtgt and AES tickets are excluded. The old text match still runs as a fallback |
| 11 | Low | OTX was shown as a malicious verdict. Any pulse count above 0 turned red, though popular harmless IPs appear in many pulses. IPv6 values went to the IPv4 endpoint. | Code reading | Shown as context, not a verdict. Only an explicit clean result is green |
| 12 | Low | "Impossible Travel" only matches a source label. It never computes distance or speed. | Code reading | Renamed "Impossible Travel (labelled by the source)" with an accurate description |
| 13 | Low | The access-code screens said codes are stored as SHA-256 hashes. They are PBKDF2 with 210,000 rounds since the earlier fix. | Code reading | Wording corrected |
| 14 | Low | On a phone the sidebar kept its 240px width, the KPI cards were cut off, and the page scrolled sideways. | Screenshot at 390px | Content comes first, the sidebar moves below it, tabs scroll, and KPIs go 2 across |

## Not fixed yet

| Problem | Why it matters | Suggested fix |
|---|---|---|
| The Apache/CLF parser cuts the request at the first space | A raw request such as `GET /p?id=1' OR 1=1-- HTTP/1.1` is stored as `/p?id=1'`, and the SQLi rule misses it. Most clients encode spaces, but hand-made requests do not | Take the text between `"METHOD ` and the last ` HTTP/x.y"` |
| No rule for many IPs attacking one account | Brute force and spray are keyed by source. A distributed attack on one account only gets the generic suspicious tag | A second key: the same account failing from 5 or more IPs within 15 minutes |
| Some ATT&CK IDs are wrong | 16 rules need a different ID or a condition, for example path traversal under T1083 and web access-control issues under T1548. See `docs/SKILL-MAP.md` | Add an `attack` field per rule and show it in place of the ID. The IDs themselves stay, because saved cases use them |
| Internal company domains can be sent to threat-intel services | The enrichment gate blocks `.local` and `.internal`, but `intranet.yourcompany.com` passes | Use the org profile: list your own domains and never send them out |
| The coverage line overstates | "13 of 13 tactics covered" counts any rule, including keyword-only ones | Count only rules with a fire-proof test (24 of 89 today) |
| Some cards say more than the evidence does | One credential-dumping hit says "Isolate the host immediately". The Summary calls matches "real attacks" | Use "Verify, then isolate if confirmed", and call them "matches to attack patterns" |

## Dashboard review

What works: the plain-English Summary, "What this data can and can't tell you", and the visible counter-evidence.

What to change next:

1. Put the incident list first on Investigate. The help panels push the first incident below the fold at 1440×900. Collapse them after the first visit.
2. Add P1, P2 and P3 counts to the KPI row. "Unique actors" matters less to an analyst than how many P1s there are.
3. "82% noise reduced" compares raw alerts with incidents on an 8-event sample. Show it only above a minimum size, and label it "alerts grouped into incidents".
4. Make Upload log the primary button. Export CSV is currently the highlighted one.
5. The "high-fidelity" badge comes from the rule name. Tie it to rules that have a fire-proof test.
