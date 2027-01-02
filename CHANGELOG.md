### Security and detection review (January 2027)
Full write-up: docs/SECURITY-REVIEW-2027-01.md. Checks: tests/audit_fixes.js (40 checks, CI step 18 of 19).
- **Fixed: script injection from a shared Sigma file.** Rule titles and descriptions are escaped, and imported text loses `<` and `>`.
- **Fixed: imported YARA regexes could freeze the browser.** They now use the same ReDoS guard as custom rules. YARA `not` and brackets are evaluated correctly.
- **Fixed: the "redacted" AI summary sent raw log lines.** Only counts and fixed labels leave the browser now, and accounts are numbered.
- Host-technique rules no longer fire on URL text (`/docs/t1055.html`, `/ransomware-awareness-training`).
- Credential dumping: dropped the bare `lsass` match and added an LSASS access-mask check, `comsvcs #24` and `ntdsutil ifm`.
- Brute force needs 3 failures within 15 minutes and counts IPv6 sources. Event 1102/104 log clearing, 4769 RC4 Kerberoasting and 4728/4732/4756 privileged group adds are matched on fields.
- PowerShell catches `-ec`, `-e^nc`, `/enc`, `pwsh` and download cmdlets, and no longer fires on `-NoProfile`.
- OTX pulse counts are shown as context, not a malicious verdict.
- Each detection card links to the matching skills in Anthropic-Cybersecurity-Skills (src/15-skill-map.js, docs/SKILL-MAP.md).
- Phone layout fixed.
- Labelled corpus: precision 100.0% and recall 97.1%, unchanged.

### Detection logic & noise reduction (this round)
- **Remote-controlled text can no longer drive a verdict.** Fields a remote party chooses (URL, referrer, user-agent, DNS name, email subject) are excluded before checking for words like "malicious"/"malware"/"c2"; a referrer of http://malicious-spam-site.com no longer makes an event malicious on its own. Fields only the host/tool controls (command_line, process, signature, event_type) are unaffected — `mimikatz` in a process list still fires immediately. Measured impact: Apache P1 incidents 12 → 0 on the apache_logs.json corpus with zero recall loss.
- **DNS tunnelling (T1071.004) now detects the behavior**, not the domain name: query volume, TXT/NULL/ANY record-type at volume, or long encoded-looking labels — not whether the domain string happens to contain "c2".
- **Outcome-aware web-incident triage.** An automated scan whose attack requests were all refused by the server (3xx/4xx/5xx) is triaged P3 with explicit counter-evidence ("N of M requests were refused — attempted, not succeeded"); one that got a 2xx response is P2 (verify what was served). The confirmed-exploit P1 floor now requires the request was not refused.
- **GuardDuty finding groups.** Same finding type across the fleet within the window now correlates as ONE campaign incident (named from AWS's own classification — "Cloud privilege escalation", "Data exposure (S3)", etc.) with a severity/compromise-type priority floor, instead of one ticket per resource. Measured: guardduty_findings corpus 1996 → 14 incidents, 1282 "Ignore" → 0, zero coverage loss.
- **Hub-identity guard in correlation.** An account, IP, hash or domain shared across most of the environment (a common admin/service account, a reused placeholder hash, NAT egress) is disqualified as a correlation pivot — it is a shared identity, not evidence those hosts belong to one incident. This fixes a pre-existing bug (present before this round’s changes) where such sharing could fuse unrelated hosts and techniques into one 1000+ event, unworkable incident. A bounded, same-identity campaign across a few real hosts still correlates normally.
- Known residual limitation, disclosed rather than hidden: the bundled labeled SIEM corpus reuses a small pool of synthetic accounts and placeholder file hashes (e.g. MD5("123456")) across unrelated scenarios by construction; this still produces some oversized/mixed-technique incidents on that specific corpus even with the hub guard. Event-level detection recall on that corpus is unaffected (100% precision / 97.1% recall, unchanged).
- Shipped as tests/noise_reduction.js (11 checks, CI step 18 of 18).

# Changelog

All notable changes to CloudLog are recorded here.

## [1.0.0]
Initial public release.

### Engine
- Multi-format parsing: JSON, NDJSON, CSV/TSV, syslog, CEF, Apache/CLF, logfmt, and
  native handling for AWS GuardDuty, Zeek, Windows/Sysmon, Splunk/Wazuh/Sentinel.
- Deterministic, explainable detection rules mapped to MITRE ATT&CK.
- Incident correlation via IP / user / hash / domain / process-session-logon lineage IDs.
- Priority scoring (P1–P3) with confidence, risk, and counter-evidence; P1 reserved for
  confirmed compromise to avoid alert-fatigue inflation.
- Off-main-thread inline Web Worker with automatic synchronous fallback.

### Detection & investigation (latest)
- Native Windows .evtx parsing in the browser (file header → chunks → records → Binary XML with templates and substitution arrays, 20+ value types incl. FILETIME/SID/GUID/nested BinXML). Validated on real EVTX-ATTACK-SAMPLES telemetry.
- Three EVTX-validated Windows rules: LSASS memory access (4656/4663/Sysmon 10, T1003.001), DCSync (4662 replication GUIDs by a user account, T1003.006), LSASS writing a file / memssp (Sysmon 11 + mimilsa.log, T1547.005). High-fidelity rules now also set the per-event verdict so Timeline and Detections never disagree.
- "How to export your logs" guide (Settings) and a helpful unrecognized-format message with supported-format hints.
- Fixed: .evtx was accepted by the upload control but silently unparsed.
- MCP server (mcp/server.js): zero-dependency Model Context Protocol server exposing analyze_log, explain_event,
  incident_story, attack_coverage and run_sigma to Claude Code / Claude Desktop / Cursor; loads index.html so the
  browser engine and the agent tools are one implementation; protocol-level test in CI.
- Real C2 beaconing analysis: periodicity, jitter (coefficient of variation), payload-size consistency and duration per src→dst series, with
  three tiers (highly regular short series / sustained jittered / long moderate), benign updater/CDN domain exclusion, and an explained
  finding (median interval, jitter %, periodicity %); 60 s low-jitter cadence noted as Cobalt-Strike-like with an explicit keepalive caveat.
- T1176 Browser Extensions rule (sideload --load-extension, ExtensionInstallForcelist, registry side-install, Extensions\<id> file writes, .crx).
- Org profile (admins / admin hosts / scanner IPs / dev subnets) with tiered, explained downgrades; hard indicators never suppressed.
- False-Positive verdicts now feed detection memory (entity-scoped, malicious still fires); Summary reports filtered counts.
- T1176 browser-extension sideload/force-install detection.
- Sigma rule import (selections, keywords, modifiers, wildcards/escaping, and/or/not, N-of-them); ATT&CK tags flow into coverage.
- ATT&CK coverage matrix on the Detections tab (per-tactic techniques covered vs fired; blind spots flagged).
- build.js: function-form replace so source containing `$&`/`$1` can no longer be corrupted at assembly.
- README testing section now describes only the tests that ship in the repo.
- Stateful sequence engine: brute-force→success→execution, discovery→log-clearing, execution→credential-access→lateral,
  privilege-change→security-tooling-disabled, credential-dump→exfiltration; sliding per-step windows; dual-track
  (account + public IP) so a spray that pivots off its source IP is still followed, with actor-isolation guard.
- Host-namespaced logon IDs and well-known-LUID filtering (stops cross-host SYSTEM 0x3e7 incident hairballs).
- Confirmed web-shell / RCE floor (high-fidelity signature + malicious verdict → P1), correlated per attacker.
- Explainable verdicts: every event shows "Why this verdict" (drawer + badge tooltip); behaviour unchanged across 8,995 events.
- Incident drawer investigation aids: attack story, IR checklist answered from evidence, blast radius, ATT&CK techniques
  observed, related incidents, one-click Copy IOCs.
- NIST CSF 2.0 + MITRE D3FEND framework tags and detection fidelity tiers on every finding.
- Fixes: SQLi `UNION(SELECT` bypass, IPv6 false positive from `sekurlsa::`, domain\user extraction, literal
  \u escapes in rule text, unbounded Math.min/max.apply, unescaped enrichment hrefs.

### Security
- Adversarial-audit hardening: CSP meta; salted PBKDF2 access-code verifiers (legacy auto-upgrade, min length 8); ReDoS guard on all
  user regex; untrusted case-file validation; upload size guard; AI prompt-injection preamble; threat-proxy bound to localhost with
  origin allow-list, input validation, rate limit; single HTML escaper. Each covered by a shipped CI test (15 CI steps total).
- Fixed stored XSS in the Summary tab: Top Actors / Top Actions / Top Source IPs lists and the Overview rows rendered
  log-derived values (actor, action, IP, source name) without escaping. Found by the new hostile-render battery; a
  shipped CI test (tests/xss_render.js) now feeds attacker-controlled values through every tab and asserts none reach the DOM raw.
- Hardened output encoding (`esc()` now escapes quotes/backtick) to prevent stored XSS from
  attacker-controlled log fields in HTML-attribute contexts; verified with an injection test.
- Added SECURITY.md (threat model, controls, crypto, CSP guidance, disclosure).

### Analyst experience
- First-run welcome / onboarding card and a version footer for a finished feel.
- Plain-English summary with data-completeness and early-kill-chain warnings.
- Click-to-pivot interlinking; slide-in event and incident detail drawers.
- Hunt workbench: Event ID / type / IP / user / keyword / severity / source / time filters,
  live breakdowns, CSV/JSON export.
- Persistent "loaded dataset" total that filtering never changes.

### Security
- Access control with admin + analyst login codes (stored as SHA-256 hashes).
- Case encryption with AES-256-GCM (PBKDF2, 210k iterations).
- "Export locked copy" to share the tool with codes baked in.
- Honest in-app security notice (deterrence vs. real protection).

### Testing
- ~380 unit/format/coverage/OWASP checks, 960-case attack corpus, per-rule regression,
  adversarial parser fuzzing, and Web Worker parity tests.
