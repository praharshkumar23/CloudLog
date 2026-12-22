# CloudLog — Engineering & Investigation Report

**Project:** CloudLog  
**Maintainer:** Praharsh Kumar  
**Repository:** [praharshkumar23/CloudLog](https://github.com/praharshkumar23/CloudLog)  
**Report date:** 2026-12-22  
**Report basis:** current repository source, committed test scripts, and the historical project record in [PROJECT-RECORD.md](PROJECT-RECORD.md).

## 1. Objective and scope

CloudLog was built as a local-first tool for first-pass security log triage. The goal is to help an analyst
read supported log exports, identify suspicious signals, group related activity, and investigate the
evidence without needing to deploy a full SIEM.

It is a **triage assistant**, not a SIEM, EDR, production monitoring service, automated response platform,
or substitute for source-system validation. Findings are leads that require analyst review.

## 2. What was built

| Area | Implemented capability | Boundary |
|---|---|---|
| Application model | Self-contained `index.html`, with modular JavaScript in `src/` and `build.js` to assemble the deployable file. | No application backend or continuous ingestion service. |
| Parsing and normalization | JSON/NDJSON, CSV/TSV, BSD/RFC5424 syslog, CEF, Apache/CLF, logfmt/key-value, classic PCAP/PCAP, and source-aware handling for GuardDuty, Zeek, Windows/Sysmon, and common SIEM exports. | A parser existing does not mean every vendor schema has been validated against production logs. |
| Detection | Deterministic heuristic/signature rules, ATT&CK mapping, severity, fidelity, and selected stateful behavior sequences. | Can produce false positives and false negatives; not machine learning or a guarantee of maliciousness. |
| Correlation | Groups related events through shared entities and, where present, process GUID, logon ID, or session lineage. | Heuristic; missing/inconsistent IDs and shared infrastructure can cause under- or over-correlation. |
| Analyst workflow | Summary, timeline, investigation details, attack story, checklist, blast-radius view, evidence graph, Hunt filters, and HTML/CSV/JSON exports. | The analyst must verify against original source events and platforms. |
| Analyst tuning | Custom keyword/regex rules, IOC blocklist, allow-list, YARA string-rule subset, asset criticality, and saved investigation memory. | Custom regexes are not complexity/time bounded; YARA support is a limited subset, not full YARA. |
| Optional enrichment | OSINT pivot links and a separate local threat-intelligence proxy for selected public indicators. | External providers receive the indicator the analyst chooses to query; URLscan can involve public/active submission. |
| Optional AI | Anthropic, OpenAI, or Google Gemini explanation using a redacted aggregate incident summary after the analyst asks. | Sends data to the selected provider; redaction does not remove all operational sensitivity. AI does not set the detection severity. |
| Case handling | Local preference persistence, case JSON export/import, access-code UI, locked-copy export, and optional AES-256-GCM case encryption. | Client-side lock is deterrence, not enforceable authentication. A case is encrypted only when the protected save flow is active. |

## 3. Investigation and validation performed

The historical project record documents work against self-authored lab corpora and selected public log samples.
The following outcomes are recorded there; they are not independent production benchmarks.

### Selected public log testing

| Dataset | Events | Recorded observation |
|---|---:|---|
| Apache error log | 2,000 | 100% Info, zero flagged in the tested sample. |
| HealthApp | 2,000 | 100% Info with four events flagged. |
| Linux syslog + SSH | 2,000 | 98% Info, 47 flagged, 25 brute-force IPs identified. |
| OpenSSH auth | 2,000 | 69% Info, 612 flagged, 22 brute-force IPs identified. |
| Apache access | 10,000 | 96% Info, 440 flagged, two IPs identified. |

The variation matters: results differed between log sources. These observations show that real log formats
exposed useful detection and parsing issues; they do not establish a universal precision/recall rate.

### GuardDuty sample cross-validation

The project record also describes a 2,000-finding **sample AWS GuardDuty export** associated with a separate
Splunk analysis project. CloudLog extracted the same source IP as the nested GuardDuty field in all
2,000 sample findings, and its severity mapping matched the sample's 596 High findings.

This validates specific field extraction and consistency with source labels. It is **not** evidence of a live
AWS deployment, continuous CloudTrail ingestion, production cloud detection, or independent accuracy
(the tool partly uses GuardDuty's own type/severity fields).

## 4. Defects found and fixes recorded

The project record contains the detailed investigation history. Key examples:

| Defect or observation | Evidence recorded | Fix / outcome |
|---|---|---|
| CSV/formula-injection false positives | A broad arithmetic regex treated dates such as `2025-04-25` as formulas and flagged 2,861 benign `GET /index.html` events. | Tightened the signature to require a spreadsheet function/command. |
| SSH brute-force under-correlation | 1,257 attempts produced only 17 correlated events because activity was split by username and source IP extraction was incomplete. | Improved source IP extraction and grouping; subsequent test recorded 1,190 attempts correlated across 32 IPs. |
| Missing timestamps | Apache error-log ctime and HealthApp compact timestamps were not parsed, affecting timeline and time-window logic. | Added timestamp fallbacks and regression cases. |
| Over-correlation | One incident contained 615 events across 180 distinct IPs. | Added a distinct-source hub guard; recorded result was 250 single-source incidents. |
| Stale detection cache | On large datasets, a changed rule or IOC list could leave old cached findings visible. | Added cache invalidation to the preference-save path and case-load path. |
| XSS risk in rendered log fields | Attribute-context escaping was found incomplete during code review/testing. | Hardened the shared HTML escape helper and documented the untrusted-log threat model. |
| Large-file performance | Historical Node profiling recorded 50k-event detection falling from 19s to 8s, and total processing from 24.5s to about 13s. | Cached per-event detection probes/raw serialization and optimized repeated calculations. These are Node measurements, not browser performance guarantees. |

These are documented engineering fixes, not a claim that all defects or evasion paths have been eliminated.

## 5. Tests and reproducibility

### Checks committed in this repository

The current GitHub Actions workflow runs:

- `node build.js --check` — checks that the generated `index.html` matches `src/`.
- `node tests/rule_regression.js index.html` — 31 paired rule/severity assertions across 14 rule families.
- `node tests/worker_test.js index.html` — seven Web Worker parity checks.
- `node tests/detection_smoke.js index.html` — signature, sequence, and benign-input smoke checks.
- `node tests/accuracy_eval.js index.html` — optional evaluation that skips when the labeled dataset is absent.

The committed accuracy script removes ground-truth fields before classifying events and reports event-level
precision/recall/F1/FPR. It does not score the full correlation pipeline, every stateful sequence, custom
rules, YARA, or the complete analyst experience. The labeled reference dataset is not committed, so the
historical **100% precision / 97.1% recall** result cannot be independently reproduced from a fresh clone.

### Historical/internal testing

The project record also documents a 960-case self-authored attack/evasion corpus, parser and detection
fuzzing, OWASP payload checks, and other internal batteries. These are engineering-history results; not
all corresponding data files and harnesses are included in the current repository. They should not be
presented as fresh-clone CI checks or real-world accuracy.

## 6. Security and privacy boundaries

- Core parsing, normalization, detection, correlation, and filtering run locally in the browser.
- AI explanations and threat-intelligence lookups are optional and user-triggered network operations.
- The AI feature sends a redacted aggregate summary, not the original raw log file. That summary can
  still reveal operational context.
- Reputation lookups disclose the selected indicator to the provider. Never send confidential internal
  URLs, identities, credentials, or private network details. URLscan may make submissions public/active.
- User-entered regexes are JavaScript regular expressions without a reliable execution timeout or
  complexity bound. Use simple trusted patterns; this is a known hardening area.
- The access-code screen is client-side deterrence. It is not server-side authentication.
- Saved cases are plain JSON unless the protected encrypted-save flow is active. AES-256-GCM encryption
  protects the exported case file, not the running browser or unlocked session.

See [SECURITY.md](../SECURITY.md) and [the user guide](USER-GUIDE.md).

## 7. Current outcome and remaining gaps

**Established:** a working single-file local-first triage prototype; documented parsing/detection/correlation
workflow; analyst tuning controls; selected public-log investigation; sample GuardDuty field validation;
committed regression and worker tests; and a record of concrete defects found and fixed.

**Not established:** independent production-scale detection accuracy; live cloud monitoring or CloudTrail
collection; production Windows/EDR validation; full YARA compatibility; server-enforced user access;
real-browser UX verification; or guaranteed safety against all parser, regex, and correlation edge cases.

Recommended next work:

1. Verify all tabs, uploads, exports, cases, and optional integrations in real browsers.
2. Validate Windows/EDR/cloud parsers with authorized representative datasets.
3. Build an independent labeled evaluation that can be shared/reproduced safely.
4. Test custom regexes and parsing under hostile inputs with stronger execution isolation and limits.
5. Continue improving business-logic/access-control and messy multi-source correlation coverage.

---

This report records the code and validation history documented in the repository. It does not claim that
the above investigations or tests were newly rerun as part of this documentation update.
