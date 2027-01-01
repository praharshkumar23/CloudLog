<div align="center">

# CloudLog

### Local-first security log triage. Evidence-led investigations.

[![CI](https://github.com/praharshkumar23/CloudLog/actions/workflows/ci.yml/badge.svg)](https://github.com/praharshkumar23/CloudLog/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](LICENSE)
![No runtime dependencies](https://img.shields.io/badge/Runtime-0%20dependencies-0ea5e9.svg)
![Runs in browser](https://img.shields.io/badge/Execution-Browser--local-8b5cf6.svg)
![MITRE ATT&CK](https://img.shields.io/badge/Mapping-MITRE%20ATT%26CK-f97316.svg)

<img
  src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=20&duration=2600&pause=700&color=38BDF8&center=true&vCenter=true&width=900&height=52&lines=Parse+security+logs+without+a+backend;Turn+events+into+investigation+leads;Correlate+activity+with+explainable+rules;Hunt%2C+review%2C+and+document+the+evidence"
  alt="Animated CloudLog tagline"
/>

**Drop in logs. Understand the signal. Follow the evidence.**

[**Launch live demo ↗**](https://praharshkumar23.github.io/CloudLog/) ·
[Quick start](#quick-start) ·
[Feature overview](#what-cloudlog-does) ·
[Documentation](#documentation)

</div>

<!-- stats: {"rules":89,"techniques":38,"tests":18,"ciSteps":19,"proven":24} -->

---

## At a glance

CloudLog is a browser-based security log triage and investigation tool. It parses supported log
formats, normalizes events, runs deterministic detection logic, correlates related activity, and
helps an analyst inspect the evidence behind a finding.

The core workflow is **local-first**: no application backend, account, or runtime package install
is required. Optional AI explanations and threat-intelligence lookups are separate, user-triggered
network actions.

> CloudLog is an investigation assistant — **not a SIEM, EDR, automated response platform, or
> replacement for analyst judgement.** Treat every detection as a lead to validate against the
> original event and source system.

## See it in action

<div align="center">

| Summary | Investigation |
|:--:|:--:|
| ![CloudLog summary dashboard](https://github.com/user-attachments/assets/f528ea93-9ce4-4366-8dbf-4d957db343bf) | ![CloudLog incident investigation](https://github.com/user-attachments/assets/c37d43bd-acaf-4461-9cbe-89468463d293) |
| **Hunt workbench** | **Evidence graph** |
| ![CloudLog hunt workbench](https://github.com/user-attachments/assets/e8ad26be-d48f-4545-a521-d36c3decfc68) | ![CloudLog evidence graph](https://github.com/user-attachments/assets/94a38f3d-781f-4799-ab37-c5fda6eb916d) |

</div>

## What CloudLog does

| Capability | What it gives the analyst |
|---|---|
| **Multi-format parsing** | Reads JSON/NDJSON, CSV/TSV, syslog, CEF, Apache/CLF, logfmt, classic PCAP/PCAP, and source-aware GuardDuty, Zeek, Windows/Sysmon, Splunk, Wazuh, and Sentinel exports. |
| **Normalization** | Maps source-specific fields into a common event structure for review and correlation. |
| **Explainable detections** | Deterministic heuristic and signature rules, with MITRE ATT&CK mappings and visible reasons behind findings. |
| **Stateful detections** | Identifies selected multi-event patterns, not just isolated strings or individual events. |
| **Incident correlation** | Links events through entities such as IPs, actors, hashes, domains, process GUIDs, logon IDs, and session IDs when those values exist in the logs. |
| **Investigation workspace** | Timeline, incident details, attack story, checklist, blast-radius view, evidence graph, and Hunt filters. |
| **Reporting** | Export filtered data to CSV/JSON and generate an HTML incident report. |
| **Analyst tuning** | Add custom keyword/regex rules, import IOC blocklists, maintain allowlists, use a limited YARA string-rule subset, and set asset criticality. |
| **Case handling** | Manage investigation dispositions and export cases, with optional AES-256-GCM encryption. |

### Investigation flow

```mermaid
flowchart TD
    A["Load log files"] --> B["Parse & normalize"]
    B --> C["Run local detection rules"]
    C --> D["Correlate related events"]
    D --> E["Prioritize investigation leads"]
    E --> F["Inspect evidence & timeline"]
    F --> G["Hunt, record disposition, export report"]
    H["Optional threat-intel lookup"] -. "selected indicators" .-> E
    I["Optional AI explanation"] -. "redacted aggregate summary" .-> F
```

For large uploads, CloudLog uses an inline Web Worker when available, with a synchronous fallback.
The Worker is a responsiveness feature, not a security boundary.

## Analyst controls

CloudLog is not limited to its built-in rules. Analysts can tune the local investigation workflow:

- **Custom rules:** named keyword or JavaScript-compatible regex patterns, with High/Medium/Low severity and a test-before-apply workflow. Rules match event action text and raw event content; they are not field-based SIEM queries.
- **IOC blocklist:** import IPs, domains, URLs, and hashes to surface events matching the supplied indicators.
- **Allowlist:** suppress expected IPs, users/actors, or extracted indicators. Allowlist evaluation takes precedence over blocklist evaluation, so overlaps must be reviewed.
- **YARA subset:** supports selected string and regex declarations with simple any/all/N-of conditions. It is **not** the full YARA language or a YARA scanning engine.
- **Asset criticality:** set a hostname/IP value from 1–10 to add environment context during prioritization.

Custom rules, IOC lists, investigation memory, and asset-criticality preferences persist in browser
local storage. The quick **Export rules & IOCs** file contains custom rules, blocklist, allowlist,
and asset criticality. YARA text is saved with an investigation case, not in that quick preferences
export.

Read the [Analyst User Guide](docs/USER-GUIDE.md) for the exact steps and boundaries.

## Quick start

### Option 1 — open the single-file app

1. Download **[`index.html`](index.html)**.
2. Open it in a current browser.
3. Load a log file or choose an available sample source.
4. Start from **Summary**, then inspect findings in **Investigate** and **Hunt**.

### Option 2 — clone the repository

```bash
git clone https://github.com/praharshkumar23/CloudLog.git
cd CloudLog
```

Open `index.html` in your browser, or serve the folder locally:

```bash
python -m http.server 8000
```

Then visit [http://localhost:8000](http://localhost:8000).

No npm install or runtime backend is needed to use the core app.

## Data handling & privacy

| Activity | Data handling |
|---|---|
| Core parsing, detection, correlation, filtering | Runs locally in the browser on the loaded data. |
| Analyst preferences | Stored in that browser's local storage. Loaded logs are not automatically saved there. |
| OSINT deep links | Only opened when clicked; the chosen indicator is passed to the provider's website. |
| Threat-intel proxy | When requested, selected public indicators are sent to configured providers. Private/internal indicators are blocked by the app/proxy checks. |
| AI Analyst | When requested, a redacted aggregate summary is sent to the selected Anthropic, OpenAI, or Google endpoint. The original raw log file is not sent by this feature. |
| Saved case | Plain JSON unless the protected encrypted-save flow is active; then the exported case uses AES-256-GCM. |

A redacted summary or individual indicator can still disclose operational information. Do not send
customer identifiers, credentials, tokens, private network details, or confidential internal URLs
to external services unless your organization's policy permits it. URLscan submissions can be
public and may actively visit the submitted URL.

**Security boundaries:** the browser lock is a casual-access deterrent, not server-side
authentication. Case encryption protects the exported case file only; it does not secure the
running browser session or make the client-side HTML tamper-proof. User-supplied regex rules are
not protected by a reliable execution timeout or complexity limit. Use simple, trusted patterns.

See [SECURITY.md](SECURITY.md), [Threat-intel setup](THREAT-INTEL-SETUP.md), and the
[privacy section of the user guide](docs/USER-GUIDE.md#data-handling-and-privacy).

## Testing & CI

The GitHub Actions workflow runs on pushes and pull requests:

| Check | Purpose |
|---|---|
| `node build.js --check` | Confirms the deployable `index.html` matches the modular `src/` files. |
| `node tests/rule_regression.js index.html` | Paired positive/negative checks across 14 rule families plus severity assertions. |
| `node tests/worker_test.js index.html` | Checks Worker/synchronous result parity in the Node harness. |
| `node tests/detection_smoke.js index.html` | Smoke tests signatures, stateful sequences, and benign input. |
| `node tests/accuracy_eval.js index.html` | Optional labeled-data evaluation; skips when the dataset is absent. |

Run the committed checks locally:

```bash
node build.js --check
node tests/rule_regression.js index.html
node tests/worker_test.js index.html
node tests/detection_smoke.js index.html
```

To run the optional accuracy evaluator, supply your own labeled dataset:

```bash
node tests/accuracy_eval.js index.html path/to/labeled-data.json
```

The reference labeled dataset is not committed. A green CI run can therefore include a skipped
accuracy step; it is **not** proof of a fresh precision/recall measurement. Historical development
batteries, including the authored 960-case corpus and parser fuzzing, are documented in the
[Project Record](docs/PROJECT-RECORD.md), but not all their original harnesses/data ship in this
repository. Tests run in Node and do not replace real-browser verification.

## Architecture

CloudLog keeps its maintainable source split into modules and builds them into one deployable HTML
file. Edit `src/`, then run `node build.js` to regenerate `index.html`.

<details>
<summary><strong>Source layout</strong> — expand to view the module map</summary>

| File | Responsibility |
|---|---|
| `src/01-core-utils.js` | Time/format helpers, field-key maps, object flattening. |
| `src/02-severity-stages.js` | Severity explanation and ATT&CK stage classification. |
| `src/03-source-normalizers.js` | Source-specific normalization and timestamp coercion. |
| `src/04-detection-rules.js` | MITRE-mapped detection rules and payload signatures. |
| `src/05-state-and-prefs.js` | Analyst state, preferences, custom-rule engine, detections. |
| `src/06-render.js` | Summary, findings, chains, graph, and tab rendering. |
| `src/07-investigation.js` | Event/incident details and pivots. |
| `src/08-hunt.js` | Hunt filters, presets, breakdowns, and export. |
| `src/09-tabs-and-fileio.js` | Tab switching, upload, filtering, downloads. |
| `src/10-analyst-and-ai.js` | Analyst briefing and optional BYO-key AI. |
| `src/11-iocs-and-enrichment.js` | IOC extraction, classification, enrichment links. |
| `src/12-correlation-and-parsers.js` | Incident correlation and text/PCAP parsers. |
| `src/13-decisions-and-cases.js` | Decision cards, custom rules UI, and case management. |
| `src/14-auth-and-crypto.js` | Access control and AES-256 case encryption. |
| `build.js` | Assembles `src/` into the deployable `index.html`. |
| `index.html` | Single-file app served by GitHub Pages or opened locally. |

</details>

## Framework mappings

Detections map to **MITRE ATT&CK** techniques. The interface also includes curated **NIST CSF 2.0**
and **MITRE D3FEND** tags at the technique-family level. These mappings provide analyst context;
they do not certify that an event is malicious or that a control is effective.

## Documentation

| Guide | Focus |
|---|---|
| [Analyst User Guide](docs/USER-GUIDE.md) | Workflow, custom rules, IOC lists, YARA subset, asset criticality, saved cases, privacy. |
| [Engineering & Investigation Report](docs/ENGINEERING-REPORT.md) | What was built, validation evidence, defects found and fixed, outcomes, and open gaps. |
| [Detection Design & Evaluation](docs/DETECTION.md) | Detection layers, mapping approach, test definitions, and limitations. |
| [Complete Project Record](docs/PROJECT-RECORD.md) | Development history, validation journey, issue log, and roadmap. |
| [Security Model](SECURITY.md) | Threat model, untrusted log input, regex caveat, cryptography, limitations. |
| [Threat-intel Setup](THREAT-INTEL-SETUP.md) | Optional local proxy and provider configuration. |
| [Example Incident Report](docs/example-incident-report.html) | Example HTML report output. |
| [Project Summary](docs/CloudLog-Summary.pdf) | Short-form project overview. |

## Scope & limitations

- Detection is heuristic. CloudLog can produce false positives and false negatives.
- Correlation depends on the fields available in the source logs and can over- or under-group activity.
- Source-specific parser support is not the same as production validation. Public real-log testing
  covered a limited set of web/auth/operations datasets; Windows/EDR/cloud inputs are mostly
  synthetic or lab-shaped.
- GuardDuty validation used a sample findings export, not a live AWS deployment or continuous
  CloudTrail collection.
- Independent, production-scale detection accuracy has not been established. Historical corpus
  scores are lab/author-generated coverage results, not production metrics.
- CloudLog is not a streaming SIEM, EDR, or automated response platform.

## Maintainer

Built and maintained by **Praharsh Kumar** as a hands-on security engineering and SOC learning
project.

[GitHub](https://github.com/praharshkumar23) ·
[LinkedIn](https://www.linkedin.com/in/praharshkumar23)

---

<div align="center">

**Investigate the evidence. Don't just trust the alert.**

[Launch CloudLog](https://praharshkumar23.github.io/CloudLog/) ·
[Explore the source](https://github.com/praharshkumar23/CloudLog)

</div>

MIT License · see [LICENSE](LICENSE).
