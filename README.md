# CloudLog

[![CI](https://github.com/praharshkumar23/CloudLog/actions/workflows/ci.yml/badge.svg)](https://github.com/praharshkumar23/CloudLog/actions/workflows/ci.yml)

**A local-first security log triage and investigation tool.** Load supported log files and CloudLog
parses, normalizes, detects, correlates, and explains suspicious activity in your browser.

> ⚡ No install · 📄 Single-file app · 🔒 Local-first core analysis · 🧭 MITRE ATT&CK–mapped

**Live demo:** [Open CloudLog](https://praharshkumar23.github.io/CloudLog/) ·
[Read the user guide](docs/USER-GUIDE.md)

The core parsing and detection workflow runs locally. Optional threat-intelligence enrichment
and AI explanations make separate, user-triggered network requests; what they send is described
in [Data handling](docs/USER-GUIDE.md#data-handling-and-privacy).

---

## Screenshots

| Summary — plain-English verdict | Investigate — ranked incidents |
|---|---|
| ![CloudLog summary view](https://github.com/user-attachments/assets/f528ea93-9ce4-4366-8dbf-4d957db343bf) | ![CloudLog investigation view](https://github.com/user-attachments/assets/c37d43bd-acaf-4461-9cbe-89468463d293) |

| Hunt — filter by Event ID / type / IP | Evidence graph — how events connect |
|---|---|
| ![CloudLog hunt workbench](https://github.com/user-attachments/assets/e8ad26be-d48f-4545-a521-d36c3decfc68) | ![CloudLog evidence graph](https://github.com/user-attachments/assets/94a38f3d-781f-4799-ab37-c5fda6eb916d) |

These previews use hosted GitHub attachment images; no missing local PNG files are required.

## What it is

Security teams receive logs in different formats and often have to inspect raw events manually.
CloudLog provides a local first-pass triage workflow: it detects supported formats, normalizes
fields, scores events with readable rules, groups related activity, and gives the analyst evidence
to investigate.

CloudLog is a **triage assistant**, not a SIEM, EDR, threat-intelligence platform, or replacement
for an analyst. Results are heuristic leads; the analyst must validate them against source systems
and business context.

## Features

- **Multi-format parsing** — JSON/NDJSON, CSV/TSV, BSD/RFC5424 syslog, CEF, Apache/CLF,
  logfmt/key-value, classic PCAP/PCAP, and source-aware handling for AWS GuardDuty, Zeek,
  Windows/Sysmon, and Splunk/Wazuh/Sentinel exports. Format detection and field normalization
  are heuristic; unusual fields may need review.
- **Explainable detection** — deterministic rules mapped to MITRE ATT&CK. Each verdict exposes
  the signal or evidence that caused it; this is not black-box machine learning.
- **Incident correlation** — links related events using entities such as IPs, actors, domains,
  hashes, process GUIDs, logon IDs, and session IDs, then assigns P1–P3 priorities.
- **Stateful sequences** — detects selected ordered behaviors such as failed logins followed by
  success and execution, discovery followed by log clearing, and other multi-step patterns.
- **Analyst workflow** — summary, timeline, investigation drawer, attack story, checklist,
  blast-radius view, evidence graph, hunt workbench, and HTML/CSV/JSON exports.
- **Custom detection rules** — add keywords or JavaScript-compatible regular expressions,
  choose High/Medium/Low severity, test matches, and re-evaluate the loaded data. User regexes
  are not time-bounded; use simple, trusted patterns (see the [security notes](SECURITY.md)).
- **IOC controls** — import known-bad IPs/domains/URLs/hashes and known-good allow-list entries.
- **YARA string-rule subset** — supports a limited string/regex syntax and simple conditions;
  it is not a full YARA engine.
- **Asset criticality** — set hostname/IP criticality from 1 to 10; the app can also make a rough
  guess from recognizable asset names.
- **Saved analyst preferences** — custom rules, block/allow lists, investigation memory, and
  asset criticality persist in browser local storage. The loaded logs are not automatically
  persisted there.
- **Optional threat-intel enrichment** — manually pivot to OSINT sites or run the separate local
  proxy to query selected public indicators.
- **Optional AI Analyst** — bring your own Anthropic, OpenAI, or Google Gemini API key. On request,
  it sends a redacted aggregate summary to the selected provider; AI does not set severity.
- **Access control and case encryption** — admin/analyst codes, locked-copy export, and optional
  AES-256-GCM encryption for saved cases.

## Quick start

**Option A — local/offline use.** Download `index.html` and open it in a current browser.

**Option B — hosted demo.** Visit the [CloudLog demo](https://praharshkumar23.github.io/CloudLog/).
Do not upload confidential production data to a public demo unless your organization's policy
explicitly allows it.

Then: load a log → review **Summary** → open **Investigate** → inspect the incident evidence
and timeline → pivot on related entities → verify the result against the raw event and source
system. Export a report or case only after review.

For custom rules, IOC lists, the YARA subset, asset criticality, case handling, and privacy details,
follow the [step-by-step user guide](docs/USER-GUIDE.md).

## How it works

A two-layer engine:

1. **Parse** — whatever format you provide is normalized into a common event shape
   (`time, actor, action, ip, source, urls, cmds, hashes, domains, raw`).
2. **Detect & correlate** — deterministic heuristic rules (mapped to MITRE ATT&CK) score
   each event; related events are unioned into incidents and prioritized with confidence,
   risk, and counter-evidence.

For large files the engine runs off the main thread in an inline **Web Worker** (with an
automatic synchronous fallback), so the UI stays responsive.

## Supported input families and validation status

The code includes parsers/normalizers for JSON, NDJSON, CSV/TSV, BSD/RFC5424 syslog, CEF,
Apache/CLF, logfmt/key-value, classic PCAP/PCAP, AWS GuardDuty, Zeek, Windows/Sysmon, and
common Splunk/Wazuh/Sentinel exports.

**Supported does not mean production-validated.** The project record documents selected
web/auth/operations log testing and a sample GuardDuty findings export. Windows/EDR/cloud
source normalization has been exercised mainly with synthetic or lab-shaped data; independent,
production-scale detection accuracy has not been established. See
[`docs/PROJECT-RECORD.md`](docs/PROJECT-RECORD.md) and
[`docs/DETECTION.md`](docs/DETECTION.md).

## Testing

The repository ships these Node-based checks:

- `node build.js --check` — verifies that `index.html` is synchronized with modular `src/`.
- `node tests/rule_regression.js index.html` — paired positive/negative checks across 14
  rule families plus severity checks (31 assertions).
- `node tests/worker_test.js index.html` — checks worker/synchronous execution parity.
- `node tests/detection_smoke.js index.html` — smoke tests signatures, stateful sequences,
  and benign input.
- `node tests/accuracy_eval.js index.html path/to/labeled-data.json` — optional labeled-data
  evaluation. The labeled reference dataset is not included in this repository.

The broader project record describes historical internal test/fuzzing batteries. Not every
historical harness or dataset is shipped in a fresh clone. Tests run in Node and do not replace
browser verification.

## Security model (read this)

CloudLog's core parsing and detection run in the browser. The optional integrations are different:
they make network requests only when an analyst uses them.

- **The browser lock is deterrence, not a security boundary.** Someone with the HTML file can
  inspect or modify the client-side code and bypass the lock.
- **Case encryption is separate.** Cases are saved as plain JSON unless access control is
  configured and the session is unlocked during the protected save flow. Then `.clenc` files
  use AES-256-GCM with a key derived from the access code.
- **Access codes are stored locally as hashes.** This does not make the client-side application
  tamper-proof.
- **For enforced access**, host the application behind real server-side authentication and
  authorization.

See [SECURITY.md](SECURITY.md) and the
[case and privacy guide](docs/USER-GUIDE.md#data-handling-and-privacy).

In short: **client-side lock = deterrence · encrypted case = protected saved file · server login = enforced access.**

## Optional: threat-intel proxy

A zero-dependency Node proxy (`threat-proxy.js`) can query supported reputation services
without embedding provider API keys in the HTML. It sends selected public indicators only when
you request enrichment and blocks private/internal IPs and hostnames.

OSINT deep links are manual pivots, not automatic lookups. External providers receive the
indicator you choose to look up. URLscan submissions can be public and may actively visit a URL;
never submit internal URLs or sensitive links.

Setup and provider details: [`THREAT-INTEL-SETUP.md`](THREAT-INTEL-SETUP.md).

## Deploy (GitHub Pages)

1. Push this repo to GitHub (public).
2. **Settings → Pages →** Source: *Deploy from a branch*, Branch: `main`, folder: `/ (root)`.
3. Wait ~1 minute → your link: `https://<username>.github.io/CloudLog/`.

To make the public link open **locked**, export a locked copy from the tool (Access control
panel) and upload it as `index.html`.

## Honest limitations

- CloudLog uses **heuristic** detection and can produce false positives and false negatives.
- Historical test figures come from lab/self-authored or selected sample data, not an independent
  production benchmark. The reference labeled dataset is not committed, so those exact metrics
  cannot be reproduced from a fresh clone without supplying it.
- Correlation is heuristic and works best when logs contain stable identifiers such as process
  GUIDs, logon IDs, or session IDs.
- Windows/EDR/cloud source shapes have mostly been tested with synthetic or lab-shaped data;
  GuardDuty validation used a sample export, not live AWS monitoring or continuous CloudTrail.
- Without optional enrichment there is no bundled live threat feed; local detections use rules
  and the information present in the loaded logs.
- Optional threat-intel and AI functions make external requests when used. Review
  [data handling](docs/USER-GUIDE.md#data-handling-and-privacy) before enabling them.
- The client-side lock is deterrence; saved-case encryption protects the exported file only
  when the protected save flow is enabled.

## Project structure

The code is organised as modular source that builds into the single deployable file:

```
src/                       modular source, split by concern (edit here)
  01-core-utils.js         time/format helpers, field-key maps, object flattening
  02-severity-stages.js    severity rating + MITRE kill-chain stage classification
  03-source-normalizers.js GuardDuty / Apache normalizers + timestamp coercion
  04-detection-rules.js    the MITRE-mapped detection rule set + payload signatures
  05-state-and-prefs.js    analyst state, persistence, custom-rule engine, runDetections
  06-render.js             tab rendering (metrics, detections, chain, graph, summary)
  07-investigation.js      pivoting + event/incident inspector drawers
  08-hunt.js               the Hunt workbench (filters, presets, breakdowns, export)
  09-tabs-and-fileio.js    tab switching, file upload, filtering, downloads
  10-analyst-and-ai.js     written briefing + optional bring-your-own-key AI
  11-iocs-and-enrichment.js IP/CIDR/TLD classification, IOC extraction, enrichment links
  12-correlation-and-parsers.js incident correlation + text parsers (syslog/CEF/kv/pcap)
  13-decisions-and-cases.js scenario recognition, decision cards, case management
  14-auth-and-crypto.js    access control, AES-256 case encryption, lock screen
build.js                   assembles src/ -> index.html
index.html                 the deployable single-file bundle (what GitHub Pages serves)
```

Edit files under `src/`, then run `node build.js` to regenerate `index.html`. `node build.js --check`
verifies the bundle is in sync (useful in CI). The bundle is intentionally a single file so it runs
from `file://` and GitHub Pages with zero dependencies and no runtime build step.

## Framework mappings

Every detection carries its exact **MITRE ATT&CK** technique ID, and is additionally mapped to the
relevant **NIST CSF 2.0** subcategory (e.g. `DE.CM-01`, `PR.AA-05`) and **MITRE D3FEND** defensive
countermeasure (e.g. `D3-NTA`, `D3-PMAD`). ATT&CK IDs are exact per rule; CSF and D3FEND are curated
at the technique-family level using real, verifiable framework identifiers. These appear as tags on
each finding in the Detections tab, so an analyst can pivot from *what happened* (ATT&CK) to *where it
fits in our program* (CSF) to *how to defend against it* (D3FEND).

## Verification & CI

The GitHub Actions workflow runs on pushes and pull requests:

- `build.js --check` — verifies `index.html` matches modular `src/`.
- `tests/rule_regression.js` — paired positive/negative detection checks.
- `tests/worker_test.js` — worker/synchronous parity.
- `tests/detection_smoke.js` — detection smoke tests, including stateful sequences.
- `tests/accuracy_eval.js` — optional labeled-data evaluation; it skips successfully when the
  dataset is absent. A green CI run therefore does **not** prove that accuracy was measured.

See [`docs/DETECTION.md`](docs/DETECTION.md) for detection design, metric definitions,
and the limitations of the historical reference evaluation.

## How this was built

CloudLog was designed, directed, and tested by me (**Praharsh**). I used **AI assistance as a
pair-programmer** for code drafting and refinement, logic review, test-case development, and
documentation. I made the product and security decisions, reviewed the changes, and treated
generated output as something to verify rather than trust blindly.

## Documentation

- [User guide](docs/USER-GUIDE.md) — analyst workflow, custom rules, IOC lists, YARA subset,
  asset criticality, persistence, saved cases, and privacy.
- [Engineering and investigation report](docs/ENGINEERING-REPORT.md) — what was built, test
  evidence, defects found and fixed, outcomes, and remaining gaps.
- [Detection design and evaluation](docs/DETECTION.md)
- [Complete project record](docs/PROJECT-RECORD.md)
- [Security model](SECURITY.md)
- [Threat-intelligence proxy setup](THREAT-INTEL-SETUP.md)
- [Example incident report](docs/example-incident-report.html)
- [Project summary PDF](docs/CloudLog-Summary.pdf)

## License

MIT — see [`LICENSE`](LICENSE).

## Beginner-Friendly Terms & Tool Boundaries

| Term | Plain-English meaning |
|---|---|
| **Log triage** | A first review of log data to identify what may need deeper investigation. |
| **Parser** | Code that reads raw log text and extracts useful fields such as timestamp, IP address, user, or event type. |
| **Normalization** | Converting different log formats into a shared structure so events can be compared. |
| **Heuristic rule** | A rule based on a practical pattern or clue. It can be useful but may produce false positives or miss unusual attacks. |
| **Deterministic detection** | A rule that gives the same result for the same input and configuration. It is different from a model that generates probabilistic predictions. |
| **Event correlation** | Linking related events using shared details, such as an IP address, username, hash, or process identifier. |
| **Incident** | A group of related events that may represent one security issue and should be investigated together. |
| **MITRE ATT&CK** | A knowledge base that names common attacker tactics and techniques. |
| **False positive / false negative** | A false positive flags benign activity; a false negative fails to flag malicious activity. |
| **Web Worker** | A browser feature that runs JavaScript in a background thread so longer tasks do not freeze the page interface. |
| **Client-side** | Processing that happens in the user's browser or device rather than on a remote server. |
| **AES-256-GCM** | An authenticated encryption mode that uses a 256-bit key to protect data and detect tampering. Security still depends on correct implementation and strong key handling. |
| **SIEM** | A platform used to collect and analyze logs. CloudLog is described as a triage helper, not a full SIEM replacement. |

### Beginner workflow

Load a sample log, review the summary, open an incident, inspect the linked events, and confirm why the tool assigned its verdict. Compare related evidence and export a report only after reviewing it. Treat every automated result as a lead for investigation, not a final incident decision.


---

## Maintainer & Learning Notes

Maintained by **Praharsh Kumar** as part of an entry-level cybersecurity and technical learning portfolio. This README is written to help beginners understand the purpose of the project and the terms used in it.

When reusing any dataset, screenshot, sample log, code, or other third-party material, keep the original author's credit and follow the source project's license. Existing source references in this README are retained.

[GitHub](https://github.com/praharshkumar23) · [LinkedIn](https://www.linkedin.com/in/praharshkumar23)
