# CloudLog user guide

This guide covers the analyst workflow and the configuration controls that are already present
in the application. CloudLog is a triage aid: verify important findings against the original
system before blocking accounts, hosts, or indicators.

## 1. Start the application

### Local/offline use

1. Download `index.html` from this repository.
2. Open it in a current browser.
3. Load a supported log file or select one of the sample sources in the sidebar.

The core parsing, normalization, detection, and correlation run in the browser. No application
server or account is required for the local workflow.

### Hosted demo

Open the [CloudLog GitHub Pages demo](https://praharshkumar23.github.io/CloudLog/). Do not
upload sensitive production logs to a public demo unless your organization's policy explicitly
allows it. Local/offline use is the safer default for confidential data.

## 2. Basic SOC investigation workflow

1. **Load logs.** CloudLog attempts to identify the format and map fields into a common event
   structure. Check the raw event when timestamps, users, IPs, or action fields look incomplete.
2. **Review Summary.** Read event totals, verdict distribution, source, and time coverage.
   Treat this as an initial triage view, not a final incident conclusion.
3. **Open Timeline.** Sort and filter events. Inspect the original event content rather than relying
   only on a normalized field or badge.
4. **Open Investigate.** Review incident priority, confidence, risk, timeline, linked entities,
   suggested next steps, and the evidence behind the verdict.
5. **Pivot carefully.** Click related IPs, users, domains, or hashes to inspect surrounding events.
   Use external OSINT sites only when the indicator is appropriate to disclose.
6. **Use Hunt.** Narrow the dataset by Event ID, type, IP, user, keyword, severity, source, or time.
   Export filtered event data to CSV/JSON when needed.
7. **Record the outcome.** Mark an incident as a true positive, false positive, or otherwise
   disposition it using the case controls. Include a reason another analyst can understand.
8. **Export after review.** Generate an HTML incident report or save a case file when the evidence
   and analyst notes are ready.

## 3. Analyst-specific rules and indicators

Open **My rules & IOCs** in the sidebar. Settings are applied to the loaded dataset and the
detection cache is invalidated so visible results are recalculated.

### Custom keyword or regular-expression rule

1. Select **＋ Rule**.
2. Enter a clear rule name.
3. Enter a keyword or JavaScript-compatible regular expression.
4. Choose **High**, **Medium**, or **Low** severity.
5. Select **Test** first. The result reports how many events in the current filtered dataset (or the
   loaded dataset when no filter is active) match.
6. Select **Add rule** to save and apply it. Existing rules can be removed individually or cleared.

**What it matches:** the rule searches the event's action text plus its raw event content. It is
not a structured SIEM query language and does not support field-specific clauses, joins, or a
Sigma-style condition engine. A keyword can match benign text, so test it against both suspicious
and known-benign events before relying on it. Custom regexes are not protected by a reliable
execution timeout or complexity limit; a pathological expression can stall processing. Prefer
simple patterns you understand, and do not import regex rules from untrusted sources without
reviewing them.

### Known-bad IOC blocklist

In the **Investigate → Indicators & Threat Intel** controls, paste or import known-bad IPs,
domains, URLs, or file hashes, then apply the list. Entries can be separated by newlines, commas,
or semicolons. Common defanged forms such as `hxxp` and `[.]` are normalized on import.

A match creates a high-severity IOC-list finding. This means an imported list matched the event;
it does **not** independently prove that the indicator is malicious, current, or related to a
successful compromise. Track source, confidence, and last-verified date for imported indicators.

### Allow-list

Add known-good IPs, users/actors, or domains and apply the list to suppress expected activity.
The allow-list is evaluated **before** the IOC blocklist. An indicator that appears in both lists
will therefore be treated as allow-listed by the severity explanation. Review overlaps carefully;
avoid broad entries that could hide activity from a shared account, NAT address, proxy, or scanner.

### YARA string-rule subset

CloudLog does **not** implement the full YARA language or a YARA scanning engine. Its in-app
parser supports a limited subset of string conditions over an event's action and raw text:

- Quoted string declarations, optionally with `nocase`.
- Slash-delimited regular-expression strings, with optional `i` flag.
- Simple conditions such as `any of them`, `all of them`, or `N of them`.
- Simple references to declared string identifiers with `and` / `or` behavior.

Hex patterns, PE modules, imported YARA modules, and the full YARA grammar are not supported.
Use this as a lightweight text-matching aid only; do not describe it as full YARA compatibility.

Example of the supported style:

```yara
rule Example_Web_Shell {
  strings:
    $a = "eval(base64_decode" nocase
    $b = /shell_exec\s*\(/i
  condition:
    any of them
}
```

Paste the rule into the YARA field or import a `.yar` file, then select **Apply YARA**. A match
creates a high-severity finding; review the matched text and rule intent before escalating it.

### Asset criticality

Use the asset list to set a hostname or IP and a criticality value from **1 to 10**, one entry
per line, for example:

```text
DC01,10
PROD-SQL01,9
LAB-VM07,2
```

CloudLog can also guess a baseline value from recognizable hostnames (for example, domain
controller, production, workstation, or lab naming patterns). A manual entry overrides the
guess. Treat guessed values as a starting point and verify them against the asset inventory.

## 4. Import, export, and persistence

### What is saved automatically

Browser local storage saves analyst preferences such as custom rules, IOC blocklist, allow-list,
investigation memory, and asset criticality. The log dataset is **not** automatically saved to
local storage. Clearing browser site data can remove these saved preferences.

### Exporting rules and IOC lists

Use **Export** in the **My rules & IOCs** sidebar section. The generated
`cloudlog-rules-iocs.json` contains custom rules, IOC blocklist, allow-list, and asset criticality
overrides.

Importing this file **merges** its entries with existing preferences; it does not replace all
current settings. This quick preferences export does not include YARA text, investigation memory,
loaded logs, or saved case/disposition state.

### Saving and loading an investigation case

Use the case controls to save the current investigation. A case file can include the loaded
events, custom rules, blocklist, allow-list, YARA text, analyst verdicts, investigation memory,
asset criticality, and case dispositions.

- If access control is not configured, or the session is not unlocked for the protected save
  flow, the case is saved as a plain JSON file.
- When access control is configured and an admin/analyst session is unlocked, saving creates a
  `.clenc` file encrypted with AES-256-GCM. The key is derived from the access code using PBKDF2
  (SHA-256, 210,000 iterations), with a random salt and IV.
- You need the correct access code to decrypt the encrypted case. There is no recovery mechanism
  if the code is lost.

Keep case files and their access codes in approved storage. Encryption protects the saved file;
it does not make the running browser session or source HTML tamper-proof.

## 5. Access control

The **Access & encryption** panel allows an administrator to set an admin code, add analyst
codes, revoke analyst codes, lock the current session, and export a locked copy of the tool.
Codes are stored locally as SHA-256 hashes.

The lock screen is a **casual-access deterrent only**. Because CloudLog is a client-side HTML file,
someone who can inspect or modify the file can bypass the JavaScript lock. Do not use this feature
as a substitute for server-side authentication, authorization, or managed endpoint controls.

A locked copy contains the code hashes but does not include the currently loaded log dataset or
case data. Share it only through an approved channel and distribute access codes separately.

## 6. Data handling and privacy

| Activity | What happens |
|---|---|
| Core parsing, normalization, heuristic detection, correlation, and local filtering | Runs in the browser on the loaded data. |
| Saved analyst preferences | Stored in browser local storage on that device. |
| OSINT deep links | No automatic lookup. A provider website opens only when the analyst clicks a link; the provider receives the indicator through that website. |
| Local threat-intel proxy | When enrichment is requested, selected public indicators are sent from the local proxy to configured providers. Private/internal IPs and hostnames are blocked by the app/proxy checks. |
| AI Analyst | When the analyst clicks Ask, CloudLog sends a redacted aggregate summary to the selected Anthropic, OpenAI, or Google endpoint. It does not send the original raw log file. |
| Saved case export | A file is downloaded by the analyst; it is plain JSON unless the protected encrypted-save flow is active. |

The AI key is kept in the page's input/memory and is not written to local storage or saved cases.
Even a redacted summary can contain operational context. Use AI only when sending that summary to
the selected provider is permitted by your organization's policy.

Do not send internal URLs, customer identifiers, credentials, tokens, private network details,
or confidential incident data to public reputation services. URLscan submissions can be public
and may actively visit a submitted URL; use its search capability first and never submit an
internal link.

## 7. Supported inputs and limits

The code includes parsers/normalizers for JSON, NDJSON, CSV/TSV, BSD/RFC5424 syslog, CEF,
Apache/CLF, logfmt/key-value, classic PCAP/PCAP, AWS GuardDuty, Zeek, Windows/Sysmon, and
common Splunk/Wazuh/Sentinel exports.

Parser support is not the same as broad real-world validation. The project record describes
limited web/auth/operations log testing, synthetic or lab-shaped Windows/EDR/cloud inputs, and
a sample GuardDuty findings export. Do not claim live AWS monitoring, continuous CloudTrail
collection, or production Windows/EDR validation.

## 8. Troubleshooting and safe triage habits

- **No detections:** confirm that the parser extracted the expected fields, timestamps, and raw
  message. Check whether an allow-list entry is suppressing the event.
- **Too many matches:** test custom rules on a known-benign subset; narrow the regex/keyword;
  check allow-list overlaps; validate IOC freshness.
- **Wrong incident grouping:** inspect shared IPs, actors, hashes, process GUIDs, logon IDs, and
  session IDs. Correlation is heuristic and can over- or under-group events.
- **Unexpected timestamps:** inspect the raw source and time-zone semantics before trusting the
  event order.
- **Large files or slow UI:** the Worker path is used where available, with a synchronous fallback;
  browser/device limits still apply.

## 9. Analyst workflow reminder

CloudLog produces leads and explains which rule or signal fired. It does not prove attribution,
intent, successful access, data theft, or containment. Preserve original logs, verify important
findings in the source platform, record uncertainty, and escalate based on evidence and business
impact.
