/* ============================================================
 * CloudLog — 02-severity-stages.js
 * Severity rating + MITRE kill-chain stage classification.
 *
 * In plain English: Decides how bad an event looks (malicious / suspicious / info) and which attack stage it belongs to (Recon, Execution, Impact…). The kill-chain order lives here.
 * Part of index.html; assembled by build.js. Do not add a <script> wrapper.
 * ============================================================ */
function severityRating(ev){
  var f = flatOf(ev);
  var lvl = f.level != null ? +f.level : (f.rulelevel != null ? +f.rulelevel : null);
  if (lvl != null && !isNaN(lvl)) { if (lvl >= 10) return "malicious"; if (lvl >= 6) return "suspicious"; if (lvl <= 3) return "info"; }
  var sv = String(f.severity || f.alertseverity || f.priority || "").toLowerCase();
  if (/\bcritical\b/.test(sv)) return "malicious";
  if (/\bhigh\b/.test(sv)) return "suspicious";
  if (/\bmedium\b/.test(sv)) return "suspicious";                 // Medium is still worth surfacing
  if (/\b(low|info|informational)\b/.test(sv)) return "info";     // source rated it low
  return null;
}
/* Remote-controlled text. Anyone on the internet can make these fields contain any word ("malicious",
   "c2", "malware") without ever touching our systems: a URL they request, a referrer, a user-agent, a DNS
   name they register, an email subject they write. A verdict word found ONLY there is the attacker's
   choice of name, not evidence. (This exact flaw made referrer spam to "malicious-spam-site.com" a P1.)
   Fields written by a security tool (signature, event_type) or by our own host (command_line, process,
   image) still count: to put "mimikatz" in a process list, someone has to be running it on our machine. */
var REMOTE_TEXT_KEYS = /^(url|uri|request|request_uri|requesturi|uri_path|path|query|query_string|querystring|referer|referrer|ref|user_agent|useragent|ua|http_user_agent|cs_uri_stem|cs_uri_query|cs_referer|cs_user_agent|dns|dns_query|dnsquery|qname|query_name|destination_domain|dest_domain|domain|subject|email_subject|sender|from|reply_to)$/i;
function isWebRequestAction(a){ return /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND)\s/i.test(String(a || "")); }
function verdictText(ev) {
  var raw = ev.raw || {};
  var web = isWebRequestAction(ev.action) || raw.method || raw.uri;
  var strip = function (o, depth) {
    if (!o || typeof o !== "object" || depth > 4) return o;
    if (Array.isArray(o)) return o.map(function (x) { return strip(x, depth + 1); });
    var out = {};
    for (var k in o) { if (!Object.prototype.hasOwnProperty.call(o, k)) continue;
      if (REMOTE_TEXT_KEYS.test(k) || (web && /^(host|http_host|server_name|vhost)$/i.test(k))) continue;
      out[k] = strip(o[k], depth + 1); }
    return out;
  };
  return ((web ? "" : (ev.action || "")) + " " + JSON.stringify(strip(raw, 0))).toLowerCase();
}
/* severityExplain returns BOTH the verdict and the reason, walking the SAME fixed order of checks
   severityOf has always used. Every verdict the tool shows is therefore checkable: the analyst can
   see exactly which evidence produced it. severityOf() is a thin wrapper so behaviour cannot drift. */
function severityExplain(ev) {
  var R = function(v, why){ return { verdict:v, reason:why }; };
  if (ALLOWLIST.size && eventInAllowlist(ev)) return R("info", "entity is on your allow-list (known-good)");
  if (IOC_BLOCKLIST.size && eventHitsBlocklist(ev)) return R("malicious", "matches your imported known-bad IOC list / investigation memory");
  var _fl0 = flatOf(ev);
  var _st0 = String(_fl0.status || _fl0.verdict || _fl0.result || _fl0.disposition || "").toLowerCase();
  if (/^(safe|clean|benign|allowed|no.?threat|not.?malicious|whitelisted)$/.test(_st0)) return R("info", "the source itself marked it '"+_st0+"'");
  var _f = flatOf(ev);
  var _at = String(_f.actiontaken || _f.action || "").toLowerCase() + " " + String(ev.action || "").toLowerCase();
  var _bm = _at.match(/\bblock|blocked|denied|\bdeny\b|prevented|dropped|quarantin|\breject|sinkhole|blackhole|terminated|isolated|contained|mitigated|neutralized/);
  if (_bm && severityRating(ev) !== "malicious") return R("suspicious", "the control already "+_bm[0]+" it (mitigated) \u2014 shown for awareness, not as an active incident");
  var text = ((ev.action || "") + " " + JSON.stringify(ev.raw || {})).toLowerCase();
  var risk = (ev.raw && ev.raw.risk != null && !isNaN(+ev.raw.risk)) ? +ev.raw.risk : null;
  var rating = severityRating(ev);
  var _vt = verdictText(ev);
  var _hm = _vt.match(/\bmalicious\b|\bmalware\b|\bbackdoor\b|\btrojan\b|\bransom|\bc2\b|\bexploit\b/) ||
            text.match(/mimikatz|sekurlsa|cobalt ?strike|meterpreter|comsvcs.*minidump|lsass.*(dump|minidump)|procdump.*lsass|mimilsa\.log|kiwissp/);
  if (_hm) return R("malicious", "hard indicator in the event text: '"+_hm[0].slice(0,40)+"'");
  // High-fidelity, field-based rules that opt in (verdict:true) also set the event's verdict, so the
  // Timeline column and the Detections tab never disagree about the same event.
  for (var _ri = 0; _ri < MITRE_RULES.length; _ri++) { var _vr = MITRE_RULES[_ri];
    if (_vr && _vr.verdict && _vr.match && !_vr.meta) { try { if (_vr.match(ev)) return R(_vr.sev === "high" ? "malicious" : "suspicious", "matched high-fidelity rule: " + _vr.name); } catch (_x) {} } }
  var _ti = (Object.keys(TRUSTED_INTERNAL).length) ? isTrustedInternal(ev) : "";
  if (_ti) {
    // Trust covers PROBE/TEST traffic (scans, injection tests, admin tooling) — never EVIDENCE OF COMPROMISE.
    // Web shells, reverse shells, C2 frameworks, exploit payloads, pass-the-hash, exfil tunnels and
    // credential dumping stay malicious whoever the source is; a compromised trusted host is how attackers hide.
    var _phT = payloadHits((ev.action || "") + " " + JSON.stringify(ev.raw || {}));
    var _compromise = _phT.some(function(sg){ return COMPROMISE_SIGS[sg.id]; });
    if (!HARD_INDICATOR_RE.test(text) && !_compromise) return R("info", "expected \u2014 from trusted internal source '"+_ti+"' ("+TRUSTED_INTERNAL[_ti]+"); probe/test-class activity with no compromise evidence");
  }   // NEVER downgraded by profile
  if (rating === "malicious") return R("malicious", "the source rated it Critical / severity level \u2265 10");
  var _pc = profileContext(ev);
  var _ph = payloadHits((ev.action || "") + " " + JSON.stringify(ev.raw || {}));
  var _phHigh = _ph.filter(function(s){ return s.sev === "high"; });
  // authorized scanners send attack payloads on purpose — that's their job, not an intrusion
  if (_pc.scanner && (_ph.length || ev.attackTag || ev.isScanner || /nikto|sqlmap|nmap|masscan|nessus|acunetix|scan|probe/.test(text))) return R("info", "attack-style traffic from an AUTHORIZED SCANNER in your org profile \u2014 expected, shown as normal");
  // developers legitimately hit localhost / private services with curl, SSRF-looking URLs, dev ports —
  // only when the TARGET is local/private; payloads aimed at external hosts from a dev net stay flagged
  var _tgt = (String(ev.action||"")+" "+(ev.urls||[]).join(" ")+" "+[_f.destinationip,_f.dest_ip,_f.dstip,_f.destip,_f.url,_f.uri,_f.request,_f.request_uri,_f.host,_f.hostname].filter(Boolean).join(" ")).toLowerCase();   // DESTINATION only — not the dev box's own source IP
  if (_pc.devNet && /localhost|127\.0\.0\.1|\[::1\]|\b10\.\d+\.\d+\.\d+|\b192\.168\.\d+\.\d+|\b172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|:(3000|3001|4200|5000|5173|8000|8080|8888|9000)\b/.test(_tgt)) return R("info", "dev tooling against LOCAL/PRIVATE services from a DEV NETWORK in your org profile \u2014 expected build/test activity (attacks aimed at external hosts are still flagged)");
  if (_phHigh.length) return R("malicious", "high-severity attack payload signature: "+_phHigh.map(function(x){return x.name;}).slice(0,2).join(", "));
  if (risk != null && risk >= 80) return R("malicious", "source risk score "+risk+" (\u2265 80)");
  if (typeof ev.severity === "number" && ev.severity >= 7) return R("malicious", "source severity "+ev.severity+" (\u2265 7)");
  if (ev.attackTag && ev.attackTag !== "Sensitive Path Probe" && ev.attackTag !== "WordPress Probe") return R("malicious", "web attack pattern in the request: "+ev.attackTag);
  // trusted-context downgrades apply ONLY to the suspicious tier (everything above this line stays)
  if (_pc.fpMemory) return R("info", "you marked this entity a False Positive before \u2014 suspicious-tier activity from it is shown as normal (malicious indicators still fire)");
  if ((_pc.adminActor || _pc.adminHost) && ADMIN_TOOLING_RE.test(text)) return R("info", "admin tooling from a TRUSTED ADMIN "+(_pc.adminActor?"account":"host")+" in your org profile \u2014 expected admin work (hard indicators would still fire)");
  if (_pc.devNet && DEV_TOOLING_RE.test(text)) return R("info", "developer tooling from a DEV NETWORK in your org profile \u2014 expected build/test activity");
  if (risk != null && risk >= 50) return R("suspicious", "source risk score "+risk+" (50\u201379)");
  if (typeof ev.severity === "number" && ev.severity >= 4) return R("suspicious", "source severity "+ev.severity+" (4\u20136)");
  if (ev.attackTag || ev.isScanner) return R("suspicious", ev.isScanner ? "request came from a known scanner user-agent" : "probing pattern in the request: "+ev.attackTag);
  if (rating === "suspicious") return R("suspicious", "the source rated it High/Medium / severity level 6\u20139");
  if (_ph.length) return R("suspicious", "attack payload signature (medium): "+_ph.map(function(x){return x.name;}).slice(0,2).join(", "));
  if (ev && ev.raw){ var dq=ev.raw.dns||"", ua=ev.raw.ua||"";
    if (dq && (isRareTld(dq)||looksDGA(dq))) return R("suspicious", "DNS query to a "+(looksDGA(dq)?"DGA-looking":"rare-TLD")+" domain: "+dq);
    if (/msie [67]\.0|python-requests|\bcurl\b|\bwget\b/i.test(ua)) return R("suspicious", "unusual HTTP user-agent: "+String(ua).slice(0,40));
    if (/gate\.php|\/upload\.php/i.test(ev.action||"")) return R("suspicious", "request to a known C2/dropper-style endpoint (gate.php / upload.php)"); }
  var _sm = text.match(/\bsuspicious\b|brute|traversal|injection|\bxss\b|nikto|sqlmap|nmap|masscan|probe|unexpected|anomal|unauthorized|denied|\bfail(ed)?\b|powershell.*(-enc|-e |-encodedcommand|-nop|-w hidden|hidden)|regsvr32.*(scrobj|\/i:http)|rundll32.*(javascript|minidump)|certutil.*-urlcache|currentversion\\run|\bpersistence\b|\.hta\b|whoami|net user .*\/add|wevtutil|clear-eventlog|audit log was cleared|log file was cleared|shadowcopy delete|vssadmin.*delete|deletejournal/);
  if (_sm) return R("suspicious", "suspicious keyword in the event text: '"+_sm[0].slice(0,40)+"'");
  return R("info", "no indicators matched \u2014 looks like normal telemetry");
}
function severityOf(ev) { return severityExplain(ev).verdict; }
function sevBadge(sev, ev) { var m = { malicious:"sev-high", suspicious:"sev-medium", info:"sev-low" };
  var tip = (ev && typeof severityExplain === "function") ? " title='" + esc(severityExplain(ev).reason) + "'" : "";
  return "<span class='sev " + (m[sev]||"sev-low") + "'" + tip + ">" + sev + "</span>"; }
function sevColor(sev) { return sev === "malicious" ? "#dc2626" : sev === "suspicious" ? "#f59e0b" : "#9ca3af"; }
function applyTimeSeverityFilter() {
  var sel = document.getElementById("sevFilter"); if (!sel) return;
  var v = sel.value, rows = document.querySelectorAll("#tbody tr[data-sev]");
  Array.prototype.forEach.call(rows, function(tr){ var sev = tr.getAttribute("data-sev"); tr.style.display = (v === "all" || sev !== "info") ? "" : "none"; });
}

// Context-aware MITRE tactic mapping. The SAME tool maps to different tactics by
// intent — e.g. powershell+lsass => Credential Access, powershell+whoami => Discovery,
// powershell -enc hidden => Defense Evasion, plain powershell => Execution.
// Order matters: specific intent is checked before the generic tool.
var KILL_ORDER = ["Reconnaissance","Initial Access","Execution","Persistence","Privilege Escalation","Defense Impairment","Stealth","Credential Access","Discovery","Lateral Movement","Collection","Command and Control","Exfiltration","Impact"];
function sortStagesCanonical(arr){
  return (arr||[]).slice().sort(function(a,b){
    var ia=KILL_ORDER.indexOf(a), ib=KILL_ORDER.indexOf(b);
    return (ia<0?99:ia) - (ib<0?99:ib);
  });
}
var STAGE_RULES = [
  ["Credential Access", /lsass|mimikatz|sekurlsa|minidump|hashdump|kerberoast|dcsync|ntds\.dit|\bsam\b|secretsdump|credential dump|dump.*password/],
  ["Impact", /ransom|\bencrypt|\.locked\b|vssadmin.*delete|shadowcopy.*delete|\bwiper\b|defac|destroy|bcdedit/],
  ["Exfiltration", /exfil|bytes_out|large transfer|upload to|to (s3|dropbox|mega|pastebin)|data (transfer|staging).*out|scp .*@/],
  ["Lateral Movement", /psexec|wmiexec|smbexec|pass-the-hash|\blateral\b|remote (desktop|service|exec)|\bwinrm\b|\brdp\b .*conn/],
  ["Persistence", /currentversion\\run|scheduled task|schtasks|new-service|sc create|autostart|startup folder|\bcron\b|persistence|run key/],
  ["Privilege Escalation", /getsystem|uac bypass|token (manipulation|impersonat)|setuid|privilege::debug|elevat|\bsudo\b|assigned (admin|role)|privilege escalation/],
  ["Defense Impairment", /disable (defender|av|antivirus|firewall|logging|security)|clear (event ?log|logs)|wevtutil|stop (service|edr)|kill (av|edr)|tamper/],
  ["Stealth", /\bamsi\b|obfuscat|-enc\b|-encodedcommand|-w hidden|-nop|regsvr32|rundll32|mshta|base64|masquerad|process injection|createremotethread|timestomp|indicator removal/],
  ["Discovery", /whoami|net (user|group|view|localgroup)|nltest|systeminfo|ipconfig|arp -a|tasklist|\bnet1\b|ldapsearch|bloodhound|adfind|enum|discovery/],
  ["Command and Control", /\bbeacon\b|\bc2\b|cobalt ?strike|meterpreter|reverse shell|dns tunnel|\/i:http|\.sct\b|callback|implant/],
  ["Collection", /screenshot|keylog|clipboard|\bcollect(ion)?\b|recording|archive .*(collect|staging)/],
  ["Execution", /process create|\.exe\b|powershell|cmd\.exe|\bbash\b|wscript|cscript|\bmacro\b|invoke-|python |perl |execution/],
  ["Initial Access", /phish|exploit|drive-by|sql ?injection|union select|traversal|\.\.\/|\bxss\b|brute|failed login|logon|signin|4625|4624|accepted (password|publickey)|consolelogin|authenticat/],
  ["Reconnaissance", /\bnmap\b|masscan|nikto|dirb|gobuster|port scan|\bprobe\b|\brecon\b|\bscan\b/]
];
function classifyStageDetail(r) {
  var s = ((r.action || "") + " " + JSON.stringify(r.raw || {})).toLowerCase();
  for (var i = 0; i < STAGE_RULES.length; i++) {
    var m = s.match(STAGE_RULES[i][1]);
    if (m) return { stage: STAGE_RULES[i][0], why: 'matched "' + m[0] + '"' };
  }
  return { stage: "Other", why: "no distinctive tactic signal" };
}
function classifyStage(r) { return classifyStageDetail(r).stage; }

function inferSignals(r) {
  var signals = [];
  if (r.ip && r.ip !== "-") signals.push("IP");
  if ((r.urls || []).length) signals.push("URL");
  if ((r.cmds || []).length) signals.push("CMD");
  if ((r.domains || []).length) signals.push("DNS");
  if ((r.hashes || []).length) signals.push("HASH");
  if (r.status !== undefined) signals.push("HTTP");
  return signals;
}

function buildXdrScore(r) {
  var score = 0;
  var text = ((r.action || "") + " " + JSON.stringify(r.raw || {})).toLowerCase();
  if (/malicious|exploit|backdoor|trojan|privilege|credential|brute|sqli|xss|traversal|exfil|dos|denial/.test(text)) score += 40;
  if ((r.urls || []).length) score += 10;
  if ((r.cmds || []).length) score += 15;
  if ((r.hashes || []).length) score += 10;
  if ((r.domains || []).length) score += 10;
  if (r.severity) score += Math.min(50, Math.round(r.severity * 5));
  if (r.status && (r.status >= 400 || r.status === 302 || r.status === 401 || r.status === 403 || r.status === 404 || r.status === 503)) score += 5;
  return Math.min(100, score);
}

function stageColor(stage) {
  var map = {
    "Initial Access": "#2563eb",
    "Execution": "#7c3aed",
    "Privilege / Persistence": "#c026d3",
    "Discovery / C2": "#0891b2",
    "Exfiltration": "#ea580c",
    "Impact": "#dc2626",
    "Reconnaissance": "#65a30d",
    "Other": "#6b7280"
  };
  return map[stage] || "#6b7280";
}

function severityColor(score) {
  if (score >= 70) return "#dc2626";
  if (score >= 40) return "#f59e0b";
  return "#16a34a";
}

/* ---------- GuardDuty parser ---------- */














