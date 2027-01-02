/* ============================================================================
 * Skill map: each detection rule -> skills in mukul975/Anthropic-Cybersecurity-Skills (Apache-2.0).
 * ============================================================================
 * Chosen by hand from the repo as of commit 80a9124 (28 Dec 2026). The repo's own ATT&CK tags were not
 * used alone: T1190 is tagged on 181 skills, including compliance guides, so ID matching picks poor skills.
 *   i = investigate: defensive skills for working this alert
 *   l = learn: offensive or testing skills, only to understand what the attack looks like
 *   n = note: an ATT&CK correction or a gap in the repo
 * The list is data. It changes nothing about how a rule fires. */
var SKILL_REPO = "https://github.com/mukul975/Anthropic-Cybersecurity-Skills/tree/main/skills/";
var SKILL_MAP = {
"TI-MAL": {
"i": [
"triaging-security-incident",
"analyzing-indicators-of-compromise"
],
"l": [],
"n": ""
},
"TI-SUS": {
"i": [
"triaging-security-incident"
],
"l": [],
"n": ""
},
"T1110": {
"i": [
"detecting-rdp-brute-force-attacks",
"hunting-credential-stuffing-attacks"
],
"l": [],
"n": ""
},
"T1098": {
"i": [
"hunting-for-t1098-account-manipulation",
"detecting-aws-iam-privilege-escalation"
],
"l": [],
"n": ""
},
"T1136": {
"i": [
"implementing-cloud-trail-log-analysis",
"analyzing-windows-event-logs-in-splunk"
],
"l": [],
"n": "The first covers CreateUser and CreateAccessKey in CloudTrail, the second Windows event 4720."
},
"T1003": {
"i": [
"detecting-credential-dumping-techniques",
"detecting-mimikatz-execution-patterns"
],
"l": [],
"n": ""
},
"T1047": {
"i": [
"hunting-for-lateral-movement-via-wmi",
"detecting-wmi-persistence"
],
"l": [],
"n": ""
},
"T1218": {
"i": [
"detecting-living-off-the-land-with-lolbas",
"hunting-for-lolbins-execution-in-endpoint-logs"
],
"l": [],
"n": ""
},
"T1570": {
"i": [
"performing-lateral-movement-detection"
],
"l": [],
"n": ""
},
"T1105": {
"i": [
"hunting-for-lolbins-execution-in-endpoint-logs",
"analyzing-powershell-script-block-logging"
],
"l": [],
"n": ""
},
"T1566.001": {
"i": [
"investigating-phishing-email-incident",
"analyzing-email-headers-for-phishing-investigation"
],
"l": [],
"n": ""
},
"T1110.003": {
"i": [
"hunting-credential-stuffing-attacks",
"detecting-anomalous-authentication-patterns"
],
"l": [],
"n": ""
},
"T1071.001": {
"i": [
"hunting-for-command-and-control-beaconing",
"analyzing-command-and-control-communication"
],
"l": [],
"n": ""
},
"T1055.001": {
"i": [
"detecting-t1055-process-injection-with-sysmon",
"detecting-dll-sideloading-attacks"
],
"l": [],
"n": "An unsigned DLL loaded from a writable folder is DLL hijacking, T1574.001. Keep T1055.001 for real injection APIs."
},
"T1070.001": {
"i": [
"configuring-windows-event-logging-for-detection",
"detecting-evasion-techniques-in-endpoint-logs"
],
"l": [],
"n": "This rule also catches shadow-copy deletion and recovery disabling. Those are T1490 Inhibit System Recovery, not log clearing."
},
"T1003.001-LSASS": {
"i": [
"detecting-t1003-credential-dumping-with-edr",
"detecting-credential-dumping-techniques"
],
"l": [],
"n": ""
},
"T1003.006": {
"i": [
"detecting-dcsync-attack-in-active-directory",
"hunting-for-dcsync-attacks"
],
"l": [],
"n": ""
},
"T1547.005": {
"i": [
"detecting-mimikatz-execution-patterns"
],
"l": [],
"n": "Gap: no skill covers Security Support Provider persistence. memssp is a Mimikatz module, so that skill is the nearest."
},
"T1176": {
"i": [
"analyzing-browser-forensics-with-hindsight"
],
"l": [],
"n": "Gap: no detection skill for extension sideloading. Hindsight helps afterwards, to list installed extensions."
},
"T1059.001": {
"i": [
"detecting-suspicious-powershell-execution",
"analyzing-powershell-script-block-logging"
],
"l": [],
"n": ""
},
"T1059.004": {
"i": [
"analyzing-linux-audit-logs-for-intrusion"
],
"l": [],
"n": ""
},
"T1595": {
"i": [
"detecting-network-scanning-with-ids-signatures",
"detecting-port-scanning-with-fail2ban"
],
"l": [],
"n": ""
},
"T1496": {
"i": [
"detecting-cryptomining-in-cloud"
],
"l": [],
"n": ""
},
"T1071-C2": {
"i": [
"analyzing-command-and-control-communication",
"hunting-for-unusual-network-connections"
],
"l": [],
"n": ""
},
"T1530": {
"i": [
"analyzing-cloud-storage-access-patterns",
"detecting-s3-data-exfiltration-attempts"
],
"l": [],
"n": ""
},
"T1078-IAM": {
"i": [
"detecting-aws-cloudtrail-anomalies",
"performing-cloud-forensics-with-aws-cloudtrail"
],
"l": [],
"n": ""
},
"T1547.001": {
"i": [
"hunting-for-registry-run-key-persistence"
],
"l": [],
"n": "This rule also fires on schtasks /create. A scheduled task is T1053.005, not a Run key."
},
"T1071.001-B": {
"i": [
"hunting-for-command-and-control-beaconing",
"detecting-beaconing-patterns-with-zeek"
],
"l": [],
"n": ""
},
"T1568": {
"i": [
"detecting-command-and-control-over-dns"
],
"l": [],
"n": "Covers DGA domains. Use T1568.002 when the finding is a DGA name."
},
"T1041": {
"i": [
"hunting-for-data-exfiltration-indicators"
],
"l": [],
"n": ""
},
"T1071-UA": {
"i": [
"hunting-for-unusual-network-connections"
],
"l": [],
"n": "An unusual User-Agent is not C2 by itself. The sender chooses it."
},
"T1110.001": {
"i": [
"detecting-rdp-brute-force-attacks"
],
"l": [],
"n": ""
},
"T1566": {
"i": [
"investigating-phishing-email-incident",
"hunting-for-spearphishing-indicators"
],
"l": [],
"n": ""
},
"T1071.004": {
"i": [
"performing-dns-tunneling-detection",
"hunting-for-dns-tunneling-with-zeek"
],
"l": [],
"n": ""
},
"T1558.003": {
"i": [
"detecting-kerberoasting-attacks"
],
"l": [],
"n": ""
},
"T1055": {
"i": [
"hunting-for-process-injection-techniques",
"detecting-process-injection-techniques"
],
"l": [],
"n": ""
},
"T1021.002": {
"i": [
"performing-lateral-movement-detection"
],
"l": [],
"n": ""
},
"T1078": {
"i": [
"detecting-email-account-compromise",
"detecting-anomalous-authentication-patterns"
],
"l": [],
"n": ""
},
"T1486": {
"i": [
"detecting-ransomware-encryption-behavior",
"investigating-ransomware-attack-artifacts"
],
"l": [],
"n": ""
},
"T1046": {
"i": [
"detecting-network-scanning-with-ids-signatures"
],
"l": [],
"n": "T1046 fits only if the scanning host is already inside the network. An outside scan is T1595."
},
"T1548": {
"i": [
"detecting-privilege-escalation-attempts",
"detecting-aws-iam-privilege-escalation"
],
"l": [],
"n": ""
},
"T1105-DROP": {
"i": [
"analyzing-indicators-of-compromise"
],
"l": [],
"n": "Partial: no skill is about executables written to disk. Use it to check the hash and path."
},
"NIDS": {
"i": [
"configuring-suricata-for-network-monitoring",
"detecting-network-scanning-with-ids-signatures"
],
"l": [],
"n": ""
},
"T1071-IND": {
"i": [
"analyzing-indicators-of-compromise",
"hunting-for-unusual-network-connections"
],
"l": [],
"n": ""
},
"T1048": {
"i": [
"hunting-for-data-exfiltration-indicators",
"hunting-for-data-staging-before-exfiltration"
],
"l": [],
"n": ""
},
"T1078.004": {
"i": [
"detecting-anomalous-authentication-patterns",
"analyzing-azure-activity-logs-for-threats"
],
"l": [],
"n": ""
},
"GD-HIGH": {
"i": [
"detecting-cloud-threats-with-guardduty",
"detecting-aws-guardduty-findings-automation"
],
"l": [],
"n": ""
},
"GD-MED": {
"i": [
"detecting-cloud-threats-with-guardduty",
"detecting-aws-guardduty-findings-automation"
],
"l": [],
"n": ""
},
"T1190": {
"i": [
"detecting-sql-injection-via-waf-logs",
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": ""
},
"T1190-XSS": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [
"testing-for-xss-vulnerabilities"
],
"n": ""
},
"T1083": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [
"performing-directory-traversal-testing"
],
"n": "A traversal attempt in a web log is T1190. T1083 is file discovery after access; use it only if the server returned the file."
},
"T1110-WEB": {
"i": [
"analyzing-web-server-logs-for-intrusion",
"detecting-api-enumeration-attacks"
],
"l": [],
"n": "Probing many paths is T1595.003 Wordlist Scanning. T1110 is password guessing."
},
"T1071-WEB": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "A spam referrer or redirect chain is not C2. No ATT&CK technique fits well; leave it unmapped."
},
"BEH-VOL": {
"i": [
"detecting-insider-threat-with-ueba"
],
"l": [],
"n": ""
},
"BEH-OFFHRS": {
"i": [
"detecting-anomalous-authentication-patterns",
"detecting-insider-threat-with-ueba"
],
"l": [],
"n": ""
},
"BEH-RARE": {
"i": [
"detecting-insider-threat-with-ueba"
],
"l": [],
"n": ""
},
"T1190-SQLI": {
"i": [
"detecting-sql-injection-via-waf-logs",
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": ""
},
"T1059-XSS": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [
"testing-for-xss-vulnerabilities"
],
"n": "XSS code runs in a visitor's browser, not as a command on the server. Use T1190 for the attempt, not T1059."
},
"T1059-CMDI": {
"i": [
"analyzing-web-server-logs-for-intrusion",
"hunting-for-webshell-activity"
],
"l": [],
"n": "The request is T1190. Add T1059 only if host logs show the command ran."
},
"T1083-LFI": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [
"performing-directory-traversal-testing"
],
"n": "Same as T1083 above: the attempt is T1190."
},
"T1190-SSRF": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [
"performing-ssrf-vulnerability-exploitation"
],
"n": ""
},
"T1190-XXE": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [
"testing-for-xxe-injection-vulnerabilities"
],
"n": ""
},
"T1190-SSTI": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Gap: no detection skill for template injection."
},
"T1190-INJ": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Gap: no detection skill for LDAP or NoSQL injection."
},
"T1190-DESER": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Gap: no detection skill for deserialization attacks."
},
"T1190-RCE": {
"i": [
"analyzing-web-server-logs-for-intrusion",
"hunting-for-webshell-activity"
],
"l": [],
"n": ""
},
"T1505.003": {
"i": [
"hunting-for-webshell-activity"
],
"l": [],
"n": ""
},
"T1190-CRLF": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Gap: no skill for CRLF injection."
},
"T1595-SCAN": {
"i": [
"analyzing-web-server-logs-for-intrusion",
"detecting-network-scanning-with-ids-signatures"
],
"l": [],
"n": ""
},
"T1552-CLOUD": {
"i": [
"implementing-cloud-trail-log-analysis"
],
"l": [],
"n": "Gap: no skill for instance-metadata (IMDS) credential theft. Use T1552.005 for that case."
},
"T1059-REVSHELL": {
"i": [
"analyzing-linux-audit-logs-for-intrusion",
"hunting-for-unusual-network-connections"
],
"l": [],
"n": ""
},
"T1550-PTH": {
"i": [
"detecting-pass-the-hash-attacks",
"detecting-pass-the-ticket-attacks"
],
"l": [],
"n": ""
},
"T1190-REDIR": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [
"testing-for-open-redirect-vulnerabilities"
],
"n": "An open redirect mostly helps phishing. No server-side ATT&CK technique fits."
},
"T1083-FILE": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Requests for .env or .git are T1190 or T1595.003. T1083 only if the file was served."
},
"T1548-MASSASSIGN": {
"i": [
"analyzing-api-gateway-access-logs"
],
"l": [
"testing-api-for-mass-assignment-vulnerability"
],
"n": "T1548 is OS or cloud elevation control (UAC, sudo, IAM). A web parameter attack is T1190."
},
"T1550-JWT": {
"i": [
"hunting-saas-sso-token-abuse"
],
"l": [
"testing-jwt-token-security"
],
"n": ""
},
"T1190-VERB": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": ""
},
"T1190-SMUGGLE": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [
"testing-for-host-header-injection"
],
"n": ""
},
"T1190-PROTO": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Gap: no detection skill for prototype pollution."
},
"T1190-GRAPHQL": {
"i": [
"analyzing-api-gateway-access-logs"
],
"l": [
"performing-graphql-security-assessment"
],
"n": ""
},
"T1190-CVE": {
"i": [
"analyzing-web-server-logs-for-intrusion",
"building-vulnerability-scanning-workflow"
],
"l": [],
"n": ""
},
"T1548-BAC": {
"i": [
"detecting-api-enumeration-attacks"
],
"l": [
"testing-for-broken-access-control"
],
"n": "Same as mass assignment: T1190, not T1548."
},
"T1595-ENUM": {
"i": [
"detecting-api-enumeration-attacks",
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Use T1595.003 Wordlist Scanning."
},
"T1499-RATE": {
"i": [
"implementing-api-abuse-detection-with-rate-limiting"
],
"l": [],
"n": ""
},
"T1190-CSVI": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Gap: no skill for CSV or formula injection."
},
"T1048-TUNNEL": {
"i": [
"hunting-for-dns-tunneling-with-zeek",
"hunting-for-data-exfiltration-indicators"
],
"l": [],
"n": ""
},
"T1071-C2FW": {
"i": [
"hunting-for-cobalt-strike-beacons",
"analyzing-cobalt-strike-beacon-configuration"
],
"l": [],
"n": ""
},
"T1059-XPATH": {
"i": [
"analyzing-web-server-logs-for-intrusion"
],
"l": [],
"n": "Gap: no skill for XPath injection."
}
};
function skillLinksHtml(ruleId){
  var m = SKILL_MAP[ruleId]; if (!m) return "";
  var link = function(d){ return "<a class='skill-link' href='" + SKILL_REPO + encodeURIComponent(d) + "' target='_blank' rel='noopener noreferrer'>" + esc(d) + "</a>"; };
  return "<div class='skill-box'><b>Investigate with:</b> " + m.i.map(link).join(" ")
    + (m.l.length ? "<div class='skill-learn'><b>Understand the attack (testing skill, lab use only):</b> " + m.l.map(link).join(" ") + "</div>" : "")
    + (m.n ? "<div class='skill-note'>" + esc(m.n) + "</div>" : "") + "</div>";
}
