/* ============================================================
 * CloudLog — 05-state-and-prefs.js
 * Analyst state, persistence, clear/logout, custom-rule engine, runDetections.
 *
 * In plain English: Holds the app's memory (what's loaded, user settings, custom rules) and the runDetections() engine that applies every rule to every event. Also the caching that keeps big files fast.
 * Part of index.html; assembled by build.js. Do not add a <script> wrapper.
 * ============================================================ */
var CUSTOM_RULES = [];
var IOC_BLOCKLIST = new Set();
var ALLOWLIST = new Set();
var YARA_RULES = [];
var MEMORY_BAD = new Set();   // IOCs confirmed malicious by analyst in past incidents (investigation memory)
var MEMORY_FP = new Set();    // entities (ip/actor) the analyst marked False Positive — suspicious-tier hits from them are shown as normal next time
/* ---- Org profile: who is EXPECTED to do risky-looking things in this environment. Used as tiered
   counter-evidence, never as blind suppression: admin tooling from an admin account becomes normal,
   scanner payloads from an authorized scanner become normal, dev tooling on a dev subnet becomes
   normal — but hard indicators (mimikatz, ransomware, C2) are NEVER downgraded, because a compromised
   admin account is the worst case, not a false positive. Every downgrade states its reason. ---- */
var ORG_PROFILE = { adminAccounts:[], adminHosts:[], scannerIps:[], devSubnets:[], internalDomains:[], notes:"" };
var LAST_PROFILE_TEXT = "";
function parseOrgProfile(text){
  LAST_PROFILE_TEXT = text || "";
  var d = {}; try { d = JSON.parse(text || "{}"); } catch(e){ return { error:"Profile must be valid JSON: "+e.message }; }
  var arr = function(k){ return (Array.isArray(d[k]) ? d[k] : (d[k] ? String(d[k]).split(/[\n,;]+/) : [])).map(function(x){ return String(x).trim().toLowerCase(); }).filter(Boolean); };
  ORG_PROFILE = { adminAccounts:arr("adminAccounts"), adminHosts:arr("adminHosts"), scannerIps:arr("scannerIps"), devSubnets:arr("devSubnets"), internalDomains:arr("internalDomains"), notes:String(d.notes||"") };
  return { ok:true, counts:{ admins:ORG_PROFILE.adminAccounts.length, hosts:ORG_PROFILE.adminHosts.length, scanners:ORG_PROFILE.scannerIps.length, dev:ORG_PROFILE.devSubnets.length } };
}
function _ipInList(ip, list){ if(!ip||ip==="-") return false; var lp=String(ip).toLowerCase(); var L=(typeof ipToLong==="function")?ipToLong(ip):null;
  return list.some(function(x){ var m=x.match(/^([\d.]+)\/(\d{1,2})$/); if(m && L!==null && typeof inCidr==="function"){ return inCidr(L, m[1], +m[2]); } return x===lp; }); }
function profileContext(ev){
  var actor=String(ev.actor||"").toLowerCase(), f=flatOf(ev);
  var host=String(lookupKeys(f,["computer_name","computername","computer","hostname","host","machinename","dvchost"])||"").toLowerCase();
  var ips=[]; if(ev.ip&&ev.ip!=="-") ips.push(ev.ip); var sip=f["sourceip"]||f["source_ip"]||f["ipaddress"]||f["src"]; if(sip) ips.push(String(sip));
  var adminActor = ORG_PROFILE.adminAccounts.length && ORG_PROFILE.adminAccounts.some(function(a){ return actor===a || actor.replace(/^[^\\]+\\/,"")===a || actor.split("@")[0]===a; });
  var adminHost  = ORG_PROFILE.adminHosts.length && (ORG_PROFILE.adminHosts.indexOf(host)>=0 || ips.some(function(ip){ return _ipInList(ip, ORG_PROFILE.adminHosts); }));
  var scanner    = ORG_PROFILE.scannerIps.length && ips.some(function(ip){ return _ipInList(ip, ORG_PROFILE.scannerIps); });
  var devNet     = ORG_PROFILE.devSubnets.length && ips.some(function(ip){ return _ipInList(ip, ORG_PROFILE.devSubnets); });
  var fpMemory   = MEMORY_FP.size && (MEMORY_FP.has(actor) || ips.some(function(ip){ return MEMORY_FP.has(String(ip).toLowerCase()); }));
  return { adminActor:!!adminActor, adminHost:!!adminHost, scanner:!!scanner, devNet:!!devNet, fpMemory:!!fpMemory };
}
var ADMIN_TOOLING_RE = /powershell|wmic|psexec|net (user|group|localgroup)|schtasks|sc (create|config|stop|start)|reg add|\brdp\b|\bwinrm\b|\brunas\b|\bsudo\b|\bssh\b|new-service|invoke-command|enter-pssession|gpupdate|dsquery|nltest|ldapsearch|\bnmap\b|\bcurl\b|\bwget\b|whoami|systeminfo|ipconfig|failed|denied|unauthorized/;
var DEV_TOOLING_RE = /\bcurl\b|\bwget\b|\bpython|\bnpm\b|\bpip\b|\bgit\b|\bdocker\b|\bkubectl\b|\bmake\b|\bgcc\b|\bnode\b|\bgo (build|run)|\bcargo\b|\bmvn\b|\bgradle\b|localhost|127\.0\.0\.1|:3000|:8080|:5000/;
var VERDICTS = {};            // incident signature -> {verdict, note, ts}
var ASSET_CRITICALITY = {};   // hostname/ip (lower) -> level 1..10 (analyst override)
/* Trusted internal sources: your vuln scanners, pentest boxes, admin/dev accounts, CI hosts. Their
   BEHAVIOURAL alerts (scans, PowerShell, probes, failed logins) are expected and are downgraded to
   "expected" so they stop flooding incidents. Hard indicators (malware, credential dumping, C2,
   ransomware) are NEVER downgraded — a compromised admin account is exactly how attackers hide. */
var TRUSTED_INTERNAL = {};    // ip / user / host (lower) -> reason
function isTrustedInternal(ev){
  if (!ev) return "";
  var keys = [];
  if (ev.ip && ev.ip !== "-") keys.push(String(ev.ip).toLowerCase());
  if (ev.actor && ev.actor !== "unknown" && ev.actor !== "-") keys.push(String(ev.actor).toLowerCase());
  var f = flatOf(ev); var h = lookupKeys(f, ["computer_name","computername","computer","hostname","host","dvchost","machinename"]);
  if (h) keys.push(String(h).toLowerCase());
  for (var i=0;i<keys.length;i++){ if (TRUSTED_INTERNAL[keys[i]] !== undefined) return keys[i]; }
  return "";
}
function parseTrustedList(text){
  var out = {}; (text||"").split(/[\r\n]+/).forEach(function(line){ var l=line.trim(); if(!l||l[0]==="#") return;
    var parts=l.split(/[,;\t]/); var v=parts[0].trim().toLowerCase(); if(v) out[v]=(parts.slice(1).join(",").trim()||"trusted internal source"); });
  return out;
}
// Hard indicators are exempt from trust: these are never "expected", whoever runs them.
var COMPROMISE_SIGS = { "T1505.003":1, "T1059-REVSHELL":1, "T1071-C2FW":1, "T1190-RCE":1, "T1190-CVE":1, "T1550-PTH":1, "T1048-TUNNEL":1, "T1190-DESER":1, "T1552-CLOUD":1, "T1548-MASSASSIGN":1 };
var HARD_INDICATOR_RE = /\bmalicious\b|\bmalware\b|\bbackdoor\b|\btrojan\b|\bransom|\bc2\b|mimikatz|sekurlsa|cobalt ?strike|meterpreter|comsvcs.*minidump|lsass.*(dump|minidump)|procdump.*lsass|dumpert|nanodump|ntds\.dit|secretsdump|web.?shell|\$\{jndi:|reverse.?shell|wevtutil\s+cl|clear-eventlog|disable.?(defender|realtimemonitoring)/;

/* ---- Persist analyst knowledge (block/allow lists, custom rules, memory, asset criticality)
        across sessions, so you don't re-enter IPs and rules every time. Logs are NOT stored. ---- */
var PREFS_KEY = "cloudlog_prefs_v1";
/* Detections depend on CUSTOM_RULES / IOC_BLOCKLIST / ALLOWLIST / MEMORY_BAD. Every mutation of
   those flows through savePrefs(), so this is the one choke point where the detection cache MUST
   be invalidated — otherwise a worker-cached big file keeps showing stale detections after you
   add a rule or block an IP. */
function invalidateDetectionCache(){
  if (typeof window !== "undefined") { window.__DET_CACHE = null; window.__DET_CACHE_LIST = null; }
}
function savePrefs(){
  invalidateDetectionCache();
  try {
    if (typeof localStorage === "undefined") return;
    localStorage.setItem(PREFS_KEY, JSON.stringify({
      blocklist: Array.from(IOC_BLOCKLIST), allowlist: Array.from(ALLOWLIST),
      customRules: CUSTOM_RULES, memoryBad: Array.from(MEMORY_BAD), memoryFp: Array.from(MEMORY_FP), orgProfile: LAST_PROFILE_TEXT, assetCriticality: ASSET_CRITICALITY, trustedInternal: TRUSTED_INTERNAL
    }));
  } catch (e) {}
}
function loadPrefs(){
  try {
    if (typeof localStorage === "undefined") return;
    var d = JSON.parse(localStorage.getItem(PREFS_KEY) || "null"); if (!d) return;
    IOC_BLOCKLIST = new Set(d.blocklist || []);
    ALLOWLIST = new Set(d.allowlist || []);
    CUSTOM_RULES = Array.isArray(d.customRules) ? d.customRules : [];
    MEMORY_BAD = new Set(d.memoryBad || []);
    MEMORY_FP = new Set(d.memoryFp || []);
    if (d.orgProfile) { try { parseOrgProfile(d.orgProfile); var _op=document.getElementById("opText"); if(_op) _op.value=d.orgProfile; } catch(e){} }
    ASSET_CRITICALITY = d.assetCriticality || {};
    TRUSTED_INTERNAL = d.trustedInternal || {};
    // reflect into the input boxes if present
    var bl=document.getElementById("blText"); if(bl) bl.value=Array.from(IOC_BLOCKLIST).join("\n");
    var al=document.getElementById("alText"); if(al) al.value=Array.from(ALLOWLIST).join("\n");
    var ac=document.getElementById("acText"); if(ac) ac.value=Object.keys(ASSET_CRITICALITY).map(function(k){return k+","+ASSET_CRITICALITY[k];}).join("\n");
    var ti=document.getElementById("tiText"); if(ti) ti.value=Object.keys(TRUSTED_INTERNAL).map(function(k){return k+","+TRUSTED_INTERNAL[k];}).join("\n");
    if (typeof renderCustomRuleList === "function") renderCustomRuleList();
  } catch (e) {}
}
function clearSavedPrefs(){
  try { if (typeof localStorage !== "undefined") localStorage.removeItem(PREFS_KEY); } catch (e) {}
  IOC_BLOCKLIST=new Set(); ALLOWLIST=new Set(); CUSTOM_RULES=[]; MEMORY_BAD=new Set(); ASSET_CRITICALITY={}; TRUSTED_INTERNAL={};
  ["blText","alText","acText"].forEach(function(id){ var e=document.getElementById(id); if(e) e.value=""; });
  if (typeof renderCustomRuleList === "function") renderCustomRuleList();
  if (typeof applyFilter === "function") applyFilter();
}
/* ---- Clear the currently loaded log (keeps your saved IPs/rules) ---- */
/* When the DATASET changes (new upload / sample), all investigation state from the old
   dataset must be dropped — a stale IP filter from the previous log makes the new one
   look empty ("Showing 0 of 4") and the pill/search reference entities that no longer exist. */
function resetViewState(){
  var sb=document.getElementById("search"); if(sb) sb.value="";
  var chip=document.getElementById("filterChip"); if(chip) chip.innerHTML="";
  if (typeof closeInspector === "function") closeInspector();
  if (typeof window !== "undefined") { window.__DET_CACHE=null; window.__DET_CACHE_LIST=null; }
  if (typeof huntClearAll === "function") { try { huntClearAll(); } catch(e){} }
}
function clearLogs(){
  if (!state.logs.length) { return; }
  if (typeof confirm === "function" && !confirm("Clear the loaded log and reset the view?\n\nYour saved block/allow lists and rules are kept.")) return;
  state.logs = []; state.filtered = []; state.source = "None"; state.detections = [];
  if (typeof window !== "undefined") { window.__DET_CACHE = null; window.__DET_CACHE_LIST = null; }
  var sb=document.getElementById("search"); if(sb) sb.value="";
  var chip=document.getElementById("filterChip"); if(chip) chip.innerHTML="";
  if (typeof closeInspector === "function") closeInspector();
  render([]);
  if (typeof switchToTab === "function") switchToTab("summary");   // land on the welcome screen so the reset is visible
  if (typeof window !== "undefined" && window.refreshMyStats) window.refreshMyStats();
}
/* ---- Log out: end the session and return to the lock screen ---- */
function doLogout(){
  if (typeof AUTH_SESSION === "undefined") return;
  AUTH_SESSION.unlocked=false; AUTH_SESSION.role="open"; AUTH_SESSION.code="";
  if (typeof authIsConfigured==="function" && authIsConfigured() && typeof showLock==="function") showLock();
  else if (typeof alert==="function") alert("No access code is set. Set an admin code in the Access control panel to enable login/logout.");
}
function guessCriticality(name){
  var n=String(name||"").toLowerCase();
  if(/\bdc\d*\b|domain.?controller|\bad(ds)?\b|\bkdc\b/.test(n)) return {level:10, source:"guessed: domain controller"};
  if(/prod|sql|oracle|\bdb\b|database|payment|finance|hsm|vault|backup/.test(n)) return {level:9, source:"guessed: production/data"};
  if(/server|srv|\bweb\b|api|app|gateway|firewall|vpn|dns/.test(n)) return {level:7, source:"guessed: server/infra"};
  if(/workstation|laptop|desktop|\bwks\b|user|hr|exec|ceo|cfo/.test(n)) return {level:5, source:"guessed: workstation"};
  if(/lab|test|\bdev\b|sandbox|staging|\bqa\b|demo|temp/.test(n)) return {level:2, source:"guessed: lab/test"};
  return {level:0, source:"unknown"};
}
function assetCriticalityFor(name){
  var n=String(name||"").toLowerCase();
  if(ASSET_CRITICALITY[n]!=null) return {level:ASSET_CRITICALITY[n], source:"analyst override"};
  return guessCriticality(n);
}
function parseAssetList(text){
  var map={}; (text||"").split(/[\r\n]+/).forEach(function(line){
    var m=line.split(/[,\t;]/); if(m.length>=2){ var name=m[0].trim().toLowerCase(); var lvl=parseInt(m[1],10); if(name && name[0]!=="#" && lvl>=1 && lvl<=10) map[name]=lvl; }
  }); return map;
}
var LAST_YARA_TEXT = "";

/* ================= Sigma rule import (pragmatic subset of the Sigma spec) =================
   Sigma is the vendor-neutral standard for log detections, so analysts can drop in community or
   in-house rules directly. Supported: title / level / tags(attack.tNNNN) / detection with named
   selections (field|modifier: value or [values]), keywords lists, and conditions using
   and / or / not / parentheses / "1 of them" / "all of them" / "1 of sel*". Modifiers: contains,
   startswith, endswith, all, re, plus * wildcards. Fields resolve against the flattened event
   (CommandLine, Image, EventID, TargetUserName ...). Not supported: aggregations, near, timeframes,
   and logsource routing (rules are evaluated against every event). Unsupported parts fail closed. */
var SIGMA_RULES = [], LAST_SIGMA_TEXT = "";
function parseYamlLite(text){
  var lines = String(text||"").replace(/\r\n?/g,"\n").split("\n").map(function(l){ return l.replace(/\s+#.*$/,""); })
    .filter(function(l){ return l.trim() && !/^\s*#/.test(l); });
  var i = 0;
  function indentOf(l){ return l.match(/^ */)[0].length; }
  function scalar(v){ v = String(v).trim(); if (/^(['"]).*\1$/.test(v)) v = v.slice(1,-1); return v; }
  function parseBlock(ind){
    var isList = i < lines.length && /^\s*- /.test(lines[i]);
    var out = isList ? [] : {};
    while (i < lines.length) {
      var l = lines[i], li = indentOf(l);
      if (li < ind) break;
      if (li > ind) { i++; continue; }                      // stray deeper line (block scalar continuation) — skip
      var body = l.slice(li);
      if (/^- /.test(body)) {
        if (!isList) break;
        var item = body.slice(2);
        var km = item.match(/^([^:]+):\s*(.*)$/);
        if (km && !/^['"]/.test(item)) {                    // "- key: value" -> map inside list
          i++;
          var m = {}; m[km[1].trim()] = km[2].trim()==="" ? parseBlock(li+2) : scalar(km[2]);
          while (i < lines.length && indentOf(lines[i]) === li+2 && !/^\s*- /.test(lines[i])) {
            var b2 = lines[i].slice(li+2), km2 = b2.match(/^([^:]+):\s*(.*)$/); if(!km2) break;
            i++; m[km2[1].trim()] = km2[2].trim()==="" ? parseBlock(li+4) : scalar(km2[2]);
          }
          out.push(m);
        } else { out.push(scalar(item)); i++; }
      } else {
        if (isList) break;
        var kv = body.match(/^([^:]+):\s*(.*)$/); if (!kv) { i++; continue; }
        var key = kv[1].trim(), val = kv[2].trim(); i++;
        if (val === "" ) out[key] = (i < lines.length && indentOf(lines[i]) > li) ? parseBlock(indentOf(lines[i])) : "";
        else if (val === "|" || val === ">") { var acc=[]; while (i<lines.length && indentOf(lines[i])>li){ acc.push(lines[i].trim()); i++; } out[key]=acc.join(" "); }
        else if (/^\[.*\]$/.test(val)) out[key] = val.slice(1,-1).split(",").map(scalar).filter(Boolean);
        else out[key] = scalar(val);
      }
    }
    return out;
  }
  return parseBlock(lines.length ? indentOf(lines[0]) : 0);
}
function sigmaValueMatcher(spec, values){
  var parts = String(spec).split("|"), field = parts[0], mods = parts.slice(1).map(function(m){return m.toLowerCase();});
  var vals = Array.isArray(values) ? values : [values];
  var all = mods.indexOf("all") >= 0, isRe = mods.indexOf("re") >= 0;
  var mode = mods.indexOf("contains")>=0 ? "contains" : mods.indexOf("startswith")>=0 ? "startswith" : mods.indexOf("endswith")>=0 ? "endswith" : "equals";
  // Sigma escaping: "\\" is a literal backslash, "\*" / "\?" are literal wildcards; bare * / ? are wildcards.
  function sigmaToRegex(v, m){
    var out = "", i; var escRe = function(c){ return c.replace(/[.+^${}()|[\]\\]/g, "\\$&"); };
    for (i = 0; i < v.length; i++) {
      var c = v[i];
      if (c === "\\") { var nx = v[i+1]; if (nx === "\\" || nx === "*" || nx === "?") { out += escRe(nx); i++; continue; } out += escRe("\\"); continue; }
      if (c === "*") { out += ".*"; continue; }
      if (c === "?") { out += "."; continue; }
      out += escRe(c);
    }
    return m==="contains" ? out : m==="startswith" ? "^"+out : m==="endswith" ? out+"$" : "^"+out+"$";
  }
  var tests = vals.map(function(v){
    v = String(v==null?"":v);
    if (isRe) { var re = safeRegex(v); return function(x){ return !!(re && re.test(x)); }; }
    if (mode !== "equals" || /[*?\\]/.test(v)) {
      var re2 = safeRegex(sigmaToRegex(v, mode)); return function(x){ return !!(re2 && re2.test(x)); };
    }
    var lv = v.toLowerCase(); return function(x){ return String(x).toLowerCase() === lv; };
  });
  return { field: _normKey(field), test: function(x){ x = String(x==null?"":x); return all ? tests.every(function(t){return t(x);}) : tests.some(function(t){return t(x);}); } };
}
function sigmaSelectionMatcher(sel){
  if (Array.isArray(sel)) {                                 // list: keywords (scalars) or OR of maps
    var subs = sel.map(function(item){ return (item && typeof item==="object") ? sigmaSelectionMatcher(item) : (function(kw){ var lk=String(kw).toLowerCase(); return function(e){ return ((e.action||"")+" "+rawStr(e)).toLowerCase().indexOf(lk)>=0; }; })(item); });
    return function(e){ return subs.some(function(s){ return s(e); }); };
  }
  if (sel && typeof sel === "object") {                     // map: AND of field matchers
    var ms = Object.keys(sel).map(function(k){ return sigmaValueMatcher(k, sel[k]); });
    return function(e){ var f = flatOf(e); return ms.every(function(m){ var v = f[m.field]; if (v === undefined) return false; return m.test(v); }); };
  }
  var lk2 = String(sel).toLowerCase(); return function(e){ return ((e.action||"")+" "+rawStr(e)).toLowerCase().indexOf(lk2)>=0; };
}
function sigmaCondition(cond, names){
  var toks = String(cond||"selection").replace(/\(/g," ( ").replace(/\)/g," ) ").trim().split(/\s+/).filter(Boolean), p = 0;
  function namesLike(pat){ var re = safeRegex("^"+pat.replace(/[.+^${}()|[\]\\]/g,"\\$&").replace(/\*/g,".*")+"$"); return names.filter(function(n){ return re && re.test(n); }); }
  function atom(){
    var t = toks[p];
    if (t === "(") { p++; var v = expr(); if (toks[p] === ")") p++; return v; }
    if (t === "not") { p++; var a = atom(); return function(r){ return !a(r); }; }
    if ((t === "1" || t === "all" || /^\d+$/.test(t)) && toks[p+1] === "of") {
      var n = t, target = toks[p+2]; p += 3;
      var set = target === "them" ? names.slice() : namesLike(target);
      return function(r){ var c = set.filter(function(s){ return r[s]; }).length; return n==="all" ? (set.length>0 && c===set.length) : c >= (+n||1); };
    }
    p++; return function(r){ return !!r[t]; };
  }
  function expr(){
    var left = atom();
    while (p < toks.length && (toks[p]==="and" || toks[p]==="or")) {
      var op = toks[p++]; var right = atom(); var L = left;
      left = op==="and" ? function(r){ return L(r) && right(r); } : function(r){ return L(r) || right(r); };
    }
    return left;
  }
  var fn = expr(); return fn;
}
function plainText(v){ return String(v == null ? "" : v).replace(/[<>\u0000-\u001f]/g, "").slice(0, 300); }
function parseSigma(text){
  LAST_SIGMA_TEXT = text || "";
  var docs = String(text||"").split(/^---\s*$/m).filter(function(d){ return d.trim(); }), out = [];
  docs.forEach(function(doc){
    try {
      var y = parseYamlLite(doc); if (!y || !y.detection || typeof y.detection !== "object") return;
      var det = y.detection, names = Object.keys(det).filter(function(k){ return k !== "condition" && k !== "timeframe"; });
      if (!names.length) return;
      var matchers = {}; names.forEach(function(n){ matchers[n] = sigmaSelectionMatcher(det[n]); });
      var condFn = sigmaCondition(det.condition || names[0], names);
      var lvl = String(y.level||"medium").toLowerCase();
      var sev = /critical|high/.test(lvl) ? "high" : /low|informational/.test(lvl) ? "low" : "medium";
      var tags = Array.isArray(y.tags) ? y.tags : (y.tags ? [y.tags] : []);
      var tech = null; tags.forEach(function(t){ var m = String(t).match(/attack\.(t\d{4}(?:\.\d{3})?)/i); if (m && !tech) tech = m[1].toUpperCase(); });
      // Text from an imported rule file is data. Angle brackets are removed here so no later view can
      // turn it into markup (a Sigma title like <img onerror=...> used to run script in the Detections tab).
      out.push({ name: plainText(y.title || "Sigma rule"), sev: sev, technique: tech, description: plainText(y.description || ""), falsepositives: Array.isArray(y.falsepositives)? y.falsepositives.map(plainText) : [],
        match: function(e){ var r = {}; for (var n in matchers) { try { r[n] = matchers[n](e); } catch(x){ r[n] = false; } } return !!condFn(r); } });
    } catch (e) { /* malformed rule: fail closed */ }
  });
  return out;
}
function eventIocValues(ev){ var io=extractIocs(ev); return io.ips.concat(io.domains,io.urls,io.hashes); }
function eventInAllowlist(ev){
  if (ev.ip && ALLOWLIST.has(String(ev.ip).toLowerCase())) return true;
  if (ev.actor && ALLOWLIST.has(String(ev.actor).toLowerCase())) return true;
  return eventIocValues(ev).some(function(v){ return ALLOWLIST.has(String(v).toLowerCase()); });
}
function eventHitsBlocklist(ev){
  if (ev.ip && (IOC_BLOCKLIST.has(String(ev.ip).toLowerCase()) || MEMORY_BAD.has(String(ev.ip).toLowerCase()))) return true;
  return eventIocValues(ev).some(function(v){ v=String(v).toLowerCase(); return IOC_BLOCKLIST.has(v) || MEMORY_BAD.has(v); });
}
function parseIocList(text){ var out=[]; (text||"").split(/[\r\n,;]+/).forEach(function(line){ var v=line.trim().toLowerCase().replace(/^hxxp/,"http").replace(/\[\.\]/g,"."); if(v && v[0]!=="#") out.push(v); }); return out; }
function parseYara(text){
  LAST_YARA_TEXT = text || "";
  var rules=[], re=/rule\s+([A-Za-z0-9_]+)\s*(?::[^{]*)?\{([\s\S]*?)\}\s*(?=rule\s|$)/g, m;
  while((m=re.exec(text))){
    var body=m[2], strings=[];
    var sm=body.match(/strings:\s*([\s\S]*?)(?:condition:|$)/i);
    if(sm){ var sb=sm[1], tm, rm;
      var tre=/\$(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"[ \t]*([a-z ]*)/gi;
      while((tm=tre.exec(sb))){ strings.push({id:tm[1], value:tm[2].replace(/\\"/g,'"'), isRegex:false, nocase:/nocase/i.test(tm[3])}); }
      var rre=/\$(\w+)\s*=\s*\/((?:[^\/\\]|\\.)*)\/\s*(\w*)/g;
      // Compile once, through the same ReDoS guard as custom rules. A YARA file can come from anyone; before
      // this, /(a+)+$/ in an imported rule froze the browser on a 29-character log line.
      while((rm=rre.exec(sb))){ var nc=/i/.test(rm[3]), rx=regexLooksDangerous(rm[2]) ? null : (function(){ try { return new RegExp(rm[2], nc?"i":""); } catch(e){ return null; } })();
        strings.push({id:rm[1], value:rm[2], isRegex:true, nocase:nc, re:rx, rejected:!rx}); }
    }
    var cm=body.match(/condition:\s*([\s\S]*?)$/i);
    rules.push({ name:m[1], strings:strings, condition:(cm?cm[1]:"any of them").trim().replace(/\s+/g," "), hexOnly: strings.length===0 && /\{[0-9a-f?\s]+\}/i.test(body) });
  }
  return rules;
}
function matchYara(rule, hayOrig){
  if(!rule.strings.length) return false;
  var hayLower=hayOrig.toLowerCase(), hits={}, count=0;
  rule.strings.forEach(function(st){ var ok=false;
    if(st.isRegex){ ok = !!(st.re && st.re.test(hayOrig)); }
    else { ok = st.nocase ? hayLower.indexOf(st.value.toLowerCase())>=0 : hayOrig.indexOf(st.value)>=0; }
    if(ok){ hits[st.id]=1; count++; } });
  var v = yaraCondition(rule.condition||"any of them", hits, count, rule.strings.length);
  return v === true;   // null = condition not understood: do not guess a match
}
/* Evaluates the part of YARA's condition language that applies to text: $id, and, or, not, brackets,
   "any/all/N of them". Anything else (filesize, #count, @offset, pe.*) returns null instead of a guess.
   Before, "$a and not $b" required $b to match, and "$a and ($b or $c)" required all three. */
function yaraCondition(cond, hits, count, total){
  var toks = String(cond).toLowerCase().match(/\$\w+|\d+\s+of\s+them|any\s+of\s+them|all\s+of\s+them|\band\b|\bor\b|\bnot\b|\(|\)|\S+/g) || [];
  var i = 0, bad = false;
  function peek(){ return toks[i]; }
  function primary(){
    var t = toks[i++];
    if (t === undefined) { bad = true; return false; }
    if (t === "not") return !primary();
    if (t === "(") { var v = orExpr(); if (toks[i++] !== ")") bad = true; return v; }
    if (t[0] === "$") return !!hits[t.slice(1)];
    if (/^any\s+of\s+them$/.test(t)) return count >= 1;
    if (/^all\s+of\s+them$/.test(t)) return count === total;
    var n = t.match(/^(\d+)\s+of\s+them$/); if (n) return count >= +n[1];
    if (t === "true") return true; if (t === "false") return false;
    bad = true; return false;
  }
  function andExpr(){ var v = primary(); while (peek() === "and") { i++; var w = primary(); v = v && w; } return v; }
  function orExpr(){ var v = andExpr(); while (peek() === "or") { i++; var w = andExpr(); v = v || w; } return v; }
  var result = orExpr();
  if (bad || i !== toks.length) return null;
  return result;
}
// Rejects patterns likely to backtrack catastrophically (nested quantifiers like (a+)+, (.*)*, (a|aa)+) and
// absurd lengths. A regex from a shared case/rule file must never be able to freeze an analyst's browser.
function regexLooksDangerous(p){
  p=String(p||""); if(p.length>400) return true;
  if(/\([^()]*[+*][^()]*\)\s*[+*{]/.test(p)) return true;          // (x+)+  (x*)*  (x+){2,}
  if(/\([^()]*\|[^()]*\)\s*[+*]/.test(p) && /\((\w)\|\1/.test(p)) return true; // (a|a)+
  if(/(\.\*){2,}|(\.\+){2,}/.test(p.replace(/\\./g,""))) return true;     // .*.* chains
  return false;
}
function safeRegex(p){ if(regexLooksDangerous(p)) return null; try { return new RegExp(p, "i"); } catch(e){ return null; } }
function runCustomRule(cr, evts){
  var re = cr.isRegex ? safeRegex(cr.pattern) : null;
  var pat = (cr.pattern||"").toLowerCase();
  return evts.filter(function(e){
    var hay = ((e.action||"") + " " + rawStr(e)).toLowerCase();
    return re ? re.test(hay) : (pat && hay.indexOf(pat) >= 0);
  });
}
function runDetections(evts) {
  var found = [];
  CUSTOM_RULES.forEach(function(cr){
    var m = runCustomRule(cr, evts);
    if (m.length) found.push({ rule:{ id:"CUSTOM", name:plainText(cr.name), title:plainText(cr.name), sev:cr.sev,
      desc:"Custom rule — matches " + (cr.isRegex ? "/"+cr.pattern+"/i" : '"'+cr.pattern+'"'),
      suggestion:"User-defined detection rule." }, events:m });
  });
  if (IOC_BLOCKLIST.size){ var bl = evts.filter(eventHitsBlocklist);
    if (bl.length) found.push({ rule:{ id:"IOC-LIST", name:"Known-bad IOC", title:"Matched your imported IOC blocklist", sev:"high",
      desc:"Event contains an indicator from your imported known-bad list.", suggestion:"Treat as confirmed — block the indicator and investigate affected hosts." }, events:bl }); }
  SIGMA_RULES.forEach(function(sg){
    var m = evts.filter(function(e){ return sg.match(e); });
    if (m.length) found.push({ rule:{ id: sg.technique || "SIGMA", name: sg.name, title: "Sigma: "+sg.name, sev: sg.sev,
      desc: (sg.description || "Matched an imported Sigma rule.") + (sg.falsepositives.length ? " Known false positives: "+sg.falsepositives.join("; ")+"." : ""),
      suggestion: "Review the matched events against the rule's intent; tune the rule or allow-list the source if this is a documented false positive." }, events:m }); });
  YARA_RULES.forEach(function(y){
    var m = evts.filter(function(e){ var ho=(e.action||"")+" "+rawStr(e); return matchYara(y, ho); });
    if (m.length) found.push({ rule:{ id:"YARA", name:y.name, title:"YARA: "+y.name, sev:"high",
      desc:"Matched YARA rule strings (string-subset engine).", suggestion:"Review matched events and confirm the rule's intent." }, events:m }); });
  MITRE_RULES.forEach(function(rule) {
    if (rule.match) {
      var matches = evts.filter(rule.match);
      if (matches.length) found.push({ rule:rule, events:matches });
    }
    if (rule.group) {
      var groups = rule.group(evts);
      groups.forEach(function(g){ found.push({ rule:rule, events:g.events, actor:g.actor }); });
    }
  });
  // Stateful sequence detections (behaviour over time), merged with the atomic/signature findings.
  Array.prototype.push.apply(found, runStatefulDetections(evts));
  return found;
}

/* Stateful Sequence Engine — matches ordered behaviour over time per entity, catching attacks that
   are invisible line-by-line: brute-force-then-execute, or log-clearing right after discovery. Each
   rule is an ordered list of step-predicates that one actor must trigger in order, within a window.
   O(n) single pass over time-sorted events; safe inside the worker. */
var STATEFUL_RULES = [
  // ATO stays a TIGHT gap: a fail->success->execute burst is only high-fidelity when it's fast;
  // spread over hours it's ambiguous (busy admins do this), so we don't force-fire it there.
  { id:"SEQ-ATO", name:"Brute-force \u2192 success \u2192 execution (Account Takeover)", sev:"high", gapMs:15*60*1000,
    steps:[ function(t){ return /fail(ed)?\s*log|4625|auth.*fail|invalid (user|password)|brute|spray/.test(t); },
            function(t){ return /4624|logon success|login success|authenticated|\bsignin\b|accepted (password|publickey)/.test(t); },
            function(t){ return /powershell|cmd\.exe|\b4688\b|process create|wmic|mimikatz|whoami|net user|net group|net localgroup/.test(t); } ],
    desc:"One entity failed authentication, then authenticated successfully, then executed shell/discovery commands in quick succession \u2014 a confirmed account-takeover sequence, not three unrelated events.",
    suggestion:"Treat as active compromise: lock the account, kill live sessions, and hunt what the shell did next." },
  // These two combos are rarely benign at ANY speed, so they use a generous per-step gap and will
  // catch "low and slow" progression (the sliding window resets each time the entity advances a step).
  { id:"SEQ-ANTIFORENSIC", name:"Discovery \u2192 log clearing (anti-forensics)", sev:"high", gapMs:6*3600*1000,
    steps:[ function(t){ return /whoami|net user|net group|nltest|systeminfo|ipconfig|arp -a|net view|discovery|reconnaissance/.test(t); },
            function(t){ return /clear.?ev|wevtutil\s+cl|1102|event log.*(clear|delet)|clearlog|remove.*eventlog|log clear/.test(t); } ],
    desc:"An endpoint ran discovery commands and later cleared its event logs \u2014 attackers wipe logs to hide what discovery revealed. Either event alone is minor; together they are a strong hands-on-keyboard signal at any tempo.",
    suggestion:"Escalate to P1. Preserve remaining logs/memory immediately and treat the host as compromised." },
  { id:"SEQ-HOK", name:"Execution \u2192 credential access \u2192 lateral movement", sev:"high", gapMs:4*3600*1000,
    steps:[ function(t){ return /powershell|cmd\.exe|\b4688\b|wmic|mshta|rundll32/.test(t); },
            function(t){ return /lsass|mimikatz|sekurlsa|procdump.*lsass|dumpert|cred/.test(t); },
            function(t){ return /psexec|psexesvc|\b4624\b.*type\s*3|wmic.*node|smbexec|lateral|admin\$/.test(t); } ],
    desc:"Code execution, then credential theft, then movement to another host \u2014 the classic hands-on-keyboard progression toward domain compromise, tracked even when the attacker moves slowly.",
    suggestion:"Contain the source host and any hosts it reached; reset exposed credentials and hunt for persistence." },
  // Gaining privilege and then switching off the security tooling is defence-evasion with intent:
  // admins rarely disable Defender/EDR/logging in the minutes after a role or privilege change.
  { id:"SEQ-PRIVDISABLE", name:"Privilege change \u2192 security tooling disabled", sev:"high", gapMs:2*3600*1000,
    steps:[ function(t){ return /privilege escalation|\b4672\b|add member to role|attachuserpolicy|attachrolepolicy|net localgroup administrators.*\/add|net group.*domain admins.*\/add|getsystem|uac bypass|\brunas\b|setiampolicy|elevat/.test(t); },
            function(t){ return /disable.?(defender|antivirus|realtimemonitoring|firewall|logging|edr|av\b)|set-mppreference.*-disable|disablerealtimemonitoring|netsh advfirewall set .*off|sc(\\.exe)? +(stop|config) .*(defend|sense|edr|sysmon|splunk|falcon|cylance|sentinel)|taskkill.*(msmpeng|sense|cb\.exe|cylance|xagt)|wevtutil(\\.exe)? +(cl|sl).*\/e:false|clear-eventlog|stop-service .*(defend|sense|sysmon)|tamper protection/.test(t); } ],
    desc:"An entity gained or changed privileges and then disabled security tooling (Defender/EDR/firewall/logging) shortly after \u2014 the attacker is switching off the alarms right after getting the keys. Either step alone can be admin work; the ordered pair is a strong intrusion signal.",
    suggestion:"Treat as active hands-on intrusion: re-enable protections, isolate the host, and audit what ran while tooling was off." },
  // Bulk outbound data right after a credential dump is exfiltration of the harvest.
  { id:"SEQ-CREDEXFIL", name:"Credential dump \u2192 large outbound transfer (exfiltration)", sev:"high", gapMs:6*3600*1000,
    steps:[ function(t){ return /lsass|mimikatz|sekurlsa|procdump.*lsass|dumpert|nanodump|ntds\.dit|secretsdump|hashdump|comsvcs.*minidump/.test(t); },
            function(t){ return /exfil|large transfer|bytes_out|bytes_sent|upload(ed)? to|to (s3|dropbox|mega\.nz|pastebin|transfer\.sh|anonfiles)|\brclone\b|\bscp\b .*@|curl .*(-t|--upload-file)|invoke-webrequest.*-method post|\bmega\b.*(put|upload)|data (transfer|staging)/.test(t); } ],
    desc:"Credentials were dumped and then a large or cloud-bound outbound transfer followed \u2014 consistent with exfiltrating the harvested credentials/data. Credential access followed by movement of data is a late-stage, high-impact pattern.",
    suggestion:"Assume the dumped credentials are compromised: rotate them, block the destination, and scope what data left." }
];
// "CORP\\jdoe", "jdoe@corp.local" and "jdoe" are one principal in one organisation's logs (Sysmon reports DOMAIN\\user,
// Security 1102/4624 often the bare SAM name), so sequence tracking and correlation key on the canonical bare account.
function canonActor(a){ a=String(a||"").toLowerCase().trim(); if(!a) return a; if(a.indexOf("\\")>=0) a=a.slice(a.lastIndexOf("\\")+1); if(a.indexOf("@")>0 && !/^\d+\.\d+\.\d+\.\d+$/.test(a)) a=a.slice(0,a.indexOf("@")); return a; }
function runStatefulDetections(evts){
  var sorted = evts.slice().filter(function(e){ return e.time && !isNaN(Date.parse(e.time)); })
                           .sort(function(a,b){ return new Date(a.time)-new Date(b.time); });
  var active = {}; // key -> { step, lastTime, events, boundKeys, boundActor }
  var findings = [];
  sorted.forEach(function(ev){
    var t = new Date(ev.time).getTime();
    var pubIp = (ev.ip && ev.ip !== "-" && ev.ip !== "0.0.0.0" && classifyIp(ev.ip) === "public") ? ev.ip : null;
    // normalize() falls back to actor=IP when no username is present; for sequence-binding we only
    // want a REAL username (so a spray with no user keys on IP, and the account is bound later when
    // the successful logon reveals it — which is exactly what defeats the pivot-off-IP evasion).
    var actor = (ev.actor && ev.actor !== "unknown" && ev.actor !== "-" && String(ev.actor).toLowerCase() !== String(ev.ip||"").toLowerCase()) ? canonActor(ev.actor) : null;
    var text = (ev.action + " " + rawStr(ev)).toLowerCase();
    STATEFUL_RULES.forEach(function(rule){
      // find an in-window tracker under EITHER this entity's actor key or its public-IP key
      var lookKeys = [];
      if (actor) lookKeys.push(rule.id + "|actor:" + actor);
      if (pubIp) lookKeys.push(rule.id + "|ip:" + pubIp);
      var tr = null, trKey = null;
      for (var i=0;i<lookKeys.length;i++){
        var k = lookKeys[i], a = active[k];
        if (a){ if (t - a.lastTime <= rule.gapMs){ tr = a; trKey = k; break; } else delete active[k]; }
      }
      var step = tr ? tr.step : 0;
      if (rule.steps[step](text)){
        if (!tr){
          tr = { step:0, lastTime:t, events:[], boundKeys:{}, boundActor:actor };
          trKey = pubIp ? (rule.id + "|ip:" + pubIp) : (rule.id + "|actor:" + actor);
          active[trKey] = tr; tr.boundKeys[trKey] = 1;
        }
        tr.events.push(ev); tr.step++; tr.lastTime = t;
        // bind the ACTOR to this tracker the first time we learn it, so the sequence follows the
        // compromised account after the spray pivots off the source IP. Only bind if this tracker
        // has no actor yet (prevents a different user's event hijacking someone else's tracker).
        if (actor){
          if (!tr.boundActor) tr.boundActor = actor;                       // the first real account seen owns this tracker
          if (actor === tr.boundActor){ var ak = rule.id + "|actor:" + actor; if (!tr.boundKeys[ak]){ active[ak] = tr; tr.boundKeys[ak] = 1; } }
          // a different account never gets bound -> no cross-actor contamination
        }
        if (tr.step === rule.steps.length){
          findings.push({ rule:{ id:rule.id, name:rule.name, title:rule.name, sev:rule.sev, desc:rule.desc, suggestion:rule.suggestion },
                          events:tr.events.slice(), actor: tr.boundActor || pubIp || "unknown" });
          Object.keys(tr.boundKeys).forEach(function(bk){ delete active[bk]; });
        }
      }
    });
  });
  return findings;
}

/* ---------- Main render ---------- */














