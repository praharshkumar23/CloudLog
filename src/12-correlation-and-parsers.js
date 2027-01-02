/* ============================================================
 * CloudLog — 12-correlation-and-parsers.js
 * Incident correlation (union-find) + text parsers (syslog/CEF/kv/pcap).
 *
 * In plain English: The clever part: groups related events into incidents by shared IP/user/hash/session, and the stateful sequence engine that spots multi-step attacks. Also the text-format parsers.
 * Part of index.html; assembled by build.js. Do not add a <script> wrapper.
 * ============================================================ */
function correlateChains(events, windowMs) {
  windowMs = windowMs || 24 * 3600 * 1000;
  var nodes = events.map(function (ev, i) {
    var ioc = extractIocs(ev);
    var t = new Date(ev.time).getTime();
    return { i: i, ev: ev, t: isNaN(t) ? null : t,
      keys: buildLinkKeys(ev, ioc), ioc: ioc };
  });
  // union-find
  var parent = nodes.map(function (_, i) { return i; });
  function find(x) { while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; }
  // Union-find is transitive: one coincidental shared IP between two 150-finding groups would fuse both into
  // a hairball. A component may hold at most ONE GuardDuty finding group; links between different groups are
  // not merged (the relationship still shows up under "Related incidents" via the shared indicator).
  var group = nodes.map(function (n) { var g = null; n.keys.forEach(function (k) { if (k.indexOf("gdtype:") === 0) g = k; }); return g; });
  function union(a, b) {
    var ra = find(a), rb = find(b); if (ra === rb) return;
    if (group[ra] && group[rb] && group[ra] !== group[rb]) return;
    parent[ra] = rb; if (!group[rb]) group[rb] = group[ra];
  }
  // index by key -> list of node indices
  var idx = {};
  nodes.forEach(function (n) { n.keys.forEach(function (k) { (idx[k] = idx[k] || []).push(n.i); }); });
  // distinct source identity (source IP, else actor) per key — used to detect "hub" indicators
  var keySrc = {};
  nodes.forEach(function (n) {
    var src = (n.ev.ip && n.ev.ip !== "-" && n.ev.ip !== "0.0.0.0") ? n.ev.ip : n.ev.actor;
    n.keys.forEach(function (k) { (keySrc[k] = keySrc[k] || new Set()).add(src || "?"); });
  });
  // an indicator shared by a huge fraction of events is NOT a pivot (e.g. google.com,
  // a NAT egress IP). Only correlate on indicators rare enough to be meaningful, and
  // link time-adjacent members within the window (O(n), not O(n^2) all-pairs).
  // Strong, specific pivots (public IP, file hash) can legitimately be shared by an
  // entire single-source attack, so give them a high cap. Domains/actors keep a tighter
  // cap since they're more likely to be shared infrastructure/NAT.
  // Hub-identity guard: in any sizeable dataset a few identities are shared by design (a common admin or
  // service account, a lab-wide test IP, NAT egress) rather than belonging to one attacker. An identity
  // touching most of the environment's distinct hosts is that shared identity, not a single-source pivot,
  // and correlating on it would swallow unrelated activity across the whole environment into one incident.
  // Disqualify such a key outright, the same way an over-common destination key is disqualified below.
  var totalHosts = {}; nodes.forEach(function (n) { var h = lookupKeys(flatOf(n.ev), ["computer_name", "computername", "computer", "host", "hostname", "dvc", "dvchost", "machinename"]); if (h) totalHosts[h] = 1; });
  var hostTotal = Object.keys(totalHosts).length;
  var HUB_HOST_THRESHOLD = Math.max(3, Math.ceil(hostTotal * 0.5));
  function hostsTouchedBy(list) { var hs = {}; list.forEach(function (i) { var h = lookupKeys(flatOf(nodes[i].ev), ["computer_name", "computername", "computer", "host", "hostname", "dvc", "dvchost", "machinename"]); hs[h || "?"] = 1; }); return Object.keys(hs).length; }
  Object.keys(idx).forEach(function (k) {
    var list = idx[k];
    var isSourceKey = k.indexOf("ip:") === 0 || k.indexOf("actor:") === 0 || k.indexOf("pguid:") === 0 || k.indexOf("logon:") === 0 || k.indexOf("sess:") === 0 || k.indexOf("gdtype:") === 0;
    // Generalized beyond actor/IP: a reused placeholder hash ("e10adc39...", MD5("123456") appearing
    // across many synthetic records), a shared domain, or any other identifier touching most of the
    // environment is a dataset artifact or shared value, not evidence those hosts belong to one incident.
    var isIdentityKey = k.indexOf("ip:") === 0 || k.indexOf("actor:") === 0 || k.indexOf("hash:") === 0 || k.indexOf("dom:") === 0;
    if (isIdentityKey && hostTotal > 1 && hostsTouchedBy(list) > HUB_HOST_THRESHOLD) return;  // shared identity, not a pivot
    // A destination indicator (domain / hash / url) shared across many DISTINCT sources is
    // shared infrastructure (a popular malicious referrer, CDN, common malware host) — merging
    // on it lumps unrelated attackers into one giant incident. Only source-based keys, or
    // destination keys touched by a handful of sources, are valid single-incident pivots.
    var srcCount = 0; var _ss = keySrc[k]; if (_ss) _ss.forEach(function (s) { if (s && s !== "?" && s !== "unknown") srcCount++; });
    if (!isSourceKey && srcCount > 6) return;
    var strong = k.indexOf("ip:") === 0 || k.indexOf("hash:") === 0 || k.indexOf("pguid:") === 0 || k.indexOf("logon:") === 0 || k.indexOf("sess:") === 0 || k.indexOf("gdtype:") === 0;
    var cap = strong ? Math.max(200, Math.floor(nodes.length * 0.9)) : Math.max(15, Math.floor(nodes.length * 0.15));
    if (list.length < 2 || list.length > cap) return;              // too rare or too common
    var withT = list.slice().sort(function (a, b) { return (nodes[a].t || 0) - (nodes[b].t || 0); });
    for (var a = 1; a < withT.length; a++) {
      var na = nodes[withT[a - 1]], nb = nodes[withT[a]];
      // Deterministic lineage keys (process GUID, logon ID, session ID) identify the SAME
      // process/session with certainty — so they link regardless of the time gap. This defeats
      // "low and slow" evasion: an attacker who idles 26h inside one session stays one incident.
      // Weaker keys (shared public IP / actor via NAT) keep the sliding-window guard to avoid
      // merging unrelated activity that merely shares an address.
      var lineage = k.indexOf("pguid:") === 0 || k.indexOf("logon:") === 0 || k.indexOf("sess:") === 0;
      if (lineage || na.t === null || nb.t === null || Math.abs(na.t - nb.t) <= windowMs) union(withT[a - 1], withT[a]);
    }
  });
  // gather components
  var groups = {};
  nodes.forEach(function (n) { var r = find(n.i); (groups[r] = groups[r] || []).push(n); });
  var chains = Object.keys(groups).map(function (r) {
    var g = groups[r].sort(function (a, b) { return (a.t || 0) - (b.t || 0); });
    var ips = {}, actors = {}, hashes = {}, domains = {}, stages = {}, risk = 0;
    g.forEach(function (n) {
      n.ioc.ips.forEach(function (x) { if (classifyIp(x) === "public") ips[x] = 1; });
      if (n.ev.actor && n.ev.actor !== "unknown" && n.ev.actor !== "-") actors[n.ev.actor] = 1;
      n.ioc.hashes.forEach(function (x) { hashes[x] = 1; });
      n.ioc.domains.forEach(function (x) { domains[x] = 1; });
      if (typeof classifyStage === "function") stages[classifyStage(n.ev)] = 1;
      if (typeof buildXdrScore === "function") risk = Math.max(risk, buildXdrScore(n.ev));
    });
    return {
      size: g.length, events: g.map(function (n) { return n.ev; }),
      ips: Object.keys(ips), actors: Object.keys(actors), hashes: Object.keys(hashes), domains: Object.keys(domains),
      stages: sortStagesCanonical(Object.keys(stages).filter(function (s) { return s !== "Other"; })),
      risk: risk,
      start: g[0].t ? new Date(g[0].t).toISOString() : null,
      end: g[g.length - 1].t ? new Date(g[g.length - 1].t).toISOString() : null,
      linkedBy: (Object.keys(ips).length === 1 ? "public IP " + Object.keys(ips)[0]
        : Object.keys(actors).length === 1 ? "actor " + Object.keys(actors)[0]
        : Object.keys(hashes).length === 1 ? "file hash " + Object.keys(hashes)[0].slice(0,12) + "\u2026"
        : Object.keys(domains).length === 1 ? "domain " + Object.keys(domains)[0]
        : Object.keys(ips)[0] ? "public IP " + Object.keys(ips)[0]
        : Object.keys(actors)[0] ? "actor " + Object.keys(actors)[0]
        : "shared indicator")
    };
  });
  // biggest / riskiest first; drop singletons with no IOCs from "chains" view
  return chains.filter(function (c) {
      var hasMal = c.events.some(function (e) { return severityOf(e) === "malicious"; });
      return c.size > 1 || c.ips.length || c.hashes.length || hasMal;   // keep standalone malicious events as incidents too
    }).sort(function (a, b) { return (b.risk + b.size * 10) - (a.risk + a.size * 10); });
}
var BENIGN_DOMAIN = /(^|\.)(google|gstatic|googleapis|microsoft|windows|office|live|apple|icloud|amazonaws|cloudfront|akamai|cloudflare|azure|fastly|mozilla|ubuntu|debian|github|gvt1|doubleclick)\.[a-z.]+$/i;
function buildLinkKeys(ev, ioc) {
  var keys = [];
  if (ev.actor && ev.actor !== "unknown" && ev.actor !== "-" && classifyIp(ev.actor) !== "public") keys.push("actor:" + canonActor(ev.actor));
  ioc.ips.forEach(function (ip) { if (classifyIp(ip) === "public") keys.push("ip:" + ip); });
  ioc.hashes.forEach(function (h) { keys.push("hash:" + h); });
  ioc.domains.forEach(function (d) { if (!BENIGN_DOMAIN.test(d) && !/\.(local|lan|internal|corp|arpa)$/i.test(d)) keys.push("dom:" + d); });
  // --- lineage: system-generated IDs are deterministic pivots (proving, not guessing) ---
  // A child's ParentProcessGuid equals its parent's ProcessGuid, so emitting both under one
  // "pguid:" namespace links parent→child deterministically via union-find.
  var f = flatOf(ev);
  var pg  = lookupKeys(f, ["processGuid","process_guid","processguid","procguid"]);
  var ppg = lookupKeys(f, ["parentProcessGuid","parent_process_guid","parentprocessguid","parentguid"]);
  var lg  = lookupKeys(f, ["logonId","logon_id","targetLogonId","target_logon_id","subjectLogonId","logonguid","logon_guid"]);
  var sid = lookupKeys(f, ["sessionId","session_id","sessionguid"]);
  if (pg)  keys.push("pguid:" + pg);
  if (ppg) keys.push("pguid:" + ppg);
  // A logon ID (LUID) is only unique WITHIN one machine, and well-known system LUIDs (0x3e7 SYSTEM,
  // 0x3e4/0x3e5 service accounts) are IDENTICAL on every Windows host. Namespacing by host and
  // dropping the well-known LUIDs stops unrelated machines merging into one giant incident.
  var host = lookupKeys(f, ["computer_name","computername","computer","host","hostname","dvc","dvchost","machinename"]) || "";
  var hostPfx = host ? (String(host).toLowerCase().trim() + "/") : "";
  var WELL_KNOWN_LUIDS = { "0x3e7":1,"0x3e4":1,"0x3e5":1,"0x3e6":1,"0x0":1,"0":1,"999":1,"998":1,"997":1,"996":1 };
  if (lg) { var cleanLg = String(lg).toLowerCase().trim(); if (!WELL_KNOWN_LUIDS[cleanLg]) keys.push("logon:" + hostPfx + cleanLg); }
  if (sid && String(sid) !== "0") keys.push("sess:" + (hostPfx + String(sid)));
  if (hostPfx && severityOf(ev) !== "info") keys.push("hsig:" + hostPfx + classifyStage(ev));
  if (ev.source === "GuardDuty" && ev.action) keys.push("gdtype:" + String(ev.action).toLowerCase());
  return keys;
}

/* ---------- aggregate all IOCs across a dataset (for the Investigate table) ---------- */
function aggregateIocs(events) {
  var bag = {}; // key "type|value" -> {type,value,count,first,last}
  events.forEach(function (ev) {
    var ioc = extractIocs(ev), t = new Date(ev.time).getTime();
    var push = function (type, value) {
      var k = type + "|" + value, b = bag[k] || (bag[k] = { type: type, value: value, count: 0, first: null, last: null });
      b.count++; if (!isNaN(t)) { if (b.first === null || t < b.first) b.first = t; if (b.last === null || t > b.last) b.last = t; }
    };
    ioc.ips.forEach(function (v) { push("ip", v); });
    ioc.domains.forEach(function (v) { push("domain", v); });
    ioc.urls.forEach(function (v) { push("url", v); });
    ioc.hashes.forEach(function (v) { push("hash", v); });
    ioc.emails.forEach(function (v) { push("email", v); });
  });
  return Object.keys(bag).map(function (k) { return bag[k]; }).sort(function (a, b) { return b.count - a.count; });
}

/*x*/if (false && typeof module !== "undefined") module.exports = { classifyIp, hashType, extractIocs, safeToEnrich, enrichmentLinks, correlateChains, aggregateIocs, isInternalHost };

/* ==== ANY-LOG PARSER ==== */
/* ============================================================================
   parseAnyLog(raw, source) -> [{time,actor,action,ip,source,urls,cmds,emails,
   hashes,domains,raw}]  Handles JSON + non-JSON text so DNS/VPN/SSH/HTTPS/
   syslog/firewall logs upload directly. Falls back to line parsing when the
   file is not a single JSON document.
   ========================================================================== */
function pcap_ip4(dv,o){ return dv.getUint8(o)+"."+dv.getUint8(o+1)+"."+dv.getUint8(o+2)+"."+dv.getUint8(o+3); }
function pcap_dns(dv,o,end){ try{ var p=o+12,name=[],g=0; while(p<end&&g++<64){ var len=dv.getUint8(p); if(len===0)break; if((len&0xc0)===0xc0)break; var x=""; for(var i=0;i<len&&p+1+i<end;i++) x+=String.fromCharCode(dv.getUint8(p+1+i)); name.push(x); p+=len+1; } return name.join("."); }catch(e){ return null; } }
function pcap_ascii(dv,o,end){ var x=""; for(var i=o;i<end&&i<o+900;i++){ var c=dv.getUint8(i); x+=(c>=9&&c<127)?String.fromCharCode(c):"."; } return x; }
function pcap_http(dv,o,end){ try{ var x=pcap_ascii(dv,o,end); var m=x.match(/^(GET|POST|PUT|HEAD|DELETE|OPTIONS)\s+(\S+)\s+HTTP/); if(!m)return null; var host=(x.match(/Host:\s*([^\r\n]+)/i)||[])[1]||""; var ua=(x.match(/User-Agent:\s*([^\r\n]+)/i)||[])[1]||""; return {method:m[1],path:m[2],host:host.trim(),ua:ua.trim()}; }catch(e){ return null; } }
function pcap_tcpHdr(dv,o){ return ((dv.getUint8(o+12)>>4)&0x0f)*4; }
function isRareTld(d){ return /\.(top|xyz|tk|gq|ml|cf|ga|work|click|country|kim|loan|men|zip|mov)$/i.test(String(d||"")); }
function looksDGA(d){ var labels=String(d||"").split("."); for(var i=0;i<labels.length-1;i++){ var l=labels[i].toLowerCase(); if(l.length>=10){ var digits=(l.match(/[0-9]/g)||[]).length, vowels=(l.match(/[aeiou]/g)||[]).length; if(digits>=2 || vowels/l.length<0.25) return true; } } return false; }
// Parse a classic libpcap capture (ArrayBuffer) into normalized events.
/* ================= EVTX parser (Windows Event Log .evtx, in the browser, zero deps) =================
   Why: Windows exports logs as .evtx — a binary format. Every other triage tool (Chainsaw, Hayabusa)
   needs an installed binary to read it. This lets an analyst drop the raw .evtx straight into CloudLog.
   Format (per libyal / python-evtx): 4 KB file header "ElfFile\0", then 64 KB chunks "ElfChnk\0", each
   holding event records (magic 0x2a2a0000) whose body is Binary XML: a token stream that references
   TEMPLATES (the XML structure) and fills them from a SUBSTITUTION ARRAY (the per-event values).
   Output: one flat JSON object per event (System fields + EventData/Data Name=... pairs). Fail-safe:
   a bad record is skipped, never fatal. */
function parseEvtx(buf) {
  var dv = new DataView(buf), u8 = new Uint8Array(buf);
  function magic(off, s){ for (var i=0;i<s.length;i++){ if (u8[off+i] !== s.charCodeAt(i)) return false; } return true; }
  if (buf.byteLength < 4096 + 512 || !magic(0, "ElfFile\0")) return { err: "Not an EVTX file (missing ElfFile header)." };
  function u16(o){ return dv.getUint16(o, true); } function u32(o){ return dv.getUint32(o, true); }
  function i8(o){ return dv.getInt8(o); } function i16(o){ return dv.getInt16(o, true); } function i32(o){ return dv.getInt32(o, true); }
  function u64n(o){ return u32(o+4) * 4294967296 + u32(o); }                       // Number (ok for FILETIME/ids)
  function i64n(o){ var hi = i32(o+4), lo = u32(o); return hi * 4294967296 + lo; }
  function utf16(o, nchars){ var s = ""; for (var i=0;i<nchars;i++){ var c = u16(o+2*i); if (c === 0) break; s += String.fromCharCode(c); } return s; }
  function ansi(o, n){ var s=""; for (var i=0;i<n;i++){ var c=u8[o+i]; if(!c) break; s+=String.fromCharCode(c);} return s; }
  function hex(o, n){ var s=""; for (var i=0;i<n;i++){ s += (u8[o+i]<256? (u8[o+i]<16?"0":"") + u8[o+i].toString(16) : ""); } return s; }
  function filetime(o){ var ft = u64n(o); if (!ft) return null; var ms = ft / 10000 - 11644473600000; var d = new Date(ms); return isNaN(d.getTime()) ? null : d.toISOString(); }
  function guid(o){ var h = function(a,b){ var s=""; for (var i=a;i<b;i++) s+=(u8[o+i]<16?"0":"")+u8[o+i].toString(16); return s; };
    return "{" + [ (u32(o)>>>0).toString(16).padStart(8,"0"), u16(o+4).toString(16).padStart(4,"0"), u16(o+6).toString(16).padStart(4,"0"), h(8,10), h(10,16) ].join("-") + "}"; }
  function sid(o, n){ if (n < 8) return hex(o,n); var rev = u8[o], cnt = u8[o+1]; var auth = 0; for (var i=2;i<8;i++) auth = auth*256 + u8[o+i]; var s = "S-"+rev+"-"+auth; for (var j=0;j<cnt && 8+4*j+4<=n;j++) s += "-" + u32(o+8+4*j); return s; }
  function systemtime(o){ var y=u16(o),m=u16(o+2),d=u16(o+6),H=u16(o+8),M=u16(o+10),S=u16(o+12),ms=u16(o+14); try{ return new Date(Date.UTC(y,m-1,d,H,M,S,ms)).toISOString(); }catch(e){ return null; } }

  // --- value decoding (substitution array entries and inline Value tokens) ---
  function decodeValue(type, o, size, ctx){
    switch (type) {
      case 0x00: return null;
      case 0x01: return utf16(o, size/2);
      case 0x02: return ansi(o, size);
      case 0x03: return i8(o);              case 0x04: return u8[o];
      case 0x05: return i16(o);             case 0x06: return u16(o);
      case 0x07: return i32(o);             case 0x08: return u32(o);
      case 0x09: return i64n(o);            case 0x0a: return u64n(o);
      case 0x0b: return dv.getFloat32(o,true); case 0x0c: return dv.getFloat64(o,true);
      case 0x0d: return u32(o) !== 0;
      case 0x0e: return hex(o, size);
      case 0x0f: return guid(o);
      case 0x10: return size === 8 ? u64n(o) : u32(o);
      case 0x11: return filetime(o);
      case 0x12: return systemtime(o);
      case 0x13: return sid(o, size);
      case 0x14: return "0x" + (u32(o)>>>0).toString(16);
      case 0x15: return "0x" + (u32(o+4)>>>0).toString(16).padStart(8,"0") + (u32(o)>>>0).toString(16).padStart(8,"0");
      case 0x21: { var sub = []; parseFragment(o, o+size, ctx, sub); return { __nodes: sub }; }      // nested BinXML
      case 0x81: { var arr=[], p=o, end=o+size; while (p < end){ var s2=""; while (p+1 < end){ var c=u16(p); p+=2; if(!c) break; s2+=String.fromCharCode(c);} arr.push(s2);} return arr.join(", "); }
      default:
        if (type & 0x80) return hex(o, size);                                   // other arrays: raw hex
        return hex(o, size);
    }
  }

  // --- chunk-scoped caches: name strings + template definitions are stored once per chunk ---
  function readName(ctx, off){                 // off = chunk-relative offset of a name string
    if (ctx.names[off] !== undefined) return ctx.names[off];
    var a = ctx.base + off; var len = u16(a+6); var s = utf16(a+8, len);
    ctx.names[off] = { str: s, size: 8 + len*2 + 2 }; return ctx.names[off];
  }
  function parseTemplateDef(ctx, off){         // returns {nodes, size} ; off chunk-relative to definition start
    if (ctx.templates[off]) return ctx.templates[off];
    var a = ctx.base + off; var dataLen = u32(a + 20); var start = a + 24, end = start + dataLen;
    var nodes = []; parseFragment(start, end, ctx, nodes, true);
    var def = { nodes: nodes, size: 24 + dataLen }; ctx.templates[off] = def; return def;
  }

  // --- BinXML token stream -> node tree ---
  // node: { n:name, a:{attr:value}, c:[children], t:text } ; placeholders during template parse: { sidx:index, opt:bool }
  // (named sidx, not sub: every JS string has a legacy .sub() method, so `str.sub !== undefined` is a trap)
  function parseFragment(pos, end, ctx, out, inTemplate){
    var stack = [ { c: out } ];
    function cur(){ return stack[stack.length-1]; }
    while (pos < end) {
      var tok = u8[pos], base = tok & 0x0f, more = (tok & 0x40) !== 0;
      if (tok === 0x00) { pos++; break; }                                       // EOF
      if (tok === 0x0f) { pos += 4; continue; }                                 // FragmentHeader
      if (base === 0x01) {                                                      // OpenStartElement
        var hasAttrs = more; var size = u32(pos+3); var nameOff = u32(pos+7); pos += 11;
        // byte-verified layout: [inline name string] comes BEFORE the attribute-list length
        var nm = readName(ctx, nameOff); if (nameOff === pos - ctx.base) pos += nm.size;   // inline name string
        if (hasAttrs) { pos += 4; }                                             // attribute list length
        var el = { n: nm.str, a: {}, c: [] };
        cur().c.push(el); stack.push(el);
        // attributes
        if (hasAttrs) { while (pos < end && (u8[pos] & 0x0f) === 0x06) {
          var aNameOff = u32(pos+1); pos += 5; var an = readName(ctx, aNameOff); if (aNameOff === pos - ctx.base) pos += an.size;
          var vt = u8[pos];
          if ((vt & 0x0f) === 0x05) { var t2 = u8[pos+1]; var l2 = (t2 === 0x01) ? u16(pos+2) : 0; el.a[an.str] = utf16(pos+4, l2); pos += 4 + l2*2; }
          else if ((vt & 0x0f) === 0x0d || (vt & 0x0f) === 0x0e) { el.a[an.str] = { sidx: u16(pos+1), opt: (vt&0x0f)===0x0e, type: u8[pos+3] }; pos += 4; }
          else if ((vt & 0x0f) === 0x08) { el.a[an.str] = String.fromCharCode(u16(pos+1)); pos += 3; }
          else if ((vt & 0x0f) === 0x09) { var eo=u32(pos+1); pos+=5; var en=readName(ctx,eo); if(eo===pos-ctx.base) pos+=en.size; el.a[an.str]="&"+en.str+";"; }
          else { pos++; }
        } }
        if (u8[pos] === 0x02) { pos++; continue; }                              // children follow
        if (u8[pos] === 0x03) { pos++; stack.pop(); continue; }                 // empty element
        continue;
      }
      if (tok === 0x04) { pos++; if (stack.length > 1) stack.pop(); continue; } // CloseElement
      if (base === 0x05) { var t = u8[pos+1]; if (t === 0x01) { var l = u16(pos+2); cur().c.push({ t: utf16(pos+4, l) }); pos += 4 + l*2; } else { pos += 2; } continue; }
      if (base === 0x0d || base === 0x0e) { cur().c.push({ sidx: u16(pos+1), opt: base === 0x0e, type: u8[pos+3] }); pos += 4; continue; }
      if (base === 0x07) { var cl = u16(pos+1); cur().c.push({ t: utf16(pos+3, cl) }); pos += 3 + cl*2; continue; }
      if (base === 0x08) { cur().c.push({ t: String.fromCharCode(u16(pos+1)) }); pos += 3; continue; }
      if (base === 0x09) { var eo2=u32(pos+1); pos+=5; var en2=readName(ctx,eo2); if(eo2===pos-ctx.base) pos+=en2.size; cur().c.push({ t:"&"+en2.str+";" }); continue; }
      if (tok === 0x0a) { pos += 5; continue; } if (tok === 0x0b) { var pl = u16(pos+1); pos += 3 + pl*2; continue; }
      if (tok === 0x0c) {                                                       // TemplateInstance
        var defOff = u32(pos+6); pos += 10;
        var def = parseTemplateDef(ctx, defOff);
        if (defOff === pos - ctx.base) pos += def.size;                        // definition was inline: skip past it
        // substitution array
        var count = u32(pos); pos += 4; var descs = []; for (var i=0;i<count;i++){ descs.push({ size: u16(pos), type: u8[pos+2] }); pos += 4; }
        var vals = []; for (var j=0;j<count;j++){ var d = descs[j]; vals.push(decodeValue(d.type, pos, d.size, ctx)); pos += d.size; }
        var inst = instantiate(def.nodes, vals);
        for (var k=0;k<inst.length;k++) cur().c.push(inst[k]);
        continue;
      }
      pos++;                                                                    // unknown token: skip a byte, stay alive
    }
    return pos;
  }
  function instantiate(nodes, vals){
    var out = [];
    for (var i=0;i<nodes.length;i++){
      var nd = nodes[i];
      if (nd.sidx !== undefined) { var v = vals[nd.sidx]; if (v === null || v === undefined) { if (!nd.opt) out.push({ t: "" }); continue; }
        if (v && v.__nodes) { for (var q=0;q<v.__nodes.length;q++) out.push(v.__nodes[q]); } else out.push({ t: String(v) }); continue; }
      if (nd.t !== undefined) { out.push(nd); continue; }
      var el = { n: nd.n, a: {}, c: instantiate(nd.c, vals) };
      for (var k in nd.a) { var av = nd.a[k]; if (av && typeof av === "object" && av.sidx !== undefined) { var sv = vals[av.sidx]; if (sv === null || sv === undefined) { if (!av.opt) el.a[k] = ""; } else el.a[k] = (sv && sv.__nodes) ? "" : String(sv); } else el.a[k] = av; }
      out.push(el);
    }
    return out;
  }
  // --- tree -> flat event object (what CloudLog's normalizer wants) ---
  function textOf(el){ var s=""; (el.c||[]).forEach(function(c){ if (c.t !== undefined) s += c.t; else if (c.n && !c.c.some(function(x){return x.n;})) s += textOf(c); }); return s; }
  function flatten(root){
    var ev = {}; var evEl = root.n === "Event" ? root : (root.c||[]).filter(function(x){return x.n==="Event";})[0] || root;
    (evEl.c||[]).forEach(function(sec){
      if (sec.n === "System") { (sec.c||[]).forEach(function(f){ if (!f.n) return;
          if (f.n === "Provider") { ev.Provider = f.a.Name || f.a.Guid || ""; }
          else if (f.n === "TimeCreated") { ev.TimeCreated = f.a.SystemTime || ""; }
          else if (f.n === "Execution") { ev.ProcessID = f.a.ProcessID; ev.ThreadID = f.a.ThreadID; }
          else if (f.n === "Security") { if (f.a.UserID) ev.SecurityUserID = f.a.UserID; }
          else if (f.n === "Correlation") { if (f.a.ActivityID) ev.ActivityID = f.a.ActivityID; }
          else { var tx = textOf(f); if (tx !== "") ev[f.n] = /^\d+$/.test(tx) ? +tx : tx; if (f.n==="EventID" && f.a.Qualifiers) ev.Qualifiers = f.a.Qualifiers; } }); }
      else if (sec.n === "EventData" || sec.n === "UserData") { (sec.c||[]).forEach(function(d){ if (!d.n) return;
          if (d.n === "Data") { var key = d.a.Name || ("Data"+Object.keys(ev).length); ev[key] = textOf(d); }
          else { (d.c||[]).forEach(function(x){ if (x.n) ev[x.n] = textOf(x); }); if (!(d.c||[]).some(function(x){return x.n;})) ev[d.n] = textOf(d); } }); }
    });
    return ev;
  }

  // --- walk chunks and records ---
  var events = [], skipped = 0, chunks = 0;
  for (var coff = 4096; coff + 512 <= buf.byteLength; coff += 65536) {
    if (!magic(coff, "ElfChnk\0")) continue;
    chunks++;
    var ctx = { base: coff, names: {}, templates: {} };
    var freeOff = u32(coff + 0x30); var limit = Math.min(coff + (freeOff || 65536), coff + 65536, buf.byteLength);
    var p = coff + 512;
    while (p + 24 < limit) {
      if (!(u8[p] === 0x2a && u8[p+1] === 0x2a && u8[p+2] === 0 && u8[p+3] === 0)) break;
      var rsize = u32(p+4); if (rsize < 28 || p + rsize > coff + 65536) break;
      try {
        var nodes = []; parseFragment(p + 24, p + rsize - 4, ctx, nodes, false);
        var root = nodes.filter(function(x){ return x.n; })[0];
        if (root) { var ev = flatten(root); ev.EventRecordID = ev.EventRecordID || u64n(p+8);
          if (!ev.TimeCreated) ev.TimeCreated = filetime(p+16); ev.timestamp = ev.TimeCreated; events.push(ev); }
        else skipped++;
      } catch (e) { skipped++; }
      p += rsize;
    }
  }
  if (!chunks) return { err: "EVTX file has no readable chunks." };
  return { events: events, skipped: skipped, chunks: chunks };
}

function parsePcap(ab){
  var dv=new DataView(ab); if(ab.byteLength<24) return {events:[],err:"file too small to be a pcap"};
  var magic=dv.getUint32(0,false), le, nano=false;
  if(magic===0xa1b2c3d4) le=false; else if(magic===0xd4c3b2a1) le=true;
  else if(magic===0xa1b23c4d){le=false;nano=true;} else if(magic===0x4d3cb2a1){le=true;nano=true;}
  else if(magic===0x0a0d0d0a) return {events:[],err:"This is a pcapng file — CloudLog currently reads classic .pcap. Re-save as pcap (Wireshark: File \u2192 Export Specified Packets \u2192 .pcap)."};
  else return {events:[],err:"Not a recognizable pcap file (bad magic number)."};
  var off=24, events=[], guard=0;
  while(off+16<=ab.byteLength && guard++<200000){
    var tsSec=dv.getUint32(off,le), tsFrac=dv.getUint32(off+4,le), inclLen=dv.getUint32(off+8,le); off+=16;
    if(inclLen<=0||off+inclLen>ab.byteLength) break;
    var ps=off;
    try{
      var ethType=dv.getUint16(ps+12,false), ipOff=ps+14;
      if(ethType===0x8100){ ipOff=ps+18; ethType=dv.getUint16(ps+16,false); }
      if(ethType===0x0800){
        var ihl=(dv.getUint8(ipOff)&0x0f)*4, proto=dv.getUint8(ipOff+9);
        var src=pcap_ip4(dv,ipOff+12), dst=pcap_ip4(dv,ipOff+16), l4=ipOff+ihl;
        var sport=null,dport=null,extra={},action;
        var pn=proto===6?"TCP":proto===17?"UDP":proto===1?"ICMP":("proto"+proto);
        if(proto===6||proto===17){ sport=dv.getUint16(l4,false); dport=dv.getUint16(l4+2,false); }
        if(proto===17&&(sport===53||dport===53)){ var q=pcap_dns(dv,l4+8,ps+inclLen); action="DNS query "+(q||"?"); extra.dns=q; }
        else if(proto===6&&(dport===80||sport===80)){ var h=pcap_http(dv,l4+pcap_tcpHdr(dv,l4),ps+inclLen); if(h){ action=h.method+" "+h.host+h.path; extra.host=h.host; extra.ua=h.ua; } else action=pn+" "+src+":"+sport+" \u2192 "+dst+":"+dport; }
        else action=pn+" "+src+":"+sport+" \u2192 "+dst+":"+dport;
        var secs=nano?(tsSec+tsFrac/1e9):(tsSec+tsFrac/1e6);
        events.push({time:new Date(secs*1000).toISOString(),actor:src,ip:dst,action:action,source:"PCAP",raw:Object.assign({src_ip:src,dst_ip:dst,src_port:sport,dst_port:dport,proto:pn,bytes:inclLen},extra)});
      }
    }catch(e){}
    off=ps+inclLen;
  }
  return {events:events};
}
function b64ToArrayBuffer(b64){ var bin=atob(b64), len=bin.length, bytes=new Uint8Array(len); for(var i=0;i<len;i++) bytes[i]=bin.charCodeAt(i); return bytes.buffer; }

function parseAnyLog(raw, source) {
  // 1) JSON document or JSON array -> existing normalize()
  try { var j = JSON.parse(raw); return normalize(j, source); } catch (e) {}
  // 2) NDJSON / JSONL
  var lines = raw.split(/\r?\n/).filter(function (l) { return l.trim(); });
  if (lines.length && lines[0].trim()[0] === "{") {
    var objs = [], allJson = true;
    for (var i = 0; i < lines.length; i++) { try { objs.push(JSON.parse(lines[i])); } catch (e) { allJson = false; break; } }
    if (allJson && objs.length) return normalize(objs, source);
  }
  // 3) CSV / TSV with a header row -> objects -> normalize()
  if (looksLikeDelimited(raw)) {
    var objs2 = parseDelimited(raw);
    if (objs2.length) return normalize(objs2, source);
  }
  // 4) line-oriented text formats
  return lines.map(function (l) { return parseLogLine(l, source); }).filter(Boolean);
}
function looksLikeDelimited(raw){
  var first = (raw.split(/\r?\n/)[0] || "");
  var delim = first.indexOf(",")>=0 ? "," : (first.indexOf("\t")>=0 ? "\t" : null);
  if (!delim) return false;
  var cells = first.split(delim);
  if (cells.length < 3) return false;
  var headerish = cells.filter(function(c){ return /^[a-z0-9_.\- ]+$/i.test(c.trim()) && c.trim().length>0; }).length;
  return headerish >= cells.length * 0.6;   // header row is mostly plain column names
}
function parseDelimited(raw){
  var text = raw.replace(/\r\n/g,"\n").replace(/\r/g,"\n");
  var delim = (text.split("\n")[0].indexOf("\t")>=0 && text.split("\n")[0].indexOf(",")<0) ? "\t" : ",";
  var rows=[], row=[], cur="", inq=false;
  for (var i=0;i<text.length;i++){ var c=text[i];
    if (inq){ if(c==='"'){ if(text[i+1]==='"'){cur+='"';i++;} else inq=false; } else cur+=c; }
    else { if(c==='"') inq=true; else if(c===delim){ row.push(cur); cur=""; } else if(c==="\n"){ row.push(cur); rows.push(row); row=[]; cur=""; } else cur+=c; }
  }
  if (cur!=="" || row.length){ row.push(cur); rows.push(row); }
  if (rows.length < 2) return [];
  var hdr = rows[0].map(function(h){ return h.trim(); });
  var out=[];
  for (var r=1;r<rows.length;r++){
    if (rows[r].length===1 && rows[r][0]==="") continue;
    var o={}, has=false;
    for (var c2=0;c2<hdr.length;c2++){ var v=rows[r][c2]; if (v!==undefined){ v=v.trim(); if(v!==""){ o[hdr[c2]]=v; has=true; } } }
    if (has) out.push(o);
  }
  return out;
}

function parseLogLine(line, source) {
  var ev;
  if (/^CEF:\d/.test(line)) ev = fromCef(line);
  else if (/^\S+ \S+ \S+ \[.+\] "/.test(line)) ev = fromClf(line);
  else if (/(^|\s)\w+=("[^"]*"|\S+)/.test(line) && line.split("=").length > 2 && !/:\s/.test(line.slice(0, 20))) ev = fromKv(line);
  else ev = fromSyslog(line);
  ev.source = source || detectTextSource(line, ev);
  return decorate(ev, line);
}

/* enrich the event with extracted indicators + guessed action semantics */
function decorate(ev, line) {
  ev.raw = ev.raw || { message: line };
  ev.urls = ev.urls || (line.match(/https?:\/\/[^\s"'<>)]+/gi) || []);
  ev.emails = ev.emails || (line.match(/\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi) || []).map(function (s) { return s.toLowerCase(); });
  ev.hashes = ev.hashes || (line.match(/\b[A-Fa-f0-9]{64}\b|\b[A-Fa-f0-9]{40}\b|\b[A-Fa-f0-9]{32}\b/g) || []);
  ev.cmds = ev.cmds || [];
  ev.domains = ev.domains || [];
  if (!ev.ip || ev.ip === "-") {
    var pm = line.match(/(?:\bfrom|rhost=|\bsrc=|client)\s*=?\s*((?:\d{1,3}\.){3}\d{1,3})/i);
    if (pm) ev.ip = pm[1];
    else { var m = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/); ev.ip = m ? m[0] : "-"; }
  }
  if (!ev.actor || /^(unknown|user|for|from|invalid|illegal|\-)$/i.test(ev.actor)) {
    // allow domain-qualified (CORP\user) and UPN (user@domain) names, not just the bare account
    var um = line.match(/\bfor (?:invalid user |illegal user )?([a-zA-Z0-9][a-zA-Z0-9_.\-@\\]{1,45}) from\b/i)
          || line.match(/\bsession (?:opened|closed) for user ([a-zA-Z0-9][a-zA-Z0-9_.\-@\\]{1,45})/i)
          || line.match(/\buser[= ]([a-zA-Z0-9][a-zA-Z0-9_.\-@\\]{1,45})\b/i)
          || line.match(/\bruser=([a-zA-Z0-9][a-zA-Z0-9_.\-@\\]{1,45})\b/);
    if (um && um[1] && !/^(unknown|from|for)$/i.test(um[1])) ev.actor = um[1];
  }
  if (!ev.actor) ev.actor = "unknown";
  if (!ev.action) ev.action = line.slice(0, 80);
  if (!ev.time) ev.time = deepFindDate(line) || "";
  return ev;
}

function detectTextSource(line, ev) {
  if (/sshd|ssh2|Failed password|Accepted password/i.test(line)) return "SSH";
  if (/openvpn|wireguard|anyconnect|vpn|tunnel established|peer connection/i.test(line)) return "VPN";
  if (/named\[|query:|dnsmasq|resolver|IN A |IN AAAA |NXDOMAIN/i.test(line)) return "DNS";
  if (/CEF:|deny|accept|firewall|%ASA-/i.test(line)) return "Firewall";
  if (/GET |POST |HTTP\/1|nginx|apache/i.test(line)) return "Web";
  return "Syslog";
}

/* ---- format parsers (compact) ---- */
function fromSyslog(line) {
  var o = { raw: { message: line } }, l = line, m;
  var pri = /^<(\d{1,3})>/.exec(l); if (pri) l = l.slice(pri[0].length);
  if ((m = /^(\w{3}\s+\d+\s\d\d:\d\d:\d\d)\s(\S+)\s([^:\[]+)(?:\[(\d+)\])?:?\s?(.*)$/.exec(l))) {
    o.time = isoFromBsd(m[1]); o.raw = { host: m[2], app: m[3], message: m[5] }; l = m[5]; o.app = m[3];
  } else if ((m = /^(\d{4}-\d\d-\d\dT[\d:.\-+Z]+)\s(\S+)\s(\S+?):?\s(.*)$/.exec(l))) {
    o.time = m[1]; o.raw = { host: m[2], app: m[3], message: m[4] }; l = m[4]; o.app = m[3];
  } else { o.raw = { message: l }; }
  // SSH / VPN / DNS semantics from the message body
  var um = /invalid user (\S+)/i.exec(l) || /user=(\S+)/i.exec(l) || /(?:for|user|by)\s+(\S+?)(?:\s+from|\s|$)/i.exec(l);
  if (um) o.actor = um[1];
  // source IP: prefer explicit from/rhost/src/client markers over a bare first IP
  var ipm = /(?:\bfrom|rhost=|\bsrc=|\bsrc\b|client)\s*=?\s*((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]{2,}:[0-9A-Fa-f:]*[0-9A-Fa-f])/i.exec(l);
  if (ipm) { var _sc = ipm[1].replace(/[.:]+$/, ""); var _scl = classifyIp(_sc); if (_scl !== "invalid" && _scl !== "n/a") o.ip = _sc; }
  var dm = /query:\s+(\S+)|resolving\s+'?([a-z0-9.-]+\.[a-z]{2,})/i.exec(l); if (dm) { o.domains = [(dm[1] || dm[2]).toLowerCase()]; }
  o.action = ((o.app ? o.app + ": " : "") + l).slice(0, 240);
  return o;
}
function fromClf(line) {
  var m = /^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/.exec(line);
  if (!m) return { raw: { message: line } };
  var req = (m[4] || "").split(" ");
  return { time: isoFromClf(m[3]), actor: m[2] === "-" ? "" : m[2], ip: m[1], action: (req[0] || "") + " " + (req[1] || ""),
    raw: { method: req[0], path: req[1], status: +m[5], ua: m[8] || "", ref: m[7] || "" } };
}
function fromCef(line) {
  var body = line.slice(4), parts = body.split("|");
  var o = { raw: { message: line, vendor: parts[1], product: parts[2], name: parts[5], severity: parts[6] } };
  var ext = parts.slice(7).join("|"), re = /(\w+)=((?:[^=]|=(?!\S+=))*?)(?=\s\w+=|$)/g, m, kv = {};
  while ((m = re.exec(ext))) kv[m[1]] = m[2].trim();
  o.ip = kv.src || kv.dvc || "-"; o.actor = kv.suser || kv.duser || ""; o.action = (parts[1] || "") + " " + (parts[5] || "");
  if (kv.rt && /^\d+$/.test(kv.rt)) o.time = new Date(+kv.rt).toISOString();
  o.raw.fields = kv; return o;
}
function fromKv(line) {
  var o = { raw: { message: line } }, re = /(\w[\w.]*)=("([^"]*)"|\S+)/g, m, kv = {};
  while ((m = re.exec(line))) kv[m[1]] = m[3] !== undefined ? m[3] : m[2];
  o.time = kv.ts || kv.time || kv.timestamp || ""; o.actor = kv.user || kv.actor || kv.username || "";
  o.ip = kv.ip || kv.src || kv.src_ip || kv.clientip || "-"; o.action = kv.action || kv.msg || kv.event || line.slice(0, 80);
  o.raw = kv; return o;
}
function isoFromBsd(s) { var M = { Jan:0,Feb:1,Mar:2,Apr:3,May:4,Jun:5,Jul:6,Aug:7,Sep:8,Oct:9,Nov:10,Dec:11 };
  var m = /^(\w{3})\s+(\d+)\s(\d\d):(\d\d):(\d\d)/.exec(s); if (!m || M[m[1]] === undefined) return "";
  var d = new Date(Date.UTC(new Date().getUTCFullYear(), M[m[1]], +m[2], +m[3], +m[4], +m[5])); return isNaN(d) ? "" : d.toISOString(); }
function isoFromClf(s) { var M = { Jan:0,Feb:1,Mar:2,Apr:3,May:4,Jun:5,Jul:6,Aug:7,Sep:8,Oct:9,Nov:10,Dec:11 };
  var m = /^(\d{2})\/(\w{3})\/(\d{4}):(\d\d):(\d\d):(\d\d)/.exec(s); if (!m) return "";
  var d = new Date(Date.UTC(+m[3], M[m[2]], +m[1], +m[4], +m[5], +m[6])); return isNaN(d) ? "" : d.toISOString(); }

/*x*/if (false && typeof module !== "undefined") module.exports = { parseAnyLog: null, parseLogLine, fromSyslog, fromClf, fromCef, fromKv };

/* ==== INVESTIGATE UI ==== */
/* ============================================================================
   INVESTIGATE UI  — IOC table, auto attack-chain correlation, enrichment.
   Live enrichment goes through the local proxy if it is running; otherwise it
   falls back to one-click deep links (no keys, nothing sent by the tool).
   ========================================================================== */
var PROXY = { url: "http://localhost:8787", ok: false, services: [] };

function checkProxy() {
  var ctrl = new AbortController(); var t = setTimeout(function () { ctrl.abort(); }, 1200);
  fetch(PROXY.url + "/health", { signal: ctrl.signal })
    .then(function (r) { return r.json(); })
    .then(function (j) { PROXY.ok = !!j.ok; PROXY.services = j.services || []; paintProxyStatus(); })
    .catch(function () { PROXY.ok = false; paintProxyStatus(); })
    .finally(function () { clearTimeout(t); });
}
function paintProxyStatus() {
  var el = document.getElementById("proxyStatus"); if (!el) return;
  if (PROXY.ok) el.innerHTML = '<span style="color:#166534;">● Local threat-proxy connected</span> — live enrichment via: <b>' + (PROXY.services.join(", ") || "no keys set") + '</b>';
  else el.innerHTML = '<span style="color:#8a8fa3;">○ No local proxy</span> — <b>in-browser mode</b>: Geo/ASN works with no key; add keys above for the rest (VirusTotal/AbuseIPDB/OTX/Shodan/GreyNoise are usually CORS-blocked in-browser, so run <code>node threat-proxy.js</code> for those). Deep links always available.';
}

function iocIcon(type) { return { ip: "🌐", domain: "🔗", url: "🌍", hash: "#️⃣", email: "✉" }[type] || "•"; }

// ---- Decision support: turn a correlated incident into ONE actionable card ----
function computeBaselines(list){
  var per={}; // actor -> {hours:{}, ips:{}, count}
  list.forEach(function(e){
    var a=e.actor; if(!a||a==="unknown"||a==="-") return;
    var o=per[a]||(per[a]={hours:{},ips:{},count:0}); o.count++;
    var t=new Date(e.time); if(!isNaN(t)){ var h=t.getUTCHours(); o.hours[h]=(o.hours[h]||0)+1; }
    (extractIocs(e).ips).forEach(function(ip){ o.ips[ip]=(o.ips[ip]||0)+1; });
    if(e.ip) o.ips[e.ip]=(o.ips[e.ip]||0)+1;
  });
  return per;
}
function baselineReport(list){
  var per=computeBaselines(list), out=[];
  Object.keys(per).forEach(function(a){
    var o=per[a]; if(o.count<5) return;                 // need enough events to be meaningful
    var hrs=Object.keys(o.hours).map(Number).sort(function(x,y){return o.hours[y]-o.hours[x];});
    var ips=Object.keys(o.ips).sort(function(x,y){return o.ips[y]-o.ips[x];});
    var topHours=hrs.slice(0,3), commonIps=ips.slice(0,3);
    // deviations: hours/ips seen only rarely (<10% of activity)
    var devs=[];
    hrs.forEach(function(h){ if(o.hours[h]/o.count < 0.06 && topHours.indexOf(h)<0) devs.push("activity at "+String(h).padStart(2,"0")+":00 UTC (unusual for this user)"); });
    ips.forEach(function(ip){ if(o.ips[ip]/o.count < 0.06 && commonIps.indexOf(ip)<0) devs.push("new/rare source IP "+ip); });
    out.push({ actor:a, count:o.count, topHours:topHours, commonIps:commonIps, deviations:devs.slice(0,4) });
  });
  return out.sort(function(a,b){ return b.deviations.length - a.deviations.length; });
}

/* Time-windowed sequence detection. recognizeScenario tests co-occurrence within a correlated chain;
   this verifies the ORDER and the WINDOW — the difference between "these events share an IP" and
   "failed logins, THEN a success, THEN code execution, all inside 10 minutes" (a confirmed account
   takeover, not a coincidence). Operates on the chain's already-grouped, time-sorted events. */














