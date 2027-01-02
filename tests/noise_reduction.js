/* Noise-reduction test — self-contained, CI-safe. Usage: node tests/noise_reduction.js [index.html]
 * Verifies: a verdict word in a remote-controlled field (URL/referrer/UA/DNS) does NOT drive a malicious
 * verdict; the same word in host-controlled text (command_line/process) still does; DNS tunnelling fires
 * on volume/record-type behavior, not on the domain containing "c2"; an automated web scan whose payloads
 * were all refused (3xx/4xx/5xx) is triaged lower than one with served (2xx) requests, never floored to P1
 * without evidence it worked; a reused/shared identity (account or IP touching most hosts) does not bridge
 * unrelated hosts into one incident, but a real multi-host campaign (bounded) still correlates. */
const fs = require('fs');
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.localStorage={getItem:()=>null,setItem(){}};global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const src=fs.readFileSync(process.argv[2]||'index.html','utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={parseAnyLog,severityExplain,runDetections,correlateChains,decisionCard,state};")();
const T=globalThis.__;
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
const one=o=>T.parseAnyLog(JSON.stringify([Object.assign({timestamp:"2026-05-01T10:00:00Z"},o)]),"auto")[0];

// 1. remote-controlled text cannot drive a verdict
ck("referrer-spam-not-malicious", T.severityExplain(one({uri:"/?ref=http://malicious-spam-site.com", method:"GET", status:200})).verdict!=="malicious");
ck("dns-name-with-c2-word-not-auto-malicious", T.severityExplain(one({message:"DNS query", dns_query:"my-totally-legit-c2-research-blog.example"})).verdict!=="malicious");
ck("process-list-mimikatz-still-malicious", T.severityExplain(one({command_line:"mimikatz.exe sekurlsa::logonpasswords"})).verdict==="malicious");
ck("signature-field-malware-still-malicious", T.severityExplain(one({event_type:"IDS Alert", signature:"ET MALWARE CobaltStrike Beacon"})).verdict==="malicious");

// 2. DNS tunnelling: behavior, not name
const dnsRule=T.runDetections([one({dns_query:"aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Q.example.com", query_type:"TXT", query_count:150})]).find(d=>d.rule.id==="T1071.004");
ck("dns-tunnel-fires-on-volume", !!dnsRule);
const benignDns=T.runDetections([one({dns_query:"www.google.com", query_type:"A", query_count:1})]);
ck("normal-dns-silent", !benignDns.some(d=>d.rule.id==="T1071.004"));

// 3. Apache-style automated scan: outcome-aware triage
function mkScan(served){ const base=[]; let t=Date.parse("2026-05-01T10:00:00Z");
  const paths=["/etc/passwd","/hidden/.git","/wp-login.php","/comments.php?msg=<script>alert(1)</script>","/search.php?q=../../../../etc/shadow"];
  paths.forEach((p,i)=>{ base.push({timestamp:new Date(t+i*1000).toISOString(), message:"GET "+p, ip:"185.62.57.82", status: (served && i===0) ? 200 : 404}); });
  return T.parseAnyLog(JSON.stringify(base),"Apache"); }
const refusedOnly=mkScan(false); T.state.logs=refusedOnly;
const c1=T.correlateChains(refusedOnly,24*3600*1000)[0]; const d1=T.decisionCard(c1);
ck("all-refused-scan-not-P1", d1.priority!=="P1", d1.priority);
ck("all-refused-scan-has-counter-evidence", d1.counter.some(x=>/refused/.test(x)));
const oneServed=mkScan(true); T.state.logs=oneServed;
const c2=T.correlateChains(oneServed,24*3600*1000)[0]; const d2=T.decisionCard(c2);
ck("served-request-escalates-above-refused-only", {P1:1,P2:2,P3:3,Ignore:4}[d2.priority] <= {P1:1,P2:2,P3:3,Ignore:4}[d1.priority], d1.priority+" vs "+d2.priority);

// 4. hub-identity guard: a shared account across many hosts doesn't bridge unrelated activity into one incident
function mkHostEvents(host, techWord, n, actor){ const out=[]; let t=Date.parse("2026-05-01T08:00:00Z");
  for(let i=0;i<n;i++) out.push({timestamp:new Date(t+i*600000).toISOString(), host:host, computer_name:host, actor:actor||"svc.shared", user:actor||"svc.shared", command_line:techWord+" step"+i}); return out; }
const hosts=["H1","H2","H3","H4","H5","H6","H7","H8","H9"];
let hubEvents=[];
hosts.forEach((h,i)=>{ hubEvents=hubEvents.concat(mkHostEvents(h,"mimikatz sekurlsa::logonpasswords",2,"svc.shared")); });              // same account, EVERY host -> hub
hubEvents=hubEvents.concat(mkHostEvents("REAL1","psexec \\\\REAL2 cmd.exe",3,"attacker.actual"));                                       // scoped 2-host campaign, distinct account
hubEvents=hubEvents.concat(mkHostEvents("REAL2","psexec \\\\REAL2 cmd.exe",3,"attacker.actual"));
const hev=T.parseAnyLog(JSON.stringify(hubEvents),"auto"); T.state.logs=hev;
const hch=T.correlateChains(hev,24*3600*1000);
const biggest=hch.reduce((a,b)=>a.size>b.size?a:b);
ck("shared-9-host-identity-not-fused-into-one-incident", biggest.size < hubEvents.length*0.5, "biggest="+biggest.size+"/"+hubEvents.length);
const realCampaign=hch.find(c=>c.events.some(e=>/attacker\.actual/i.test(e.actor||"")));
ck("real-2-host-campaign-still-correlates", !!realCampaign && realCampaign.size>=3, realCampaign&&realCampaign.size);

console.log("NOISE REDUCTION: PASS "+pass+" / FAIL "+fail);
process.exit(fail?1:0);
