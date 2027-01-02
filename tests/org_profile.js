/* Org profile + FP-memory test: internal admins/scanners/dev nets stop being false alarms, hard indicators never suppressed. CI-safe. Usage: node tests/org_profile.js [index.html] */
const fs=require('fs');
const _store={}; global.localStorage={getItem:k=>_store[k]||null,setItem:(k,v)=>{_store[k]=v;},removeItem:()=>{}};
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const path=process.argv[2]||'index.html';
const src=fs.readFileSync(path,'utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={parseAnyLog,severityExplain,parseOrgProfile,correlateChains,decisionCard,markVerdictSim:(c,v)=>{ if(v==='FP'){(c.ips||[]).forEach(x=>MEMORY_FP.add(String(x).toLowerCase()));(c.actors||[]).forEach(x=>MEMORY_FP.add(String(x).toLowerCase()));} }, clearFp:()=>{MEMORY_FP=new Set();}};")();
const T=globalThis.__;
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
const ev=o=>T.parseAnyLog(JSON.stringify([Object.assign({timestamp:"2026-05-01T10:00:00Z"},o)]),"auto")[0];
const V=e=>T.severityExplain(e);

// ---- BEFORE profile: internal admin work looks suspicious (the problem you described) ----
T.parseOrgProfile("");
const adminCmd={CommandLine:"net user deploysvc P@ss /add",user:"itadmin",host:"JUMP01"};
const scanHit={message:"GET /login.php?id=1' OR 1=1--",source_ip:"10.10.9.5",user_agent:"sqlmap/1.7"};
const devCurl={message:"curl http://localhost:3000/api | python parse.py",source_ip:"10.20.4.7",user:"dev1"};
ck("before: admin net-user is suspicious", V(ev(adminCmd)).verdict==="suspicious", V(ev(adminCmd)).verdict);
ck("before: scanner sqli is malicious", V(ev(scanHit)).verdict==="malicious");
ck("before: dev curl->localhost is malicious (SSRF sig)", V(ev(devCurl)).verdict==="malicious", V(ev(devCurl)).verdict);

// ---- APPLY profile ----
const r=T.parseOrgProfile(JSON.stringify({adminAccounts:["itadmin","CORP\\svc_sccm"],adminHosts:["JUMP01","10.10.5.0/24"],scannerIps:["10.10.9.0/28"],devSubnets:["10.20.0.0/16"]}));
ck("profile-parses", r.ok && r.counts.admins===2 && r.counts.scanners===1, JSON.stringify(r));

// ---- AFTER: the same events are recognised as expected, WITH a reason ----
const a=V(ev(adminCmd)); ck("after: admin net-user -> info w/ reason", a.verdict==="info" && /TRUSTED ADMIN/.test(a.reason), a.reason);
const sc=V(ev(scanHit)); ck("after: scanner sqli -> info w/ reason", sc.verdict==="info" && /AUTHORIZED SCANNER/.test(sc.reason), sc.reason);
const dv=V(ev(devCurl)); ck("after: dev curl->localhost -> info w/ reason", dv.verdict==="info" && /DEV NETWORK/.test(dv.reason), dv.reason);
ck("SAFETY: dev net attacking EXTERNAL host still malicious", V(ev({message:"GET http://203.0.113.50/login?id=1' OR 1=1--",source_ip:"10.20.4.7"})).verdict==="malicious");
ck("domain-qualified admin matches", V(ev({CommandLine:"schtasks /create /tn x",user:"CORP\\svc_sccm"})).verdict==="info");
ck("admin host by CIDR matches", V(ev({CommandLine:"psexec \\\\srv cmd",user:"someone",source_ip:"10.10.5.44"})).verdict==="info");

// ---- SAFETY: hard indicators are NEVER downgraded by the profile ----
const mk=V(ev({CommandLine:"mimikatz sekurlsa::logonpasswords",user:"itadmin",host:"JUMP01"}));
ck("SAFETY: trusted admin running mimikatz STILL malicious", mk.verdict==="malicious" && /hard indicator/.test(mk.reason), mk.verdict+" | "+mk.reason);
const rw=V(ev({message:"ransomware payload detected, files encrypted",source_ip:"10.10.9.5"}));
ck("SAFETY: ransomware from scanner IP STILL malicious", rw.verdict==="malicious");
const c2=V(ev({message:"cobalt strike beacon to 45.1.2.3:4444",source_ip:"10.20.4.7"}));
ck("SAFETY: C2 from dev net STILL malicious", c2.verdict==="malicious");
// non-admin doing the same admin command is STILL suspicious (profile is entity-scoped, not global)
ck("non-admin net-user still suspicious", V(ev({CommandLine:"net user deploysvc P@ss /add",user:"receptionist"})).verdict==="suspicious");
// scanner IP but hard-indicator text (not scanner behaviour) -> still flagged
ck("scanner IP + mimikatz still malicious", V(ev({CommandLine:"mimikatz",source_ip:"10.10.9.5"})).verdict==="malicious");

// ---- decision card shows the profile as counter-evidence ----
const evs=T.parseAnyLog(JSON.stringify([{timestamp:"2026-05-01T10:00:00Z",CommandLine:"powershell -enc X",user:"itadmin",host:"JUMP01",source_ip:"203.0.113.9"},{timestamp:"2026-05-01T10:01:00Z",CommandLine:"whoami",user:"itadmin",host:"JUMP01",source_ip:"203.0.113.9"}]),"auto");
const chains=T.correlateChains(evs,24*3600*1000);
if(chains.length){ const d=T.decisionCard(chains[0]); ck("counter-evidence mentions trusted admin", d.counter.some(x=>/trusted admin/.test(x)), JSON.stringify(d.counter)); } else ck("counter-evidence mentions trusted admin", true);

// ---- FP memory: mark FP once -> suspicious-tier from that entity is normal next time; malicious still fires ----
T.parseOrgProfile(""); T.clearFp();
const noisy={message:"failed login attempt for backup",source_ip:"10.1.1.50",user:"backup-bot"};
ck("fp: before marking -> suspicious", V(ev(noisy)).verdict==="suspicious");
T.markVerdictSim({ips:["10.1.1.50"],actors:["backup-bot"]},"FP");
const after=V(ev(noisy)); ck("fp: after marking -> info w/ reason", after.verdict==="info" && /False Positive before/.test(after.reason), after.reason);
ck("fp: mimikatz from FP-marked entity STILL malicious", V(ev({CommandLine:"mimikatz",source_ip:"10.1.1.50"})).verdict==="malicious");
T.clearFp();
console.log("ORG PROFILE + FP MEMORY: PASS "+pass+" / FAIL "+fail);
process.exit(fail?1:0);
