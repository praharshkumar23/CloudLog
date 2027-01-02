/* C2 beaconing analysis test — self-contained, CI-safe. Usage: node tests/beacon_detection.js [index.html] */
const fs=require('fs');
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.localStorage={getItem:()=>null,setItem(){}};global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const path=process.argv[2]||'index.html';
const src=fs.readFileSync(path,'utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={parseAnyLog,MITRE_RULES,parsePcap,b64ToArrayBuffer,PCAP_SAMPLE_B64};")();
const T=globalThis.__;
const rule=T.MITRE_RULES.find(r=>r.id==="T1071.001-B");
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
// synthetic Sysmon EID3 series generator
function series(dst,port,n,intervalSec,jitterFrac,bytes,host){ const out=[]; let t=Date.parse("2026-05-01T09:00:00Z");
  for(let i=0;i<n;i++){ out.push({timestamp:new Date(t).toISOString(),event_id:3,event_type:"Sysmon Network Connection",Image:"C:\\\\Users\\\\p\\\\svc.exe",SourceIp:"10.0.0.5",DestinationIp:dst,DestinationPort:port,DestinationHostname:host||"",bytes:bytes?bytes+Math.round((Math.random()-0.5)*bytes*0.04):undefined});
    const j=1+(Math.random()*2-1)*jitterFrac; t+=intervalSec*1000*j; } return out; }
const run=evs=>rule.group(T.parseAnyLog(JSON.stringify(evs),"auto"));
// 1) classic jittered beacon: 60s ±20% jitter, 60 check-ins (~1h), consistent 1.2KB payload, port 443
const b1=run(series("203.0.113.50",443,60,60,0.2,1200));
ck("jittered-60s-beacon-detected", b1.length===1 && /periodicity/.test(b1[0].note), b1.length?b1[0].note:"no finding");
// 2) slow beacon: every 5 min, 30 check-ins (2.5h), low jitter, odd port
const b2=run(series("203.0.113.51",8443,30,300,0.1,900));
ck("slow-5min-beacon-detected", b2.length===1, b2.length+" findings");
// 3) FP: bursty browsing — random 0-3s gaps, many connections, varying sizes -> silent
const burst=[]; let t=Date.parse("2026-05-01T09:00:00Z"); for(let i=0;i<40;i++){ burst.push({timestamp:new Date(t).toISOString(),event_id:3,SourceIp:"10.0.0.5",DestinationIp:"203.0.113.60",DestinationPort:443,bytes:200+Math.round(Math.random()*9000)}); t+=Math.round(Math.random()*3000); }
ck("bursty-browsing-silent", run(burst).length===0, run(burst).length+" findings");
// 4) FP: legit 60s keepalive to a known SaaS/updater domain -> excluded
const b4=run(series("13.107.42.14",443,60,60,0.05,800,"teams.microsoft.com"));
ck("legit-60s-keepalive-benign-domain-silent", b4.length===0, b4.length+" findings");
// 5) FP: too few connections -> silent
ck("short-series-silent", run(series("203.0.113.52",443,5,60,0.1,1000)).length===0);
// 6) FP: random long gaps (human-paced) to one IP -> silent
const human=[]; t=Date.parse("2026-05-01T09:00:00Z"); for(let i=0;i<20;i++){ human.push({timestamp:new Date(t).toISOString(),event_id:3,SourceIp:"10.0.0.5",DestinationIp:"203.0.113.70",DestinationPort:443}); t+=(60+Math.random()*1800)*1000; }
ck("human-paced-irregular-silent", run(human).length===0, run(human).length+" findings");
// 7) explainability: the note names the metrics an analyst needs
ck("note-has-metrics", b1.length && /median interval/.test(b1[0].note) && /jitter/.test(b1[0].note) && /connections over/.test(b1[0].note));
// 8) built-in PCAP sample (steady gate.php polling) still detected
const pc=T.parsePcap(T.b64ToArrayBuffer(T.PCAP_SAMPLE_B64)).events;
const bp=rule.group(pc);
console.log("  (info) PCAP sample beacon findings:", bp.length, bp.length?("— "+bp[0].note.slice(0,110)):"");
console.log("BEACONING: PASS "+pass+" / FAIL "+fail);
if(b1.length) console.log("  example finding:", b1[0].note);
process.exit(fail?1:0);
