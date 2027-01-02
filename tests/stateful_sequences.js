/* Stateful sequence engine test — self-contained, CI-safe. Usage: node tests/stateful_sequences.js [index.html]
 * Verifies: ordered sequences fire; out-of-order, expired-window and cross-actor cases stay silent;
 * benign admin/ops patterns stay silent; the dual-track (account + IP) follows a spray that pivots off its IP. */
const fs=require('fs');
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.localStorage={getItem:()=>null,setItem(){}};global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const path=process.argv[2]||'index.html';
const src=fs.readFileSync(path,'utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={parseAnyLog,runStatefulDetections};")();
const T=globalThis.__;
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
const P=a=>T.runStatefulDetections(T.parseAnyLog(JSON.stringify(a),"auto"));
const has=(d,id)=>d.some(x=>x.rule.id===id);
ck("fires-ordered-ATO", has(P([{timestamp:"2026-05-01T10:00:00Z",event_type:"Failed Login",event_code:4625,user:"jdoe"},{timestamp:"2026-05-01T10:00:30Z",event_type:"Logon Success",event_code:4624,user:"jdoe"},{timestamp:"2026-05-01T10:01:00Z",command_line:"powershell -enc",event_code:4688,user:"jdoe"}]),"SEQ-ATO"));
ck("out-of-order-silent", !has(P([{timestamp:"2026-05-01T10:00:00Z",command_line:"powershell",event_code:4688,user:"svc"},{timestamp:"2026-05-01T10:05:00Z",event_type:"Failed Login",event_code:4625,user:"svc"}]),"SEQ-ATO"));
ck("expiry-blocks", !has(P([{timestamp:"2026-05-01T10:00:00Z",event_type:"Failed Login",event_code:4625,user:"bob"},{timestamp:"2026-05-01T10:00:30Z",event_type:"Logon Success",event_code:4624,user:"bob"},{timestamp:"2026-05-01T10:45:00Z",command_line:"powershell",event_code:4688,user:"bob"}]),"SEQ-ATO"));
ck("no-cross-actor-contamination", !has(P([{timestamp:"2026-05-01T10:00:00Z",event_type:"Failed Login",event_code:4625,user:"alice"},{timestamp:"2026-05-01T10:00:10Z",event_type:"Logon Success",event_code:4624,user:"eve"},{timestamp:"2026-05-01T10:00:20Z",command_line:"powershell",user:"alice"}]),"SEQ-ATO"));
ck("benign-slow-admin-silent", !has(P([{timestamp:"2026-05-01T09:00:00Z",event_type:"Failed Login",event_code:4625,user:"admin"},{timestamp:"2026-05-01T09:00:30Z",event_type:"Logon Success",event_code:4624,user:"admin"},{timestamp:"2026-05-01T14:00:00Z",command_line:"powershell Get-Service",user:"admin"}]),"SEQ-ATO"));
ck("benign-ops-no-HOK", !has(P([{timestamp:"2026-05-01T09:00:00Z",command_line:"powershell Get-Process",user:"ops"},{timestamp:"2026-05-01T10:00:00Z",command_line:"powershell Restart-Service",user:"ops"},{timestamp:"2026-05-01T11:00:00Z",event_type:"RDP Login",command_line:"mstsc",user:"ops"}]),"SEQ-HOK"));
ck("dual-track-spray-pivots-off-ip", has(P([{timestamp:"2026-05-01T10:00:00Z",event_type:"Failed Login",event_code:4625,source_ip:"203.0.113.9"},{timestamp:"2026-05-01T10:00:20Z",event_type:"Failed Login",event_code:4625,source_ip:"203.0.113.9"},{timestamp:"2026-05-01T10:01:00Z",event_type:"Logon Success",event_code:4624,source_ip:"203.0.113.9",user:"jdoe"},{timestamp:"2026-05-01T10:02:00Z",command_line:"powershell -enc",event_code:4688,user:"jdoe"}]),"SEQ-ATO"));
ck("antiforensic-discovery-then-logclear", has(P([{timestamp:"2026-05-01T10:00:00Z",command_line:"whoami /all",user:"x"},{timestamp:"2026-05-01T10:07:00Z",command_line:"wevtutil cl Security",event_code:1102,user:"x"}]),"SEQ-ANTIFORENSIC"));
ck("priv-then-disable-security", has(P([{timestamp:"2026-05-01T10:00:00Z",command_line:"net localgroup administrators eve /add",user:"eve"},{timestamp:"2026-05-01T10:05:00Z",command_line:"Set-MpPreference -DisableRealtimeMonitoring $true",user:"eve"}]),"SEQ-PRIVDISABLE"));
ck("creddump-then-exfil", has(P([{timestamp:"2026-05-01T10:00:00Z",command_line:"mimikatz sekurlsa::logonpasswords",user:"a"},{timestamp:"2026-05-01T11:00:00Z",action:"large transfer 900MB upload to mega.nz",user:"a"}]),"SEQ-CREDEXFIL"));
console.log("STATEFUL SEQUENCES: PASS "+pass+" / FAIL "+fail);
process.exit(fail?1:0);
