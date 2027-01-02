/* ATT&CK coverage-matrix test — CI-safe (dataset-dependent checks skip if absent). Usage: node tests/attack_coverage.js [index.html] */
const fs=require('fs');
function mkEl(id){var el={id,_h:"",_t:"",style:{},classList:{add(){},remove(){},contains:()=>false},get innerHTML(){return this._h;},set innerHTML(v){this._h=String(v);},get textContent(){return this._t;},set textContent(v){this._t=String(v);},querySelector:()=>mkEl("q"),querySelectorAll:()=>({forEach(){},length:0}),appendChild(){},addEventListener(){},getContext(){return{};},closest:()=>null};return el;}
var _e={};global.document={getElementById(id){_e[id]=_e[id]||mkEl(id);return _e[id];},querySelector:()=>mkEl("q"),querySelectorAll:()=>({forEach(){},length:0}),createElement:()=>mkEl("n"),createElementNS:()=>mkEl("ns"),addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.localStorage={getItem:()=>null,setItem(){}};global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const path=process.argv[2]||'index.html';
const src=fs.readFileSync(path,'utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={parseAnyLog,runDetections,renderDetections,coverageMatrix,tacticOf};")();
const T=globalThis.__;
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
ck("tactic-map-brute", T.tacticOf("T1110.003")==="Credential Access");
ck("tactic-map-webshell", T.tacticOf("T1505.003")==="Persistence");
ck("tactic-map-sqli-variant", T.tacticOf("T1190-SQLI")==="Initial Access");
ck("tactic-map-meta-null", T.tacticOf("TI-MAL")===null && T.tacticOf("BEH-VOL")===null);
const DS="/mnt/user-data/uploads/praharsh_siem_logs_3000.json"; if(!fs.existsSync(DS)){ console.log("ATTACK COVERAGE: PASS "+pass+" / FAIL "+fail+"  (static map checks only — no labeled dataset for fired-coverage)"); process.exit(fail?1:0); }
const siem=T.parseAnyLog(fs.readFileSync(DS,"utf8"),"auto");
const dets=T.runDetections(siem);
const m=T.coverageMatrix(dets);
ck("13-tactics-listed", m.rows.length===13);
ck("most-tactics-have-rules", m.coveredTactics>=11, m.coveredTactics+"/13 covered");
ck("cred-access-includes-T1003-T1110", m.rows.find(r=>r.tactic==="Credential Access").techniques.includes("T1003") && m.rows.find(r=>r.tactic==="Credential Access").techniques.includes("T1110"));
ck("fired-on-siem", m.firedTechniques>=8, m.firedTechniques+" fired");
const credFired=m.rows.find(r=>r.tactic==="Credential Access").fired;
ck("cred-access-fired-on-ransomware-log", credFired.includes("T1003"), JSON.stringify(credFired));
T.renderDetections(dets);
const h=_e["detectionsList"]._h;
ck("coverage-renders-in-tab", /ATT&amp;CK coverage/.test(h) && /cov-fired/.test(h));
console.log("COVERAGE MATRIX: PASS "+pass+" / FAIL "+fail+"  (tactics covered: "+m.coveredTactics+"/13, techniques: "+m.totalTechniques+", fired here: "+m.firedTechniques+")");
console.log("  blind spots:", m.rows.filter(r=>!r.covered).map(r=>r.tactic).join(", ")||"none");
process.exit(fail?1:0);
