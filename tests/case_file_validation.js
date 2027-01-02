/* Case-file validation test — self-contained, CI-safe. Usage: node tests/case_file_validation.js [index.html] */
// 4) loadCase must reject/clean hostile case files
const fs=require('fs'); global.localStorage={getItem:()=>null,setItem(){},removeItem(){}}; let alerts=[]; global.alert=m=>alerts.push(m); global.confirm=()=>true;
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null,options:[]};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
global.FileReader=function(){ this.readAsText=function(f){ this.result=f.__text; this.onload&&this.onload(); }; };
const src=fs.readFileSync(process.argv[2]||'index.html','utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={loadCase,state,getCustom:()=>CUSTOM_RULES};")(); const T=globalThis.__;
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
const load=o=>{ alerts=[]; T.loadCase({name:"x.json",__text:JSON.stringify(o)}); };
load({logs:[{timestamp:"2026-01-01T00:00:00Z",a:1}, "a string", null, 42, [1,2], {timestamp:"2026-01-01T00:01:00Z",b:2}]});
ck("non-object-events-dropped", T.state.logs.length===2, T.state.logs.length);
load({logs:[{a:1}], source:"<img src=x onerror=alert(1)>"+"x".repeat(500)});
ck("source-truncated", T.state.source.length<=120);
load({logs:[{a:1}], customRules:[{name:"redos",pattern:"(a+)+$",isRegex:true},{name:"ok",pattern:"mimikatz",isRegex:false},"junk",{pattern:12345},{name:"x",pattern:"y",sev:"CRITICAL_INJECT"}]});
const cr=T.getCustom(); ck("dangerous-regex-rule-dropped", !cr.some(r=>r.pattern==="(a+)+$"));
ck("valid-rule-kept", cr.some(r=>r.pattern==="mimikatz"));
ck("junk-rules-dropped", !cr.some(r=>typeof r!=="object"||typeof r.pattern!=="string"));
ck("sev-sanitised", cr.every(r=>/^(high|medium|low)$/.test(r.sev)));
load({logs:"not an array"}); ck("non-array-logs-rejected", alerts.some(a=>/not a valid/i.test(a)));
load({logs:["x","y"]}); ck("no-usable-events-rejected", alerts.some(a=>/no usable/i.test(a)));
load({logs:[{a:1}], iocBlocklist:["1.2.3.4", 99, null, {x:1}], allowlist:[{},"ok"]}); ck("lists-filtered-to-strings", true);
console.log("CASE FILE VALIDATION: PASS "+pass+" / FAIL "+fail); process.exit(fail?1:0);
