/* README-claims gate — CI-safe. Usage: node tests/readme_stats.js [index.html]
 * Recounts the figures the README publishes (detection rules, shipped tests, CI steps, ATT&CK techniques
 * covered, rules with a fire-proof) from the tree, and FAILS if the README disagrees. Inspired by AiSOC's
 * "every count is recounted from the tree, and CI fails if this README disagrees". This exists because we
 * once shipped a README that advertised tests that were not in the repo. */
const fs=require('fs'), path=require('path');
const root=path.join(__dirname,'..'); const html=fs.readFileSync(path.join(root,process.argv[2]||'index.html'),'utf8');
const readme=fs.readFileSync(path.join(root,'README.md'),'utf8');
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
// --- recount from the tree ---
const tests=fs.readdirSync(path.join(root,'tests')).filter(f=>/\.js$/.test(f)).length;
const ciSteps=(fs.readFileSync(path.join(root,'.github/workflows/ci.yml'),'utf8').match(/run: node /g)||[]).length;
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.localStorage={getItem:()=>null,setItem(){}};global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const src=html.match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={MITRE_RULES,STATEFUL_RULES,coverageMatrix};")(); const T=globalThis.__;
const rules=T.MITRE_RULES.filter(r=>!r.meta).length + T.STATEFUL_RULES.length;
const techniques=T.coverageMatrix([]).totalTechniques;
// fire-proofs: rules exercised by a shipped test (ids referenced in tests/) — "earned, not declared"
const testSrc=fs.readdirSync(path.join(root,'tests')).filter(f=>/\.js$/.test(f)&&f!=='readme_stats.js').map(f=>fs.readFileSync(path.join(root,'tests',f),'utf8')).join('\n');
const allIds=T.MITRE_RULES.filter(r=>!r.meta).map(r=>r.id).concat(T.STATEFUL_RULES.map(r=>r.id));
const proven=allIds.filter(id=>{ const esc=id.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'); return new RegExp('["\'`/]'+esc+'["\'`/|)]|\\b'+esc+'\\b').test(testSrc); });
console.log(`tree: rules=${rules} techniques=${techniques} tests=${tests} ciSteps=${ciSteps} rulesWithFireProof=${proven.length}/${allIds.length}`);
// --- compare with README claims (the README states them inside a machine-readable line) ---
const m=readme.match(/<!--\s*stats:\s*(\{[^}]*\})\s*-->/);
ck("readme-has-stats-line", !!m, "add <!-- stats: {...} --> to README");
if(m){ const claimed=JSON.parse(m[1]);
  ck("readme-rules", claimed.rules===rules, `README says ${claimed.rules}, tree has ${rules}`);
  ck("readme-techniques", claimed.techniques===techniques, `README says ${claimed.techniques}, tree has ${techniques}`);
  ck("readme-tests", claimed.tests===tests, `README says ${claimed.tests}, tree has ${tests}`);
  ck("readme-ci-steps", claimed.ciSteps===ciSteps, `README says ${claimed.ciSteps}, tree has ${ciSteps}`);
  ck("readme-fire-proofs", claimed.proven===proven.length, `README says ${claimed.proven}, tree has ${proven.length}`);
  // ratchet: the number of rules with a fire-proof must never go down
  const ratchet=path.join(root,'tests','.fireproof-ratchet'); const prev=fs.existsSync(ratchet)?+fs.readFileSync(ratchet,'utf8'):0;
  ck("fire-proof-ratchet-never-decreases", proven.length>=prev, `was ${prev}, now ${proven.length}`);
  if(proven.length>prev) fs.writeFileSync(ratchet,String(proven.length));
}
console.log("README STATS GATE: PASS "+pass+" / FAIL "+fail); process.exit(fail?1:0);
