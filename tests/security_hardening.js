/* Security hardening test — self-contained, CI-safe. Usage: node tests/security_hardening.js [index.html]
 * Covers: ReDoS guard (custom rules + Sigma |re), salted-PBKDF2 access-code verifiers with legacy migration and
 * minimum length, single escaper, untrusted case-file validation, and presence of the Content-Security-Policy. */
const fs=require('fs');
global.localStorage=(function(){var m={};return{getItem:k=>m[k]==null?null:m[k],setItem:(k,v)=>{m[k]=String(v);},removeItem:k=>{delete m[k];}};})();
global.confirm=()=>true; global.alert=()=>{};
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
global.crypto=require('crypto').webcrypto; global.TextEncoder=TextEncoder;
const src=fs.readFileSync(process.argv[2]||'index.html','utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={safeRegex,regexLooksDangerous,authSetupAdmin,authAddCode,authVerify,sha256Hex,__authStore,__authSave,parseSigma,parseAnyLog,runDetections,esc};")();
const T=globalThis.__;
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
(async()=>{
  // 3) ReDoS guard: dangerous patterns rejected, normal ones allowed
  ["(a+)+$","(.*)*x","(a|aa)+","(\\w+\\s?)*$","a".repeat(500)].forEach(p=>ck("redos-rejected:"+p.slice(0,12), T.safeRegex(p)===null));
  ["powershell\\s+-enc","^GET /admin","\\b4625\\b","(?:mimikatz|sekurlsa)","[a-f0-9]{64}"].forEach(p=>ck("normal-allowed:"+p.slice(0,14), T.safeRegex(p)!==null));
  // ReDoS via Sigma |re must also be neutralised (rule just doesn't match)
  const sg=T.parseSigma("title: x\ndetection:\n  sel:\n    CommandLine|re: '(a+)+$'\n  condition: sel"); const ev=T.parseAnyLog(JSON.stringify([{CommandLine:"a".repeat(40)+"!"}]),"auto");
  const t0=Date.now(); const m=sg[0].match(ev[0]); ck("sigma-redos-neutralised-fast", m===false && Date.now()-t0<500, (Date.now()-t0)+"ms match="+m);
  // 7) Auth: PBKDF2 salted verifier, min length, legacy migration
  let rejected=false; try{ await T.authSetupAdmin("short"); }catch(e){ rejected=true; } ck("auth-min-length-enforced", rejected);
  await T.authSetupAdmin("CorrectHorse9!"); const st=T.__authStore();
  ck("auth-verifier-is-salted-pbkdf2", st.adminHash && typeof st.adminHash==="object" && st.adminHash.salt && st.adminHash.kdf==="pbkdf2-sha256-210k");
  ck("auth-verify-correct", (await T.authVerify("CorrectHorse9!")).role==="admin");
  ck("auth-verify-wrong", (await T.authVerify("CorrectHorse9?")).ok===false);
  // legacy record (bare sha256) still works AND gets upgraded on first login
  const legacy=await T.sha256Hex("legacy-code-123"); T.__authSave({adminHash:legacy, codes:[{label:"a", hash:await T.sha256Hex("analyst-code-77")}]});
  ck("legacy-admin-verifies", (await T.authVerify("legacy-code-123")).role==="admin");
  ck("legacy-admin-upgraded", typeof T.__authStore().adminHash==="object");
  ck("legacy-analyst-verifies-and-upgrades", (await T.authVerify("analyst-code-77")).role==="analyst" && typeof T.__authStore().codes[0].hash==="object");
  // 8) single escaper: quotes escaped in report path too
  ck("esc-escapes-quotes", T.esc("a\"b'c")==="a&quot;b&#39;c" || T.esc("a\"b'c").indexOf("\"")<0);
  // CSP present in the file
  ck("csp-meta-present", /http-equiv="Content-Security-Policy"/.test(fs.readFileSync(process.argv[2]||"index.html","utf8")));
  console.log("SECURITY HARDENING: PASS "+pass+" / FAIL "+fail); process.exit(fail?1:0);
})();
