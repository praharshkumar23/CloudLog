/* Sigma rule import test — self-contained, CI-safe. Usage: node tests/sigma_import.js [index.html] */
const fs=require('fs');
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.localStorage={getItem:()=>null,setItem(){}};global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const path=process.argv[2]||'index.html';
const src=fs.readFileSync(path,'utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={parseAnyLog,parseSigma,parseYamlLite,runDetections,setSigma:(r)=>{SIGMA_RULES=r;}};")();
const T=globalThis.__;
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};

// Real-shaped Sigma rules (forms from the public SigmaHQ repo)
const SIGMA=`
title: Mimikatz Command Line
id: a642964e-bead-4bed-8910-1bb4d63e3b4d
status: stable
description: Detection well-known mimikatz command line arguments
level: high
tags:
    - attack.credential_access
    - attack.t1003.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains:
            - 'sekurlsa::'
            - 'lsadump::'
            - 'privilege::debug'
    condition: selection
falsepositives:
    - Legitimate Administrator using tool for password recovery
---
title: Suspicious PowerShell Excluding Backup Service
level: medium
tags: [attack.execution, attack.t1059.001]
detection:
    selection:
        EventID: 4688
        CommandLine|contains: powershell
    filter:
        User|contains: 'svc_backup'
    condition: selection and not filter
---
title: Recon Keywords
level: low
detection:
    keywords:
        - 'whoami /all'
        - 'net group "domain admins"'
    condition: keywords
---
title: Wildcard Image Match Any Of
level: high
tags: [attack.t1218]
detection:
    sel_mshta:
        Image|endswith: '\\\\mshta.exe'
    sel_regsvr:
        Image: 'C:\\\\Windows\\\\*\\\\regsvr32.exe'
    condition: 1 of sel_*
`;
const rules=T.parseSigma(SIGMA);
ck("parsed-4-rules", rules.length===4, rules.length+" parsed: "+rules.map(r=>r.name).join(" | "));
ck("technique-tag-extracted", rules[0].technique==="T1003.001" && rules[3].technique==="T1218", rules.map(r=>r.technique).join(","));
ck("level-mapped", rules[0].sev==="high" && rules[2].sev==="low");
ck("falsepositives-kept", rules[0].falsepositives.length===1);

const ev=(o)=>T.parseAnyLog(JSON.stringify([Object.assign({timestamp:"2026-05-01T10:00:00Z"},o)]),"auto")[0];
// rule 0: contains list
ck("mimikatz-fires", rules[0].match(ev({CommandLine:"mimikatz.exe privilege::debug sekurlsa::logonpasswords", user:"x"})));
ck("mimikatz-silent-benign", !rules[0].match(ev({CommandLine:"notepad.exe readme.txt", user:"x"})));
// rule 1: selection and not filter
ck("filter-fires-normal-user", rules[1].match(ev({EventID:4688, CommandLine:"powershell -enc X", User:"jdoe"})));
ck("filter-excludes-svc-backup", !rules[1].match(ev({EventID:4688, CommandLine:"powershell backup.ps1", User:"svc_backup"})));
ck("filter-requires-eventid", !rules[1].match(ev({EventID:4624, CommandLine:"powershell", User:"jdoe"})));
// rule 2: keywords
ck("keywords-fire", rules[2].match(ev({message:"C:\\> whoami /all", user:"x"})));
ck("keywords-silent", !rules[2].match(ev({message:"dir C:\\Users", user:"x"})));
// rule 3: endswith + wildcard + "1 of sel_*"
ck("endswith-fires", rules[3].match(ev({Image:"C:\\Windows\\System32\\mshta.exe"})));
ck("wildcard-fires", rules[3].match(ev({Image:"C:\\Windows\\SysWOW64\\regsvr32.exe"})));
ck("neither-silent", !rules[3].match(ev({Image:"C:\\Windows\\System32\\notepad.exe"})));
// malformed input fails closed, no throw
let threw=null; let bad; try{ bad=T.parseSigma("title: broken\ndetection:\n   - : : [\n   condition: ((("); }catch(e){threw=e;}
ck("malformed-no-throw", !threw);
// integrates into runDetections with technique id (so coverage/frameworks see it)
T.setSigma(rules);
const d=T.runDetections([ev({CommandLine:"mimikatz sekurlsa::logonpasswords",user:"x"})]);
const sg=d.find(x=>/^Sigma:/.test(x.rule.title));
ck("appears-in-detections-with-technique", !!sg && sg.rule.id==="T1003.001", sg&&sg.rule.id);
ck("desc-includes-known-fps", sg && /Known false positives/.test(sg.rule.desc));
console.log("SIGMA IMPORT: PASS "+pass+" / FAIL "+fail);
process.exit(fail?1:0);
