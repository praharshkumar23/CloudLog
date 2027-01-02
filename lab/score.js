#!/usr/bin/env node
/* score.js — scores CloudLog against real Atomic Red Team telemetry.
   Usage: node lab/score.js <events.json> <run-log.json> [index.html]
     events.json  : output of Export-CloudLogEvents.ps1 (or Wazuh archives.json)
     run-log.json : [{ "technique":"T1003.001", "start":"2026-10-10T14:02:00Z", "end":"2026-10-10T14:04:00Z" }, ...]
   For each run window it checks which CloudLog rules fired on events inside that window and compares with the
   manifest's expectation. Prints a coverage table + JSON report (lab/coverage-report.json). Also reports
   false positives: detections firing in the QUIET period (events outside every run window). */
const fs=require("fs"), path=require("path");
const [,, evPath, runPath, idx] = process.argv;
if(!evPath||!runPath){ console.log("usage: node lab/score.js <events.json> <run-log.json> [index.html]"); process.exit(2); }
const E=require(path.join(__dirname,"..","mcp","engine")).load(idx||path.join(__dirname,"..","index.html"));
const manifest=JSON.parse(fs.readFileSync(path.join(__dirname,"atomics-manifest.json"),"utf8")).tests;
const raw=fs.readFileSync(evPath,"utf8"); const runs=JSON.parse(fs.readFileSync(runPath,"utf8"));
const events=E.parseAnyLog(raw,"auto"); E.state.logs=events;
const t=e=>Date.parse(e.time);
const inWin=(e,r)=>{ const x=t(e); return !isNaN(x) && x>=Date.parse(r.start)-5000 && x<=Date.parse(r.end)+60000; }; // 5s before, 60s after
const rows=[]; let detectedN=0, claimedN=0;
for(const r of runs){
  const m=manifest.find(x=>x.technique===r.technique)||{ expect:[], name:r.technique };
  const win=events.filter(e=>inWin(e,r));
  E.state.logs=win; const dets=E.runDetections(win).filter(d=>!(d.rule&&d.rule.meta)); const fired=[...new Set(dets.map(d=>d.rule.id))];
  const hit=m.expect.length ? m.expect.some(x=>fired.some(f=>f===x||f.startsWith(x+".")||f.startsWith(x+"-"))) : null;
  const sev={malicious:0,suspicious:0,info:0}; win.forEach(e=>sev[E.severityOf(e)]++);
  if(m.expect.length){ claimedN++; if(hit) detectedN++; }
  rows.push({ technique:r.technique, name:m.name, events:win.length, expected:m.expect, fired, verdicts:sev, result: m.expect.length ? (hit?"DETECTED":"MISSED") : (fired.length?"FIRED(unclaimed)":"silent") });
}
// quiet-period false positives
const quiet=events.filter(e=>!runs.some(r=>inWin(e,r)));
E.state.logs=quiet; const qd=E.runDetections(quiet).filter(d=>!(d.rule&&d.rule.meta)); let qmal=0; quiet.forEach(e=>{ if(E.severityOf(e)==="malicious") qmal++; });
const pad=(s,n)=>String(s).padEnd(n);
console.log("\n"+pad("TECHNIQUE",11)+pad("NAME",40)+pad("EVENTS",8)+pad("EXPECTED",22)+pad("FIRED",34)+"RESULT");
rows.forEach(r=>console.log(pad(r.technique,11)+pad(r.name.slice(0,38),40)+pad(r.events,8)+pad(r.expected.join(",")||"(probe)",22)+pad(r.fired.slice(0,3).join(",")||"-",34)+r.result));
console.log("\nCOVERAGE: "+detectedN+" / "+claimedN+" claimed techniques detected on REAL telemetry ("+(claimedN?Math.round(100*detectedN/claimedN):0)+"%)");
console.log("QUIET PERIOD: "+quiet.length+" events, "+qmal+" judged malicious, "+qd.length+" detections  <- false-positive pressure on normal activity");
const misses=rows.filter(r=>r.result==="MISSED"); if(misses.length) console.log("MISSED: "+misses.map(r=>r.technique).join(", ")+"  -> these are the rules to fix next");
fs.writeFileSync(path.join(__dirname,"coverage-report.json"), JSON.stringify({ generated:new Date().toISOString(), events:events.length, coverage:{detected:detectedN, claimed:claimedN}, quiet:{events:quiet.length, malicious:qmal, detections:qd.length}, rows }, null, 2));
console.log("report -> lab/coverage-report.json");
