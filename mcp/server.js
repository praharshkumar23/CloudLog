#!/usr/bin/env node
/* CloudLog MCP server — exposes the CloudLog detection engine to any Model Context Protocol client
   (Claude Code, Claude Desktop, Cursor, ...). Zero dependencies: speaks MCP's JSON-RPC 2.0 over stdio
   directly. Everything runs locally; log content never leaves the machine.
   Run:  node mcp/server.js            (see mcp/README.md for client configuration) */
const path = require("path");
const E = require("./engine").load(process.env.CLOUDLOG_INDEX || path.join(__dirname, "..", "index.html"));
const VERSION = "1.0.0";

function analyze(content, format){
  const ev = E.parseAnyLog(String(content || ""), format || "auto");
  E.state.logs = ev;
  const counts = { total: ev.length, malicious:0, suspicious:0, info:0 };
  ev.forEach(e => { counts[E.severityOf(e)]++; });
  const dets = E.runDetections(ev).filter(d => !(d.rule && d.rule.meta));
  const detections = dets.map(d => ({ id: d.rule.id, name: d.rule.name, severity: d.rule.sev, fidelity: E.fidelityFor(d.rule.id, d.rule.name), events: (d.events||[]).length, note: d.note || undefined, frameworks: E.frameworksFor(d.rule.id, d.rule.name) }))
    .sort((a,b) => ({high:0,medium:1,low:2}[a.severity]-{high:0,medium:1,low:2}[b.severity]) || b.events-a.events);
  const chains = E.correlateChains(ev, 24*3600*1000);
  const incidents = chains.slice(0, 15).map((c, i) => { const d = E.decisionCard(c); const br = E.blastRadius(c);
    return { incident: i+1, priority: d.priority, risk: d.risk, confidence: d.confidence, scenario: d.scenario ? d.scenario.name : null, stages: c.stages || [], events: c.size,
      start: c.start, end: c.end, actors: (c.actors||[]).slice(0,5), external_ips: (c.ips||[]).slice(0,5), hosts: br.hosts.slice(0,5),
      checklist: E.investigationChecklist(c).filter(q => q.yes).map(q => q.q), action: d.action }; });
  return { counts, detections, incidents, incidents_total: chains.length, coverage: summarizeCoverage(dets) };
}
function summarizeCoverage(dets){ const m = E.coverageMatrix(dets); return { tactics_with_rules: m.coveredTactics, tactics_total: m.totalTactics, techniques_covered: m.totalTechniques, techniques_fired: m.firedTechniques, fired_by_tactic: m.rows.filter(r => r.fired.length).map(r => ({ tactic: r.tactic, techniques: r.fired })), blind_spots: m.rows.filter(r => !r.covered).map(r => r.tactic) }; }

const TOOLS = {
  analyze_log: {
    description: "Triage a raw log (JSON/NDJSON/CSV/syslog/CEF/Apache/Windows/Sysmon/GuardDuty/Zeek — auto-detected). Returns verdict counts, MITRE ATT&CK-mapped detections with fidelity, correlated incidents ranked P1–P3 with risk/confidence/scenario/blast radius and an auto-answered investigation checklist, and ATT&CK coverage. Deterministic heuristics; every verdict is explainable via explain_event.",
    schema: { type:"object", properties:{ content:{ type:"string", description:"Raw log text" }, format:{ type:"string", description:"Optional: auto | GuardDuty | Apache | ..." } }, required:["content"] },
    run: a => analyze(a.content, a.format) },
  explain_event: {
    description: "Explain WHY a single event got its verdict (malicious / suspicious / info): the exact evidence that produced it, plus which detection rules match it. Pass one event as JSON or one log line.",
    schema: { type:"object", properties:{ event:{ type:"string", description:"One event: a JSON object or a single log line" } }, required:["event"] },
    run: a => { const ev = E.parseAnyLog(String(a.event||""), "auto"); if(!ev.length) return { error:"could not parse event" }; const e = ev[0]; const ex = E.severityExplain(e);
      const rules = E.MITRE_RULES.filter(r => r.match && !r.meta).filter(r => { try { return r.match(e); } catch(x){ return false; } }).map(r => ({ id:r.id, name:r.name, severity:r.sev }));
      return { verdict: ex.verdict, reason: ex.reason, actor: e.actor, ip: e.ip, action: e.action, time: e.time, matching_rules: rules, iocs: E.extractIocs(e) }; } },
  incident_story: {
    description: "Return the step-by-step attack story (chronological, consecutive repeats collapsed) and the investigation checklist for the Nth incident in a log.",
    schema: { type:"object", properties:{ content:{ type:"string" }, incident:{ type:"integer", description:"1-based incident number from analyze_log (default 1)" } }, required:["content"] },
    run: a => { const ev = E.parseAnyLog(String(a.content||""), "auto"); E.state.logs = ev; const chains = E.correlateChains(ev, 24*3600*1000); const c = chains[(a.incident||1)-1]; if(!c) return { error:"no such incident", incidents_total: chains.length };
      const d = E.decisionCard(c); return { priority:d.priority, risk:d.risk, scenario: d.scenario ? d.scenario.name : null, story: E.buildAttackStory(c).map(s => ({ time:s.first, stage:s.stage, verdict:s.sev, count:s.n, action:s.action, actor:s.actor, ip:s.ip })), checklist: E.investigationChecklist(c).map(q => ({ question:q.q, answer:q.yes?"yes":"no", evidence:q.evidence||undefined, note:q.note })), blast_radius: E.blastRadius(c) }; } },
  attack_coverage: {
    description: "ATT&CK coverage matrix of CloudLog's rule set: per tactic, which techniques have detections; optionally which fired on a provided log; blind spots. 'Covered' means a rule exists — not completeness against the full ATT&CK matrix.",
    schema: { type:"object", properties:{ content:{ type:"string", description:"Optional log to report which techniques fired" } } },
    run: a => { const ev = a.content ? E.parseAnyLog(String(a.content), "auto") : []; E.state.logs = ev; const dets = ev.length ? E.runDetections(ev) : []; const m = E.coverageMatrix(dets);
      return { tactics_with_rules: m.coveredTactics, tactics_total: m.totalTactics, techniques_covered: m.totalTechniques, techniques_fired: m.firedTechniques, by_tactic: m.rows.map(r => ({ tactic:r.tactic, techniques:r.techniques, fired:r.fired })) }; } },
  run_sigma: {
    description: "Run one or more Sigma rules (YAML, separated by ---) against a log and return matching events per rule. Supports selections, keywords, contains/startswith/endswith/re, wildcards, and/or/not, 1 of them / all of them.",
    schema: { type:"object", properties:{ rules:{ type:"string", description:"Sigma YAML" }, content:{ type:"string", description:"Raw log text" } }, required:["rules","content"] },
    run: a => { const rules = E.parseSigma(String(a.rules||"")); const ev = E.parseAnyLog(String(a.content||""), "auto");
      return { rules_parsed: rules.length, results: rules.map(r => { const m = ev.filter(e => r.match(e)); return { rule:r.name, level:r.sev, technique:r.technique, matches:m.length, sample:m.slice(0,5).map(e => ({ time:e.time, actor:e.actor, ip:e.ip, action:e.action })) }; }) }; } }
};

// ---- minimal MCP (JSON-RPC 2.0 over newline-delimited stdio) ----
function send(obj){ process.stdout.write(JSON.stringify(obj) + "\n"); }
function reply(id, result){ send({ jsonrpc:"2.0", id, result }); }
function fail(id, code, message){ send({ jsonrpc:"2.0", id, error:{ code, message } }); }
function handle(msg){
  const { id, method, params } = msg || {};
  if (method === "initialize") return reply(id, { protocolVersion: (params && params.protocolVersion) || "2024-11-05", capabilities:{ tools:{} }, serverInfo:{ name:"cloudlog", version:VERSION } });
  if (method === "notifications/initialized" || method === "notifications/cancelled") return;
  if (method === "ping") return reply(id, {});
  if (method === "tools/list") return reply(id, { tools: Object.keys(TOOLS).map(n => ({ name:n, description:TOOLS[n].description, inputSchema:TOOLS[n].schema })) });
  if (method === "tools/call") {
    const name = params && params.name, t = TOOLS[name];
    if (!t) return fail(id, -32602, "unknown tool: " + name);
    try { const out = t.run((params && params.arguments) || {}); return reply(id, { content:[{ type:"text", text: JSON.stringify(out, null, 2) }], isError: !!(out && out.error) }); }
    catch (e) { return reply(id, { content:[{ type:"text", text: "error: " + (e && e.message) }], isError:true }); }
  }
  if (id !== undefined) fail(id, -32601, "method not found: " + method);
}
let buf = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", chunk => { buf += chunk; let i; while ((i = buf.indexOf("\n")) >= 0) { const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1); if (!line) continue; let m; try { m = JSON.parse(line); } catch (e) { send({ jsonrpc:"2.0", id:null, error:{ code:-32700, message:"parse error" } }); continue; } handle(m); } });
process.stdin.on("end", () => process.exit(0));
