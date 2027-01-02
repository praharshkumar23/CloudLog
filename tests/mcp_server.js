/* MCP server protocol test — spawns mcp/server.js and speaks real MCP (JSON-RPC 2.0 over stdio).
 * Usage: node tests/mcp_server.js [index.html]   — verifies initialize, tools/list, every tool, and error handling. */
const { spawn } = require("child_process"); const path = require("path");
const indexPath = path.resolve(process.argv[2] || "index.html");
const srv = spawn(process.execPath, [path.join(__dirname, "..", "mcp", "server.js")], { env: Object.assign({}, process.env, { CLOUDLOG_INDEX: indexPath }), stdio: ["pipe", "pipe", "pipe"] });
let buf = "", pending = {}, nextId = 1, pass = 0, fail = 0;
const ck = (n, c, x) => { if (c) pass++; else { fail++; console.log("  FAIL", n, x || ""); } };
srv.stdout.on("data", d => { buf += d; let i; while ((i = buf.indexOf("\n")) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); if (!line.trim()) continue; const m = JSON.parse(line); if (m.id != null && pending[m.id]) { pending[m.id](m); delete pending[m.id]; } } });
srv.stderr.on("data", d => process.stderr.write("[server] " + d));
function rpc(method, params){ return new Promise(res => { const id = nextId++; pending[id] = res; srv.stdin.write(JSON.stringify({ jsonrpc:"2.0", id, method, params }) + "\n"); }); }
function text(r){ return JSON.parse(r.result.content[0].text); }
const LOG = JSON.stringify([
  { timestamp:"2026-05-01T10:00:00Z", event_type:"Failed Login", event_code:4625, user:"jdoe", source_ip:"203.0.113.9", host:"WS-01" },
  { timestamp:"2026-05-01T10:00:20Z", event_type:"Failed Login", event_code:4625, user:"jdoe", source_ip:"203.0.113.9", host:"WS-01" },
  { timestamp:"2026-05-01T10:01:00Z", event_type:"Logon Success", event_code:4624, user:"jdoe", source_ip:"203.0.113.9", host:"WS-01" },
  { timestamp:"2026-05-01T10:02:00Z", command_line:"powershell -enc SQBFAFgA", event_code:4688, user:"jdoe", host:"WS-01" },
  { timestamp:"2026-05-01T10:05:00Z", command_line:"mimikatz sekurlsa::logonpasswords", event_code:4688, user:"jdoe", host:"WS-01" },
  { timestamp:"2026-05-01T10:09:00Z", command_line:"psexec \\\\DC01 cmd.exe", event_code:4688, user:"jdoe", host:"WS-01" },
  { timestamp:"2026-05-01T11:00:00Z", message:"scheduled backup completed ok", user:"svc", host:"WS-09" }
]);
(async () => {
  const init = await rpc("initialize", { protocolVersion:"2024-11-05", capabilities:{}, clientInfo:{ name:"test", version:"0" } });
  ck("initialize", init.result && init.result.serverInfo && init.result.serverInfo.name === "cloudlog");
  srv.stdin.write(JSON.stringify({ jsonrpc:"2.0", method:"notifications/initialized" }) + "\n");
  const list = await rpc("tools/list", {});
  const names = (list.result.tools || []).map(t => t.name);
  ck("tools/list-5-tools", names.length === 5 && names.includes("analyze_log") && names.includes("run_sigma"), names.join(","));
  ck("tools-have-schemas", list.result.tools.every(t => t.inputSchema && t.description));
  const a = text(await rpc("tools/call", { name:"analyze_log", arguments:{ content: LOG } }));
  ck("analyze-counts", a.counts.total === 7 && a.counts.malicious >= 1 && a.counts.info >= 1, JSON.stringify(a.counts));
  ck("analyze-detections", a.detections.some(d => /mimikatz|credential/i.test(d.name)) && a.detections.some(d => /powershell/i.test(d.name)), a.detections.map(d=>d.name).join(" | "));
  ck("analyze-incident-ranked", a.incidents.length >= 1 && /^P[12]$/.test(a.incidents[0].priority), JSON.stringify(a.incidents[0] && {p:a.incidents[0].priority,r:a.incidents[0].risk}));
  ck("analyze-checklist-answers", a.incidents[0].checklist.some(q => /authenticate/i.test(q)) && a.incidents[0].checklist.some(q => /credential/i.test(q)), JSON.stringify(a.incidents[0].checklist));
  ck("analyze-coverage", a.coverage.tactics_with_rules >= 12 && a.coverage.techniques_fired >= 3);
  const ex = text(await rpc("tools/call", { name:"explain_event", arguments:{ event: JSON.stringify({ timestamp:"2026-05-01T10:05:00Z", command_line:"mimikatz sekurlsa::logonpasswords", user:"jdoe" }) } }));
  ck("explain-verdict-and-reason", ex.verdict === "malicious" && /mimikatz/i.test(ex.reason), ex.reason);
  ck("explain-rules", ex.matching_rules.some(r => /T1003/.test(r.id)));
  const st = text(await rpc("tools/call", { name:"incident_story", arguments:{ content: LOG, incident: 1 } }));
  ck("story-chronological", st.story.length >= 3 && new Date(st.story[0].time) <= new Date(st.story[st.story.length-1].time));
  ck("story-collapses-repeats", st.story[0].count === 2, "first step count=" + st.story[0].count);
  const cov = text(await rpc("tools/call", { name:"attack_coverage", arguments:{} }));
  ck("coverage-static", cov.tactics_with_rules === 13 && cov.techniques_covered >= 30);
  const sg = text(await rpc("tools/call", { name:"run_sigma", arguments:{ content: LOG, rules: "title: Mimikatz\nlevel: high\ntags: [attack.t1003.001]\ndetection:\n  sel:\n    CommandLine|contains: sekurlsa\n  condition: sel" } }));
  ck("sigma-runs", sg.rules_parsed === 1 && sg.results[0].matches === 1 && sg.results[0].technique === "T1003.001", JSON.stringify(sg.results));
  const bad = await rpc("tools/call", { name:"no_such_tool", arguments:{} });
  ck("unknown-tool-error", bad.error && bad.error.code === -32602);
  const unk = await rpc("nope/method", {});
  ck("unknown-method-error", unk.error && unk.error.code === -32601);
  const empty = text(await rpc("tools/call", { name:"analyze_log", arguments:{ content: "" } }));
  ck("empty-log-graceful", empty.counts.total === 0 && empty.incidents.length === 0);
  console.log("MCP SERVER: PASS " + pass + " / FAIL " + fail);
  srv.kill(); process.exit(fail ? 1 : 0);
})().catch(e => { console.log("MCP SERVER: HARNESS ERROR", e.message); srv.kill(); process.exit(1); });
setTimeout(() => { console.log("MCP SERVER: TIMEOUT"); srv.kill(); process.exit(1); }, 60000);
