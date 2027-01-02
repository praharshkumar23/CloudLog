/* Threat-proxy hardening test — starts threat-proxy.js (no API keys needed) and checks: binds localhost only,
 * rejects foreign origins, allows localhost + file:// (null) origins, validates indicator type/format, rejects non-GET. */
const { spawn } = require("child_process"); const http = require("http"); const path = require("path");
const PORT = 18999; const p = spawn(process.execPath, [path.join(__dirname, "..", "threat-proxy.js")], { env: Object.assign({}, process.env, { PORT: String(PORT) }), stdio: ["ignore", "pipe", "pipe"] });
let log = ""; p.stdout.on("data", d => log += d); p.stderr.on("data", d => log += d);
function req(pathname, headers, method){ return new Promise(res => { const r = http.request({ host:"127.0.0.1", port:PORT, path:pathname, method: method||"GET", headers: headers||{} }, rs => { rs.resume(); rs.on("end", () => res(rs.statusCode)); }); r.on("error", () => res(0)); r.end(); }); }
let pass=0, fail=0; const ck=(n,c,x)=>{ if(c) pass++; else { fail++; console.log("  FAIL", n, x||""); } };
setTimeout(async () => {
  ck("binds-localhost-only", /localhost only/.test(log), log.slice(0,120));
  ck("foreign-origin-403", await req("/health", { Origin:"https://evil.example" }) === 403);
  ck("localhost-origin-200", await req("/health", { Origin:"http://localhost:8080" }) === 200);
  ck("file-null-origin-200", await req("/health", { Origin:"null" }) === 200);
  ck("bad-indicator-400", await req("/enrich?type=ip&value=not-an-ip%3Brm") === 400);
  ck("bad-type-400", await req("/enrich?type=shell&value=x") === 400);
  ck("post-405", await req("/health", {}, "POST") === 405);
  console.log("PROXY HARDENING: PASS "+pass+" / FAIL "+fail); p.kill(); process.exit(fail?1:0);
}, 1200);
setTimeout(() => { console.log("PROXY HARDENING: TIMEOUT"); p.kill(); process.exit(1); }, 15000);
