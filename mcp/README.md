# CloudLog MCP server

Use the CloudLog detection engine from any Model Context Protocol client (Claude Code, Claude Desktop, Cursor, …).
Zero dependencies, runs locally, log content never leaves your machine. The server loads `index.html` — the same
engine the browser tool runs and the same one the CI tests cover — so there is no second implementation to drift.

## Tools
| Tool | What it does |
|---|---|
| `analyze_log` | Full triage of a raw log: verdict counts, ATT&CK-mapped detections with fidelity, incidents ranked P1–P3 with risk/confidence/scenario/blast radius + auto-answered IR checklist, ATT&CK coverage |
| `explain_event` | Why one event got its verdict — the exact evidence, matching rules, IOCs |
| `incident_story` | Step-by-step attack story + investigation checklist for incident N |
| `attack_coverage` | Coverage matrix: techniques with rules per tactic, which fired, blind spots |
| `run_sigma` | Run Sigma rules against a log, matches per rule |

## Claude Code
```bash
claude mcp add cloudlog -- node /path/to/CloudLog/mcp/server.js
```
Then ask: *"Analyze this log with cloudlog"* and paste the log, or *"Why did cloudlog flag this event?"*

## Claude Desktop (`claude_desktop_config.json`)
```json
{ "mcpServers": { "cloudlog": { "command": "node", "args": ["/path/to/CloudLog/mcp/server.js"] } } }
```

## Test it without a client
```bash
node tests/mcp_server.js     # spawns the server, speaks MCP over stdio, checks every tool
```

Honest notes: the tools return CloudLog's deterministic heuristic verdicts — a triage assistant, not a SIEM. Large logs
(100k+ events) are better opened in the browser UI. No network calls are made by the server.
