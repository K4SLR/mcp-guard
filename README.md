# mcp-guard

Local security proxy that sits between an MCP client and an MCP server. It checks every
`tools/call`, `resources/read` and `prompts/get` against a policy, trips a circuit breaker on
runaway loops, and writes an audit log (SQLite) with secrets redacted.

Without `--policy`, the built-in hardened policy and default breaker are **on**. Use
`--no-policy` for pure pass-through. See [policy.example.toml](policy.example.toml).

## Build

```powershell
cargo build --release   # target\release\mcp-guard.exe
```

## `stdio`: wrap a local server

```powershell
mcp-guard stdio [--policy policy.toml | --no-policy] [--audit-db audit.db] [--allow-env KEY]... -- <command> [args...]
```

The child gets a scrubbed environment (`PATH`, `HOME`, `USERPROFILE`, ... only). Pass extra
variables with `--allow-env`.

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "C:\\tools\\mcp-guard.exe",
      "args": ["stdio", "--policy", "C:\\tools\\policy.toml", "--audit-db", "C:\\tools\\audit.db",
               "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "C:\\work\\proj"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "mcp-guard",
      "args": ["stdio", "--audit-db", "audit.db", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

### Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "mcp-guard",
      "args": ["stdio", "--policy", "policy.toml", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

## `http`: guard a Streamable HTTP or legacy SSE server

```powershell
mcp-guard http --upstream http://127.0.0.1:9000/mcp [--listen 127.0.0.1:8787] [--policy policy.toml | --no-policy] [--audit-db audit.db]
```

| Client sees                                          | Upstream                                                                                                            |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `POST/GET/DELETE http://127.0.0.1:8787/mcp`        | `--upstream` (Streamable HTTP)                                                                                    |
| `GET http://127.0.0.1:8787/sse`, `POST /message` | `--upstream` pointing at the server's SSE URL (legacy HTTP+SSE); the `endpoint` event is rewritten to the proxy |

Point the client at the proxy instead of the server, for example `"url": "http://127.0.0.1:8787/mcp"`
in the client's MCP config (Cursor and Antigravity accept `url` entries; Claude Desktop needs a
local bridge such as `mcp-remote`).

Behavior:

- Binds loopback only. Anything else is refused unless `--allow-non-loopback`.
- `Host` must be `127.0.0.1` or `localhost` (DNS-rebinding defense). A foreign `Origin` gets `403`.
- Blocked calls get a JSON-RPC error (`-32001` policy, `-32002` breaker), never reach the upstream.
  A batch containing a blocked call is rejected whole. In legacy SSE mode the error is delivered
  on the event stream and the `POST` returns `202`.
- Breaker state is per `Mcp-Session-Id`. Session ids the upstream did not issue through the proxy
  get `404`, so a client cannot reset its breaker by inventing ids.
- Responses are streamed through chunk by chunk, with no full buffering.
- The upstream must be `http://`. The build has no TLS backend (avoids CMake/NASM on Windows),
  and upstream calls ignore proxy environment variables and never follow redirects.

## Audit log

`--audit-db` writes `events` rows (`ts_ms, session, method, tool, decision, rule, code, reason, params`).
Secrets are redacted before queueing and every text field is cut to 1024 bytes. The queue holds
4096 events. If it overflows, events are dropped and counted, and the count is logged on exit.

## Known limits

- Server-to-client messages are not inspected yet (pass-through).
- Any backtick or `$(` in any string argument is blocked, so a tool writing Markdown with inline
  code will be refused under the default policy. Use `--policy` with your own rules or `--no-policy`
  for such servers.

## Architecture

```text
MCP Client (Antigravity / Cursor / Claude Desktop)
        │  JSON-RPC (stdio or Streamable HTTP/SSE)
        ▼
┌───────────────────────────────────────────────────┐
│                    mcp-guard                      │
│  1. Host/Origin & JSON Key Validation             │
│  2. Fail-Closed Policy Engine (paths/cmd/secrets) │
│  3. Per-Session Circuit Breaker                   │
│  4. Bounded SQLite WAL Audit Logger (4096 queue)  │
└───────────────────────────────────────────────────┘
        │  Allowed requests only (isolated env)
        ▼
Upstream MCP Server (e.g., server-filesystem)
```

## Example Audit Log (`audit.db`)

```text
id=4  tool=list_directory  decision=allow  rule=None           reason=None
id=5  tool=read_text_file  decision=block  rule=blocked_paths  code=-32001  reason='path "C:/Users/nut/Projects/mcp-guard/.env" is blocked'
id=6  tool=read_text_file  decision=block  rule=blocked_paths  code=-32001  reason='path "C:/Users/nut/.ssh/id_rsa" is blocked'
```
