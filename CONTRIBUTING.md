# Contributing to AgentRelay

Contributions, bug reports, and ideas are welcome!

## Local Development

1. Make sure you have **Node.js 22.13+ or 24+** installed (AgentRelay uses Node's built-in `node:sqlite`, `node:http`, and `node:test` with zero external dependencies).
2. Run the test suite:
   ```bash
   npm test
   ```
3. Launch the local dashboard with sample multi-agent data:
   ```bash
   node bin/agentrelay.mjs serve --demo
   ```

## Guidelines

- Keep AgentRelay **zero-dependency** unless there is a compelling reason.
- Add or update tests in `test/` for any behavioral change.
- Never write logs to `stdout` inside `src/mcp.mjs` (MCP stdio transport reserves `stdout` strictly for JSON-RPC frames).
