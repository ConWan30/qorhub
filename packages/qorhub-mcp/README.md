# qorhub-mcp

Zero-dependency Node.js wrapper for QorHub's read-only `qor-inspector-mcp` stdio MCP server.

On first run, `qorhub-mcp`:
1. Downloads the matching `qor-inspector-mcp` release archive and `SHA256SUMS.txt` from [ConWan30/qorhub Releases](https://github.com/ConWan30/qorhub/releases) over HTTPS.
2. Checks the archive's SHA-256 digest timing-safely against `SHA256SUMS.txt` — **failing closed** (deleting temporary files and exiting non-zero without extracting or executing) on any mismatch or missing entry.
3. Extracts and caches the binary locally, then launches `qor-inspector-mcp` over stdio with all diagnostic logs sent strictly to `stderr` so JSON-RPC `stdout` stays clean.

## Supported platforms

- Linux `x86_64` (`linux/x64`)
- macOS Apple Silicon (`darwin/arm64`)
- Windows `x86_64` (`win32/x64`)

On other platforms, build `qor-inspector-mcp` from source with `cargo build --locked --release -p qor-mcp-proxy --bin qor-inspector-mcp`.

## Usage

From a checkout of `ConWan30/qorhub`:

```bash
node packages/qorhub-mcp/bin/qorhub-mcp.mjs --version
```

Or once installed locally / published to npm:

```bash
npx -y qorhub-mcp --version
```

### MCP client configuration

```json
{
  "mcpServers": {
    "qorhub-inspector": {
      "command": "node",
      "args": ["/path/to/qorhub/packages/qorhub-mcp/bin/qorhub-mcp.mjs"]
    }
  }
}
```

(Once published to npm, replace `command`/`args` with `"command": "npx", "args": ["-y", "qorhub-mcp"]`.)

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `QORHUB_MCP_VERSION` | `v2.0.0-rc.2` (from `package.json`) | Release tag to download from `ConWan30/qorhub`. |
| `QORHUB_MCP_CACHE_DIR` | `$XDG_CACHE_HOME/qorhub-mcp/<tag>` / `~/.cache/qorhub-mcp/<tag>` (or `%LOCALAPPDATA%\qorhub-mcp\<tag>` on Windows) | Directory where the cached binary is stored. |

## Smoke tests

```bash
node --test packages/qorhub-mcp/test/smoke.test.mjs
```

## License

Apache-2.0
