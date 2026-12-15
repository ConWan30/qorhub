# Bring your own agent

If your platform can export MCP or A2A transcripts, turn saved calls into a signed work log anyone can check. Try it in about 10 minutes. The log stores a digest (a fingerprint) of each event. Raw requests and results stay in your transcript.

**This is a local demo.** Anyone can sign with the public example keys. They cannot identify your agent.

## What you need

Use Bash, Git, a clean QorHub checkout with LF line endings, and Python 3.13 (`python3`) with `cryptography` installed. Run the commands in one shell from the checkout root. Nothing is installed for you.

## 1. Save a transcript

Both samples are included. Save your own export in the same shape as UTF-8 `.jsonl`, one object per line.

**[MCP example](../ideas/agent-hub-adapter/tests/fixtures/mcp-accept.jsonl)** — a `tools/call` request and its result share an ID.

```jsonl
{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}
{"jsonrpc":"2.0","id":"1","result":{"content":[{"type":"text","text":"ok"}]}}
```

**[A2A example](../ideas/agent-hub-adapter/tests/fixtures/a2a-accept.jsonl)** — send the task before recording its status or output.

```jsonl
{"type":"task_send","task_id":"task-1","message":{"role":"user","parts":[{"type":"text","text":"run"}]}}
{"type":"task_status","task_id":"task-1","status":{"state":"completed"}}
{"type":"task_artifact","task_id":"task-1","artifact":{"name":"out","parts":[{"type":"text","text":"done"}]}}
```

## 2. Map each tool to a role

Copy the [example mapping](../ideas/agent-hub-adapter/tests/fixtures/mapping.json) outside the adapter package. Adding files inside it changes its fingerprint.

```bash
fixtures=ideas/agent-hub-adapter/tests/fixtures
work=$(mktemp -d) || exit 1
cp "$fixtures/mapping.json" "$work/mapping.json"
echo "$work"
```

Here is the MCP part with comments. Keep comments out of the actual JSON.

```jsonc
{
  "mcp": {
    "read_file": { // Match params.name exactly.
      "role": "RUNNER", // Select the example signer.
      "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496"
    }
  }
}
```

For your own MCP tools, copy the `read_file` entry under each tool name. The `a2a` section maps all three event types. Keep each role with its example key. Other allowed roles are `BUILDER-B`, `REVIEWER-A` and `SPEC-A`.

## 3. Convert and check

Choose one command. Replace the transcript path to try your export. **Use a fresh output path every time.** The adapter removes any previous output at that path before checking the input.

```bash
scripts/qorhub_adapt.sh mcp \
  --transcript "$fixtures/mcp-accept.jsonl" \
  --mapping "$work/mapping.json" \
  --out-log "$work/mcp.jsonl" --repo-root .
```

```bash
scripts/qorhub_adapt.sh a2a \
  --transcript "$fixtures/a2a-accept.jsonl" \
  --mapping "$work/mapping.json" \
  --out-log "$work/a2a.jsonl" --repo-root .
```

Look for `"verdict":"ACCEPT"`, `"exit_code":0` and a `log_head`. The samples record one MCP event or three A2A events. Only an internally consistent log with a matching adapter contract reaches the printed folder.

A tool error returns `"verdict": "REFUSE"` and `"code": "ADAPTER_TOOL_ERROR"` with exit 20 and no new log.

## 4. Check the log three ways

`BROKER` signs the setup and `RUNNER` signs the sample events. Use the keys below independently of the log. For A2A, substitute `a2a.jsonl` for `mcp.jsonl`.

### Browser

Open the [workbench](https://conwan30.github.io/qorhub/check/#mode-dock-h). Choose **Log Chain** and drop in your output log. In **Simple key form**, paste the value after `runner=` for `RUNNER`. Tap **+ Add key** and enter `BROKER` with the value after `broker=`.

```bash
runner=45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496
broker=31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a
```

Tap **Check chain against pinned keys**. Look for **CRYPTOGRAPHIC CHAIN VALID** in the workbench. This checks signatures and links. It does not check rollback or give a full replay `ACCEPT`.

### Command line

Replay in the same checkout with the known first-record fingerprint. Use `--optional-checks none` only for these examples. It omits Git ancestry and fingerprint recomputation. Expect `ACCEPT` and exit 0.

```bash
pin=27423bde6dbc4a21d4b9176c22e7834047e0646cb4e92873a05dc3e92fd3e45b
PYTHONPATH=ideas/agent-hub-checker python3 -m qorhub_replay \
  --log "$work/mcp.jsonl" --trust-root-pin "$pin" \
  --repo-root . --check-tree-sha --mode v0.5-canonical \
  --optional-checks none
```

### GitHub Action

The Action's `log` mode takes one key. Use [experimental bundle mode](specs/FORMATS.md) for two. On Linux, run the two key assignments above, then prepare the files on a filesystem with Unix permissions.

```bash
python3 scripts/qorhub_bundle.py manifest --label demo \
  --role "BROKER=ed25519:$broker" \
  --role "RUNNER=ed25519:$runner" --out "$work/keys.json"
python3 scripts/qorhub_bundle.py pack --kind agent_log \
  --log "$work/mcp.jsonl" --out "$work/bundle.json"
```

Follow the [Action setup](../actions/qorhub-verify/README.md). Put the bundle and independently prepared key manifest at the paths below in the runner workspace. Add this step. A `PASS` covers only the signed chain.

```yaml
- uses: ./actions/qorhub-verify
  with:
    mode: bundle
    artifact_path: bundle.json
    manifest: keys.json
```

## What this leaves out

There is no hosted hub, sign-up, live capture or connection back to your platform. The [adapter](../ideas/agent-hub-adapter/README.md) uses fixed example times, task ID and nonce, and an expiry already in the past. Replay cannot tell who ran the agent, when it ran, whether calls are missing or whether the original payloads were honest. It cannot recover those payloads or detect later edits to the separate transcript.

## If conversion refuses

- **JSON-RPC error** — a top-level `error` stops the whole transcript. Check the failed call.
- **Floats** — use an export without decimal or exponent numbers.
- **Duplicate keys** — each JSON object needs unique field names.
- **Unknown tool, role or key** — match the tool name and the exact example role/key pair.
- **Missing or reordered IDs** — put requests before matching results, preserve ID types and finish each call. Send each A2A task once before its updates.
