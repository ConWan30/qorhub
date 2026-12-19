# QorHub MCP/A2A adapter (offline)

This package converts recorded MCP JSON-RPC `tools/call` transcripts and recorded A2A task send/status/artifact transcripts into one signed `qorhub.log.v0.6` transcript, then runs the QorHub replay INTERFACE gate. The adapter verdict is the checker verdict; only `ACCEPT` passes.

The MCP fixture shape is hand-written from the public Model Context Protocol specification, 2025-06-18 schema notes: https://modelcontextprotocol.io/specification/2025-06-18 . The A2A fixture shape is hand-written from the public Agent2Agent protocol documentation: https://google.github.io/A2A/ . These specifications may change; this package does not claim to track later versions automatically.

Role binding is explicit in a mapping JSON file. Unknown tools, unknown A2A message types, missing results, reordered ids, duplicate ids, malformed JSON, and role/key mismatches refuse before signing or replay.

What this does not do:

- no live interception;
- no authentication or identity proofing;
- no network access, sockets, MCP server, or A2A endpoint;
- no deployment or protocol proxy;
- fixture keys are deterministic example keys and are not live credentials.

Run example:

```sh
python -m qorhub_adapter mcp --transcript tests/fixtures/mcp-accept.jsonl --mapping tests/fixtures/mapping.json --out-log out/hub.jsonl --repo-root <qorhub-checkout>
```

## What `ACCEPT` means here

`ACCEPT` means only that the recorded transcript was converted into an internally consistent v0.6 hash-chained log and that the adapter package tree matched its pinned contract during replay. It does not establish who sent the traffic, when it happened, or whether a live endpoint behaved correctly. The reference implementation uses public deterministic example keys, fixed placeholder timestamps (`ts_ms` values from 2026-11-29 11:00 UTC), fixed fixture `valid_until_ms` 1795969990000 (already past), a fixed nonce, and fixed task id `T-0187`; the same input produces the same bytes. The mapping file is trusted operator input. Only the concrete operational fixture roles `RUNNER`, `BUILDER-B`, `REVIEWER-A`, and `SPEC-A` are accepted for adapter traffic; owner, broker, manager, gate, class-name, and unknown roles are refused.

The log stores an output digest, not the original payload. It does not provide post-conversion payload-mutation detection; validating the signed chain can detect log alteration, but cannot authenticate or reconstruct the original payload. A tool-level JSON-RPC error object refuses the whole transcript. Float values, duplicate object keys, non-object `params` or `result`, unknown roles, unknown tools, missing results, and reordered ids are refused. `--out-log` is removed at the start of a new conversion. The new log is staged in a hidden directory inside the `--out-log` parent directory, so the final publish step is a same-filesystem rename and never fails across mounts, and it is published only after checker `ACCEPT`. Failed, refused, rejected, or crashed conversions leave no output log, no staging directory, and no directory that the run created, and the CLI result reports `log_head` only for a published log. `--out-log` may not be the same file as the transcript or mapping input. `PYTHONPATH` must include the adapter, contract, writer, and checker package directories when invoking `python -m qorhub_adapter` directly.
