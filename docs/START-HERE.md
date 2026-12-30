# Check a record in 60 seconds

QorHub is an open, offline **Post-Quantum Cryptographic Agent Security Verification Standard** (see the [QorHub v2 Standard](architecture/QORHUB_V2_STANDARD.md), §1.1 and §2.4). It checks whether a signed agent work log, receipt or bundle has changed since it was signed, on your device, against keys you pin yourself. It can’t decide who won, judge fair play, approve a change or confirm someone’s identity. Match sidecars and QorTrio telemetry are the secondary Phase 3 showcase on the same kernel.

[Open QorHub](https://conwan30.github.io/qorhub/) and tap **Start here**. The original work log passes. Tap **Now change it** to try an edited copy. The signature no longer matches.

The sample uses an example key. For real records, get the expected key from a source you trust separately. A pass tells you what matched. It cannot tell you which person operated a controller or whether a reviewer approved the work.

## Which file do I have?

| Use this | When you want to… |
|---|---|
| [Work log](pilot/stage02/QUICKSTART.md) | Check the signed steps of a code change in order. |
| Match receipt | Check signatures on a match record. |
| [Match sidecar](pilot/stage02/LEAGUE-QUICKSTART.md) | Check extra match evidence tied to one receipt. |
| [Bundle](specs/QOR-BUNDLE-V1.md) | Check that several signed records belong together. |
| Key manifest | Supply the keys you trust for each part of a bundle. |
| Hash stamp | Compare a signed fingerprint with a particular record. |
| [Memory Ledger](specs/v2/QOR_MEMORY_LEDGER_V1.md) | Verify private agent memory integrity from a `memory_ledger_head` digest. |

## Which tool should I use?

- [Bring your own agent](BRING-YOUR-OWN-AGENT.md) — convert saved MCP or A2A calls into a signed example log.
- [Browser workbench](https://conwan30.github.io/qorhub/check/#mode-dock-h) — check a file locally without installing anything.
- Observatory — open **Go deeper** to see which parts of a sample agree.
- Scope cards — share a short result that states exactly what was checked.
- [Offline console](../ideas/agent-hub-console/index.html) — replay a log locally.
- [Command line or GitHub Action](../actions/qorhub-verify/README.md) — repeat a check in a project.
- [Issuer](../scripts/qorhub_issue.py) or [sidecar signer](../scripts/qorhub_issue_sidecar.py) — create signed records.
- [Packager](../scripts/qorhub_bundle.py) — prepare a bundle or list of trusted keys.
- [Rust core and bindings](../crates/) — embed checks in Rust, a browser, Python, C or Unreal Engine.
