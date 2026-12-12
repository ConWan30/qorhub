# `agent-hub-tools` (`qorhub_tools`)

Standalone, offline-only utilities for deterministic QorHub workflows in `qor-loop`.

- **Pure Python stdlib only** — zero third-party dependencies, zero network access.
- **Byte rule (`jcs-strict-v1`)** — canonical RFC 8785 JCS UTF-8 serialization and strict JSON parsing.
- **Verdict map** — `0` -> `ACCEPT`, `1` -> `REFUSE`, `2` -> `ERROR`.
- **Line endings** — LF (`0x0A`) enforced via `.gitattributes`.

## Modules

- `qorhub_tools.jcs`: `jcs_dumps`, `jcs_bytes`, `parse_strict_json_bytes`, `parse_canonical_jcs_bytes`, `VERDICT_MAP`, `verdict_for_exit_code`, and `run_conformance_vectors`.
- `qorhub_tools.fingerprint`: `fingerprint_tree(...)`, `fingerprint_tree_json(...)`, `fingerprint_log(...)`, and `fingerprint_log_json(...)` produce deterministic JCS SHA-256 fingerprints over directory trees and hub logs (raw bytes, `log_head`, `hop` `output_digest`s, and cited outputs).
- `qorhub_tools.stub_lint`: `lint_stubs(paths)` and `lint_file(path)` use Python's `ast` module to flag `pass`, `...`, `raise NotImplementedError`, and docstring-only functions or methods.
- `qorhub_tools.vclock`: `VirtualClock` (`now_utc()`, `now_iso()`, `timestamp()`, `advance(seconds)`, `set_utc(...)`) provides a deterministic, thread-safe UTC clock for offline test suites.

## CLI Usage

Run from `ideas/agent-hub-tools` (or with `PYTHONPATH=ideas/agent-hub-tools`):

```bash
python -m qorhub_tools fingerprint <directory> [--exclude PATTERN] [--pretty]
python -m qorhub_tools fingerprint --log <log_path> [--pretty]
python -m qorhub_tools log-fingerprint <log_path> [--pretty]
python -m qorhub_tools stub-lint <path> [<path> ...] [--json]
python -m qorhub_tools run-vectors --vectors ../agent-hub-contract/vectors/conformance.v0.json --pin ../agent-hub-contract/vectors/conformance.v0.sha256
```

## Running Tests

From the repository root:

```bash
python -m unittest discover -s ideas/agent-hub-tools/tests -t ideas/agent-hub-tools/tests -v
```
