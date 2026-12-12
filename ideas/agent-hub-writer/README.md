# qorhub-write

Standalone writer for QorHub v0.5 canonical JSONL logs. It is not wired into qor-loop operations. There is no network use and no `recover` command.

Runtime: Python standard library plus `cryptography`; the pre-append oracle is the sibling `qorhub_replay` tree. Startup refuses a checker-tree, schema-file, rule-registry, or rule-set-version digest mismatch.

Pinned committed-LF values: schema `c68ad8c7be0d47c7ccfd2b2bb7318f88c23c1e737d0b7855a9c71a39a295575b`, checker tree `d49761ca072d1ccb90ecea20c6f0483df738ddd5e58673b3dee103ac865e6a96`. File digests normalize CRLF and lone CR to LF before hashing so checkout newline settings do not create a second pin.

## CLI

`python -m qorhub_write init` creates seq 0 after `--confirm-pin` matches the candidate pin. The caller supplies the trust-root body with `--body-file` or `--trust-root-body-file`, plus `--key-provider`, `--ts-ms`, and `--idempotency-key`. Stdout order is pin, then `0:<sha256>`.

`python -m qorhub_write append` appends one entry. The caller supplies `--role`, `--entry-type`, `--task-id`, `--body-file`, `--key-provider`, `--ts-ms`, `--idempotency-key`, and the mandatory `--require-head`. A complete embedded owner assertion may be supplied in the body or overlaid with `--assertion-file`. Stdout is the new head.

`python -m qorhub_write head` prints the current complete head and refuses an empty log, torn tail, checker-rejected prefix, or sidecar mismatch. An empty or missing log exits 20 with `empty log; there is no head yet` or `log not found; there is no head yet` and prints nothing on stdout.

`--ts-ms` takes plain ASCII digits with an optional leading `-` (negatives were already accepted; the writer still enforces the safe-integer range). Underscores, whitespace, a leading `+`, and non-ASCII digits are refused by the argument parser with exit 2.

If `os.write`, `os.fsync`, the directory fsync, or the head sidecar update fails after the append started, the CLI exits 3 (unchanged) and says the line may already be on disk, in part or in full, and that the log should be checked before any retry. Refusals before the write still say `nothing was appended`.

Windows behavior is UNVERIFIED; see `WINDOWS.md`.

`--allow-example-keys` and `--test-skip-require-head` exist only for local fixtures. They are off by default and have no production custody meaning.

## MEASURED envelope on the T-0074 build machine

Measurements used the public single-entry API with full-prefix self-check, EXAMPLE-ONLY test keys, and `optional_checks="none"`:

| chain | entries | bytes | writer series seconds | final checker seconds | final exit |
| --- | ---: | ---: | ---: | ---: | ---: |
| examples | 18 | 18,544 | 1.3428 | 0.0479 | 0 |
| reseal | 29 | 28,519 | 2.9812 | 0.0716 | 0 |
| two-blast running sum | 19 | 20,008 | 1.4825 | 0.0513 | 0 |

The writer series cost includes each pre-append full-prefix replay. The caps remain the checker's ESTIMATED caps. The 1,000,000-entry cap is UNMEASURED as a writer workload and is not a supported size. Directory fsync semantics on Windows are UNKNOWN; POSIX directory fsync is attempted where available.
