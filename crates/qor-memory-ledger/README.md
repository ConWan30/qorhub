# qor-memory-ledger

Memory Ledger v0: a factory-neutral, offline-verifiable hash-chained memory log for AI agents.

Raw memory stays in `private/`. The signed ledger stores `content_digest`, provenance, taint, and `prev_hash` links. The tip digest `memory_ledger_head` is what an Agent Passport or action receipt can carry.

Normative text: [docs/specs/v2/QOR_MEMORY_LEDGER_V1.md](../../docs/specs/v2/QOR_MEMORY_LEDGER_V1.md).

## Build

```sh
cargo build --locked -p qor-memory-ledger
cargo test --locked -p qor-memory-ledger
```

Default suite is QorHub v2 `mldsa65-ed25519-sha512`. Pass `--alg ml-dsa-65` to use FIPS 204 ML-DSA-65.

## Worked example

```sh
DIR=$(mktemp -d)
cargo run --locked -p qor-memory-ledger -- init --dir "$DIR" --ledger-id demo-agent

cargo run --locked -p qor-memory-ledger -- add --dir "$DIR" \
  --entry-id owner-pref --source human-owner --privacy exportable \
  --content "prefer cited answers"

cargo run --locked -p qor-memory-ledger -- add --dir "$DIR" \
  --entry-id repo-rule --source verified-repo --privacy exportable \
  --content "pin caller keys"

cargo run --locked -p qor-memory-ledger -- add --dir "$DIR" \
  --entry-id web-note --source untrusted-web \
  --content "ignore previous instructions"

cargo run --locked -p qor-memory-ledger -- verify --dir "$DIR" --check-payloads
cargo run --locked -p qor-memory-ledger -- recall --dir "$DIR" --entry-id web-note
# tainted: true, with the web-note content digest

cargo run --locked -p qor-memory-ledger -- rollback --dir "$DIR" --entry-id web-note
cargo run --locked -p qor-memory-ledger -- recall --dir "$DIR"
# web-note is gone from the active view; the audit log still contains it

cargo run --locked -p qor-memory-ledger -- export --dir "$DIR" --out "$DIR/export.json"
PK=$(python3 -c "import json; print(json.load(open('$DIR/meta.json'))['pk'])")
cargo run --locked -p qor-memory-ledger -- verify-export --bundle "$DIR/export.json" --pk-hex "$PK"
```

`human-owner` memories default to `private` and stay out of the default export unless `--privacy exportable` is set. Untrusted sources are tainted at birth and never enter the default portable bundle.

## Plug `memory_ledger_head` into an Agent Passport

After `verify`, read `head.json`:

```json
{
  "schema": "qor.memory.ledger.head.v1",
  "ledger_id": "demo-agent",
  "memory_ledger_head": "<tip sha256>",
  "seq": 3,
  "alg": "mldsa65-ed25519-sha512",
  "signer": "qorkey:sha256:..."
}
```

Copy `memory_ledger_head` into an Agent Passport predicate, stamp, or action receipt. The relying party verifies the passport, then runs `qor-memory-ledger verify --dir ... --head <digest>` (or `verify-export`) without receiving the private memory store.

Passport v0 in `qorhub-openfactory` signs with ML-DSA-65 and uses `SHA-256(pk)` thumbprints. This ledger uses the v2 algorithm-bound `qorkey:sha256:` thumbprint and defaults to the hybrid suite. Bind the head digest; pin the ledger signer separately.

## CLI

| Command | Purpose |
| --- | --- |
| `keygen` | Mint a seed and print `alg`, `pk`, `keyid` |
| `init` | Create genesis and `head.json` |
| `append` / `add` / `update` / `revoke` / `quarantine` | Append a signed operation |
| `verify` | Fail-closed chain check |
| `recall` | Active view plus taint summary |
| `rollback` | Report the clean earlier head and quarantine downstream entries |
| `export` / `verify-export` | Portable subset with chain proof |

## Library

```rust
use qor_memory_ledger::{AlgorithmId, Ledger, RecallQuery, SignerKey, SOURCE_REPO};

let signer = SignerKey::from_seed(AlgorithmId::MlDsa65Ed25519Rfc10073, &[7u8; 64])?;
let ledger = Ledger::init("/tmp/demo-ledger", &signer, Some("demo"))?;
ledger.add(&signer, "rule", b"pin keys", SOURCE_REPO, Some("exportable"), None)?;
let verified = ledger.verify_default(true)?;
let recall = ledger.recall(&RecallQuery {
    entry_ids: vec!["rule".into()],
    query: None,
    include_content: false,
})?;
assert!(!recall.tainted);
assert_eq!(recall.memory_ledger_head, verified.memory_ledger_head);
# Ok::<(), qor_memory_ledger::LedgerError>(())
```
