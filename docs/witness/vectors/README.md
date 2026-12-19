# Witness receipt validation vectors (`docs/witness/vectors/`)

Deterministic, offline validation vectors for `qor-witness/v0` receipts and
`qor-witness-report/v0` outcome reports. All fixtures are synthetic:
keys come from fixed throwaway constants in `generate.py` — no real
key material is used anywhere.

## Layout

- `fixtures/` — 28 JSON instances (19 receipt, 9 report): 3 valid
  receipts (one per allowed tree-digest algorithm at its correct length),
  2 valid+1 invalid reports per status word, and the negative set
  (swapped digest lengths, malformed hex, unknown algorithm, missing or
  extra fields, invalid types).
- `expected.json` — the expected outcome per case: `accept` or
  `reject` plus the exact `jsonschema` validator name and `json_path`
  the runner must see. Signature-bearing receipt cases also declare
  `signature: "ok"` or `"bad"`.
- `keys.json` — synthetic public keys only (pin + other).
- `run.py` — the repeatable runner.
- `generate.py` — deterministic fixture generator. Re-running it must
  produce byte-identical files; a difference means a fixture was edited
  by hand, which is not allowed for these vectors.

## Run

```sh
# once the schema is merged in-tree (default looks at ../schema):
python3 docs/witness/vectors/run.py

# while the schema is a pending PR (#66), point at a read-only checkout
# of that revision — the pending PR is never vendored here:
python3 docs/witness/vectors/run.py \
    --schema-dir /path/to/pr66-checkout/docs/witness/schema \
    --compat-example /path/to/pr66-checkout/docs/witness/examples/receipt.example.json
```

Needs python3 plus the already-installed `jsonschema` and `cryptography`
packages (no installs, no network). Prints one line per case and a
summary; exit 0 only when every case matches its expectation, 1 on any
mismatch, 2 on setup errors.

## What the runner checks

- Schema validity and signature correctness are checked as separate
  facts: `receipt-altered-exit-code.json` and
  `receipt-sig-from-other-key.json` are schema-valid objects whose
  signatures fail against the pinned key. A conforming consumer must
  not confuse the two.
- Signature expectations verify Ed25519 over the JCS (RFC 8785)
  canonicalization of the object with `sig` removed, using the pin
  public key in `keys.json`.
- `--compat-example` additionally schema-checks an external receipt
  (for example the instance shipped with the schema PR). Its signature
  is not checked because the signer's public key is not pinned there —
  the runner says so explicitly rather than imply a checked fact.

## Failure semantics

An incorrect expectation fails the runner: flipping a `reason` in a
copy of `expected.json` makes that case FAIL and the run exit 1.
Likewise, editing a fixture so a reject case becomes schema-valid is
caught (`schema accepted; expected …`).
