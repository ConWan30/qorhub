# Agent Hub UI Samples (EXAMPLE-ONLY)

These files are synthetic `EXAMPLE-ONLY` loop logs intended for testing offline
local-file loading (`file://` `<input type="file">`) in `ideas/agent-hub-ui/`.
They contain **only** synthetic example keys and **never** live keys, live logs,
or live operator credentials.

## Pinned EXAMPLE-ONLY Trust Root

- `trust_root_sha256`: `eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd`

## Generator Traceable Origin

- Generator commit SHA: `bf7321e6448464351de6f117315fc916f5721197` (claimed `T-0105` on `main`, loop tree identical to `f58fee3731942c742c4008b8140e79138c3f6a56`)
- Exact generator command:
  ```powershell
  PYTHONPATH="ideas/agent-hub-loop;ideas/agent-hub-writer;ideas/agent-hub-checker" python -m qorhub_loop --scenario happy --out <temp-dir>
  ```

## Directories

- [`clean-happy/`](clean-happy/) (`EXAMPLE-ONLY`):
  - `log.jsonl` and `summary.json` copied verbatim (LF line endings) from `--scenario happy --out <temp-dir>`.
  - `qorhub_replay.check_log_bytes(..., trust_root_pin=PIN, mode="v0.5-canonical", optional_checks="none")`:
    - `verdict`: `ACCEPT`
    - `exit_code`: `0`
    - `first_bad_seq`: `null`
    - `reject`: `null`
    - `log_head`: `seq 17` (`87360605dfbcfbe37f95b4fc92b867d9f58e658f3519e44ba7ecd5b044d90ae1`)

- [`tampered-happy/`](tampered-happy/) (`EXAMPLE-ONLY`, `TAMPERED-DEMO`):
  - `log.jsonl` copied from `clean-happy/log.jsonl` with **one deliberate nibble flip** in `"sig"` on `seq 16` (`entry_type: "approval"`), keeping canonical JSON structure and a valid subsequent `seq 17` (`advance`) line so fail-closed truncation/blocking is exercised.
  - `qorhub_replay.check_log_bytes(..., trust_root_pin=PIN, mode="v0.5-canonical", optional_checks="none")`:
    - `verdict`: `REJECT`
    - `exit_code`: `20`
    - `first_bad_seq`: `16`
    - `reject`: `{"seq": 16, "code": "BAD_SIGNATURE", "field_path": "/sig"}`
    - `log_head` (last trusted entry before failure): `seq 15` (`4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08`)
  - The UI viewer must fail closed: reject at `seq 16`, block `seq 16..17`, and **never** present approval or advance as approved.
