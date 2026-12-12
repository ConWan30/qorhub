# EXAMPLE-ONLY samples for agent-hub-reel

Everything here is sample data. Keys are EXAMPLE-ONLY. `1111...` heads are placeholders,
not real commits. Regenerate the ledger samples with `make_examples.py` (deterministic).

* `reel.script.{state,cli,ui_state}.example.json`: example reel scripts (each has a REFUSE step).
* `state_registry_example.py`: pure functions for the `state` adapter.
* `ui_state/*.json`: fixtures for the `ui_state` stub (`qorhub.reel.ui_state.v0`).
* `ledger.example.jsonl`: all nine required items PASS for head `1111...`.
  `ledger-check` requires a committed anchor, e.g. `--expected-len 9`. This file
  has no accompanying reel manifests, so `eligible` at this placeholder head
  reports `REEL_REPRODUCE_UNCONFIRMED` (it will not trust `REVIEW_VERDICT` without
  a matching `reproduces()` recompute).
* `ledger.tampered.example.jsonl`: line 3 edited after signing (fails `ledger-check`,
  even with `--expected-len 9`).
* `ledger.entry.example.json`: one unsigned entry for `ledger-append`.
