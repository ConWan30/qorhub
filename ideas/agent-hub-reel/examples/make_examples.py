"""Regenerate the EXAMPLE-ONLY ledger samples. Deterministic (Ed25519 is deterministic).

Run from the repo root:
  PYTHONPATH=ideas/agent-hub-reel:ideas/agent-hub-checker python3 ideas/agent-hub-reel/examples/make_examples.py
The head below is a placeholder, not a real commit.
"""

from pathlib import Path

from qorhub_reel.keys import ExampleKeyProvider
from qorhub_reel.ledger import REQUIRED_ITEMS, make_line

HERE = Path(__file__).resolve().parent
HEAD = "1" * 40


def build() -> bytes:
    kp = ExampleKeyProvider()
    data = b""
    for item in REQUIRED_ITEMS:
        data += make_line(data, {"task_id": "T-0106", "head_sha": HEAD, "item": item, "status": "PASS",
                                 "reason_code": "", "artifact_sha256": None, "signer_role": "QorVolution"}, kp)
    return data


if __name__ == "__main__":
    good = build()
    (HERE / "ledger.example.jsonl").write_bytes(good)
    lines = good.split(b"\n")
    lines[3] = lines[3].replace(b'"reason_code":""', b'"reason_code":"TAMPERED"')
    (HERE / "ledger.tampered.example.jsonl").write_bytes(b"\n".join(lines))
    print("wrote ledger.example.jsonl and ledger.tampered.example.jsonl (EXAMPLE-ONLY)")
