"""Check reviewed bytes and outcomes without executing JavaScript or loading a verifier."""

import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "web/check/samples/stage01"
CASES = Path(__file__).with_name("expected.json")
CONFORMANCE = ROOT / "ideas/agent-hub-contract/vectors/conformance.v0.json"
EXPECTED_SHA = "385d1da484f4efdd405907aa109e321814719a9db2ea3ef4cc2e091dabea29eb"
CONFORMANCE_SHA = "3fae678afb8967dc313080c04ffa97d1f625aaf52065c4f81deefaecb9a04342"


def require_digest(name, data, expected):
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise AssertionError(
            f"STABLE drift in {name}: expected SHA-256 {expected}, got {actual}. "
            "Restore the frozen bytes or introduce a new version."
        )


class FormatFreeze(unittest.TestCase):
    def test_conformance_inputs_and_expected_verdicts(self):
        require_digest(CONFORMANCE.relative_to(ROOT).as_posix(),
                       CONFORMANCE.read_bytes(), CONFORMANCE_SHA)

    def test_one_byte_drift_is_rejected(self):
        # Only change an in-memory copy. Never rewrite the signed fixture.
        name = "pr-valid.jsonl"
        data = (SAMPLES / name).read_bytes()
        changed = bytes([data[0] ^ 1]) + data[1:]
        expected = hashlib.sha256(data).hexdigest()
        actual = hashlib.sha256(changed).hexdigest()
        with self.assertRaises(AssertionError) as error:
            require_digest(name, changed, expected)
        self.assertEqual(
            str(error.exception),
            f"STABLE drift in {name}: expected SHA-256 {expected}, got {actual}. "
            "Restore the frozen bytes or introduce a new version.",
        )

    def test_stage01_cases(self):
        manifest = CASES.read_bytes()
        require_digest("expected.json", manifest, EXPECTED_SHA)
        cases = json.loads(manifest)
        # The offline script joins split string literals. Read its data only.
        source = (SAMPLES / "samples.js").read_text(encoding="utf-8")
        payload = source.split("globalThis.QOR_STAGE01 = ", 1)[1].strip()
        embedded = json.loads(payload.removesuffix(";").replace('" + "', ""))
        for group, case in cases.items():
            with self.subTest(schema=case["schema"]):
                for variant, vector in case["inputs"].items():
                    name = vector["path"]
                    data = (SAMPLES / name).read_bytes()
                    require_digest(name, data, vector["sha256"])
                    self.assertEqual(embedded[group][variant].encode("utf-8"), data, name)
                for name, expected in case["support"].items():
                    require_digest(name, (SAMPLES / name).read_bytes(), expected)
                # Includes the example keys and parent bindings, excluding other modes.
                encoded = json.dumps(embedded[group], sort_keys=True, separators=(",", ":"))
                require_digest(f"samples.js/{group}", encoded.encode(), case["embedded_sha256"])


if __name__ == "__main__":
    unittest.main()
