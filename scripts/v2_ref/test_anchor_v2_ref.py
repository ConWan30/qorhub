#!/usr/bin/env python3
"""Vector + mutation tests for scripts/v2_ref/anchor_v2_ref.py (stdlib)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import anchor_v2_ref as ref

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "docs" / "specs" / "v2" / "vectors" / "anchor_v2_vectors.json"
SCHEMAS = {
    "qor.anchor.v2": ROOT / "docs" / "specs" / "v2" / "schemas" / "qor.anchor.v2.schema.json",
    "qor.anchor_policy.v2": ROOT / "docs" / "specs" / "v2" / "schemas" / "qor.anchor_policy.v2.schema.json",
    "qor.x402.v2": ROOT / "docs" / "specs" / "v2" / "schemas" / "qor.x402.v2.schema.json",
}


def load_vectors():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def witnesses(doc, names):
    out = []
    for name in names:
        w = doc["witnesses"][name]
        out.append({
            "key_name": name,
            "sig_type": w["sig_type"],
            "public_key": base64.b64decode(w["public_key_b64"]),
        })
    return out


def run_vector(doc, vec):
    kind = vec["kind"]
    if kind == "checkpoint":
        return ref.verify_checkpoint_witnesses(
            vec["checkpoint_text"], witnesses(doc, vec["witnesses"]))
    if kind == "envelope":
        return ref.validate_hash_envelope(vec["envelope"])
    if kind == "receipt":
        return ref.validate_cose_receipt(vec["receipt"])
    if kind == "policy":
        return ref.evaluate_anchor_policy(vec["anchor"], vec["policy"])
    if kind == "x402":
        return ref.evaluate_x402_payment(
            vec["payment"], vec["mandate"],
            vec["session_spent_atomic"], vec["seen_nonces"])
    raise AssertionError(f"unknown vector kind: {kind}")


class TestVectorCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = load_vectors()

    def test_count_and_domains(self):
        vecs = self.doc["vectors"]
        self.assertEqual(self.doc["count"], len(vecs))
        self.assertGreaterEqual(len(vecs), 40)
        kinds = {v["kind"] for v in vecs}
        self.assertEqual(
            kinds, {"checkpoint", "envelope", "receipt", "policy", "x402"})
        names = [v["name"] for v in vecs]
        self.assertEqual(len(names), len(set(names)), "vector names unique")

    def test_all_vectors(self):
        for vec in self.doc["vectors"]:
            with self.subTest(vector=vec["name"]):
                if vec["expect"] == "PASS":
                    run_vector(self.doc, vec)
                else:
                    with self.assertRaises(ref.AnchorError):
                        run_vector(self.doc, vec)


class TestSchemas(unittest.TestCase):
    def test_schemas_strict_draft202012(self):
        for title, path in SCHEMAS.items():
            with self.subTest(schema=title):
                schema = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(
                    schema["$schema"],
                    "https://json-schema.org/draft/2020-12/schema")
                self.assertEqual(schema["title"], title)
                self.assertIs(schema["additionalProperties"], False)

                def walk(node):
                    if isinstance(node, dict):
                        if node.get("type") == "object" and "properties" in node:
                            self.assertIs(
                                node.get("additionalProperties"), False,
                                f"{title}: object schema not closed: {node}")
                        for v in node.values():
                            walk(v)
                    elif isinstance(node, list):
                        for v in node:
                            walk(v)

                walk(schema)

    def test_positive_docs_carry_schema_required_fields(self):
        doc = load_vectors()
        required = {
            "qor.anchor.v2": ["schema", "session_root_sha256", "anchored_epoch"],
            "qor.anchor_policy.v2": [
                "schema", "policy_id", "quorum", "trusted_c2sp_witnesses",
                "trusted_scitt_keys", "min_c2sp_cosignatures",
                "rail_b_chain_ids", "equivocation_action", "split_view_action"],
            "qor.x402.v2": [
                "schema", "x402_version", "resource_url", "mandate_sha256",
                "accepts", "idempotency_nonce", "tool_name"],
        }
        checked = 0
        for vec in doc["vectors"]:
            for field, schema_name in (("anchor", "qor.anchor.v2"),
                                       ("policy", "qor.anchor_policy.v2"),
                                       ("payment", "qor.x402.v2")):
                if field in vec:
                    for key in required[schema_name]:
                        self.assertIn(key, vec[field],
                                      f"{vec['name']}: {schema_name} missing {key}")
                    self.assertEqual(vec[field]["schema"], schema_name)
                    checked += 1
        self.assertGreater(checked, 10)


class TestRefBasics(unittest.TestCase):
    def test_cosignature_layout_constants(self):
        self.assertEqual(ref.COSIG_LEN[0x06], 2428)  # 8B ts + 2420B ML-DSA-44
        self.assertEqual(ref.COSIG_LEN[0x04], 72)     # 8B ts + 64B Ed25519
        self.assertEqual(ref.PK_LEN[0x06], 1312)
        self.assertEqual(ref.PK_LEN[0x04], 32)
        body = (1798000000).to_bytes(8, "big") + bytes(64)
        self.assertEqual(ref.check_cosignature(0x04, body), 1798000000)
        with self.assertRaises(ref.AnchorError):
            ref.check_cosignature(0x04, body[:-1])


class TestMutations(unittest.TestCase):
    """Load-bearing mutation checks: weaken a gate, expect rejection."""

    @classmethod
    def setUpClass(cls):
        cls.doc = load_vectors()
        cls.by_name = {v["name"]: v for v in cls.doc["vectors"]}

    def test_mutation_keyid_without_separator_rejected(self):
        # Mutated key_id (SHA-256 over name||pk, no 0x0A||type) must not
        # verify: rebuild the alpha line with the wrong kid and expect
        # verify_checkpoint_witnesses to fail closed.
        vec = self.by_name["cp_ok_two_witnesses"]
        alpha = witnesses(self.doc, ["witness-alpha"])[0]
        wrong = hashlib.sha256(
            b"witness-alpha" + alpha["public_key"]).digest()[:4]
        lines = vec["checkpoint_text"].split("\n")
        blob = base64.b64decode(lines[3].split(" ")[2])
        lines[3] = lines[3].split(" ")[0] + " witness-alpha " + base64.b64encode(
            wrong + blob[4:]).decode()
        with self.assertRaises(ref.AnchorError):
            ref.verify_checkpoint_witnesses(
                "\n".join(lines), witnesses(self.doc, vec["witnesses"]))

    def test_mutation_envelope_label3_rejected(self):
        env = copy.deepcopy(self.by_name["env_ok"]["envelope"])
        env["protected"]["3"] = "application/json"  # RFC 9995 S4 violation
        with self.assertRaises(ref.AnchorError):
            ref.validate_hash_envelope(env)

    def test_mutation_drop_railb_breaks_and_quorum(self):
        vec = self.by_name["pol_railab_both_ok"]
        anchor = copy.deepcopy(vec["anchor"])
        del anchor["rail_b"]
        with self.assertRaises(ref.AnchorError):
            ref.evaluate_anchor_policy(anchor, vec["policy"])
        # Control: the same anchor still satisfies a RailA-only policy.
        policy = copy.deepcopy(vec["policy"])
        policy["quorum"] = "RailA"
        ref.evaluate_anchor_policy(anchor, policy)

    def test_mutation_x402_ceiling_and_replay_rejected(self):
        vec = self.by_name["x_ok"]
        payment = copy.deepcopy(vec["payment"])
        payment["accepts"]["amount_atomic"] = "1001"  # per-call is 1000
        with self.assertRaises(ref.AnchorError):
            ref.evaluate_x402_payment(
                payment, vec["mandate"], "0", [])
        payment = copy.deepcopy(vec["payment"])
        with self.assertRaises(ref.AnchorError):
            ref.evaluate_x402_payment(
                payment, vec["mandate"], "0",
                [payment["idempotency_nonce"]])


if __name__ == "__main__":
    unittest.main()