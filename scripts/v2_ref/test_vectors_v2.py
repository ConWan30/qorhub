#!/usr/bin/env python3
"""Tests for docs/specs/v2/vectors/conformance.v2.json (T-0257)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_and_check_vectors_v2 as gen

DATA = json.loads(gen.VECTORS.read_text(encoding="utf-8"))


class TestVectorSuite(unittest.TestCase):
    def test_count_and_quotas(self):
        vectors = DATA["vectors"]
        self.assertGreaterEqual(len(vectors), 105)
        counts = {}
        for row in vectors:
            counts[row["category"]] = counts.get(row["category"], 0) + 1
        for cat, quota in gen.QUOTAS.items():
            self.assertGreaterEqual(counts.get(cat, 0), quota, cat)

    def test_manifest_deterministic(self):
        self.assertEqual(gen.manifest(DATA["vectors"]), DATA["manifest_sha256"])
        self.assertEqual(gen.manifest(DATA["vectors"]),
                         gen.manifest(copy.deepcopy(DATA["vectors"])))

    def test_all_vectors_check_clean(self):
        self.assertEqual([], gen.check_vectors(DATA))

    def test_mutation_flipped_expectation_detected(self):
        # Mutation: corrupt one frozen anchor expectation; checker must fail.
        mutated = copy.deepcopy(DATA)
        for row in mutated["vectors"]:
            if row["name"] == "frozen_pae_anchor":
                row["expect"]["pae_sha256"] = "0" * 64
        mutated["manifest_sha256"] = gen.manifest(mutated["vectors"])
        failures = gen.check_vectors(mutated)
        self.assertTrue(any("PAE anchor" in f for f in failures), failures)

    def test_mutation_keyid_detected(self):
        # Mutation: swap a signer keyid for the wrong-alg thumbprint; the
        # alg-bound thumbprint check must catch it.
        mutated = copy.deepcopy(DATA)
        for row in mutated["vectors"]:
            if row["name"].startswith("signer_mldsa65"):
                row["expect"]["keyid"] = gen.ref.key_thumbprint(
                    "ml-dsa-65", bytes.fromhex(row["pk"]))
                break
        failures = gen.check_vectors(mutated)
        self.assertTrue(any("thumbprint" in f for f in failures), failures)

    def test_schema_shape(self):
        self.assertEqual("qorhub.conformance.v2", DATA["schema"])
        ids = [row["id"] for row in DATA["vectors"]]
        self.assertEqual(len(ids), len(set(ids)))
        for row in DATA["vectors"]:
            self.assertIn("expect", row)
            self.assertIn(row["category"], gen.QUOTAS)


if __name__ == "__main__":
    unittest.main()
