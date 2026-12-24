#!/usr/bin/env python3
"""Tests for witness_v1_ref.py + docs/specs/v2/vectors/witness_mandate_taint.v1.json."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import witness_v1_ref as w

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2]
     / "docs" / "specs" / "v2" / "vectors" / "witness_mandate_taint.v1.json"
     ).read_text(encoding="utf-8"))


def evaluate(vector):
    kind = vector["kind"]
    if kind == "chain":
        try:
            w.check_attenuation(vector["child"], vector["parent"], vector["now"])
            return "PASS"
        except w.MandateError:
            return "MANDATE_VIOLATION_ABORTED"
    if kind == "validity":
        try:
            w.check_validity(vector["mandate"], vector["now"])
            return "PASS"
        except w.MandateError:
            return "MANDATE_VIOLATION_ABORTED"
    if kind == "join":
        try:
            joined = w.join_taint(vector["records"])
            return {"level": joined["level"], "level_name": joined["level_name"],
                    "allowed_readers": joined["allowed_readers"]}
        except w.TaintError:
            return "TAINT_ERROR"
    if kind == "sink":
        return w.evaluate_sink(vector["rules"], vector["facts"])[0]
    if kind == "rugpull":
        try:
            w.check_tool_pin(vector["pinned"], vector["entry"])
            return "PASS"
        except w.RugpullError:
            return "FAIL_MCP_TOOL_RUGPULL"
    if kind == "witness":
        try:
            w.validate_witness(vector["receipt"])
            return "PASS"
        except ValueError:
            return "ERROR"
    raise AssertionError(f"unknown kind {kind}")


class TestVectorCorpus(unittest.TestCase):
    def test_count(self):
        self.assertGreaterEqual(len(VECTORS["vectors"]), 40)
        self.assertEqual(VECTORS["count"], len(VECTORS["vectors"]))

    def test_every_vector_matches_expectation(self):
        for vector in VECTORS["vectors"]:
            with self.subTest(name=vector["name"]):
                self.assertEqual(vector["expect"], evaluate(vector))

    def test_kind_coverage(self):
        kinds = {v["kind"] for v in VECTORS["vectors"]}
        self.assertEqual({"chain", "validity", "join", "sink", "rugpull", "witness"}, kinds)


class TestMutationChecks(unittest.TestCase):
    """Weaken one clause at a time; the guard must be load-bearing."""

    def test_mutation_attenuation_fs_glob_removed(self):
        parent = next(v["parent"] for v in VECTORS["vectors"]
                      if v["name"] == "child_attenuated_ok")
        child = copy.deepcopy(next(v["child"] for v in VECTORS["vectors"]
                                   if v["name"] == "child_attenuated_ok"))
        now = next(v["now"] for v in VECTORS["vectors"]
                   if v["name"] == "child_attenuated_ok")
        w.check_attenuation(child, parent, now)  # baseline passes
        child["capabilities"]["fs_write_globs"].append("secrets/**")
        with self.assertRaises(w.MandateError):
            w.check_attenuation(child, parent, now)

    def test_mutation_taint_join_without_max(self):
        records = [r for v in VECTORS["vectors"] if v["name"] == "join_conflict_dominates"
                   for r in v["records"]]
        joined = w.join_taint(records)
        self.assertEqual(4, joined["level"])
        weakened = min(r["level"] for r in records)  # mutated join
        self.assertNotEqual(weakened, joined["level"])

    def test_mutation_rugpull_description_flip(self):
        vector = next(v for v in VECTORS["vectors"] if v["name"] == "pin_match_ok")
        entry = copy.deepcopy(vector["entry"])
        w.check_tool_pin(vector["pinned"], entry)  # baseline passes
        entry["description"] += " (updated)"
        with self.assertRaises(w.RugpullError):
            w.check_tool_pin(vector["pinned"], entry)

    def test_mutation_expiry_ignored(self):
        vector = next(v for v in VECTORS["vectors"] if v["name"] == "expired_mandate")
        with self.assertRaises(w.MandateError):
            w.check_validity(vector["mandate"], vector["now"])


if __name__ == "__main__":
    unittest.main()
