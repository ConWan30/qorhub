#!/usr/bin/env python3
"""Tests for lounge_a2a_v1_ref.py + lounge_a2a_v1_vectors.json (T-0279)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import lounge_a2a_v1_ref as lounge

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2]
     / "docs" / "specs" / "v2" / "vectors" / "lounge_a2a_v1_vectors.json"
     ).read_text(encoding="utf-8"))


def evaluate(vector):
    kind = vector["kind"]
    try:
        if kind == "negotiation":
            lounge.negotiate_extension(
                vector["extensions"], vector["caller_supported"],
                vector.get("header"))
            return "PASS"
        if kind == "sod_commit":
            lounge.check_sod_commit(
                vector["records"], vector["policy"], vector["artifact_sha256"])
            return "PASS"
        if kind == "policy":
            lounge.validate_sod_policy(vector["policy"])
            return "PASS"
        if kind == "high_risk":
            result = lounge.check_high_risk_gate(
                vector["action"], vector["policy"], vector.get("approval"))
            return result["state"]
        if kind == "taint_join":
            joined = lounge.join_swarm_taint(vector["local"], vector["incoming"])
            return {"max_tier": joined["max_tier"],
                    "allowed_readers": joined["allowed_readers"],
                    "hop_depth": joined["hop_depth"]}
        if kind == "taint_ingest":
            result = lounge.ingest_swarm_taint(
                vector["local"], vector.get("incoming"),
                vector["pinned_witness_key_ids"])
            return {"disposition": result["disposition"],
                    "max_tier": result["taint"]["max_tier"],
                    "allowed_readers": result["taint"]["allowed_readers"],
                    "hop_depth": result["taint"]["hop_depth"]}
        if kind == "hop_depth":
            lounge.check_hop_depth(vector["previous_hop_depth"], vector["incoming"])
            return "PASS"
        if kind == "schema":
            target = vector["target"]
            if target == "lounge":
                lounge.validate_lounge(vector["object"])
            elif target == "policy":
                lounge.validate_sod_policy(vector["object"])
            elif target == "swarm_taint":
                lounge.validate_swarm_taint(vector["object"])
            else:
                raise AssertionError(f"unknown schema target {target}")
            return "PASS"
    except lounge.LoungeError as err:
        return err.code
    raise AssertionError(f"unknown kind {kind}")


def by_name(name):
    for vector in VECTORS["vectors"]:
        if vector["name"] == name:
            return vector
    raise AssertionError(f"vector {name} missing")


class TestVectorCorpus(unittest.TestCase):
    def test_count_at_least_40(self):
        self.assertGreaterEqual(VECTORS["count"], 40)
        self.assertEqual(VECTORS["count"], len(VECTORS["vectors"]))

    def test_all_vectors(self):
        for vector in VECTORS["vectors"]:
            with self.subTest(vector=vector["name"]):
                self.assertEqual(evaluate(vector), vector["expect"])

    def test_required_cases_present(self):
        names = {v["name"] for v in VECTORS["vectors"]}
        for required in (
                "required_unsupported_caller",
                "valid_three_role_commit",
                "missing_reviewer",
                "reviewer_bound_to_other_artifact",
                "sybil_reviewer_uses_builder_root",
                "overlapping_controller_roots",
                "ci_workflow_without_approval_pauses",
                "approval_over_different_bytes",
                "join_raises_to_untrusted",
                "laundering_via_uninstrumented_agent",
                "hop_regression_rejected",
                "policy_required_roles_builder_only",
                "required_roles_missing_reviewer",
                "independent_branch_join_never_lowers_depth",
                "same_chain_hop_regression_quarantines",
                "root_key_registry_without_approval_pauses",
                "nested_key_registry_without_approval_pauses",
                "ci_workflow_newline_segment_without_approval_pauses",
                "key_registry_newline_segment_without_approval_pauses",
                "bare_globstar_newline_path_pauses"):
            self.assertIn(required, names)


class TestMutationChecks(unittest.TestCase):
    """Each mutation must flip at least one corpus verdict.

    A mutation that changes nothing means the corpus cannot catch the
    corresponding implementation regression.
    """

    def test_mutation_join_takes_min_tier(self):
        vector = by_name("join_raises_to_untrusted")
        original = lounge.TIER_RANK
        try:
            # Invert the lattice: max() now selects the lower tier.
            lounge.TIER_RANK = {name: -rank for name, rank in original.items()}
            mutated = evaluate(copy.deepcopy(vector))
        finally:
            lounge.TIER_RANK = original
        self.assertNotEqual(mutated, vector["expect"])

    def test_mutation_quarantine_disabled(self):
        vector = by_name("laundering_via_uninstrumented_agent")
        original = lounge.QUARANTINE_TIER
        try:
            lounge.QUARANTINE_TIER = "TRUSTED_OPERATOR"
            mutated = evaluate(copy.deepcopy(vector))
        finally:
            lounge.QUARANTINE_TIER = original
        self.assertNotEqual(mutated, vector["expect"])

    def test_mutation_policy_overlap_check_removed(self):
        vector = by_name("overlapping_controller_roots")
        original = lounge.check_policy_root_overlap
        try:
            lounge.check_policy_root_overlap = lambda policy: None
            mutated = evaluate(copy.deepcopy(vector))
        finally:
            lounge.check_policy_root_overlap = original
        self.assertNotEqual(mutated, vector["expect"])

    def test_mutation_missing_role_check_removed(self):
        # Simulate dropping policy validation: a two-role policy with
        # only those records would then pass the gate.
        vector = by_name("missing_reviewer")
        mutated_vector = copy.deepcopy(vector)
        mutated_vector["policy"]["required_roles"] = ["BUILDER", "WITNESS"]
        original = lounge.validate_sod_policy
        try:
            lounge.validate_sod_policy = lambda policy: None
            mutated = evaluate(mutated_vector)
        finally:
            lounge.validate_sod_policy = original
        self.assertNotEqual(mutated, vector["expect"])

    def test_mutation_required_role_floor_removed(self):
        vector = by_name("policy_required_roles_builder_only")
        original = lounge.REQUIRED_COMMIT_ROLES
        try:
            lounge.REQUIRED_COMMIT_ROLES = ()
            mutated = evaluate(copy.deepcopy(vector))
        finally:
            lounge.REQUIRED_COMMIT_ROLES = original
        self.assertNotEqual(mutated, vector["expect"])

    def test_mutation_ingest_hop_check_removed(self):
        vector = by_name("same_chain_hop_regression_quarantines")
        original = lounge.check_hop_depth
        try:
            lounge.check_hop_depth = lambda prev, incoming: None
            mutated = evaluate(copy.deepcopy(vector))
        finally:
            lounge.check_hop_depth = original
        self.assertNotEqual(mutated, vector["expect"])

    def test_mutation_glob_falls_back_to_fnmatch(self):
        # fnmatch "**/key-registry.json" misses the root file; the
        # defined glob semantics must not.
        import fnmatch
        vector = by_name("root_key_registry_without_approval_pauses")
        original = lounge.path_glob_match
        try:
            lounge.path_glob_match = fnmatch.fnmatchcase
            mutated = evaluate(copy.deepcopy(vector))
        finally:
            lounge.path_glob_match = original
        self.assertNotEqual(mutated, vector["expect"])


    def test_mutation_trailing_globstar_dot_without_dotall(self):
        # Pre-Round-3 trailing "**" used regex "." without DOTALL, so
        # an LF in a segment evaded protected directories. Simulate
        # that matcher: any LF-bearing path fails to match.
        for name in ("ci_workflow_newline_segment_without_approval_pauses",
                     "key_registry_newline_segment_without_approval_pauses",
                     "bare_globstar_newline_path_pauses"):
            vector = by_name(name)
            original = lounge.path_glob_match
            try:
                lounge.path_glob_match = (
                    lambda path, pattern: "\n" not in path
                    and original(path, pattern))
                mutated = evaluate(copy.deepcopy(vector))
            finally:
                lounge.path_glob_match = original
            self.assertNotEqual(mutated, vector["expect"], name)


if __name__ == "__main__":
    unittest.main()
