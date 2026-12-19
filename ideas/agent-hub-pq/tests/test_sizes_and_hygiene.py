"""Tests verifying measured sizes against vector bytes, crypto hashes, LF endings, and wording."""

from __future__ import annotations

import base64
import json
import re
import unittest
from pathlib import Path

from qorhub_pq.constants import SHA256_RE
from qorhub_pq.crypto_backend import get_backend_inventory
from qorhub_pq.strict_jcs import jcs_bytes
from qorhub_pq.vectors import DEFAULT_PIN_PATH, DEFAULT_VECTORS_PATH, _parse_vectors_jsonl, load_pin_digest, run_vectors

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
MEASURED_PATH = PACKAGE_ROOT / "scripts" / "measured_sizes.json"
SPEC_PATH = PACKAGE_ROOT / "SPEC-v0.7-draft.md"

# PLAN.md Rule 8 banned patterns (assembled from fragments so this test stays clean)
BANNED_PATTERNS = (
    re.compile(r"\b" + "prove" + r"n\b", re.IGNORECASE),
    re.compile(r"\b" + "prove" + r"s\b", re.IGNORECASE),
    re.compile("anti" + "-cheat", re.IGNORECASE),
    re.compile("verified" + r"\s+" + "skill", re.IGNORECASE),
    re.compile(r"\b" + "attest" + r"ed\b", re.IGNORECASE),
    re.compile(r"\b" + "attest" + r"ation\b", re.IGNORECASE),
    re.compile("who" + "-held", re.IGNORECASE),
    re.compile("proof" + "-of-human", re.IGNORECASE),
    re.compile(r"\bis\s+" + "Con" + r"\b"),
    re.compile(r"\b" + "prove" + r"nance\b", re.IGNORECASE),
    re.compile(r"\b" + "so" + r"ny\b", re.IGNORECASE),
    re.compile(r"\b" + "e" + r"a\b", re.IGNORECASE),
    re.compile(r"\b" + "acti" + r"vision\b", re.IGNORECASE),
    re.compile(r"\b" + "nov" + r"el\b", re.IGNORECASE),
    re.compile(r"\b" + "fir" + r"st\b", re.IGNORECASE),
)

LOCAL_USER_PATH_FRAGMENT = "C:\\" "Users\\" + "Contr"


def _b64u_len(raw: bytes) -> int:
    return len(base64.urlsafe_b64encode(raw).rstrip(b"="))


class SizesAndHygieneTests(unittest.TestCase):
    def test_measured_sizes_match_vector_payloads_and_spec(self) -> None:
        measured = json.loads(MEASURED_PATH.read_text(encoding="utf-8"))
        raw_jsonl = DEFAULT_VECTORS_PATH.read_bytes()
        vectors = {v["id"]: v for v in _parse_vectors_jsonl(raw_jsonl)}

        self.assertEqual(measured["vector_count"], len(vectors))
        self.assertEqual(measured["vectors_jsonl_bytes"], len(raw_jsonl))

        # Re-measure real Ed25519, ML-DSA-65, and Hybrid entries from vectors
        vec_map = {
            "ed25519": ("t11-verify-ed25519-accept", ("ed25519",)),
            "mldsa65": ("t13-verify-mldsa65-accept", ("mldsa65",)),
            "ed25519+mldsa65": ("t15-verify-hybrid-accept", ("ed25519", "mldsa65")),
            "mldsa87": ("t17-verify-mldsa87-accept", ("mldsa87",)),
            "slhdsa-shake-256s": ("t18-verify-slhdsa-256s-accept", ("slhdsa-shake-256s",)),
        }
        for suite_name, (vid, algs) in vec_map.items():
            vec = vectors[vid]
            pubkeys = vec["pubkeys"]
            sigs = vec["entry"]["sigs"]
            raw_pub_total = sum(len(bytes.fromhex(pubkeys[a])) for a in algs)
            raw_sig_total = sum(len(bytes.fromhex(sigs[a])) for a in algs)
            pub_hex_total = sum(len(pubkeys[a]) for a in algs)
            sig_hex_total = sum(len(sigs[a]) for a in algs)
            pub_b64u_total = sum(_b64u_len(bytes.fromhex(pubkeys[a])) for a in algs)
            sig_b64u_total = sum(_b64u_len(bytes.fromhex(sigs[a])) for a in algs)

            row = measured["suites"][suite_name]
            self.assertEqual(row["raw_pubkey_bytes"], raw_pub_total)
            self.assertEqual(row["raw_sig_bytes"], raw_sig_total)
            self.assertEqual(row["pubkey_hex_chars"], pub_hex_total)
            self.assertEqual(row["sig_hex_chars"], sig_hex_total)
            self.assertEqual(row["pubkey_b64u_chars"], pub_b64u_total)
            self.assertEqual(row["sig_b64u_chars"], sig_b64u_total)

            if "single_hop_jcs_bytes" in row:
                # Re-measure canonical JCS byte length of a single signed hop entry
                self.assertEqual(row["single_hop_jcs_bytes"], len(jcs_bytes(vec["entry"])))

        # Verify SPEC-v0.7-draft.md records the exact measured numbers
        spec_text = SPEC_PATH.read_text(encoding="utf-8")
        for suite_name in ("ed25519", "mldsa65", "ed25519+mldsa65"):
            row = measured["suites"][suite_name]
            for key in (
                "raw_pubkey_bytes",
                "raw_sig_bytes",
                "pubkey_hex_chars",
                "pubkey_b64u_chars",
                "sig_hex_chars",
                "sig_b64u_chars",
                "single_hop_jcs_bytes",
                "chain_18_entries_jsonl_bytes",
            ):
                self.assertIn(f"`{row[key]}`", spec_text)

    def test_crypto_runtime_inventory_matches_measured_hashes(self) -> None:
        measured = json.loads(MEASURED_PATH.read_text(encoding="utf-8"))
        rt = measured["crypto_runtime"]
        self.assertIsInstance(rt.get("node_version"), str)
        self.assertTrue(rt["node_version"])
        self.assertIsInstance(rt.get("openssl_version"), str)
        self.assertTrue(rt["openssl_version"])
        self.assertRegex(rt.get("node_exe_sha256", ""), SHA256_RE)

        spec_text = SPEC_PATH.read_text(encoding="utf-8")
        self.assertIn(rt["node_exe_sha256"], spec_text)

        # Current machine inventory is recorded as data and checked for structural well-formedness only
        # (different hosts/OSes run different Node/OpenSSL/cryptography patch versions and binaries).
        inv = get_backend_inventory()
        crypto_info = inv.get("cryptography")
        self.assertIsInstance(crypto_info, dict)
        if crypto_info.get("available", True):
            self.assertIsInstance(crypto_info.get("version"), str)
            self.assertTrue(crypto_info["version"])
            self.assertIsInstance(crypto_info.get("binary_sha256"), dict)
            for digest in crypto_info["binary_sha256"].values():
                self.assertRegex(digest, SHA256_RE)

        node_info = inv.get("nodejs")
        self.assertIsInstance(node_info, dict)
        if node_info.get("available", True):
            self.assertIsInstance(node_info.get("version"), str)
            self.assertTrue(node_info["version"])
            self.assertIsInstance(node_info.get("openssl"), str)
            self.assertTrue(node_info["openssl"])
            self.assertRegex(node_info.get("binary_sha256", ""), SHA256_RE)

        res = run_vectors(verify_expected=True)
        self.assertEqual(res["vectors_digest"], load_pin_digest(DEFAULT_PIN_PATH))

    def test_lf_only_no_bom_no_personal_paths_and_clean_wording(self) -> None:
        for path in sorted(PACKAGE_ROOT.rglob("*")):
            if path.is_dir():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            raw = path.read_bytes()
            rel = path.relative_to(PACKAGE_ROOT).as_posix()
            self.assertNotIn(b"\r", raw, f"CR byte found in {rel}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}")
            text = raw.decode("utf-8")
            self.assertNotIn(LOCAL_USER_PATH_FRAGMENT, text, f"local path leaked in {rel}")
            for pat in BANNED_PATTERNS:
                m = pat.search(text)
                self.assertIsNone(
                    m,
                    f"banned pattern {pat.pattern!r} matched {m.group(0)!r} in {rel}" if m else "",
                )


if __name__ == "__main__":
    unittest.main()
