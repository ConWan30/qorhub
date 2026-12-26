#!/usr/bin/env python3
"""Unit tests for Wave W5 (W5-SC-03) clean-export lint on qor.lounge.inbox.v1."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import lint_lounge_inbox_spec as linter  # noqa: E402


class TestLoungeInboxCleanExportLint(unittest.TestCase):
    def test_published_spec_and_vectors_are_clean(self):
        violations = linter.lint_repo(ROOT)
        self.assertEqual(violations, [], f"unexpected clean-export violations: {violations}")

    def test_lint_rejects_private_markers_and_banned_claims(self):
        bad_private = ("internal note from " + "Account " + "A on " + "qorhub" + "-private").encode("utf-8")
        v1 = linter.lint_text("docs/specs/v2/sample.md", bad_private)
        self.assertTrue(len(v1) >= 2, f"expected private markers flagged, got {v1}")

        bad_claim = ("this envelope is " + "tam" + "per" + "-proof and " + "guar" + "anteed").encode("utf-8")
        v2 = linter.lint_text("docs/specs/v2/sample.md", bad_claim)
        self.assertTrue(len(v2) >= 2, f"expected banned claims flagged, got {v2}")

        bad_bom = b"\xef\xbb\xbf{}\r\n"
        v3 = linter.lint_text("docs/specs/v2/sample.json", bad_bom)
        self.assertTrue(any("BOM" in s for s in v3))
        self.assertTrue(any("CRLF" in s for s in v3))
        extra_private = (
            "owner " + "Contra" + "vious via " + "QOR" + "CRYPTO in "
            + "/ho" + "me/user and " + "/work" + "space/tmp"
        ).encode("utf-8")
        v4 = linter.lint_text("docs/specs/v2/sample.md", extra_private)
        self.assertTrue(len(v4) >= 4, f"expected 4 extra private markers flagged, got {v4}")



if __name__ == "__main__":
    unittest.main()
