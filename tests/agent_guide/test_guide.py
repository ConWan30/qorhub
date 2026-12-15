"""Run with Python 3.13 and Bash on PATH, independently of the package pins."""

import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "ideas/agent-hub-adapter/tests/fixtures"
WRAPPER = ROOT / "scripts/qorhub_adapt.sh"
GUIDE = (ROOT / "docs/BRING-YOUR-OWN-AGENT.md").read_text(encoding="utf-8")


class AgentGuide(unittest.TestCase):
    def test_prerequisites_before_conversion(self):
        for setup, code, reason in [
            ("PATH=", 2, "Python 3.13 is required as python3"),
            ('python3() { command python3 -S "$@"; }', 1, "cryptography with Ed25519 is required"),
        ]:
            with self.subTest(reason=reason):
                # -S omits installed site packages without changing the Python environment.
                proc = subprocess.run(
                    ["bash", "-c", setup + '\nsource scripts/qorhub_adapt.sh --help'],
                    cwd=ROOT, capture_output=True, text=True,
                )
                self.assertEqual(proc.returncode, code, proc.stderr)
                self.assertIn(reason, proc.stderr)
                self.assertEqual(proc.stdout, "")

    def test_copy_paste_examples(self):
        # Parse the documented arguments, without evaluating Markdown as shell code.
        blocks = re.findall(r"```bash\n(scripts/qorhub_adapt\.sh .*?)\n```", GUIDE, re.S)
        examples = re.findall(r"```jsonl\n(.*?)\n```", GUIDE, re.S)
        self.assertEqual((len(blocks), len(examples)), (2, 2))
        for protocol, count, block, example in zip(("mcp", "a2a"), (1, 3), blocks, examples):
            with self.subTest(protocol=protocol), tempfile.TemporaryDirectory(prefix="agent guide ") as td:
                work = Path(td)
                shutil.copyfile(FIXTURES / "mapping.json", work / "mapping.json")
                sample = FIXTURES / f"{protocol}-accept.jsonl"
                self.assertEqual(example, sample.read_text(encoding="utf-8").rstrip("\n"))
                args = shlex.split(block.replace("\\\n", " "))
                self.assertEqual(args[:2], ["scripts/qorhub_adapt.sh", protocol])
                args = [a.replace("$fixtures", FIXTURES.as_posix()).replace("$work", work.as_posix())
                        for a in args]
                out = work / f"{protocol}.jsonl"
                self.assertEqual(args[args.index("--out-log") + 1], out.as_posix())
                proc = subprocess.run(["bash", *args], cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                result = json.loads(proc.stdout)
                self.assertEqual((result["verdict"], result["exit_code"]), ("ACCEPT", 0))
                self.assertEqual((result["protocol"], result["events"]), (protocol, count))
                rows = out.read_bytes().splitlines()
                self.assertEqual(len(rows), count + 2)
                self.assertEqual(result["log_head"], f"{count + 1}:{hashlib.sha256(rows[-1]).hexdigest()}")

    def test_refusal_from_another_directory(self):
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run([
                "bash", WRAPPER.as_posix(), "mcp",
                "--transcript", (FIXTURES / "mcp-tool-error.jsonl").as_posix(),
                "--mapping", (FIXTURES / "mapping.json").as_posix(),
                "--repo-root", ROOT.as_posix(), "--out-log", "refused.jsonl",
            ], cwd=td, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 20, proc.stderr + proc.stdout)
            result = json.loads(proc.stdout)
            self.assertEqual((result["verdict"], result["exit_code"], result["code"]),
                             ("REFUSE", 20, "ADAPTER_TOOL_ERROR"))
            self.assertNotIn("log_head", result)
            self.assertFalse((Path(td) / "refused.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
