"""Acceptance & parity tests for QorHub offline file:// signed-log viewer (T-0105).

Covers:
  1. Clean checked-in sample (samples/clean-happy/log.jsonl) accepted by Python qorhub_replay.
  2. Tampered checked-in sample (samples/tampered-happy/log.jsonl) rejected by Python qorhub_replay.
  3. Headless Chrome file:// parity tests: JS window.QORHUB_VERIFIER agrees with Python
     qorhub_replay on clean, tampered, wrong-pin, invalid-pin, non-canonical, body-tamper,
     malformed JSON, and all 8 T-0091 fixtures; real <input type="file"> selection fails
     closed on tampered logs and never renders them as approved; 0 console/network errors;
     1440x1040 viewport fit; prefers-reduced-motion sync; static offline / wording / no-gold checks;
     MOCK approve/advance enable only on a fully checked ACCEPT loaded log and stay disabled
     on REJECT, HOLD, PARTIAL, INCOMPLETE, and fixture MOCK.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

UI_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = UI_DIR.parent.parent
CHECKER_ROOT = REPO_ROOT / "ideas" / "agent-hub-checker"
CHECKER_TESTS_ROOT = CHECKER_ROOT / "tests"
CONTRACT_ROOT = REPO_ROOT / "ideas" / "agent-hub-contract"
for _p in (CHECKER_ROOT, CHECKER_TESTS_ROOT, CONTRACT_ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from qorhub_contract.schema import load_and_validate_contract  # noqa: E402
from qorhub_contract.vectors import run_vectors as py_run_vectors  # noqa: E402
from qorhub_replay.checker import check_log_bytes  # noqa: E402
from qorhub_replay.strict_json import jcs_bytes  # noqa: E402
from stdlib_ed25519 import _BP, _L, _enc, _h_int, _mul  # noqa: E402

EXPECTED_VECTORS_DIGEST = "3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110"
VERIFY_CLI = UI_DIR / "verify_cli.mjs"

EXAMPLE_PIN = "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd"
CLEAN_LOG = UI_DIR / "samples" / "clean-happy" / "log.jsonl"
CLEAN_SUMMARY = UI_DIR / "samples" / "clean-happy" / "summary.json"
TAMPERED_LOG = UI_DIR / "samples" / "tampered-happy" / "log.jsonl"
INDEX_URL = UI_DIR.joinpath("index.html").resolve().as_uri()
FIXTURE_IDS = (
    "happy",
    "prefix",
    "no-approval",
    "wrong-commit-approval",
    "self-review",
    "stale-lease",
    "tripwire-advance",
    "gate-hold-advance",
)


def _find_chrome() -> str | None:
    candidates = [
        os.environ.get("CHROME_BIN", ""),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]
    for c in candidates:
        if c and pathlib.Path(c).is_file():
            return c
    return None


READY_PREDICATE_JS = (
    'Boolean(typeof document !== "undefined" && document.body '
    '&& document.body.getAttribute("data-qorhub-ready") === "true")'
)


def _is_transient_nav_error(exc: BaseException) -> bool:
    """Return True when DevTools eval fails transiently during navigation."""
    msg = str(exc)
    return (
        "Execution context was destroyed" in msg
        or "Cannot find context" in msg
    )


def _wait_for_ui_ready(
    eval_fn,
    timeout_s: float = 10.0,
    poll_s: float = 0.1,
) -> bool:
    """Poll READY_PREDICATE_JS until True or timeout, retrying transient nav errors."""
    t_end = time.time() + timeout_s
    while time.time() < t_end:
        try:
            if eval_fn(READY_PREDICATE_JS) is True:
                return True
        except Exception as exc:
            if not _is_transient_nav_error(exc):
                raise
        time.sleep(poll_s)
    return False


class _MiniCdpClient:
    """Minimal RFC 6455 WebSocket client over loopback for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str) -> None:
        assert ws_url.startswith("ws://")
        rest = ws_url[5:]
        host_port, path = rest.split("/", 1)
        host, port_s = host_port.split(":", 1)
        self.sock = socket.create_connection((host, int(port_s)), timeout=15)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET /{path} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake failed")
            buf += chunk
        header, self._rx_buf = buf.split(b"\r\n\r\n", 1)
        if b"101 " not in header.splitlines()[0]:
            raise RuntimeError(f"Bad WS status: {header!r}")
        self._msg_id = 0
        self.events: list[dict] = []

    def _recv_exact(self, n: int) -> bytes:
        while len(self._rx_buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("WebSocket closed")
            self._rx_buf += chunk
        out = self._rx_buf[:n]
        self._rx_buf = self._rx_buf[n:]
        return out

    def _recv_frame(self) -> tuple[int, bytes]:
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            if opcode == 0x09:  # ping
                self._send_frame(0x0A, payload)
                continue
            if opcode == 0x08:  # close
                raise EOFError("WebSocket close frame")
            return opcode, payload

    def _send_frame(self, opcode: int, data: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x80 | opcode])
        n = len(data)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked_data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked_data)

    def call(self, method: str, params: dict | None = None) -> dict:
        self._msg_id += 1
        mid = self._msg_id
        payload = json.dumps({"id": mid, "method": method, "params": params or {}}).encode("utf-8")
        self._send_frame(0x01, payload)
        while True:
            _, frame = self._recv_frame()
            msg = json.loads(frame.decode("utf-8"))
            if "id" not in msg:
                self.events.append(msg)
                continue
            if msg["id"] == mid:
                if "error" in msg:
                    raise RuntimeError(f"CDP error on {method}: {msg['error']}")
                return msg.get("result", {})

    def eval_js(self, expr: str):
        res = self.call(
            "Runtime.evaluate",
            {"expression": expr, "returnByValue": True, "awaitPromise": True},
        )
        if "exceptionDetails" in res:
            raise AssertionError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestSamplesPythonChecker(unittest.TestCase):
    def test_clean_sample_passes_python_checker(self) -> None:
        raw = CLEAN_LOG.read_bytes()
        self.assertNotIn(b"\r", raw, "clean sample must use LF line endings")
        report, exit_code = check_log_bytes(
            raw,
            trust_root_pin=EXAMPLE_PIN,
            mode="v0.5-canonical",
            optional_checks="none",
        )
        self.assertEqual(exit_code, 0)
        self.assertEqual(report["verdict"], "ACCEPT")
        self.assertIsNone(report["first_bad_seq"])
        self.assertIsNone(report["reject"])

    def test_tampered_sample_rejected_by_python_checker(self) -> None:
        raw = TAMPERED_LOG.read_bytes()
        self.assertNotIn(b"\r", raw, "tampered sample must use LF line endings")
        report, exit_code = check_log_bytes(
            raw,
            trust_root_pin=EXAMPLE_PIN,
            mode="v0.5-canonical",
            optional_checks="none",
        )
        self.assertEqual(exit_code, 20)
        self.assertEqual(report["verdict"], "REJECT")
        self.assertEqual(report["first_bad_seq"], 16)
        self.assertIsNotNone(report["reject"])
        self.assertEqual(report["reject"]["code"], "BAD_SIGNATURE")
        self.assertEqual(report["reject"]["field_path"], "/sig")

    def test_wait_for_ui_ready_handles_null_body_and_fails_closed(self) -> None:
        self.assertIn("document.body &&", READY_PREDICATE_JS)

        responses: list[object] = [
            False,
            AssertionError("JS exception: {'text': 'Execution context was destroyed'}"),
            True,
        ]
        seen_exprs: list[str] = []

        def fake_eval(expr: str):
            seen_exprs.append(expr)
            item = responses.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item

        self.assertTrue(_wait_for_ui_ready(fake_eval, timeout_s=1.0, poll_s=0.0))
        self.assertEqual(seen_exprs, [READY_PREDICATE_JS] * 3)

        self.assertFalse(_wait_for_ui_ready(lambda _e: False, timeout_s=0.02, poll_s=0.005))

        def unexpected_error(_expr: str):
            raise AssertionError("JS exception: {'text': 'ReferenceError: broken'}")

        with self.assertRaises(AssertionError):
            _wait_for_ui_ready(unexpected_error, timeout_s=1.0, poll_s=0.0)

    def test_browser_cleanup_closes_cdp_reaps_proc_and_removes_profile(self) -> None:
        events: list[str] = []

        class _FakeCdp:
            def close(self) -> None:
                events.append("cdp.close")

        class _FakeProc:
            def __init__(self, fail_wait: bool) -> None:
                self.fail_wait = fail_wait

            def terminate(self) -> None:
                events.append("proc.terminate")

            def wait(self, timeout: float | None = None) -> int:
                events.append(f"proc.wait:{timeout}")
                if self.fail_wait:
                    self.fail_wait = False
                    raise subprocess.TimeoutExpired(cmd="chrome", timeout=timeout or 5)
                return 0

            def kill(self) -> None:
                events.append("proc.kill")

        for fail_wait in (False, True):
            events.clear()
            tmp_profile = tempfile.mkdtemp(prefix="t0105-cleanup-test-")

            class _TempHarness(TestOfflineBrowserParityAndFailClosedUI):
                pass

            _TempHarness.cdp = _FakeCdp()
            _TempHarness.proc = _FakeProc(fail_wait=fail_wait)
            _TempHarness.user_data_dir = tmp_profile

            _TempHarness._cleanup_browser_resources()
            _TempHarness._cleanup_browser_resources()

            self.assertFalse(os.path.exists(tmp_profile))
            self.assertIsNone(_TempHarness.cdp)
            self.assertIsNone(_TempHarness.proc)
            self.assertIsNone(_TempHarness.user_data_dir)
            self.assertIn("cdp.close", events)
            self.assertIn("proc.terminate", events)
            if fail_wait:
                self.assertIn("proc.kill", events)


class TestStaticOfflineAndWordingGuards(unittest.TestCase):
    def test_no_gold_no_network_no_module_no_crlf_no_banned_words(self) -> None:
        code_files = [
            UI_DIR / "index.html",
            UI_DIR / "styles.css",
            UI_DIR / "app.js",
            UI_DIR / "verifier.js",
            UI_DIR / "verify_cli.mjs",
            UI_DIR / "schema_v04.js",
            UI_DIR / "platforms.js",
            UI_DIR / "platforms.json",
            UI_DIR / "contract.json",
        ]
        doc_files = [
            UI_DIR / "DESIGN.md",
            UI_DIR / "README.md",
            UI_DIR / "samples" / "README.md",
        ]
        banned_word_re = re.compile(
            r"\b(who-held|anti-cheat|attested|"
            + "attest" + "ation|"
            + r"proof-of-human|is Con|verified skill|proven|proves|provenance|VERIFIED MATCH|"
            + "nov" + "el|"
            + "fir" + "st|"
            + "so" + "ny|"
            + "e" + "a|"
            + "acti" + "vision"
            + r")\b",
            re.IGNORECASE,
        )

        for path in code_files:
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {path.name}")
            txt = raw.decode("utf-8")
            self.assertNotIn("e4c56d", txt.lower(), f"gold hex found in {path.name}")
            self.assertNotIn("http://", txt.lower(), f"http URL found in {path.name}")
            self.assertNotIn("https://", txt.lower(), f"https URL found in {path.name}")
            self.assertNotIn("fetch(", txt, f"fetch() found in {path.name}")
            self.assertNotIn("XMLHttpRequest", txt, f"XHR found in {path.name}")
            self.assertNotIn("WebSocket", txt, f"WebSocket found in {path.name}")
            m = banned_word_re.search(txt)
            self.assertIsNone(m, f"banned wording in {path.name}: {m}")

        html_txt = (UI_DIR / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('type="module"', html_txt)
        self.assertNotIn(" defer", html_txt)
        self.assertIn('<script src="fixtures.js"></script>', html_txt)
        self.assertIn('<script src="schema_v04.js"></script>', html_txt)
        self.assertIn('<script src="verifier.js"></script>', html_txt)
        self.assertIn('<script src="platforms.js"></script>', html_txt)
        self.assertIn('<script src="app.js"></script>', html_txt)

        plat_json = json.loads((UI_DIR / "platforms.json").read_text(encoding="utf-8"))
        for p in plat_json["platforms"]:
            accent = p.get("accent", "").lower()
            self.assertNotEqual(accent, "#e4c56d")
            self.assertNotEqual(accent, "#fcd34d")

        for path in doc_files:
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {path.name}")
            txt = raw.decode("utf-8")
            m = banned_word_re.search(txt)
            self.assertIsNone(m, f"banned wording in {path.name}: {m}")


class TestOfflineBrowserParityAndFailClosedUI(unittest.TestCase):
    cdp = None
    proc = None
    user_data_dir = None

    @classmethod
    def _cleanup_browser_resources(cls) -> None:
        cdp = getattr(cls, "cdp", None)
        cls.cdp = None
        if cdp is not None:
            try:
                cdp.close()
            except Exception:
                pass

        proc = getattr(cls, "proc", None)
        cls.proc = None
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
            except Exception:
                pass

        user_data_dir = getattr(cls, "user_data_dir", None)
        cls.user_data_dir = None
        if user_data_dir:
            shutil.rmtree(user_data_dir, ignore_errors=True)

    @classmethod
    def setUpClass(cls) -> None:
        cls.chrome_bin = _find_chrome()
        if not cls.chrome_bin:
            raise unittest.SkipTest("Chrome/Chromium binary not installed on host")
        cls.cdp = None
        cls.proc = None
        cls.user_data_dir = None
        try:
            cls.port = _pick_free_port()
            cls.user_data_dir = tempfile.mkdtemp(prefix="t0105-chrome-")
            cls.proc = subprocess.Popen(
                [
                    cls.chrome_bin,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-background-networking",
                    f"--remote-debugging-port={cls.port}",
                    f"--user-data-dir={cls.user_data_dir}",
                    "--window-size=1440,1040",
                    INDEX_URL,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            ws_url = None
            deadline = time.time() + 15.0
            while time.time() < deadline:
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=1.0)
                    try:
                        conn.request("GET", "/json")
                        resp = conn.getresponse()
                        if resp.status == 200:
                            targets = json.loads(resp.read().decode("utf-8"))
                            page = next((t for t in targets if t.get("type") == "page"), None)
                            if page:
                                ws_url = page["webSocketDebuggerUrl"]
                                break
                    finally:
                        conn.close()
                except Exception:
                    time.sleep(0.2)
            if not ws_url:
                raise RuntimeError("Could not connect to Chrome DevTools target")

            cls.cdp = _MiniCdpClient(ws_url)
            cls.cdp.call("Runtime.enable")
            cls.cdp.call("Log.enable")
            cls.cdp.call("Network.enable")
            cls.cdp.call("DOM.enable")
            cls.cdp.call(
                "Emulation.setDeviceMetricsOverride",
                {"width": 1440, "height": 1040, "deviceScaleFactor": 1, "mobile": False},
            )
            cls.cdp.call("Page.enable")
            cls.cdp.call("Page.navigate", {"url": INDEX_URL})

            if not _wait_for_ui_ready(cls.cdp.eval_js, timeout_s=10.0, poll_s=0.1):
                raise RuntimeError("UI failed to signal data-qorhub-ready=true on file://")
        except BaseException:
            cls._cleanup_browser_resources()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        cls._cleanup_browser_resources()

    def _assert_zero_errors_and_network(self) -> None:
        boot_errs = self.cdp.eval_js('document.body.getAttribute("data-boot-errors")')
        self.assertEqual(boot_errs, "0")
        for ev in self.cdp.events:
            m = ev.get("method", "")
            p = ev.get("params", {})
            if m == "Runtime.exceptionThrown":
                self.fail(f"Runtime exception in browser: {p}")
            if m == "Log.entryAdded":
                if p.get("entry", {}).get("level") == "error":
                    self.fail(f"Browser console error: {p}")
            if m == "Network.requestWillBeSent":
                url = p.get("request", {}).get("url", "")
                if not url.startswith("file://") and not url.startswith("data:"):
                    self.fail(f"Non-offline network request detected: {url}")

    def test_01_js_verifier_parity_with_python_checker(self) -> None:
        clean_raw = CLEAN_LOG.read_bytes()
        clean_lines = clean_raw[:-1].split(b"\n")

        # Mutate body of seq 5 cleanly in JCS while keeping original sig -> BAD_SIGNATURE at seq 5
        e5 = json.loads(clean_lines[5].decode("utf-8"))
        e5["ts_ms"] += 1
        lines_body_tamper = list(clean_lines)
        lines_body_tamper[5] = jcs_bytes(e5)
        body_tamper_raw = b"\n".join(lines_body_tamper) + b"\n"

        # Non-canonical whitespace added to seq 1 -> NON_CANONICAL_LINE at seq 1
        lines_ws = list(clean_lines)
        lines_ws[1] = b" " + lines_ws[1]
        ws_raw = b"\n".join(lines_ws) + b"\n"

        # Truncated mid-line JSON at seq 3 -> PARSE_ERROR at seq 3
        trunc_raw = b"\n".join(clean_lines[:3] + [clean_lines[3][:40]]) + b"\n"

        cases = [
            ("clean-happy", clean_raw, EXAMPLE_PIN),
            ("tampered-sig-16", TAMPERED_LOG.read_bytes(), EXAMPLE_PIN),
            ("wrong-pin", clean_raw, "1" * 64),
            ("non-canonical-seq1", ws_raw, EXAMPLE_PIN),
            ("body-tamper-seq5", body_tamper_raw, EXAMPLE_PIN),
            ("truncated-seq3", trunc_raw, EXAMPLE_PIN),
        ]
        for sc in FIXTURE_IDS:
            fpath = UI_DIR / "fixtures" / sc / "log.jsonl"
            cases.append((f"fixture-{sc}", fpath.read_bytes(), EXAMPLE_PIN))

        for label, log_bytes, pin in cases:
            py_rep, py_exit = check_log_bytes(
                log_bytes,
                trust_root_pin=pin,
                mode="v0.5-canonical",
                optional_checks="none",
            )
            b64 = base64.b64encode(log_bytes).decode("ascii")
            js_out = self.cdp.eval_js(
                f"""(function(){{
                  var raw = Uint8Array.from(atob({json.dumps(b64)}), function(c){{ return c.charCodeAt(0); }});
                  return window.QORHUB_VERIFIER.checkLogBytes(raw, {{ trustRootPin: {json.dumps(pin)}, mode: "v0.5-canonical", optionalChecks: "none" }});
                }})()"""
            )
            js_rep = js_out["report"]
            self.assertEqual(js_out["exit_code"], py_exit, f"exit mismatch on {label}")
            self.assertEqual(js_rep["verdict"], py_rep["verdict"], f"verdict mismatch on {label}")
            self.assertEqual(js_rep["first_bad_seq"], py_rep["first_bad_seq"], f"first_bad_seq mismatch on {label}")
            self.assertEqual(js_rep["reject"], py_rep["reject"], f"reject mismatch on {label}")
            self.assertEqual(js_rep["log_head"], py_rep["log_head"], f"log_head mismatch on {label}")
            self.assertEqual(
                [(t["task_id"], t["verdict"], t["codes"]) for t in js_rep["tasks"]],
                [(t["task_id"], t["verdict"], t["codes"]) for t in py_rep["tasks"]],
                f"tasks mismatch on {label}",
            )

        # Invalid pin string must fail closed in JS verifier
        invalid_pin_res = self.cdp.eval_js(
            f"""(function(){{
              var raw = Uint8Array.from(atob({json.dumps(base64.b64encode(clean_raw).decode('ascii'))}), function(c){{ return c.charCodeAt(0); }});
              return window.QORHUB_VERIFIER.checkLogBytes(raw, {{ trustRootPin: "not-a-pin" }});
            }})()"""
        )
        self.assertEqual(invalid_pin_res["exit_code"], 20)
        self.assertEqual(invalid_pin_res["report"]["verdict"], "REJECT")
        self.assertEqual(invalid_pin_res["report"]["first_bad_seq"], 0)
        self._assert_zero_errors_and_network()

    def test_02_real_file_input_clean_and_tampered_fail_closed_ui(self) -> None:
        self.cdp.events.clear()
        doc = self.cdp.call("DOM.getDocument", {"depth": -1})
        inp_node = self.cdp.call(
            "DOM.querySelector",
            {"nodeId": doc["root"]["nodeId"], "selector": "#logFileInput"},
        )
        node_id = inp_node["nodeId"]

        # 1) Load clean sample log.jsonl + summary.json
        self.cdp.call(
            "DOM.setFileInputFiles",
            {"nodeId": node_id, "files": [str(CLEAN_LOG), str(CLEAN_SUMMARY)]},
        )
        deadline = time.time() + 5.0
        while time.time() < deadline:
            badge = self.cdp.eval_js('document.getElementById("verdictBadge").textContent')
            if badge == "ACCEPT · EXIT 0" and self.cdp.eval_js(
                'document.getElementById("modeLoadedBtn").classList.contains("is-active")'
            ):
                break
            time.sleep(0.1)

        state_clean = self.cdp.eval_js(
            """({
              badge: document.getElementById("verdictBadge").textContent,
              loadedActive: document.getElementById("modeLoadedBtn").classList.contains("is-active"),
              nodeCount: document.querySelectorAll(".chain-node[data-seq]").length,
              rejectLocked: document.getElementById("heroStage").classList.contains("is-reject-locked"),
              approveDisabled: document.getElementById("mockApproveBtn").disabled,
              scrollW: document.documentElement.scrollWidth,
              scrollH: document.documentElement.scrollHeight
            })"""
        )
        self.assertEqual(state_clean["badge"], "ACCEPT · EXIT 0")
        self.assertTrue(state_clean["loadedActive"])
        self.assertEqual(state_clean["nodeCount"], 18)
        self.assertFalse(state_clean["rejectLocked"])
        self.assertFalse(state_clean["approveDisabled"])
        self.assertLessEqual(state_clean["scrollW"], 1440)

        # 2) Load TAMPERED sample alongside clean summary.json -> MUST fail closed and NEVER trust summary.json!
        self.cdp.call(
            "DOM.setFileInputFiles",
            {"nodeId": node_id, "files": [str(TAMPERED_LOG), str(CLEAN_SUMMARY)]},
        )
        deadline = time.time() + 5.0
        while time.time() < deadline:
            badge = self.cdp.eval_js('document.getElementById("verdictBadge").textContent')
            if "REJECT" in badge:
                break
            time.sleep(0.1)

        state_tamp = self.cdp.eval_js(
            """({
              badge: document.getElementById("verdictBadge").textContent,
              refusal: document.getElementById("refusalChip").textContent,
              deadbolt: document.getElementById("chainDeadboltLabel").textContent,
              rejectLocked: document.getElementById("heroStage").classList.contains("is-reject-locked"),
              rejectedNodes: document.querySelectorAll(".chain-node.is-rejected-node").length,
              untrustedTailNodes: document.querySelectorAll(".chain-node.is-untrusted-tail").length,
              prefixNodes: document.querySelectorAll(".chain-node.is-prefix-node").length,
              approvedOrAdvanceNodes: document.querySelectorAll(".chain-node.is-advance-node, .chain-node.is-mock-node").length,
              approveDisabled: document.getElementById("mockApproveBtn").disabled,
              advanceDisabled: document.getElementById("mockAdvanceBtn").disabled,
              gateText: document.getElementById("gatePill").textContent,
              scrollW: document.documentElement.scrollWidth,
              scrollH: document.documentElement.scrollHeight
            })"""
        )
        self.assertEqual(state_tamp["badge"], "REJECT · EXIT 20")
        self.assertIn("BAD_SIGNATURE", state_tamp["refusal"])
        self.assertIn("16", state_tamp["deadbolt"])
        self.assertIn("BAD_SIGNATURE", state_tamp["deadbolt"])
        self.assertTrue(state_tamp["rejectLocked"])
        self.assertEqual(state_tamp["prefixNodes"], 16)
        self.assertEqual(state_tamp["rejectedNodes"], 1)
        self.assertEqual(state_tamp["untrustedTailNodes"], 1)
        self.assertEqual(state_tamp["approvedOrAdvanceNodes"], 0)
        self.assertTrue(state_tamp["approveDisabled"])
        self.assertTrue(state_tamp["advanceDisabled"])
        self.assertEqual(state_tamp["gateText"], "REJECTED · BLOCKED")
        self.assertLessEqual(state_tamp["scrollW"], 1440)

        # 3) Switch back to Fixtures mode without network reload; check scenarios & hashchange
        self.cdp.eval_js('document.getElementById("modeFixturesBtn").click()')
        self.assertEqual(self.cdp.eval_js('document.getElementById("verdictBadge").textContent'), "ACCEPT · EXIT 0")
        self.assertTrue(self.cdp.eval_js('document.getElementById("mockApproveBtn").disabled'), "fixture MOCK must keep MOCK approve disabled")
        self.assertTrue(self.cdp.eval_js('document.getElementById("mockAdvanceBtn").disabled'), "fixture MOCK must keep MOCK advance disabled")
        self.cdp.eval_js('location.hash = "#scenario=tripwire-advance&reduced=1"')
        time.sleep(0.15)
        self.assertEqual(self.cdp.eval_js('document.getElementById("verdictBadge").textContent'), "HOLD · EXIT 10")
        self.assertTrue(self.cdp.eval_js('document.getElementById("mockApproveBtn").disabled'))
        self.assertTrue(self.cdp.eval_js('document.getElementById("mockAdvanceBtn").disabled'))
        self.assertTrue(self.cdp.eval_js('document.body.classList.contains("reduced-motion")'))
        self.cdp.eval_js('location.hash = "#scenario=happy&step=17&reduced=0"')
        time.sleep(0.15)
        self.assertFalse(self.cdp.eval_js('document.body.classList.contains("reduced-motion")'))
        self.assertTrue(self.cdp.eval_js('document.getElementById("mockApproveBtn").disabled'))
        self._assert_zero_errors_and_network()

    def test_03_platform_mapping_covers_all_known_actors(self) -> None:
        self.cdp.events.clear()
        expected = {
            "AG-MAIN": "antigravity",
            "AG-SCOUT": "antigravity",
            "DEVIN-MAIN": "devin-desktop",
            "DEVIN-SCOUT": "devin-desktop",
            "DEVIN-DATA": "devin-desktop",
            "DEVIN-BACKUP": "devin-desktop",
            "DEVIN-PRODUCT": "devin-desktop",
            "DEVIN-TOOLS": "devin-desktop",
            "DEVIN-COS": "devin-desktop",
            "DEVIN-WRITER": "devin-desktop",
            "QorVolution": "grok-bot",
            "QorEng": "grok-bot",
            "QorProof": "grok-bot",
            "QorData": "grok-bot",
            "Con": "con-gate",
        }
        resolved = self.cdp.eval_js(
            f"""(function(){{
              var actors = {json.dumps(list(expected.keys()))};
              var out = {{}};
              for (var i = 0; i < actors.length; i += 1) {{
                var p = window.QORHUB_PLATFORMS.resolveActor(actors[i]);
                out[actors[i]] = {{ id: p.id, name: p.name, accent: (p.accent || "").toLowerCase() }};
              }}
              return out;
            }})()"""
        )
        for actor, plat_id in expected.items():
            self.assertEqual(resolved[actor]["id"], plat_id, f"actor {actor} mapped to wrong platform")
            self.assertNotEqual(resolved[actor]["name"], "UNKNOWN")
            self.assertNotEqual(resolved[actor]["accent"], "#e4c56d")
            self.assertNotEqual(resolved[actor]["accent"], "#fcd34d")

        # Data-extensible: pushing a new platform row adds a lane and resolves its actor with zero code changes.
        ext_res = self.cdp.eval_js(
            """(function(){
              var extra = { id: "temp-custom", name: "Custom Test", subtitle: "ext", accent: "#60a5fa", accent_bg: "rgba(96,165,250,0.14)", icon: "unknown", actors: ["CUSTOM-BOT-9"] };
              window.QORHUB_PLATFORMS.platforms.unshift(extra);
              var r = window.QORHUB_PLATFORMS.resolveActor("CUSTOM-BOT-9");
              window.QORHUB_PLATFORMS.platforms.shift();
              return r.id;
            })()"""
        )
        self.assertEqual(ext_res, "temp-custom")
        self._assert_zero_errors_and_network()

    def test_04_unmapped_actors_render_unknown_and_no_prefix_heuristics(self) -> None:
        self.cdp.events.clear()
        unmapped = [
            "BROKER", "MANAGER", "SPEC-A", "BUILDER-B", "REVIEWER-C", "GATE", "RUNNER",
            "VENDOR_A", "DESKTOP_APP_Y", "API_FRAMEWORK_Z",
            "DEVIN-UNLISTED", "AG-UNLISTED", "QorFake", "", None,
        ]
        res = self.cdp.eval_js(
            f"""(function(){{
              var xs = {json.dumps(unmapped)};
              var out = [];
              for (var i = 0; i < xs.length; i += 1) {{
                var p = window.QORHUB_PLATFORMS.resolveActor(xs[i]);
                out.push([xs[i], p.id, p.name]);
              }}
              return out;
            }})()"""
        )
        for raw, pid, pname in res:
            self.assertEqual(pid, "unknown", f"unmapped actor {raw!r} must resolve to unknown")
            self.assertEqual(pname, "UNKNOWN", f"unmapped actor {raw!r} must render UNKNOWN")

        # On clean fixtures, all 18 entries map to UNKNOWN lane (never Antigravity / Devin / Grok Bot / Con)
        lane_counts = self.cdp.eval_js(
            """(function(){
              var cards = document.querySelectorAll(".lane-card[data-platform-id]");
              var m = {};
              for (var i = 0; i < cards.length; i += 1) {
                m[cards[i].getAttribute("data-platform-id")] = cards[i].querySelector(".lane-count").textContent;
              }
              return m;
            })()"""
        )
        self.assertEqual(lane_counts.get("unknown"), "18 entries")
        for named in ("antigravity", "devin-desktop", "grok-bot", "con-gate"):
            self.assertEqual(lane_counts.get(named), "0 entries")

        # Toggle MOCK handoff preview ON -> shows visible MOCK / UNSIGNED warning banner and cross-platform arrows
        self.cdp.eval_js('document.getElementById("mockLaneDemoBtn").click()')
        mock_ui = self.cdp.eval_js(
            """({
              banner: document.getElementById("mockLaneBanner").textContent,
              bannerHidden: document.getElementById("mockLaneBanner").classList.contains("is-hidden"),
              crossArrows: document.querySelectorAll(".handoff-arrow.is-cross").length,
              summary: document.getElementById("handoffSummaryText").textContent
            })"""
        )
        self.assertFalse(mock_ui["bannerHidden"])
        self.assertIn("MOCK", mock_ui["banner"])
        self.assertIn("UNSIGNED", mock_ui["banner"])
        self.assertGreaterEqual(mock_ui["crossArrows"], 4)
        self.cdp.eval_js('document.getElementById("mockLaneDemoBtn").click()')
        self._assert_zero_errors_and_network()

    def test_05_phone_390px_layout_and_reduced_motion(self) -> None:
        self.cdp.events.clear()
        self.cdp.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True},
        )
        self.cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": "reduce"}]})
        # Chromium delivers media changes asynchronously, sometimes after the next frame.
        _wait_for_ui_ready(
            lambda _expr: self.cdp.eval_js('document.body.classList.contains("reduced-motion")'),
            timeout_s=5.0,
            poll_s=0.05,
        )
        mobile_metrics = self.cdp.eval_js(
            """({
              scrollW: document.documentElement.scrollWidth,
              innerW: window.innerWidth,
              reducedBody: document.body.classList.contains("reduced-motion"),
              laneCount: document.querySelectorAll(".lane-card").length
            })"""
        )
        self.cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": "no-preference"}]})
        self.cdp.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": 1440, "height": 1040, "deviceScaleFactor": 1, "mobile": False},
        )
        self.assertLessEqual(mobile_metrics["scrollW"], 390)
        self.assertTrue(mobile_metrics["reducedBody"])
        self.assertEqual(mobile_metrics["laneCount"], 5)
        self._assert_zero_errors_and_network()

    def test_06_mock_controls_only_on_full_accept_loaded_log(self) -> None:
        """MOCK approve/advance enable only on a fully checked ACCEPT loaded log.

        Disabled on REJECT, HOLD, PARTIAL, INCOMPLETE, mid-chain prefixes, and fixture MOCK.
        """
        self.cdp.events.clear()

        def btn_state():
            return self.cdp.eval_js(
                """({
                  badge: document.getElementById("verdictBadge").textContent,
                  fixtures: document.getElementById("modeFixturesBtn").classList.contains("is-active"),
                  loaded: document.getElementById("modeLoadedBtn").classList.contains("is-active"),
                  approveDisabled: document.getElementById("mockApproveBtn").disabled,
                  advanceDisabled: document.getElementById("mockAdvanceBtn").disabled,
                  holdDisabled: document.getElementById("mockHoldBtn").disabled
                })"""
            )

        def wait_state(pred, timeout=5.0):
            deadline = time.time() + timeout
            last = None
            while time.time() < deadline:
                last = btn_state()
                if pred(last):
                    return last
                time.sleep(0.1)
            self.fail("timeout waiting for state; last=%r" % (last,))

        def wait_badge(pred, timeout=5.0):
            return wait_state(lambda s: pred(s["badge"]), timeout=timeout)["badge"]

        def load_files(paths):
            doc = self.cdp.call("DOM.getDocument", {"depth": -1})
            inp = self.cdp.call(
                "DOM.querySelector",
                {"nodeId": doc["root"]["nodeId"], "selector": "#logFileInput"},
            )
            self.cdp.call("DOM.setFileInputFiles", {"nodeId": inp["nodeId"], "files": [str(p) for p in paths]})

        # Predicate unit checks, including PARTIAL (the file:// UI uses optional_checks=none,
        # so a PARTIAL report is injected here rather than produced from a shipped sample).
        pred = self.cdp.eval_js(
            """(function(){
              var fn = window.QORHUB_UI && window.QORHUB_UI.mockControlsEnabled;
              if (typeof fn !== "function") return { missing: true };
              var acceptModel = { isLoaded: true, report: { verdict: "ACCEPT", first_bad_seq: null }, entries: [{seq:0},{seq:1}] };
              return {
                missing: false,
                acceptEnd: fn(acceptModel, 1),
                acceptMid: fn(acceptModel, 0),
                reject: fn({ isLoaded: true, report: { verdict: "REJECT", first_bad_seq: 16 }, entries: [{seq:0}] }, 0),
                hold: fn({ isLoaded: true, report: { verdict: "HOLD", first_bad_seq: null }, entries: [{seq:0}] }, 0),
                partial: fn({ isLoaded: true, report: { verdict: "PARTIAL", first_bad_seq: null }, entries: [{seq:0}] }, 0),
                incomplete: fn({ isLoaded: true, report: { verdict: "INCOMPLETE", first_bad_seq: null }, entries: [{seq:0}] }, 0),
                fixtureMock: fn({ isLoaded: false, report: { verdict: "ACCEPT", first_bad_seq: null }, entries: [{seq:0},{seq:1}] }, 1),
                noModel: fn(null, 0)
              };
            })()"""
        )
        self.assertFalse(pred.get("missing"), "window.QORHUB_UI.mockControlsEnabled missing")
        self.assertTrue(pred["acceptEnd"])
        self.assertFalse(pred["acceptMid"])
        self.assertFalse(pred["reject"])
        self.assertFalse(pred["hold"])
        self.assertFalse(pred["partial"])
        self.assertFalse(pred["incomplete"])
        self.assertFalse(pred["fixtureMock"])
        self.assertFalse(pred["noModel"])

        # platforms.js mock-handoff action strings must match platforms.json
        json_steps = json.loads((UI_DIR / "platforms.json").read_text())["mock_handoff_demo"]["steps"]
        js_steps = self.cdp.eval_js("window.QORHUB_PLATFORMS.mock_handoff_demo.steps")
        self.assertEqual(
            [(s["seq"], s["actor"], s["action"]) for s in js_steps],
            [(s["seq"], s["actor"], s["action"]) for s in json_steps],
        )

        # UI: fixture MOCK (happy ACCEPT in Fixtures mode) keeps controls disabled
        self.cdp.eval_js('location.hash = "#mode=fixtures&scenario=happy&step=17&reduced=0"')
        time.sleep(0.2)
        st = btn_state()
        self.assertEqual(st["badge"], "ACCEPT · EXIT 0")
        self.assertTrue(st["fixtures"])
        self.assertTrue(st["approveDisabled"], "fixture MOCK ACCEPT must disable MOCK approve")
        self.assertTrue(st["advanceDisabled"], "fixture MOCK ACCEPT must disable MOCK advance")
        self.assertTrue(st["holdDisabled"])

        # UI: loaded clean signed log (full ACCEPT) enables controls
        load_files([CLEAN_LOG, CLEAN_SUMMARY])
        st = wait_state(lambda s: s["loaded"] and s["badge"] == "ACCEPT · EXIT 0")
        self.assertTrue(st["loaded"])
        self.assertFalse(st["approveDisabled"], "full ACCEPT loaded log must enable MOCK approve")
        self.assertFalse(st["advanceDisabled"], "full ACCEPT loaded log must enable MOCK advance")
        self.assertFalse(st["holdDisabled"])

        # Mid-chain of that same ACCEPT log is not a full end-state
        self.cdp.eval_js("""(function(){
          var sl = document.getElementById("stepSlider");
          sl.value = "5";
          sl.dispatchEvent(new Event("input", { bubbles: true }));
          sl.dispatchEvent(new Event("change", { bubbles: true }));
        })()""")
        time.sleep(0.2)
        st = btn_state()
        self.assertTrue(st["approveDisabled"], "mid-chain prefix of an ACCEPT log must disable MOCK approve")
        self.assertTrue(st["advanceDisabled"])

        # UI: loaded REJECT
        load_files([TAMPERED_LOG, CLEAN_SUMMARY])
        wait_badge(lambda v: v is not None and "REJECT" in v)
        st = btn_state()
        self.assertEqual(st["badge"], "REJECT · EXIT 20")
        self.assertTrue(st["approveDisabled"])
        self.assertTrue(st["advanceDisabled"])
        self.assertTrue(st["holdDisabled"])

        # UI: loaded HOLD (tripwire fixture opened as a signed log, not fixture mode)
        hold_log = UI_DIR / "fixtures" / "tripwire-advance" / "log.jsonl"
        load_files([hold_log])
        wait_badge(lambda v: v is not None and "HOLD" in v)
        st = btn_state()
        self.assertTrue(st["loaded"])
        self.assertTrue(st["badge"].startswith("HOLD"), st)
        self.assertTrue(st["approveDisabled"], "HOLD must disable MOCK approve")
        self.assertTrue(st["advanceDisabled"], "HOLD must disable MOCK advance")
        self.assertTrue(st["holdDisabled"])

        # UI: loaded INCOMPLETE / prefix (not a full ACCEPT)
        prefix_log = UI_DIR / "fixtures" / "prefix" / "log.jsonl"
        load_files([prefix_log])
        wait_badge(lambda v: v is not None and ("INCOMPLETE" in v or "PARTIAL" in v))
        st = btn_state()
        self.assertTrue(st["loaded"])
        self.assertTrue(st["approveDisabled"], "INCOMPLETE/PARTIAL must disable MOCK approve")
        self.assertTrue(st["advanceDisabled"])
        self.assertTrue(st["holdDisabled"])

        self._assert_zero_errors_and_network()


def _ed25519_keypair(seed_byte: int) -> tuple[bytes, bytes, str]:
    seed = bytes([seed_byte]) * 32
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(bytes(a_bytes), "little")
    pub = _enc(_mul(a, _BP))
    return seed, pub, "ed25519:" + pub.hex()


def _ed25519_sign(seed: bytes, pub: bytes, msg: bytes) -> str:
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(bytes(a_bytes), "little")
    r = _h_int(h[32:] + msg) % _L
    r_bytes = _enc(_mul(r, _BP))
    k = _h_int(r_bytes + pub + msg) % _L
    s = (r + k * a) % _L
    return (r_bytes + s.to_bytes(32, "little")).hex()


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _sign_log_entries(entries: list[dict], key_lookup: dict[str, tuple[bytes, bytes]]) -> tuple[bytes, str]:
    lines: list[bytes] = []
    prev_hash = "0" * 64
    root_sha = ""
    for idx, raw_entry in enumerate(entries):
        e = json.loads(json.dumps(raw_entry))
        e["seq"] = idx
        e["prev_hash"] = prev_hash
        unsigned = {k: v for k, v in e.items() if k != "sig"}
        seed, pub = key_lookup[e["role"]]
        dom = (e["schema_version"] + "\x00").encode("utf-8") + jcs_bytes(unsigned)
        e["sig"] = _ed25519_sign(seed, pub, dom)
        line = jcs_bytes(e)
        line_sha = hashlib.sha256(line).hexdigest()
        if idx == 0:
            root_sha = line_sha
        prev_hash = line_sha
        lines.append(line)
    return b"\n".join(lines) + b"\n", root_sha


def _build_v06_fixture_bundle():
    broker_seed, broker_pub, broker_kid = _ed25519_keypair(0x11)
    runner_seed, runner_pub, runner_kid = _ed25519_keypair(0x22)
    reviewer_seed, reviewer_pub, reviewer_kid = _ed25519_keypair(0x33)
    owner_seed, owner_pub, _ = _ed25519_keypair(0x44)
    owner_pub_b64u = _b64u(owner_pub)

    key_lookup = {
        "BROKER": (broker_seed, broker_pub),
        "RUNNER": (runner_seed, runner_pub),
        "REVIEWER": (reviewer_seed, reviewer_pub),
    }

    trust_root = {
        "schema_version": "qorhub.log.v0.6",
        "seq": 0,
        "ts_ms": 1795950000000,
        "entry_type": "trust_root",
        "task_id": "TASK-V06",
        "role": "BROKER",
        "key_id": broker_kid,
        "idempotency_key": "1" * 64,
        "lease_id": None,
        "prev_hash": "0" * 64,
        "body": {
            "rules_version": "roles.v0.4",
            "roles": [
                {"role": "BROKER", "class": "BROKER", "key_id": broker_kid, "vendor": "HUB"},
                {"role": "RUNNER", "class": "RUNNER", "key_id": runner_kid, "vendor": "HUB"},
                {"role": "REVIEWER", "class": "REVIEWER", "key_id": reviewer_kid, "vendor": "VENDOR_C"},
            ],
            "owner_rp_id": "desk.example",
            "owner_origin": "https://desk.example",
            "owner_credentials": [
                {"credential_id": "OWNER-CRED-1", "alg": -8, "public_key": owner_pub_b64u}
            ],
        },
        "sig": "0" * 128,
    }
    root_bytes, root_sha = _sign_log_entries([trust_root], key_lookup)
    root_signed = json.loads(root_bytes.strip().decode("utf-8"))

    commit_head = "a" * 40
    contract_sha = "b" * 64
    tree_sha = "c" * 40

    def make_pin_entry(valid_until_ms: int = 1795959990000, bad_wa_sig: bool = False) -> dict:
        fields = {
            "schema": "qorhub.contract_pin.v0",
            "trust_root_sha256": root_sha,
            "commit_head": commit_head,
            "nonce": "d" * 32,
            "valid_until_ms": valid_until_ms,
            "contracts": [
                {
                    "package": "qorhub-ui",
                    "contract_sha256": contract_sha,
                    "tree_sha": tree_sha,
                    "vectors_digest": EXPECTED_VECTORS_DIGEST,
                    "roles": [
                        {"role": "RUNNER", "class": "RUNNER", "key_id": runner_kid},
                        {"role": "REVIEWER", "class": "REVIEWER", "key_id": reviewer_kid},
                    ],
                }
            ],
        }
        fields_digest = hashlib.sha256(jcs_bytes(fields)).hexdigest()
        auth_data = (
            hashlib.sha256(b"desk.example").digest()
            + bytes([0x05])
            + (1).to_bytes(4, "big")
        )
        cdj = jcs_bytes(
            {
                "type": "webauthn.get",
                "challenge": _b64u(bytes.fromhex(fields_digest)),
                "origin": "https://desk.example",
            }
        )
        payload = auth_data + hashlib.sha256(cdj).digest()
        sig_hex = _ed25519_sign(owner_seed, owner_pub, payload)
        sig_bytes = bytearray.fromhex(sig_hex)
        if bad_wa_sig:
            sig_bytes[0] ^= 0xFF
        return {
            "schema_version": "qorhub.log.v0.6",
            "seq": 1,
            "ts_ms": 1795950001000,
            "entry_type": "contract_pin",
            "task_id": "TASK-V06",
            "role": "BROKER",
            "key_id": broker_kid,
            "idempotency_key": "2" * 64,
            "lease_id": None,
            "prev_hash": root_sha,
            "body": {
                "fields": fields,
                "fields_digest": fields_digest,
                "webauthn": {
                    "credential_id": "OWNER-CRED-1",
                    "alg": -8,
                    "authenticator_data": _b64u(auth_data),
                    "client_data_json": _b64u(cdj),
                    "signature": _b64u(bytes(sig_bytes)),
                },
            },
            "sig": "0" * 128,
        }

    def make_hop(
        *,
        role: str,
        key_id: str,
        idem_char: str,
        ts_ms: int,
        input_head: str,
        consumed_schema: str | None,
        emitted_schema: str | None,
        output_digest: str,
        package: str = "qorhub-ui",
        c_sha: str = contract_sha,
        c_head: str = commit_head,
        v_dig: str = EXPECTED_VECTORS_DIGEST,
        verdict: str = "ACCEPT",
        exit_code: int = 0,
    ) -> dict:
        return {
            "schema_version": "qorhub.log.v0.6",
            "seq": 2,
            "ts_ms": ts_ms,
            "entry_type": "hop",
            "task_id": "TASK-V06",
            "role": role,
            "key_id": key_id,
            "idempotency_key": idem_char * 64,
            "lease_id": None,
            "prev_hash": "0" * 64,
            "body": {
                "schema": "qorhub.hop.v0",
                "package": package,
                "contract_sha256": c_sha,
                "input_head": input_head,
                "commit_head": c_head,
                "consumed_schema": consumed_schema,
                "emitted_schema": emitted_schema,
                "byte_rule": "jcs-strict-v1",
                "key_id_format": "ed25519:<64-hex>",
                "output_digest": output_digest,
                "exit_code": exit_code,
                "verdict": verdict,
                "vectors_digest": v_dig,
            },
            "sig": "0" * 128,
        }

    pin_entry = make_pin_entry()
    hop1 = make_hop(
        role="RUNNER",
        key_id=runner_kid,
        idem_char="3",
        ts_ms=1795950002000,
        input_head="0:" + root_sha,
        consumed_schema=None,
        emitted_schema="qorhub.vectors.result.v0",
        output_digest="e" * 64,
    )
    hop2 = make_hop(
        role="REVIEWER",
        key_id=reviewer_kid,
        idem_char="4",
        ts_ms=1795950003000,
        input_head="e" * 64,
        consumed_schema="qorhub.vectors.result.v0",
        emitted_schema=None,
        output_digest="f" * 64,
    )
    return {
        "root": root_signed,
        "root_sha": root_sha,
        "key_lookup": key_lookup,
        "runner_kid": runner_kid,
        "broker_kid": broker_kid,
        "make_pin": make_pin_entry,
        "make_hop": make_hop,
        "contracts_map": {
            "qorhub-ui": {
                "schema": "qorhub.contract.v0",
                "package": "qorhub-ui",
                "tree_sha": tree_sha,
                "consumes": ["qorhub.vectors.result.v0"],
                "emits": ["qorhub.vectors.result.v0"],
                "byte_rule": "jcs-strict-v1",
                "key_id_format": "ed25519:<64-hex>",
                "verdict_map": {
                    "0": "ACCEPT",
                    "1": "REFUSE",
                    "2": "ERROR",
                    "10": "HOLD",
                    "11": "PARTIAL",
                    "12": "INCOMPLETE",
                    "20": "REJECT",
                },
                "env_needs": ["clean_tree"],
                "vectors_digest": EXPECTED_VECTORS_DIGEST,
            }
        },
        "good_entries": [root_signed, pin_entry, hop1, hop2],
    }


class TestNodeCliAndV06AndVectors(unittest.TestCase):
    def _run_node_cli(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            ["node", str(VERIFY_CLI), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            check=False,
        )

    def test_node_cli_run_vectors_matches_u0_pin(self) -> None:
        proc1 = self._run_node_cli("--run-vectors")
        proc2 = self._run_node_cli("--run-vectors")
        self.assertEqual(proc1.returncode, 0, proc1.stderr.decode("utf-8", errors="replace"))
        self.assertEqual(proc1.stdout, proc2.stdout)
        summary = json.loads(proc1.stdout.decode("utf-8"))
        self.assertEqual(summary["passed"], 34)
        self.assertEqual(summary["total"], 34)
        self.assertTrue(summary["pin_match"])
        self.assertEqual(summary["vectors_digest"], EXPECTED_VECTORS_DIGEST)

        proc_dig = self._run_node_cli("--run-vectors", "--digest-only")
        self.assertEqual(proc_dig.returncode, 0)
        self.assertEqual(proc_dig.stdout.decode("ascii").strip(), EXPECTED_VECTORS_DIGEST)

        proc_full = self._run_node_cli("--run-vectors", "--json")
        self.assertEqual(proc_full.returncode, 0)
        py_res = py_run_vectors()
        self.assertEqual(proc_full.stdout.rstrip(b"\n"), py_res["result_bytes"])

        proc_skip = self._run_node_cli("--run-vectors", "--pin", "none")
        self.assertEqual(proc_skip.returncode, 1)
        err = json.loads(proc_skip.stderr.decode("utf-8"))
        self.assertEqual(err["code"], "VECTORS_MISMATCH")

    def test_node_cli_v04_v05_good_and_tampered_exit_codes(self) -> None:
        # Good v0.5 sample -> exit 0
        p_clean = self._run_node_cli(
            "--log", str(CLEAN_LOG), "--trust-root-pin", EXAMPLE_PIN
        )
        self.assertEqual(p_clean.returncode, 0)
        rep_clean = json.loads(p_clean.stdout.decode("utf-8"))
        self.assertEqual(rep_clean["verdict"], "ACCEPT")

        # Tampered v0.5 sample -> exit 20
        p_tamp = self._run_node_cli(
            "--log", str(TAMPERED_LOG), "--trust-root-pin", EXAMPLE_PIN
        )
        self.assertEqual(p_tamp.returncode, 20)
        rep_tamp = json.loads(p_tamp.stdout.decode("utf-8"))
        self.assertEqual(rep_tamp["verdict"], "REJECT")
        self.assertEqual(rep_tamp["reject"]["code"], "BAD_SIGNATURE")

        # Good v0.4 ACCEPT log (18-entry clean-happy re-signed as qorhub.log.v0.4) -> exit 0; tampered -> exit 20
        raw_lines = CLEAN_LOG.read_bytes().splitlines()
        self.assertEqual(len(raw_lines), 18)
        v04_entries = [json.loads(ln.decode("utf-8")) for ln in raw_lines]
        v04_keys: dict[str, tuple[bytes, bytes, str]] = {}
        for idx_r, r_rec in enumerate(v04_entries[0]["body"]["roles"]):
            v04_keys[r_rec["role"]] = _ed25519_keypair(0x70 + idx_r)
            r_rec["key_id"] = v04_keys[r_rec["role"]][2]
        owner_seed, owner_pub, _ = _ed25519_keypair(0x88)
        v04_entries[0]["body"]["owner_credentials"][0]["public_key"] = _b64u(owner_pub)

        v04_signed_lines: list[bytes] = []
        v04_hashes: list[str] = []
        prev_h = "0" * 64
        for idx, ent in enumerate(v04_entries):
            ent["schema_version"] = "qorhub.log.v0.4"
            ent["prev_hash"] = prev_h
            ent["key_id"] = v04_keys[ent["role"]][2]
            if ent["entry_type"] == "approval":
                f = ent["body"]["fields"]
                f["trust_root_sha256"] = v04_hashes[0]
                f["tests_run_entry_sha256"] = v04_hashes[7]
                f["reveal_entry_sha256"] = v04_hashes[11]
                f["adequacy_review_entry_sha256"] = v04_hashes[13]
                f["blast_radius_entry_sha256"] = v04_hashes[14]
                f["log_head_sha256"] = v04_hashes[15]
                fd = hashlib.sha256(jcs_bytes(f)).hexdigest()
                ent["body"]["fields_digest"] = fd
                ad = hashlib.sha256(b"desk.example").digest() + bytes([0x05]) + (1).to_bytes(4, "big")
                cdj = jcs_bytes(
                    {
                        "type": "webauthn.get",
                        "challenge": _b64u(bytes.fromhex(fd)),
                        "origin": "https://desk.example",
                    }
                )
                ent["body"]["webauthn"]["authenticator_data"] = _b64u(ad)
                ent["body"]["webauthn"]["client_data_json"] = _b64u(cdj)
                ent["body"]["webauthn"]["signature"] = _b64u(
                    bytes.fromhex(_ed25519_sign(owner_seed, owner_pub, ad + hashlib.sha256(cdj).digest()))
                )
            unsigned = {k: v for k, v in ent.items() if k != "sig"}
            seed_k, pub_k, _ = v04_keys[ent["role"]]
            ent["sig"] = _ed25519_sign(seed_k, pub_k, b"qorhub.log.v0.4\x00" + jcs_bytes(unsigned))
            line_b = jcs_bytes(ent)
            line_h = hashlib.sha256(line_b).hexdigest()
            v04_signed_lines.append(line_b)
            v04_hashes.append(line_h)
            prev_h = line_h

        v04_bytes = b"\n".join(v04_signed_lines) + b"\n"
        v04_pin = v04_hashes[0]

        with tempfile.TemporaryDirectory() as tmp:
            p_v04 = pathlib.Path(tmp) / "v04-accept.jsonl"
            p_v04.write_bytes(v04_bytes)
            py_rep, py_code = check_log_bytes(v04_bytes, trust_root_pin=v04_pin, mode="v0.5-canonical", optional_checks="none")
            self.assertEqual(py_code, 0)
            self.assertEqual(py_rep["verdict"], "ACCEPT")
            cli_v04 = self._run_node_cli("--log", str(p_v04), "--trust-root-pin", v04_pin)
            self.assertEqual(cli_v04.returncode, 0)
            self.assertEqual(json.loads(cli_v04.stdout.decode("utf-8"))["verdict"], "ACCEPT")

            # Tamper v0.4 byte -> exit 20
            bad_v04 = v04_bytes.replace(b'"BUGFIX"', b'"FEATURE"')
            p_v04_bad = pathlib.Path(tmp) / "v04-bad.jsonl"
            p_v04_bad.write_bytes(bad_v04)
            cli_bad = self._run_node_cli("--log", str(p_v04_bad), "--trust-root-pin", v04_pin)
            self.assertEqual(cli_bad.returncode, 20)
            self.assertEqual(json.loads(cli_bad.stdout.decode("utf-8"))["reject"]["code"], "BAD_SIGNATURE")

    def test_node_cli_v06_contract_pin_and_interface_gates(self) -> None:
        b = _build_v06_fixture_bundle()
        kl = b["key_lookup"]
        good_bytes, pin = _sign_log_entries(b["good_entries"], kl)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            good_path = tmp_dir / "v06-good.jsonl"
            good_path.write_bytes(good_bytes)
            contracts_path = tmp_dir / "contracts.json"
            contracts_path.write_text(json.dumps(b["contracts_map"]), encoding="utf-8")

            # Without --contracts: hop checks that require contract.json are listed in checks_not_run -> PARTIAL (11), NEVER ACCEPT (0)
            proc_partial = self._run_node_cli(
                "--log",
                str(good_path),
                "--trust-root-pin",
                pin,
                "--expected-vectors-digest",
                EXPECTED_VECTORS_DIGEST,
            )
            self.assertEqual(proc_partial.returncode, 11, proc_partial.stdout.decode("utf-8", errors="replace"))
            rep_partial = json.loads(proc_partial.stdout.decode("utf-8"))
            self.assertEqual(rep_partial["verdict"], "PARTIAL")
            cnr_ids = {c["check"] for c in rep_partial["checks_not_run"]}
            self.assertIn("INTERFACE_HOP_VERDICT_MAP", cnr_ids)
            self.assertIn("INTERFACE_TREE_SHA", cnr_ids)

            # With valid --contracts: full ACCEPT (0) with empty checks_not_run
            proc_ok = self._run_node_cli(
                "--log",
                str(good_path),
                "--trust-root-pin",
                pin,
                "--expected-vectors-digest",
                EXPECTED_VECTORS_DIGEST,
                "--contracts",
                str(contracts_path),
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout.decode("utf-8", errors="replace"))
            rep_ok = json.loads(proc_ok.stdout.decode("utf-8"))
            self.assertEqual(rep_ok["verdict"], "ACCEPT")
            self.assertEqual(rep_ok["checks_not_run"], [])
            self.assertEqual(rep_ok["log_head"]["seq"], 3)

            # Negative v0.6 cases -> exit 20 with exact INTERFACE_* / BAD_SIGNATURE codes
            pin_bad_sig = b["make_pin"](bad_wa_sig=True)
            pin_expired = b["make_pin"](valid_until_ms=1795950001500)
            make_hop = b["make_hop"]
            root_e = b["root"]
            root_sha = b["root_sha"]
            pin_e = b["make_pin"]()

            neg_cases: list[tuple[str, list[dict], str]] = [
                (
                    "missing-pin",
                    [root_e, b["good_entries"][2]],
                    "INTERFACE_CONTRACT_PIN_MISSING",
                ),
                (
                    "second-pin",
                    [root_e, pin_e, pin_e],
                    "INTERFACE_SECOND_CONTRACT_PIN",
                ),
                (
                    "bad-pin-webauthn-sig",
                    [root_e, pin_bad_sig, b["good_entries"][2]],
                    "INTERFACE_CONTRACT_PIN_BAD_SIG",
                ),
                (
                    "expired-pin-on-hop",
                    [root_e, pin_expired, b["good_entries"][2]],
                    "INTERFACE_CONTRACT_PIN_EXPIRED",
                ),
                (
                    "unknown-package",
                    [
                        root_e,
                        pin_e,
                        make_hop(
                            role="RUNNER",
                            key_id=b["runner_kid"],
                            idem_char="3",
                            ts_ms=1795950002000,
                            input_head="0:" + root_sha,
                            consumed_schema=None,
                            emitted_schema=None,
                            output_digest="e" * 64,
                            package="unknown-pkg",
                        ),
                    ],
                    "INTERFACE_HOP_UNKNOWN_PACKAGE",
                ),
                (
                    "contract-mismatch",
                    [
                        root_e,
                        pin_e,
                        make_hop(
                            role="RUNNER",
                            key_id=b["runner_kid"],
                            idem_char="3",
                            ts_ms=1795950002000,
                            input_head="0:" + root_sha,
                            consumed_schema=None,
                            emitted_schema=None,
                            output_digest="e" * 64,
                            c_sha="0" * 64,
                        ),
                    ],
                    "INTERFACE_HOP_CONTRACT_MISMATCH",
                ),
                (
                    "input-head-not-on-spine",
                    [
                        root_e,
                        pin_e,
                        make_hop(
                            role="RUNNER",
                            key_id=b["runner_kid"],
                            idem_char="3",
                            ts_ms=1795950002000,
                            input_head="9:" + root_sha,
                            consumed_schema=None,
                            emitted_schema=None,
                            output_digest="e" * 64,
                        ),
                    ],
                    "INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE",
                ),
                (
                    "commit-head-mismatch",
                    [
                        root_e,
                        pin_e,
                        make_hop(
                            role="RUNNER",
                            key_id=b["runner_kid"],
                            idem_char="3",
                            ts_ms=1795950002000,
                            input_head="0:" + root_sha,
                            consumed_schema=None,
                            emitted_schema=None,
                            output_digest="e" * 64,
                            c_head="9" * 40,
                        ),
                    ],
                    "INTERFACE_HOP_COMMIT_HEAD_MISMATCH",
                ),
                (
                    "schema-unemitted",
                    [
                        root_e,
                        pin_e,
                        make_hop(
                            role="RUNNER",
                            key_id=b["runner_kid"],
                            idem_char="3",
                            ts_ms=1795950002000,
                            input_head="0:" + root_sha,
                            consumed_schema="qorhub.never.emitted.v0",
                            emitted_schema=None,
                            output_digest="e" * 64,
                        ),
                    ],
                    "INTERFACE_HOP_SCHEMA_UNEMITTED",
                ),
                (
                    "vectors-digest-mismatch",
                    [
                        root_e,
                        pin_e,
                        make_hop(
                            role="RUNNER",
                            key_id=b["runner_kid"],
                            idem_char="3",
                            ts_ms=1795950002000,
                            input_head="0:" + root_sha,
                            consumed_schema=None,
                            emitted_schema=None,
                            output_digest="e" * 64,
                            v_dig="7" * 64,
                        ),
                    ],
                    "INTERFACE_VECTORS_DIGEST_MISMATCH",
                ),
                (
                    "role-not-authorized-for-pkg",
                    [
                        root_e,
                        pin_e,
                        make_hop(
                            role="BROKER",
                            key_id=b["broker_kid"],
                            idem_char="3",
                            ts_ms=1795950002000,
                            input_head="0:" + root_sha,
                            consumed_schema=None,
                            emitted_schema=None,
                            output_digest="e" * 64,
                        ),
                    ],
                    "INTERFACE_ROLE_KEY_MISMATCH",
                ),
            ]

            for label, entries, exp_code in neg_cases:
                with self.subTest(case=label):
                    raw_neg, neg_pin = _sign_log_entries(entries, kl)
                    p_neg = tmp_dir / f"{label}.jsonl"
                    p_neg.write_bytes(raw_neg)
                    res = self._run_node_cli("--log", str(p_neg), "--trust-root-pin", neg_pin)
                    self.assertEqual(res.returncode, 20, f"{label}: {res.stdout!r}")
                    rep = json.loads(res.stdout.decode("utf-8"))
                    self.assertEqual(rep["verdict"], "REJECT")
                    self.assertEqual(rep["reject"]["code"], exp_code, f"{label}: {rep['reject']}")

            # Tampered v0.6 log line -> exit 20 BAD_SIGNATURE
            tampered_v06 = good_bytes.replace(b'"' + b"f" * 64 + b'"', b'"' + b"0" * 64 + b'"')
            self.assertNotEqual(tampered_v06, good_bytes)
            p_tamp_v06 = tmp_dir / "v06-tampered.jsonl"
            p_tamp_v06.write_bytes(tampered_v06)
            res_tv06 = self._run_node_cli("--log", str(p_tamp_v06), "--trust-root-pin", pin)
            self.assertEqual(res_tv06.returncode, 20)
            self.assertEqual(json.loads(res_tv06.stdout.decode("utf-8"))["reject"]["code"], "BAD_SIGNATURE")

    def test_node_cli_block1_contracts_checks_not_run_and_validation(self) -> None:
        b = _build_v06_fixture_bundle()
        kl = b["key_lookup"]
        root_e = b["root"]
        root_sha = b["root_sha"]
        pin_e = b["make_pin"]()
        make_hop = b["make_hop"]

        # Signed hop claiming verdict=ACCEPT with exit_code=20
        bad_verdict_hop = make_hop(
            role="RUNNER",
            key_id=b["runner_kid"],
            idem_char="3",
            ts_ms=1795950002000,
            input_head="0:" + root_sha,
            consumed_schema=None,
            emitted_schema=None,
            output_digest="e" * 64,
            verdict="ACCEPT",
            exit_code=20,
        )
        log_bytes, pin = _sign_log_entries([root_e, pin_e, bad_verdict_hop], kl)
        good_bytes, good_pin = _sign_log_entries(b["good_entries"], kl)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            log_path = tmp_dir / "hop-exit20-accept.jsonl"
            log_path.write_bytes(log_bytes)
            good_path = tmp_dir / "v06-good.jsonl"
            good_path.write_bytes(good_bytes)
            contracts_path = tmp_dir / "contracts.json"
            contracts_path.write_text(json.dumps(b["contracts_map"]), encoding="utf-8")

            # Without --contracts -> PARTIAL (11), checks_not_run non-empty, NEVER ACCEPT (0)
            res_no_c = self._run_node_cli("--log", str(log_path), "--trust-root-pin", pin)
            self.assertEqual(res_no_c.returncode, 11, res_no_c.stdout.decode("utf-8", errors="replace"))
            rep_no_c = json.loads(res_no_c.stdout.decode("utf-8"))
            self.assertEqual(rep_no_c["verdict"], "PARTIAL")
            self.assertTrue(len(rep_no_c["checks_not_run"]) >= 2)
            cnr_map = {c["check"]: c["reason"] for c in rep_no_c["checks_not_run"]}
            self.assertEqual(cnr_map.get("INTERFACE_HOP_VERDICT_MAP"), "contracts_not_provided")
            self.assertEqual(cnr_map.get("INTERFACE_TREE_SHA"), "contracts_not_provided")

            # With --contracts -> REJECT INTERFACE_HOP_VERDICT_MISMATCH (20)
            res_with_c = self._run_node_cli(
                "--log", str(log_path), "--trust-root-pin", pin, "--contracts", str(contracts_path)
            )
            self.assertEqual(res_with_c.returncode, 20)
            rep_with_c = json.loads(res_with_c.stdout.decode("utf-8"))
            self.assertEqual(rep_with_c["verdict"], "REJECT")
            self.assertEqual(rep_with_c["reject"]["code"], "INTERFACE_HOP_VERDICT_MISMATCH")

            # Invalid --contracts payloads -> refused (non-zero, NEVER ACCEPT)
            other_pkg_contract = json.loads(json.dumps(b["contracts_map"]["qorhub-ui"]))
            other_pkg_contract["package"] = "other-pkg"
            invalid_payloads = [
                ("array", [1]),
                ("empty-obj", {}),
                ("null", None),
                ("malformed-entry", {"qorhub-ui": {"verdict_map": {"0": "ACCEPT"}}}),
                ("wrong-pkg-only", {"other-pkg": other_pkg_contract}),
            ]
            for label, payload in invalid_payloads:
                with self.subTest(invalid_contracts=label):
                    bad_c_path = tmp_dir / f"bad-contracts-{label}.json"
                    bad_c_path.write_text(json.dumps(payload), encoding="utf-8")
                    res_bad = self._run_node_cli(
                        "--log", str(good_path), "--trust-root-pin", good_pin, "--contracts", str(bad_c_path)
                    )
                    self.assertNotEqual(res_bad.returncode, 0, f"{label} must fail closed")
                    if res_bad.stdout:
                        rep_bad = json.loads(res_bad.stdout.decode("utf-8"))
                        self.assertNotEqual(rep_bad.get("verdict"), "ACCEPT", f"{label} must never ACCEPT")
                        self.assertEqual(rep_bad.get("verdict"), "REJECT")

    def test_node_cli_block2_prototype_safe_consumed_schema_constructor(self) -> None:
        b = _build_v06_fixture_bundle()
        kl = b["key_lookup"]
        root_e = b["root"]
        root_sha = b["root_sha"]
        pin_e = b["make_pin"]()
        make_hop = b["make_hop"]

        hop_ctor = make_hop(
            role="RUNNER",
            key_id=b["runner_kid"],
            idem_char="3",
            ts_ms=1795950002000,
            input_head="0:" + root_sha,
            consumed_schema="constructor",
            emitted_schema=None,
            output_digest="e" * 64,
        )
        log_bytes, pin = _sign_log_entries([root_e, pin_e, hop_ctor], kl)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            p_ctor = tmp_dir / "ctor.jsonl"
            p_ctor.write_bytes(log_bytes)
            res = self._run_node_cli("--log", str(p_ctor), "--trust-root-pin", pin)
            self.assertEqual(res.returncode, 20, res.stdout.decode("utf-8", errors="replace"))
            rep = json.loads(res.stdout.decode("utf-8"))
            self.assertEqual(rep["verdict"], "REJECT")
            self.assertEqual(rep["reject"]["code"], "INTERFACE_HOP_SCHEMA_UNEMITTED")

    def test_node_cli_should1_killing_checks_and_unknown_mode(self) -> None:
        b = _build_v06_fixture_bundle()
        kl = b["key_lookup"]
        root_e = b["root"]
        root_sha = b["root_sha"]
        pin_e = b["make_pin"]()
        make_hop = b["make_hop"]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            contracts_path = tmp_dir / "contracts.json"
            contracts_path.write_text(json.dumps(b["contracts_map"]), encoding="utf-8")

            # (1) Non-ACCEPT hop (REJECT/20 and HOLD/10) -> HOLD (10), never ACCEPT
            for h_verdict, h_exit in (("REJECT", 20), ("HOLD", 10)):
                with self.subTest(non_accept_hop=h_verdict):
                    hop_na = make_hop(
                        role="RUNNER",
                        key_id=b["runner_kid"],
                        idem_char="3",
                        ts_ms=1795950002000,
                        input_head="0:" + root_sha,
                        consumed_schema=None,
                        emitted_schema=None,
                        output_digest="e" * 64,
                        verdict=h_verdict,
                        exit_code=h_exit,
                    )
                    raw_na, pin_na = _sign_log_entries([root_e, pin_e, hop_na], kl)
                    p_na = tmp_dir / f"hop-{h_verdict}.jsonl"
                    p_na.write_bytes(raw_na)
                    res_na = self._run_node_cli(
                        "--log", str(p_na), "--trust-root-pin", pin_na, "--contracts", str(contracts_path)
                    )
                    self.assertEqual(res_na.returncode, 10, res_na.stdout.decode("utf-8", errors="replace"))
                    rep_na = json.loads(res_na.stdout.decode("utf-8"))
                    self.assertEqual(rep_na["verdict"], "HOLD")
                    self.assertIn(f"HOP_NON_ACCEPT_{h_verdict}", rep_na["tasks"][0]["codes"])

            # (2) --contracts verdict mismatch (exit_code=0, verdict="REJECT") -> REJECT INTERFACE_HOP_VERDICT_MISMATCH (20)
            hop_vm = make_hop(
                role="RUNNER",
                key_id=b["runner_kid"],
                idem_char="3",
                ts_ms=1795950002000,
                input_head="0:" + root_sha,
                consumed_schema=None,
                emitted_schema=None,
                output_digest="e" * 64,
                verdict="REJECT",
                exit_code=0,
            )
            raw_vm, pin_vm = _sign_log_entries([root_e, pin_e, hop_vm], kl)
            p_vm = tmp_dir / "verdict-mismatch.jsonl"
            p_vm.write_bytes(raw_vm)
            res_vm = self._run_node_cli(
                "--log", str(p_vm), "--trust-root-pin", pin_vm, "--contracts", str(contracts_path)
            )
            self.assertEqual(res_vm.returncode, 20)
            rep_vm = json.loads(res_vm.stdout.decode("utf-8"))
            self.assertEqual(rep_vm["verdict"], "REJECT")
            self.assertEqual(rep_vm["reject"]["code"], "INTERFACE_HOP_VERDICT_MISMATCH")

            # (3) --contracts stale tree_sha -> REJECT INTERFACE_CONTRACT_STALE_TREE_SHA (20)
            stale_map = json.loads(json.dumps(b["contracts_map"]))
            stale_map["qorhub-ui"]["tree_sha"] = "f" * 40
            stale_contracts_path = tmp_dir / "stale-contracts.json"
            stale_contracts_path.write_text(json.dumps(stale_map), encoding="utf-8")
            good_bytes, good_pin = _sign_log_entries(b["good_entries"], kl)
            good_path = tmp_dir / "v06-good.jsonl"
            good_path.write_bytes(good_bytes)
            res_stale = self._run_node_cli(
                "--log", str(good_path), "--trust-root-pin", good_pin, "--contracts", str(stale_contracts_path)
            )
            self.assertEqual(res_stale.returncode, 20)
            rep_stale = json.loads(res_stale.stdout.decode("utf-8"))
            self.assertEqual(rep_stale["verdict"], "REJECT")
            self.assertEqual(rep_stale["reject"]["code"], "INTERFACE_CONTRACT_STALE_TREE_SHA")

            # (4) Root-only v0.6 log missing contract_pin -> REJECT INTERFACE_CONTRACT_PIN_MISSING (20)
            raw_root_only, pin_ro = _sign_log_entries([root_e], kl)
            p_ro = tmp_dir / "v06-root-only.jsonl"
            p_ro.write_bytes(raw_root_only)
            res_ro = self._run_node_cli("--log", str(p_ro), "--trust-root-pin", pin_ro)
            self.assertEqual(res_ro.returncode, 20)
            rep_ro = json.loads(res_ro.stdout.decode("utf-8"))
            self.assertEqual(rep_ro["verdict"], "REJECT")
            self.assertEqual(rep_ro["reject"]["code"], "INTERFACE_CONTRACT_PIN_MISSING")

            # (5) Hop byte_rule mismatch -> REJECT INTERFACE_HOP_BYTE_RULE_MISMATCH (20)
            hop_bad_br = make_hop(
                role="RUNNER",
                key_id=b["runner_kid"],
                idem_char="3",
                ts_ms=1795950002000,
                input_head="0:" + root_sha,
                consumed_schema=None,
                emitted_schema=None,
                output_digest="e" * 64,
            )
            hop_bad_br["body"]["byte_rule"] = "plain-json"
            raw_br, pin_br = _sign_log_entries([root_e, pin_e, hop_bad_br], kl)
            p_br = tmp_dir / "bad-byte-rule.jsonl"
            p_br.write_bytes(raw_br)
            res_br = self._run_node_cli(
                "--log", str(p_br), "--trust-root-pin", pin_br, "--contracts", str(contracts_path)
            )
            self.assertEqual(res_br.returncode, 20)
            rep_br = json.loads(res_br.stdout.decode("utf-8"))
            self.assertEqual(rep_br["verdict"], "REJECT")
            self.assertEqual(rep_br["reject"]["code"], "INTERFACE_HOP_BYTE_RULE_MISMATCH")

            # (6) Root + contract_pin with 0 hops -> INCOMPLETE (12), never ACCEPT
            raw_zero_hops, pin_zh = _sign_log_entries([root_e, pin_e], kl)
            p_zh = tmp_dir / "v06-zero-hops.jsonl"
            p_zh.write_bytes(raw_zero_hops)
            for extra_args in ((), ("--contracts", str(contracts_path))):
                res_zh = self._run_node_cli("--log", str(p_zh), "--trust-root-pin", pin_zh, *extra_args)
                self.assertEqual(res_zh.returncode, 12, res_zh.stdout.decode("utf-8", errors="replace"))
                rep_zh = json.loads(res_zh.stdout.decode("utf-8"))
                self.assertEqual(rep_zh["verdict"], "INCOMPLETE")

            # Unknown --mode foo -> CLI error exit 2
            res_mode = self._run_node_cli(
                "--log", str(CLEAN_LOG), "--trust-root-pin", EXAMPLE_PIN, "--mode", "foo"
            )
            self.assertEqual(res_mode.returncode, 2)
            err_mode = json.loads(res_mode.stderr.decode("utf-8"))
            self.assertEqual(err_mode["code"], "CLI_ARGS_ERROR")

    def test_contract_json_matches_live_tree_and_vectors(self) -> None:
        contract_path = UI_DIR / "contract.json"
        self.assertTrue(contract_path.is_file(), "ideas/agent-hub-ui/contract.json must exist")
        c = load_and_validate_contract(
            contract_path,
            canonical_only=True,
            verify_tree_sha=True,
            expected_vectors_digest=EXPECTED_VECTORS_DIGEST,
        )
        self.assertEqual(c["package"], "qorhub-ui")
        self.assertEqual(c["vectors_digest"], EXPECTED_VECTORS_DIGEST)


if __name__ == "__main__":
    unittest.main()
