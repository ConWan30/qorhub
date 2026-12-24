#!/usr/bin/env python3
"""Local witness CLI. Receipts bind reported facts, not their truth.

Transport uses a four-byte big-endian byte length followed by UTF-8 JSON,
one request and response per connection. Requests are limited to 65536 bytes;
responses allow 131072 bytes for the signature and witness fields. No TCP.
Run the signer under an operator-managed separate identity for key isolation.
This CLI does not provision accounts or grant cross-account IPC permissions.
Windows pipes are local-only and restricted to their creator and SYSTEM.
"""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption,
)

WIRE_LIMIT = 65536
RESPONSE_LIMIT = 131072
SAFE_INT = 9007199254740991
FACTS = {"repo", "command", "diff", "started_ms", "finished_ms"}
ERROR_CODES = {"BAD_REQUEST", "TOO_LARGE", "RATE_LIMITED", "REFUSED", "INTERNAL"}


class WitnessError(Exception):
    """A stable error code without input content in diagnostics."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def require(condition, code="BAD_SCHEMA"):
    if not condition:
        raise WitnessError(code)


def bounded(value, depth=0):
    if type(value) in (dict, list):
        require(depth < 32, "BAD_JSON")
        if isinstance(value, dict):
            for key in value:
                require(type(key) is str, "BAD_JSON")
                bounded(key, depth + 1)
            values = value.values()
        else:
            values = value
        for item in values:
            bounded(item, depth + 1)
    elif type(value) is str:
        require(not any(0xD800 <= ord(c) <= 0xDFFF for c in value), "BAD_JSON")
    elif type(value) is int:
        require(-SAFE_INT <= value <= SAFE_INT, "BAD_JSON")
    else:
        require(value is None or type(value) is bool, "BAD_JSON")


def parse_json(raw, limit=RESPONSE_LIMIT):
    require(len(raw) <= limit, "TOO_LARGE")
    require(not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw, "BAD_JSON")

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "BAD_JSON")
            result[key] = value
        return result

    def integer(s):
        require(s != "-0" and len(s) <= 17, "BAD_JSON")
        return int(s)

    def reject(_):
        raise WitnessError("BAD_JSON")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_int=integer, parse_float=reject, parse_constant=reject)
        bounded(value)
        return value
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise WitnessError("BAD_JSON") from exc


def jcs(value):
    """RFC 8785 serialization for the protocol's integer-only JSON subset."""
    bounded(value)

    def encode(v):
        if type(v) is dict:
            return "{" + ",".join(encode(k) + ":" + encode(v[k]) for k in
                                   sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
        if type(v) is list:
            return "[" + ",".join(encode(x) for x in v) + "]"
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"), allow_nan=False)

    return encode(value).encode("utf-8")


def closed(obj, required, optional=()):
    require(type(obj) is dict and required <= obj.keys()
            and obj.keys() <= required | set(optional))


def integer(value, minimum=-SAFE_INT):
    require(type(value) is int and minimum <= value <= SAFE_INT)


def string(value, minimum=0, maximum=4096):
    require(type(value) is str and minimum <= len(value) <= maximum)


def hex_value(value, lengths):
    require(type(value) is str and len(value) in lengths
            and re.fullmatch(r"[0-9a-f]+", value) is not None)


def validate_facts(value):
    repo = value["repo"]
    closed(repo, {"head", "tree"})
    hex_value(repo["head"], {40, 64})
    tree = repo["tree"]
    closed(tree, {"algorithm", "digest"})
    require(tree["algorithm"] in ("git-tree-sha1", "git-tree-sha256", "sha256-manifest"))
    hex_value(tree["digest"], {40 if tree["algorithm"] == "git-tree-sha1" else 64})
    command = value["command"]
    closed(command, {"argv", "exit_code"}, {"cwd"})
    require(type(command["argv"]) is list and 1 <= len(command["argv"]) <= 64)
    for arg in command["argv"]:
        string(arg, 1)
    integer(command["exit_code"])
    if "cwd" in command:
        string(command["cwd"])
    diff = value["diff"]
    closed(diff, {"sha256", "files", "added", "deleted"}, {"summary"})
    hex_value(diff["sha256"], {64})
    for key in ("files", "added", "deleted"):
        integer(diff[key], 0)
    if "summary" in diff:
        string(diff["summary"])
    for key in ("started_ms", "finished_ms"):
        integer(value[key], 0)


def validate_request(value):
    bounded(value)
    closed(value, FACTS | {"type"})
    require(value["type"] == "qor-witness-request/v0")
    validate_facts(value)


def validate_receipt(value):
    bounded(value)
    closed(value, FACTS | {"schema", "nonce", "witness", "witnessed_ms", "sig"})
    require(value["schema"] == "qor-witness/v0")
    validate_facts(value)
    hex_value(value["nonce"], {32})
    hex_value(value["sig"], {128})
    closed(value["witness"], {"key_id"})
    hex_value(value["witness"]["key_id"], {16})
    integer(value["witnessed_ms"], 0)


def validate_report(value):
    bounded(value)
    closed(value, {"schema", "status"}, {"receipt_sha256", "reason"})
    require(value["schema"] == "qor-witness-report/v0")
    require(value["status"] in ("RECORDED", "UNCONFIRMED", "FAILED"))
    if "reason" in value:
        string(value["reason"], maximum=512)
    if "receipt_sha256" in value:
        hex_value(value["receipt_sha256"], {64})
    if value["status"] == "RECORDED":
        require("receipt_sha256" in value)
    elif value["status"] == "UNCONFIRMED":
        require("receipt_sha256" not in value)
    else:
        require("reason" in value)


def validate_error(value):
    closed(value, {"type", "code", "message"})
    require(value["type"] == "qor-witness-error/v0")
    require(type(value["code"]) is str and value["code"] in ERROR_CODES)
    string(value["message"], 1, 512)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def public_bytes(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def verify_receipt(raw, pin, report_raw=None):
    receipt = parse_json(raw)
    validate_receipt(receipt)
    require(receipt["witness"]["key_id"] == sha256(pin)[:16], "KEY_MISMATCH")
    unsigned = {k: v for k, v in receipt.items() if k != "sig"}
    try:
        Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(receipt["sig"]), jcs(unsigned))
    except (InvalidSignature, ValueError) as exc:
        raise WitnessError("BAD_SIGNATURE") from exc
    if report_raw is not None:
        report = parse_json(report_raw)
        validate_report(report)
        require(report["status"] == "RECORDED", "NOT_RECORDED")
        require(report["receipt_sha256"] == sha256(raw), "RECEIPT_DIGEST_MISMATCH")
    return receipt


def safe_path(path):
    path = Path(os.path.abspath(path))
    for part in (path, *path.parents):
        if part.is_symlink() or (hasattr(part, "is_junction") and part.is_junction()):
            raise WitnessError("UNSAFE_PATH")
    return path


def read_file(path, limit=RESPONSE_LIMIT, private=False):
    path = safe_path(path)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), "UNSAFE_PATH")
        if private and os.name == "posix":
            require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "KEY_PERMISSIONS")
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "TOO_LARGE")
    return raw


def write_new(path, raw):
    """Exclusive creation; content is complete before callers publish a report."""
    path = safe_path(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = windows_private_fd(path) if os.name == "nt" else os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def windows_private_fd(path):
    """Create with an owner/SYSTEM-only DACL before writing any bytes."""
    from ctypes import wintypes as wt
    import msvcrt

    class Attributes(ctypes.Structure):
        _fields_ = [("nLength", wt.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wt.BOOL)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    convert = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    convert.restype = wt.BOOL
    create = kernel.CreateFileW
    create.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                       wt.DWORD, wt.DWORD, wt.HANDLE]
    create.restype = wt.HANDLE
    kernel.LocalFree.argtypes, kernel.LocalFree.restype = [ctypes.c_void_p], ctypes.c_void_p
    kernel.CloseHandle.argtypes, kernel.CloseHandle.restype = [wt.HANDLE], wt.BOOL
    descriptor = ctypes.c_void_p()
    if not convert("D:P(A;;GA;;;SY)(A;;GA;;;OW)", 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    attrs = Attributes(ctypes.sizeof(Attributes), descriptor, False)
    try:
        handle = create(str(path), 0x40000000, 0, ctypes.byref(attrs), 1, 0x00200080, None)
        error = ctypes.get_last_error()
    finally:
        kernel.LocalFree(descriptor)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(error)
    try:
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(handle)
        raise


def read_pin(value):
    text = value
    if not re.fullmatch(r"(?:ed25519:)?[0-9a-f]{64}", text):
        try:
            text = read_file(value, 128).decode("ascii").strip()
        except (OSError, UnicodeError) as exc:
            raise WitnessError("BAD_PIN") from exc
    text = text.removeprefix("ed25519:")
    require(re.fullmatch(r"[0-9a-f]{64}", text) is not None, "BAD_PIN")
    return bytes.fromhex(text)


def keygen(private_path, public_path):
    private_path, public_path = safe_path(private_path), safe_path(public_path)
    require(private_path != public_path and not private_path.exists()
            and not public_path.exists(), "PATH_EXISTS")
    key = Ed25519PrivateKey.generate()
    write_new(private_path, key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    pin = public_bytes(key)
    write_new(public_path, pin.hex().encode("ascii") + b"\n")
    return {"key_id": sha256(pin)[:16], "public_key": pin.hex()}


def error_message(code):
    require(code in ERROR_CODES)
    return jcs({"type": "qor-witness-error/v0", "code": code, "message": code})


def sign_request(raw, key, ledger=None):
    request = parse_json(raw, WIRE_LIMIT)
    validate_request(request)
    receipt = {k: request[k] for k in FACTS}
    receipt.update(schema="qor-witness/v0", nonce=os.urandom(16).hex(),
                   witness={"key_id": sha256(public_bytes(key))[:16]},
                   witnessed_ms=time.time_ns() // 1000000)
    receipt["sig"] = key.sign(jcs(receipt)).hex()
    validate_receipt(receipt)
    raw = jcs(receipt)
    if ledger is not None:
        # Hard-link publication is atomic and cannot replace an existing nonce.
        directory = safe_path(ledger)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        staging = directory / (receipt["nonce"] + ".pending")
        write_new(staging, raw)
        os.link(staging, directory / (receipt["nonce"] + ".json"))
        # Keep the staging link as append-only local evidence; no deletion.
    return raw


class UnixStream:
    def __init__(self, stream, timeout):
        self.stream = stream
        self.deadline = time.monotonic() + timeout
        self.received = 0

    def remaining(self):
        value = self.deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError()
        self.stream.settimeout(value)

    def read(self, size):
        self.remaining()
        raw = self.stream.recv(size)
        self.received += len(raw)
        return raw

    def write(self, raw):
        self.remaining()
        self.stream.sendall(raw)

    def close(self):
        self.stream.close()


class WindowsPipe:
    """Overlapped Win32 byte pipes with bounded waits and local-only servers."""

    def __init__(self, endpoint, timeout, server=False):
        from ctypes import wintypes as w
        require(re.fullmatch(r"\\\\\.\\pipe\\[A-Za-z0-9_.-]{1,100}", endpoint) is not None,
                "BAD_ENDPOINT")
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.deadline = time.monotonic() + timeout
        self.server = server
        self.received = 0
        self.handle = None

        class Overlapped(ctypes.Structure):
            _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                        ("Offset", w.DWORD), ("OffsetHigh", w.DWORD), ("hEvent", w.HANDLE)]

        self.Overlapped = Overlapped
        declarations = {
            "CreateNamedPipeW": ([w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD, w.DWORD,
                                  w.DWORD, w.DWORD, ctypes.c_void_p], w.HANDLE),
            "CreateFileW": ([w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p,
                             w.DWORD, w.DWORD, w.HANDLE], w.HANDLE),
            "CreateEventW": ([ctypes.c_void_p, w.BOOL, w.BOOL, w.LPCWSTR], w.HANDLE),
            "CloseHandle": ([w.HANDLE], w.BOOL),
            "ConnectNamedPipe": ([w.HANDLE, ctypes.c_void_p], w.BOOL),
            "DisconnectNamedPipe": ([w.HANDLE], w.BOOL),
            "ReadFile": ([w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.c_void_p, ctypes.c_void_p], w.BOOL),
            "WriteFile": ([w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.c_void_p, ctypes.c_void_p], w.BOOL),
            "GetOverlappedResult": ([w.HANDLE, ctypes.c_void_p, ctypes.c_void_p, w.BOOL], w.BOOL),
            "WaitForSingleObject": ([w.HANDLE, w.DWORD], w.DWORD),
            "CancelIoEx": ([w.HANDLE, ctypes.c_void_p], w.BOOL),
            "LocalFree": ([ctypes.c_void_p], ctypes.c_void_p),
        }
        for name, (args, result) in declarations.items():
            fn = getattr(self.k, name)
            fn.argtypes, fn.restype = args, result
        if server:
            class Attributes(ctypes.Structure):
                _fields_ = [("nLength", w.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                            ("bInheritHandle", w.BOOL)]
            adv = ctypes.WinDLL("advapi32", use_last_error=True)
            convert = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
            convert.argtypes = [w.LPCWSTR, w.DWORD, ctypes.c_void_p, ctypes.c_void_p]
            convert.restype = w.BOOL
            descriptor = ctypes.c_void_p()
            if not convert("D:P(A;;GA;;;SY)(A;;GA;;;OW)", 1, ctypes.byref(descriptor), None):
                raise ctypes.WinError(ctypes.get_last_error())
            attrs = Attributes(ctypes.sizeof(Attributes), descriptor, False)
            try:
                # DUPLEX, OVERLAPPED, FIRST_PIPE_INSTANCE; reject remote clients.
                self.handle = self.k.CreateNamedPipeW(endpoint, 0x40080003, 8, 1,
                                                      RESPONSE_LIMIT + 4, WIRE_LIMIT + 4,
                                                      1000, ctypes.byref(attrs))
            finally:
                self.k.LocalFree(descriptor)
        else:
            self.handle = self.k.CreateFileW(endpoint, 0xC0000000, 0, None, 3, 0x40000000, None)
        if self.handle == ctypes.c_void_p(-1).value:
            self.handle = None
            raise ctypes.WinError(ctypes.get_last_error())
        if server:
            try:
                self.operation("ConnectNamedPipe")
            except BaseException:
                self.close()
                raise

    def operation(self, name, buffer=None, size=0):
        from ctypes import wintypes as w
        ov = self.Overlapped()
        ov.hEvent = self.k.CreateEventW(None, True, False, None)
        if not ov.hEvent:
            raise ctypes.WinError(ctypes.get_last_error())
        transferred = w.DWORD()
        try:
            if name == "ConnectNamedPipe":
                ok = self.k.ConnectNamedPipe(self.handle, ctypes.byref(ov))
            else:
                ok = getattr(self.k, name)(self.handle, buffer, size,
                                           ctypes.byref(transferred), ctypes.byref(ov))
            if not ok:
                code = ctypes.get_last_error()
                if name == "ConnectNamedPipe" and code == 535:
                    return 0
                if code != 997:
                    raise ctypes.WinError(code)
                wait = max(0, int((self.deadline - time.monotonic()) * 1000))
                if self.k.WaitForSingleObject(ov.hEvent, wait) != 0:
                    self.k.CancelIoEx(self.handle, ctypes.byref(ov))
                    self.k.GetOverlappedResult(self.handle, ctypes.byref(ov),
                                               ctypes.byref(transferred), True)
                    raise TimeoutError()
                if not self.k.GetOverlappedResult(self.handle, ctypes.byref(ov),
                                                  ctypes.byref(transferred), False):
                    raise ctypes.WinError(ctypes.get_last_error())
            return transferred.value
        finally:
            self.k.CloseHandle(ov.hEvent)

    def read(self, size):
        buffer = ctypes.create_string_buffer(size)
        count = self.operation("ReadFile", buffer, size)
        raw = buffer.raw[:count]
        self.received += len(raw)
        return raw

    def write(self, raw):
        buffer = ctypes.create_string_buffer(raw)
        require(self.operation("WriteFile", buffer, len(raw)) == len(raw), "TRANSPORT_ERROR")

    def close(self):
        if self.handle is not None:
            if self.server:
                self.k.DisconnectNamedPipe(self.handle)
            self.k.CloseHandle(self.handle)
            self.handle = None


def read_exact(stream, count):
    result = bytearray()
    while len(result) < count:
        chunk = stream.read(count - len(result))
        require(bool(chunk), "TRUNCATED_FRAME")
        result.extend(chunk)
    return bytes(result)


def receive(stream, limit):
    size = struct.unpack(">I", read_exact(stream, 4))[0]
    require(size <= limit, "TOO_LARGE")
    return read_exact(stream, size)


def send(stream, raw):
    stream.write(struct.pack(">I", len(raw)) + raw)


def connect(endpoint, timeout):
    if os.name == "nt":
        deadline = time.monotonic() + timeout
        while True:
            try:
                return WindowsPipe(endpoint, max(.001, deadline - time.monotonic()))
            except OSError as exc:
                if exc.winerror not in (2, 231) or time.monotonic() >= deadline:
                    raise
                time.sleep(min(.01, max(0, deadline - time.monotonic())))
    endpoint = safe_path(endpoint)
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        stream.settimeout(timeout)
        stream.connect(str(endpoint))
        return UnixStream(stream, timeout)
    except BaseException:
        stream.close()
        raise


def serve(endpoint, key_path, ledger=None, max_requests=0, timeout=5):
    raw = read_file(key_path, 32, private=True)
    require(len(raw) == 32, "BAD_KEY")
    key = Ed25519PrivateKey.from_private_bytes(raw)
    listener = None
    if os.name == "posix":
        endpoint = safe_path(endpoint)
        require(not endpoint.exists(), "PATH_EXISTS")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            old_mask = os.umask(0o177)
            try:
                listener.bind(str(endpoint))
            finally:
                os.umask(old_mask)
            os.chmod(endpoint, 0o600)
            listener.listen(8)
            listener.settimeout(timeout)
        except BaseException:
            listener.close()
            raise
    count = 0
    try:
        while max_requests == 0 or count < max_requests:
            try:
                if listener:
                    connection, _ = listener.accept()
                    stream = UnixStream(connection, timeout)
                else:
                    stream = WindowsPipe(endpoint, timeout, server=True)
            except TimeoutError:
                continue
            count += 1
            try:
                try:
                    if listener:
                        if hasattr(socket, "SO_PEERCRED"):
                            _, uid, _ = struct.unpack("3i", connection.getsockopt(
                                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
                            require(uid == os.getuid(), "REFUSED")
                        elif hasattr(connection, "getpeereid"):
                            require(connection.getpeereid()[0] == os.getuid(), "REFUSED")
                        else:
                            raise WitnessError("REFUSED")
                    request = receive(stream, WIRE_LIMIT)
                    response = sign_request(request, key, ledger)
                except WitnessError as exc:
                    response = error_message(exc.code if exc.code in ("TOO_LARGE", "REFUSED") else "BAD_REQUEST")
                except (TimeoutError, OSError):
                    response = error_message("INTERNAL")
                send(stream, response)
                # Application acknowledgement ensures Windows disconnect cannot
                # discard a response still buffered in the pipe.
                require(read_exact(stream, 1) == b"\x00", "BAD_ACK")
            except (WitnessError, OSError):
                pass
            finally:
                stream.close()
    finally:
        if listener:
            listener.close()
        # Existing endpoints are never removed or silently reused.


def outcome(status, reason=None, raw=None):
    result = {"schema": "qor-witness-report/v0", "status": status}
    if reason is not None:
        result["reason"] = reason
    if raw is not None:
        result["receipt_sha256"] = sha256(raw)
    validate_report(result)
    return result


def collect(request, endpoint, pin, timeout):
    validate_request(request)
    raw = jcs(request)
    if len(raw) > WIRE_LIMIT:
        return outcome("FAILED", "TOO_LARGE"), None
    stream = None
    try:
        stream = connect(endpoint, timeout)
        send(stream, raw)
        response = receive(stream, RESPONSE_LIMIT)
        try:
            stream.write(b"\x00")
        except OSError:
            pass  # A complete response is still checked if acknowledgement fails.
    except TimeoutError:
        if stream and stream.received:
            return outcome("FAILED", "TRUNCATED_FRAME"), None
        return outcome("UNCONFIRMED", "WITNESS_TIMEOUT"), None
    except WitnessError as exc:
        return outcome("FAILED", exc.code), None
    except OSError:
        if stream and stream.received:
            return outcome("FAILED", "TRUNCATED_FRAME"), None
        return outcome("UNCONFIRMED", "WITNESS_UNREACHABLE"), None
    finally:
        if stream:
            stream.close()
    try:
        value = parse_json(response)
        if type(value) is dict and value.get("type") == "qor-witness-error/v0":
            validate_error(value)
            return outcome("FAILED", value["code"]), None
        value = verify_receipt(response, pin)
        require(all(value[k] == request[k] for k in FACTS), "REQUEST_MISMATCH")
        canonical = jcs(value)
        return outcome("RECORDED", raw=canonical), canonical
    except WitnessError as exc:
        return outcome("FAILED", exc.code), None


def git(repo, *args, data=None):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_LITERAL_PATHSPECS="1")
    result = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(repo), *args],
                            input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            shell=False, env=env, timeout=30)
    require(result.returncode == 0, "GIT_ERROR")
    return result.stdout


def repo_state(repo, algorithm, prefixes):
    head = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    if algorithm == "git-tree-sha1":
        require(git(repo, "rev-parse", "--show-object-format").strip() == b"sha1", "TREE_ALGORITHM")
        digest = git(repo, "rev-parse", "HEAD^{tree}").decode("ascii").strip()
    else:
        # Sorted tracked paths; normalized working bytes hashed as Git blobs.
        # Index mode + space + path + NUL + blob id, concatenated without separators.
        entries = []
        for entry in git(repo, "ls-files", "--stage", "-z").split(b"\x00"):
            if not entry:
                continue
            metadata, path = entry.split(b"\t", 1)
            mode, _, stage = metadata.split(b" ")
            require(stage == b"0" and mode in (b"100644", b"100755"), "MANIFEST_UNSUPPORTED")
            file_path = safe_path(Path(repo) / os.fsdecode(path))
            require(file_path.is_relative_to(Path(repo).resolve()), "UNSAFE_PATH")
            content = read_file(file_path, 64 * 1024 * 1024).replace(b"\r\n", b"\n")
            blob = git(repo, "hash-object", "--stdin", data=content).strip()
            entries.append((path, mode + b" " + path + b"\x00" + blob))
        digest = sha256(b"".join(value for _, value in sorted(entries)))
    for prefix in prefixes:
        require(prefix and not Path(prefix).is_absolute() and ".." not in Path(prefix).parts
                and "\x00" not in prefix and not prefix.startswith(":") and "\\" not in prefix,
                "BAD_TEST_PATH")
    # No configured paths means an empty test diff, not the entire repository.
    diff = git(repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--unified=3",
               "HEAD", "--", *prefixes) if prefixes else b""
    diff = diff.replace(b"\r\n", b"\n")
    lines = diff.splitlines()
    added = deleted = 0
    in_hunk = False
    for line in lines:
        if line.startswith(b"diff --git "):
            in_hunk = False
        elif line.startswith(b"@@ "):
            in_hunk = True
        elif in_hunk:
            added += line.startswith(b"+")
            deleted += line.startswith(b"-")
    summary = {"sha256": sha256(diff),
               "files": sum(line.startswith(b"diff --git ") for line in lines),
               "added": added, "deleted": deleted}
    return {"head": head, "tree": {"algorithm": algorithm, "digest": digest}}, summary


def run_command(args):
    pin = read_pin(args.pinned_pubkey)
    repo = safe_path(args.repo)
    out = safe_path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    argv = args.command[1:] if args.command[:1] == ["--"] else args.command
    require(bool(argv), "BAD_COMMAND")
    state, diff = repo_state(repo, args.tree_alg, args.test_path)
    validate_request({"type": "qor-witness-request/v0", "repo": state,
                      "command": {"argv": argv, "exit_code": 0}, "diff": diff,
                      "started_ms": 0, "finished_ms": 0})
    started = time.time_ns() // 1000000
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("QOR_WITNESS_")}
    process = subprocess.run(argv, cwd=repo, env=env, shell=False)
    finished = time.time_ns() // 1000000
    request = {"type": "qor-witness-request/v0", "repo": state,
               "command": {"argv": argv, "exit_code": process.returncode}, "diff": diff,
               "started_ms": started, "finished_ms": finished}
    report, receipt = collect(request, args.endpoint, pin, args.timeout_ms / 1000)
    identifier = os.urandom(16).hex()
    if receipt is not None:
        write_new(out / (identifier + ".json"), receipt)
    write_new(out / (identifier + ".report.json"), jcs(report))
    print(jcs(report).decode("utf-8"))
    return 125 if args.require_recorded and report["status"] != "RECORDED" else process.returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    gen = sub.add_parser("keygen")
    gen.add_argument("--private-key", required=True)
    gen.add_argument("--public-key", required=True)
    server = sub.add_parser("serve")
    server.add_argument("--endpoint", required=True)
    server.add_argument("--private-key", required=True)
    server.add_argument("--ledger-dir")
    server.add_argument("--max-requests", type=int, default=0)
    runner = sub.add_parser("run")
    runner.add_argument("--endpoint", required=True)
    runner.add_argument("--pinned-pubkey", required=True)
    runner.add_argument("--repo", required=True)
    runner.add_argument("--out-dir", required=True)
    runner.add_argument("--test-path", action="append", default=[])
    runner.add_argument("--tree-alg", choices=["git-tree-sha1", "sha256-manifest"], default="git-tree-sha1")
    runner.add_argument("--timeout-ms", type=int, default=5000)
    runner.add_argument("--require-recorded", action="store_true")
    runner.add_argument("command", nargs=argparse.REMAINDER)
    check = sub.add_parser("verify")
    check.add_argument("--receipt", required=True)
    check.add_argument("--pinned-pubkey", required=True)
    check.add_argument("--report")
    args = parser.parse_args(argv)
    try:
        if args.action == "keygen":
            result = keygen(args.private_key, args.public_key)
        elif args.action == "serve":
            require(args.max_requests >= 0, "BAD_ARGUMENT")
            serve(args.endpoint, args.private_key, args.ledger_dir, args.max_requests)
            return 0
        elif args.action == "run":
            require(1 <= args.timeout_ms <= 3600000, "BAD_ARGUMENT")
            return run_command(args)
        else:
            verify_receipt(read_file(args.receipt), read_pin(args.pinned_pubkey),
                           read_file(args.report) if args.report else None)
            result = {"status": "RECORDED"}
        print(jcs(result).decode("utf-8"))
        return 0
    except WitnessError as exc:
        print(json.dumps({"error": exc.code}))
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print(json.dumps({"error": "IO_ERROR"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
