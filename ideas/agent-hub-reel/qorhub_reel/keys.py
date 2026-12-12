"""Key providers for the ledger and reel signers.

``ExampleKeyProvider`` is EXAMPLE-ONLY (same pattern as ``qorhub_loop.loop.ExampleKeyProvider``).
Its seeds are derived from a public, fixed string so anyone can recompute them. They are NOT
real keys and must never sign anything live. It is the default only when no key path is given
(tests, examples).

``FileKeyProvider`` loads one real Ed25519 key from a file and fails closed: a missing,
unreadable, symlinked, non-regular, group/world-accessible (POSIX) or malformed key file is a
``KeyFileError`` (a ``ValueError``). Error text never contains key material. ``generate_key_file``
creates a new key file (dir 0700, file 0600, never overwrites) and returns only the public key_id.

``RoleKeyProvider`` maps each role name (e.g. ``AUTHOR``, ``REPRODUCER``) to its own
``FileKeyProvider`` so different roles sign with distinct keys and fail closed when a role
has no configured key file.

Key file format: 64 lowercase hex characters (the 32-byte Ed25519 seed) and one newline.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from . import _deps  # noqa: F401
from qorhub_replay.crypto import ed25519_verify_runtime

from .canon import KEY_ID_RE, SchemaError, strict_load

_DOMAIN = b"qorhub-reel-v0-EXAMPLE-ONLY-not-a-real-key:"


def _seed(name: str) -> bytes:
    return hashlib.sha256(_DOMAIN + name.encode("utf-8")).digest()


class ExampleKeyProvider:
    """EXAMPLE-ONLY test key provider. One deterministic key per signer name."""

    example_only = True

    def key_id(self, name: str) -> str:
        pub = Ed25519PrivateKey.from_private_bytes(_seed(name)).public_key()
        return "ed25519:" + pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def sign(self, name: str, message: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(_seed(name)).sign(message)


KEY_PATH_ENV = "QORHUB_KEY_PATH"
ROLE_KEYS_ENV = "QORHUB_ROLE_KEYS"
_SEED_RE = re.compile(rb"\A[0-9a-f]{64}\n?\Z")
_ROLE_PREFIX_RE = re.compile(r"\A[A-Z][A-Z0-9_-]{1,31}\Z")


class KeyFileError(ValueError):
    """A real-key path was given but the key cannot be used. Never carries key bytes."""


def _key_id_of(priv: Ed25519PrivateKey) -> str:
    return "ed25519:" + priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


class FileKeyProvider:
    """One real Ed25519 key read from ``path``. The same key signs for every signer name."""

    example_only = False

    def __init__(self, path):
        self._priv = self._load(path)

    @staticmethod
    def _load(path) -> Ed25519PrivateKey:
        p = os.fspath(path)
        try:
            st = os.lstat(p)
        except OSError as exc:
            raise KeyFileError(f"key file is not readable ({exc.__class__.__name__})") from None
        if stat.S_ISLNK(st.st_mode):
            raise KeyFileError("key path is a symlink")
        if not stat.S_ISREG(st.st_mode):
            raise KeyFileError("key path is not a regular file")
        if os.name == "posix" and st.st_mode & 0o077:
            raise KeyFileError("key file must not be accessible by group or others (use mode 0600)")
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(p, flags)
            try:
                raw = os.read(fd, 256)
            finally:
                os.close(fd)
        except OSError as exc:
            raise KeyFileError(f"key file is not readable ({exc.__class__.__name__})") from None
        if not _SEED_RE.fullmatch(raw):
            raise KeyFileError("key file is not 64 lowercase hex characters")
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii").strip()))

    def key_id(self, name: str) -> str:
        return _key_id_of(self._priv)

    def sign(self, name: str, message: bytes) -> bytes:
        return self._priv.sign(message)


class RoleKeyProvider:
    """Per-role real Ed25519 key provider mapping ``role -> key_path``. Fails closed."""

    example_only = False
    role_scoped = True

    def __init__(self, role_paths: Mapping[str, str | os.PathLike]):
        if not isinstance(role_paths, Mapping) or not role_paths:
            raise KeyFileError("role_paths must be a non-empty mapping of role -> key_path")
        providers: dict[str, FileKeyProvider] = {}
        for role, path in role_paths.items():
            if not isinstance(role, str) or not role.strip():
                raise KeyFileError("role key mapping contains an empty role name")
            if not isinstance(path, (str, os.PathLike)) or not os.fspath(path):
                raise KeyFileError(f"role {role!r} has an empty key path")
            providers[role] = FileKeyProvider(path)
        self._providers = providers

    @property
    def roles(self) -> tuple[str, ...]:
        return tuple(self._providers.keys())

    def has_role(self, role: str) -> bool:
        return role in self._providers

    def _provider(self, name: str) -> FileKeyProvider:
        prov = self._providers.get(name)
        if prov is None:
            raise KeyFileError(f"no key configured for role {name!r}")
        return prov

    def key_id(self, name: str) -> str:
        return self._provider(name).key_id(name)

    def sign(self, name: str, message: bytes) -> bytes:
        return self._provider(name).sign(name, message)


def _load_role_keys_json(raw: bytes, base_dir: Path | None = None) -> dict[str, str]:
    try:
        obj = strict_load(raw, "ROLE_KEYS")
    except SchemaError as exc:
        raise KeyFileError(f"invalid role-keys JSON: {exc.message}") from None
    if not isinstance(obj, dict) or not obj:
        raise KeyFileError("role-keys JSON must be a non-empty object mapping role -> key_path")
    out: dict[str, str] = {}
    for role, path in obj.items():
        if not isinstance(role, str) or not role.strip() or not isinstance(path, str) or not path.strip():
            raise KeyFileError("role-keys JSON must map non-empty role names to key paths")
        p = Path(path)
        if base_dir is not None and not p.is_absolute() and not p.exists():
            candidate = base_dir / p
            if candidate.exists():
                path = str(candidate)
        out[role] = path
    return out


def parse_role_keys_spec(specs) -> dict[str, str]:
    """Parse ``--role-keys`` CLI/env values into a ``{role: key_path}`` dict.

    Supports:
      * a ``Mapping[str, path]``;
      * ``ROLE=PATH`` (repeatable);
      * ``ROLE:PATH`` where ``ROLE`` is 2+ uppercase identifier chars (preserves Windows ``C:\\``);
      * an inline JSON object string ``'{"AUTHOR": "..."}'``;
      * a path to a JSON file containing ``{"AUTHOR": "...", "REPRODUCER": "..."}``.
    """
    if isinstance(specs, Mapping):
        if not specs:
            raise KeyFileError("role-keys mapping must not be empty")
        out: dict[str, str] = {}
        for role, path in specs.items():
            if not isinstance(role, str) or not role.strip():
                raise KeyFileError("role key mapping contains an empty role name")
            if not isinstance(path, (str, os.PathLike)) or not os.fspath(path):
                raise KeyFileError(f"role {role!r} has an empty key path")
            out[role] = os.fspath(path)
        return out

    items = [specs] if isinstance(specs, (str, os.PathLike)) else list(specs)
    out = {}
    for raw_item in items:
        item = os.fspath(raw_item).strip()
        if not item:
            raise KeyFileError("empty --role-keys entry")
        if item.startswith("{"):
            parsed = _load_role_keys_json(item.encode("utf-8"))
            for r, p in parsed.items():
                if r in out and out[r] != p:
                    raise KeyFileError(f"duplicate conflicting key path for role {r!r}")
                out[r] = p
            continue
        if "=" in item:
            role, _, path = item.partition("=")
            role, path = role.strip(), path.strip()
            if not role or not path:
                raise KeyFileError("role-keys entry must be ROLE=PATH")
            if role in out and out[role] != path:
                raise KeyFileError(f"duplicate conflicting key path for role {role!r}")
            out[role] = path
            continue
        prefix, sep, tail = item.partition(":")
        if sep and _ROLE_PREFIX_RE.fullmatch(prefix) and tail.strip():
            role, path = prefix, tail.strip()
            if role in out and out[role] != path:
                raise KeyFileError(f"duplicate conflicting key path for role {role!r}")
            out[role] = path
            continue
        p = Path(item)
        if p.is_symlink() or not p.is_file():
            raise KeyFileError(f"role-keys file is not a regular file: {item}")
        parsed = _load_role_keys_json(p.read_bytes(), base_dir=p.parent)
        for r, kp in parsed.items():
            if r in out and out[r] != kp:
                raise KeyFileError(f"duplicate conflicting key path for role {r!r}")
            out[r] = kp
    if not out:
        raise KeyFileError("role-keys specification produced no role mappings")
    return out


def generate_key_file(path) -> str:
    """Create a new key file at ``path`` (parent dir 0700 if new, file 0600). Refuses to overwrite.

    Returns only the public key_id. The private seed is written to the file and nowhere else.
    """
    p = os.fspath(path)
    parent = os.path.dirname(os.path.abspath(p))
    if not os.path.isdir(parent):
        os.makedirs(parent, mode=0o700)
    priv = Ed25519PrivateKey.generate()
    seed = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex().encode("ascii") + b"\n"
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, seed)
    finally:
        os.close(fd)
    return _key_id_of(priv)


def provider_for(key_path=None, *, role_keys=None):
    """Real key(s) when ``key_path`` or ``role_keys`` is given (fail closed); EXAMPLE-ONLY only when neither is."""
    if key_path and role_keys:
        raise KeyFileError("specify either key_path or role_keys, not both")
    if role_keys:
        return RoleKeyProvider(parse_role_keys_spec(role_keys))
    return FileKeyProvider(key_path) if key_path else ExampleKeyProvider()


def load_trusted_key_ids(path) -> frozenset:
    """Read a TRUSTED_KEYS file: one ``ed25519:<64 hex>`` per line; blank lines and ``#`` comments skipped."""
    ids = set()
    with open(path, "r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            t = line.strip()
            if not t or t.startswith("#"):
                continue
            if not KEY_ID_RE.fullmatch(t):
                raise KeyFileError(f"trusted keys file line {n} is not ed25519:<64 hex>")
            ids.add(t)
    if not ids:
        raise KeyFileError("trusted keys file has no keys")
    return frozenset(ids)


def verify_key_id_sig(key_id: str, message: bytes, sig_hex: str) -> bool:
    """Verify an Ed25519 signature using the checker's runtime path.

    ``key_id`` carries the public key (``ed25519:<64 hex>``). This shows only
    that the named key signed the bytes; which keys are trusted is the
    caller's choice (see ``trusted_key_ids`` parameters).
    """
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        return False
    if not isinstance(sig_hex, str) or len(sig_hex) != 128:
        return False
    try:
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    ok, _ = ed25519_verify_runtime(bytes.fromhex(key_id[len("ed25519:"):]), message, sig)
    return ok
