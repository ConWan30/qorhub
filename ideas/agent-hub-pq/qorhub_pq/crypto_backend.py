"""Offline cryptographic verification backend for Ed25519, ML-DSA, and SLH-DSA.

Uses:
- pyca/cryptography (Apache-2.0 OR BSD-3-Clause) for Ed25519 (and ML-DSA if available)
- Node.js node:crypto / OpenSSL 3.5+ (MIT / Apache-2.0) via _pq_verify.mjs (no shell=True)
- Optional liboqs-python (MIT) if installed

Fails closed with PQError(PQ_VERIFIER_UNAVAILABLE, ...) when a required backend is missing
or explicitly set to "unavailable".
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from .constants import (
    COMPONENT_RAW_PUB_BYTES,
    COMPONENT_RAW_SIG_BYTES,
    PQ_SIG_INVALID,
    PQ_VERIFIER_UNAVAILABLE,
    PQError,
)

_VERIFY_SCRIPT = Path(__file__).resolve().parent / "_pq_verify.mjs"

_NODE_ALG_TO_OQS = {
    "mldsa65": "ML-DSA-65",
    "mldsa87": "ML-DSA-87",
    "slhdsa-shake-192s": "SLH-DSA-SHAKE-192s",
    "slhdsa-shake-256s": "SLH-DSA-SHAKE-256s",
}


def _find_node_binary() -> str | None:
    return shutil.which("node")


def _node_supports_pq(node_bin: str) -> bool:
    try:
        proc = subprocess.run(
            [
                node_bin,
                "-e",
                (
                    "const c=require('crypto');"
                    "try{"
                    "const kp=c.generateKeyPairSync('ml-dsa-65');"
                    "const m=Buffer.from('probe');"
                    "const s=c.sign(null,m,kp.privateKey);"
                    "process.stdout.write(c.verify(null,m,kp.publicKey,s)?process.versions.node:'');"
                    "}catch(e){process.exit(1);}"
                ),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return False
        major = int(proc.stdout.strip().split(".")[0])
        return major >= 24
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _verify_ed25519_cryptography(pubkey_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise PQError(
            PQ_VERIFIER_UNAVAILABLE,
            "/backend/ed25519",
            f"cryptography Ed25519 backend unavailable: {exc}",
        ) from exc
    try:
        pub = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
        pub.verify(sig_bytes, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _verify_via_node(
    alg: str, pubkey_bytes: bytes, message: bytes, sig_bytes: bytes, *, node_bin: str | None
) -> bool:
    if not node_bin or not _VERIFY_SCRIPT.is_file():
        raise PQError(
            PQ_VERIFIER_UNAVAILABLE,
            f"/backend/{alg}",
            f"Node.js PQ verifier unavailable for {alg}",
        )
    payload = json.dumps(
        {
            "alg": alg,
            "pubkey_hex": pubkey_bytes.hex(),
            "message_hex": message.hex(),
            "sig_hex": sig_bytes.hex(),
        }
    )
    try:
        proc = subprocess.run(
            [node_bin, str(_VERIFY_SCRIPT)],
            input=payload,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PQError(
            PQ_VERIFIER_UNAVAILABLE,
            f"/backend/{alg}",
            f"Node.js PQ verifier failed to execute: {exc}",
        ) from exc
    if proc.returncode != 0:
        raise PQError(
            PQ_VERIFIER_UNAVAILABLE,
            f"/backend/{alg}",
            f"Node.js PQ verifier exited {proc.returncode}: {proc.stderr.strip()}",
        )
    try:
        res = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise PQError(
            PQ_VERIFIER_UNAVAILABLE,
            f"/backend/{alg}",
            f"invalid verifier response: {exc}",
        ) from exc
    if isinstance(res, dict) and res.get("unavailable") is True:
        raise PQError(
            PQ_VERIFIER_UNAVAILABLE,
            f"/backend/{alg}",
            str(res.get("error") or f"PQ verifier unavailable for {alg}"),
        )
    return bool(isinstance(res, dict) and res.get("ok") is True)


def _verify_via_oqs(alg: str, pubkey_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool | None:
    oqs_name = _NODE_ALG_TO_OQS.get(alg)
    if not oqs_name:
        return None
    try:
        import oqs  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        with oqs.Signature(oqs_name) as verifier:
            return bool(verifier.verify(message, sig_bytes, pubkey_bytes))
    except Exception:
        return False


def verify_component_signature(
    alg: str,
    pubkey_bytes: bytes,
    message: bytes,
    sig_bytes: bytes,
    *,
    backend: str = "auto",
) -> bool:
    """Verify one component signature; raise PQ_VERIFIER_UNAVAILABLE if backend is missing."""
    if alg not in COMPONENT_RAW_PUB_BYTES or alg not in COMPONENT_RAW_SIG_BYTES:
        raise PQError(PQ_SIG_INVALID, f"/sigs/{alg}", f"unknown component algorithm {alg!r}")
    if len(pubkey_bytes) != COMPONENT_RAW_PUB_BYTES[alg]:
        raise PQError(
            PQ_SIG_INVALID,
            f"/pubkeys/{alg}",
            f"invalid public key byte length {len(pubkey_bytes)} for {alg}",
        )
    if len(sig_bytes) != COMPONENT_RAW_SIG_BYTES[alg]:
        raise PQError(
            PQ_SIG_INVALID,
            f"/sigs/{alg}",
            f"invalid signature byte length {len(sig_bytes)} for {alg}",
        )

    if backend == "unavailable":
        raise PQError(
            PQ_VERIFIER_UNAVAILABLE,
            f"/backend/{alg}",
            "PQ verifier backend is marked unavailable",
        )

    if alg == "ed25519":
        if backend == "node":
            return _verify_via_node(alg, pubkey_bytes, message, sig_bytes, node_bin=_find_node_binary())
        return _verify_ed25519_cryptography(pubkey_bytes, message, sig_bytes)

    if backend == "oqs":
        oqs_res = _verify_via_oqs(alg, pubkey_bytes, message, sig_bytes)
        if oqs_res is None:
            raise PQError(
                PQ_VERIFIER_UNAVAILABLE,
                f"/backend/{alg}",
                f"liboqs backend unavailable for {alg}",
            )
        return oqs_res

    node_bin = _find_node_binary()
    if node_bin and _node_supports_pq(node_bin):
        return _verify_via_node(alg, pubkey_bytes, message, sig_bytes, node_bin=node_bin)

    oqs_res = _verify_via_oqs(alg, pubkey_bytes, message, sig_bytes)
    if oqs_res is not None:
        return oqs_res

    raise PQError(
        PQ_VERIFIER_UNAVAILABLE,
        f"/backend/{alg}",
        f"no PQ verifier backend available for {alg}",
    )


def verify_component_batch(
    items: list[tuple[str, bytes, bytes, bytes]],
    *,
    backend: str = "auto",
) -> list[bool]:
    """Verify a batch of (alg, pubkey_bytes, message, sig_bytes) tuples."""
    if backend == "unavailable":
        raise PQError(
            PQ_VERIFIER_UNAVAILABLE,
            "/backend",
            "PQ verifier backend is marked unavailable",
        )

    results: list[bool | None] = [None] * len(items)
    node_indices: list[int] = []
    node_items: list[dict[str, str]] = []

    for idx, (alg, pubkey_bytes, message, sig_bytes) in enumerate(items):
        if alg not in COMPONENT_RAW_PUB_BYTES or alg not in COMPONENT_RAW_SIG_BYTES:
            raise PQError(PQ_SIG_INVALID, f"/sigs/{alg}", f"unknown component algorithm {alg!r}")
        if len(pubkey_bytes) != COMPONENT_RAW_PUB_BYTES[alg]:
            raise PQError(
                PQ_SIG_INVALID,
                f"/pubkeys/{alg}",
                f"invalid public key byte length {len(pubkey_bytes)} for {alg}",
            )
        if len(sig_bytes) != COMPONENT_RAW_SIG_BYTES[alg]:
            raise PQError(
                PQ_SIG_INVALID,
                f"/sigs/{alg}",
                f"invalid signature byte length {len(sig_bytes)} for {alg}",
            )
        if alg == "ed25519" and backend != "node":
            results[idx] = _verify_ed25519_cryptography(pubkey_bytes, message, sig_bytes)
        else:
            node_indices.append(idx)
            node_items.append(
                {
                    "alg": alg,
                    "pubkey_hex": pubkey_bytes.hex(),
                    "message_hex": message.hex(),
                    "sig_hex": sig_bytes.hex(),
                }
            )

    if node_items:
        node_bin = _find_node_binary()
        if not node_bin or not _node_supports_pq(node_bin) or not _VERIFY_SCRIPT.is_file():
            for idx, item in zip(node_indices, node_items):
                oqs_res = _verify_via_oqs(
                    item["alg"],
                    bytes.fromhex(item["pubkey_hex"]),
                    bytes.fromhex(item["message_hex"]),
                    bytes.fromhex(item["sig_hex"]),
                )
                if oqs_res is None:
                    raise PQError(
                        PQ_VERIFIER_UNAVAILABLE,
                        f"/backend/{item['alg']}",
                        f"no PQ verifier backend available for {item['alg']}",
                    )
                results[idx] = oqs_res
        else:
            payload = json.dumps({"items": node_items})
            try:
                proc = subprocess.run(
                    [node_bin, str(_VERIFY_SCRIPT)],
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                    shell=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise PQError(
                    PQ_VERIFIER_UNAVAILABLE,
                    "/backend",
                    f"Node.js PQ verifier failed to execute: {exc}",
                ) from exc
            if proc.returncode != 0:
                raise PQError(
                    PQ_VERIFIER_UNAVAILABLE,
                    "/backend",
                    f"Node.js PQ verifier exited {proc.returncode}: {proc.stderr.strip()}",
                )
            parsed = json.loads(proc.stdout)
            batch_out = parsed.get("results")
            if not isinstance(batch_out, list) or len(batch_out) != len(node_indices):
                raise PQError(
                    PQ_VERIFIER_UNAVAILABLE,
                    "/backend",
                    "Node.js PQ verifier returned malformed batch output",
                )
            for pos, (idx, res) in enumerate(zip(node_indices, batch_out)):
                if isinstance(res, dict) and res.get("unavailable") is True:
                    alg_name = node_items[pos]["alg"]
                    raise PQError(
                        PQ_VERIFIER_UNAVAILABLE,
                        f"/backend/{alg_name}",
                        str(res.get("error") or f"PQ verifier unavailable for {alg_name}"),
                    )
                results[idx] = bool(isinstance(res, dict) and res.get("ok") is True)

    return [bool(r) for r in results]


def get_backend_inventory() -> dict[str, object]:
    """Return installed library versions and SHA-256 digests for auditability."""
    info: dict[str, object] = {}
    try:
        import cryptography

        pkg_dir = Path(cryptography.__file__).resolve().parent
        rust_pyds = sorted(pkg_dir.rglob("*_rust*.pyd")) + sorted(pkg_dir.rglob("*_rust*.so"))
        rust_hashes = {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in rust_pyds if p.is_file()
        }
        info["cryptography"] = {
            "version": cryptography.__version__,
            "license": "Apache-2.0 OR BSD-3-Clause",
            "binary_sha256": rust_hashes,
        }
    except ImportError:
        info["cryptography"] = {"available": False}

    node_bin = _find_node_binary()
    if node_bin and os.path.isfile(node_bin):
        node_sha256 = hashlib.sha256(Path(node_bin).read_bytes()).hexdigest()
        proc = subprocess.run(
            [
                node_bin,
                "-e",
                "process.stdout.write(JSON.stringify({node:process.version,openssl:process.versions.openssl}))",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
        ver = json.loads(proc.stdout) if proc.returncode == 0 else {}
        info["nodejs"] = {
            "version": ver.get("node"),
            "openssl": ver.get("openssl"),
            "license": "MIT (Node.js) / Apache-2.0 (OpenSSL)",
            "binary_sha256": node_sha256,
        }
    else:
        info["nodejs"] = {"available": False}

    return info
