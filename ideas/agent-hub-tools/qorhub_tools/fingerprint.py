"""Deterministic SHA-256 tree and hub-log fingerprinter using RFC 8785 JCS (pure stdlib)."""

from __future__ import annotations

import fnmatch
import hashlib
from pathlib import Path
from typing import Any, Iterable

from .jcs import (
    BOM_FORBIDDEN,
    BYTE_RULE_ID,
    CONTRACT_SCHEMA_INVALID,
    CR_FORBIDDEN,
    GIT_SHA1_RE,
    HOP_INPUT_HEAD_RE,
    KEY_ID_FORMAT,
    LOG_INVALID,
    NON_CANONICAL_BYTES,
    SAFE_INT_MAX,
    SHA256_RE,
    VERDICT_SET,
    ToolsError,
    jcs_bytes,
    jcs_dumps,
    parse_strict_json_bytes,
    sha256_hex,
)

DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
)

SUPPORTED_LOG_SCHEMAS: frozenset[str] = frozenset(
    {"qorhub.log.v0.4", "qorhub.log.v0.5", "qorhub.log.v0.6"}
)
CANONICAL_LOG_SCHEMAS: frozenset[str] = frozenset({"qorhub.log.v0.5", "qorhub.log.v0.6"})
_CITED_OUTPUT_FIELDS: tuple[str, ...] = (
    "output_digest",
    "output_sha256",
    "result_sha256",
    "artifact_sha256",
    "report_sha256",
    "suite_sha256",
    "patch_sha256",
    "log_head_sha256",
    "adequacy_review_entry_sha256",
)

_CHUNK_SIZE = 65536


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _is_excluded(rel_posix: str, parts: tuple[str, ...], patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        if pattern in parts or fnmatch.fnmatch(rel_posix, pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in parts):
            return True
    return False


def fingerprint_tree(
    root: str | Path,
    exclude: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Compute a deterministic JCS SHA-256 fingerprint for all files under ``root``.

    Files are keyed by POSIX relative path and sorted in RFC 8785 UTF-16-BE order.
    """
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Root path does not exist: {root_path}")
    if not root_path.is_dir():
        raise NotADirectoryError(f"Root path is not a directory: {root_path}")

    patterns = tuple(DEFAULT_EXCLUDES if exclude is None else exclude)

    entries: list[tuple[str, Path]] = []
    for candidate in root_path.rglob("*"):
        if not candidate.is_file():
            continue
        rel = candidate.relative_to(root_path)
        rel_posix = rel.as_posix()
        if _is_excluded(rel_posix, rel.parts, patterns):
            continue
        entries.append((rel_posix, candidate))

    entries.sort(key=lambda item: item[0].encode("utf-16-be"))

    files: dict[str, dict[str, Any]] = {}
    for rel_posix, file_path in entries:
        digest, size = _sha256_file(file_path)
        files[rel_posix] = {"sha256": digest, "size": size}

    canonical_files = jcs_bytes(files)
    tree_sha256 = sha256_hex(canonical_files)

    return {
        "algorithm": "sha256",
        "byte_rule": BYTE_RULE_ID,
        "file_count": len(files),
        "tree_sha256": tree_sha256,
        "files": files,
    }


def fingerprint_tree_json(
    root: str | Path,
    exclude: Iterable[str] | None = None,
    *,
    indent: int | None = None,
) -> str:
    """Return RFC 8785 JCS JSON for ``fingerprint_tree(root, exclude=exclude)``."""
    payload = fingerprint_tree(root, exclude=exclude)
    return jcs_dumps(payload, indent=indent)


def _require_hex_str(value: object, pattern: Any, field_path: str, desc: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ToolsError(CONTRACT_SCHEMA_INVALID, field_path, f"expected {desc}")
    return value


def _extract_hop_output(seq: int, body: dict[str, Any]) -> dict[str, Any]:
    path_prefix = f"/line/{seq}/body"
    pkg = body.get("package")
    if not isinstance(pkg, str) or not pkg:
        raise ToolsError(CONTRACT_SCHEMA_INVALID, f"{path_prefix}/package", "hop.package must be non-empty string")
    contract_sha = _require_hex_str(
        body.get("contract_sha256"), SHA256_RE, f"{path_prefix}/contract_sha256", "64-hex sha256"
    )
    input_head = _require_hex_str(
        body.get("input_head"), HOP_INPUT_HEAD_RE, f"{path_prefix}/input_head", "seq:sha256 or 64-hex"
    )
    commit_head = _require_hex_str(
        body.get("commit_head"), GIT_SHA1_RE, f"{path_prefix}/commit_head", "40-hex commit SHA-1"
    )
    if body.get("byte_rule") != BYTE_RULE_ID:
        raise ToolsError(
            CONTRACT_SCHEMA_INVALID,
            f"{path_prefix}/byte_rule",
            f"hop.byte_rule must equal {BYTE_RULE_ID!r}",
        )
    if body.get("key_id_format") != KEY_ID_FORMAT:
        raise ToolsError(
            CONTRACT_SCHEMA_INVALID,
            f"{path_prefix}/key_id_format",
            f"hop.key_id_format must equal {KEY_ID_FORMAT!r}",
        )
    output_digest = _require_hex_str(
        body.get("output_digest"), SHA256_RE, f"{path_prefix}/output_digest", "64-hex sha256"
    )
    exit_code = body.get("exit_code")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int) or abs(exit_code) > SAFE_INT_MAX:
        raise ToolsError(CONTRACT_SCHEMA_INVALID, f"{path_prefix}/exit_code", "hop.exit_code must be safe int")
    verdict = body.get("verdict")
    if not isinstance(verdict, str) or verdict not in VERDICT_SET:
        raise ToolsError(CONTRACT_SCHEMA_INVALID, f"{path_prefix}/verdict", "hop.verdict invalid")
    vectors_digest = _require_hex_str(
        body.get("vectors_digest"), SHA256_RE, f"{path_prefix}/vectors_digest", "64-hex sha256"
    )
    consumed_schema = body.get("consumed_schema")
    if consumed_schema is not None and not isinstance(consumed_schema, str):
        raise ToolsError(
            CONTRACT_SCHEMA_INVALID, f"{path_prefix}/consumed_schema", "consumed_schema must be string or null"
        )
    emitted_schema = body.get("emitted_schema")
    if emitted_schema is not None and not isinstance(emitted_schema, str):
        raise ToolsError(
            CONTRACT_SCHEMA_INVALID, f"{path_prefix}/emitted_schema", "emitted_schema must be string or null"
        )
    return {
        "seq": seq,
        "package": pkg,
        "contract_sha256": contract_sha,
        "input_head": input_head,
        "commit_head": commit_head,
        "consumed_schema": consumed_schema,
        "emitted_schema": emitted_schema,
        "output_digest": output_digest,
        "exit_code": exit_code,
        "verdict": verdict,
        "vectors_digest": vectors_digest,
    }


def _collect_cited_outputs(
    seq: int, entry_type: str, body: dict[str, Any], cited_outputs: list[dict[str, Any]]
) -> None:
    if entry_type == "hop":
        cited_outputs.append(
            {
                "seq": seq,
                "entry_type": "hop",
                "field": "output_digest",
                "package": body["package"],
                "sha256": body["output_digest"],
            }
        )
        return

    for container in (body, body.get("fields")):
        if not isinstance(container, dict):
            continue
        for field in _CITED_OUTPUT_FIELDS:
            val = container.get(field)
            if isinstance(val, str) and SHA256_RE.fullmatch(val):
                cited_outputs.append(
                    {
                        "seq": seq,
                        "entry_type": entry_type,
                        "field": field,
                        "package": None,
                        "sha256": val,
                    }
                )
        contracts = container.get("contracts")
        if entry_type == "contract_pin" and isinstance(contracts, list):
            for item in contracts:
                if not isinstance(item, dict):
                    continue
                pkg = item.get("package")
                csha = item.get("contract_sha256")
                if isinstance(pkg, str) and isinstance(csha, str) and SHA256_RE.fullmatch(csha):
                    cited_outputs.append(
                        {
                            "seq": seq,
                            "entry_type": "contract_pin",
                            "field": "contract_sha256",
                            "package": pkg,
                            "sha256": csha,
                        }
                    )


def fingerprint_log(log_path: str | Path) -> dict[str, Any]:
    """Compute a deterministic JCS SHA-256 fingerprint over a hub log's raw bytes, log head, and outputs."""
    path = Path(log_path)
    if not path.exists():
        raise FileNotFoundError(f"Log path does not exist: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"Log path is not a regular file: {path}")

    raw_bytes = path.read_bytes()
    if not raw_bytes:
        raise ToolsError(LOG_INVALID, "", "hub log file is empty")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise ToolsError(BOM_FORBIDDEN, "", "UTF-8 BOM is forbidden in hub log")
    if b"\r" in raw_bytes:
        raise ToolsError(CR_FORBIDDEN, "", "CR byte (0x0D) is forbidden in hub log")

    raw_lines = raw_bytes[:-1].split(b"\n") if raw_bytes.endswith(b"\n") else raw_bytes.split(b"\n")
    if not raw_lines:
        raise ToolsError(LOG_INVALID, "", "hub log contains no entries")

    raw_sha256 = sha256_hex(raw_bytes)
    expected_schema: str | None = None
    prev_entry_hash = "0" * 64
    hop_outputs: list[dict[str, Any]] = []
    cited_outputs: list[dict[str, Any]] = []
    last_seq = -1
    last_entry_hash = ""

    for idx, raw_line in enumerate(raw_lines):
        if not raw_line:
            raise ToolsError(LOG_INVALID, f"/line/{idx}", "blank line in hub log")
        entry = parse_strict_json_bytes(raw_line)
        if not isinstance(entry, dict):
            raise ToolsError(LOG_INVALID, f"/line/{idx}", "log entry must be a JSON object")

        sv = entry.get("schema_version")
        if not isinstance(sv, str) or sv not in SUPPORTED_LOG_SCHEMAS:
            raise ToolsError(
                LOG_INVALID, f"/line/{idx}/schema_version", f"unsupported schema_version {sv!r}"
            )
        if expected_schema is None:
            expected_schema = sv
        elif sv != expected_schema:
            raise ToolsError(
                LOG_INVALID,
                f"/line/{idx}/schema_version",
                f"mixed schema_version {sv!r} != {expected_schema!r}",
            )

        canon = jcs_bytes(entry)
        if sv in CANONICAL_LOG_SCHEMAS and raw_line != canon:
            raise ToolsError(
                NON_CANONICAL_BYTES,
                f"/line/{idx}",
                f"{sv} log line is not canonical RFC 8785 JCS",
            )

        seq = entry.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq != idx:
            raise ToolsError(LOG_INVALID, f"/line/{idx}/seq", f"expected seq {idx}, got {seq!r}")

        prev_hash = entry.get("prev_hash")
        if not isinstance(prev_hash, str) or prev_hash != prev_entry_hash:
            raise ToolsError(
                LOG_INVALID,
                f"/line/{idx}/prev_hash",
                "prev_hash does not match hash chain",
            )

        entry_type = entry.get("entry_type")
        if not isinstance(entry_type, str) or not entry_type:
            raise ToolsError(LOG_INVALID, f"/line/{idx}/entry_type", "entry_type must be non-empty string")
        body = entry.get("body")
        if not isinstance(body, dict):
            raise ToolsError(LOG_INVALID, f"/line/{idx}/body", "body must be an object")

        entry_hash = sha256_hex(canon)
        prev_entry_hash = entry_hash
        last_seq = seq
        last_entry_hash = entry_hash

        if entry_type == "hop":
            hop_outputs.append(_extract_hop_output(seq, body))
        _collect_cited_outputs(seq, entry_type, body, cited_outputs)

    assert expected_schema is not None
    log_head = f"{last_seq}:{last_entry_hash}"
    fingerprint_basis = {
        "schema_version": expected_schema,
        "raw_sha256": raw_sha256,
        "entry_count": len(raw_lines),
        "log_head": log_head,
        "hop_outputs": hop_outputs,
        "cited_outputs": cited_outputs,
    }
    log_fingerprint_sha256 = sha256_hex(jcs_bytes(fingerprint_basis))

    return {
        "schema": "qorhub.tools.log_fingerprint.v0",
        "algorithm": "sha256",
        "byte_rule": BYTE_RULE_ID,
        "schema_version": expected_schema,
        "raw_sha256": raw_sha256,
        "entry_count": len(raw_lines),
        "log_head": log_head,
        "log_head_seq": last_seq,
        "log_head_sha256": last_entry_hash,
        "hop_outputs": hop_outputs,
        "cited_outputs": cited_outputs,
        "log_fingerprint_sha256": log_fingerprint_sha256,
    }


def fingerprint_log_json(
    log_path: str | Path,
    *,
    indent: int | None = None,
) -> str:
    """Return RFC 8785 JCS JSON for ``fingerprint_log(log_path)``."""
    payload = fingerprint_log(log_path)
    return jcs_dumps(payload, indent=indent)
