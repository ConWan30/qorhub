"""Draft 2020-12 JSON Schema subset validator using bundled schemas/v0.4.json."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .strict_json import json_pointer

_SCHEMA_PATH = Path(__file__).parent / "schemas" / "v0.4.json"
V04_SCHEMA = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
_COMPILED_REGEX: dict[str, re.Pattern] = {}


def _regex(pattern: str) -> re.Pattern:
    pat = _COMPILED_REGEX.get(pattern)
    if pat is None:
        # Anchor with \A...\Z so Python $ never permits a trailing newline bypass (B1).
        anchored = pattern
        if anchored.startswith("^"):
            anchored = r"\A" + anchored[1:]
        if anchored.endswith("$"):
            anchored = anchored[:-1] + r"\Z"
        pat = re.compile(anchored)
        _COMPILED_REGEX[pattern] = pat
    return pat


def _resolve_ref(ref: str, root: dict) -> dict:
    node = root
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def validate_schema(inst, schema_node: dict = V04_SCHEMA, root: dict = V04_SCHEMA, path: list | None = None) -> list[tuple[str, str]]:
    """Validate inst against schema_node, returning [(rfc6901_field_path, reason)]."""
    if path is None:
        path = []
    errs: list[tuple[str, str]] = []
    if "$ref" in schema_node:
        errs.extend(validate_schema(inst, _resolve_ref(schema_node["$ref"], root), root, path))
    if "const" in schema_node and inst != schema_node["const"]:
        errs.append((json_pointer(path), "const mismatch"))
    if "enum" in schema_node and inst not in schema_node["enum"]:
        errs.append((json_pointer(path), "enum mismatch"))
    t = schema_node.get("type")
    if t is not None:
        ok = False
        types = t if isinstance(t, list) else [t]
        for typ in types:
            if typ == "object" and isinstance(inst, dict):
                ok = True
            elif typ == "array" and isinstance(inst, list):
                ok = True
            elif typ == "string" and isinstance(inst, str):
                ok = True
            elif typ == "integer" and isinstance(inst, int) and not isinstance(inst, bool):
                ok = True
            elif typ == "boolean" and isinstance(inst, bool):
                ok = True
            elif typ == "null" and inst is None:
                ok = True
        if not ok:
            errs.append((json_pointer(path), f"expected type {t}"))
            return errs
    if isinstance(inst, int) and not isinstance(inst, bool):
        if "minimum" in schema_node and inst < schema_node["minimum"]:
            errs.append((json_pointer(path), "below minimum"))
        if "maximum" in schema_node and inst > schema_node["maximum"]:
            errs.append((json_pointer(path), "above maximum"))
    if isinstance(inst, str):
        if "minLength" in schema_node and len(inst) < schema_node["minLength"]:
            errs.append((json_pointer(path), "below minLength"))
        if "maxLength" in schema_node and len(inst) > schema_node["maxLength"]:
            errs.append((json_pointer(path), "above maxLength"))
        if "pattern" in schema_node and not _regex(schema_node["pattern"]).fullmatch(inst):
            errs.append((json_pointer(path), "pattern mismatch"))
    if isinstance(inst, list):
        if "minItems" in schema_node and len(inst) < schema_node["minItems"]:
            errs.append((json_pointer(path), "below minItems"))
        if "maxItems" in schema_node and len(inst) > schema_node["maxItems"]:
            errs.append((json_pointer(path), "above maxItems"))
        if "items" in schema_node:
            for idx, item in enumerate(inst):
                errs.extend(validate_schema(item, schema_node["items"], root, path + [idx]))
    if isinstance(inst, dict):
        for req in schema_node.get("required", ()):
            if req not in inst:
                errs.append((json_pointer(path + [req]), f"missing required field {req}"))
        props = schema_node.get("properties", {})
        for k, sub in props.items():
            if k in inst:
                errs.extend(validate_schema(inst[k], sub, root, path + [k]))
        if schema_node.get("additionalProperties") is False:
            for k in inst:
                if k not in props:
                    errs.append((json_pointer(path + [k]), f"unexpected field {k}"))
    if "oneOf" in schema_node:
        matched = sum(1 for sub in schema_node["oneOf"] if not validate_schema(inst, sub, root, path))
        if matched != 1:
            errs.append((json_pointer(path), f"oneOf matched {matched}"))
    for sub in schema_node.get("allOf", ()):
        if "if" in sub:
            if not validate_schema(inst, sub["if"], root, path):
                errs.extend(validate_schema(inst, sub["then"], root, path))
        else:
            errs.extend(validate_schema(inst, sub, root, path))
    return errs
