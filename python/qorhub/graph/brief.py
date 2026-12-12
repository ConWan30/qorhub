"""Budgeted preflight brief generator over ACTIVE lessons.

Token estimator (deterministic, an ESTIMATE rather than a model tokenizer count):
``estimate_tokens(text) = ceil(len(text.encode("utf-8")) / 4)`` for each rendered rule line.

Ranking key (ascending sort): ``(-scope_match, -severity_rank, -promoted_seq, lesson_id)`` where
``scope_match`` counts matching tags plus lesson paths that equal or contain a requested path.
Rules are taken in rank order until ``max_rules`` or ``max_tokens`` would be exceeded; every
lower-ranked rule after that point is dropped, so neither budget is ever overflowed.
"""

from __future__ import annotations

from .constants import BRIEF_SCHEMA, SEVERITY_RANK, STATUS_ACTIVE
from .gate import check_budget, replay


def estimate_tokens(text: str) -> int:
    n = len(text.encode("utf-8"))
    return (n + 3) // 4


def render_rule(lesson_id: str, lesson: dict) -> str:
    return f"- [{lesson_id}] {lesson['severity']}: {lesson['rule']}"


def _path_hit(lesson_path: str, query: str) -> bool:
    base = lesson_path.rstrip("/")
    return query == lesson_path or query == base or query.startswith(base + "/")


def _scope(lesson: dict, tags: list[str], paths: list[str]) -> int:
    tag_hits = len(set(lesson["tags"]) & set(tags))
    path_hits = sum(1 for lp in lesson["paths"] if any(_path_hit(lp, q) for q in paths))
    return tag_hits + path_hits


def generate_preflight_brief(
    state: dict,
    *,
    max_rules: int,
    max_tokens: int,
    tags: list[str] | tuple[str, ...] = (),
    paths: list[str] | tuple[str, ...] = (),
) -> dict:
    check_budget(max_rules, max_tokens)
    tags, paths = sorted(set(tags)), sorted(set(paths))
    scoped = bool(tags or paths)
    ranked = []
    for lesson_id, lesson in state.items():
        if lesson["status"] != STATUS_ACTIVE:
            continue
        scope = _scope(lesson, tags, paths)
        if scoped and scope == 0:
            continue
        key = (-scope, -SEVERITY_RANK[lesson["severity"]], -lesson["promoted_seq"], lesson_id)
        ranked.append((key, lesson_id, lesson, scope))
    ranked.sort(key=lambda r: r[0])

    included: list[dict] = []
    used = 0
    for _key, lesson_id, lesson, scope in ranked:
        line = render_rule(lesson_id, lesson)
        cost = estimate_tokens(line)
        if len(included) >= max_rules or used + cost > max_tokens:
            break
        included.append({"lesson_id": lesson_id, "severity": lesson["severity"], "scope_match": scope, "line": line, "estimated_tokens": cost})
        used += cost
    return {
        "schema": BRIEF_SCHEMA,
        "max_rules": max_rules,
        "max_tokens": max_tokens,
        "tags": tags,
        "paths": paths,
        "included_count": len(included),
        "dropped_count": len(ranked) - len(included),
        "estimated_tokens": used,
        "rules": included,
        "brief_text": "\n".join(r["line"] for r in included),
    }


def preflight_from_log(log_bytes: bytes, policy_roles: dict[str, str], **kwargs) -> dict:
    state, _tip, _count = replay(log_bytes, policy_roles)
    return generate_preflight_brief(state, **kwargs)
