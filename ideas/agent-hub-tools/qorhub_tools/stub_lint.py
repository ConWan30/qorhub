"""Python AST stub detector (pure stdlib)."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", ".pytest_cache", ".mypy_cache"})


@dataclass(frozen=True)
class StubFinding:
    """A detected stub function or method."""

    path: str
    lineno: int
    qualname: str
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "lineno": self.lineno,
            "qualname": self.qualname,
            "reason": self.reason,
        }


def _is_docstring_stmt(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    )


def _is_ellipsis_stmt(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and node.value.value is Ellipsis
    )


def _is_not_implemented_raise(node: ast.stmt) -> bool:
    if not isinstance(node, ast.Raise) or node.exc is None:
        return False
    exc = node.exc
    if isinstance(exc, ast.Call):
        exc = exc.func
    if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
        return True
    if isinstance(exc, ast.Attribute) and exc.attr == "NotImplementedError":
        return True
    return False


def _classify_stub_body(body: list[ast.stmt]) -> str | None:
    effective = list(body)
    if effective and _is_docstring_stmt(effective[0]):
        effective = effective[1:]

    if not effective:
        return "docstring-only"
    if len(effective) == 1:
        stmt = effective[0]
        if isinstance(stmt, ast.Pass):
            return "pass"
        if _is_ellipsis_stmt(stmt):
            return "ellipsis"
        if _is_not_implemented_raise(stmt):
            return "raise-not-implemented"
    return None


class _StubVisitor(ast.NodeVisitor):
    def __init__(self, path: str) -> None:
        self._path = path
        self._scope: list[str] = []
        self.findings: list[StubFinding] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._scope.append(node.name)
        reason = _classify_stub_body(node.body)
        if reason is not None:
            self.findings.append(
                StubFinding(
                    path=self._path,
                    lineno=node.lineno,
                    qualname=".".join(self._scope),
                    reason=reason,
                )
            )
        self.generic_visit(node)
        self._scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)


def lint_file(path: str | Path) -> list[StubFinding]:
    """Inspect a single Python file and return all stub findings."""
    file_path = Path(path)
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))
    visitor = _StubVisitor(file_path.as_posix())
    visitor.visit(tree)
    return visitor.findings


def _iter_python_files(paths: Iterable[str | Path]) -> list[Path]:
    collected: list[Path] = []
    for raw in paths:
        target = Path(raw)
        if not target.exists():
            raise FileNotFoundError(f"Path does not exist: {target}")
        if target.is_file():
            if target.suffix == ".py":
                collected.append(target)
        elif target.is_dir():
            for candidate in target.rglob("*.py"):
                if any(part in _SKIP_DIRS for part in candidate.parts):
                    continue
                if candidate.is_file():
                    collected.append(candidate)
    collected.sort(key=lambda item: item.as_posix())
    return collected


def lint_stubs(paths: Iterable[str | Path]) -> list[StubFinding]:
    """Scan files or directories for stub functions and methods."""
    findings: list[StubFinding] = []
    for file_path in _iter_python_files(paths):
        findings.extend(lint_file(file_path))
    return findings
