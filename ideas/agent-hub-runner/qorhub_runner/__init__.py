"""Read-only local dry-run Hub runner (executes: false).

Scans qor-loop tasks/, ops/evidence/, open GitHub PRs via read-only `gh pr list`,
or a given QorHub JSONL log file (`--log`), then prints the next recommended hop
without mutating any file or PR.
"""

__all__ = ["RunnerLogError", "scan_log", "scan_log_bytes", "scan_repo"]

from .scanner import RunnerLogError, scan_log, scan_log_bytes, scan_repo
