#!/usr/bin/env bash
# Keep relative transcript, mapping and output paths relative to the caller.
set -eu

if ! command -v python3 >/dev/null 2>&1; then
  echo "qorhub_adapt: Python 3.13 is required as python3 on PATH." >&2
  exit 2
fi

ideas=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../ideas" && pwd -P)
export PYTHONPATH="$ideas/agent-hub-adapter:$ideas/agent-hub-contract:$ideas/agent-hub-writer:$ideas/agent-hub-checker"
export PYTHONSAFEPATH=1 PYTHONDONTWRITEBYTECODE=1
python3 -c '
import sys
if sys.version_info[:2] != (3, 13):
    sys.exit("qorhub_adapt: Python 3.13 is required. Check python3 on PATH.")
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    sys.exit("qorhub_adapt: cryptography with Ed25519 is required for Python 3.13.")
'
exec python3 -m qorhub_adapter "$@"
