"""Start one card-authorization program from a root-owned release with its vendored dependencies.

Programs run with -I, so neither the environment nor the working directory can add modules.
"""

import runpy
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
PROGRAMS = {
    "authorizer": "ztatement/authorizer/server.py",
    "relay": "ztatement/source/source_relay.py",
    "signer": "ztatement/approval/ct_signer.py",
    "verifier": "ztatement/mcp/project_verify.py",
}

if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in PROGRAMS:
        raise SystemExit(
            "usage: card_launch.py authorizer|relay|signer|verifier ARG..."
        )
    sys.path[:0] = [str(root), str(root / "vendor")]
    sys.argv = [str(root / PROGRAMS[sys.argv[1]]), *sys.argv[2:]]
    runpy.run_path(sys.argv[0], run_name="__main__")
