"""Root-owned releases run only with operator-installed trust and credentials."""

import asyncio
import json
import os
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root), str(root / "vendor")]
from statements import require
from watcher_runtime import serve


def launch():
    os.umask(0o077)
    require(os.geteuid() != 0)
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    cfg = json.loads((credentials / "binding.json").read_text())
    require(
        cfg["revision"] == (root / "REVISION").read_text().strip()
        and cfg["role"] == (root / "ROLE").read_text().strip()
    )
    require(
        cfg["store"]["audience"]
        == "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001"
    )
    require(cfg["store"]["space"] == "00000000000000000000000000000001")
    require(cfg["store"]["subject"] != cfg["store"]["collector"])
    cfg["store"]["directory"] = os.environ["STATE_DIRECTORY"]
    cfg["tls"].update(
        cert=str(credentials / "local.pem"),
        key=str(credentials / "local.key"),
        ca=str(credentials / "peer.pem"),
    )
    if cfg["role"] == "source":
        cfg["signingKey"] = str(credentials / "observer.key")
    asyncio.run(serve(cfg))


if __name__ == "__main__":
    try:
        launch()
    except Exception:  # noqa: BLE001 - no credential details in logs
        sys.exit("Service start refused")
