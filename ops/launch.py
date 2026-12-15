"""Root-owned releases run only with operator-installed trust and credentials."""

import asyncio
import fcntl
import json
import os
import stat
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root), str(root / "vendor")]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from statements import require
from watcher_runtime import serve


def inputs(role):
    expected = {"binding.json", "local.pem", "local.key", "peer.pem"}
    if role == "source":
        expected.add("observer.key")
    names = os.environ.pop("LISTEN_FDNAMES").split(":")
    require(os.environ.pop("LISTEN_PID") == str(os.getpid()))
    require(int(os.environ.pop("LISTEN_FDS")) == len(names) == len(expected))
    require(set(names) == expected)
    files = {}
    for fd, name in enumerate(names, 3):
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0)
            require(stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1)
            require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
            require(0 < st.st_size <= 65536)
            files[name] = f.read(st.st_size)
            require(len(files[name]) == st.st_size)
    return files


def tls_file(data):
    # TLS libraries reopen paths after systemd has dropped root privileges.
    fd = os.memfd_create("ztatement", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    os.fchmod(fd, 0o400)
    require(os.write(fd, data) == len(data))
    fcntl.fcntl(
        fd,
        fcntl.F_ADD_SEALS,
        fcntl.F_SEAL_SHRINK
        | fcntl.F_SEAL_GROW
        | fcntl.F_SEAL_WRITE
        | fcntl.F_SEAL_SEAL,
    )
    return f"/proc/self/fd/{fd}"


def launch():
    os.umask(0o077)
    require(os.geteuid() != 0)
    role = (root / "ROLE").read_text().strip()
    require(role in ("source", "receiver"))
    files = inputs(role)
    cfg = json.loads(files["binding.json"])
    require("signingKey" not in cfg)
    require(
        cfg["revision"] == (root / "REVISION").read_text().strip()
        and cfg["role"] == role
    )
    require(
        cfg["store"]["audience"]
        == "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001"
    )
    require(cfg["store"]["space"] == "00000000000000000000000000000001")
    require(cfg["store"]["subject"] != cfg["store"]["collector"])
    cfg["store"]["directory"] = os.environ["STATE_DIRECTORY"]
    cfg["tls"].update(
        cert=tls_file(files["local.pem"]),
        key=tls_file(files["local.key"]),
        ca=tls_file(files["peer.pem"]),
    )
    signer = None
    if role == "source":
        signer = Ed25519PrivateKey.from_private_bytes(files["observer.key"])
    asyncio.run(serve(cfg, signer))


if __name__ == "__main__":
    try:
        launch()
    except Exception:  # noqa: BLE001 - no credential details in logs
        sys.exit("Service start refused")
