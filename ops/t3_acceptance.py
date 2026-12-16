"""Use separate timed and standing client grants with the installed, pinned Space transport."""

import json
import os
import re
import runpy
import stat
import sys
import time
from hashlib import sha256
from pathlib import Path

REVISION = "0000000000000000000000000000000000000000"
TRANSPORT = "9b2415308c8b22c6c6537d6fe6d29e387d76880bbe59125b9a0c89d09e6a4266"


def authorization(directory, now, *, standing=False):
    folder = directory.lstat()
    if folder.st_uid != os.getuid() or folder.st_mode != stat.S_IFDIR | 0o700:
        raise ValueError
    fd = os.open(
        directory / ("standing.json" if standing else "acceptance.json"),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            info.st_uid != os.getuid()
            or info.st_mode != stat.S_IFREG | 0o600
            or info.st_nlink != 1
            or info.st_size > 512
        ):
            raise ValueError
        grant = json.load(stream)
    if standing:
        if not (
            set(grant) == {"approval", "token"}
            and re.fullmatch("[a-f0-9]{64}", grant["approval"])
            and re.fullmatch("[a-f0-9]{64}", grant["token"])
        ):
            raise ValueError
    elif not (
        type(grant["at"]) is int
        and type(grant["until"]) is int
        and grant["at"] <= now < grant["until"] - 100
        and grant["until"] - grant["at"] <= 3600
        and re.fullmatch("[0-9a-f]{64}", grant["token"])
    ):
        raise ValueError
    return "Bearer " + grant["token"]


def main():
    if sys.argv[1:] not in ([], ["--standing"]):
        raise ValueError
    standing = sys.argv[1:] == ["--standing"]
    base = Path(__file__).resolve().parent
    script = base / REVISION / "t3_transport.py"
    if sha256(script.read_bytes()).hexdigest() != TRANSPORT:
        raise ValueError
    trusted = Path("/Library/Ztatement/acceptance/receiver.sha256")
    st = trusted.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise ValueError
    pin = trusted.read_text().strip()
    if not re.fullmatch("[a-f0-9]{64}", pin):
        raise ValueError
    sys.argv = [str(script), str(base / "receiver.pem"), pin, "8443", "--direct"]
    os.environ["ZTATEMENT_SPACE_T3_AUTHORIZATION"] = authorization(
        base, time.time(), standing=standing
    )
    runpy.run_path(str(script), run_name="__main__")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, TypeError, ValueError):
        sys.exit("Connection refused")
