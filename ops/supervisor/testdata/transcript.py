"""Run one Python origin supervisor (start, then stop) against a fake host, for parity_test.go.

usage: transcript.py space|card ROOT API PG SITE MANIFEST SECRET_HEX SALT_HEX NOW
       transcript.py space-inline ROOT HOST SECRET_HEX SALT_HEX NOW

ROOT is the fake host the Go test made: releases, approvals, account files, and bin/ with the
fake docker and getent. The supervisors run unmodified; only their path constants, ownership,
host identity, randomness and clock are replaced. space-inline runs the standing_origin.py of the
inline-profile release under ROOT with its own constants (images, ids, host). Prints the chown
calls as JSON.
"""

import json
import os
import pathlib
import socket
import stat
import sys
import types

kind, ROOT = sys.argv[1:3]
if kind == "space-inline":
    HOST, SECRET, SALT, NOW = sys.argv[3:]
else:
    API, PG, SITE, MANIFEST, SECRET, SALT, NOW = sys.argv[3:]
    HOST = "source-example"
repo = pathlib.Path(__file__).resolve().parents[3]
os.environ["PATH"] = ROOT + "/bin:" + os.environ.get("PATH", "/usr/bin:/bin")

import secrets  # noqa: E402
import time  # noqa: E402

if kind == "space-inline":
    # The release imports its console from its own ops directory, as under systemd.
    sys.path.insert(0, ROOT + "/opt/ztatement/space-v1/" + "3" * 40 + "/ops")
    import standing_origin as m  # noqa: E402

    UID = m.UID
    script = "standing_origin.py"
else:
    sys.path.insert(0, str(repo))
    from ops import site_console  # noqa: E402

    site_console.SITE, site_console.MANIFEST, site_console.IMAGE = SITE, MANIFEST, API
if kind == "space":
    from ops import standing_origin as m  # noqa: E402

    UID = 59000
    m.IMAGE, m.PG = API, PG
    m.root = pathlib.Path(ROOT + "/opt/ztatement/space-v1/" + "3" * 40)
    script = "standing_origin.py"
elif kind == "card":
    from ops import card_supervisor as m  # noqa: E402

    UID = 59010
    m.IMAGE, m.PG = API, PG
    m.root = pathlib.Path(ROOT + "/opt/ztatement/card-v1/" + "4" * 40)
    m.SOURCE = pathlib.Path(ROOT + str(m.SOURCE))
    m.SOCKET = pathlib.Path(ROOT + str(m.SOCKET))
    m.grp = types.SimpleNamespace(getgrnam=lambda name: types.SimpleNamespace(gr_gid=995))
    script = "card_supervisor.py"
m.APPROVED = pathlib.Path(ROOT + str(m.APPROVED))
m.AUTH = pathlib.Path(ROOT + str(m.AUTH))
m.FEED = pathlib.Path(ROOT + str(m.FEED))

real_load = m.load


def load(path):
    path = pathlib.Path(path)
    return real_load(path if str(path).startswith(ROOT) else pathlib.Path(ROOT + str(path)))


m.load = load

# Ownership as root would see it: root files, and the provider's socket owned by its user.
real_stat = pathlib.Path.stat


def fake_stat(self, *, follow_symlinks=True):
    st = real_stat(self, follow_symlinks=follow_symlinks)
    if not str(self).startswith(ROOT):
        return st
    uid = UID if stat.S_ISSOCK(st.st_mode) else 0
    fields = list(st[:10])
    fields[4] = uid
    return os.stat_result(fields)


pathlib.Path.stat = fake_stat
# Python 3.14 calls os.lstat directly from Path.lstat.
pathlib.Path.lstat = lambda self: fake_stat(self, follow_symlinks=False)
chowns = []


def chown(path, uid, gid, *, follow_symlinks=True):
    chowns.append(f"{str(path)[len(ROOT):]} {uid} {gid}")


os.chown = chown
os.geteuid = lambda: 0
os.uname = lambda: types.SimpleNamespace(nodename=HOST + ".example")
secrets.token_hex = lambda n: SECRET
secrets.token_bytes = lambda n: bytes.fromhex(SALT)
time.time = lambda: float(NOW)

notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
notify.bind(ROOT + "/notify")
os.environ["NOTIFY_SOCKET"] = ROOT + "/notify"

sys.argv = [script, "start"]
try:
    m.main()
except RuntimeError as e:
    assert str(e) == "origin stopped", e
else:
    raise AssertionError("the origin did not stop")
assert notify.recv(64) == b"READY=1"
sys.argv = [script, "stop"]
m.main()
print(json.dumps({"chown": chowns}))
