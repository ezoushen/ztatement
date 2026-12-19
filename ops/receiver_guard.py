"""The receiver host's guard: the systemd unit that loads its nft table, and that table.

The defaults are the names this repository's provisioning uses. A host whose guard was set up under
other names lists them in /etc/ztatement-space/receiver-guard.json, for example
{"unit": "host-guard", "table": "inet host_guard"}. Staging, the unit switch, provisioning, the edge
node, the standing units and the ingress all read that file, so one host uses one pair of names.
"""

import json
import re
from pathlib import Path

PATH = Path("/etc/ztatement-space/receiver-guard.json")
DEFAULT = {"unit": "receiver-guard", "table": "inet receiver_guard"}


def check(guard):
    """Return guard if it is exactly a unit name and an inet table name, else raise ValueError.

    The checks raise explicitly, so they also hold under python -O. A table name has letters and
    underscores only, the same rule as ops/card_guard.py and ops/checks/card_facts.sh apply.
    """
    if not isinstance(guard, dict) or set(guard) != set(DEFAULT):
        raise ValueError("guard names")
    unit, table = guard["unit"], guard["table"]
    if not isinstance(unit, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", unit):
        raise ValueError("guard unit")
    if not isinstance(table, str) or not re.fullmatch(r"inet [a-z][a-z_]{0,31}", table):
        raise ValueError("guard table")
    return guard


def read(path=PATH):
    """The guard's unit and table, and the bytes of the host's file they came from (None without one).

    The file is read once, so the names checked and the bytes returned are the same."""
    if not path.exists() and not path.is_symlink():
        return dict(DEFAULT), None
    if path.is_symlink() or not path.is_file():
        raise ValueError("guard names file")
    data = path.read_bytes()
    return check(json.loads(data)), data


def names(path=PATH):
    """The guard's unit and table: the host's file if there is one, else the defaults."""
    return read(path)[0]
