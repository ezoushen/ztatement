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


def names(path=PATH):
    """The guard's unit and table: the host's file if there is one, else the defaults."""
    if not path.exists() and not path.is_symlink():
        return dict(DEFAULT)
    assert path.is_file() and not path.is_symlink(), "guard names file"
    found = json.loads(path.read_bytes())
    assert isinstance(found, dict) and set(found) == set(DEFAULT), "guard names"
    assert isinstance(found["unit"], str) and re.fullmatch(
        r"[a-z][a-z0-9-]{0,62}", found["unit"]
    ), "guard unit"
    assert isinstance(found["table"], str) and re.fullmatch(
        r"inet [a-z][a-z0-9_]{0,31}", found["table"]
    ), "guard table"
    return found
