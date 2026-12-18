"""Host guard exceptions for one card authorizer run. Run as root by the authorizer's unit.

The authorizer host keeps a guard table whose incoming and outgoing chains drop by default. The
authorizer gets exactly these exceptions, and every other tailnet or private address stays blocked:
- in: TCP to the authorizer's port from the two clients in `peers` (zloop's host, Rakazo's host);
- out: TCP from the authorizer and the status relay to the source relay's host and port;
- out: TCP 443 from the authorizer to the address of the Rakazo webhook host.
Each rule carries TAG, so close() removes only these rules. The receiver's ingress checks a baseline
of the incoming chain before it opens, so the unit starts after that ingress and stops with it.
"""

import ipaddress
import json
import os
import pwd
import re
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

TAG = "ztatement_card_v1"
TAILNET = ipaddress.ip_network("100.64.0.0/10")
AUTHORIZER = Path("/etc/ztatement-card/authorizer.json")
GUARD = Path("/etc/ztatement-card/guard.json")


def command(*args, data=None):
    return subprocess.check_output(args, input=data, text=True, timeout=10).strip()


def uid(name):
    return pwd.getpwnam(name).pw_uid


def resolve(host):
    return {a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET)}


def plan(auth, guard, uid=uid):
    """The rules for one run, from the authorizer's config and the guard file."""
    assert set(guard) == {"table", "interface", "webhook"}, "guard keys"
    table, interface, webhook = guard["table"], guard["interface"], guard["webhook"]
    assert re.fullmatch(r"inet [a-z][a-z_]{0,31}", table), "guard table"
    assert interface in ("tailscale0", "lab0"), "guard interface"
    receiver, port, relay, peers = (
        auth["bind"],
        auth["port"],
        auth["relay"],
        auth["peers"],
    )
    assert set(peers) == {"zloop", "zozo"}, "peers"
    clients = sorted(peers.values())
    hosts = [receiver, *clients, relay["host"], webhook]
    assert all(ipaddress.IPv4Address(h) in TAILNET for h in hosts), "tailnet addresses"
    assert len({receiver, *clients}) == 3 and receiver not in (relay["host"], webhook)
    assert all(type(p) is int and 0 < p < 65536 for p in (port, relay["port"]))
    url = urlsplit(auth["webhook"]["url"])
    assert url.scheme == "https" and url.port in (None, 443), "webhook port"
    rules = [
        f'add rule {table} incoming iifname "{interface}" ip saddr {peer} ip daddr {receiver} '
        f'tcp dport {port} ct state new accept comment "{TAG}"'
        for peer in clients
    ]
    allowed = (
        ("ztatement-authorizer", relay["host"], relay["port"]),
        ("ztatement-relay", relay["host"], relay["port"]),
        ("ztatement-authorizer", webhook, 443),
    )
    # Inserted ahead of the chain's private-address drop.
    rules += [
        f'insert rule {table} outgoing oifname "{interface}" meta skuid {uid(user)} ip daddr {host} '
        f'tcp dport {dport} ct state new accept comment "{TAG}"'
        for user, host, dport in allowed
    ]
    return table, url.hostname, "".join(rule + "\n" for rule in rules)


def listing(table, chain):
    return command("nft", "-a", "list", "chain", *table.split(), chain)


def installed(table):
    return [
        (chain, handle)
        for chain in ("incoming", "outgoing")
        for handle in re.findall(
            rf'comment "{TAG}"\s+# handle (\d+)', listing(table, chain)
        )
    ]


def close(table):
    handles = installed(table)
    if handles:
        command(
            "nft",
            "-f",
            "-",
            data="".join(f"delete rule {table} {c} handle {h}\n" for c, h in handles),
        )
    assert not installed(table)


def open_rules(auth, guard, uid=uid, resolve=resolve):
    table, host, data = plan(auth, guard, uid)
    # The webhook name must reach the one address opened for it.
    assert resolve(host) == {guard["webhook"]}, "webhook address"
    close(table)
    # Nothing else may open the authorizer's port, such as the receiver ingress's own card rules.
    assert f"tcp dport {auth['port']} " not in listing(table, "incoming"), (
        "port already open"
    )
    command("nft", "--check", "-f", "-", data=data)
    command("nft", "-f", "-", data=data)
    try:
        assert len(installed(table)) == data.count("\n")
    except BaseException:
        close(table)
        raise


if __name__ == "__main__":
    if not __debug__ or os.geteuid():
        sys.exit(1)
    guard = json.loads(GUARD.read_bytes())
    if sys.argv[1:] == ["open"]:
        open_rules(json.loads(AUTHORIZER.read_bytes()), guard)
    elif sys.argv[1:] == ["close"]:
        close(guard["table"])
    else:
        sys.exit(1)
