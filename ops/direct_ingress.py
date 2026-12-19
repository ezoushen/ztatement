"""Network ingress for one receiver run. Execute as root with ExecStopPost=... close."""

import hashlib
import json
import os
import re
import subprocess
import sys
from ipaddress import IPv4Address, ip_network
from pathlib import Path

TAG = "ztatement_space_v1"
CARD_PORT = 8447


def command(*args, data=None):
    return subprocess.check_output(args, input=data, text=True, timeout=10).strip()


def digest(data):
    return hashlib.sha256(data.encode()).hexdigest()


def rules(
    receiver,
    project,
    source,
    interface="tailscale0",
    *,
    shared=False,
    card=False,
    table="inet receiver_guard",
):
    hosts = (receiver, project, source)
    assert len(set(hosts)) == 3
    assert all(IPv4Address(ip) in ip_network("100.64.0.0/10") for ip in hosts)
    assert interface in ("tailscale0", "lab0")
    routes = (
        ((project, 443), (source, 443))
        if shared
        else ((project, 8443), (source, 8443), (source, 8445))
    )
    if card:
        # The card authorizer: zloop on the project host, Rakazo's MCP client on the source host.
        routes += ((project, CARD_PORT), (source, CARD_PORT))
    return "".join(
        f'add rule {table} incoming iifname "{interface}" ip saddr {peer} ip daddr {receiver} tcp dport {port} ct state new accept comment "{TAG}"\n'
        for peer, port in routes
    )


def installed(table):
    listing = command("nft", "-a", "list", "chain", *table.split(), "incoming")
    return re.findall(rf'comment "{TAG}"\s+# handle (\d+)', listing)


def close(table):
    try:
        command("tailscale", "set", "--shields-up=true")
        assert command("tailscale", "get", "shields-up") == "true"
    finally:
        handles = installed(table)
        command(
            "nft",
            "-f",
            "-",
            data="".join(
                f"delete rule {table} incoming handle {handle}\n" for handle in handles
            ),
        )
    assert not installed(table)


def open_ports(config, guard):
    """guard: the receiver guard's unit and table (receiver_guard.names())."""
    table = guard["table"]
    assert not installed(table)
    assert command("tailscale", "get", "shields-up") == "true"
    assert command("tailscale", "get", "ssh") == "false"
    assert command("tailscale", "get", "webclient") == "false"
    assert json.loads(command("tailscale", "serve", "status", "--json")) == {}
    assert command("systemctl", "is-active", guard["unit"]) == "active"
    baseline = command("nft", "list", "chain", *table.split(), "incoming")
    assert "policy drop;" in baseline and digest(baseline) == config["baseline"]
    state = json.loads(command("tailscale", "status", "--json"))
    receiver, project, source = config["hosts"]
    assert command("tailscale", "ip", "-4") == receiver
    ids = {
        n["TailscaleIPs"][0]: digest(n["ID"])
        for n in [state["Self"], *state["Peer"].values()]
        if n.get("TailscaleIPs")
    }
    assert [ids[x] for x in (receiver, project, source)] == config["ids"]
    shared = config.get("delivery") == "https"
    assert "delivery" not in config or shared
    card = config.get("card", False)
    assert type(card) is bool
    data = rules(receiver, project, source, shared=shared, card=card, table=table)
    count = data.count("\n")
    command("nft", "--check", "-f", "-", data=data)
    command("nft", "-f", "-", data=data)
    try:
        assert len(installed(table)) == count
        command("tailscale", "set", "--shields-up=false")
        assert command("tailscale", "get", "shields-up") == "false"
        assert len(installed(table)) == count
    except BaseException:
        close(table)
        raise


if __name__ == "__main__":
    if (
        not __debug__
        or os.geteuid()
        or command("hostname", "-s")
        != json.loads(Path(__file__).with_name("site.json").read_bytes())[
            "receiverHost"
        ]
    ):
        sys.exit(1)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from receiver_guard import names

    guard = names()
    if sys.argv[1:] == ["close"]:
        close(guard["table"])
    elif sys.argv[1:] == ["open"]:
        open_ports(json.load(sys.stdin), guard)
    else:
        sys.exit(1)
