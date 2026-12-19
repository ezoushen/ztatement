"""Check the receiver guard's accept rules, with and without the card authorizer's port, and that a run uses
the host's guard unit and table."""

import json
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "ops"))
import direct_ingress

RECEIVER, PROJECT, SOURCE = "100.64.0.1", "100.64.0.2", "100.64.0.3"


def routes(**options):
    data = direct_ingress.rules(RECEIVER, PROJECT, SOURCE, **options)
    found = []
    for line in data.splitlines():
        words = line.split()
        assert words[:5] == ["add", "rule", "inet", "receiver_guard", "incoming"]
        assert words[words.index("daddr") + 1] == RECEIVER
        assert line.endswith('accept comment "ztatement_space_v1"')
        found.append(
            (words[words.index("saddr") + 1], int(words[words.index("dport") + 1]))
        )
    return found


def main():
    direct = [(PROJECT, 8443), (SOURCE, 8443), (SOURCE, 8445)]
    shared = [(PROJECT, 443), (SOURCE, 443)]
    card = [(PROJECT, 8447), (SOURCE, 8447)]
    assert routes() == direct
    assert routes(shared=True) == shared
    print("PASS without the card option the guard opens the same ports as before")
    assert routes(card=True) == direct + card
    assert routes(shared=True, card=True) == shared + card
    print(
        "PASS the card option opens 8447 to the project host and the source host only"
    )
    for hosts in ((RECEIVER, RECEIVER, SOURCE), (RECEIVER, PROJECT, "192.168.1.2")):
        try:
            direct_ingress.rules(*hosts, card=True)
        except AssertionError:
            continue
        raise AssertionError(hosts)
    print("PASS repeated or non-tailnet hosts are refused with the card option too")


class Host:
    """tailscale, systemctl and nft as one receiver host whose guard has its own names."""

    def __init__(self, guard):
        self.guard, self.shields, self.rules, self.next = guard, "true", [], 400
        self.base = (
            f"table {guard['table']} {{\n\tchain incoming {{\n\t\ttype filter hook input "
            "priority -90; policy drop;\n\t}\n}"
        )
        self.peers = {RECEIVER: "n1", PROJECT: "n2", SOURCE: "n3"}

    def __call__(self, *args, data=None):
        assert not any("receiver_guard" in a or "receiver-guard" in a for a in args), (
            args
        )
        table = self.guard["table"].split()
        match args:
            case ("tailscale", "get", "shields-up"):
                return self.shields
            case ("tailscale", "get", "ssh" | "webclient"):
                return "false"
            case ("tailscale", "serve", "status", "--json"):
                return "{}"
            case ("tailscale", "set", flag):
                self.shields = flag.split("=")[1]
                return ""
            case ("tailscale", "ip", "-4"):
                return RECEIVER
            case ("tailscale", "status", "--json"):
                nodes = [
                    {"TailscaleIPs": [ip], "ID": n} for ip, n in self.peers.items()
                ]
                return json.dumps(
                    {"Self": nodes[0], "Peer": dict(enumerate(nodes[1:]))}
                )
            case ("systemctl", "is-active", unit):
                return "active" if unit == self.guard["unit"] else "inactive"
            case ("nft", "list", "chain", *chain) if chain == [*table, "incoming"]:
                return self.base
            case ("nft", "-a", "list", "chain", *chain) if chain == [
                *table,
                "incoming",
            ]:
                return "\n".join(f"{r} # handle {h}" for h, r in self.rules)
            case ("nft", "--check", "-f", "-"):
                return ""
            case ("nft", "-f", "-"):
                for line in data.splitlines():
                    if line.startswith("delete"):
                        prefix = f"delete rule {self.guard['table']} incoming handle "
                        assert line.startswith(prefix), line
                        handle = int(line.removeprefix(prefix))
                        self.rules = [(h, r) for h, r in self.rules if h != handle]
                    else:
                        prefix = f"add rule {self.guard['table']} incoming "
                        assert line.startswith(prefix), line
                        self.next += 1
                        self.rules.append((self.next, line.removeprefix(prefix)))
                return ""
        raise AssertionError(args)


def guard_names():
    guard = {"unit": "host-guard", "table": "inet host_guard"}
    data = direct_ingress.rules(
        RECEIVER, PROJECT, SOURCE, shared=True, table=guard["table"]
    )
    assert all(
        line.split()[2:4] == ["inet", "host_guard"] for line in data.splitlines()
    )
    host = Host(guard)
    direct_ingress.command = host
    config = {
        "baseline": direct_ingress.digest(host.base),
        "hosts": [RECEIVER, PROJECT, SOURCE],
        "ids": [direct_ingress.digest(n) for n in host.peers.values()],
        "delivery": "https",
    }
    direct_ingress.open_ports(config, guard)
    opened = [
        re.search(r"saddr (\S+) .* dport (\d+)", r).groups() for _, r in host.rules
    ]
    assert opened == [(PROJECT, "443"), (SOURCE, "443")] and host.shields == "false"
    direct_ingress.close(guard["table"])
    assert host.rules == [] and host.shields == "true"
    # Another host's guard unit is active, not the named one: nothing opens.
    direct_ingress.command = Host({"unit": "other-guard", "table": guard["table"]})
    try:
        direct_ingress.open_ports(config, guard)
    except AssertionError:
        pass
    else:
        raise AssertionError("opened while the named guard unit was inactive")
    print(
        "PASS a run checks the host's named guard unit and baseline, and opens and closes rules in its named table"
    )


if __name__ == "__main__":
    main()
    guard_names()
