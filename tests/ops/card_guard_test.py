"""The card authorizer's host guard exceptions and the unit that opens and closes them."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "ops"))
import card_guard
import receiver_guard
import stage

TABLE = "inet guard_x"
IDS = {"ztatement-authorizer": 991, "ztatement-relay": 992}
AUTH = {
    "relay": {"host": "100.64.0.12", "port": 8460},
    "webhook": {"url": "https://rakazo.example.invalid/api/v1/bots/b/webhook"},
}
GUARD = {"table": TABLE, "interface": "tailscale0", "webhook": "100.64.0.13"}
EXPECTED = [
    'insert rule inet guard_x outgoing oifname "tailscale0" meta skuid 991 ip daddr 100.64.0.12 tcp dport 8460 ct state new accept comment "ztatement_card_v1"',
    'insert rule inet guard_x outgoing oifname "tailscale0" meta skuid 992 ip daddr 100.64.0.12 tcp dport 8460 ct state new accept comment "ztatement_card_v1"',
    'insert rule inet guard_x outgoing oifname "tailscale0" meta skuid 991 ip daddr 100.64.0.13 tcp dport 443 ct state new accept comment "ztatement_card_v1"',
]


class Nft:
    """An in-memory guard table with handles, as `nft` prints and edits it."""

    def __init__(self, drop=False):
        self.next, self.drop = 100, drop
        self.chains = {
            "incoming": [
                (5, 'iifname "lo" accept'),
                (6, "ct state established,related accept"),
                (
                    316,
                    'iifname "tailscale0" ip saddr 100.64.0.11 ip daddr 100.64.0.10 tcp dport 443 ct state new accept comment "ztatement_space_v1"',
                ),
            ],
            "outgoing": [
                (8, 'oifname "lo" accept'),
                (9, "ct state established,related accept"),
                (14, "ip daddr { 10.0.0.0/8, 100.64.0.0/10 } drop"),
                (
                    15,
                    'oifname "eth0" meta nfproto ipv4 meta skuid 0 tcp dport 443 accept',
                ),
            ],
        }

    def __call__(self, *args, data=None):
        if args[:3] in (("nft", "-a", "list"), ("nft", "list", "chain")):
            chain = args[-1]
            assert args[-3:-1] == tuple(TABLE.split())
            handles = args[1] == "-a"
            return "\n".join(
                r + (f" # handle {h}" if handles else "") for h, r in self.chains[chain]
            )
        assert args[0] == "nft" and args[-2:] == ("-f", "-")
        lines = data.strip().splitlines()
        for line in lines:
            m = re.fullmatch(
                rf"(add|insert) rule {TABLE} (incoming|outgoing) (.+)", line
            ) or re.fullmatch(
                rf"(delete) rule {TABLE} (incoming|outgoing) handle (\d+)", line
            )
            assert m, line
        if args[1] == "--check":
            return ""
        for line in lines:
            verb, _, _, _, chain, rest = line.split(" ", 5)
            rules = self.chains[chain]
            if verb == "delete":
                rules[:] = [(h, r) for h, r in rules if h != int(rest.split()[-1])]
                continue
            if self.drop and verb == "insert":
                continue
            self.next += 1
            rules.insert(0 if verb == "insert" else len(rules), (self.next, rest))
        return ""

    def tagged(self):
        return [
            (c, r)
            for c, rules in self.chains.items()
            for _, r in rules
            if card_guard.TAG in r
        ]


def refused(call):
    try:
        call()
    except (AssertionError, KeyError, ValueError):
        return True
    return False


def changed(value, path, new):
    value = json.loads(json.dumps(value))
    target = value
    for key in path[:-1]:
        target = target[key]
    if new is KeyError:
        del target[path[-1]]
    else:
        target[path[-1]] = new
    return value


def plans():
    table, host, data = card_guard.plan(AUTH, GUARD, uid=IDS.__getitem__)
    assert (table, host) == (TABLE, "rakazo.example.invalid")
    assert data.splitlines() == EXPECTED
    assert " incoming " not in data
    print(
        "PASS plan: nothing inbound; out for the authorizer and the relay to the source, and the authorizer to the webhook"
    )
    cases = {
        "guard key": (changed(GUARD, ["extra"], 1), AUTH),
        "table syntax": (changed(GUARD, ["table"], "ip filter"), AUTH),
        "table name": (changed(GUARD, ["table"], "inet guard;flush"), AUTH),
        "interface": (changed(GUARD, ["interface"], "eth0"), AUTH),
        "webhook outside the tailnet": (changed(GUARD, ["webhook"], "10.0.0.1"), AUTH),
        "relay outside the tailnet": (
            GUARD,
            changed(AUTH, ["relay", "host"], "10.0.0.2"),
        ),
        "relay port as text": (GUARD, changed(AUTH, ["relay", "port"], "8460")),
        "webhook on another port": (
            GUARD,
            changed(AUTH, ["webhook", "url"], "https://rakazo.example.invalid:8443/x"),
        ),
        "webhook over HTTP": (
            GUARD,
            changed(AUTH, ["webhook", "url"], "http://rakazo.example.invalid/x"),
        ),
    }
    for label, (guard, auth) in cases.items():
        assert refused(
            lambda auth=auth, guard=guard: card_guard.plan(
                auth, guard, uid=IDS.__getitem__
            )
        ), label
    print(f"PASS plan refuses {len(cases)} wider or malformed settings")


def runs():
    nft = Nft()
    card_guard.command = nft
    before = json.loads(json.dumps(nft.chains))
    resolve = lambda host: {"100.64.0.13"}
    card_guard.open_rules(AUTH, GUARD, uid=IDS.__getitem__, resolve=resolve)
    rules = [f"{c} {r}" for c, r in nft.tagged()]
    assert sorted(rules) == sorted(
        " ".join(line.split(" ", 5)[4:]) for line in EXPECTED
    )
    assert all(card_guard.TAG in r for _, r in nft.chains["outgoing"][:3])
    assert [r for _, r in nft.chains["incoming"] if card_guard.TAG not in r] == [
        r for _, r in before["incoming"]
    ]
    card_guard.open_rules(AUTH, GUARD, uid=IDS.__getitem__, resolve=resolve)
    assert len(nft.tagged()) == 3
    print(
        "PASS open adds the three tagged rules ahead of the private-address drop and leaves the incoming chain; a second open replaces them"
    )
    card_guard.close(TABLE)
    assert nft.chains == {k: [tuple(x) for x in v] for k, v in before.items()}
    card_guard.close(TABLE)
    print(
        "PASS close removes only the tagged rules and leaves the receiver's and the base rules"
    )
    other = lambda host: {"100.64.0.99"}
    assert refused(
        lambda: card_guard.open_rules(AUTH, GUARD, uid=IDS.__getitem__, resolve=other)
    )
    assert nft.tagged() == []
    print("PASS open refuses a webhook name with another address; nothing is added")
    # An earlier release opened the authorizer's own port; its tagged inbound rules go with the next open.
    old = 'iifname "tailscale0" ip saddr 100.64.0.11 ip daddr 100.64.0.10 tcp dport 8447 ct state new accept comment "ztatement_card_v1"'
    nft.chains["incoming"].append((400, old))
    card_guard.open_rules(AUTH, GUARD, uid=IDS.__getitem__, resolve=resolve)
    assert old not in [r for _, r in nft.chains["incoming"]] and len(nft.tagged()) == 3
    card_guard.close(TABLE)
    assert nft.chains == {k: [tuple(x) for x in v] for k, v in before.items()}
    print("PASS open removes an earlier release's inbound card rules")
    short = Nft(drop=True)
    card_guard.command = short
    assert refused(
        lambda: card_guard.open_rules(AUTH, GUARD, uid=IDS.__getitem__, resolve=resolve)
    )
    assert short.tagged() == []
    print("PASS a partly applied open is closed again")


def unit():
    text = (root / "ops/ztatement-card-authorizer.service").read_text()
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    values = lambda key: [
        line.split("=", 1)[1] for line in lines if line.startswith(key + "=")
    ]
    for absent in ("LoadCredential", "BindsTo", "RuntimeDirectory"):
        assert not values(absent), absent
    assert values("Requires") == ["ztatement-card-authorizer.socket"]
    assert "ztatement-card-authorizer.socket" in values("After")[0].split()
    assert values("WantedBy") == ["multi-user.target"]
    guard = "/usr/bin/python3 -IB /opt/ztatement/card-v1/@REVISION@/ops/card_guard.py"
    assert values("ExecStartPre") == [
        "/usr/bin/sha256sum --quiet --check MANIFEST",
        "+" + guard + " open",
    ]
    assert values("ExecStopPost") == ["+" + guard + " close"]
    assert values("User") == ["ztatement-authorizer"] and values(
        "CapabilityBoundingSet"
    ) == [""]
    socket_unit = (root / "ops/ztatement-card-authorizer.socket").read_text()
    assert [
        line
        for line in socket_unit.splitlines()
        if line.startswith(("ListenStream=", "Socket", "Accept="))
    ] == [
        "ListenStream=/run/ztatement-card-mcp/authorizer.sock",
        "SocketUser=root",
        "SocketGroup=" + stage.FRONT,
        "SocketMode=0660",
        "Accept=no",
    ]
    drop_in = (root / "ops/ztatement-card-front.conf").read_text().splitlines()
    assert drop_in[-1] == "SupplementaryGroups=" + stage.FRONT
    print(
        "PASS unit: guard opened before the start and closed after the stop; no listener, only the "
        "socket that root and the receiver's group can open; no TLS copy, no LoadCredential"
    )
    if os.geteuid():
        run = subprocess.run(
            [sys.executable, "-IB", str(root / "ops/card_guard.py"), "open"],
            capture_output=True,
            check=False,
        )
        assert run.returncode == 1
        print("PASS card_guard.py refuses to run without root")


# Table names both guards may meet on one host; the two rules must agree on every one.
TABLES = {
    "inet receiver_guard": True,
    "inet host_guard": True,
    "inet " + "g" * 32: True,
    "inet guard2": False,
    "inet g0_guard": False,
    "inet " + "g" * 33: False,
    "inet _guard": False,
    "inet Guard": False,
    "inet guard;flush": False,
    "ip guard": False,
}


def tables():
    for table, valid in TABLES.items():
        card = not refused(
            lambda table=table: card_guard.plan(
                AUTH, GUARD | {"table": table}, uid=IDS.__getitem__
            )
        )
        receiver = not refused(
            lambda table=table: receiver_guard.check(
                {"unit": "host-guard", "table": table}
            )
        )
        assert card == receiver == valid, table
    print(
        f"PASS the card guard and the receiver guard accept the same {len(TABLES)} table names: "
        "letters and underscores only"
    )


def main():
    plans()
    tables()
    runs()
    unit()


if __name__ == "__main__":
    main()
