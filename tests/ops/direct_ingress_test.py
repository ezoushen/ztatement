"""Check the receiver guard's accept rules, with and without the card authorizer's port."""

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


if __name__ == "__main__":
    main()
