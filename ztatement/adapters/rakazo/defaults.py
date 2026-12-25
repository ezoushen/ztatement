"""Compatibility labels for deployed clients and signed v1 records."""

from dataclasses import dataclass

from ztatement.statements import require


@dataclass(frozen=True)
class Roles:
    publisher: str = "rakazo"
    client: str = "t3"
    guest: str = "grok"
    requester: str = "zloop"
    responder: str = "zozo"

    def __post_init__(self):
        labels = vars(self).values()
        require(all(isinstance(s, str) and s for s in labels) and len(set(labels)) == 5)

    @property
    def card_sides(self):
        return {
            self.requester: ("open", "decision"),
            self.responder: ("card", "submit"),
        }

    def capabilities(self, label):
        if label in self.card_sides:
            return frozenset(self.card_sides[label])
        if label not in (self.publisher, self.client, self.guest):
            return frozenset()
        tools = {"verify_statement", "verify_status", "verify_observation"}
        if label == self.publisher:
            tools.update(("request_statement", "request_revocation"))
        return frozenset(tools)


class V1:
    receipt = "rakazo-account-observation-v1"
    snapshot = "rakazo-snapshot-v1"

    @staticmethod
    def route(cfg):
        return {"group": cfg["group"], "thread": cfg["thread"]}

    def snapshot_route(self, body):
        require(
            set(body)
            == {
                "destination",
                "group",
                "thread",
                "scope",
                "cursor",
                "issued",
                "receipts",
            }
        )
        return self.route(body)

    @staticmethod
    def expected_card(scope, card_id, text, created):
        from .source_adapter import expected_card

        return expected_card(scope, card_id, text, created)

    @staticmethod
    def committed(read, key, scope, audience, mid, *, cards=False):
        from .committed_source import CommittedSource

        return CommittedSource(
            read,
            key,
            scope["space"],
            scope["thread"],
            scope["bot"],
            scope["subject"],
            audience,
            mid,
            cards=cards,
        )

    @staticmethod
    def message_ids(records):
        from .committed_source import CHOICE

        return tuple(
            CHOICE + record["choice"]["id"]
            if "choice" in record
            else record["message"]["id"]
            for record in records
        )

    @staticmethod
    def project_pair(records, parent, reply):
        from .committed_source import project_pair

        return project_pair(records, parent, reply)

    @staticmethod
    def project_plan(records, mid, parent, reply, expected, inspect):
        from .committed_source import project_plan

        return project_plan(records, mid, parent, reply, expected, inspect)
