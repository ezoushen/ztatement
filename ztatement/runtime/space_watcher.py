"""Route trusted source batches to independent group stores. No network input."""

import re
from contextlib import closing
from datetime import datetime
from pathlib import Path

from ztatement.runtime.observations import ID, Store, scope
from ztatement.statements import require


def binding(cfg, row):
    require(
        row["spaceId"] == cfg["space"]
        and row["memberUserId"] is None
        and row["botId"] is None
        and isinstance(row["groupId"], str)
        and re.fullmatch(ID, row["groupId"])
    )
    bound = cfg | {"group": row["groupId"], "thread": row["threadId"]}
    root = Path(cfg["directory"])
    require(root.is_absolute() and root.is_dir())
    return bound | {"db": str(root / (scope(bound) + ".db"))}


def sync_group(cfg, key, row, fetch, now):
    """The source supplies trusted thread metadata, head, and ordered events."""
    bound = binding(cfg, row)
    head = row["cursor"]
    require(type(head) is int and head >= -1)
    # Existing threads start at their first snapshot. A thread created after
    # activation may already have a first message when discovered.
    activated = cfg["activatedAt"]
    created = row["threadCreatedAt"]
    require(
        type(activated) is int
        and type(created) is int
        and 0 < activated <= now
        and 0 < created <= now
    )
    # The origin filters private creations before decryption. Start from the
    # grant boundary even if the first post arrived before our first poll.
    direct = re.fullmatch(r"dm_[a-f0-9]{64}", bound["group"]) is not None
    require(direct == ("directFrom" in row))
    if direct:
        require(type(row["directFrom"]) is int and activated < row["directFrom"] <= now)
    start = -1 if direct or created > activated else head
    store = Store(bound | {"startCursor": start}, key)
    with closing(store.db):
        store.purge(now)
        require(store.cursor <= head)
        for event in fetch(bound["thread"], store.cursor, head):
            require(event["seq"] <= head)
            if created > activated and event["type"] != "skip":
                stamp = datetime.fromisoformat(event["createdAt"])
                require(stamp.tzinfo is not None and stamp.timestamp() >= created)
            if direct and event["type"] == "thread.message.created":
                stamp = datetime.fromisoformat(event["createdAt"])
                require(
                    stamp.tzinfo is not None and stamp.timestamp() >= row["directFrom"]
                )
            store.ingest(event, now)
        return store.cursor
