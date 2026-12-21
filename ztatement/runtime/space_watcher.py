"""Route trusted source batches to independent group stores. No network input."""

from contextlib import closing
from pathlib import Path

from ztatement.source.config import observations
from ztatement.runtime.observations import Store, scope
from ztatement.statements import require


def binding(cfg, row, source=None):
    source = source if source is not None else observations()
    bound = cfg | source.route(cfg, row)
    root = Path(cfg["directory"])
    require(root.is_absolute() and root.is_dir())
    return bound | {"db": str(root / (scope(bound) + ".db"))}


def sync_group(cfg, key, row, fetch, now, source=None):
    """The source supplies trusted thread metadata, head, and ordered events."""
    source = source if source is not None else observations()
    bound = binding(cfg, row, source)
    head = row["cursor"]
    require(type(head) is int and head >= -1)
    # Existing threads start at their first snapshot. A thread created after
    # activation may already have a first message when discovered.
    activated = cfg["activatedAt"]
    start, direct = source.start(row, activated, now)
    store = Store(bound | {"startCursor": start}, key, source)
    with closing(store.db):
        store.purge(now)
        require(store.cursor <= head)
        for event in fetch(bound["thread"], store.cursor, head):
            require(event["seq"] <= head)
            source.check_event(event, row, activated, direct)
            store.ingest(event, now)
        return store.cursor
