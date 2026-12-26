"""Source boundaries, card delivery and compatibility with a pre-refactor v1 snapshot."""

import asyncio
import json
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ztatement.runtime.delivery import accept
from ztatement.runtime.observations import SpaceIndex, verify


def core_boundary():
    package = Path(__file__).resolve().parents[2] / "ztatement"
    for path in package.rglob("*.py"):
        if path.relative_to(package).parts[0] != "adapters":
            assert "rakazo" not in path.read_text().casefold(), path


def legacy(root):
    fixture = Path(__file__).resolve().parents[1] / "fixtures/observation-v1.json"
    data = json.loads(fixture.read_text())
    cfg = data["config"] | {"directory": str(root), "index": SpaceIndex()}
    route = {key: cfg.pop(key) for key in ("group", "thread")}
    query = {
        "messageId": "m",
        "replyTo": "",
        "textSha256": sha256(b"legacy").hexdigest(),
    }
    accept(cfg, data["snapshot"], 1767225600)
    body = data["snapshot"]["body"]
    cfg["index"].received(body, 1767225600)
    assert verify(cfg, query, 1767225601)["observed"] is True

    cfg["index"] = SpaceIndex()
    other = {k: v for k, v in body.items() if k not in route}
    with patch("ztatement.runtime.observations.protocol") as dialect:
        dialect.snapshot_route.return_value = route
        cfg["index"].received(other, 1767225600)
    assert verify(cfg, query, 1767225601)["observed"] is True


async def webhook(root):
    from ztatement.adapters.rakazo.cards import Webhook

    secret = root / "secret"
    secret.write_text("test-key\n")
    secret.chmod(0o600)
    url = "https://example.invalid/hook"
    notifier = Webhook({"secret": str(secret), "url": url})
    assert notifier.fits("\n" + "🚀" * 249 + "x")
    assert not notifier.fits("\n" + "🚀" * 250)
    # The first line is the question of an ask_user card.
    assert notifier.fits("🚀" * 120 + "\nx")
    assert not notifier.fits("🚀" * 120 + "x\nx")
    with (
        patch("asyncio.timeout", wraps=asyncio.timeout) as deadline,
        patch("httpx.AsyncClient") as client,
    ):
        response = Mock(status_code=200)
        response.json.return_value = {"ignored": False}
        post = AsyncMock(return_value=response)
        client.return_value.__aenter__.return_value.post = post
        await notifier.notify("abc")
        deadline.assert_called_once_with(5)
        assert client.call_args.kwargs["timeout"] == 5
        assert post.call_args.kwargs["headers"]["Idempotency-Key"] == "zloop-card-abc"
        response.json.return_value = {"ignored": True}
        try:
            await notifier.notify("abc")
        except ValueError:
            pass
        else:
            raise AssertionError("ignored delivery reported as sent")


def labels():
    from ztatement.adapters.rakazo.defaults import Roles
    from ztatement.source.config import roles

    verify = {"verify_statement", "verify_status", "verify_observation"}
    assert roles.capabilities("t3") == roles.capabilities("grok") == verify
    assert roles.capabilities("rakazo") == verify | {
        "request_statement",
        "request_revocation",
    }
    assert roles.capabilities("zloop") == {"open", "decision"}
    assert roles.capabilities("zozo") == {"card", "submit"}
    custom = Roles(publisher="origin", requester="workflow")
    assert custom.capabilities("origin") == roles.capabilities("rakazo")
    assert custom.capabilities("workflow") == {"open", "decision"}
    assert not custom.capabilities("rakazo")
    try:
        Roles(requester="zozo")
    except ValueError:
        pass
    else:
        raise AssertionError("duplicate role labels")


async def alternate(root):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from ztatement.runtime.watcher_runtime import publish

    class Alternate:
        def groups(self, request):
            return request("channels")

        def route(self, cfg, row):
            return {"group": row[0], "thread": row[1]}

        def head(self, row):
            return row[2]

        def start(self, row, activated, now):
            self.now = now
            return -1, False

        def events(self, cfg, row, request, thread, after, head):
            assert (thread, after, head) == ("topic", -1, 7)
            return request("items")

        def check_event(self, event, row, activated, direct):
            assert event == (7, "hello")

        def sequence(self, event, cfg):
            return event[0]

        def change(self, event, cfg):
            return (
                "create",
                "item",
                (self.now, None, sha256(event[1].encode()).hexdigest()),
            )

    key = Ed25519PrivateKey.generate()
    cfg = dict(
        directory=str(root),
        collector="alt",
        subject="owner",
        space="s",
        audience="lab",
        public=key.public_key().public_bytes_raw().hex(),
        activatedAt=1,
    )
    feed = {"channels": [("news", "topic", 7)], "items": [(7, "hello")]}
    with patch("ztatement.runtime.watcher_runtime.send") as send:
        await publish(
            {"store": cfg, "tls": {}}, key, feed.__getitem__, {}, source=Alternate()
        )
        send.assert_awaited_once()
        body = send.await_args.args[1]["body"]
        assert body["cursor"] == 7
        assert body["receipts"][0]["body"]["textSha256"] == sha256(b"hello").hexdigest()


core_boundary()
labels()
with TemporaryDirectory() as tmp:
    legacy(Path(tmp))
    print("PASS pre-change v1 snapshot and receipt")
    asyncio.run(webhook(Path(tmp)))
    print("PASS card delivery contract")
    asyncio.run(alternate(Path(tmp)))
    print("PASS alternative feed through publish")
