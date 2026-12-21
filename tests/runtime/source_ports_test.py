"""Compatibility with the signed synthetic snapshot captured on c92f92a."""

import asyncio
import json
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ztatement.runtime.delivery import accept
from ztatement.runtime.observations import verify


def legacy(root):
    fixture = Path(__file__).resolve().parents[1] / "fixtures/observation-v1.json"
    data = json.loads(fixture.read_text())
    cfg = data["config"] | {"db": str(root / "replica.db"), "replica": True}
    query = {
        "messageId": "m",
        "replyTo": "",
        "textSha256": sha256(b"legacy").hexdigest(),
    }
    accept(cfg, data["snapshot"], 1767225600)
    assert verify(cfg, query, 1767225601)["observed"] is True


async def webhook(root):
    from ztatement.adapters.rakazo.cards import Webhook

    secret = root / "secret"
    secret.write_text("test-key\n")
    secret.chmod(0o600)
    url = "https://example.invalid/hook"
    notifier = Webhook({"secret": str(secret), "url": url})
    assert notifier.fits("🚀" * 250)
    assert not notifier.fits("🚀" * 250 + "x")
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


labels()
with TemporaryDirectory() as tmp:
    legacy(Path(tmp))
    print("PASS pre-change v1 snapshot and receipt")
    asyncio.run(webhook(Path(tmp)))
    print("PASS card delivery contract")
