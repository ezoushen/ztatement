"""Exercise the exact T3 project entry point from an independent MCP client."""

import asyncio
import json
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.shared.memory import create_connected_server_and_client_session

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here))
from harness import verifier, write_pins
from signer_mcp import build
from source_adapter import attest
from statements import Signer, digest, reference, seal


async def invoke(client, name, deny=False, **args):
    result = await client.call_tool(name, args)
    assert result.isError == deny, name
    if not deny:
        return json.loads(result.content[0].text)


async def run(root):
    source, signer, owner = [Ed25519PrivateKey.generate() for _ in range(3)]
    config = root / "pins.json"
    if sys.argv[1:] == ["--project-fixture"]:
        config = here / ".local" / "fixture.json"
    current = {}
    service = Signer(
        root / "sign.db",
        signer,
        source.public_key(),
        owner.public_key(),
        ("lab", "person"),
        lambda ref, sid: current.get(ref) == sid,
    )
    async with (
        create_connected_server_and_client_session(build(service)) as s,
        verifier(config, source, signer, "lab-t3") as t,
    ):
        assert {tool.name for tool in (await t.list_tools()).tools} == {
            "verify_statement",
            "verify_status",
        }
        now = int(time.time())
        for origin in ("interactive", "account-only"):
            body = {
                "issuer": "lab",
                "subject": "person",
                "conversation": "room",
                "id": origin,
                "revision": 1,
                "text": "Review this exact snapshot.",
                "context": {"origin": origin},
                "audience": "lab-t3",
                "issued": now,
                "expires": now + 300,
            }
            event = {
                "channel": "interactive-web"
                if origin == "interactive"
                else "account-record",
                "authenticated": True,
                "deleted": False,
                "snapshot": body,
                "originalDigest": digest(body),
                "principal": "person",
                "conversation": "room",
                "reply": False,
            }
            current[reference(body)] = digest(body)
            proof = attest(event, source)
            envelope = await invoke(s, "sign", proof=proof)

            async def challenge(envelope=envelope, body=body):
                v = await invoke(t, "verify_statement", statement=envelope)
                assert (
                    v["sid"] == digest(body)
                    and not v["executionGranted"]
                    and v["active"] is None
                )
                return await invoke(s, "status", sid=v["sid"], challenge=v["challenge"])

            stale = await challenge()
            write_pins(config, source, Ed25519PrivateKey.generate(), "lab-t3")
            await invoke(t, "verify_statement", True, statement=envelope)
            write_pins(config, source, signer, "lab-t3")
            await invoke(t, "verify_status", True, status=stale)
            reply = await challenge()
            checked = await invoke(t, "verify_status", status=reply)
            assert checked == {
                "sid": digest(body),
                "active": True,
                "origin": origin,
                "executionGranted": False,
                "humanPresenceProved": False,
                "profile": "synthetic",
            }
            await invoke(t, "verify_status", True, status=reply)
            await invoke(
                t,
                "verify_statement",
                True,
                statement=envelope | {"signature": "0" * 128},
            )
            for change in (
                {"audience": "elsewhere"},
                {"conversation": "elsewhere"},
                {"expires": now, "issued": now - 10},
            ):
                b = body | change
                wrong = seal(
                    signer,
                    "statement",
                    {"sid": digest(b), "source": seal(source, "source", b)},
                )
                await invoke(t, "verify_statement", True, statement=wrong)
            await invoke(
                s, "revoke", proof=seal(owner, "revoke", {"sid": digest(body)})
            )
            await invoke(t, "verify_status", True, status=await challenge())
            print(
                origin,
                "PASS stdio pin rotation, signatures, live status, replay, tamper, audience, conversation, expiry, revoke, no execution",
            )
        service.db.close()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with TemporaryDirectory() as tmp:
        asyncio.run(run(Path(tmp)))
