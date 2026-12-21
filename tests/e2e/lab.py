import asyncio
import json
import sys
import tempfile
import time
from copy import deepcopy
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.shared.memory import create_connected_server_and_client_session

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.support.harness import verifier
from tests.support.lab_driver import Lab
from ztatement.approval.receiver import Receiver
from ztatement.mcp.signer_mcp import build
from ztatement.adapters.rakazo.source_adapter import attest, rakazo_snapshot
from ztatement.statements import Signer, digest, reference, require, seal


async def run(root, mode):
    lab = Lab(root, mode == "rollback")
    source, key, owner = [Ed25519PrivateKey.generate() for _ in range(3)]
    identity = ("lab", "person")
    now = int(time.time())
    plan = {
        "target": lab.plan(),
        "operations": ["review", "approve", "merge", "deploy", "verify"],
        "on503": "rollback",
    }
    context = {
        "origin": "interactive",
        "replyTo": "plan-1",
        "parentDigest": digest(plan),
        "option": "approve",
    }
    body = {
        "issuer": "lab",
        "subject": "person",
        "conversation": "room",
        "id": "1",
        "revision": 1,
        "text": "照這個計畫執行。",
        "context": context,
        "audience": "local",
        "issued": now,
        "expires": now + 300,
    }
    event = {
        "snapshot": body,
        "originalDigest": digest(body),
        "principal": "person",
        "conversation": "room",
        "channel": "interactive-card",
        "selected": "approve",
        "authenticated": True,
        "deleted": False,
        "reply": True,
        "parentSnapshot": plan,
        "parentId": "plan-1",
    }
    projected = mode == "account"
    if projected:
        context = {"origin": "account-only"}
        row = {
            "id": "2",
            "threadId": "room",
            "role": "user",
            "authorUserId": "person",
            "botId": None,
            "clientNonce": None,
            "replyToMessageId": None,
            "original": True,
            "deleted": False,
            "createdAt": now,
            "text": "Approve exact local plan " + digest(plan),
        }

        def project(record):
            return rakazo_snapshot(
                record,
                issuer="lab",
                subject="person",
                conversation="room",
                audience="local",
                key=source,
            )

        for change in (
            {"clientNonce": "api:fixture"},
            {"botId": "x"},
            {"role": "assistant"},
            {"deleted": True},
            {"authorUserId": "other"},
            {"threadId": "another"},
            {"original": False},
            {"replyToMessageId": "x"},
        ):
            try:
                project(row | change)
            except ValueError:
                continue
            raise AssertionError(change)
        body = project(row)["body"]
    current = {reference(body): digest(body)}

    def service():
        return Signer(
            root / "sign.db",
            key,
            source.public_key(),
            owner.public_key(),
            identity,
            lambda ref, sid: current.get(ref) == sid,
            lambda: now,
        )

    def receiver(audience="local", path="receive.db"):
        return Receiver(
            root / path,
            key.public_key(),
            source.public_key(),
            identity,
            audience,
            lambda: now,
        )

    def policy(b):
        if projected:
            require(
                b["conversation"] == "room"
                and b["context"] == context
                and b["text"] == "Approve exact local plan " + digest(plan)
            )
            return deepcopy(plan)
        require(
            b["conversation"] == "room"
            and b["text"] == "照這個計畫執行。"
            and b["context"] == context
        )
        require(digest(plan) == b["context"]["parentDigest"])
        return deepcopy(plan)

    srv = service()
    try:
        async with (
            create_connected_server_and_client_session(build(srv)) as client,
            verifier(root / "pins.json", source, key, "local") as t,
        ):

            async def send(name, denied=False, **args):
                result = await client.call_tool(name, args)
                assert result.isError == denied, (name, result.content)
                if not denied:
                    return json.loads(result.content[0].text)

            async def status(sid, challenge):
                return await send("status", sid=sid, challenge=challenge)

            assert {t.name for t in (await client.list_tools()).tools} == {
                "sign",
                "verify",
                "status",
                "revoke",
            }
            for changes in [
                {"channel": "api"},
                {"channel": "account-record"},
                {"channel": "bot"},
                {"channel": None},
                {"deleted": True},
                {"authenticated": False},
                {"principal": "other"},
                {"selected": "other"},
                {"parentSnapshot": {}},
                {"snapshot": dict(body, text="edited")},
            ]:
                try:
                    attest(event | changes, source)
                except ValueError:
                    continue
                raise AssertionError(changes)
            proof = project(row) if projected else attest(event, source)
            await send("sign", True, proof=proof, botId="anything")
            await send("sign", True, proof=proof | {"body": dict(body, text="changed")})
            await send("sign", True, proof=seal(owner, "source", body))
            env = await send("sign", proof=proof)
            assert await send("sign", proof=proof) == env
            verified = (await send("verify", statement=env))["body"]
            assert verified["sourceActive"] and verified["withinWindow"]
            await send("verify", True, statement=env | {"signature": "0" * 128})
            revised = dict(body, text="other")
            current[reference(body)] = digest(revised)
            await send("sign", True, proof=seal(source, "source", revised))
            current[reference(body)] = digest(body)
            await send(
                "revoke", True, proof=seal(source, "revoke", {"sid": digest(body)})
            )

            async def check_t3():
                challenge = await t.call_tool("verify_statement", {"statement": env})
                require(not challenge.isError)
                v = json.loads(challenge.content[0].text)
                require(v["sid"] == digest(body))
                reply = await status(v["sid"], v["challenge"])
                checked = await t.call_tool("verify_status", {"status": reply})
                require(not checked.isError)
                out = json.loads(checked.content[0].text)
                require(
                    out["active"] is True
                    and out["sid"] == digest(body)
                    and out["origin"] == context["origin"]
                )

            async def execute(p, gate):
                for op in p["operations"]:
                    await check_t3()
                    await gate()
                    ok, _ = lab.perform(op, op)
                    if mode == "revoke" and op == "review":
                        await send(
                            "revoke",
                            proof=seal(owner, "revoke", {"sid": digest(body)}),
                        )
                    if not ok:
                        assert op == "verify" and p["on503"] == "rollback"
                        await check_t3()
                        await gate()
                        assert lab.perform("rollback", "restore")[0]
                        return "ROLLED_BACK"
                return "COMPLETED"

            async def deny(aud="local", probe=status, attempt=env):
                try:
                    await receiver(aud).receive(attempt, probe, policy, execute)
                except ValueError as exc:
                    assert str(exc) == "statement denied"
                    return
                raise AssertionError("accepted")

            async def late(plan, gate):
                nonlocal now
                now += 300
                await gate()
                raise AssertionError("expired action allowed")

            try:
                await receiver(path="expiry.db").receive(env, status, policy, late)
            except ValueError:
                assert now == body["expires"] and not lab.actions
                now -= 300

            await deny("elsewhere")
            old = await status(digest(body), "0" * 64)

            async def replay(*args):
                return old

            await deny(probe=replay)
            now += 300
            assert not (await send("verify", statement=env))["body"]["withinWindow"]
            await deny()
            await send("sign", True, proof=proof)
            now -= 300
            current.clear()
            await deny()
            current[reference(body)] = digest(body)
            other = dict(body, id="3", context={"origin": "interactive"}, text="好")
            current[reference(other)] = digest(other)
            free = await send(
                "sign",
                proof=attest(
                    event
                    | {
                        "channel": "interactive-web",
                        "reply": False,
                        "snapshot": other,
                        "originalDigest": digest(other),
                    },
                    source,
                ),
            )
            await deny(attempt=free)
            assert not lab.actions
            if mode == "revoke":
                await deny()
                assert lab.actions == ["review"]
                assert not service().status(digest(body), "a" * 64)["body"]["active"]
                assert receiver().db.execute("SELECT state FROM tasks").fetchone() == (
                    "UNKNOWN",
                )
            else:
                outcome = await receiver().receive(env, status, policy, execute)
                assert outcome == ("COMPLETED" if mode != "rollback" else "ROLLED_BACK")
                assert lab.actions == plan["operations"] + (
                    ["rollback"] if mode == "rollback" else []
                )
                assert lab.health() == (
                    200,
                    plan["target"]["artifact" if mode != "rollback" else "previous"],
                )
                assert service().sign(proof) == env
            before = lab.actions.copy()
            await deny()
            assert before == lab.actions
            print(mode, "PASS", ",".join(lab.actions), "restart/replay PASS")
    finally:
        lab.close()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    for mode in ("success", "account", "rollback", "revoke"):
        with tempfile.TemporaryDirectory() as root:
            asyncio.run(run(Path(root), mode))
    print(
        "PASS MCP source/owner proofs, origin, mutation, reply, ambiguity, audience, expiry, status nonce"
    )
