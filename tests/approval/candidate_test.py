"""Independent processes and disposable keys only. No production configuration."""

import asyncio
import json
import socket
import sqlite3
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.support.harness import connect, invoke
from tests.support.messages import events, fixture_records, row
from ztatement.approval.ct_signer import load_service
from ztatement.mcp.project_verify import project_pins
from ztatement.adapters.rakazo.committed_source import CommittedSource, project_snapshot
from ztatement.statements import check, digest, seal


def denied(fn, *args):
    try:
        fn(*args)
    except (ValueError, FileNotFoundError):
        return
    raise AssertionError("unexpected startup")


async def socket_check(service):
    left, right = socket.socketpair()
    with right:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-IB",
            str(here / "ztatement/approval/ct_signer.py"),
            str(service),
            stdin=right,
            stdout=right,
        )
    reader, writer = await asyncio.open_unix_connection(sock=left)
    try:
        init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "fixture", "version": "1"},
            },
        }
        writer.write(json.dumps(init).encode() + b"\n")
        result = json.loads(await asyncio.wait_for(reader.readline(), 10))
        assert result["result"]["serverInfo"]["name"] == "personal-statements"
    finally:
        writer.close()
        await writer.wait_closed()
        assert await asyncio.wait_for(process.wait(), 10) == 0


async def run(root):
    binding = json.loads((here / "tests/fixtures/t3.json").read_text())
    assert binding["projectId"] == "mcp:00000000-0000-4000-8000-000000000001"
    assert binding["server"]["enabled"] is False
    verifier = Path(binding["server"]["args"][1]).relative_to(
        "/Library/Ztatement/acceptance"
    )
    source, signer, owner = [Ed25519PrivateKey.generate() for _ in range(3)]
    pins = {
        "profile": "acceptance",
        "issuer": "test-space",
        "subject": "person",
        "conversation": "room",
        "audience": "urn:t3:project:" + binding["projectId"],
        "signer": signer.public_key().public_bytes_raw().hex(),
        "source": source.public_key().public_bytes_raw().hex(),
    }
    config = root / "acceptance.json"
    for change in (
        {"profile": "synthetic"},
        {"audience": "lab-t3"},
        {"source": pins["signer"]},
    ):
        config.write_text(json.dumps(pins | change))
        denied(project_pins, config)
    config.write_text(json.dumps(pins))
    private = root / "signer.key"
    private.write_bytes(signer.private_bytes_raw())
    private.chmod(0o600)
    service = root / "service.json"
    settings = pins | {
        "owner": owner.public_key().public_bytes_raw().hex(),
        "key": str(private),
        "ledger": str(root / "state.db"),
        "current": str(root / "source.sock"),
    }
    service.write_text(json.dumps(settings))
    denied(load_service, service)
    with sqlite3.connect(root / "state.db") as db:
        db.executescript((here / "tests/fixtures/ledger.sql").read_text())
    db.close()
    for change in (
        {"owner": pins["source"]},
        {"signer": settings["owner"], "owner": pins["signer"]},
        {"profile": "synthetic"},
    ):
        service.write_text(json.dumps(settings | change))
        denied(load_service, service)
    service.write_text(json.dumps(settings))
    private.chmod(0o644)
    denied(load_service, service)
    private.chmod(0o600)
    await socket_check(service)
    now = int(time.time())
    rows = {
        "plan": row("plan", "Verify only", now),
        "msg": row("msg", "Local acceptance", now, "plan"),
    }
    records = fixture_records(events(rows.values()))

    def bridge(mid):
        return CommittedSource(
            lambda *_: project_snapshot(records if mid == "msg" else records[:1], mid),
            source,
            pins["issuer"],
            "room",
            "test-example-bot",
            pins["subject"],
            pins["audience"],
            mid,
        )

    adapter = bridge("msg")
    proof = adapter.proof()
    body = proof["body"]
    sid = digest(body)

    def request(b):
        return {
            "source": seal(source, "source", b),
            "approval": seal(
                owner, "approve", {"sid": digest(b), "signer": pins["signer"]}
            ),
        }

    approved = request(body)
    revoked = seal(owner, "revoke", {"sid": sid})
    if sys.argv[1:] == ["--attestor"]:
        from tests.support.owner import exercise

        approved["approval"], revoked = exercise(
            pins, owner, proof, bridge("plan").proof()
        )
    mode = "live"
    previous = None

    async def lookup(reader, writer):
        nonlocal previous
        query = json.loads(await reader.readline())
        response = adapter.status(query)
        if not response["body"]["active"]:
            response = bridge("plan").status(query)
        if mode == "stale":
            response = previous
        else:
            previous = response
        writer.write(json.dumps(response).encode() + b"\n")
        await writer.drain()
        writer.close()

    async with (
        connect("ztatement/approval/ct_signer.py", service) as s,
        connect(verifier, config) as t,
    ):
        assert {x.name for x in (await t.list_tools()).tools} == {
            "verify_statement",
            "verify_status",
        }
        assert {x.name for x in (await s.list_tools()).tools} == {
            "sign",
            "verify",
            "status",
            "revoke",
        }
        await invoke(s, "sign", True, proof=request(body))
        async with await asyncio.start_unix_server(lookup, settings["current"]):
            await invoke(s, "sign", True, proof=proof)
            old = {
                "version": 2,
                "instruction": {},
                "approval": {"uv": True},
                "assertion": "fixture",
                "seal": "fixture",
            }
            await invoke(s, "sign", True, proof={"source": proof, "approval": old})
            await invoke(
                s,
                "sign",
                True,
                proof={
                    "source": proof,
                    "approval": seal(
                        owner,
                        "instruction/seal/v2",
                        {"sid": sid, "signer": pins["signer"]},
                    ),
                },
            )
            await invoke(
                s,
                "sign",
                True,
                proof=request(body)
                | {
                    "approval": seal(
                        source, "approve", {"sid": sid, "signer": pins["signer"]}
                    )
                },
            )
            await invoke(
                s,
                "sign",
                True,
                proof=request(body)
                | {
                    "approval": seal(
                        owner, "approve", {"sid": "0" * 64, "signer": pins["signer"]}
                    )
                },
            )
            for change in (
                {"audience": "other"},
                {"conversation": "other"},
                {"context": {"origin": "interactive"}},
                {"issued": now - 301, "expires": now - 1},
            ):
                other = body | change
                wrong = seal(
                    signer,
                    "statement",
                    {"sid": digest(other), "source": seal(source, "source", other)},
                )
                await invoke(t, "verify_statement", True, statement=wrong)
                await invoke(s, "sign", True, proof=request(other))
            assert previous is None
            env = await invoke(s, "sign", proof=approved)
            assert check(signer.public_key(), "statement", env)["sid"] == sid
            assert await invoke(s, "sign", proof=request(body)) == env
            second = bridge("plan").proof()["body"]
            await invoke(s, "sign", True, proof=request(second))
            assert previous["body"]["active"] and previous["body"]["sid"] == digest(
                second
            )
            assert (await invoke(s, "verify", statement=env))["body"]["sourceActive"]
            v = await invoke(t, "verify_statement", statement=env)
            assert v["sid"] == sid and v["active"] is None

            async def status(client, challenge):
                return await invoke(client, "status", sid=sid, challenge=challenge)

            reply = await status(s, v["challenge"])
            await invoke(
                t, "verify_status", True, status=reply | {"signature": "0" * 128}
            )
            out = await invoke(t, "verify_status", status=reply)
            assert out == {
                "active": True,
                "sid": sid,
                "profile": "acceptance",
                "origin": "account-only",
                "humanPresenceProved": False,
                "executionGranted": False,
            }
            await invoke(t, "verify_status", True, status=reply)
            mode = "stale"
            await invoke(s, "status", True, sid=sid, challenge="1" * 64)
            mode = "live"
            records[0]["active"] = False
            assert not (await status(s, "2" * 64))["body"]["active"]
            records[0]["active"] = True
            await invoke(s, "revoke", True, proof=seal(source, "revoke", {"sid": sid}))
            assert await invoke(s, "revoke", proof=revoked) == {"revoked": True}
    async with (
        await asyncio.start_unix_server(lookup, settings["current"]),
        connect("ztatement/approval/ct_signer.py", service) as s,
        connect(verifier, config) as t,
    ):
        await invoke(s, "sign", True, proof=request(body))
        v = await invoke(t, "verify_statement", statement=env)
        inactive = await status(s, v["challenge"])
        assert not inactive["body"]["active"]
        await invoke(t, "verify_status", True, status=inactive)
    print(
        "PASS synthetic statement signer + project verifier, socketpair, single SID, scope, v2 denied, approval, fresh source, deletion, tamper, replay, restart, revocation"
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with TemporaryDirectory() as tmp:
        asyncio.run(run(Path(tmp)))
