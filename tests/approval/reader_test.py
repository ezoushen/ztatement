"""Run the isolated source process against a private synthetic Rakazo host."""

import asyncio
import json
import sqlite3
import sys
import time
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.support.harness import connect, invoke
from tests.support.messages import events, fixture_records, row
from tests.support.owner import exercise
from ztatement.statements import check, digest, reference


async def acceptance(root, source, result, call):
    owner, signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    body = result["source"]["body"]
    pins = {k: body[k] for k in ("issuer", "subject", "conversation", "audience")}
    pins.update(
        profile="acceptance",
        source=source.public_key().public_bytes_raw().hex(),
        signer=signer.public_key().public_bytes_raw().hex(),
    )
    approval, revoke = exercise(pins, owner, result["source"], result["parent"])
    project = root / "project.json"
    project.write_text(json.dumps(pins))
    private = root / "signer.key"
    private.write_bytes(signer.private_bytes_raw())
    private.chmod(0o600)
    ledger = root / "ledger.db"
    db = sqlite3.connect(ledger)
    db.executescript((here / "tests/fixtures/ledger.sql").read_text())
    db.close()
    path = str(root / "current.sock")
    service = root / "signer.json"
    service.write_text(
        json.dumps(
            pins
            | {
                "owner": owner.public_key().public_bytes_raw().hex(),
                "key": str(private),
                "ledger": str(ledger),
                "current": path,
            }
        )
    )

    async def current(reader, writer):
        response = await call(json.loads(await reader.readline()))
        writer.write(json.dumps(response).encode() + b"\n")
        await writer.drain()
        writer.close()

    async with (
        await asyncio.start_unix_server(current, path),
        connect("ztatement/approval/ct_signer.py", service) as s,
        connect("ztatement/mcp/project_verify.py", project) as t,
    ):
        statement = await invoke(
            s, "sign", proof={"source": result["source"], "approval": approval}
        )
        check_request = await invoke(t, "verify_statement", statement=statement)
        status = await invoke(
            s, "status", sid=check_request["sid"], challenge=check_request["challenge"]
        )
        verified = await invoke(t, "verify_status", status=status)
        assert (
            verified["origin"] == body["context"]["origin"]
            and verified["active"]
            and not verified["executionGranted"]
            and not verified["humanPresenceProved"]
        )
        await invoke(t, "verify_status", True, status=status)
        await invoke(s, "revoke", proof=revoke)
        after = await invoke(t, "verify_statement", statement=statement)
        inactive = await invoke(
            s, "status", sid=after["sid"], challenge=after["challenge"]
        )
        await invoke(t, "verify_status", True, status=inactive)
    print(
        "PASS isolated source process to synthetic owner review, signer MCP, verifier MCP, replay and revocation"
    )


async def run(root):
    now = int(time.time())
    original = fixture_records(
        events(
            [row("parent", "Exact plan", now), row("reply", "Verify", now, "parent")]
        )
    )
    original[0]["message"]["seq"] = original[0]["history"][0]["payload"]["seq"] = 0
    state = deepcopy(original)
    scope = {
        "space": "test-space",
        "group": "selected-group",
        "thread": "room",
        "bot": "test-example-bot",
        "subject": "person",
        "parent": "parent",
        "reply": "reply",
    }
    config = root / "reader.json"
    endpoint = root / "host.sock"
    settings = {"scope": scope, "expectedText": "Exact plan", "provider": str(endpoint)}
    config.write_text(json.dumps(settings))
    seen = []

    async def host(reader, writer):
        q = json.loads(await reader.readline())
        seen.append(q)
        assert q["scope"] == scope
        answer = {
            "challenge": q["challenge"],
            "records": state[:1] if q["mode"] == "parent" else state,
        }
        if replay:
            answer["challenge"] = seen[0]["challenge"]
        writer.write(json.dumps(answer).encode() + b"\n")
        await writer.drain()
        writer.close()

    async def call(query, ok=True):
        p = await asyncio.create_subprocess_exec(
            sys.executable,
            "-IB",
            str(here / "ztatement/source/source_reader.py"),
            str(config),
            stdin=-1,
            stdout=-1,
            stderr=-1,
        )
        out, err = await asyncio.wait_for(
            p.communicate(json.dumps(query).encode() + b"\n"), 5
        )
        assert not err, err
        assert p.returncode == 0
        if ok:
            return json.loads(out)
        assert out == b'{"error":"UNAVAILABLE_OR_DENIED"}\n', out

    replay = False
    parent = {"op": "parent"}
    proofs = {"op": "proofs"}
    async with await asyncio.start_unix_server(host, str(endpoint)):
        endpoint.chmod(0o600)
        expected = {
            "matched": True,
            "origin": "account-only",
            "humanPresenceProved": False,
            "executionGranted": False,
        }
        assert await call(parent) == expected
        await call(proofs, False)
        await call(parent | {"id": "other"}, False)
        assert len(seen) == 1
        key = Ed25519PrivateKey.generate()
        private = root / "source.key"
        private.write_bytes(key.private_bytes_raw())
        private.chmod(0o600)
        config.write_text(
            json.dumps(
                settings
                | {
                    "key": str(private),
                    "source": key.public_key().public_bytes_raw().hex(),
                }
            )
        )
        result = await call(proofs)
        body = check(key.public_key(), "source", result["source"])
        assert body["context"]["parentDigest"] == digest(
            check(key.public_key(), "source", result["parent"])
        )
        query = {"ref": reference(body), "sid": digest(body), "challenge": "1" * 64}
        assert check(key.public_key(), "current", await call(query)) == query | {
            "active": True
        }
        await acceptance(root, key, result, call)
        state[1]["message"]["clientNonce"] = "api:" + state[1]["message"]["clientNonce"]
        await call(proofs, False)
        state[1]["apiAuthorized"] = True
        delegated = await call(proofs)
        delegated_body = check(key.public_key(), "source", delegated["source"])
        assert delegated_body["context"]["origin"] == "api-authorized"
        assert (
            delegated_body["context"]["parentDigest"] == body["context"]["parentDigest"]
        )
        api_root = root / "delegated"
        api_root.mkdir()
        await acceptance(api_root, key, delegated, call)
        state[1].pop("apiAuthorized")
        withdrawn = query | {"sid": digest(delegated_body)}
        assert check(
            key.public_key(), "current", await call(withdrawn)
        ) == withdrawn | {"active": False}
        state = deepcopy(original)
        print(
            "PASS authorized API reply with separate owner UV, signer, verifier and withdrawn authorization"
        )
        replay = True
        await call(parent, False)
        replay = False
        for field, value in (
            ("authorUserId", "other"),
            ("id", "other"),
            ("clientNonce", "api:x"),
            ("seq", -1),
        ):
            state = deepcopy(original)
            state[0]["message"][field] = value
            await call(parent, False)
        state = deepcopy(original)
        state[0]["message"]["blocks"] = state[0]["history"][0]["payload"]["blocks"] = [
            {"kind": "text", "text": "Other"}
        ]
        await call(parent, False)
        state = deepcopy(original)
        state[1]["message"]["replyToMessageId"] = state[1]["history"][0]["payload"][
            "replyToMessageId"
        ] = None
        await call(proofs, False)
        state = deepcopy(original)
        state[0]["complete"] = False
        await call(parent, False)
        state = deepcopy(original)
        state[1]["active"] = False
        assert check(key.public_key(), "current", await call(query))["active"] is False
        endpoint.chmod(0o666)
        await call(parent, False)
    await call(parent, False)
    print(
        "PASS source process: scoped parent, exact text, seq zero, one reply, fresh status, replay, provenance, permissions, outage"
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with TemporaryDirectory() as tmp:
        asyncio.run(run(Path(tmp)))
