"""Private loopback HTTPS rehearsal with two MCP clients and disposable keys."""

import asyncio
import json
import os
import socket
import sqlite3
import sys
import time
from contextlib import asynccontextmanager
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))

from tests.support.harness import invoke
from tests.support.https import certificate, client, https
from tests.support.messages import events, fixture_records, row
from tests.support.portal import reviewer
from ztatement.mcp.central import build, signer_call
from ztatement.source.source_reader import AUDIENCE
from ztatement.source.source_relay import exchange, serve_current, serve_source


@asynccontextmanager
async def central_fixture(root):
    source, signer, owner = [Ed25519PrivateKey.generate() for _ in range(3)]
    now = int(time.time())
    records = events(
        [row("parent", "Plan", now), row("reply", "Verify", now, "parent")]
    )
    source_cfg, receiver_cfg = {}, {}
    for cfg, side in ((source_cfg, "source"), (receiver_cfg, "receiver")):
        folder = root / side
        folder.mkdir()
        certificate(folder)
        cfg.update(cert=str(folder / "server.pem"), key=str(folder / "server.key"))
    for cfg, peer in ((source_cfg, receiver_cfg), (receiver_cfg, source_cfg)):
        cfg.update(
            ca=peer["cert"],
            peer=x509.load_pem_x509_certificate(Path(peer["cert"]).read_bytes())
            .fingerprint(hashes.SHA256())
            .hex(),
        )
    src_key = root / "source.key"
    src_key.write_bytes(source.private_bytes_raw())
    src_key.chmod(0o600)
    provider = root / "provider.sock"
    scope = {
        "space": "test-space",
        "group": "selected-group",
        "thread": "room",
        "bot": "test-example-bot",
        "subject": "person",
        "parent": "parent",
        "reply": "reply",
    }
    source_cfg.update(
        bind="127.0.0.1",
        port=0,
        reader={
            "scope": scope,
            "expectedText": "Plan",
            "provider": str(provider),
            "source": source.public_key().public_bytes_raw().hex(),
            "key": str(src_key),
        },
    )
    fixture = fixture_records(records)
    fixture[1]["apiAuthorized"] = True
    fixture[1]["message"]["clientNonce"] = "api:" + fixture[1]["message"]["clientNonce"]

    async def host(reader, writer):
        q = json.loads(await reader.readline())
        assert q["scope"] == scope
        reply = {
            "challenge": q["challenge"],
            "records": fixture if q["mode"] == "reply" else fixture[:1],
        }
        writer.write(json.dumps(reply).encode() + b"\n")
        await writer.drain()
        writer.close()

    pins = {
        "profile": "acceptance",
        "issuer": "test-space",
        "conversation": "room",
        "subject": "person",
        "audience": AUDIENCE,
        "signer": signer.public_key().public_bytes_raw().hex(),
        "source": source.public_key().public_bytes_raw().hex(),
    }

    key = root / "signer.key"
    key.write_bytes(signer.private_bytes_raw())
    key.chmod(0o600)
    ledger = root / "ledger.db"
    db = sqlite3.connect(ledger)
    db.executescript((here / "tests/fixtures/ledger.sql").read_text())
    db.close()
    config = root / "service.json"
    config.write_text(
        json.dumps(
            pins
            | {
                "key": str(key),
                "owner": owner.public_key().public_bytes_raw().hex(),
                "ledger": str(ledger),
                "current": str(root / "current.sock"),
            }
        )
    )
    path = str(root / "sign.sock")

    async def local(name, args):
        return await signer_call(path, name, args)

    async def status(args):
        return await signer_call(path, "status", args)

    async with (
        await asyncio.start_unix_server(host, str(provider)),
        await serve_source(source_cfg) as remote,
    ):
        provider.chmod(0o600)
        receiver_cfg.update(
            host="127.0.0.1",
            port=remote.sockets[0].getsockname()[1],
            current=str(root / "current.sock"),
        )
        assert (await exchange(receiver_cfg, {"op": "parent"}))["matched"]
        try:
            await exchange(receiver_cfg | {"peer": "0" * 64}, {"op": "proofs"})
        except ValueError:
            pass
        else:
            raise AssertionError("wrong peer accepted")
        proofs = await exchange(receiver_cfg, {"op": "proofs"})
        ceremony = reviewer(root, pins, owner, proofs, local)
        await ceremony("enroll")

        async def issue():
            await ceremony("approve")

        async def revoke():
            await ceremony("revoke")

        async with await serve_current(receiver_cfg), activation(config, path):
            yield pins, issue, revoke, status, remote
        db = sqlite3.connect(ledger)
        assert db.execute("SELECT state FROM records").fetchall() == [("revoked",)]
        db.close()
    print(
        "PASS mTLS source proof and fresh current, pinned peer, synthetic registration, approval and revocation"
    )


@asynccontextmanager
async def activation(config, path):
    async def activate(listener):
        while True:
            conn, _ = await asyncio.get_running_loop().sock_accept(listener)
            with conn:
                conn.setblocking(True)
                p = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-IB",
                    str(here / "ztatement/approval/ct_signer.py"),
                    str(config),
                    stdin=conn,
                    stdout=conn,
                )
            assert await p.wait() == 0

    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(path)
        listener.listen()
        listener.setblocking(False)
        task = asyncio.create_task(activate(listener))
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


async def run(root):
    import ssl

    certificate(root)
    (root / "requests").mkdir()
    trust = ssl.create_default_context(cafile=str(root / "server.pem"))
    tokens = {role: token_hex(32) for role in ("rakazo", "t3", "grok")}
    auth = {role: sha256(value.encode()).hexdigest() for role, value in tokens.items()}
    async with central_fixture(root) as (pins, issue, revoke, status, remote):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            host = "127.0.0.1:" + str(sock.getsockname()[1])
            url = "https://" + host + "/mcp"
            build(
                pins, host, {k: v for k, v in auth.items() if k != "grok"}, root, status
            )
            try:
                build(pins, host, auth | {"grok": auth["t3"]}, root, status)
            except ValueError:
                pass
            else:
                raise AssertionError("shared Grok credential")
            app = build(pins, host, auth, root, status)
            async with https(root, app, sock):
                async with httpx.AsyncClient(verify=trust, trust_env=False) as http:
                    assert (await http.post(url)).status_code == 401
                async with (
                    client(url, tokens["rakazo"], trust) as r,
                    client(url, tokens["t3"], trust) as t,
                    client(url, tokens["grok"], trust) as g,
                ):
                    verify = {"verify_statement", "verify_status"}
                    assert {x.name for x in (await t.list_tools()).tools} == verify
                    assert {x.name for x in (await r.list_tools()).tools} == verify | {
                        "request_statement",
                        "request_revocation",
                    }
                    assert {x.name for x in (await g.list_tools()).tools} == verify
                    await invoke(g, "request_statement", True)
                    await invoke(t, "request_statement", True)
                    await invoke(r, "request_statement", True, text="untrusted")
                    await invoke(t, "verify_statement", True)
                    assert not (root / "requests/approve.request").exists()
                    if sdk := os.environ.get("RAKAZO_ADAPTER_PACKAGE"):
                        proc = await asyncio.create_subprocess_exec(
                            "node",
                            str(here / "tests/e2e/remote_client_test.mjs"),
                            sdk,
                            stdin=-1,
                            env={
                                "PATH": os.environ["PATH"],
                                "NODE_EXTRA_CA_CERTS": str(root / "server.pem"),
                            },
                        )
                        await asyncio.wait_for(
                            proc.communicate(
                                json.dumps(
                                    {"url": url, "token": tokens["rakazo"]}
                                ).encode()
                            ),
                            15,
                        )
                        assert proc.returncode == 0
                    assert (await invoke(r, "request_statement"))["state"] == "pending"
                    await invoke(t, "verify_statement", True)
                    await issue()
                    q = await invoke(t, "verify_statement")
                    assert q["active"] is None
                    args = {k: q[k] for k in ("sid", "challenge")}
                    await invoke(r, "verify_status", True, **args)
                    await invoke(g, "verify_status", True, **args)
                    await invoke(g, "request_revocation", True, sid=q["sid"])
                    gq = await invoke(g, "verify_statement")
                    assert gq["sid"] == q["sid"]
                    gs = await invoke(
                        g, "verify_status", sid=gq["sid"], challenge=gq["challenge"]
                    )
                    assert (
                        gs["active"]
                        and not gs["executionGranted"]
                        and not gs["humanPresenceProved"]
                    )
                    result = await invoke(t, "verify_status", **args)
                    assert (
                        result["origin"] == "api-authorized"
                        and result["active"] is True
                        and not result["executionGranted"]
                        and not result["humanPresenceProved"]
                    )
                    await invoke(t, "verify_status", True, **args)
                    await invoke(t, "request_revocation", True, sid=q["sid"])
                    await invoke(r, "request_revocation", True, sid="0" * 64)
                    assert not (root / "requests/revoke.request").exists()
                    await invoke(r, "request_revocation", sid=q["sid"])
                    check = await invoke(r, "verify_statement")
                    assert (
                        await invoke(
                            r,
                            "verify_status",
                            sid=check["sid"],
                            challenge=check["challenge"],
                        )
                    )["active"]
                    remote.close()
                    await remote.wait_closed()
                    offline = await invoke(t, "verify_statement")
                    await invoke(
                        t,
                        "verify_status",
                        True,
                        sid=offline["sid"],
                        challenge=offline["challenge"],
                    )
                    await revoke()
                    fresh = await invoke(t, "verify_statement")
                    await invoke(
                        t,
                        "verify_status",
                        True,
                        sid=fresh["sid"],
                        challenge=fresh["challenge"],
                    )
    print(
        "PASS HTTPS MCP with API-authorized reply: three isolated SDK clients (Rakazo, T3, Grok roles), role restrictions, pending review, signed status, challenge isolation, replay, source outage, durable owner revocation"
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with TemporaryDirectory() as tmp:
        asyncio.run(run(Path(tmp)))
