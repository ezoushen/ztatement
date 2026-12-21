"""One real loopback receiver, two signed feeds and independent HTTPS MCP clients."""

import asyncio
import json
import socket
import ssl
import sys
import time
from contextlib import asynccontextmanager
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import httpx

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.support.harness import invoke
from tests.support.https import certificate, client
from tests.support.sources import fixture
from ztatement.runtime.delivery import send
from ztatement.runtime.watcher_runtime import receiver_app

HOST = "receiver.example.invalid"
TOOL = "verify_observation"
check = TestCase()


@asynccontextmanager
async def running(root, cfg):
    path = root / "binding.json"
    path.write_text(json.dumps(cfg))
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-IB", here / "ztatement/runtime/watcher_runtime.py", path
    )
    try:
        async with asyncio.timeout(10):
            while True:
                assert proc.returncode is None, "receiver exited during startup"
                try:
                    _, writer = await asyncio.open_connection(
                        "127.0.0.1", cfg["mcp"]["port"]
                    )
                    writer.close()
                    await writer.wait_closed()
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(0.03)
        yield
    finally:
        if proc.returncode is None:
            proc.terminate()
        await asyncio.wait_for(proc.wait(), 10)


async def exercise(root, shared=False):
    store, tls, feeds, query, signed = fixture(root)
    web = root / "web"
    web.mkdir()
    certificate(web, dns=HOST)
    tls.update(serverCert=str(web / "server.pem"), serverKey=str(web / "server.key"))
    trust = ssl.create_default_context(cafile=tls["serverCert"])
    trust.minimum_version = ssl.TLSVersion.TLSv1_3
    tls12 = ssl.create_default_context(cafile=tls["serverCert"])
    tls12.maximum_version = ssl.TLSVersion.TLSv1_2
    tls12.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
    tokens = {
        r: token_hex(32)
        for r in ("editor", "assistant", "analyst", "idle", "expired", "other")
    }
    with socket.socket() as intake, socket.socket() as mcp:
        for sock in (intake, mcp):
            sock.bind(("127.0.0.1", 0))
        tls["port"] = intake.getsockname()[1]
        port = mcp.getsockname()[1]
    if shared:
        tls.update(delivery="https", port=port)
        pin = sha256(
            ssl.PEM_cert_to_DER_cert(Path(tls["serverCert"]).read_text())
        ).hexdigest()
        for feed in feeds.values():
            feed.update(
                delivery="https", host=HOST, ca=tls["serverCert"], peer=pin, direct=True
            )
    url = f"https://{HOST}:{port}/mcp"
    endpoint = {
        "hostname": HOST,
        "port": port,
        "allGroups": True,
        "auth": {k: sha256(v.encode()).hexdigest() for k, v in tokens.items()},
        "peers": dict.fromkeys(tokens, "127.0.0.1") | {"other": "127.0.0.2"},
        "sourceAccess": {k: ["alpha"] for k in tokens} | {"assistant": ["beta"]},
        "singleSourceRoles": ["editor", "assistant"],
        "toolAccess": {k: [TOOL] for k in tokens} | {"idle": []},
        "expiresAt": {"expired": int(time.time()) - 1},
    }
    cfg = {"role": "receiver", "store": store, "tls": tls, "mcp": endpoint}
    for missing in ("hostname", "toolAccess"):
        with check.assertRaises(ValueError):
            receiver_app(
                cfg | {"mcp": {k: v for k, v in endpoint.items() if k != missing}}
            )
    for bad in (
        {"hostname": None},
        {"allowTls12": "true"},
        {"allowTls12": 1},
        {"hostname": "127.0.0.1"},
        {"botDigest": "a" * 64},
        {"toolAccess": {}},
        {"toolAccess": endpoint["toolAccess"] | {"editor": ["sign"]}},
        {"auth": endpoint["auth"] | {"idle": endpoint["auth"]["editor"]}},
        {"expiresAt": {"unknown": 123}},
        {"expiresAt": {"assistant": True}},
        {"sourceAccess": endpoint["sourceAccess"] | {"editor": ["alpha", "beta"]}},
    ):
        with check.assertRaises(ValueError):
            receiver_app(cfg | {"mcp": endpoint | bad})

    for invalid in (["unknown"], ["alpha", "alpha"], "alpha"):
        with check.assertRaises(ValueError):
            receiver_app(cfg | {"mcp": endpoint | {"claimSources": invalid}})
    if shared:
        endpoint["claimSources"] = ["alpha"]
        feeds["alpha"]["claimMcp"] = True

    async def push(name, data):
        await send(feeds[name] | {"port": tls["port"]}, data)

    async def refused(token, host=None):
        headers = {"Authorization": "Bearer " + token}
        if host:
            headers["Host"] = host
        async with httpx.AsyncClient(verify=trust, trust_env=False) as http:
            response = await http.post(url, headers=headers, json={})
            assert response.status_code == 401

    alpha, beta = signed("alpha"), signed("beta")
    for invalid in ({"claimMcp": "true"}, {"claimMcp": True}):
        with check.assertRaises(ValueError):
            await send(invalid, alpha)
    async with running(root, cfg):
        with check.assertRaises((ssl.SSLError, ConnectionError)):
            await asyncio.open_connection(
                "127.0.0.1", port, ssl=tls12, server_hostname=HOST
            )
        # Fail during the server handshake, before client-side name checks.
        for name in ("127.0.0.1", "other.example.invalid"):
            with check.assertRaises((ssl.SSLError, ConnectionError)) as error:
                await asyncio.open_connection(
                    "127.0.0.1", port, ssl=trust, server_hostname=name
                )
            assert not isinstance(error.exception, ssl.SSLCertVerificationError)
        for token in (tokens["expired"], tokens["other"], token_hex(32)):
            await refused(token)
        await refused(tokens["editor"], f"127.0.0.1:{port}")
        await refused(tokens["editor"], f"another.example.invalid:{port}")
        for bad in (signed("alpha", audience="wrong"), beta, signed("alpha", issued=1)):
            with check.assertRaises(ValueError):
                await push("alpha", bad)
        if shared:
            uploads = url.replace("/mcp", "/messages")
            async with httpx.AsyncClient(verify=trust, trust_env=False) as http:
                for headers in ({}, {"Authorization": "Bearer " + tokens["editor"]}):
                    assert (
                        await http.post(uploads, json=alpha, headers=headers)
                    ).status_code == 403
            source_tls = ssl.create_default_context(cafile=tls["serverCert"])
            source_tls.load_cert_chain(feeds["alpha"]["cert"], feeds["alpha"]["key"])
            async with httpx.AsyncClient(verify=source_tls, trust_env=False) as http:
                assert (
                    await http.post(
                        url,
                        json={},
                        headers={"Authorization": "Bearer " + tokens["editor"]},
                    )
                ).status_code == 403
                assert (await http.post(uploads, json=alpha)).status_code == 403

                async def rpc(method, params):
                    response = await http.post(
                        url,
                        headers={"Accept": "application/json, text/event-stream"},
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": method,
                            "params": params,
                        },
                    )
                    return response.json()["result"]

                listed = await rpc("tools/list", {})
                assert [tool["name"] for tool in listed["tools"]] == ["sign_claim"]
                for name in ("verify_observation", "decision", "submit"):
                    assert (await rpc("tools/call", {"name": name, "arguments": {}}))[
                        "isError"
                    ]
                for args in (
                    {"text": "approve"},
                    {"snapshot": alpha, "source": "beta"},
                ):
                    assert (
                        await rpc(
                            "tools/call", {"name": "sign_claim", "arguments": args}
                        )
                    )["isError"]
                assert (
                    await http.post(
                        url, json=alpha, headers={"Origin": "https://other.invalid"}
                    )
                ).status_code == 403
            source_tls = ssl.create_default_context(cafile=tls["serverCert"])
            source_tls.load_cert_chain(feeds["beta"]["cert"], feeds["beta"]["key"])
            async with httpx.AsyncClient(verify=source_tls, trust_env=False) as http:
                assert (await http.post(url, json=beta)).status_code == 403
                assert (
                    await http.post(
                        uploads, json=alpha, headers={"Host": "wrong.invalid"}
                    )
                ).status_code == 403
                assert (
                    await http.post(
                        uploads,
                        content=b"{",
                        headers={"Content-Type": "application/json"},
                    )
                ).status_code == 400
                assert (
                    await http.post(
                        uploads,
                        content=b"x" * (4 * 1024 * 1024 + 1),
                        headers={"Content-Type": "application/json"},
                    )
                ).status_code == 413
            with check.assertRaises(ValueError):
                await send(feeds["alpha"] | {"peer": "0" * 64, "port": port}, alpha)
        await push("alpha", alpha)
        async with (
            client(url, tokens["editor"], trust) as editor,
            client(url, tokens["assistant"], trust) as assistant,
            client(url, tokens["analyst"], trust) as analyst,
            client(url, tokens["idle"], trust) as idle,
        ):
            for c in (editor, assistant):
                assert [t.name for t in (await c.list_tools()).tools] == [TOOL]
            assert not (await idle.list_tools()).tools
            await invoke(idle, TOOL, deny=True, source="alpha", **query)
            await invoke(editor, "sign", deny=True, **query)
            await invoke(editor, "sign_claim", deny=True, snapshot=alpha)
            await invoke(assistant, TOOL, deny=True, **query)
            await push("beta", beta)
            assert (await invoke(analyst, TOOL, source="alpha", **query))[
                "source"
            ] == "alpha"
            await invoke(analyst, TOOL, deny=True, source="beta", **query)
            await invoke(analyst, TOOL, deny=True, **query)
            for c in (editor, assistant):
                result = await invoke(c, TOOL, **query)
                assert result["observed"] and result["origin"] == "account-only"
                assert (
                    not result["executionGranted"] and not result["humanPresenceProved"]
                )
                assert result["expires"] - result["created"] == 14 * 86400
                for change in (
                    {"textSha256": "0" * 64},
                    {"replyTo": "wrong"},
                    {"source": "beta"},
                ):
                    await invoke(c, TOOL, deny=True, **(query | change))
            forged = signed("alpha", 2)
            forged["body"]["cursor"] = 3
            for bad in (alpha, forged):
                with check.assertRaises(ValueError):
                    await push("alpha", bad)
            await invoke(editor, TOOL, **query)
            await push("alpha", signed("alpha", 2))
            with check.assertRaises(ValueError):
                await push("alpha", signed("alpha", issued=alpha["body"]["issued"] + 1))
            await invoke(editor, TOOL, deny=True, **query)
            await invoke(assistant, TOOL, **query)
    # Revoke just one client. Reuse the same directory, TLS material and DNS endpoint.
    for name in ("auth", "peers", "toolAccess", "sourceAccess"):
        del endpoint[name]["editor"]
    endpoint["singleSourceRoles"].remove("editor")
    endpoint["allowTls12"] = True
    async with running(root, cfg):
        await refused(tokens["editor"])
        cbc = ssl.create_default_context(cafile=tls["serverCert"])
        cbc.maximum_version = ssl.TLSVersion.TLSv1_2
        cbc.set_ciphers("ECDHE-ECDSA-AES128-SHA256")
        with check.assertRaises((ssl.SSLError, ConnectionError)):
            await asyncio.open_connection(
                "127.0.0.1", port, ssl=cbc, server_hostname=HOST
            )
        for name, data in (("alpha", alpha), ("beta", beta)):
            with check.assertRaises(ValueError):
                await push(name, data)
        async with client(url, tokens["assistant"], trust) as assistant:
            await invoke(assistant, TOOL, deny=True, **query)
            await push("beta", signed("beta", issued=beta["body"]["issued"] + 1))
            await invoke(assistant, TOOL, **query)
        async with client(url, tokens["assistant"], tls12) as compatible:
            await invoke(compatible, TOOL, **query)
            await invoke(compatible, TOOL, deny=True, **(query | {"replyTo": "other"}))
    print(
        "PASS default TLS 1.3 and opt-in TLS 1.2 with verified hostname and scoped calls"
    )
    print(
        "PASS domain HTTPS MCP, independent clients, peer, expiry, tool and source scopes, tamper, replay, restart and revocation"
    )


if __name__ == "__main__":
    dns = socket.getaddrinfo

    def loopback(name, *args, **kwargs):
        assert name in (HOST, HOST.encode(), "127.0.0.1", b"127.0.0.1")
        return dns("127.0.0.1", *args, **kwargs)

    for shared in (False, True):
        with TemporaryDirectory() as tmp, patch("socket.getaddrinfo", loopback):
            asyncio.run(exercise(Path(tmp), shared))
    print("PASS separate delivery and single-port HTTPS /messages and /mcp")
