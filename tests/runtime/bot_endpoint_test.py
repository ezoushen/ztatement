"""Check the DNS and IP clients on one socket without touching Tailscale or Rakazo."""

import asyncio
import json
import socket
import ssl
import sys
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from unittest import TestCase

import httpx
import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.support.https import certificate
from ztatement.mcp.central import build
from ztatement.runtime.watcher_runtime import bot_tls

BOT_NAME = "receiver.example.invalid"


async def exercise(root):
    a, b, token = (token_hex(32) for _ in range(3))
    auth = {
        "t3": sha256(a.encode()).hexdigest(),
        "rakazo": sha256(b.encode()).hexdigest(),
    }
    digest = sha256(token.encode()).hexdigest()
    keys = root / "bot"
    keys.mkdir()
    certificate(root)
    certificate(keys, dns=BOT_NAME)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        ip = f"127.0.0.1:{port}"
        host = f"{BOT_NAME}:{port}"
        peers = {"rakazo": "127.0.0.1", "t3": "127.0.0.2"}
        args = None, ip, auth, None, None
        for bad in ("", auth["t3"], auth["rakazo"]):
            with TestCase().assertRaises(ValueError):
                build(*args, observations={}, peers=peers, bot=bad)
        with TestCase().assertRaises(ValueError):
            build(*args, peers=peers, bot=digest)
        with TestCase().assertRaises(ValueError):
            build(*args, observations={}, bot=digest)
        app = build(*args, observations={}, peers=peers, bot=digest, bot_host=BOT_NAME)
        config = uvicorn.Config(
            app,
            ssl_certfile=root / "server.pem",
            ssl_keyfile=root / "server.key",
            proxy_headers=False,
            access_log=False,
            ws="none",
            log_level="error",
        )
        bot_tls(config, keys / "server.pem", keys / "server.key", BOT_NAME)
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(5):
                while not server.started:
                    if task.done():
                        await task
                    await asyncio.sleep(0.01)

            async def call(name, secret, status, *, source="127.0.0.1", header=None):
                trust = ssl.create_default_context(
                    cafile=(keys if name else root) / "server.pem"
                )
                async with httpx.AsyncClient(
                    transport=httpx.AsyncHTTPTransport(
                        verify=trust, local_address=source
                    ),
                    trust_env=False,
                ) as client:
                    res = await client.post(
                        f"https://{ip}/mcp",
                        headers={
                            "Authorization": "Bearer " + secret,
                            "Host": header or (host if name else ip),
                            "Accept": "application/json, text/event-stream",
                        },
                        extensions={"sni_hostname": BOT_NAME} if name else {},
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/list",
                            "params": {},
                        },
                    )
                    assert res.status_code == status
                    if status == 200:
                        tools = json.loads(res.content)["result"]["tools"]
                        assert [tool["name"] for tool in tools] == [
                            "verify_observation"
                        ]

            await call(True, token, 200)
            await call(False, b, 200)
            await call(True, b, 401)
            await call(True, a, 401)
            await call(False, token, 401)
            await call(True, token, 401, header="other.invalid")
            if sys.platform.startswith("linux"):
                await call(False, a, 200, source="127.0.0.2")
                await call(True, token, 401, source="127.0.0.2")
        finally:
            server.should_exit = True
            await task
    print(
        "PASS SNI and pinned IP share one listener, observation-only tools, scoped host and role credentials"
    )


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        asyncio.run(exercise(Path(folder)))
