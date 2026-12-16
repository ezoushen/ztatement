"""Two independent senders, one replica directory and two scoped MCP clients."""

import asyncio
import socket
import ssl
import sys
import time
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from unittest import TestCase

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from central_test import certificate, client, https
from delivery import SNAPSHOT, destination, listener, send
from integration import invoke
from observations import DOMAIN, scope, verify
from ops.launch import check_network
from statements import seal
from watcher_runtime import receiver_app


def identity(path):
    path.mkdir(exist_ok=True)
    certificate(path, common_name=path.name)
    cert = path / "server.pem"
    pin = sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    return {"cert": str(cert), "key": str(path / "server.key"), "peer": pin}


def fixture(root):
    now = int(time.time())
    local = identity(root)
    bundle = root / "peers.pem"
    tls = {
        "bind": "127.0.0.1",
        "port": 0,
        "direct": True,
        "ca": str(bundle),
        "cert": local["cert"],
        "key": local["key"],
    }
    registry = {}
    store = {"directory": str(root), "audience": "demo", "sources": registry}
    keys, clients = {}, {}
    for name in ("alpha", "beta"):
        ident = identity(root / name)
        with bundle.open("ab") as output:
            output.write(Path(ident["cert"]).read_bytes())
        keys[name] = Ed25519PrivateKey.generate()
        registry[name] = {
            "public": keys[name].public_key().public_bytes_raw().hex(),
            "space": "s",
            "subject": "u",
            "peer": ident["peer"],
            "address": "127.0.0.1",
        }
        clients[name] = ident | {
            "host": tls["bind"],
            "ca": local["cert"],
            "peer": local["peer"],
        }
    query = {
        "messageId": "same",
        "replyTo": "",
        "textSha256": sha256(b"hello").hexdigest(),
    }

    def signed(name, cursor=1, audience="demo", issued=now):
        group = {"group": "g", "thread": "t"}
        cfg = registry[name] | group | {"audience": audience, "collector": name}
        receipt = seal(
            keys[name], DOMAIN, query | {"seq": 1, "created": now, "scope": scope(cfg)}
        )
        return seal(
            keys[name],
            SNAPSHOT,
            group
            | {
                "scope": scope(cfg),
                "destination": destination(cfg),
                "issued": issued,
                "cursor": cursor,
                "receipts": [receipt] if cursor == 1 else [],
            },
        )

    return store, tls, clients, query, signed


async def exercise(root):
    store, tls, clients, query, signed = fixture(root)
    registry = store["sources"]
    tokens = {k: token_hex(32) for k in ("reader", "limited", "legacy")}
    with socket.socket() as sock:
        sock.bind((tls["bind"], 0))
        endpoint = {
            "allGroups": True,
            "port": sock.getsockname()[1],
            "auth": {k: sha256(v.encode()).hexdigest() for k, v in tokens.items()},
            "peers": dict.fromkeys(tokens, "127.0.0.1"),
            "sourceAccess": {
                "reader": ["alpha", "beta"],
                "limited": ["alpha"],
                "legacy": ["alpha"],
            },
            "singleSourceRoles": ["legacy"],
        }
        cfg = {"store": store, "mcp": endpoint, "tls": tls}
        for field in ("peer", "public"):
            bad = registry | {
                "beta": registry["beta"] | {field: registry["alpha"][field]}
            }
            with TestCase().assertRaises(ValueError):
                receiver_app(cfg | {"store": store | {"sources": bad}})
        for access in (None, {"reader": ["alpha"]}, {k: ["missing"] for k in tokens}):
            with TestCase().assertRaises(ValueError):
                receiver_app(cfg | {"mcp": endpoint | {"sourceAccess": access}})
        for roles in (["reader"], ["unknown"], "legacy"):
            with TestCase().assertRaises(ValueError):
                receiver_app(cfg | {"mcp": endpoint | {"singleSourceRoles": roles}})
        files = {
            "peer.pem": Path(tls["ca"]).read_bytes(),
            "local.pem": Path(tls["cert"]).read_bytes(),
        }
        network = cfg | {"tls": tls | {"port": 8445}}
        check_network("receiver", network, files)
        with TestCase().assertRaises(ValueError):
            check_network(
                "receiver",
                network,
                files | {"peer.pem": Path(clients["alpha"]["cert"]).read_bytes()},
            )
        swapped = {k: v | {"address": "127.0.0.2"} for k, v in registry.items()}
        with TestCase().assertRaises(ValueError):
            check_network(
                "receiver", network | {"store": store | {"sources": swapped}}, files
            )
        # A different deployment can separate sender addresses from all client roles.
        for subnet in ("10.1.2", "192.168.8", "172.20.30", "100.64.1"):
            identities = {
                k: v | {"address": subnet + "." + str(i)}
                for i, (k, v) in enumerate(registry.items(), 2)
            }
            alternate = {
                "tls": {"bind": subnet + ".1", "direct": True, "port": 7445},
                "store": store | {"sources": identities},
                "mcp": endpoint
                | {
                    "peers": {
                        "reader": subnet + ".4",
                        "limited": subnet + ".5",
                        "legacy": subnet + ".6",
                    },
                    "port": 7443,
                },
            }
            receiver_app(alternate)
        app, bound, intake = receiver_app(cfg)
        url = f"https://127.0.0.1:{endpoint['port']}/mcp"
        trust = ssl.create_default_context(cafile=tls["cert"])
        async with (
            await listener(bound, intake) as server,
            https(root, app, sock),
            client(url, tokens["reader"], trust) as c,
            client(url, tokens["limited"], trust) as limited,
            client(url, tokens["legacy"], trust) as legacy,
        ):

            async def push(name, data):
                await send(
                    clients[name] | {"port": server.sockets[0].getsockname()[1]}, data
                )

            tool = "verify_observation"
            assert "source" in (await c.list_tools()).tools[0].inputSchema["required"]
            for bad in (signed("beta"), signed("alpha", audience="other")):
                with TestCase().assertRaises(ValueError):
                    await push("alpha", bad)
            assert not list(root.glob("*.db"))
            await push("alpha", signed("alpha"))
            await invoke(c, tool, deny=True, source="beta", **query)
            await push("beta", signed("beta"))
            assert len(list(root.glob("*.db"))) == 2
            for name in registry:
                result = await invoke(c, tool, source=name, **query)
                assert (
                    result["source"] == name
                    and result["observed"]
                    and not result["executionGranted"]
                )
            assert (
                "source"
                not in (await legacy.list_tools()).tools[0].inputSchema["properties"]
            )
            result = await invoke(legacy, tool, **query)
            assert result["observed"] and "source" not in result and len(result) == 8
            await invoke(legacy, tool, deny=True, source="beta", **query)
            await invoke(limited, tool, source="alpha", **query)
            await invoke(limited, tool, deny=True, source="beta", **query)
            await invoke(c, tool, deny=True, **query)
            await invoke(c, tool, deny=True, source="unknown", **query)
            await invoke(
                c, tool, deny=True, source="alpha", **(query | {"replyTo": "wrong"})
            )
            await push("alpha", signed("alpha", 2))
            with TestCase().assertRaises(ValueError):
                await push("alpha", signed("alpha"))
            await invoke(c, tool, deny=True, source="alpha", **query)
            await invoke(c, tool, source="beta", **query)
            await invoke(legacy, tool, deny=True, **query)
            _, cold, _ = receiver_app(cfg)
            now = int(time.time())
            for replica, stamp in ((cold, now), (bound, now + 121)):
                with TestCase().assertRaises(ValueError):
                    verify(replica, query | {"source": "beta"}, stamp)
    print(
        "PASS independent mTLS sources, same ID, HTTPS MCP client scope, replay, expiry and cold start"
    )


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        asyncio.run(exercise(Path(folder)))
