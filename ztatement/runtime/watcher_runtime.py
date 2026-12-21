"""Run local, operator-bound source reads and receiver replication in separate processes."""

import asyncio
import json
import os
import re
import socket
import ssl
import stat
import struct
import sys
import time
from ipaddress import IPv4Address
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ztatement.source.config import roles
from ztatement.runtime.delivery import MAX_BYTES, listener, send, snapshot, sweep
from ztatement.runtime.observations import FRESHNESS, ID, SpaceIndex, scope
from ztatement.runtime.space_watcher import binding, sync_group
from ztatement.statements import require


def query(feed, request):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(15)
        conn.connect(feed["socket"])
        _, uid, _ = struct.unpack(
            "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        require(uid == feed["uid"])
        conn.sendall(json.dumps(request).encode() + b"\n")
        with conn.makefile("rb") as stream:
            line = stream.readline(MAX_BYTES + 1)
        require(line.endswith(b"\n") and len(line) <= MAX_BYTES)
        return json.loads(line)


def collect(cfg, key, row, request, now):
    def fetch(thread, after, head):
        while after < head:
            page = request(
                {
                    "op": "batch",
                    "thread": thread,
                    "group": row["groupId"],
                    "after": after,
                    "through": head,
                }
            )
            through = page["cursor"]
            require(type(through) is int and after < through <= head)
            last = after
            for event in page["events"]:
                require(type(event["seq"]) is int and last < event["seq"] <= through)
                last = event["seq"]
                yield event
            if last < through:
                yield {
                    "spaceId": cfg["space"],
                    "threadId": thread,
                    "seq": through,
                    "type": "skip",
                }
            after = through

    return sync_group(cfg, key, row, fetch, now)


def purge_all(directory, now):
    for path in Path(directory).glob("*.db"):
        if re.fullmatch(r"[0-9a-f]{64}\.db", path.name) and not path.is_symlink():
            sweep({"db": str(path)}, now)


async def publish(cfg, key, request, ack):
    issued = int(time.time())
    groups = await asyncio.to_thread(request, {"op": "groups"})
    require(isinstance(groups, list))
    errors = 0
    for row in groups:
        try:
            now = int(time.time())
            bound = binding(cfg["store"], row)
            cursor = await asyncio.to_thread(
                collect, cfg["store"], key, row, request, now
            )
            name = scope(bound)
            previous = ack.get(name)
            if (
                previous
                and previous[0] == cursor
                and 0 <= issued - previous[1] < FRESHNESS // 2
            ):
                continue
            signed = await asyncio.to_thread(snapshot, bound, key, issued)
            await send(cfg["tls"], signed)
            ack[name] = (cursor, issued)
        except Exception:  # noqa: BLE001 - isolate groups, retry without exposing message data
            errors += 1
    require(not errors)


async def source(cfg, key=None):
    if key is None:
        path = Path(cfg["signingKey"])
        require(
            path.is_absolute()
            and stat.S_ISREG(path.lstat().st_mode)
            and not path.stat().st_mode & 0o077
        )
        key = Ed25519PrivateKey.from_private_bytes(path.read_bytes())
    require(key.public_key().public_bytes_raw().hex() == cfg["store"]["public"])
    mark_poll = os.environ.get("ZTATEMENT_POLL_MARKER") == "1"
    ack = {}
    while True:
        try:
            await publish(cfg, key, lambda req: query(cfg["feed"], req), ack)
            if mark_poll:
                Path("/tmp/last-poll").touch()
        except Exception:  # noqa: BLE001 - retries are from committed local state
            print("SOURCE_UNAVAILABLE", flush=True)
        await asyncio.sleep(15)


async def clean(directory):
    while True:
        await asyncio.to_thread(purge_all, directory, int(time.time()))
        await asyncio.sleep(60)


def bot_tls(config, certificate, key, hostname):
    """Use the node's web certificate only for the named HTTPS endpoint."""

    config.load()
    web = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    web.minimum_version = ssl.TLSVersion.TLSv1_3
    web.load_cert_chain(certificate, key)

    def select_certificate(connection, name, default):
        if name == hostname:
            connection.context = web
        elif name is not None:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

    config.ssl.sni_callback = select_certificate


def source_registry(store):
    """Use the signed collector as the source namespace, independent of its host."""
    require(set(store) == {"directory", "audience", "sources"})
    require(isinstance(store["sources"], dict) and store["sources"])
    sources = {}
    for name, identity in store["sources"].items():
        require(
            re.fullmatch(ID, name)
            and set(identity) == {"public", "peer", "address", "space", "subject"}
        )
        require(
            all(re.fullmatch("[0-9a-f]{64}", identity[k]) for k in ("peer", "public"))
        )
        require(str(IPv4Address(identity["address"])) == identity["address"])
        bound = identity | {
            "collector": name,
            "audience": store["audience"],
            "directory": store["directory"],
            "index": SpaceIndex(),
        }
        scope(bound | {"group": "check", "thread": "check"})
        sources[name] = bound
    for field in ("public", "peer"):
        require(len({s[field] for s in sources.values()}) == len(sources))
    return {"sources": sources}


def receiver_app(cfg):
    from ztatement.mcp.central import build

    store = cfg["store"]
    endpoint = cfg["mcp"]
    tls = cfg["tls"]
    if "delivery" in tls:
        require(tls["delivery"] == "https" and "hostname" in endpoint)
    if "hostname" in endpoint:
        require("sources" in store and isinstance(endpoint["hostname"], str))
        require(type(endpoint.get("allowTls12", False)) is bool)
        require(
            set(endpoint)
            <= {
                "hostname",
                "allowTls12",
                "port",
                "allGroups",
                "auth",
                "peers",
                "sourceAccess",
                "singleSourceRoles",
                "toolAccess",
                "expiresAt",
                "claimSources",
                "cardBackend",
            }
        )
    else:
        require(
            not {"toolAccess", "expiresAt", "allowTls12", "cardBackend"}
            & endpoint.keys()
        )
    if "sources" in store:
        require(type(endpoint["port"]) is int and 0 < endpoint["port"] <= 65535)
        require(
            type(tls["port"]) is int
            and 0 <= tls["port"] <= 65535
            and (tls["port"] == endpoint["port"]) == ("delivery" in tls)
        )
        require(
            tls.get("direct") is True and not {"peer", "source", "edge"} & tls.keys()
        )
        require(
            endpoint.get("allGroups") is True
            and not {"group", "thread"} & endpoint.keys()
        )
        store = bound = source_registry(store)
    elif endpoint.get("allGroups") is True:
        require("group" not in endpoint and "thread" not in endpoint)
        require(not {"db", "group", "thread", "index"} & store.keys())
        store = store | {"index": SpaceIndex()}
        bound = store
    else:
        bound = store | {
            "group": endpoint["group"],
            "thread": endpoint["thread"],
            "replica": True,
        }
        bound["db"] = str(Path(store["directory"]) / (scope(bound) + ".db"))
    claims = endpoint.get("claimSources", [])
    require(isinstance(claims, list))
    if claims:
        require(tls.get("delivery") == "https")
        require(all(isinstance(c, str) and c in store["sources"] for c in claims))
        require(len(set(claims)) == len(claims))
    peers = endpoint["peers"]
    if "sources" not in store:
        tls = tls | {"source": peers[roles.publisher]}
    host = tls["bind"] + ":" + str(endpoint["port"])
    bot = endpoint.get("botDigest")
    if bot is not None:
        require(tls.get("direct") is True and endpoint.get("allGroups") is True)
    app = build(
        None,
        host,
        endpoint["auth"],
        None,
        None,
        observations=bound,
        peers=peers,
        bot=bot,
        bot_host=endpoint.get("botHost"),
        bot_role=endpoint["botRole"]
        if bot is not None and "sources" in store
        else roles.publisher,
        source_access=endpoint.get("sourceAccess"),
        single_source_roles=endpoint.get("singleSourceRoles"),
        hostname=endpoint.get("hostname"),
        tool_access=endpoint.get("toolAccess"),
        expires_at=endpoint.get("expiresAt", {}) if "hostname" in endpoint else None,
        card_backend=endpoint.get("cardBackend"),
        claim_sources=[store["sources"][c] for c in claims],
        rotation_dir=tls.get("rotationDirectory"),
    )
    return app, store, tls


async def receiver(cfg):
    import uvicorn

    app, store, tls = receiver_app(cfg)
    endpoint = cfg["mcp"]
    peers = endpoint["peers"]
    if "edge" in tls:
        from ztatement.runtime.edge_runtime import run

        return await run(app, store, tls, peers, os.environ["RUNTIME_DIRECTORY"])
    named = "hostname" in endpoint
    shared = tls.get("delivery") == "https"
    if shared:
        from ztatement.runtime.messages import PeerProtocol, intake

        app.router.redirect_slashes = False
        app.add_route(
            "/messages",
            intake(store, endpoint, tls.get("rotationDirectory")),
            methods=["POST"],
        )
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=tls["bind"],
            http=PeerProtocol if shared else "auto",
            port=endpoint["port"],
            ssl_certfile=tls["serverCert" if named else "cert"],
            ssl_keyfile=tls["serverKey" if named else "key"],
            proxy_headers=False,
            access_log=False,
            ws="none",
            log_level="warning",
        )
    )
    if named:
        server.config.load()
        if shared:
            server.config.ssl.load_verify_locations(cafile=tls["ca"])
            server.config.ssl.verify_mode = ssl.CERT_OPTIONAL
        if endpoint.get("allowTls12"):
            server.config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
            server.config.ssl.set_ciphers("ECDHE+AESGCM")
        else:
            server.config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3

        def require_hostname(connection, name, context):
            if name != endpoint["hostname"]:
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

        server.config.ssl.sni_callback = require_hostname
    elif endpoint.get("botDigest") is not None:
        bot_tls(server.config, tls["botCert"], tls["botKey"], endpoint["botHost"])
    if shared:
        return await server.serve()
    async with await listener(store, tls, reject_duplicates=named):
        await server.serve()
    require(server.started)


async def serve(cfg, key=None):
    store = cfg["store"]
    require(
        Path(store["directory"]).is_absolute() and Path(store["directory"]).is_dir()
    )
    async with asyncio.TaskGroup() as tasks:
        cleaner = tasks.create_task(clean(store["directory"]))
        if cfg["role"] == "source":
            await source(cfg, key)
        else:
            require(
                cfg["role"] == "receiver"
                and key is None
                and "signingKey" not in cfg
                and "key" not in store
                and "db" not in store
            )
            await receiver(cfg)
            cleaner.cancel()


if __name__ == "__main__":
    os.umask(0o077)
    try:
        config = json.loads(Path(sys.argv[1]).read_bytes())
        if len(sys.argv) > 2:
            require(sys.argv[2:] == [config["role"]])
        asyncio.run(serve(config))
    except Exception:  # noqa: BLE001 - no config details in service logs
        sys.exit("Runtime unavailable")
