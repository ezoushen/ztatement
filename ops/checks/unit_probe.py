"""Boot the staged launcher with ephemeral, root-only inputs and loopback endpoints."""

import asyncio
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path


def check(role, rev, manifest):
    assert os.geteuid() == 0 and sys.flags.optimize == 0
    assert role in ("source", "receiver") and re.fullmatch("[0-9a-f]{40}", rev)
    release = Path("/opt/ztatement/space-v1") / rev
    assert release.resolve() == release and release.stat().st_uid == 0
    assert hashlib.sha256((release / "MANIFEST").read_bytes()).hexdigest() == manifest
    subprocess.run(["sha256sum", "--quiet", "-c", "MANIFEST"], cwd=release, check=True)
    assert (release / "ROLE").read_text().strip() == role
    assert not os.path.lexists("/etc/ztatement-space/binding.json")
    sys.path[:0] = [str(release), str(release / "vendor")]
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ztatement.runtime.delivery import SNAPSHOT, destination, send
    from ztatement.runtime.observations import DOMAIN, scope
    from ztatement.source.source_relay import tls
    from ztatement.statements import check as verify_signature
    from ztatement.statements import digest, seal

    os.umask(0o077)
    unit = (release / "ztatement-space.service").read_text()
    name = "ztatement-probe-" + secrets.token_hex(8)
    with (
        tempfile.TemporaryDirectory(dir="/run") as folder,
        socket.socket(socket.AF_UNIX) as feed,
        socket.socket() as wire,
    ):
        root = Path(folder)
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=fixture",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-out",
                "local.pem",
                "-keyout",
                "local.key",
            ],
            cwd=root,
            capture_output=True,
            check=True,
        )
        (root / "peer.pem").write_bytes((root / "local.pem").read_bytes())
        private = Ed25519PrivateKey.generate()
        wire.bind(("127.0.0.1", 0))
        cfg = {
            "revision": rev,
            "role": role,
            "store": {
                "collector": "disposable",
                "subject": "synthetic-owner",
                "public": private.public_key().public_bytes_raw().hex(),
                "space": "00000000000000000000000000000001",
                "audience": "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001",
            },
            "tls": {
                "port": wire.getsockname()[1],
                "peer": hashlib.sha256(
                    ssl.PEM_cert_to_DER_cert((root / "peer.pem").read_text())
                ).hexdigest(),
            },
        }
        loopback = cfg["tls"] | {
            "cert": str(root / "local.pem"),
            "ca": str(root / "peer.pem"),
            "key": str(root / "local.key"),
            "host": "127.0.0.1",
        }
        now = int(time.time())
        text = "temporary unit fixture"
        args = {
            "messageId": "sample",
            "replyTo": "",
            "textSha256": hashlib.sha256(text.encode()).hexdigest(),
        }
        store = cfg["store"]
        bound = scope(store | {"thread": "t", "group": "g"})
        proof = seal(private, DOMAIN, args | {"created": now, "seq": 0, "scope": bound})
        expected = {
            "scope": bound,
            "thread": "t",
            "group": "g",
            "destination": destination(store),
            "cursor": 0,
            "receipts": [proof],
        }
        if role == "source":
            wire.settimeout(4)
            wire.listen()
            (root / "observer.key").write_bytes(private.private_bytes_raw())
            path = root / "feed.sock"
            feed.bind(str(path))
            feed.settimeout(19)
            feed.listen()
            cfg["feed"] = {"socket": str(path), "uid": 0}
            cfg["store"]["activatedAt"] = now - 60
            cfg["tls"]["host"] = "127.0.0.1"
        else:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            wire.close()
            token = secrets.token_hex(32)
            cfg["tls"]["bind"] = "127.0.0.1"
            cfg["mcp"] = {
                "port": port,
                "peers": {"rakazo": "127.0.0.1", "t3": "127.0.0.2"},
                "auth": {
                    "t3": hashlib.sha256(token.encode()).hexdigest(),
                    "rakazo": secrets.token_hex(32),
                },
                "allGroups": True,
            }
        binding = root / "binding.json"
        binding.write_text(json.dumps(cfg))
        props = []
        for line in unit.splitlines():
            if line.startswith("OpenFile="):
                assert line.startswith("OpenFile=/etc/ztatement-space/")
                line = line.replace("/etc/ztatement-space/", folder + "/")
            if line.partition("=")[0] in (
                "OpenFile",
                "DynamicUser",
                "UMask",
                "ProtectSystem",
                "ProtectHome",
                "PrivateTmp",
                "PrivateDevices",
                "NoNewPrivileges",
                "CapabilityBoundingSet",
                "ProtectKernelTunables",
                "ProtectControlGroups",
                "RestrictAddressFamilies",
                "LimitCORE",
            ):
                props.append("--property=" + line)
        assert sum(p.startswith("--property=OpenFile=") for p in props) == (
            5 if role == "source" else 4
        )

        def command(label):
            return [
                "systemd-run",
                "--quiet",
                "--pipe",
                "--wait",
                "--collect",
                "--unit=" + label,
                "--working-directory=" + str(release),
                "--property=RuntimeMaxSec=25",
                "--property=RuntimeDirectory=" + label,
                "--property=RuntimeDirectoryMode=0700",
                "--setenv=STATE_DIRECTORY=/run/" + label,
                *props,
                "/usr/bin/python3",
                "-IB",
                str(release / "ops/launch.py"),
            ]

        binding.chmod(0o644)
        refusal = subprocess.run(
            command(name + "-deny"), check=False, capture_output=True, timeout=30
        )
        assert (
            refusal.returncode != 0
            and refusal.stderr.strip() == b"Service start refused"
        ), (refusal.returncode, refusal.stderr[-240:])
        binding.chmod(0o600)
        with subprocess.Popen(
            command(name), stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) as service:
            try:
                if role == "source":
                    state = Path("/run", name)
                    for _ in range(100):
                        if state.is_dir() and state.stat().st_gid != 0:
                            break
                        assert service.poll() is None
                        time.sleep(0.02)
                    uid, gid = state.stat().st_uid, state.stat().st_gid
                    assert uid not in (0, 65534) and gid not in (0, 65534)
                    os.chown(path, 0, gid)
                    path.chmod(0o660)
                    os.chown(root, 0, gid)
                    root.chmod(0o750)
                    row = {
                        "threadId": "t",
                        "groupId": "g",
                        "spaceId": store["space"],
                        "memberUserId": None,
                        "botId": None,
                        "threadCreatedAt": now - 2,
                        "cursor": 0,
                    }
                    event = {
                        "spaceId": store["space"],
                        "threadId": "t",
                        "seq": 0,
                        "type": "thread.message.created",
                        "createdAt": datetime.fromtimestamp(now, UTC).isoformat(),
                        "payload": {
                            "author": {"id": store["subject"]},
                            "role": "user",
                            "messageId": "sample",
                            "replyToMessageId": None,
                            "textSha256": args["textSha256"],
                        },
                    }
                    batch = {
                        "op": "batch",
                        "thread": "t",
                        "group": "g",
                        "after": -1,
                        "through": 0,
                    }
                    for request, result in (
                        ({"op": "groups"}, [row]),
                        (batch, {"cursor": 0, "events": [event]}),
                    ):
                        with feed.accept()[0] as client:
                            client.settimeout(2)
                            peer = client.getsockopt(
                                socket.SOL_SOCKET, socket.SO_PEERCRED, 12
                            )
                            assert struct.unpack("3i", peer)[1:] == (uid, gid)
                            with client.makefile("rb") as stream:
                                assert json.loads(stream.readline(512)) == request
                            client.sendall(json.dumps(result).encode() + b"\n")
                    with wire.accept()[0] as raw:
                        raw.settimeout(3)
                        with tls(loopback, True).wrap_socket(
                            raw, server_side=True
                        ) as conn:
                            with conn.makefile("rb") as stream:
                                envelope = json.loads(stream.readline(4096))
                            body = verify_signature(
                                private.public_key(), SNAPSHOT, envelope
                            )
                            assert now <= body["issued"] <= int(time.time())
                            assert body == expected | {"issued": body["issued"]}
                            conn.sendall(digest(envelope).encode() + b"\n")
                    print(
                        "PASS 0750 directory, 0660 socket, dynamic UID and GID, synthetic event to signed mTLS snapshot"
                    )
                else:
                    ctx = ssl.create_default_context(cafile=str(root / "local.pem"))
                    for _ in range(120):
                        conn = http.client.HTTPSConnection(
                            "127.0.0.1", port, context=ctx, timeout=2
                        )
                        try:
                            conn.request("GET", "/mcp")
                            assert conn.getresponse().status == 401
                            break
                        except ConnectionRefusedError:
                            assert service.poll() is None
                            time.sleep(0.1)
                        finally:
                            conn.close()
                    else:
                        raise RuntimeError("listener not ready")
                    signed = seal(
                        private, SNAPSHOT, expected | {"issued": int(time.time())}
                    )
                    asyncio.run(send(loopback, signed))
                    headers = {
                        "Authorization": "Bearer " + token,
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    }
                    conn.request(
                        "POST", "/mcp", "{}", headers | {"X-Forwarded-For": "127.0.0.2"}
                    )
                    assert conn.getresponse().status == 401
                    conn.close()
                    conn = http.client.HTTPSConnection(
                        "127.0.0.1",
                        port,
                        context=ctx,
                        timeout=3,
                        source_address=("127.0.0.2", 0),
                    )
                    print(
                        "PASS receiver role-bound listener denied the valid test token from another address"
                    )
                    for query in (args, args | {"replyTo": "other"}):
                        request = {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "verify_observation",
                                "arguments": query,
                            },
                        }
                        try:
                            conn.request("POST", "/mcp", json.dumps(request), headers)
                            reply = json.load(conn.getresponse())["result"]
                            if query != args:
                                assert reply["isError"]
                            else:
                                result = json.loads(reply["content"][0]["text"])
                                assert (
                                    result["observed"]
                                    and result["origin"] == "account-only"
                                )
                                assert (
                                    not result["executionGranted"]
                                    and not result["humanPresenceProved"]
                                )
                        finally:
                            conn.close()
                    print(
                        "PASS mTLS to dynamic receiver, authenticated HTTPS MCP match, wrong parent denied"
                    )
                assert service.poll() is None
            finally:
                if role == "source":
                    root.chmod(0o700)
                    path.unlink()
                if service.poll() is None:
                    subprocess.run(
                        ["systemctl", "stop", name + ".service"],
                        capture_output=True,
                        timeout=30,
                        check=True,
                    )
                out, err = service.communicate(timeout=10)
                if err or out:
                    print(
                        "probe diagnostic",
                        service.returncode,
                        err[-180:],
                        out[-180:],
                        flush=True,
                    )
        assert not Path("/run", name).exists()
    print(
        "PASS",
        role,
        rev,
        "dynamic user boot, public-readable binding refused, ephemeral inputs, local endpoint checked and stopped",
        flush=True,
    )
