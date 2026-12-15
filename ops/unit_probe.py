"""Boot the staged launcher with ephemeral, root-only inputs and loopback endpoints."""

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
    sys.path.insert(0, str(release / "vendor"))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    os.umask(0o077)
    unit = (release / "ztatement-space.service").read_text()
    name = "ztatement-probe-" + secrets.token_hex(8)
    with (
        tempfile.TemporaryDirectory(dir="/run") as folder,
        socket.socket(socket.AF_UNIX) as feed,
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
                "port": 0,
                "peer": hashlib.sha256(
                    ssl.PEM_cert_to_DER_cert((root / "peer.pem").read_text())
                ).hexdigest(),
            },
        }
        if role == "source":
            (root / "observer.key").write_bytes(private.private_bytes_raw())
            path = root / "feed.sock"
            feed.bind(str(path))
            feed.settimeout(19)
            feed.listen()
            cfg["feed"] = {"socket": str(path), "uid": 0}
            cfg["store"]["activatedAt"] = int(time.time()) - 1
            cfg["tls"]["host"] = "127.0.0.1"
        else:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            cfg["tls"]["bind"] = "127.0.0.1"
            cfg["mcp"] = {
                "port": port,
                "auth": {n: secrets.token_hex(32) for n in ("t3", "rakazo")},
                "group": "fixture",
                "thread": "fixture",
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
                    with feed.accept()[0] as client:
                        client.settimeout(2)
                        peer = client.getsockopt(
                            socket.SOL_SOCKET, socket.SO_PEERCRED, 12
                        )
                        assert struct.unpack("3i", peer)[1:] == (uid, gid)
                        assert json.loads(client.recv(512)) == {"op": "groups"}
                        client.sendall(b"[]\n")
                    print(
                        "PASS private 0750 directory and 0660 socket, dynamic client UID and GID verified"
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
