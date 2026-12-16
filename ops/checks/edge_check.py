"""Exercise the Linux receiver and both clients on an offline test tailnet."""

import asyncio
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import time
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
CERT_IP, SOURCE, T3 = "100.64.17.1", "100.64.17.2", "100.64.17.3"


async def exercise(folder, policy, vector):
    import httpx
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from mcp.client.streamable_http import streamable_http_client
    from release_check import BASE, generate, identity

    from ztatement.runtime.delivery import send

    assert os.geteuid() != 0
    if not vector:
        vector = generate(folder)
        vector.update(binding=BASE, thread="t", parent="m", reply="r")
    incoming = folder / "replica"
    incoming.mkdir()
    info = []
    for root, ip in ((incoming, CERT_IP), (folder, policy["Rakazo"]["IP"])):
        pem = identity(root, ip)
        (root / "cert").write_text(pem)
        info.append(
            {
                "cert": str(root / "cert"),
                "key": str(root / "local.key"),
                "port": 8445,
                "pin": sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest(),
            }
        )
    rx, tx = info
    tx.update(host=CERT_IP, edge=SOURCE, ca=rx["cert"], peer=rx["pin"])
    rx.update(bind=CERT_IP, edge=policy["Self"]["IP"], ca=tx["cert"], peer=tx["pin"])
    tokens = {role: secrets.token_hex(32) for role in ("rakazo", "t3")}
    peers = {"rakazo": policy["Rakazo"]["IP"], "t3": policy["T3"]["IP"]}
    cfg = {
        "store": vector["binding"]
        | {"directory": str(incoming), "public": vector["public"]},
        "tls": rx,
        "mcp": {
            "port": 8443,
            "peers": peers,
            "group": "g",
            "thread": vector["thread"],
            "auth": {k: sha256(v.encode()).hexdigest() for k, v in tokens.items()},
        },
    }

    # Keep the actual Uvicorn server in its own process. A restart must reuse
    # just the replica and the three endpoint bindings, with no new publish.
    def serve():
        p = subprocess.Popen(
            [sys.executable, "-IBu", str(HERE / "edge_check.py"), "receiver"],
            stdin=subprocess.PIPE,
        )
        try:
            p.stdin.write(json.dumps(cfg).encode())
            p.stdin.close()
            for _ in range(150):
                if (folder / "t3.sock").exists() and (folder / "intake.sock").exists():
                    return p
                assert p.poll() is None
                time.sleep(0.04)
            raise RuntimeError("receiver not ready")
        except BaseException:
            p.kill()
            p.wait()
            raise

    args = {
        "messageId": vector["reply"],
        "replyTo": vector["parent"],
        "textSha256": sha256("fixture 自動驗證".encode()).hexdigest(),
    }

    def stop(proc):
        proc.terminate()
        try:
            proc.wait(7)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            # systemd removes RuntimeDirectory when the service stops.
            for name in ("t3", "intake", "rakazo"):
                (folder / (name + ".sock")).unlink(missing_ok=True)

    async def query(client, expect):
        await client.initialize()
        assert [tool.name for tool in (await client.list_tools()).tools] == [
            "verify_observation"
        ]
        result = await client.call_tool("verify_observation", args)
        assert result.isError != expect
        if expect:
            r = json.loads(result.content[0].text)
            assert (
                r["observed"]
                and r["origin"] == "account-only"
                and not r["executionGranted"]
                and not r["humanPresenceProved"]
            )
        for change in ({"textSha256": "0" * 64}, {"replyTo": "bad"}):
            assert (await client.call_tool("verify_observation", args | change)).isError

    async def bridge(expect):
        command = "import sys,runpy;sys.path[:0]=['.','vendor'];runpy.run_path('ops/clients/t3_transport.py',run_name='__main__')"
        params = StdioServerParameters(
            command=sys.executable,
            args=["-IB", "-c", command, rx["cert"], rx["pin"], "8443", T3],
            env={"ZTATEMENT_SPACE_T3_AUTHORIZATION": "Bearer " + tokens["t3"]},
        )
        async with stdio_client(params) as (r, w), ClientSession(r, w) as client:
            await query(client, expect)

    async def probe(request):
        request.extensions["sni_hostname"] = CERT_IP
        request.headers["host"] = CERT_IP + ":8443"

    trust = ssl.create_default_context(cafile=rx["cert"])
    async with httpx.AsyncClient(
        verify=trust, trust_env=False, event_hooks={"request": [probe]}
    ) as http:
        first, both, *revoked = vector["proofs"]
        assert len(revoked) <= 1
        proc = serve()
        try:
            # Even the test process with a valid token is not the root node.
            reader, writer = await asyncio.open_unix_connection(
                str(folder / "t3.sock"), ssl=trust, server_hostname=CERT_IP
            )
            writer.write(
                (
                    "GET /mcp HTTP/1.1\r\nHost: "
                    + CERT_IP
                    + ":8443\r\nAuthorization: Bearer "
                    + tokens["t3"]
                    + "\r\n\r\n"
                ).encode()
            )
            try:
                assert not await asyncio.wait_for(reader.read(32), 3)
            except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
                pass
            finally:
                writer.close()
            for wrong in (tx | {"host": "100.64.17.99"}, tx | {"peer": "0" * 64}):
                try:
                    await send(wrong, first)
                except (ValueError, ssl.SSLCertVerificationError):
                    pass
                else:
                    raise AssertionError("wrong TLS destination accepted")
            for frame in (first, both, both):
                await send(tx, frame)
            print(
                "PASS local non-node denied, wrong TLS name and pin denied, mTLS publish and retry",
                flush=True,
            )
            for addr, role in ((SOURCE, "t3"), (T3, "rakazo")):
                headers = {
                    "Authorization": "Bearer " + tokens[role],
                    "X-Forwarded-For": peers[role],
                }
                assert (
                    await http.get(f"https://{addr}:8443/mcp", headers=headers)
                ).status_code == 401
            http.headers["Authorization"] = "Bearer " + tokens["rakazo"]
            async with (
                streamable_http_client(
                    f"https://{SOURCE}:8443/mcp", http_client=http
                ) as (r, w, _),
                ClientSession(r, w) as client,
            ):
                await query(client, True)
            await http.aclose()
            await bridge(True)
            print(
                "PASS Rakazo HTTPS and T3 stdio over tsnet, account-only, swapped roles, headers, altered digest and reply denied",
                flush=True,
            )
        finally:
            stop(proc)
        proc = serve()
        try:
            await bridge(True)
            print("PASS tsnet receiver restart retained proof", flush=True)
            if revoked:
                await send(tx, revoked[0])
                await bridge(False)
                print("PASS edit revoked proof through tsnet", flush=True)
        finally:
            stop(proc)


def rehearse(binary, vector):
    assert os.geteuid() == 0 and __debug__
    assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
    assert socket.if_nameindex() == [(1, "lo")]
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for addr in (SOURCE, T3):
        subprocess.run(["ip", "addr", "add", addr + "/32", "dev", "lo"], check=True)
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        os.chown(tmp, 65534, 65534)
        folder.chmod(0o711)
        with subprocess.Popen(
            [binary, "-test.run=^TestMesh$", "-test.timeout=48s"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env={"ZTATEMENT_TEST_SOCKETS": tmp, "TS_DEBUG_LOGTAIL_DISABLE": "1"},
        ) as relay:
            policy = json.loads(relay.stdout.readline())
            subprocess.run(
                [
                    "setpriv",
                    "--reuid=65534",
                    "--regid=65534",
                    "--clear-groups",
                    "--no-new-privs",
                    sys.executable,
                    "-IBu",
                    str(HERE / "edge_check.py"),
                    "client",
                ],
                env={
                    "RUNTIME_DIRECTORY": tmp,
                    "PATH": "/usr/bin:/bin",
                    "LAB_NETNS": os.readlink("/proc/self/ns/net"),
                },
                check=True,
                timeout=36,
                input=json.dumps([policy, vector]).encode(),
            )
            output, _ = relay.communicate(b"\x01", timeout=6)
            assert relay.returncode == 0 and b"PASS" in output


if __name__ == "__main__":
    os.umask(0o077)
    assert __debug__
    if sys.argv[1] in ("receiver", "client"):
        assert (
            os.geteuid() != 0
            and os.readlink("/proc/self/ns/net") == os.environ["LAB_NETNS"]
        )
        assert socket.if_nameindex() == [(1, "lo")]
    sys.path[:0] = [str(HERE), str(Path.cwd()), str(Path.cwd() / "vendor")]
    if sys.argv[1] == "receiver":
        from ztatement.runtime.watcher_runtime import receiver

        asyncio.run(receiver(json.load(sys.stdin)))
    elif sys.argv[1] == "client":
        asyncio.run(
            exercise(Path(os.environ["RUNTIME_DIRECTORY"]), *json.load(sys.stdin))
        )
    else:
        rehearse(sys.argv[1], json.load(sys.stdin))
