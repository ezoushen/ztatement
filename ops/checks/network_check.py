"""Linux network rehearsal with synthetic addresses, credentials and messages.

The controller creates two new, disconnected network namespaces. It never
changes host interfaces or host firewall rules. Only the test harness needs
privilege. Both applications run as nobody with no new privileges.
"""

import asyncio
import json
import os
import secrets
import socket
import ssl
import subprocess as sp
import sys
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

RX, SOURCE, PROJECT, OTHER = (f"100.64.17.{i}" for i in range(1, 5))
QUERY, INTAKE = 8443, 8445
HERE = Path(__file__).resolve()


def application(role):
    assert os.geteuid() != 0
    sys.path.insert(0, str(HERE.parent))
    from release_check import identity

    from ztatement.runtime.watcher_runtime import receiver

    os.umask(0o077)
    with TemporaryDirectory() as name:
        root = Path(name)
        cert = identity(root, RX if role == "receiver" else SOURCE)
        print(json.dumps(cert), flush=True)
        cfg = json.loads(input())
        for file, value in [("local.pem", cert), ("peer.pem", cfg["cert"])]:
            (root / file).write_text(value)
        tls = {
            "cert": str(root / "local.pem"),
            "key": str(root / "local.key"),
            "ca": str(root / "peer.pem"),
            "port": INTAKE,
            "peer": sha256(ssl.PEM_cert_to_DER_cert(cfg["cert"])).hexdigest(),
        }
        if role == "receiver":
            store = cfg["binding"] | {"directory": name, "public": cfg["public"]}
            mcp = {
                "auth": cfg["auth"],
                "peers": {"t3": PROJECT, "rakazo": SOURCE},
                "group": "g",
                "thread": cfg["thread"],
                "port": QUERY,
            }
            asyncio.run(
                receiver({"store": store, "tls": tls | {"bind": RX}, "mcp": mcp})
            )
        else:
            asyncio.run(exercise(cfg, tls | {"host": RX}))


async def exercise(cfg, tls):
    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    from ztatement.runtime.delivery import send

    if "proofs" in cfg:
        first, both = cfg["proofs"]
        for frame in first, both, both:
            await send(tls, frame)
        print("PASS source mTLS delivery and retry", flush=True)
    url = f"https://{RX}:{QUERY}/mcp"
    trust = ssl.create_default_context(cadata=cfg["cert"])
    async with httpx.AsyncClient(verify=trust, trust_env=False) as http:
        assert (await http.get(url)).status_code == 401
        for role in ("rakazo", "t3"):
            if role == cfg["role"]:
                continue
            headers = {
                "Authorization": "Bearer " + cfg["tokens"][role],
                "X-Forwarded-For": PROJECT if role == "t3" else SOURCE,
            }
            assert (await http.get(url, headers=headers)).status_code == 401
        http.headers["Authorization"] = "Bearer " + cfg["tokens"][cfg["role"]]
        async with (
            streamable_http_client(url, http_client=http) as (read, write, _),
            ClientSession(read, write) as client,
        ):
            await client.initialize()
            assert [t.name for t in (await client.list_tools()).tools] == [
                "verify_observation"
            ]
            args = {
                "messageId": cfg["reply"],
                "replyTo": cfg["parent"],
                "textSha256": sha256("fixture 自動驗證".encode()).hexdigest(),
            }
            reply = await client.call_tool("verify_observation", args)
            assert not reply.isError
            result = json.loads(reply.content[0].text)
            assert result["observed"] and result["origin"] == "account-only"
            assert not result["executionGranted"] and not result["humanPresenceProved"]
            for change in ({"replyTo": "wrong"}, {"textSha256": "0" * 64}):
                assert (
                    await client.call_tool("verify_observation", args | change)
                ).isError
        print(
            "PASS",
            cfg["role"],
            "SDK, wrong role and digest and reply rejected",
            flush=True,
        )


def controller():
    import pwd

    sys.path.insert(0, str(HERE.parents[1]))
    from direct_ingress import rules

    if not __debug__ or not hasattr(os, "unshare"):
        raise RuntimeError(
            "Linux Python with assertions and network namespace support required"
        )
    before = os.readlink("/proc/self/ns/net")
    os.unshare(os.CLONE_NEWNET)
    if os.readlink("/proc/self/ns/net") == before or socket.if_nameindex() != [
        (1, "lo")
    ]:
        raise RuntimeError("expected new, empty network namespace")

    def run(*args, data=""):
        return sp.run(
            args, input=data, text=True, stdout=sp.PIPE, check=True, timeout=8
        ).stdout

    with ExitStack() as cleanup:
        # Children can be killed before their own TemporaryDirectory exits.
        scratch = cleanup.enter_context(TemporaryDirectory(prefix="ztatement-net-"))
        os.chown(scratch, pwd.getpwnam("nobody").pw_uid, -1)

        def start(*cmd):
            child = cleanup.enter_context(
                sp.Popen(
                    cmd,
                    stdin=sp.PIPE,
                    stdout=sp.PIPE,
                    text=True,
                    env=os.environ | {"TMPDIR": scratch},
                )
            )
            cleanup.callback(child.kill)
            return child

        ns = start(
            "unshare",
            "--net",
            "--",
            sys.executable,
            "-IBu",
            "-c",
            "import sys; print('ready'); sys.stdin.read()",
        )
        assert ns.stdout.readline() == "ready\n"
        peer = ("nsenter", "--target", str(ns.pid), "--net", "--")
        run("ip", "link", "add", "lab0", "type", "veth", "peer", "name", "lab1")
        run("ip", "link", "set", "lab1", "netns", str(ns.pid))
        for prefix, dev, addrs in [
            ((), "lab0", [RX]),
            (peer, "lab1", [SOURCE, PROJECT, OTHER]),
        ]:
            run(*prefix, "ip", "link", "set", dev, "up")
            for addr in addrs:
                run(*prefix, "ip", "addr", "add", addr + "/24", "dev", dev)
            assert not run(*prefix, "ip", "route", "list", "default")
        run("ip", "link", "set", "lo", "up")
        nft = ("nft", "-f", "-")
        baseline = """add table inet fixture
add chain inet fixture incoming { type filter hook input priority -90; policy drop; }
add chain inet fixture dedicated
add rule inet fixture incoming iifname "lo" accept
add rule inet fixture incoming ct state established,related accept
add rule inet fixture incoming iifname "lab0" jump dedicated
"""
        run(*nft, data=baseline)
        prior = run("nft", "list", "table", "inet", "fixture")
        assert "policy drop" in prior
        cmd = (
            "setpriv",
            "--reuid=nobody",
            "--regid=nogroup",
            "--clear-groups",
            "--no-new-privs",
            sys.executable,
            "-IBu",
            str(HERE),
        )
        listener = start(*cmd, "receiver")
        sender = start(*peer, *cmd, "source")
        dst, src = [json.loads(c.stdout.readline()) for c in (listener, sender)]
        vector = json.load(sys.stdin)
        binding = vector["binding"]
        assert set(binding) == {"space", "subject", "collector", "audience"}
        assert binding["subject"] in ("person", "synthetic-owner")
        assert binding["collector"] in ("probe", "test-source")
        assert vector["thread"] in ("room", "t")
        assert vector["parent"] != vector["reply"]
        tokens = {role: secrets.token_hex(32) for role in ("t3", "rakazo")}
        auth = {k: sha256(v.encode()).hexdigest() for k, v in tokens.items()}
        print(
            json.dumps(
                {
                    "public": vector["public"],
                    "cert": src,
                    "auth": auth,
                    "thread": vector["thread"],
                    "binding": binding,
                }
            ),
            file=listener.stdin,
            flush=True,
        )

        def alive():
            import time

            for _ in range(120):
                assert listener.poll() is None
                try:
                    for port in QUERY, INTAKE:
                        socket.create_connection((RX, port), timeout=0.2).close()
                    return
                except OSError:
                    time.sleep(0.05)
            raise RuntimeError("receiver unavailable")

        def blocked(checks):
            alive()
            run(
                *peer,
                sys.executable,
                "-IB",
                "-c",
                f"""
import socket
for addr, port in {checks!r}:
    with socket.socket() as sock:
        sock.bind((addr, 0))
        sock.settimeout(0.45)
        try: sock.connect(('{RX}', port))
        except TimeoutError: continue
        raise AssertionError('unexpected access')
""",
            )

        flows = [(SOURCE, INTAKE), (SOURCE, QUERY), (PROJECT, QUERY)]
        blocked(flows)
        print("PASS default drop with both services listening", flush=True)
        policy = rules(RX, PROJECT, SOURCE, "lab0").replace(
            "inet receiver_guard incoming", "inet fixture dedicated"
        )
        run(*nft, data=policy)
        blocked([(PROJECT, INTAKE), (OTHER, QUERY), (OTHER, INTAKE)])
        print("PASS other client and project intake blocked", flush=True)
        for role, addr in [("rakazo", SOURCE), ("t3", PROJECT)]:
            run(*peer, "ip", "route", "replace", RX + "/32", "dev", "lab1", "src", addr)
            args = {
                "cert": dst,
                "tokens": tokens,
                "role": role,
                "parent": vector["parent"],
                "reply": vector["reply"],
            }
            if role == "rakazo":
                args["proofs"] = vector["proofs"][:2]
            else:
                sender = start(*peer, *cmd, "project")
                assert json.loads(sender.stdout.readline())
            output, _ = sender.communicate(json.dumps(args) + "\n", timeout=14)
            assert sender.returncode == 0
            print(output, end="", flush=True)
        run(*nft, data="flush chain inet fixture dedicated\n")
        assert run("nft", "list", "table", "inet", "fixture") == prior
        blocked(flows)
        print(
            "PASS original rules restored, three new connections blocked, receiver still listening"
        )
    assert not os.path.lexists(scratch)
    print("PASS receiver and client fixture directories removed")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        controller()
    else:
        application(sys.argv[1])
