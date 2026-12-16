"""Two-process synthetic acceptance with an optional T3 project relay."""

import argparse
import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.support.fixture_signer import source
from tests.support.harness import connect, invoke, verifier, write_pins
from tests.support.lab_driver import Lab
from tests.support.messages import row
from ztatement.approval.receiver import AlreadyReceived, Receiver
from ztatement.statements import digest, require, seal


def recipient(root, keys):
    return Receiver(
        root / "receive.db",
        keys[1].public_key(),
        keys[0].public_key(),
        ("lab", "person"),
        "lab-t3",
        lambda: int(time.time()),
    )


async def replay(root):
    keys = [
        Ed25519PrivateKey.from_private_bytes((root / name).read_bytes())
        for name in ("source", "signer")
    ]
    envelope, plan = json.loads((root / "attempt.json").read_text())
    async with connect("tests/support/fixture_signer.py", root) as client:

        async def status(sid, challenge):
            result = await invoke(client, "status", sid=sid, challenge=challenge)
            assert result["body"]["active"]
            return result

        async def unexpected(*args):
            raise AssertionError("repeated execution")

        try:
            await recipient(root, keys).receive(
                envelope, status, lambda _: plan, unexpected
            )
        except AlreadyReceived:
            assert recipient(root, keys).db.execute(
                "SELECT state FROM tasks"
            ).fetchone() == (plan["expected"],)
            return
        raise AssertionError("accepted twice")


def from_prisma(repo, expected):
    """Only feed the disposable signer the same synthetic pair verified over HTTPS."""
    pair = {mid: data["blocks"][0]["text"] for mid, data in expected.items()}
    result = subprocess.run(
        [
            sys.executable,
            "-IB",
            here / "tests/rakazo/probe_prisma.py",
            repo,
            "--rehearsal",
        ],
        input=json.dumps(pair),
        text=True,
        stdout=subprocess.PIPE,
        check=True,
        timeout=120,
    )
    report, line = result.stdout.rstrip().rsplit("\n", 1)
    print(report, flush=True)
    rows = json.loads(line)
    plan_id, reply_id = rows
    require(rows[plan_id] == row(plan_id, pair["plan"], rows[plan_id]["createdAt"]))
    require(
        rows[reply_id]
        == row(reply_id, pair["reply"], rows[reply_id]["createdAt"], plan_id)
    )
    print("PASS Prisma to T3 fixture, same author, thread, message IDs, text and reply")
    return rows


async def run(root, lab, project, prisma=None):
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    src, signer, owner = keys
    for name, key in zip(("source", "signer"), keys):
        (root / name).write_bytes(key.private_bytes_raw())
    (root / "owner.pub").write_bytes(owner.public_key().public_bytes_raw())
    now = int(time.time())
    plan = {
        "target": lab.plan(),
        "operations": ["review", "approve", "merge", "deploy", "verify"],
        "on503": "rollback",
        "expected": "ROLLED_BACK" if lab.failed else "COMPLETED",
    }
    rows = {
        "plan": row("plan", json.dumps(plan, sort_keys=True), now),
        "reply": row("reply", "Approve this isolated fixture once.", now, "plan"),
    }
    if prisma:
        rows = from_prisma(prisma, rows)
    plan_id, reply_id = rows
    messages = root / "messages.json"
    messages.write_text(json.dumps(rows))
    adapter = source(root, src)
    proof = adapter.proof(reply_id)
    sid = digest(proof["body"])
    parent = adapter.proof(plan_id)["body"]

    def policy(body):
        require(
            body["conversation"] == "room"
            and body["text"] == "Approve this isolated fixture once."
        )
        require(
            body["context"]
            == {
                "origin": "account-only",
                "replyTo": plan_id,
                "parentDigest": digest(parent),
            }
        )
        require(json.loads(parent["text"]) == plan)
        return plan.copy()

    async with connect("tests/support/fixture_signer.py", root) as client:
        env = await invoke(client, "sign", proof=proof)
    async with (
        connect("tests/support/fixture_signer.py", root) as client,
        verifier(root / "pins.json", src, signer, "lab-t3") as t,
    ):
        assert await invoke(client, "sign", proof=proof) == env

        async def status(sid, challenge):
            return await invoke(client, "status", sid=sid, challenge=challenge)

        async def verify():
            v = await invoke(t, "verify_statement", statement=env)
            assert v["sid"] == sid
            reply = await status(sid, v["challenge"])
            out = await invoke(t, "verify_status", status=reply)
            assert (
                out["active"]
                and out["origin"] == "account-only"
                and not out["executionGranted"]
            )
            await invoke(t, "verify_status", True, status=reply)

        async def relay():
            challenge = input("challenge> ").strip()
            reply = await status(sid, challenge)
            print(json.dumps(reply), flush=True)

        if project:
            write_pins(here / ".local" / "fixture.json", src, signer, "lab-t3")
            print(json.dumps(env), flush=True)
            print(json.dumps(parent), flush=True)
            await relay()
            require(input("T3 verified SID> ").strip() == sid)

        messages.write_text(
            json.dumps(rows | {plan_id: rows[plan_id] | {"deleted": True}})
        )
        assert not (await status(sid, "a" * 64))["body"]["active"]
        messages.write_text(json.dumps(rows))

        async def execute(p, gate):
            for op in p["operations"]:
                await verify()
                await gate()
                ok, _ = lab.perform(op, op)
                if not ok:
                    assert op == "verify" and p["on503"] == "rollback"
                    await verify()
                    await gate()
                    lab.perform("rollback", "restore")
                    return "ROLLED_BACK"
            return "COMPLETED"

        result = await recipient(root, keys).receive(env, status, policy, execute)
        assert result == plan["expected"]
        assert lab.health() == (
            200,
            plan["target"]["previous" if lab.failed else "artifact"],
        )
        (root / "attempt.json").write_text(json.dumps([env, plan]))
        await asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-IB", __file__, "--replay", str(root)],
            check=True,
            timeout=30,
        )
        print(
            result,
            lab.rev("main"),
            lab.actions,
            lab.health(),
            "restart replay denied",
            flush=True,
        )
        await invoke(client, "revoke", proof=seal(owner, "revoke", {"sid": sid}))
    async with connect("tests/support/fixture_signer.py", root) as client:
        await invoke(client, "sign", True, proof=proof)
        assert not (await status(sid, "b" * 64))["body"]["active"]
        print("PASS revoked after signer restart", flush=True)
        if project:
            await relay()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    if sys.argv[1:2] == ["--replay"]:
        asyncio.run(replay(Path(sys.argv[2])))
    else:
        parser = argparse.ArgumentParser()
        parser.add_argument("--project-fixture", action="store_true")
        parser.add_argument("--prisma", type=Path)
        args = parser.parse_args()
        for failed in [False, True]:
            with TemporaryDirectory() as tmp:
                root = Path(tmp)
                lab = Lab(root, failed)
                try:
                    asyncio.run(run(root, lab, args.project_fixture, args.prisma))
                finally:
                    lab.close()
