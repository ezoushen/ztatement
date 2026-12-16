"""Run the pinned Rakazo Prisma client against a disposable, loopback-only PostgreSQL 16."""

import io
import json
import os
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
here = Path(__file__).resolve().parents[2]
pin = "b26b8a8695f3c0a72e3343d895efa334447a9929"
assert sys.flags.optimize == 0
assert sys.argv[2:] in ([], ["--rehearsal"], ["--account"])
pair = json.load(sys.stdin) if sys.argv[2:] == ["--rehearsal"] else None
if pair is not None:
    assert set(pair) == {"plan", "reply"}
    assert json.loads(pair["plan"])["target"]["environment"] == "isolated"
    assert pair["reply"] == "Approve this isolated fixture once."
assert not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT")
assert subprocess.check_output(
    ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]
).startswith(b"unix://")
with tempfile.TemporaryDirectory(dir="/tmp") as d:
    root = Path(d)
    db = root / "packages/db"
    archive = subprocess.check_output(
        [
            "git",
            "-C",
            repo,
            "archive",
            pin,
            "apps/api/src",
            "apps/api/package.json",
            "packages/db/src",
            "packages/db/prisma",
            "packages/db/package.json",
        ]
    )
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        files.extractall(root, filter="data")
    for path in ["packages/db/node_modules", "apps/api/node_modules"]:
        (root / path).symlink_to(repo / path, target_is_directory=True)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "PRISMA_HIDE_UPDATE_MESSAGE": "1",
        "CHECKPOINT_DISABLE": "1",
    }
    subprocess.run(
        [
            db / "node_modules/.bin/prisma",
            "generate",
            "--schema",
            "prisma/schema.prisma",
        ],
        cwd=db,
        env=env,
        check=True,
    )
    pw = secrets.token_hex(32)
    cid = subprocess.check_output(
        [
            "docker",
            "run",
            "-d",
            "--pull=never",
            "--tmpfs",
            "/var/lib/postgresql/data",
            "--publish",
            "127.0.0.1::5432",
            "-e",
            "POSTGRES_PASSWORD",
            "postgres:16.13",
        ],
        env=env | {"POSTGRES_PASSWORD": pw},
        text=True,
    ).strip()
    try:
        addr = subprocess.check_output(
            ["docker", "port", cid, "5432/tcp"], text=True
        ).strip()
        assert addr.startswith("127.0.0.1:") and addr.split(":")[1].isdigit()
        for _ in range(100):
            if (
                subprocess.check_output(
                    ["docker", "exec", cid, "cat", "/proc/1/comm"]
                ).strip()
                == b"postgres"
            ):
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("isolated PostgreSQL startup failed")
        (db / "prisma.config.ts").write_text(
            'import {defineConfig} from "prisma/config"; export default defineConfig({schema:"prisma/schema.prisma", datasource:{url:process.env.DATABASE_URL}});'
        )
        subprocess.run(
            [db / "node_modules/.bin/prisma", "db", "push"],
            env=env | {"DATABASE_URL": f"postgres://postgres:{pw}@{addr}/postgres"},
            cwd=db,
            check=True,
            timeout=60,
        )
        if sys.argv[2:] == ["--account"]:
            args = [here / "tests/rakazo/account_check.mjs", repo, addr]
            payload = pw.encode()
            env["NODE_ENV"] = "test"
        else:
            args = [here / "tests/rakazo/probe_prisma.mjs", db, addr, sys.executable]
            payload = json.dumps({"password": pw, "pair": pair}).encode()
        subprocess.run(
            [repo / "node_modules/.bin/tsx", *args],
            input=payload,
            env=env,
            cwd=db,
            check=True,
            timeout=60,
        )
        if pair:
            print((db / "socket/matched.json").read_text())
    finally:
        subprocess.run(
            ["docker", "rm", "-f", cid], check=True, stdout=subprocess.DEVNULL
        )
