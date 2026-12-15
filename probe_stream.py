"""Run the pinned Rakazo group subscriber on synthetic traffic in a temporary tree."""

import json
import os
import subprocess
import sys
import tempfile
import time
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))

from observations import verify

repo = Path(sys.argv[1]).resolve()
rev = "4288e398707f98bfbcfbc80370cf66c2c575569a"
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    with subprocess.Popen(
        [
            "git",
            "archive",
            rev,
            "apps/api/src",
            "apps/api/package.json",
            "package.json",
        ],
        cwd=repo,
        stdout=subprocess.PIPE,
    ) as proc:
        subprocess.run(["tar", "-xf", "-"], stdin=proc.stdout, cwd=root, check=True)
        assert proc.wait() == 0
    for sub in ("node_modules", "apps/api/node_modules", "packages"):
        (root / sub).symlink_to(repo / sub)
    tests = root / "apps/api/src/threads"
    for name in ("nav-links.ts", "nav-links.test.ts"):
        (tests / name).write_bytes(
            subprocess.check_output(
                ["git", "show", f"{rev}:packages/contracts/src/clients/{name}"],
                cwd=repo,
            )
        )
    original = (tests / "router-threads.test.ts").read_text()
    prefix = original[: original.index('describe("thread answer delivery"')]
    helper = original[
        original.index('describe("thread stream authorization"') : original.index(
            '  it("stops delivering a busy thread'
        )
    ]
    helper = (
        helper.replace("isDeploymentOwner: true", "isDeploymentOwner: false")
        .replace('userId: "user-1"', 'userId: "collector-1"')
        .replace(
            "      bot: {",
            """      chatGroup: {findFirst: vi.fn(async ({where}) => {
        expect(Object.keys(where).sort()).toEqual(["archivedAt","id","spaceId"]);
        const groups = [
          {id:"group-1",spaceId:"workspace-1",thread:"thread-1"},
          {id:"group-2",spaceId:"workspace-1",thread:"thread-2"},
          {id:"group-3",spaceId:"workspace-2",thread:"thread-3"},
        ];
        const group=groups.find(g=>g.id===where.id && g.spaceId===where.spaceId);
        if (!group || where.archivedAt!==null) return null;
        return {id:group.id,name:"demo",thread:{id:group.thread},members:[1,2,3].map(i=>({bot:{id:"bot-"+i,name:"demo",avatarSet:null}}))};
      })},
      bot: {""",
        )
        .replace(
            "return { client, emit, follow, stillAuthorized };",
            "return { client, emit, follow, stillAuthorized, deps };",
        )
    )
    # Run the upstream revocation cases against the same synthetic group.
    revoked = original[
        original.index('  it("stops delivering a busy thread') : original.index(
            '  it("re-checks authorization before skipping'
        )
    ].replace('botId: "bot-1"', 'groupId: "group-1"')
    (tests.parent / "bot-access/probe.test.ts").write_text(
        Path(__file__).with_name("probe_delegation.ts").read_text()
    )
    send = (tests / "thread-target.test.ts").read_text()
    case = send[
        send.index(
            "    let messageSeq = 0;", send.index('it("names the bot of the sender')
        ) :
    ]
    case = case[: case.index("    expect(tx.event.create.mock.calls")]
    case = case.replace('clientNonce: "nonce-pair"', "clientNonce: nonce").replace(
        "user: { findMany: vi.fn().mockResolvedValue([])",
        'user: { findMany: vi.fn().mockResolvedValue([{id:"user-1",name:"Fixture"}])',
    )
    driver = (
        'import {sendThreadMessage} from "./thread-target.js";\nasync function sent(nonce:string){\n'
        + case
        + "\nexpect(tx.message.create.mock.calls[0][0].data.clientNonce).toBe(nonce); return tx.event.create.mock.calls[0][0].data; }\n"
    )
    (tests / "probe.test.ts").write_text(
        prefix
        + driver
        + helper
        + revoked
        + Path(__file__).with_name("probe_stream.ts").read_text()
    )
    key = Ed25519PrivateKey.generate()
    private = root / "fixture.key"
    private.write_bytes(key.private_bytes_raw())
    private.chmod(0o600)
    cfg = {
        "space": "workspace-1",
        "subject": "user-1",
        "group": "group-1",
        "thread": "thread-1",
        "collector": "collector-1",
        "key": str(private),
        "db": str(root / "db"),
        "public": key.public_key().public_bytes_raw().hex(),
    }
    (root / "fixture.json").write_text(json.dumps(cfg))
    for filename in ("account_feed.mjs", "observations.py", "statements.py"):
        (root / filename).write_bytes(Path(__file__).with_name(filename).read_bytes())
    subprocess.run(
        [
            root / "node_modules/.bin/vitest",
            "run",
            "apps/api/src/threads/probe.test.ts",
            "apps/api/src/threads/nav-links.test.ts",
            "apps/api/src/bot-access/probe.test.ts",
            "apps/api/src/bot-access/bot-access.test.ts",
            "apps/api/src/bot-access/api-key-routes.test.ts",
            "--reporter=verbose",
        ],
        cwd=root,
        check=True,
        env={
            "HOME": directory,
            "FIXTURE_PYTHON": sys.executable,
            "PATH": os.environ["PATH"],
            "CI": "1",
            "NO_COLOR": "1",
        },
    )

    result = verify(
        cfg,
        {
            "messageId": "msg-1",
            "replyTo": "",
            "textSha256": sha256(b"both of you?").hexdigest(),
        },
        int(time.time()),
    )
    assert result["observed"] and not result["executionGranted"]
    assert b"both of you?" not in (root / "db").read_bytes()
    print(
        "PASS group send -> router subscription -> independent collector -> public key verification"
    )
