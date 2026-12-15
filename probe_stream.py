"""Run the pinned Rakazo group subscriber on synthetic traffic in a temporary tree."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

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
    original = (tests / "router-threads.test.ts").read_text()
    prefix = original[: original.index('describe("thread answer delivery"')]
    helper = original[
        original.index('describe("thread stream authorization"') : original.index(
            '  it("stops delivering a busy thread'
        )
    ]
    helper = helper.replace(
        "      bot: {",
        """      chatGroup: {findFirst: vi.fn(async ({where}) => {
        if (where.id!=="group-1" || where.spaceId!=="workspace-1" || where.archivedAt!==null) return null;
        return {id:"group-1",name:"demo",thread:{id:"thread-1"},members:[1,2,3].map(i=>({bot:{id:"bot-"+i,name:"demo",avatarSet:null}}))};
      })},
      bot: {""",
    ).replace(
        "return { client, emit, follow, stillAuthorized };",
        "return { client, emit, follow, stillAuthorized, deps };",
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
        + Path(__file__).with_name("probe_stream.ts").read_text()
    )
    subprocess.run(
        [
            root / "node_modules/.bin/vitest",
            "run",
            "apps/api/src/threads/probe.test.ts",
            "--reporter=verbose",
        ],
        cwd=root,
        check=True,
        env={"HOME": directory, "PATH": os.environ["PATH"], "CI": "1", "NO_COLOR": "1"},
    )
