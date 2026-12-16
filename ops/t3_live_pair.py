"""Check a consented test pair via the project's actual, allowlisted client command."""

import asyncio
import json
import sys
import time
from hashlib import sha256
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def inputs(server, texts, queries):
    base = Path.home() / "Library/Application Support/Ztatement/space-v1"
    timed = base / "t3_acceptance.py"
    standing = base / "t3_standing.py"
    assert server["enabled"] is True and not server.get("env")
    assert server["command"] == "/Library/Ztatement/acceptance/.venv/bin/python"
    if server["args"] == ["-IB", str(standing), "--standing"]:
        wrapper = standing
        assert wrapper.read_bytes() == Path(__file__).with_name(timed.name).read_bytes()
    else:
        assert server["args"] == ["-IB", str(timed)]
        wrapper = timed
        assert sha256(wrapper.read_bytes()).hexdigest() == (
            "ce7558394000b5434cfceb37f8d77f83991546486cf674bf5f738cf3802dd0a5"
        )
    assert wrapper.resolve() == wrapper and wrapper.stat().st_nlink == 1
    root, reply = queries
    assert all(set(q) == {"messageId", "replyTo", "textSha256"} for q in queries)
    assert [q["textSha256"] for q in queries] == [
        sha256(v.encode()).hexdigest() for v in texts
    ]
    assert root["textSha256"] != reply["textSha256"]
    assert root["replyTo"] == "" and reply["replyTo"] == root["messageId"]
    assert root["messageId"] != reply["messageId"]
    return StdioServerParameters(command=server["command"], args=server["args"], env={})


async def check(params, root, reply):
    async with (
        asyncio.timeout(27),
        stdio_client(params) as io,
        ClientSession(*io) as cli,
    ):
        await cli.initialize()
        listing = await cli.list_tools()
        (tool,) = listing.tools
        assert tool.name == "verify_observation" and not listing.nextCursor
        results = []
        for query in (root, reply):
            answer = await cli.call_tool(tool.name, query)
            assert not answer.isError
            result = json.loads(answer.content[0].text)
            assert result["observed"] is True and result["origin"] == "account-only"
            assert (
                result["humanPresenceProved"] is False
                and result["executionGranted"] is False
            )
            assert all(result[k] == query[k] for k in ("messageId", "replyTo"))
            assert result["created"] <= int(time.time()) < result["expires"]
            assert result["expires"] - result["created"] == 14 * 86400
            results.append(result)
        assert results[0]["created"] <= results[1]["created"]
        for invalid in (
            root | {"textSha256": reply["textSha256"]},
            reply | {"replyTo": ""},
            reply | {"messageId": root["messageId"]},
            root | {"replyTo": reply["messageId"]},
        ):
            denied = await cli.call_tool(tool.name, invalid)
            assert denied.isError and denied.content[0].text == "DENIED"
        return results


async def main():
    data = json.load(sys.stdin)
    pair = data["queries"]
    params = inputs(data["server"], data["texts"], pair)
    first = await check(params, *pair)
    second = await check(params, *pair)
    assert first == second
    print(
        "PASS project stdio and receiver MCP twice, exact pair, 14-day TTL, account-only, no UV or execution, four denials per client"
    )


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Checks require Python assertions")
    asyncio.run(main())
