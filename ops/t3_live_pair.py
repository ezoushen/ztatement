"""Check a consented pair and optional post-approval root via the project's client command."""

import asyncio
import json
import sys
import time
from hashlib import sha256
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def inputs(server, texts, queries, activated_at=None):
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
    assert len(queries) in (2, 3)
    root, reply = queries[:2]
    assert all(set(q) == {"messageId", "replyTo", "textSha256"} for q in queries)
    assert [q["textSha256"] for q in queries] == [
        sha256(v.encode()).hexdigest() for v in texts
    ]
    assert root["textSha256"] != reply["textSha256"]
    assert root["replyTo"] == "" and reply["replyTo"] == root["messageId"]
    assert root["messageId"] != reply["messageId"]
    if len(queries) == 3:
        assert wrapper == standing and type(activated_at) is int and activated_at > 0
        fresh = queries[2]
        assert fresh["replyTo"] == ""
        assert fresh["messageId"] not in (root["messageId"], reply["messageId"])
        assert fresh["textSha256"] != root["textSha256"]
    return StdioServerParameters(command=server["command"], args=server["args"], env={})


async def check(params, queries, activated_at):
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
        for query in queries:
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
        root, reply = queries[:2]
        invalid_queries = [
            root | {"textSha256": reply["textSha256"]},
            reply | {"replyTo": ""},
            reply | {"messageId": root["messageId"]},
            root | {"replyTo": reply["messageId"]},
        ]
        if len(queries) == 3:
            fresh = queries[2]
            assert results[1]["created"] < activated_at <= results[2]["created"]
            invalid_queries.extend(
                [
                    fresh | {"textSha256": root["textSha256"]},
                    fresh | {"replyTo": root["messageId"]},
                    fresh | {"messageId": root["messageId"]},
                    reply | {"replyTo": fresh["messageId"]},
                ]
            )
        for invalid in invalid_queries:
            denied = await cli.call_tool(tool.name, invalid)
            assert denied.isError and denied.content[0].text == "DENIED"
        return results


async def main():
    data = json.load(sys.stdin)
    queries = data["queries"]
    activated_at = data.get("activatedAt")
    params = inputs(data["server"], data["texts"], queries, activated_at)
    first = await check(params, queries, activated_at)
    second = await check(params, queries, activated_at)
    assert first == second
    if len(queries) == 3:
        print(
            "PASS standing project stdio and receiver MCP twice, original pair and post-approval root, 14-day TTL, account-only, no UV or execution, eight denials per client"
        )
        return
    print(
        "PASS project stdio and receiver MCP twice, exact pair, 14-day TTL, account-only, no UV or execution, four denials per client"
    )


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Checks require Python assertions")
    asyncio.run(main())
