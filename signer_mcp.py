import json

from mcp import types
from mcp.server.lowlevel import Server


def build(service):
    server = Server("personal-statements")
    fields = {
        "sign": ["proof"],
        "verify": ["statement"],
        "status": ["sid", "challenge"],
        "revoke": ["proof"],
    }

    @server.list_tools()
    async def tools():
        return [
            types.Tool(
                name=name,
                description=name + " a personal statement",
                inputSchema={
                    "type": "object",
                    "properties": {
                        k: {"type": "string" if name == "status" else "object"}
                        for k in args
                    },
                    "required": args,
                    "additionalProperties": False,
                },
            )
            for name, args in fields.items()
        ]

    @server.call_tool()
    async def call(name, arguments):
        try:
            if name not in fields or set(arguments) != set(fields[name]):
                raise ValueError()
            out = getattr(service, name)(**arguments)
            return [
                types.TextContent(type="text", text=json.dumps(out, sort_keys=True))
            ]
        except Exception:  # noqa: BLE001 - redact all protocol errors at the MCP boundary
            return types.CallToolResult(
                isError=True,
                content=[types.TextContent(type="text", text="UNAVAILABLE_OR_DENIED")],
            )

    return server
