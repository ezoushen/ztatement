"""Project stdio transport to a single, explicitly pinned HTTPS observation server."""

import asyncio
import ipaddress
import logging
import os
import re
import ssl
import sys
from hashlib import sha256
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server


def endpoint(path, fingerprint, port):
    (cert,) = x509.load_pem_x509_certificates(Path(path).read_bytes())
    der = cert.public_bytes(Encoding.DER)
    if sha256(der).hexdigest() != fingerprint:
        raise ValueError
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    (addr,) = names.value.get_values_for_type(x509.IPAddress)
    if not (
        addr in ipaddress.ip_network("100.64.0.0/10")
        and port == 8443
        or str(addr) == "127.0.0.1"
        and 0 < port <= 65535
    ):
        raise ValueError
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_verify_locations(cadata=der)
    return f"https://{addr}:{port}/mcp", tls


async def link(url, tls, authorization, edge=None):
    if not re.fullmatch("Bearer [0-9a-f]{64}", authorization):
        raise ValueError
    original = httpx.URL(url)
    if edge is not None:
        node = ipaddress.ip_address(edge)
        if (
            node not in ipaddress.ip_network("100.64.0.0/10")
            or original.host == edge
            or original.port != 8443
            or ipaddress.ip_address(original.host)
            not in ipaddress.ip_network("100.64.0.0/10")
        ):
            raise ValueError

    async def limit(request):
        if str(request.url) != url:
            raise ValueError
        if edge is not None:
            # Only the dial address changes. Verify the original pinned SAN
            # and retain the Host checked by the local HTTPS application.
            request.url = original.copy_with(host=edge)
            request.extensions["sni_hostname"] = original.host

    async with (
        httpx.AsyncClient(
            verify=tls,
            trust_env=False,
            timeout=10,
            event_hooks={"request": [limit]},
            headers={"Authorization": authorization},
        ) as http,
        streamable_http_client(url, http_client=http) as (read, write, _),
        ClientSession(read, write) as remote,
    ):
        await remote.initialize()
        listing = await remote.list_tools()
        (tool,) = listing.tools
        if tool.name != "verify_observation" or listing.nextCursor:
            raise ValueError
        app = Server("ztatement-space")

        @app.list_tools()
        async def tools():
            return [tool]

        @app.call_tool()
        async def call(name, arguments):
            denied = types.CallToolResult(
                isError=True, content=[types.TextContent(type="text", text="DENIED")]
            )
            if name != tool.name:
                return denied
            try:
                answer = await remote.call_tool(name, arguments)
            except Exception:  # noqa: BLE001 - transport details stay off the tool channel
                return denied
            return denied if answer.isError else answer

        async with stdio_server() as streams:
            await app.run(*streams, app.create_initialization_options())


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    try:
        path, pin, port, *edge = sys.argv[1:]
        auth = os.environ.pop("ZTATEMENT_SPACE_T3_AUTHORIZATION")
        url, tls = endpoint(path, pin, int(port))
        if len(edge) != int(httpx.URL(url).host != "127.0.0.1"):
            raise ValueError
        if edge == ["--direct"]:
            edge = []
        asyncio.run(link(url, tls, auth, *edge))
    except Exception:  # noqa: BLE001 - redact peer and credential errors
        sys.exit("Connection refused")
