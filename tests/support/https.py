"""Disposable TLS identities and loopback MCP sessions."""

import asyncio
import datetime as dt
import ipaddress
import ssl
from contextlib import asynccontextmanager

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


def certificate(root, *, dns=None, common_name="127.0.0.1"):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(seconds=10))
        .not_valid_after(now + dt.timedelta(minutes=10))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(dns)
                    if dns
                    else x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (root / "server.pem").write_bytes(cert.public_bytes(pem))
    (root / "server.key").write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )


@asynccontextmanager
async def client(url, token, trust):
    async with (
        httpx.AsyncClient(
            verify=trust,
            trust_env=False,
            headers={"Authorization": "Bearer " + token},
            # Tool calls can run the card chain (signer and verifier subprocesses); httpx's 5 s default
            # is shorter than the server's own budget, so a slow host fails the client first.
            timeout=httpx.Timeout(90.0, connect=10.0),
        ) as http,
        streamable_http_client(url, http_client=http) as (read, write, _),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        yield session


@asynccontextmanager
async def https(root, app, sock, *, client_ca=None):
    config = uvicorn.Config(
        app,
        ssl_certfile=str(root / "server.pem"),
        ssl_keyfile=str(root / "server.key"),
        log_level="error",
        access_log=False,
        proxy_headers=False,
        ws="none",
    )
    if client_ca:
        from ztatement.runtime.messages import PeerProtocol

        config.http = PeerProtocol
        config.ssl_ca_certs = client_ca
        config.ssl_cert_reqs = ssl.CERT_OPTIONAL
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        async with asyncio.timeout(8):
            while not server.started:
                if task.done():
                    await task
                await asyncio.sleep(0.01)
        yield
    finally:
        server.should_exit = True
        await task
