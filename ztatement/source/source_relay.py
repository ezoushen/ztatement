"""Private pinned mTLS transport for a single preconfigured source."""

import asyncio
import json
import os
import ssl
import sys
import traceback
from hashlib import sha256
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.statements import require


def tls(config, server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=config["ca"])
    ctx.load_cert_chain(config["cert"], config["key"])
    return ctx


def peer(writer, config):
    cert = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    require(sha256(cert).hexdigest() == config["peer"])


async def exchange(config, query):
    async with asyncio.timeout(2.7):
        reader, writer = await asyncio.open_connection(
            config["host"], config["port"], ssl=tls(config, False), limit=1048576
        )
        try:
            peer(writer, config)
            writer.write(json.dumps(query).encode() + b"\n")
            await writer.drain()
            return json.loads(await reader.readuntil(b"\n"))
        finally:
            writer.close()


async def respond(reader, writer, config, source):
    try:
        async with asyncio.timeout(2.9):
            if source:
                peer(writer, config)
            query = json.loads(await reader.readuntil(b"\n"))
            if source:
                from ztatement.source.source_reader import handle

                reply = await asyncio.to_thread(handle, config["reader"], query)
            else:
                require(set(query) == {"sid", "ref", "challenge"})
                reply = await exchange(config, query)
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
    except Exception as error:  # noqa: BLE001 - fail closed without logging message contents
        # The failing check's place in the code, never its values.
        frames = traceback.extract_tb(error.__traceback__)
        at = [f for f in frames if f.name != "require"][-1]
        print(
            f"relay refused: {type(error).__name__} at {Path(at.filename).name}:{at.lineno} in {at.name}",
            file=sys.stderr,
            flush=True,
        )
        return
    finally:
        writer.close()


async def serve_source(config):
    return await asyncio.start_server(
        lambda r, w: respond(r, w, config, True),
        config["bind"],
        config["port"],
        ssl=tls(config, True),
        ssl_handshake_timeout=3,
        limit=512,
    )


async def serve_current(config):
    path = Path(config["current"])
    require(path.is_absolute() and not os.path.lexists(path))
    server = await asyncio.start_unix_server(
        lambda r, w: respond(r, w, config, False), str(path), limit=512
    )
    path.chmod(0o660)
    return server


def archive(path, proofs):
    with Path(path).open("x") as stream:
        json.dump(proofs, stream)
        stream.flush()
        os.fsync(stream.fileno())


async def main(mode, config):
    if mode in ("parent", "proofs"):
        result = await exchange(config, {"op": mode})
        if mode == "parent":
            origin = result["origin"]
            require(origin in ("account-only", "api-authorized"))
            require(
                result
                == {
                    "matched": True,
                    "origin": origin,
                    "executionGranted": False,
                    "humanPresenceProved": False,
                }
            )
            print(
                "ACCOUNT_ONLY_MATCH"
                if origin == "account-only"
                else "API_AUTHORIZED_MATCH"
            )
        else:
            require(set(result) == {"source", "parent"})
            await asyncio.to_thread(archive, config["proofs"], result)
        return
    start = {"source": serve_source, "current": serve_current}[mode]
    async with await start(config) as server:
        await server.serve_forever()


if __name__ == "__main__":
    os.umask(0o077)
    asyncio.run(main(sys.argv[1], json.loads(Path(sys.argv[2]).read_bytes())))
