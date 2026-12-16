"""Owner-only, single ceremony HTTPS endpoint. Never mounted under MCP."""

import json
import os
import re
import sys
import time
from pathlib import Path
from secrets import compare_digest, token_hex
from urllib.parse import urlsplit

import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route
from webauthn import (
    generate_registration_options,
    options_to_json,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
)

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.approval.owner_review import Review
from ztatement.mcp.central import signer_call
from ztatement.mcp.project_verify import project_pins
from ztatement.mcp.t3_verify import public_keys, statement_details
from ztatement.statements import check, digest, require


def store(path, data, first=False, shared=False):
    tmp = path.with_suffix(".new")
    with tmp.open("x") as stream:
        json.dump(data, stream)
        stream.flush()
        if shared:
            os.fchmod(stream.fileno(), 0o640)
        os.fsync(stream.fileno())
    if first:
        os.link(tmp, path)
        tmp.unlink()
    else:
        tmp.replace(path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def portal(action, ticket, origin, record, pins, owner, proofs, folder, signer):
    require(action in ("enroll", "approve", "revoke"))
    require(
        re.fullmatch(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]{1,5})?", origin)
    )
    rp = urlsplit(origin).hostname
    identity = {
        "origin": origin,
        "owner": owner.public_key().public_bytes_raw().hex(),
        "pins": pins,
    }
    require(identity["owner"] not in (pins["source"], pins["signer"]))
    enrolled = action != "enroll"
    require(record.exists() == enrolled)
    marker = folder / "requests" / (action + ".request")
    if enrolled:
        saved = json.loads(record.read_bytes())
        require(saved["identity"] == identity)
        request = json.loads(marker.read_bytes())
        sid = digest(proofs["source"]["body"])
        if action == "approve":
            require(request == {} and not (folder / "statement.json").exists())
        else:
            published = check(
                public_keys(pins)[0],
                "statement",
                json.loads((folder / "statement.json").read_bytes()),
            )
            require(request == {"sid": sid} and published["sid"] == sid)
    expiry = time.monotonic() + 300
    stage = "begin"
    review = None
    headers = {
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }

    async def page(request):
        nonce = token_hex(16)
        html = (
            Path(__file__).with_name("review.html").read_text().replace("NONCE", nonce)
        )
        policy = f"default-src 'none'; connect-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        return HTMLResponse(html, headers=headers | {"Content-Security-Policy": policy})

    async def handle(request):
        nonlocal stage, review, expiry
        try:
            require(
                request.url.scheme == "https"
                and request.headers.get("host") == urlsplit(origin).netloc
            )
            require(
                request.headers.get("origin") == origin
                and request.headers.get("content-type") == "application/json"
            )
            require(
                compare_digest(
                    request.headers.get("authorization", ""), "Bearer " + ticket
                )
            )
            require(0 < int(request.headers["content-length"]) <= 65536)
            data = await request.json()
            require(time.monotonic() < expiry and request.url.path == "/" + stage)
            stage = "closed"
            if request.url.path == "/begin":
                require(data == {})
                if enrolled:
                    review = Review(
                        pins,
                        owner,
                        origin,
                        bytes.fromhex(saved["id"]),
                        bytes.fromhex(saved["public"]),
                        saved["counter"],
                        action,
                        proofs["source"],
                        proofs["parent"],
                    )
                    options, display = review.options, review.display
                else:
                    review = generate_registration_options(
                        rp_id=rp,
                        rp_name="ztatement",
                        user_name=pins["subject"],
                        authenticator_selection=AuthenticatorSelectionCriteria(
                            user_verification=UserVerificationRequirement.REQUIRED
                        ),
                    )
                    options = json.loads(options_to_json(review))
                    display = identity | {"action": action}
                expiry = time.monotonic() + 60
                stage = "finish"
                return JSONResponse(
                    {"display": display, "options": options}, headers=headers
                )
            if not enrolled:
                result = verify_registration_response(
                    credential=data,
                    expected_challenge=review.challenge,
                    expected_rp_id=rp,
                    expected_origin=origin,
                    require_user_verification=True,
                )
                store(
                    record,
                    {
                        "id": result.credential_id.hex(),
                        "public": result.credential_public_key.hex(),
                        "counter": result.sign_count,
                        "identity": identity,
                    },
                    first=True,
                )
            else:
                receipt, counter = review.finish(data)
                require(json.loads(record.read_bytes()) == saved)
                store(record, saved | {"counter": counter})
                if action == "approve":
                    statement = await signer(
                        "sign",
                        {"proof": {"source": proofs["source"], "approval": receipt}},
                    )
                    signed, _, _ = statement_details(
                        pins, *public_keys(pins), statement, int(time.time())
                    )
                    require(signed["sid"] == sid)
                    store(folder / "statement.json", statement, first=True, shared=True)
                else:
                    require(
                        await signer("revoke", {"proof": receipt}) == {"revoked": True}
                    )
            request.app.state.done = True
            return JSONResponse({"completed": action}, headers=headers)
        except Exception:  # noqa: BLE001 - deny without echoing owner material
            return Response(status_code=403, headers=headers)

    return Starlette(
        routes=[
            Route("/", page),
            Route("/begin", handle, methods=["POST"]),
            Route("/finish", handle, methods=["POST"]),
        ]
    )


if __name__ == "__main__":
    import asyncio
    import fcntl

    os.umask(0o077)
    cfg = json.loads(Path(sys.argv[1]).read_bytes())
    action = sys.argv[2]
    record = Path(cfg["credential"])
    lock = record.with_suffix(".lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    key = Path(cfg["owner_key"])
    require(key.is_file() and not key.is_symlink() and not key.stat().st_mode & 0o077)
    owner = Ed25519PrivateKey.from_private_bytes(key.read_bytes())
    ticket = token_hex(32)

    async def signer(name, args):
        return await signer_call(cfg["socket"], name, args)

    app = portal(
        action,
        ticket,
        cfg["origin"],
        record,
        project_pins(Path(cfg["pins"])),
        owner,
        None if action == "enroll" else json.loads(Path(cfg["proofs"]).read_bytes()),
        Path(cfg["folder"]),
        signer,
    )
    with Path(cfg["private_link"]).open("x") as link:
        link.write(cfg["origin"] + "/#" + ticket)
    try:
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                host=cfg["bind"],
                port=urlsplit(cfg["origin"]).port or 443,
                ssl_certfile=cfg["cert"],
                ssl_keyfile=cfg["key"],
                proxy_headers=False,
                access_log=False,
                ws="none",
            )
        )

        async def serve():
            deadline = time.monotonic() + 365
            task = asyncio.create_task(server.serve())
            while (
                not task.done()
                and time.monotonic() < deadline
                and not getattr(app.state, "done", False)
            ):
                await asyncio.sleep(0.25)
            server.should_exit = True
            await task

        asyncio.run(serve())
    finally:
        Path(cfg["private_link"]).unlink(missing_ok=True)
