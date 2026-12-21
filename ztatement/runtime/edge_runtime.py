"""Accept TLS from the dedicated local tsnet process on three fixed sockets."""

import os
import socket
import stat
import struct
from contextlib import ExitStack
from pathlib import Path

from ztatement.source.config import roles
from ztatement.statements import require


def from_node(sock):
    require(sock.family == socket.AF_UNIX)
    _, uid, _ = struct.unpack(
        "3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    require(uid == 0)


def bind_sockets(folder, stack):
    directory = Path(folder)
    info = directory.lstat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid() != 0
        and stat.S_IMODE(info.st_mode) == 0o711
    )
    listeners = {}
    for name in ("intake", roles.client, roles.publisher):
        path = directory / (name + ".sock")
        sock = stack.enter_context(socket.socket(socket.AF_UNIX))
        sock.bind(str(path))
        stack.callback(path.unlink, missing_ok=True)
        # Root runs the node with *no* DAC override capability. SO_PEERCRED
        # on every accepted stream is mandatory, even for the correct token.
        path.chmod(0o622)
        sock.listen(32)
        listeners[name] = sock
    return listeners


async def run(app, store, tls, peers, folder):
    import uvicorn
    from uvicorn.protocols.http.h11_impl import H11Protocol

    from ztatement.runtime.delivery import listener

    with ExitStack() as stack:
        sockets = bind_sockets(folder, stack)
        intake = sockets.pop("intake")
        paths = {sock.getsockname(): peers[role] for role, sock in sockets.items()}

        class NodeHTTP(H11Protocol):
            def connection_made(self, transport):
                super().connection_made(transport)
                try:
                    sock = transport.get_extra_info("socket")
                    from_node(sock)
                    # The node authenticated both the WireGuard peer ID and
                    # IP before choosing a socket. Ignore all proxy headers.
                    self.client = (paths[sock.getsockname()], 0)
                except Exception:  # noqa: BLE001 - reject unknown local senders
                    self.client = None
                    transport.abort()

        server = uvicorn.Server(
            uvicorn.Config(
                app,
                http=NodeHTTP,
                ssl_certfile=tls["cert"],
                ssl_keyfile=tls["key"],
                proxy_headers=False,
                access_log=False,
                ws="none",
                log_level="warning",
            )
        )
        async with await listener(store, tls, intake=intake):
            await server.serve(sockets=list(sockets.values()))
        require(server.started)
