"""In-process TLS check. No sockets, application traffic or peer enrollment."""

import ssl
from hashlib import sha256


def handshake(client, server, address):
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    j, p = ssl.MemoryBIO(), ssl.MemoryBIO()
    a = client.wrap_bio(i, o, server_hostname=address)
    b = server.wrap_bio(j, p, server_side=True)
    for _ in range(10):
        done = 0
        for side, outgoing, incoming in ((a, o, j), (b, p, i)):
            try:
                side.do_handshake()
                done += 1
            except ssl.SSLWantReadError:
                pass
            if outgoing.pending:
                incoming.write(outgoing.read())
        if done == 2:
            return a, b
    raise ValueError("TLS handshake stalled")


def check_local_tls(folder, address, pin):
    from ztatement.source.source_relay import tls

    cert = str(folder / "local.pem")
    if (
        sha256(ssl.PEM_cert_to_DER_cert((folder / "local.pem").read_text())).hexdigest()
        != pin
    ):
        raise ValueError("unexpected local certificate")
    cfg = {"cert": cert, "key": str(folder / "local.key"), "ca": cert}
    client, server = tls(cfg, False), tls(cfg, True)
    for side in handshake(client, server, address):
        if (
            side.version() != "TLSv1.3"
            or sha256(side.getpeercert(True)).hexdigest() != pin
        ):
            raise ValueError("unexpected TLS session")
    anonymous = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    anonymous.load_verify_locations(cafile=cert)
    try:
        handshake(anonymous, server, address)
    except ssl.SSLError as error:
        if error.reason == "PEER_DID_NOT_RETURN_A_CERTIFICATE":
            return
        raise
    raise ValueError("missing client certificate accepted")
