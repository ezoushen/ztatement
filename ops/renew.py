"""Receiver-side coordinator for file-based Tailscale certificates on Linux."""

import base64
import http.client
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path[:0] = [
    str(Path(__file__).resolve().parents[1]),
    str(Path(__file__).resolve().parents[1] / "vendor"),
]
from ztatement.runtime.rotation import atomic, pin
from ztatement.statements import require

CONFIG = Path("/etc/ztatement-space")
OFFER = Path("/var/lib/ztatement-renew/offer")
STATE = Path("/var/lib/private/ztatement-space")
PENDING = CONFIG / "renew-pending"
WINDOW = 30 * 86400


def leaf(path):
    return ssl.PEM_cert_to_DER_cert(
        path.read_text().split("-----END CERTIFICATE-----")[0]
        + "-----END CERTIFICATE-----"
    )


def check(cert, key, host):
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    subprocess.run(
        [
            "openssl",
            "verify",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            host,
            "-untrusted",
            cert,
            cert,
        ],
        check=True,
        timeout=15,
    )


def probe(cfg, expected):
    host = cfg["mcp"]["hostname"]
    port = cfg["mcp"]["port"]
    authority = host if port == 443 else f"{host}:{port}"
    with (
        socket.create_connection((cfg["tls"]["bind"], port), timeout=5) as raw,
        ssl.create_default_context().wrap_socket(raw, server_hostname=host) as conn,
    ):
        require(conn.getpeercert(binary_form=True) == expected)
        conn.sendall(
            f"POST /mcp HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}".encode()
        )
        with http.client.HTTPResponse(conn) as response:
            response.begin()
            require(response.status == 401)


def announce(cfg, phase, old, new):
    value = ":".join(
        [phase, pin(old), base64.b64encode(new).decode(), secrets.token_hex(16)]
    ).encode()
    atomic(OFFER, value, 0o644)
    markers = [STATE / ("ack-" + s["peer"]) for s in cfg["store"]["sources"].values()]
    require(markers)
    for _ in range(90):
        if all(
            p.is_file() and not p.is_symlink() and p.read_bytes() == pin(value).encode()
            for p in markers
        ):
            print("Acknowledged by all sources:", phase, flush=True)
            return
        time.sleep(3)
    raise TimeoutError(phase)


def install(cfg, cert, key, version):
    atomic(cert, (PENDING / (version + ".crt")).read_bytes())
    atomic(key, (PENDING / (version + ".key")).read_bytes())
    subprocess.run(
        ["systemctl", "restart", "ztatement-space.service"], check=True, timeout=60
    )
    # The card authorizer loads the same pair at start. Restart it only if it runs, without waiting
    # for the job: its absence, failure or a slow stop must not stop the receiver's renewal.
    try:
        subprocess.run(
            [
                "systemctl",
                "try-restart",
                "--no-block",
                "ztatement-card-authorizer.service",
            ],
            check=False,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        pass
    subprocess.run(
        ["systemctl", "start", "ztatement-ingress.service"], check=True, timeout=60
    )
    expected = leaf(cert)
    for _ in range(20):
        try:
            probe(cfg, expected)
            subprocess.run(
                ["systemctl", "is-active", "--quiet", "ztatement-ingress.service"],
                check=True,
                timeout=5,
            )
            return
        except (OSError, subprocess.CalledProcessError):
            time.sleep(1)
    raise RuntimeError("receiver did not recover")


def finish():
    OFFER.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(dir=CONFIG) as tmp:
        PENDING.rename(Path(tmp) / "done")


def recover(cfg, cert, key):
    old, new = leaf(PENDING / "old.crt"), leaf(PENDING / "new.crt")
    if (PENDING / "committed").exists():
        # Some sources may already have retired the old pin. Only roll forward.
        require(leaf(cert) == new)
        probe(cfg, new)
        announce(cfg, "commit", old, new)
    else:
        if (PENDING / "switching").exists():
            install(cfg, cert, key, "old")
        announce(cfg, "cancel", old, new)
    finish()


def rotate(cfg, cert, key, folder):
    old, new = leaf(cert), leaf(folder / "new.crt")
    require(old != new)
    shutil.copyfile(cert, folder / "old.crt")
    shutil.copyfile(key, folder / "old.key")
    folder.rename(PENDING)
    try:
        announce(cfg, "prepare", old, new)
        atomic(PENDING / "switching", b"1")
        install(cfg, cert, key, "new")
        announce(cfg, "probe", old, new)
        atomic(PENDING / "committed", b"1")
    except Exception:
        recover(cfg, cert, key)
        raise
    announce(cfg, "commit", old, new)
    finish()


def main(mode):
    os.umask(0o077)
    cfg = json.loads((CONFIG / "binding.json").read_bytes())
    require(
        cfg["role"] == "receiver"
        and cfg["tls"]["rotation"] is True
        and cfg["tls"]["delivery"] == "https"
    )
    host = cfg["mcp"]["hostname"]
    require(Path(host).name == host and host.endswith(".ts.net"))
    cert, key = CONFIG / (host + ".crt"), CONFIG / (host + ".key")
    if PENDING.exists():
        recover(cfg, cert, key)
        return
    if mode == "recover":
        return
    check(cert, key, host)
    old = leaf(cert)
    probe(cfg, old)
    if mode == "rehearse":
        try:
            announce(cfg, "check", old, old)
        finally:
            OFFER.unlink(missing_ok=True)
        return
    require(mode == "renew")
    if (
        subprocess.run(
            ["openssl", "x509", "-in", cert, "-noout", "-checkend", str(WINDOW)],
            check=False,
        ).returncode
        == 0
    ):
        print("Current certificate outside renewal window")
        return
    with tempfile.TemporaryDirectory(dir=CONFIG) as tmp:
        folder = Path(tmp) / "stage"
        folder.mkdir()
        crt, k = folder / "new.crt", folder / "new.key"
        subprocess.run(
            [
                "tailscale",
                "cert",
                "--min-validity=744h",
                "--cert-file=" + str(crt),
                "--key-file=" + str(k),
                host,
            ],
            check=True,
            timeout=180,
        )
        check(crt, k, host)
        subprocess.run(
            ["openssl", "x509", "-in", crt, "-noout", "-checkend", str(WINDOW)],
            check=True,
        )
        rotate(cfg, cert, key, folder)


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception:
        import syslog

        syslog.syslog(
            syslog.LOG_ERR,
            "ztatement certificate renewal or recovery failed. Check the renewal journal and certificate expiry.",
        )
        raise
