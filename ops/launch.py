"""Root-owned releases run only with operator-installed trust and credentials."""

import asyncio
import fcntl
import json
import os
import stat
import sys
from ipaddress import ip_address, ip_network
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root), str(root / "vendor")]
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ztatement.runtime.watcher_runtime import serve
from ztatement.statements import require

NODE = Path("/etc/ztatement-edge/node.json")


def inputs(role):
    expected = {"binding.json", "local.pem", "local.key", "peer.pem"}
    if role == "source":
        expected.add("observer.key")
    names = os.environ.pop("LISTEN_FDNAMES").split(":")
    if role == "receiver" and "server.pem" in names:
        expected.update(("server.pem", "server.key"))
    require(os.environ.pop("LISTEN_PID") == str(os.getpid()))
    require(int(os.environ.pop("LISTEN_FDS")) == len(names) == len(expected))
    require(set(names) == expected)
    files = {}
    for fd, name in enumerate(names, 3):
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0)
            modes = (0o600, 0o644) if name == "server.pem" else (0o600,)
            require(stat.S_IMODE(st.st_mode) in modes and st.st_nlink == 1)
            require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
            require(0 < st.st_size <= 65536)
            files[name] = f.read(st.st_size)
            require(len(files[name]) == st.st_size)
    return files


def tls_file(data):
    # TLS libraries reopen paths after systemd has dropped root privileges.
    fd = os.memfd_create("ztatement", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    os.fchmod(fd, 0o400)
    require(os.write(fd, data) == len(data))
    fcntl.fcntl(
        fd,
        fcntl.F_ADD_SEALS,
        fcntl.F_SEAL_SHRINK
        | fcntl.F_SEAL_GROW
        | fcntl.F_SEAL_WRITE
        | fcntl.F_SEAL_SEAL,
    )
    return f"/proc/self/fd/{fd}"


def check_network(role, cfg, files):
    def address(name):
        (cert,) = x509.load_pem_x509_certificates(files[name])
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        (addr,) = names.value.get_values_for_type(x509.IPAddress)
        return cert, addr

    tls = cfg["tls"]
    _, local = address("local.pem")
    if "sources" in cfg.get("store", {}):
        require(role == "receiver" and tls["bind"] == str(local))
        require(tls.get("direct") is True and "edge" not in tls)
        # Each pinned leaf authenticates exactly one collector on the shared listener.
        sources = cfg["store"]["sources"]
        certs = x509.load_pem_x509_certificates(files["peer.pem"])
        require(len(certs) == len(sources) > 0)
        require(len({cert.subject for cert in certs}) == len(certs))
        pins = {}
        for cert in certs:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            (remote,) = san.value.get_values_for_type(x509.IPAddress)
            pins[cert.fingerprint(hashes.SHA256()).hex()] = str(remote)
        require(len(pins) == len(sources))
        require(pins == {s["peer"]: s["address"] for s in sources.values()})
        require(
            0 < tls["port"] <= 65535
            and 0 < cfg["mcp"]["port"] <= 65535
            and (tls["port"] == cfg["mcp"]["port"]) == (tls.get("delivery") == "https")
        )
        return
    if role == "source" and tls.get("delivery") == "https":
        require(tls.get("direct") is True and "edge" not in tls)
        require(0 < tls["port"] <= 65535)
        (server,) = x509.load_pem_x509_certificates(files["peer.pem"])
        san = server.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        require(tls["host"] in san.value.get_values_for_type(x509.DNSName))
        require(server.fingerprint(hashes.SHA256()).hex() == tls["peer"])
        require(cfg["feed"]["socket"] == "/run/ztatement/space-provider.sock")
        require(type(cfg["feed"]["uid"]) is int and cfg["feed"]["uid"] > 0)
        return
    peer, remote = address("peer.pem")
    require(peer.fingerprint(hashes.SHA256()).hex() == tls["peer"])
    if role == "receiver":
        mcp = cfg["mcp"]
        require(tls["bind"] == str(local) and mcp["peers"]["rakazo"] == str(remote))
    else:
        require(tls["host"] == str(remote))
    if local.is_loopback and remote.is_loopback:
        require("edge" not in tls)
        return
    network = ip_network("100.64.0.0/10")
    require(local != remote and local in network and remote in network)
    node = None
    if "edge" in tls:
        require("direct" not in tls)
        node = ip_address(tls["edge"])
        require(node in network and node not in (local, remote))
    else:
        require(tls.get("direct") is True)
    require(tls["port"] == 8445)
    if role == "receiver":
        require(mcp["port"] == 8443)
        t3 = ip_address(mcp["peers"]["t3"])
        require(t3 in network and t3 not in (local, remote, node))
        if node is None:
            return
        route = json.loads(NODE.read_bytes())["Bind"]
        require(
            route["Self"]["IP"] == tls["edge"]
            and route["Rakazo"]["IP"] == str(remote)
            and route["T3"]["IP"] == mcp["peers"]["t3"]
        )
    else:
        require(cfg["feed"]["socket"] == "/run/ztatement/space-provider.sock")
        require(type(cfg["feed"]["uid"]) is int and cfg["feed"]["uid"] > 0)


def launch():
    os.umask(0o077)
    require(os.geteuid() != 0)
    role = (root / "ROLE").read_text().strip()
    require(role in ("source", "receiver"))
    files = inputs(role)
    cfg = json.loads(files["binding.json"])
    require("signingKey" not in cfg)
    require(
        cfg["revision"] == (root / "REVISION").read_text().strip()
        and cfg["role"] == role
    )
    if "sources" not in cfg["store"]:
        profile = json.loads((root / "ops" / "site.json").read_bytes())
        require(cfg["store"]["audience"] == profile["audience"])
        require(cfg["store"]["space"] == profile["space"])
        require(cfg["store"]["subject"] != cfg["store"]["collector"])
    check_network(role, cfg, files)
    endpoint = cfg["mcp"] if role == "receiver" else {}
    web = "hostname" in endpoint or "botDigest" in endpoint
    require(web == ("server.pem" in files))
    if web:
        prefix = "server" if "hostname" in endpoint else "bot"
        cfg["tls"][prefix + "Cert"] = tls_file(files["server.pem"])
        cfg["tls"][prefix + "Key"] = tls_file(files["server.key"])
    cfg["store"]["directory"] = os.environ["STATE_DIRECTORY"]
    cfg["tls"].update(
        cert=tls_file(files["local.pem"]),
        key=tls_file(files["local.key"]),
        ca=tls_file(files["peer.pem"]),
    )
    if cfg["tls"].get("rotation") is True:
        require(cfg["tls"]["delivery"] == "https")
        if role == "source":
            cfg["tls"]["rotationState"] = str(
                Path(os.environ["STATE_DIRECTORY"]) / "receiver-pins.json"
            )
        else:
            cfg["tls"]["rotationDirectory"] = "/var/lib/ztatement-renew"
    signer = None
    if role == "source":
        cfg["store"]["digestFeed"] = True
        signer = Ed25519PrivateKey.from_private_bytes(files["observer.key"])
    asyncio.run(serve(cfg, signer))


if __name__ == "__main__":
    try:
        launch()
    except Exception:  # noqa: BLE001 - no credential details in logs
        sys.exit("Service start refused")
