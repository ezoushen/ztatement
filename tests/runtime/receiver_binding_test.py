"""main's receiver accepts a deployed receiver binding of this shape as it is: named MCP on 443, shared HTTPS
delivery on the same port, rotation, one source with two single-source roles, and an unused top-level key.
It also accepts the planned card update of that binding. Synthetic addresses and names only."""

import datetime as dt
import ipaddress
import json
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from ops.launch import check_network
from ztatement.runtime.watcher_runtime import receiver_app

RECEIVER, ZLOOP_HOST, RAKAZO_HOST = "100.64.0.10", "100.64.0.11", "100.64.0.12"
NAME = "receiver.example.invalid"


def certificate(*, ip=None, dns=None):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, ip or dns)])
    san = x509.IPAddress(ipaddress.ip_address(ip)) if ip else x509.DNSName(dns)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(seconds=10))
        .not_valid_after(now + dt.timedelta(minutes=10))
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    return pem, cert.fingerprint(hashes.SHA256()).hex()


def deployed():
    local, _ = certificate(ip=RECEIVER)
    peer, pin = certificate(ip=RAKAZO_HOST)
    server, _ = certificate(dns=NAME)
    digest = lambda word: sha256(word.encode()).hexdigest()
    binding = {
        "approval": {"unused": True},
        "revision": "f" * 40,
        "role": "receiver",
        "store": {
            "audience": "urn:example:audience",
            "sources": {
                "rakazo-host": {
                    "public": "1" * 64,
                    "space": "space",
                    "subject": "owner",
                    "peer": pin,
                    "address": RAKAZO_HOST,
                }
            },
        },
        "tls": {
            "bind": RECEIVER,
            "delivery": "https",
            "direct": True,
            "port": 443,
            "rotation": True,
        },
        "mcp": {
            "allGroups": True,
            "allowTls12": True,
            "auth": {"rakazo": digest("rakazo"), "t3": digest("t3")},
            "hostname": NAME,
            "peers": {"rakazo": RAKAZO_HOST, "t3": ZLOOP_HOST},
            "port": 443,
            "singleSourceRoles": ["rakazo", "t3"],
            "sourceAccess": {"rakazo": ["rakazo-host"], "t3": ["rakazo-host"]},
            "toolAccess": {
                "rakazo": ["verify_observation"],
                "t3": ["verify_observation"],
            },
        },
    }
    files = {"local.pem": local, "peer.pem": peer, "server.pem": server}
    return binding, files, digest


def launched(binding, directory):
    """The fields launch.py adds before it serves, with stand-in paths."""
    cfg = json.loads(json.dumps(binding))
    cfg["store"]["directory"] = str(directory)
    cfg["tls"] |= {
        "cert": "/proc/self/fd/4",
        "key": "/proc/self/fd/5",
        "ca": "/proc/self/fd/6",
        "serverCert": "/proc/self/fd/7",
        "serverKey": "/proc/self/fd/8",
        "rotationDirectory": "/var/lib/ztatement-renew",
    }
    return cfg


def refused(cfg):
    try:
        receiver_app(cfg)
    except ValueError:
        return True
    return False


def main():
    binding, files, digest = deployed()
    with TemporaryDirectory() as tmp:
        check_network("receiver", binding, files)
        receiver_app(launched(binding, tmp))
        print("PASS main's receiver accepts the deployed binding shape as it is")
        card = json.loads(json.dumps(binding))
        mcp = card["mcp"]
        mcp["auth"]["zloop"] = digest("zloop")
        mcp["peers"]["zloop"] = ZLOOP_HOST
        mcp["sourceAccess"]["zloop"] = ["rakazo-host"]
        mcp["toolAccess"]["zloop"] = ["open", "decision"]
        mcp["toolAccess"]["rakazo"] = ["verify_observation", "card", "submit"]
        mcp["cardBackend"] = "/run/ztatement-card-mcp/authorizer.sock"
        check_network("receiver", card, files)
        receiver_app(launched(card, tmp))
        # Every role needs a source, even one without verify_observation.
        del mcp["sourceAccess"]["zloop"]
        assert refused(launched(card, tmp))
        mcp["sourceAccess"]["zloop"] = ["rakazo-host"]
        del mcp["cardBackend"]
        assert refused(launched(card, tmp))
        print(
            "PASS it also accepts the card update (zloop role with a source, card pair on the Rakazo role, "
            "cardBackend) and refuses it without the zloop source or the backend"
        )


if __name__ == "__main__":
    main()
