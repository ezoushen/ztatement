"""Check two service certificates against independently known pins and host IPs.

No network access, private keys, role binding or trust store writes.
"""

import argparse
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address, ip_network
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def check_pair(source, receiver, observer, observer_pin, now):
    if len(observer) != 32 or sha256(observer).hexdigest() != observer_pin:
        raise ValueError("observer pin mismatch")
    keys = set()
    hosts = set()
    for role, (pem, pin, host) in (("source", source), ("receiver", receiver)):
        cert = x509.load_pem_x509_certificate(pem)
        key = cert.public_key()
        addr = ip_address(host)
        name = x509.Name(
            [x509.NameAttribute(x509.NameOID.COMMON_NAME, "ztatement-space-" + role)]
        )
        if not (
            cert.fingerprint(hashes.SHA256()).hex() == pin
            and cert.public_bytes(serialization.Encoding.PEM) == pem
            and cert.subject == cert.issuer == name
            and cert.not_valid_before_utc <= now < cert.not_valid_after_utc
            and isinstance(key, ec.EllipticCurvePublicKey)
            and isinstance(key.curve, ec.SECP256R1)
            and addr in ip_network("100.64.0.0/10")
            and len(cert.extensions) == 2
            and x509.BasicConstraints(ca=False, path_length=None)
            in [ext.value for ext in cert.extensions if ext.critical]
            and x509.SubjectAlternativeName([x509.IPAddress(addr)])
            in [ext.value for ext in cert.extensions if not ext.critical]
        ):
            raise ValueError(role + " certificate mismatch")
        try:
            cert.verify_directly_issued_by(cert)
        except InvalidSignature:
            raise ValueError(role + " invalid self-signature") from None
        hosts.add(addr)
        keys.add(
            key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    if len(hosts) != 2 or len(keys) != 2:
        raise ValueError("duplicate TLS identity or host")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "receiver"):
        parser.add_argument(
            "--" + name, nargs=3, required=True, metavar=("PEM", "SHA256", "IP")
        )
    parser.add_argument(
        "--observer", nargs=2, required=True, metavar=("PUBLIC", "SHA256")
    )
    args = parser.parse_args()
    check_pair(
        (Path(args.source[0]).read_bytes(), *args.source[1:]),
        (Path(args.receiver[0]).read_bytes(), *args.receiver[1:]),
        Path(args.observer[0]).read_bytes(),
        args.observer[1],
        datetime.now(UTC),
    )
    print("PASS service certificate pair and Watcher public key")
