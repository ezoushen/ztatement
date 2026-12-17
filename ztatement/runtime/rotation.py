"""Opt-in leaf rollover carried only on successful, mutually authenticated uploads."""

import base64
import json
import os
import ssl
import tempfile
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ztatement.statements import require

OFFER = "Ztatement-Rotation"
ACK = "Ztatement-Ack"


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            tmp.replace(path)
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def pin(der):
    return sha256(der).hexdigest()


def load(config, context):
    path = Path(config["rotationState"])
    binding = [config["host"], config["port"], config["peer"]]
    if path.exists():
        state = json.loads(path.read_bytes())
        require(state["binding"] == binding)
        leaves = [base64.b64decode(v, validate=True) for v in state["leaves"]]
        require(1 <= len(leaves) <= 2)
        context.load_verify_locations(
            cadata="".join(ssl.DER_cert_to_PEM_cert(v) for v in leaves)
        )
    else:
        leaf = ssl.PEM_cert_to_DER_cert(Path(config["ca"]).read_text())
        require(pin(leaf) == config["peer"])
        leaves = [leaf]
        state = {"binding": binding, "leaves": [base64.b64encode(leaf).decode()]}
    return state, [pin(v) for v in leaves]


def receive(config, state, pins, connected, offer):
    # The currently pinned HTTPS session authorizes exactly one successor.
    if not offer or state.get("ack") == pin(offer.encode()):
        return
    phase, previous, candidate, nonce = offer.split(":")
    require(len(nonce) == 32)
    der = base64.b64decode(candidate, validate=True)
    new = pin(der)
    if phase == "commit" and pins == [connected] and connected == new:
        state["ack"] = pin(offer.encode())
        atomic(Path(config["rotationState"]), json.dumps(state).encode())
        return
    require(previous == pins[0] and (len(pins) == 1 or pins[1] == new))
    if phase == "check":
        require(pins == [connected] and connected == new)
    elif phase == "prepare":
        require(connected == previous and new != previous)
        cert = x509.load_der_x509_certificate(der)
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        require(config["host"] in names.value.get_values_for_type(x509.DNSName))
        old = x509.load_der_x509_certificate(base64.b64decode(state["leaves"][0]))

        require(cert.not_valid_before_utc <= datetime.now(UTC))
        require(cert.not_valid_after_utc > old.not_valid_after_utc)
        require(cert.public_bytes(serialization.Encoding.DER) == der)
        state["leaves"] = [state["leaves"][0], candidate]
    elif phase in ("probe", "commit"):
        require(pins == [previous, new] and connected == new)
        if phase == "commit":
            state["leaves"] = [candidate]
    else:
        require(phase == "cancel" and connected == previous)
        state["leaves"] = state["leaves"][:1]
    state["ack"] = pin(offer.encode())
    atomic(Path(config["rotationState"]), json.dumps(state).encode())


def reply(directory, source_pin, ack):
    path = Path(directory) / "offer"
    if not path.exists():
        return {}
    offer = path.read_bytes()
    require(0 < len(offer) < 8192)
    if ack == pin(offer):
        marker = Path(os.environ["STATE_DIRECTORY"]) / ("ack-" + source_pin)
        if not marker.exists() or marker.read_bytes() != ack.encode():
            atomic(marker, ack.encode())
    return {OFFER: offer.decode("ascii")}
