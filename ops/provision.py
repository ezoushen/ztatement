"""Create dormant host identities. Never import a peer or create an account binding."""

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path


def prepare(folder, role, addr):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    assert role in ("source", "receiver")
    assert ipaddress.ip_address(addr) in ipaddress.ip_network("100.64.0.0/10")

    def create(name, data):
        with (folder / name).open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    name = x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, "ztatement-space-" + role)]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(addr))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    create(
        "local.key",
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
    )
    create("local.pem", cert.public_bytes(pem))
    result = {
        "role": role,
        "tlsDerSha256": cert.fingerprint(hashes.SHA256()).hex(),
        "expires": cert.not_valid_after_utc.isoformat(),
    }
    if role == "source":
        service = Ed25519PrivateKey.generate()
        public = service.public_key().public_bytes_raw()
        create("observer.key", service.private_bytes_raw())
        create("observer.pub", public)
        result["observerRawSha256"] = hashlib.sha256(public).hexdigest()
    create("enrollment.json", (json.dumps(result, indent=2) + "\n").encode())
    return result


GUARD_NAMES = "receiver-guard.json"


def vacant(config, kept):
    """config is free for a new install: absent, or, when the receiver guard's names file was read
    (kept: its bytes), a plain directory that holds only that file, unchanged."""
    if kept is None:
        return not os.path.lexists(config)
    names_file = config / GUARD_NAMES
    return (
        not config.is_symlink()
        and config.is_dir()
        and os.listdir(config) == [GUARD_NAMES]
        and not names_file.is_symlink()
        and names_file.is_file()
        and names_file.read_bytes() == kept
    )


def place(enrolled, config, kept):
    """Move the enrolled directory to config, carrying over the guard's names file.

    Anything else already at config is an existing deployment and is refused."""
    if not vacant(config, kept):
        raise FileExistsError(config)
    if kept is None:
        enrolled.rename(config)
        return
    with (enrolled / GUARD_NAMES).open("xb") as f:
        os.fchmod(f.fileno(), 0o644)
        f.write(kept)
        f.flush()
        os.fsync(f.fileno())
    previous = enrolled.with_name(enrolled.name + ".previous")
    config.rename(previous)
    try:
        enrolled.rename(config)
    except BaseException:
        previous.rename(config)
        raise
    (previous / GUARD_NAMES).unlink()
    previous.rmdir()


def guard_names(command, path):
    """Check that the receiver guard's unit is active and return its names file's bytes (None without
    one). The file is read once: the unit checked and the bytes kept come from the same read, so a file
    changed afterwards fails vacant() instead of being carried over."""
    try:
        from receiver_guard import read
    except ImportError:  # imported as ops.<module>
        from ops.receiver_guard import read

    guard, kept = read(path)
    command("systemctl", "is-active", "--quiet", guard["unit"])
    return kept


def install(role, revision, manifest):
    assert sys.flags.optimize == 0 and os.geteuid() == 0
    assert re.fullmatch("[a-f0-9]{40}", revision) and role in ("source", "receiver")

    def command(*args):
        return subprocess.check_output(
            args, text=True, timeout=15, stderr=subprocess.DEVNULL
        ).strip()

    folder = Path("/opt/ztatement/space-v1") / revision
    assert folder.resolve() == folder and folder.stat().st_uid == 0
    os.chdir(folder)
    assert (folder / "ROLE").read_text().strip() == role
    assert hashlib.sha256(Path("MANIFEST").read_bytes()).hexdigest() == manifest
    command("sha256sum", "--quiet", "--check", "MANIFEST")
    command("systemd-analyze", "verify", str(folder / "ztatement-space.service"))
    state = json.loads(command("tailscale", "status", "--json", "--peers=false"))
    assert state["BackendState"] == "Running"
    profile = json.loads((folder / "ops/site.json").read_bytes())
    assert state["Self"]["DNSName"].split(".")[0] == profile[role + "Host"]
    addr = command("tailscale", "ip", "-4")
    unit = Path("/etc/systemd/system/ztatement-space.service")
    config = Path("/etc/ztatement-space")
    kept = None
    if role == "receiver":
        try:
            from receiver_guard import PATH
        except ImportError:  # imported as ops.<module>
            from ops.receiver_guard import PATH

        assert PATH == config / GUARD_NAMES
        kept = guard_names(command, PATH)
    sys.path.insert(0, str(folder / "vendor"))
    for path in (
        unit,
        Path("/var/lib/ztatement-space"),
        Path("/var/lib/private/ztatement-space"),
    ):
        assert not os.path.lexists(path) and path.parent.resolve() == path.parent
    assert vacant(config, kept) and config.parent.resolve() == config.parent
    assert (
        command("systemctl", "show", "-p", "LoadState", "--value", unit.name)
        == "not-found"
    )
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/etc", prefix=".ztatement-") as tmp:
        enrolled = Path(tmp) / "candidate"
        enrolled.mkdir(mode=0o700)
        info = prepare(enrolled, role, addr)
        with unit.open("xb") as dest:
            dest.write(Path(unit.name).read_bytes())
            dest.flush()
            os.fsync(dest.fileno())
            os.fchmod(dest.fileno(), 0o644)
        try:
            place(enrolled, config, kept)
        except BaseException:
            if unit.read_bytes() == Path(unit.name).read_bytes():
                unit.unlink()
            raise
    print(json.dumps(info, sort_keys=True), flush=True)
    assert unit.read_bytes() == Path(unit.name).read_bytes()
    assert not (config / "binding.json").exists() and not (config / "peer.pem").exists()
    assert (
        subprocess.run(
            ["systemctl", "is-enabled", unit.name],
            text=True,
            check=False,
            capture_output=True,
        ).stdout.strip()
        == "disabled"
    )
    assert (
        command("systemctl", "show", "-p", "ActiveState", "--value", unit.name)
        == "inactive"
    )
    print(
        "PASS", role, revision, "unit installed disabled inactive, no binding or peer"
    )
