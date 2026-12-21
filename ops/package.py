"""Build Linux bundles from tracked sources and locked, target-specific dependencies."""

import hashlib
import io
import subprocess
import zipfile
from pathlib import Path

adapter = [
    "ztatement/source/config.py",
    "ztatement/source/ports.py",
    "ztatement/adapters/__init__.py",
    "ztatement/adapters/rakazo/__init__.py",
    "ztatement/adapters/rakazo/defaults.py",
]
common = [
    *adapter,
    "ztatement/adapters/rakazo/feed.py",
    "ztatement/__init__.py",
    "ztatement/runtime/__init__.py",
    "ztatement/source/__init__.py",
    "ztatement/runtime/observations.py",
    "ztatement/statements.py",
    "ztatement/source/source_relay.py",
    "ztatement/runtime/space_watcher.py",
    "ztatement/runtime/delivery.py",
    "ztatement/runtime/rotation.py",
    "ztatement/runtime/watcher_runtime.py",
    "ops/site.json",
]
specific = {
    "source": [
        "adapters/rakazo/group_origin.mjs",
        "adapters/rakazo/group_port.mjs",
        "adapters/rakazo/group_source.mjs",
        "adapters/rakazo/reference_check.mjs",
        "adapters/rakazo/canary.mjs",
        "ops/origin.mjs",
        "ops/canary.mjs",
        "ops/site_console.py",
        "ops/standing_origin.py",
        "ops/account_match.sql",
        "ops/site_issue.mjs",
        "ops/source312.txt",
    ],
    "receiver": [
        "ztatement/approval/__init__.py",
        "ztatement/mcp/__init__.py",
        "ztatement/runtime/edge_runtime.py",
        "ztatement/runtime/messages.py",
        "ops/direct_ingress.py",
        "ops/receiver_guard.py",
        "ops/renew.py",
        "ops/ztatement-renew.service",
        "ops/ztatement-renew.timer",
        "ztatement/mcp/central.py",
        "ztatement/mcp/t3_verify.py",
        "ztatement/mcp/project_verify.py",
        "ztatement/approval/acceptance.py",
        "pyproject.toml",
        "uv.lock",
    ],
}
# Card authorization: the source on the Rakazo host, and the authorizer with its signer and status
# relay on the authorizer host. Each unit template is shipped at the bundle root.
card = {
    "card-source": [
        *adapter,
        "ztatement/__init__.py",
        "ztatement/source/__init__.py",
        "ztatement/statements.py",
        "ztatement/source/source_relay.py",
        "ztatement/source/source_reader.py",
        "ztatement/adapters/rakazo/committed_source.py",
        "ztatement/adapters/rakazo/source_adapter.py",
        "adapters/rakazo/rakazo_provider.mjs",
        "adapters/rakazo/card_origin.mjs",
        "adapters/rakazo/group_origin.mjs",
        "adapters/rakazo/group_port.mjs",
        "adapters/rakazo/group_source.mjs",
        "ops/card_launch.py",
        "ops/card_origin.mjs",
        "ops/card_supervisor.py",
        "ops/site.json",
        "ops/source312.txt",
    ],
    "card-authorizer": [
        *adapter,
        "ztatement/__init__.py",
        "ztatement/authorizer/__init__.py",
        "ztatement/mcp/__init__.py",
        "ztatement/approval/__init__.py",
        "ztatement/source/__init__.py",
        "ztatement/statements.py",
        "ztatement/adapters/rakazo/cards.py",
        "ztatement/authorizer/server.py",
        "ztatement/authorizer/service.py",
        "ztatement/mcp/central.py",
        "ztatement/mcp/t3_verify.py",
        "ztatement/mcp/project_verify.py",
        "ztatement/mcp/signer_mcp.py",
        "ztatement/approval/acceptance.py",
        "ztatement/approval/ct_signer.py",
        "ztatement/source/source_relay.py",
        "ztatement/adapters/rakazo/source_adapter.py",
        "ops/card_launch.py",
        "ops/card_guard.py",
        "pyproject.toml",
        "uv.lock",
    ],
}
card_units = {
    "card-source": [
        "ops/ztatement-card-origin.service",
        "ops/ztatement-card-source.service",
    ],
    "card-authorizer": [
        "ops/ztatement-card-authorizer.service",
        "ops/ztatement-card-authorizer.socket",
        "ops/ztatement-card-front.conf",
        "ops/ztatement-card-signer.socket",
        "ops/ztatement-card-signer@.service",
        "ops/ztatement-card-current.service",
    ],
}


def tracked(revision, names):
    files = {}
    for name in names:
        files[name] = subprocess.check_output(["git", "show", revision + ":" + name])
        assert files[name] == Path(name).read_bytes()
    return files


def bind_site(files, site):
    """Bind the operator-reviewed, public site profile into this release manifest."""
    import json

    profile = json.loads(site)
    expected = json.loads(files["ops/site.json"])
    if profile.keys() != expected.keys() or not all(
        isinstance(v, str) and v for v in profile.values()
    ):
        raise ValueError("invalid site profile")
    files["ops/site.json"] = json.dumps(profile, sort_keys=True).encode()


def card_bundle(role, revision, vendor, site):
    files = tracked(revision, card[role] + card_units[role])
    if site is not None:
        bind_site(files, site)
    for name in card_units[role]:
        unit = files.pop(name).decode().replace("@REVISION@", revision)
        files[Path(name).name] = unit.encode()
    return finish(files, role, revision, vendor)


def bundle(role, revision, vendor, *, site=None):
    if role in card:
        # Only the source, which runs the card provider, carries a site profile.
        assert site is None or role == "card-source"
        return card_bundle(role, revision, vendor, site)
    files = tracked(
        revision,
        common + specific[role] + ["ops/launch.py", "ops/ztatement-space.service"],
    )
    if site is not None:
        bind_site(files, site)
    directive = (
        "OpenFile=/etc/ztatement-space/observer.key:observer.key:read-only"
        if role == "source"
        else "RuntimeDirectory=ztatement-receiver\nRuntimeDirectoryMode=0711"
    )
    unit = (
        files.pop("ops/ztatement-space.service")
        .decode()
        .replace("@REVISION@", revision)
        .replace("@SOURCE@", directive)
    )
    files["ztatement-space.service"] = unit.encode()
    return finish(files, role, revision, vendor)


def finish(files, role, revision, vendor):
    files["REVISION"] = (revision + "\n").encode()
    files["ROLE"] = (role + "\n").encode()
    for path in sorted(vendor.rglob("*")):
        rel = path.relative_to(vendor)
        if (
            path.is_file()
            and rel.parts[0] != "bin"
            and not rel.parts[0].startswith(".")
            and "__pycache__" not in rel.parts
        ):
            assert not path.is_symlink()
            files["vendor/" + str(rel)] = path.read_bytes()
    files["MANIFEST"] = "".join(
        f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k, v in sorted(files.items())
    ).encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(files.items()):
            z.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()
