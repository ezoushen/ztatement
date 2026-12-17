"""Build Linux bundles from tracked sources and locked, target-specific dependencies."""

import hashlib
import io
import subprocess
import zipfile
from pathlib import Path

common = [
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
        "ops/origin.mjs",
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


def bundle(role, revision, vendor, *, site=None):
    files = {}
    for name in common + specific[role]:
        files[name] = subprocess.check_output(["git", "show", revision + ":" + name])
        assert files[name] == Path(name).read_bytes()
    for path in ("ops/launch.py", "ops/ztatement-space.service"):
        files[path] = subprocess.check_output(["git", "show", revision + ":" + path])
        assert files[path] == Path(path).read_bytes()
    if site is not None:
        # Bind the operator-reviewed, public site profile into this release manifest.
        import json

        profile = json.loads(site)
        expected = json.loads(files["ops/site.json"])
        if profile.keys() != expected.keys() or not all(
            isinstance(v, str) and v for v in profile.values()
        ):
            raise ValueError("invalid site profile")
        files["ops/site.json"] = json.dumps(profile, sort_keys=True).encode()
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
