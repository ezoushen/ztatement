#!/bin/bash
# Reproduce the two installed Linux archives offline, without contacting a host.
set -euo pipefail
stage=$(mktemp -d /tmp/ztatement-rebuild.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
uv export --offline --locked --no-dev --no-emit-project --format requirements-txt \
    -o "$stage/lock.txt" >/dev/null
for role in source receiver; do
    if [[ $role == source ]]; then
        version=3.12
        lock=ops/source312.txt
        receipt=evidence/space-reply.log
    else
        version=3.13
        lock="$stage/lock.txt"
        receipt=evidence/space-deployment.log
    fi
    uv pip install --offline --only-binary :all: --no-compile-bytecode --link-mode copy \
        --python-platform x86_64-manylinux_2_28 --python-version "$version" \
        --target "$stage/$role" --require-hashes -r "$lock"
    .venv/bin/python -IB - "$role" "$stage/$role" "$receipt" <<'PY'
import io
import re
import sys
from base64 import urlsafe_b64encode
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path("ops").resolve()))
from package import bundle

role, vendor, record = sys.argv[1:]
vendor = Path(vendor)
# The two deployed bundles omit bin/ but retain its wheel RECORD rows. Recreate
# those script hashes from the original build path, without opening that path.
prefix = b"#!" + bytes(Path.home() / ".venv/bin/python3")
for script in (vendor / "bin").iterdir():
    first, sep, body = script.read_bytes().partition(b"\n")
    assert first.startswith(b"#!") and sep and body
    def row(line):
        data = line + sep + body
        value = urlsafe_b64encode(sha256(data).digest()).decode().rstrip("=")
        return f"bin/{script.name},sha256={value},{len(data)}\n"
    old = row(first)
    (index,) = [p for p in vendor.glob("*.dist-info/RECORD") if old in p.read_text()]
    index.write_text(index.read_text().replace(old, row(prefix)))

log = Path(record).read_text()
(release,) = re.findall(rf"^{role} ([a-f0-9]{{40}}) release verified ([a-f0-9]{{64}}) unit valid$", log, re.M)
revision, manifest = release
archive = bundle(role, revision, vendor)
digest = sha256(archive).hexdigest()
assert f"package {role} {len(archive)} {digest}" in log.splitlines()
with ZipFile(io.BytesIO(archive)) as z:
    assert sha256(z.read("MANIFEST")).hexdigest() == manifest
print("PASS", role, revision, "bundle", digest, "manifest", manifest)
PY
done
