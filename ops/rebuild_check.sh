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
    uv pip install --offline --only-binary :all: --no-compile-bytecode \
        --python-platform x86_64-manylinux_2_28 --python-version "$version" \
        --target "$stage/$role" --require-hashes -r "$lock"
    .venv/bin/python -IB - "$role" "$stage/$role" "$receipt" <<'PY'
import io
import re
import sys
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path("ops").resolve()))
from package import bundle

role, vendor, record = sys.argv[1:]
log = Path(record).read_text()
(release,) = re.findall(rf"^{role} ([a-f0-9]{{40}}) release verified ([a-f0-9]{{64}}) unit valid$", log, re.M)
revision, manifest = release
archive = bundle(role, revision, Path(vendor))
digest = sha256(archive).hexdigest()
assert f"package {role} {len(archive)} {digest}" in log.splitlines()
with ZipFile(io.BytesIO(archive)) as z:
    assert sha256(z.read("MANIFEST")).hexdigest() == manifest
print("PASS", role, revision, "bundle", digest, "manifest", manifest)
PY
done
