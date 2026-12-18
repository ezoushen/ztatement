#!/bin/bash
# Reproduce the current Linux archives offline, without contacting a host.
set -euo pipefail
stage=$(mktemp -d /tmp/ztatement-rebuild.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
uv export --offline --locked --no-dev --no-emit-project --format requirements-txt \
    -o "$stage/lock.txt" >/dev/null
for role in source receiver card-source card-authorizer; do
    if [[ $role == source || $role == card-source ]]; then
        version=3.12
        lock=ops/source312.txt
    else
        version=3.13
        lock="$stage/lock.txt"
    fi
    uv pip install --offline --only-binary :all: --no-compile-bytecode --link-mode copy \
        --python-platform x86_64-manylinux_2_28 --python-version "$version" \
        --target "$stage/$role" --require-hashes -r "$lock"
    .venv/bin/python -IB - "$role" "$stage/$role" <<'PY'
import io
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path("ops").resolve()))
from package import bundle

role, vendor = sys.argv[1:]
revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
archive = bundle(role, revision, Path(vendor))
assert archive == bundle(role, revision, Path(vendor))
with ZipFile(io.BytesIO(archive)) as z:
    for line in z.read("MANIFEST").decode().splitlines():
        digest, path = line.split("  ", 1)
        assert sha256(z.read(path)).hexdigest() == digest
print("PASS", role, revision, "bundle", sha256(archive).hexdigest())
PY
done
