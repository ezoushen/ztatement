#!/bin/bash
# Run from the ztatement root on macOS with an existing pnpm cache and local PostgreSQL image.
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 || ( $# -eq 2 && "$2" != --project-fixture ) ]]; then
    echo "Usage: bash ops/pinned_check.sh /path/to/rakazo [--project-fixture]" >&2
    exit 2
fi
test -x .venv/bin/python
test "$(node --version)" = v24.24.0
test "$(pnpm --version)" = 12.18.0
pin=4288e398707f98bfbcfbc80370cf66c2c575569a
lock=49224754e3a001c6dfdbf9a51239c62980f2a5c9406b405da8e14d7607e4c361
work=$(mktemp -d /tmp/ztatement-check.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
R="$work/rakazo"
mkdir -m 700 "$R" "$work/home"
echo "ztatement $(git rev-parse HEAD)"
echo "Rakazo $pin, Node $(node --version), pnpm $(pnpm --version)"
objects=$(git -C "$1" rev-parse --path-format=absolute --git-path objects)
git init -q --bare --template= "$work/reader"
export GIT_DIR="$work/reader" GIT_ALTERNATE_OBJECT_DIRECTORIES="$objects"
git archive "$pin" package.json pnpm-lock.yaml pnpm-workspace.yaml .pnpmfile.cjs \
    tsconfig.base.json patches 'apps/*/package.json' 'infra/*/package.json' \
    'packages/*/package.json' 'packages/*/src/*' 'packages/*/tsconfig.json' \
    packages/db/prisma apps/api/src | tar -xf - -C "$R"
(
    cd "$R"
    echo "$lock  pnpm-lock.yaml" | shasum -a 256 --check
    env -i PATH="$PATH" HOME="$work/home" CI=1 pnpm install --offline \
        --cache-dir="$HOME/Library/Caches/pnpm" --store-dir="$HOME/Library/pnpm/store" \
        --ignore-scripts --frozen-lockfile --filter=. --filter="@rakazo/api..." \
        --filter="@rakazo/adapters..." --filter="@rakazo/testkit..." \
        --cpu=current --os=current --reporter=append-only
    cd packages/db
    env -i PATH="$PATH" HOME="$work/home" PRISMA_HIDE_UPDATE_MESSAGE=1 CHECKPOINT_DISABLE=1 \
        ./node_modules/.bin/prisma generate --schema prisma/schema.prisma
)
if [[ $# -eq 2 ]]; then
    .venv/bin/python -IB rehearsal.py --prisma "$R" --project-fixture
    exit
fi
node group_source_test.mjs
node group_origin_test.mjs
node ops/site_decision_test.mjs
node provider_test.mjs
"$R/node_modules/.bin/tsx" probe_sidecar.mjs "$R"
.venv/bin/python -IB probe_stream.py "$R"
.venv/bin/python -IB probe_prisma.py "$R"
.venv/bin/python -IB probe_prisma.py "$R" --account
"$R/node_modules/.bin/tsx" plugin_test.mjs "$R/packages/adapters/src/integrations/plugin-connectors.ts"
RAKAZO_ADAPTER_PACKAGE="$R/packages/adapters/package.json" .venv/bin/python -IB central_test.py
.venv/bin/python -IB rehearsal.py --prisma "$R"
