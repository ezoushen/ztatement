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
pin=b26b8a8695f3c0a72e3343d895efa334447a9929
lock=7af624a79975afe50ec4786625bcdae119b2fa855d40fa5469d857f7c1dd0394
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
    .venv/bin/python -IB tests/e2e/rehearsal.py --prisma "$R" --project-fixture
    exit
fi
node tests/rakazo/group_source_test.mjs
node tests/rakazo/group_origin_test.mjs
node tests/ops/site_decision_test.mjs
node tests/ops/owner_review_test.mjs
.venv/bin/python -IB tests/ops/site_console_test.py
(
    cd "$R"
    env -i PATH="$PATH" HOME="$work/home" NODE_ENV=test CI=1 NO_COLOR=1 \
        ./node_modules/.bin/vitest run \
        packages/adapters/src/secrets/vault/vault-values.test.ts \
        packages/adapters/src/secrets/key-provider-conformance.test.ts \
        packages/db/src/encryption/content-keys.test.ts
)
"$R/node_modules/.bin/tsx" tests/rakazo/vault_check.mjs "$R"
node tests/rakazo/provider_test.mjs
"$R/node_modules/.bin/tsx" tests/rakazo/probe_sidecar.mjs "$R"
.venv/bin/python -IB tests/rakazo/probe_stream.py "$R"
.venv/bin/python -IB tests/rakazo/probe_prisma.py "$R"
.venv/bin/python -IB tests/rakazo/probe_prisma.py "$R" --account
"$R/node_modules/.bin/tsx" tests/rakazo/plugin_test.mjs "$R/packages/adapters/src/integrations/plugin-connectors.ts"
RAKAZO_ADAPTER_PACKAGE="$R/packages/adapters/package.json" .venv/bin/python -IB tests/e2e/central_test.py
.venv/bin/python -IB tests/e2e/rehearsal.py --prisma "$R"
