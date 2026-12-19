#!/bin/bash
# Run the isolated checks from the repository root. The pinned adapter suite is separate.
set -euo pipefail

other=$(find docs ! -type d ! -name '*.md' -print)
if [[ -n "$other" ]]; then
    printf 'Only Markdown belongs in docs/. Move these files before continuing.\n%s\n' "$other" >&2
    exit 1
fi

.venv/bin/python -IB tests/approval/candidate_test.py --attestor
for test in tests/runtime/*_test.py tests/ops/*_test.py tests/approval/*_test.py \
            tests/rakazo/probe_retention.py tests/e2e/*.py; do
    echo "$test"
    .venv/bin/python -IB "$test"
done
for test in tests/rakazo/group_*_test.mjs tests/rakazo/card_origin_test.mjs tests/rakazo/provider_test.mjs tests/rakazo/provider_card_test.mjs \
            tests/rakazo/canary_test.mjs tests/ops/*_test.mjs; do
    echo "$test"
    node "$test"
done
# The Rakazo-host supervisor, with its parity runs against the Python supervisors.
echo ops/supervisor
(cd ops/supervisor && go vet ./... && ZS_REQUIRE_PYTHON=1 go test -count=1 ./...)
