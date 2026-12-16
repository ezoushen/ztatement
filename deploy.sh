#!/bin/sh
set -eu
cd "$(dirname "$0")"

if [ "$#" -ne 1 ] || { [ "$1" != receiver ] && [ "$1" != source ]; }; then
    echo "Usage: ./deploy.sh receiver|source" >&2
    exit 2
fi

if [ "$1" = receiver ]; then
    config=${ZTATEMENT_CONFIG_DIR:-.local/receiver}
else
    config=${ZTATEMENT_SOURCE_DIR:-.local/source}
fi
if [ ! -f "$config/binding.json" ]; then
    echo "Missing $config/binding.json. See docs/$1.md." >&2
    exit 1
fi
exec docker compose up --no-build --pull never --no-deps --force-recreate --wait --wait-timeout 45 "$1"
