#!/bin/sh
set -eu

cd "$(dirname "$0")"
if [ "$#" -eq 0 ]; then
    set -- demo
fi

case "$*" in
    demo)
        exec docker compose run --rm --build demo
        ;;
    receiver)
        export ZTATEMENT_CONFIG_DIR="${ZTATEMENT_CONFIG_DIR:-./.local/receiver}"
        if [ ! -f "$ZTATEMENT_CONFIG_DIR/binding.json" ]; then
            echo "Missing $ZTATEMENT_CONFIG_DIR/binding.json. See docs/docker.md." >&2
            exit 1
        fi
        exec docker compose up --build --wait --wait-timeout 45 receiver
        ;;
    *)
        echo "Usage: ./setup.sh [demo|receiver]" >&2
        exit 2
        ;;
esac
