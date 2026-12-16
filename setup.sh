#!/bin/sh
set -eu
cd "$(dirname "$0")"

case "${1-}" in
    demo|receiver|source) [ "$#" -eq 1 ] && exec docker compose build "$1" ;;
esac
echo "Usage: ./setup.sh demo|receiver|source" >&2
exit 2
