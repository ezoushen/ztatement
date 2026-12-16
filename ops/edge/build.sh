#!/bin/sh
# Run from ops/edge. Keep binaries outside the checkout.
set -eu
umask 077
out=${1:?output directory required}
mkdir -p "$out"
export CGO_ENABLED=0
tags=ts_omit_taildrop,ts_omit_ssh,ts_omit_webclient,ts_omit_serve,ts_omit_peerapiserver,ts_omit_relayserver,ts_omit_clientupdate,ts_omit_logtail,ts_omit_netlog
go mod verify
go test -mod=readonly -count=1 -tags="$tags" .
export GOOS=linux GOARCH=amd64
go test -mod=readonly -tags="$tags" -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -c -o "$out/wire.test" .
go build -mod=readonly -tags="$tags" -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$out/edge" .
