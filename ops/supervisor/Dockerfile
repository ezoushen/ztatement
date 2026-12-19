# syntax=docker/dockerfile:1
# The two images of the Rakazo-host services (docs/supervisor.md), built from this directory:
#   docker build --target supervisor -t ztatement-supervisor:REVISION ops/supervisor
#   docker build --target runner -t ztatement-runner:REVISION ops/supervisor
# Base images are pinned by digest. Name both tags in .env and record their image IDs; Compose never pulls.

FROM golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o /out/ztatement-supervisor .

# The two origin supervisors: the docker CLI and the supervisor.
FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS supervisor
COPY --from=build /out/ztatement-supervisor /usr/local/bin/ztatement-supervisor
ENTRYPOINT ["/usr/local/bin/ztatement-supervisor"]

# The two Python sources: the interpreter the releases vendor their wheels for (CPython 3.12, glibc)
# and the launcher that stands in for the systemd unit.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS runner
COPY --from=build /out/ztatement-supervisor /usr/local/bin/ztatement-supervisor
ENTRYPOINT ["/usr/local/bin/ztatement-supervisor", "launch"]
