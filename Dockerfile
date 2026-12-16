FROM ghcr.io/astral-sh/uv:0.11.21 AS uv
FROM python:3.13-slim-trixie AS dependencies
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project --no-cache

FROM python:3.13-slim-trixie AS runtime
WORKDIR /app
COPY --from=dependencies /app/.venv .venv
COPY LICENSE ./
COPY --chmod=u=rwX,go=rX ztatement/ ztatement/
RUN install -d -m 0700 -o 10001 -g 10001 /data
USER 10001:10001
ENTRYPOINT ["/app/.venv/bin/python", "-IB"]

FROM runtime AS demo
COPY --chmod=u=rwX,go=rX tests/ tests/
CMD ["tests/runtime/direct_https_test.py"]

FROM runtime AS source
CMD ["ztatement/runtime/watcher_runtime.py", "/config/binding.json", "source"]

FROM runtime AS receiver
CMD ["ztatement/runtime/watcher_runtime.py", "/config/binding.json", "receiver"]
