"""Disposable local forge. No remotes, hosting credentials, user Git config or hooks."""

import http.client
import os
import subprocess
import threading
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer


def sha(raw):
    return sha256(raw).hexdigest()


class Lab:
    def __init__(self, root, failed):
        self.root = root
        self.repo = root / "git"
        self.repo.mkdir()
        self.live = root / "deployed"
        self.live.mkdir()
        self.file = self.live / "index.txt"
        self.failed = failed
        self.actions = []
        self.approved = None
        self.ci = True
        self.git("init", "-q", "-b", "main")
        self.old = b"v1:healthy\n"
        self.new = b"v2:unhealthy\n" if failed else b"v2:healthy\n"
        self.file.write_bytes(self.old)
        self.commit(self.old)
        self.base = self.rev("main")
        self.git("checkout", "-qb", "change")
        self.commit(self.new)
        self.head = self.rev("change")
        self.git("update-ref", "refs/pull/1/head", self.head)
        self.git("checkout", "-q", "main")
        self.manifest = {
            "repo": "lab/example",
            "pr": 1,
            "branch": "main",
            "base": self.base,
            "head": self.head,
            "environment": "isolated",
            "service": "site",
            "artifact": sha(self.new),
            "previous": sha(self.old),
        }
        path = self.file

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = path.read_bytes()
                self.send_response(200 if body.endswith(b":healthy\n") else 503)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.http = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def git(self, *args):
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
        }
        return subprocess.check_output(
            [
                "/usr/bin/git",
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            cwd=self.repo,
            env=env,
            timeout=10,
        )

    def commit(self, raw):
        (self.repo / "index.txt").write_bytes(raw)
        self.git("add", "index.txt")
        self.git("commit", "-qm", "snapshot")

    def rev(self, ref):
        return self.git("rev-parse", "--verify", ref).decode().strip()

    def plan(self):
        return self.manifest.copy()

    def check(self, op):
        if self.rev("refs/pull/1/head") != self.head:
            raise ValueError("PR drift")
        if op in ("review", "approve", "merge"):
            if not self.ci or self.rev("main") != self.base:
                raise ValueError("checks or base")
        elif self.rev("main^1") != self.base or self.rev("main^2") != self.head:
            raise ValueError("merge changed")
        if op == "merge" and self.approved != self.head:
            raise ValueError("approval missing")
        if self.file.read_bytes() != (
            self.new if op in ("verify", "rollback") else self.old
        ):
            raise ValueError("release drift")

    def health(self):
        c = http.client.HTTPConnection(*self.http.server_address, timeout=3)
        try:
            c.request("GET", "/health")
            r = c.getresponse()
            return r.status, sha(r.read())
        finally:
            c.close()

    def perform(self, op, key):
        self.check(op)
        self.actions.append(op)
        if op == "review":
            self.git("diff", "--check", self.base, self.head)
            assert (
                self.git("diff", "--name-only", self.base, self.head) == b"index.txt\n"
            )
            return True, sha(self.git("diff", self.base, self.head))
        if op == "approve":
            self.approved = self.head
            return True, sha(self.head.encode())
        if op == "merge":
            self.git("merge", "--no-ff", "-qm", "merge synthetic PR 1", self.head)
            assert self.git("show", "main:index.txt") == self.new
            return True, sha(self.rev("main").encode())
        if op in ("deploy", "rollback"):
            data = self.git(
                "show", ("main" if op == "deploy" else self.base) + ":index.txt"
            )
            assert (
                sha(data) == self.manifest["artifact" if op == "deploy" else "previous"]
            )
            temp = self.live / "staged"
            temp.write_bytes(data)
            os.replace(temp, self.file)
            if op == "rollback":
                assert self.health() == (200, sha(self.old))
            return True, sha(self.file.read_bytes())
        assert op == "verify"
        status, digest = self.health()
        assert status == (503 if self.failed else 200)
        return status == 200 and digest == sha(self.new), digest

    def close(self):
        self.http.shutdown()
        self.http.server_close()
