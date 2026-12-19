"""Generate the additional units for an explicitly approved standing binding."""

import re

WATCHER = "ztatement-space.service"
ORIGIN = "ztatement-origin.service"
INGRESS = "ztatement-ingress.service"


def units(role, revision, guard=None):
    """guard: the receiver guard's names, refused unless receiver_guard.check() accepts them;
    by default the host's (receiver_guard.names())."""
    assert role in ("source", "receiver") and re.fullmatch("[a-f0-9]{40}", revision)
    release = "/opt/ztatement/space-v1/" + revision
    base = "/usr/bin/python3 -IB " + release + "/ops/"
    start = f"""[Service]
WorkingDirectory={release}
ExecStart=
ExecStart={base}launch.py
"""
    if role == "source":
        feed = "/run/ztatement /run/ztatement/space-provider.sock"
        return {
            WATCHER + ".d/standing.conf": f"""[Unit]
BindsTo={ORIGIN}
After={ORIGIN}
{start}ExecStartPre=+/usr/bin/chown --no-dereference --from=59000:59001 :ztatement-space {feed}
ExecStopPost=+/usr/bin/chown --no-dereference --from=59000:ztatement-space :59001 {feed}
""",
            ORIGIN: f"""[Unit]
Description=ztatement approved group observation provider
After=docker.service network-online.target
Wants=docker.service network-online.target
Upholds={WATCHER}
ConditionPathExists=/etc/ztatement-space/binding.json
ConditionPathExists=/var/lib/ztatement-site/standing/approved

[Service]
Type=notify
UMask=0077
LimitCORE=0
WorkingDirectory={release}
ExecStartPre=/usr/bin/sha256sum --quiet --check MANIFEST
ExecStart={base}standing_origin.py start
ExecStopPost={base}standing_origin.py stop
Restart=always
RestartSec=15s
RuntimeMaxSec=23h
TimeoutStartSec=120s
TimeoutStopSec=90s

[Install]
WantedBy=multi-user.target
""",
        }
    try:
        from receiver_guard import check, names
    except ImportError:  # imported as ops.<module>
        from ops.receiver_guard import check, names

    guard = names() if guard is None else check(guard)
    unit = guard["unit"] + ".service"
    return {
        WATCHER + ".d/standing.conf": f"""[Unit]
Upholds={INGRESS}
Requires={unit}
After={unit}
{start}""",
        INGRESS: f"""[Unit]
Description=ztatement Space ingress on the existing Tailnet node
BindsTo={WATCHER} {unit}
After={WATCHER} {unit} tailscaled.service
ConditionPathExists=/etc/ztatement-space/ingress.json

[Service]
Type=oneshot
RemainAfterExit=yes
StandardInput=file:/etc/ztatement-space/ingress.json
WorkingDirectory={release}
ExecStartPre=/usr/bin/sha256sum --quiet --check MANIFEST
ExecStartPre={base}direct_ingress.py close
ExecStart={base}direct_ingress.py open
ExecStopPost={base}direct_ingress.py close
Restart=on-failure
RestartSec=30s
""",
    }
