#!/bin/bash
# Print the host facts a card deployment needs. Read-only: it changes nothing and calls no network
# service. It prints no secret: key files are only stat'ed, certificates show their public fields,
# and container environments show one variable. Run it as root on the host, once per host:
#   bash card_facts.sh authorizer   (the host of the existing receiver)
#   bash card_facts.sh rakazo       (the Rakazo host)
set -uo pipefail
role=${1:-}
if [[ $role != authorizer && $role != rakazo ]]; then
    echo "usage: card_facts.sh authorizer|rakazo" >&2
    exit 2
fi
have() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n== %s\n' "$1"; }
missing() { echo "($1 not installed)"; }
# The receiver guard's nft table: the host's names file if there is one (checked as
# ops/receiver_guard.py checks it), else the default. Prints nothing for a file it refuses.
guard_table() {
    local names=${RECEIVER_GUARD_NAMES:-/etc/ztatement-space/receiver-guard.json}
    if [[ ! -e $names && ! -L $names ]]; then
        echo "inet receiver_guard"
        return
    fi
    python3 -I -c '
import json, re, sys
from pathlib import Path
path = Path(sys.argv[1])
if path.is_symlink() or not path.is_file():
    sys.exit(1)
guard = json.loads(path.read_bytes())
if not (
    isinstance(guard, dict)
    and set(guard) == {"unit", "table"}
    and isinstance(guard["unit"], str)
    and re.fullmatch(r"[a-z][a-z0-9-]{0,62}", guard["unit"])
    and isinstance(guard["table"], str)
    and re.fullmatch(r"inet [a-z][a-z_]{0,31}", guard["table"])
):
    sys.exit(1)
print(guard["table"])
' "$names" 2>/dev/null
}

section system
uname -srm
grep -h '^PRETTY_NAME=' /etc/os-release 2>/dev/null
if have systemctl; then systemctl --version | head -n 1; else missing systemctl; fi
if have systemd-analyze; then echo "systemd-analyze: present"; else missing systemd-analyze; fi

section python
for python in /usr/bin/python3 /usr/bin/python3.12 /usr/bin/python3.13; do
    if [[ -x $python ]]; then
        echo "$python $("$python" -c 'import platform; print(platform.python_version())')"
    fi
done

section tailscale
if have tailscale; then
    tailscale ip -4
    tailscale status --self --peers=false --json | grep -E '"DNSName"|"CertDomains"' -A 1
else
    missing tailscale
fi

section "listening TCP ports"
if have ss; then ss -Hltnp; else missing ss; fi

section "ztatement units"
if have systemctl; then
    systemctl list-unit-files 'ztatement*' --no-legend --no-pager
fi

section "card names (all should be free before staging)"
if [[ $role == authorizer ]]; then
    users="ztatement-authorizer ztatement-signer ztatement-relay"
    paths="/etc/ztatement-card /opt/ztatement/card-v1 /var/lib/ztatement-card-signer"
    paths+=" /var/lib/ztatement-card-authorizer"
else
    users="ztatement-card-source"
    paths="/etc/ztatement-card /opt/ztatement/card-v1 /var/lib/ztatement-card-source"
fi
for user in $users; do
    if getent passwd "$user" >/dev/null; then echo "user $user: exists"; else echo "user $user: free"; fi
done
for path in $paths; do
    if [[ -e $path ]]; then echo "$path: exists"; else echo "$path: absent"; fi
done

if [[ $role == authorizer ]]; then
    section "receiver certificates (public fields; keys only stat'ed)"
    found=no
    for crt in /etc/ztatement-space/*.crt; do
        [[ -e $crt ]] || continue
        found=yes
        echo "-- $crt"
        openssl x509 -in "$crt" -noout -subject -issuer -enddate -ext subjectAltName
        openssl verify -untrusted "$crt" "$crt"
        key=${crt%.crt}.key
        if [[ -e $key ]]; then namei -l "$key"; else echo "(no $key)"; fi
    done
    [[ $found == yes ]] || echo "(no certificate in /etc/ztatement-space)"

    section "receiver guard (which tailnet peers may reach which ports)"
    table=$(guard_table)
    if [[ -z $table ]]; then
        echo "(receiver guard names file refused)"
    elif have nft; then
        # shellcheck disable=SC2086 # "inet <name>" is two nft arguments
        nft list chain $table incoming 2>&1
    else
        missing nft
    fi
else
    section "Rakazo containers (only MCP_ALLOW_PRIVATE_ENDPOINT is printed)"
    if have docker; then
        for name in $(docker ps --format '{{.Names}}'); do
            value=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$name" |
                grep -E '^MCP_ALLOW_PRIVATE_ENDPOINT=' || true)
            echo "$name ${value:-MCP_ALLOW_PRIVATE_ENDPOINT unset}"
        done
    else
        missing docker
    fi
fi
