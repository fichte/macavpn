#!/usr/bin/env bash
# Pinned, built and installed versions, and newer upstream releases.
#
#   scripts/status.sh BUILT_OPENVPN TUNNELBLICK_OPENVPN_ROOT
#
# Pinned versions come from the environment (see versions.mk).
set -euo pipefail

BUILT="$1"
TB_ROOT="$2"
PINNED_OPENVPN="${OPENVPN_VERSION:?}"
PINNED_OPENSSL="${OPENSSL_VERSION:?}"

# Stable release tags (x.y.z) of a GitHub repo, oldest first.
release_tags() { # repo-url tag-prefix
    git ls-remote --tags --refs "$1" 2>/dev/null \
        | sed -nE "s|.*refs/tags/$2([0-9]+\.[0-9]+\.[0-9]+)\$|\1|p" | sort -V
}

newer() { # a b: is b newer than a
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$2" ]
}

report() { # name pinned repo-url tag-prefix
    local name="$1" pinned="$2" tags series in_series newest note
    tags="$(release_tags "$3" "$4")"
    if [ -z "$tags" ]; then
        printf '  %-8s pinned %-8s upstream: lookup failed (network?)\n' "$name" "$pinned"
        return
    fi
    series="${pinned%.*}"
    in_series="$(printf '%s\n' "$tags" | grep -E "^${series//./\\.}\.[0-9]+\$" | tail -1)"
    newest="$(printf '%s\n' "$tags" | tail -1)"
    note="up to date"
    if newer "$pinned" "$in_series"; then
        note="UPDATE AVAILABLE: $in_series"
    elif newer "$pinned" "$newest"; then
        note="up to date in $series.x; newer series exists"
    fi
    printf '  %-8s pinned %-8s latest %s.x: %-8s newest: %-8s %s\n' \
        "$name" "$pinned" "$series" "$in_series" "$newest" "$note"
}

echo "Upstream:"
report OpenVPN "$PINNED_OPENVPN" https://github.com/OpenVPN/openvpn.git v
report OpenSSL "$PINNED_OPENSSL" https://github.com/openssl/openssl.git openssl-

echo "Built:"
if [ -x "$BUILT" ]; then
    "$BUILT" --version | head -2 | sed 's/^/  /'
else
    echo "  not built (make build)"
fi

echo "Installed in Tunnelblick:"
found=0
for d in "$TB_ROOT"/openvpn-*; do
    if [ -f "$d/openvpn" ] && grep -qa 'macavpn' "$d/openvpn"; then
        found=1
        if [ "$(basename "$d")" = "openvpn-$PINNED_OPENVPN-openssl-$PINNED_OPENSSL" ]; then
            echo "  $(basename "$d")  (current)"
        else
            echo "  $(basename "$d")  (old: make uninstall install)"
        fi
    fi
done
[ $found = 1 ] || echo "  none (make install)"

echo "Imported connections:"
shopt -s nullglob
metas=("$HOME"/.config/macavpn/*.json)
if [ ${#metas[@]} -eq 0 ]; then
    echo "  none (make import PROFILE=...)"
else
    for m in "${metas[@]}"; do echo "  $(basename "$m" .json)"; done
fi
