#!/usr/bin/env bash
# Build static OpenSSL, or OpenVPN with raised credential limits, for Tunnelblick.
#
#   scripts/build.sh openssl BUILD_DIR
#   scripts/build.sh openvpn BUILD_DIR
#
# Versions and SHA-256 pins come from the environment (see versions.mk).
set -euo pipefail

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

[ $# -eq 2 ] || die "usage: $0 openssl|openvpn BUILD_DIR"
WHAT="$1"
BUILD="$2"
SRC="$BUILD/src"
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"

# The Microsoft Entra access token (2-3 KB) is sent as the OpenVPN password.
# Stock OpenVPN truncates it (128-byte password buffer) and cannot fit it into
# the key-method-2 control message (2048-byte buffer); the gateway then resets.
# Tunnelblick cannot deliver it (251-byte limit on management passwords, and
# it freezes a copy of any auth-user-pass file), so the build also adds the
# option `macavpn-token-file FILE`: patches/macavpn-token-file.c.
USER_PASS_LEN=8192          # stock: 128
TLS_CHANNEL_BUF_SIZE=16384  # stock: 2048
REPO="$(cd "$(dirname "$0")/.." && pwd)"

case "$(uname -m)" in
    arm64) SSL_TARGET=darwin64-arm64-cc ;;
    x86_64) SSL_TARGET=darwin64-x86_64-cc ;;
    *) die "unsupported CPU: $(uname -m)" ;;
esac

sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }

fetch() { # url sha256 dest
    local url="$1" sha="$2" dest="$3"
    [ -n "$sha" ] || die "no SHA-256 pinned for $(basename "$dest") in versions.mk"
    mkdir -p "$(dirname "$dest")"
    if [ ! -f "$dest" ] || [ "$(sha256 "$dest")" != "$sha" ]; then
        log "downloading $url"
        curl -fsSL --proto '=https' --tlsv1.2 -o "$dest.part" "$url" || die "download failed: $url"
        mv "$dest.part" "$dest"
    fi
    if [ "$(sha256 "$dest")" != "$sha" ]; then
        rm -f "$dest"
        die "SHA-256 mismatch for $(basename "$dest"); refusing to build"
    fi
    log "verified $(basename "$dest")"
}

replace_exact() { # file old new: replace a line that must occur exactly once
    local file="$1" old="$2" new="$3" count
    count="$(grep -cxF -- "$old" "$file" || true)"
    [ "$count" = 1 ] || die "expected exactly one line '$old' in $file, found $count; upstream changed, review before building"
    awk -v old="$old" -v new="$new" '$0 == old { print new; next } { print }' "$file" > "$file.new" \
        && mv "$file.new" "$file"
    grep -qxF -- "$new" "$file" || die "patching $file failed"
    log "patched $(basename "$file"): $old -> $new"
}

insert_before() { # file anchor-line snippet-file: anchor must occur exactly once
    local file="$1" anchor="$2" snippet="$3" count
    count="$(grep -cxF -- "$anchor" "$file" || true)"
    [ "$count" = 1 ] || die "expected exactly one line '$anchor' in $file, found $count; upstream changed, review before building"
    awk -v anchor="$anchor" -v snippet="$snippet" \
        '$0 == anchor { while ((getline l < snippet) > 0) print l; close(snippet) } { print }' "$file" > "$file.new" \
        && mv "$file.new" "$file"
    [ "$(grep -cxF -- "$(head -1 "$snippet")" "$file")" = 1 ] || die "inserting $(basename "$snippet") into $file failed"
    log "patched $(basename "$file"): inserted $(basename "$snippet")"
}

build_openssl() {
    local v="${OPENSSL_VERSION:?}" prefix="$BUILD/openssl"
    fetch "https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz" \
        "${OPENSSL_SHA256:-}" "$SRC/openssl-$v.tar.gz"
    rm -rf "$SRC/openssl-$v" "$prefix"
    tar xzf "$SRC/openssl-$v.tar.gz" -C "$SRC"
    log "building OpenSSL $v (static, OPENSSLDIR=/var/empty, no loadable modules)"
    # Tunnelblick runs OpenVPN as root. A default OpenSSL reads openssl.cnf from
    # a user-writable prefix (e.g. Homebrew) and can load provider modules named
    # there, which would run code as root. /var/empty is root-owned and empty.
    ( cd "$SRC/openssl-$v" \
        && ./Configure "$SSL_TARGET" no-shared no-module no-dso no-engine no-tests no-docs no-apps \
            --openssldir=/var/empty --prefix="$prefix" \
        && make -j"$JOBS" && make install_sw ) > "$BUILD/openssl-build.log" 2>&1 \
        || die "OpenSSL build failed, see $BUILD/openssl-build.log"
    log "OpenSSL $v ready in $prefix"
}

build_openvpn() {
    local v="${OPENVPN_VERSION:?}" ssl="$BUILD/openssl" dir
    [ -f "$ssl/lib/libcrypto.a" ] || die "OpenSSL is not built yet (make build)"
    fetch "https://swupdate.openvpn.net/community/releases/openvpn-$v.tar.gz" \
        "${OPENVPN_SHA256:-}" "$SRC/openvpn-$v.tar.gz"
    dir="$SRC/openvpn-$v"
    rm -rf "$dir"
    tar xzf "$SRC/openvpn-$v.tar.gz" -C "$SRC"
    # misc.h has a second USER_PASS_LEN for PKCS#11 builds; --disable-pkcs11
    # below keeps the patched branch in effect.
    replace_exact "$dir/src/openvpn/misc.h" "#define USER_PASS_LEN 128" "#define USER_PASS_LEN $USER_PASS_LEN"
    replace_exact "$dir/src/openvpn/common.h" "#define TLS_CHANNEL_BUF_SIZE 2048" \
        "#define TLS_CHANNEL_BUF_SIZE $TLS_CHANNEL_BUF_SIZE"
    insert_before "$dir/src/openvpn/options.c" '    else if (streq(p[0], "auth-user-pass") && !p[2])' \
        "$REPO/patches/macavpn-token-file.c"
    log "building OpenVPN $v"
    # Keep OpenVPN's build from reading git metadata of the enclosing repo.
    ( export GIT_CEILING_DIRECTORIES="$SRC" && cd "$dir" \
        && OPENSSL_CFLAGS="-I$ssl/include" OPENSSL_LIBS="$ssl/lib/libssl.a $ssl/lib/libcrypto.a" \
            ./configure --with-crypto-library=openssl --with-special-build=macavpn \
            --disable-pkcs11 --disable-lzo --disable-lz4 \
            --disable-plugin-auth-pam --disable-dco \
            --disable-dns-updown-by-default \
            --disable-unit-tests --enable-management \
        && make -j"$JOBS" ) > "$BUILD/openvpn-build.log" 2>&1 \
        || die "OpenVPN build failed, see $BUILD/openvpn-build.log"
    # --disable-dns-updown-by-default: run a DNS script only when one is named
    # explicitly; the compiled-in default path (/usr/local/libexec/...) can be
    # user-writable, and this OpenVPN runs as root.
    # Tunnelblick refuses an OpenVPN folder without openvpn-down-root.so, and
    # passes dns_updown_script.sh for "Set nameserver (OpenVPN)".
    mkdir -p "$BUILD/bin"
    install -m 0755 "$dir/src/openvpn/openvpn" "$BUILD/bin/openvpn"
    install -m 0744 "$dir/src/plugins/down-root/.libs/openvpn-plugin-down-root.so" "$BUILD/bin/openvpn-down-root.so"
    install -m 0644 "$dir/distro/dns-scripts/macos-dns-updown.sh" "$BUILD/bin/dns_updown_script.sh"
    # They run as root: refuse anything linked outside the system libraries.
    for f in openvpn openvpn-down-root.so; do
        if otool -L "$BUILD/bin/$f" | tail -n +2 | grep -vE '^[[:space:]]+/(usr/lib|System)/'; then
            die "build/bin/$f links a non-system library"
        fi
    done
    "$BUILD/bin/openvpn" --version | head -2
    log "OpenVPN ready: $BUILD/bin/openvpn"
}

case "$WHAT" in
    openssl) build_openssl ;;
    openvpn) build_openvpn ;;
    *) die "unknown target: $WHAT" ;;
esac
