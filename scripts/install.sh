#!/bin/sh
# TechnitiumDNSRust (tdns) installer for Ubuntu and Debian.
#
# Usage:
#   sudo sh install.sh                  # latest release
#   sudo VERSION=v0.6.2 sh install.sh    # specific release
#
# The script downloads the release archive for this machine's architecture,
# verifies its SHA-256 checksum when the release publishes one, installs the
# binary to /usr/local/bin, creates the tdns system user and directories,
# writes a sample /etc/tdns/tdns.toml when none exists, installs the systemd
# unit and reloads systemd. Existing configuration is never overwritten.
set -eu

REPO="GABRYCA/DnsServerRust"
BIN_NAME="tdns"
PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="/etc/tdns"
LOG_DIR="/var/log/tdns"
SYSTEMD_DIR="/etc/systemd/system"

info() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (for example: sudo sh install.sh)"

command -v uname >/dev/null 2>&1 || die "uname not found"
command -v tar >/dev/null 2>&1 || die "tar not found"
command -v install >/dev/null 2>&1 || die "install not found"
command -v mktemp >/dev/null 2>&1 || die "mktemp not found"
command -v find >/dev/null 2>&1 || die "find not found"

if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}:${ID_LIKE:-}" in
        ubuntu:* | debian:* | *:debian* | *:ubuntu*) : ;;
        *) warn "this installer targets Ubuntu/Debian (found ${ID:-unknown}); continuing" ;;
    esac
fi

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

download() {
    url=$1
    dest=$2
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --retry-delay 2 -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$dest" "$url"
    else
        die "curl or wget is required to download $url"
    fi
}

group_exists() {
    if command -v getent >/dev/null 2>&1; then
        getent group tdns >/dev/null 2>&1
    else
        grep -q '^tdns:' /etc/group
    fi
}

user_exists() {
    if command -v getent >/dev/null 2>&1; then
        getent passwd tdns >/dev/null 2>&1
    else
        grep -q '^tdns:' /etc/passwd
    fi
}

# --- Architecture -----------------------------------------------------------

machine=$(uname -m)
case "$machine" in
    x86_64 | amd64) TARGET="x86_64-unknown-linux-gnu" ;;
    aarch64 | arm64) TARGET="aarch64-unknown-linux-gnu" ;;
    *) die "unsupported architecture: $machine (supported: x86_64, aarch64)" ;;
esac

# --- Version ----------------------------------------------------------------

if [ -z "${VERSION:-}" ]; then
    info "resolving the latest release"
    download "https://api.github.com/repos/${REPO}/releases/latest" "$TMP_DIR/latest.json" ||
        die "cannot query the latest release; set VERSION=vX.Y.Z and retry"
    VERSION=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_DIR/latest.json" | head -n 1)
    [ -n "$VERSION" ] || die "cannot parse the latest release tag; set VERSION=vX.Y.Z and retry"
else
    case "$VERSION" in
        v*) : ;;
        *) VERSION="v$VERSION" ;;
    esac
fi

# --- Download and verify ----------------------------------------------------

NAME="${BIN_NAME}-${VERSION}-${TARGET}"
ARCHIVE="${NAME}.tar.gz"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${ARCHIVE}"

info "downloading $URL"
download "$URL" "$TMP_DIR/$ARCHIVE" || die "download failed: $URL"

if download "${URL}.sha256" "$TMP_DIR/$ARCHIVE.sha256" 2>/dev/null; then
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found (install coreutils)"
    grep -Eq "[[:space:]]${ARCHIVE}$" "$TMP_DIR/$ARCHIVE.sha256" ||
        die "checksum file does not cover $ARCHIVE"
    (cd "$TMP_DIR" && sha256sum --check --strict "$ARCHIVE.sha256") ||
        die "checksum verification failed for $ARCHIVE"
elif [ "${ALLOW_UNVERIFIED:-0}" = "1" ]; then
    warn "no SHA-256 checksum published for $ARCHIVE; installing unverified (ALLOW_UNVERIFIED=1)"
else
    die "no SHA-256 checksum published for $ARCHIVE; refusing to install unverified (set ALLOW_UNVERIFIED=1 to override)"
fi

tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR"
BINARY="$TMP_DIR/$NAME/$BIN_NAME"
[ -f "$BINARY" ] || die "archive $ARCHIVE does not contain $NAME/$BIN_NAME"

# Catch a binary that does not run on this system (for example, glibc too old)
# before replacing the installed binary or changing any service configuration.
if ! "$BINARY" version >/dev/null 2>&1; then
    die "$ARCHIVE cannot run on this system (is glibc 2.36+ installed?)"
fi

# Replace atomically so upgrading while the service is running does not fail
# with "Text file busy" and never leaves a half-written binary behind.
install -d -m 0755 "$PREFIX/bin"
install -m 0755 "$BINARY" "$PREFIX/bin/.$BIN_NAME.new"
mv -f "$PREFIX/bin/.$BIN_NAME.new" "$PREFIX/bin/$BIN_NAME"

# --- User, group and directories --------------------------------------------

if ! group_exists; then
    command -v groupadd >/dev/null 2>&1 || die "groupadd not found (install passwd)"
    groupadd --system tdns
fi

if ! user_exists; then
    command -v useradd >/dev/null 2>&1 || die "useradd not found (install passwd)"
    useradd --system --gid tdns --home-dir "$CONFIG_DIR" --shell /usr/sbin/nologin tdns
fi

install -d -m 0750 -o tdns -g tdns "$CONFIG_DIR" "$CONFIG_DIR/zones"
install -d -m 0750 -o tdns -g tdns "$LOG_DIR"

# --- Sample configuration (never overwrite) --------------------------------

if [ ! -e "$CONFIG_DIR/tdns.toml" ]; then
    info "writing sample $CONFIG_DIR/tdns.toml"
    cat > "$CONFIG_DIR/tdns.toml" <<'EOF'
# tdns configuration (TechnitiumDNSRust).
# Precedence: built-in defaults < this file < TDNS_* environment variables.
# Full reference: https://github.com/GABRYCA/DnsServerRust/blob/master/docs/OPERATIONS.md

[server]
# Identity used in SOA MNAME and the API.
domain = "dns-server"
# DNS listeners. Use specific interface addresses if port 53 is already taken
# by systemd-resolved, dnsmasq or another resolver.
listen = ["0.0.0.0:53", "[::]:53"]

[recursion]
# allow | deny | allowOnlyForPrivateNetworks | useSpecifiedNetworkAcl
mode = "allowOnlyForPrivateNetworks"
# Upstream resolvers; leave empty for iterative resolution.
# forwarders = ["1.1.1.1:53", "9.9.9.9:53"]

[api]
enabled = true
# Keep the API on loopback unless it sits behind a reverse proxy or firewall.
listen = "127.0.0.1:5380"
auth_file = "/etc/tdns/auth.json"

[zones]
dir = "/etc/tdns/zones"
auto_reload = true

[logging]
level = "info"
console = true
# A directory enables daily log rotation.
file = "/var/log/tdns"
query_log = false
EOF
    chown root:tdns "$CONFIG_DIR/tdns.toml"
    chmod 0640 "$CONFIG_DIR/tdns.toml"
else
    info "keeping existing $CONFIG_DIR/tdns.toml"
fi

# --- systemd unit -----------------------------------------------------------

if command -v systemctl >/dev/null 2>&1; then
    SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    UNIT_SOURCE="$SCRIPT_DIR/../packaging/systemd/tdns.service"
    if [ -f "$UNIT_SOURCE" ]; then
        sed "s|/usr/local/bin/tdns|$PREFIX/bin/$BIN_NAME|g" "$UNIT_SOURCE" > "$TMP_DIR/tdns.service"
    else
        info "downloading the systemd unit"
        download "https://raw.githubusercontent.com/${REPO}/${VERSION}/packaging/systemd/tdns.service" \
            "$TMP_DIR/tdns.service.upstream" || die "cannot download the systemd unit"
        sed "s|/usr/local/bin/tdns|$PREFIX/bin/$BIN_NAME|g" "$TMP_DIR/tdns.service.upstream" > "$TMP_DIR/tdns.service"
    fi
    install -m 0644 "$TMP_DIR/tdns.service" "$SYSTEMD_DIR/tdns.service"
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
    else
        warn "systemd is not running; run 'systemctl daemon-reload' later"
    fi
else
    warn "systemctl not found; skipping systemd unit installation"
fi

info "installed $PREFIX/bin/$BIN_NAME ($VERSION, $TARGET)"
info "configuration: $CONFIG_DIR/tdns.toml"
info "start with: systemctl enable --now tdns"
info "web console: http://127.0.0.1:5380"
