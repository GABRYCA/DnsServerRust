#!/bin/sh
# TechnitiumDNSRust (tdns) installer for Ubuntu and Debian.
#
# Usage:
#   sudo sh install.sh                  # latest release
#   sudo VERSION=v0.6.4 sh install.sh    # specific release
#   sudo API_LISTEN=127.0.0.1:5380 sh install.sh  # web console on loopback only
#
# API_LISTEN sets the [api] listen address written to a new sample config.
# It defaults to 0.0.0.0:5380 so the web console is reachable on the network
# right after installation. A fresh install also starts the service and prints
# the generated admin password once.
#
# The script downloads the release archive for this machine's architecture,
# verifies its SHA-256 checksum when the release publishes one, installs the
# binary to /usr/local/bin, creates the tdns system user and directories,
# writes a sample /etc/tdns/tdns.toml when none exists, installs the systemd
# unit and reloads systemd. Existing configuration is never overwritten.
#
# Run the same command on an existing installation to update it: the new
# binary is validated against the current config, replaces the old binary
# atomically, the systemd unit is refreshed and a running tdns service is
# restarted with the new release. If the service does not stay active, the
# previous binary and unit are restored. Configuration, auth state, zones and
# logs are kept.
set -eu

REPO="GABRYCA/DnsServerRust"
BIN_NAME="tdns"
PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="/etc/tdns"
ENV_FILE="$CONFIG_DIR/tdns.env"
LOG_DIR="/var/log/tdns"
SYSTEMD_DIR="/etc/systemd/system"
SERVICE_NAME="tdns"
UNIT_FILE="$SYSTEMD_DIR/$SERVICE_NAME.service"

info() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (for example: sudo sh install.sh)"

command -v uname >/dev/null 2>&1 || die "uname not found"
command -v tar >/dev/null 2>&1 || die "tar not found"
command -v install >/dev/null 2>&1 || die "install not found"
command -v mktemp >/dev/null 2>&1 || die "mktemp not found"
command -v find >/dev/null 2>&1 || die "find not found"

# Read /etc/os-release in a subshell: it also defines VERSION (for example
# "24.04.5 LTS"), which must not overwrite the release tag from the
# environment.
if [ -r /etc/os-release ]; then
    os_ids=$(
        # shellcheck disable=SC1091
        . /etc/os-release
        printf '%s:%s' "${ID:-}" "${ID_LIKE:-}"
    )
    case "$os_ids" in
        ubuntu:* | debian:* | *:debian* | *:ubuntu*) : ;;
        *) warn "this installer targets Ubuntu/Debian (found ${os_ids%%:*}); continuing" ;;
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
    x86_64 | amd64)
        ASSET="linux-x86_64"
        LEGACY_TARGET="x86_64-unknown-linux-gnu"
        ;;
    aarch64 | arm64)
        ASSET="linux-aarch64"
        LEGACY_TARGET="aarch64-unknown-linux-gnu"
        ;;
    *) die "unsupported architecture: $machine (supported: x86_64, aarch64)" ;;
esac

# --- Version ----------------------------------------------------------------

# Latest release tag from the GitHub API. The unauthenticated API is rate
# limited (60 requests per hour per IP, shared on NAT), so this can fail.
latest_tag_from_api() {
    download "https://api.github.com/repos/${REPO}/releases/latest" "$TMP_DIR/latest.json" 2>/dev/null ||
        return 1
    sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_DIR/latest.json" | head -n 1
}

# Latest release tag from the redirect of /releases/latest. No API, no rate
# limit, and it also skips prereleases.
latest_tag_from_redirect() {
    url="https://github.com/${REPO}/releases/latest"
    if command -v curl >/dev/null 2>&1; then
        final=$(curl -fsSL --retry 3 --retry-delay 2 -o /dev/null -w '%{url_effective}' "$url") || return 1
    elif command -v wget >/dev/null 2>&1; then
        final=$(wget -q --server-response --spider "$url" 2>&1 |
            sed -n 's/.*[Ll]ocation:[[:space:]]*//p' | tail -n 1 | tr -d '\r') || return 1
    else
        return 1
    fi
    case "$final" in
        */tag/*) printf '%s\n' "${final##*/tag/}" ;;
        *) return 1 ;;
    esac
}

if [ -z "${VERSION:-}" ]; then
    info "resolving the latest release"
    RELEASE=$(latest_tag_from_api || true)
    if [ -z "$RELEASE" ]; then
        warn "the GitHub API did not answer (rate limit?); using the release redirect"
        RELEASE=$(latest_tag_from_redirect || true)
    fi
    [ -n "$RELEASE" ] || die "cannot resolve the latest release; set VERSION=vX.Y.Z and retry"
else
    RELEASE="$VERSION"
fi

# Only a plain vX.Y.Z (or vX.Y.Z-suffix) tag is accepted, so the value can go
# into a download URL safely.
case "$RELEASE" in
    v[0-9]*) : ;;
    [0-9]*) RELEASE="v$RELEASE" ;;
    *) die "invalid version '$RELEASE' (expected for example VERSION=v0.6.4)" ;;
esac
case "$RELEASE" in
    *[!A-Za-z0-9._-]*) die "invalid version '$RELEASE' (expected for example VERSION=v0.6.4)" ;;
esac

# --- Download and verify ----------------------------------------------------

# Release archives use the platform name (linux-x86_64, linux-aarch64).
# Releases before 0.6.4 use the Rust target triple (x86_64-unknown-linux-gnu,
# aarch64-unknown-linux-gnu); try the current name first, then the legacy one.
archive_for() {
    NAME="${BIN_NAME}-${RELEASE}-$1"
    ARCHIVE="${NAME}.tar.gz"
    URL="https://github.com/${REPO}/releases/download/${RELEASE}/${ARCHIVE}"
}

archive_for "$ASSET"
info "downloading $URL"
if ! download "$URL" "$TMP_DIR/$ARCHIVE" 2>/dev/null; then
    archive_for "$LEGACY_TARGET"
    warn "no $ASSET archive for $RELEASE; trying $ARCHIVE"
    info "downloading $URL"
    download "$URL" "$TMP_DIR/$ARCHIVE" || die "download failed: $URL"
fi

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

# --- Existing installation --------------------------------------------------

IS_UPDATE=0
if [ -e "$PREFIX/bin/$BIN_NAME" ] || [ -e "$SYSTEMD_DIR/tdns.service" ] || [ -e "$CONFIG_DIR/tdns.toml" ]; then
    IS_UPDATE=1
fi
HAD_AUTH=0
if [ -e "$CONFIG_DIR/auth.json" ]; then
    HAD_AUTH=1
fi

OLD_VERSION=""
if [ -x "$PREFIX/bin/$BIN_NAME" ]; then
    OLD_VERSION=$("$PREFIX/bin/$BIN_NAME" version 2>/dev/null | head -n 1 || true)
fi

# Validate the existing configuration with the new binary before anything on
# the system changes, so an upgrade cannot stop a working server.
if [ -f "$CONFIG_DIR/tdns.toml" ]; then
    info "validating $CONFIG_DIR/tdns.toml with $RELEASE"
    if ! (cd "$CONFIG_DIR" && "$BINARY" check-config --config "$CONFIG_DIR/tdns.toml" >/dev/null); then
        die "$RELEASE rejected $CONFIG_DIR/tdns.toml; nothing was changed (check with: $BINARY check-config --config $CONFIG_DIR/tdns.toml)"
    fi
fi

# Remember the service state and the previous files so a failed restart can
# roll back to the working installation.
HAVE_SYSTEMD=0
SERVICE_WAS_ACTIVE=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    HAVE_SYSTEMD=1
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        SERVICE_WAS_ACTIVE=1
    fi
fi

if [ -f "$PREFIX/bin/$BIN_NAME" ]; then
    cp -p "$PREFIX/bin/$BIN_NAME" "$TMP_DIR/tdns.previous"
fi

rollback_and_die() {
    if [ -f "$TMP_DIR/tdns.previous" ]; then
        warn "restoring the previous binary and systemd unit"
        if install -m 0755 "$TMP_DIR/tdns.previous" "$PREFIX/bin/.$BIN_NAME.new" &&
            mv -f "$PREFIX/bin/.$BIN_NAME.new" "$PREFIX/bin/$BIN_NAME"; then
            if [ "$HAD_OLD_UNIT" -eq 1 ] && [ -f "$TMP_DIR/tdns.service.previous" ]; then
                install -m 0644 "$TMP_DIR/tdns.service.previous" "$UNIT_FILE"
            elif [ "$HAD_OLD_UNIT" -eq 0 ]; then
                rm -f "$UNIT_FILE"
            fi
            if [ "$HAVE_SYSTEMD" -eq 1 ]; then
                systemctl daemon-reload >/dev/null 2>&1 || true
                if systemctl restart "$SERVICE_NAME" >/dev/null 2>&1; then
                    warn "$SERVICE_NAME restarted with the previous binary"
                else
                    warn "could not restart $SERVICE_NAME with the previous binary; check: systemctl status $SERVICE_NAME"
                fi
            fi
        else
            warn "could not restore the previous binary from $TMP_DIR/tdns.previous"
        fi
        die "upgrade to $RELEASE failed; the previous installation was restored"
    fi
    die "$SERVICE_NAME did not stay active with $RELEASE; check: journalctl -u $SERVICE_NAME -n 50 --no-pager"
}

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
# Query statistics and the cache snapshot are saved here on clean shutdown
# and restart, so they survive updates.
install -d -m 0750 -o tdns -g tdns "$CONFIG_DIR/data"
install -d -m 0750 -o tdns -g tdns "$CONFIG_DIR/blocklist-cache"
install -d -m 0750 -o tdns -g tdns "$LOG_DIR"

# --- Admin password seed (fresh install only) -------------------------------

# The service seeds the admin account from TDNS_ADMIN_PASSWORD on first start
# and stores only the Argon2id hash in auth.json. The one-time seed file is
# removed once the service is up, so later password changes through the API
# persist across restarts.
ADMIN_PASSWORD=""
random_password() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 24
    else
        LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24
    fi
}
if [ "$HAD_AUTH" -eq 0 ] && [ ! -e "$ENV_FILE" ]; then
    ADMIN_PASSWORD=$(random_password || true)
    if [ -z "$ADMIN_PASSWORD" ]; then
        die "cannot generate an admin password (install openssl or coreutils)"
    fi
    umask 027
    printf 'TDNS_ADMIN_PASSWORD=%s\n' "$ADMIN_PASSWORD" > "$ENV_FILE"
    chown root:tdns "$ENV_FILE"
    chmod 0640 "$ENV_FILE"
fi

# --- Sample configuration (never overwrite) --------------------------------

API_LISTEN="${API_LISTEN:-0.0.0.0:5380}"
case "$API_LISTEN" in
    *[[:space:]\"\'\\#]*) die "invalid API_LISTEN '$API_LISTEN' (expected IP:port)" ;;
esac
printf '%s' "$API_LISTEN" | grep -Eq '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$' ||
    die "invalid API_LISTEN '$API_LISTEN' (expected for example 127.0.0.1:5380 or 0.0.0.0:5380)"

if [ ! -e "$CONFIG_DIR/tdns.toml" ]; then
    info "writing sample $CONFIG_DIR/tdns.toml"
    cat > "$CONFIG_DIR/tdns.toml" <<EOF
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

# Query statistics and the cache snapshot persist to data/stats.json and
# data/cache.json on a clean stop or restart by default.
# stats_file = "data/stats.json"
# [cache]
# persist = true
# persist_file = "data/cache.json"

[api]
enabled = true
# Default: reachable on the LAN (0.0.0.0:5380). Set "127.0.0.1:5380" to keep
# the console on loopback only, or put it behind a reverse proxy/firewall.
listen = "$API_LISTEN"
auth_file = "/etc/tdns/auth.json"

[zones]
dir = "/etc/tdns/zones"
auto_reload = true

[logging]
level = "info"
console = true
# A directory enables daily log rotation; files older than max_file_days
# (default 30) are deleted automatically.
file = "/var/log/tdns"
max_file_days = 30
query_log = false

[blocklist]
# Downloaded block lists are cached here and reused if a download fails.
cache_dir = "/etc/tdns/blocklist-cache"
EOF
    chown root:tdns "$CONFIG_DIR/tdns.toml"
    chmod 0640 "$CONFIG_DIR/tdns.toml"
else
    info "keeping existing $CONFIG_DIR/tdns.toml"
fi

# --- systemd unit -----------------------------------------------------------

UNIT_INSTALLED=0
HAD_OLD_UNIT=0
if command -v systemctl >/dev/null 2>&1; then
    SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
    UNIT_SOURCE="$SCRIPT_DIR/../packaging/systemd/tdns.service"
    if [ -f "$UNIT_SOURCE" ]; then
        sed "s|/usr/local/bin/tdns|$PREFIX/bin/$BIN_NAME|g" "$UNIT_SOURCE" > "$TMP_DIR/tdns.service"
    else
        info "downloading the systemd unit"
        download "https://raw.githubusercontent.com/${REPO}/${RELEASE}/packaging/systemd/tdns.service" \
            "$TMP_DIR/tdns.service.upstream" || die "cannot download the systemd unit"
        sed "s|/usr/local/bin/tdns|$PREFIX/bin/$BIN_NAME|g" "$TMP_DIR/tdns.service.upstream" > "$TMP_DIR/tdns.service"
    fi
    # Older release units lack the one-time admin password seed file.
    if ! grep -q '^EnvironmentFile=' "$TMP_DIR/tdns.service"; then
        sed "s|^WorkingDirectory=.*|&\nEnvironmentFile=-/etc/tdns/tdns.env|" "$TMP_DIR/tdns.service" > "$TMP_DIR/tdns.service.env"
        mv "$TMP_DIR/tdns.service.env" "$TMP_DIR/tdns.service"
    fi
    # A self-update staged by the web console is installed as root on start.
    if ! grep -q 'tdns.update' "$TMP_DIR/tdns.service"; then
        sed "s|^EnvironmentFile=.*|&\nExecStartPre=+/bin/sh -c 'if [ -f /etc/tdns/tdns.update ]; then install -m 0755 -o root -g root /etc/tdns/tdns.update $PREFIX/bin/$BIN_NAME && rm -f /etc/tdns/tdns.update; fi'|" "$TMP_DIR/tdns.service" > "$TMP_DIR/tdns.service.update"
        mv "$TMP_DIR/tdns.service.update" "$TMP_DIR/tdns.service"
    fi
    if grep -q '^ReadWritePaths=/etc/tdns /usr/local/bin' "$TMP_DIR/tdns.service"; then
        sed "s|^ReadWritePaths=/etc/tdns /usr/local/bin|ReadWritePaths=/etc/tdns $PREFIX/bin|" "$TMP_DIR/tdns.service" > "$TMP_DIR/tdns.service.prefix"
        mv "$TMP_DIR/tdns.service.prefix" "$TMP_DIR/tdns.service"
    fi
    if [ -e "$UNIT_FILE" ]; then
        cp -p "$UNIT_FILE" "$TMP_DIR/tdns.service.previous"
        HAD_OLD_UNIT=1
    fi
    install -m 0644 "$TMP_DIR/tdns.service" "$UNIT_FILE"
    UNIT_INSTALLED=1
    if [ "$HAVE_SYSTEMD" -eq 1 ]; then
        if ! systemctl daemon-reload; then
            warn "systemctl daemon-reload failed"
        fi
    else
        warn "systemd is not running; run 'systemctl daemon-reload' later"
    fi
else
    warn "systemctl not found; skipping systemd unit installation"
fi

# --- Restart the service on an update ---------------------------------------

SERVICE_RESTARTED=0
SERVICE_STARTED=0
if [ "$UNIT_INSTALLED" -eq 1 ] && [ "$HAVE_SYSTEMD" -eq 1 ]; then
    if [ "$IS_UPDATE" -eq 1 ] && [ "$SERVICE_WAS_ACTIVE" -eq 1 ]; then
        info "restarting $SERVICE_NAME with $RELEASE"
        if systemctl restart "$SERVICE_NAME" && sleep 2 && systemctl is-active --quiet "$SERVICE_NAME"; then
            SERVICE_RESTARTED=1
        else
            rollback_and_die
        fi
    elif [ "$IS_UPDATE" -eq 0 ]; then
        info "enabling and starting $SERVICE_NAME"
        if systemctl enable --now "$SERVICE_NAME" && sleep 2 && systemctl is-active --quiet "$SERVICE_NAME"; then
            SERVICE_STARTED=1
            SERVICE_RESTARTED=1
        else
            warn "$SERVICE_NAME did not start; check: systemctl status $SERVICE_NAME; journalctl -u $SERVICE_NAME -n 50 --no-pager"
        fi
    fi
fi

# On a fresh install the admin hash is now stored: remove the one-time seed so
# the password can be changed from the console without being reset on restart.
if [ -n "$ADMIN_PASSWORD" ]; then
    i=0
    while [ "$i" -lt 10 ] && [ ! -f "$CONFIG_DIR/auth.json" ]; do
        sleep 1
        i=$((i + 1))
    done
    if [ -f "$CONFIG_DIR/auth.json" ]; then
        rm -f "$ENV_FILE"
    fi
fi

# Warn when another resolver already owns port 53: starting tdns would fail
# with "cannot bind 0.0.0.0:53: Address already in use".
check_port_53() {
    listeners=""
    if command -v ss >/dev/null 2>&1; then
        listeners=$(ss -lntup 2>/dev/null | grep -E '[[:space:]](\[?[^[:space:]]*\]?):53[[:space:]]' | grep -v '"tdns"' || true)
    elif command -v netstat >/dev/null 2>&1; then
        listeners=$(netstat -lntup 2>/dev/null | grep -E '[:.]53[[:space:]]' | grep -v 'tdns' || true)
    fi
    if [ -n "$listeners" ]; then
        warn "something is already listening on port 53:"
        printf '%s\n' "$listeners" >&2
        warn "starting tdns will fail until you stop it or free port 53"
        warn "common cause: systemd-resolved; set DNSStubListener=no in /etc/systemd/resolved.conf and run: systemctl restart systemd-resolved"
        warn "or change server.listen in $CONFIG_DIR/tdns.toml to another address"
    fi
}
check_port_53

if [ "$IS_UPDATE" -eq 1 ]; then
    if [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" != "tdns ${RELEASE#v}" ]; then
        info "updated $PREFIX/bin/$BIN_NAME ($OLD_VERSION -> $RELEASE, $ASSET)"
    else
        info "updated $PREFIX/bin/$BIN_NAME ($RELEASE, $ASSET)"
    fi
else
    info "installed $PREFIX/bin/$BIN_NAME ($RELEASE, $ASSET)"
fi
info "configuration: $CONFIG_DIR/tdns.toml"
if [ "$SERVICE_STARTED" -eq 1 ]; then
    info "$SERVICE_NAME is enabled and running $RELEASE"
elif [ "$SERVICE_RESTARTED" -eq 1 ]; then
    info "$SERVICE_NAME was restarted and runs $RELEASE"
    info "check it with: systemctl status tdns; journalctl -u tdns -n 50 --no-pager"
elif [ "$IS_UPDATE" -eq 1 ]; then
    if [ "$HAVE_SYSTEMD" -eq 1 ]; then
        info "restart to use the new binary: systemctl restart tdns"
    else
        info "systemd is not running; restart tdns to use the new binary"
    fi
else
    info "start with: systemctl enable --now tdns"
fi
case "$API_LISTEN" in
    127.*:* | \[::1\]:* | localhost:*)
        info "web console: http://$API_LISTEN (loopback only)"
        info "to open it from another device, set [api] listen = \"0.0.0.0:5380\" in $CONFIG_DIR/tdns.toml and restart tdns"
        ;;
    *)
        info "web console: http://$API_LISTEN"
        info "the console is reachable on this address; allow port 5380 in the firewall if needed"
        ;;
esac
if [ -n "$ADMIN_PASSWORD" ]; then
    info "admin username: admin"
    info "admin password: $ADMIN_PASSWORD"
    info "change this password from the web console after signing in"
elif [ "$HAD_AUTH" -eq 1 ]; then
    info "admin password: unchanged (existing auth.json was kept)"
fi
if [ "$SERVICE_STARTED" -eq 0 ] && [ "$HAVE_SYSTEMD" -eq 1 ] && [ "$IS_UPDATE" -eq 0 ]; then
    info "after fixing the problem above, start the service with: systemctl enable --now tdns"
fi
info "if it does not answer: systemctl status tdns; journalctl -u tdns -n 50 --no-pager"
