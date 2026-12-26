#!/bin/sh
# TechnitiumDNSRust (tdns) uninstaller for Ubuntu and Debian.
#
# Usage:
#   sudo sh uninstall.sh                 # remove service, binary, user and data
#   sudo sh uninstall.sh --keep-config   # keep /etc/tdns and /var/log/tdns
#
# Removes what scripts/install.sh installed: the tdns systemd unit, the binary,
# the system user and group, and the configuration, data and log directories.
# The script is safe to run when some of these do not exist.
set -eu

BIN_NAME="tdns"
PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="/etc/tdns"
LOG_DIR="/var/log/tdns"
SYSTEMD_DIR="/etc/systemd/system"
SERVICE_NAME="tdns"
KEEP_CONFIG=0

info() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
    case "$arg" in
        --keep-config) KEEP_CONFIG=1 ;;
        -h | --help)
            sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) die "unknown option: $arg (try --help)" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (for example: sudo sh uninstall.sh)"

BINARY="$PREFIX/bin/$BIN_NAME"
UNIT_FILE="$SYSTEMD_DIR/$SERVICE_NAME.service"

# --- Service -----------------------------------------------------------------

if command -v systemctl >/dev/null 2>&1; then
    if [ -d /run/systemd/system ]; then
        if systemctl list-unit-files "$SERVICE_NAME.service" >/dev/null 2>&1 &&
            systemctl is-active --quiet "$SERVICE_NAME"; then
            info "stopping $SERVICE_NAME"
            systemctl stop "$SERVICE_NAME" || warn "could not stop $SERVICE_NAME"
        fi
        if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
            info "disabling $SERVICE_NAME"
            systemctl disable --quiet "$SERVICE_NAME" || warn "could not disable $SERVICE_NAME"
        fi
    else
        warn "systemd is not running; skipping service stop/disable"
    fi
fi

if [ -e "$UNIT_FILE" ] || [ -L "$UNIT_FILE" ]; then
    info "removing $UNIT_FILE"
    rm -f "$UNIT_FILE"
fi
# Symlink that 'systemctl enable' creates, in case disable could not run.
rm -f "$SYSTEMD_DIR/multi-user.target.wants/$SERVICE_NAME.service"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || warn "systemctl daemon-reload failed"
    systemctl reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
fi

# --- Binary ------------------------------------------------------------------

if [ -e "$BINARY" ] || [ -L "$BINARY" ]; then
    info "removing $BINARY"
    rm -f "$BINARY"
fi
rm -f "$PREFIX/bin/.$BIN_NAME.new"

# --- Data, logs, user and group ---------------------------------------------

if [ "$KEEP_CONFIG" -eq 1 ]; then
    info "keeping $CONFIG_DIR, $LOG_DIR and the tdns user (--keep-config)"
else
    if [ -e "$CONFIG_DIR" ] || [ -L "$CONFIG_DIR" ]; then
        info "removing $CONFIG_DIR"
        rm -rf "$CONFIG_DIR"
    fi
    if [ -e "$LOG_DIR" ] || [ -L "$LOG_DIR" ]; then
        info "removing $LOG_DIR"
        rm -rf "$LOG_DIR"
    fi

    if command -v getent >/dev/null 2>&1; then
        if getent passwd "$SERVICE_NAME" >/dev/null 2>&1; then
            info "removing user $SERVICE_NAME"
            if command -v userdel >/dev/null 2>&1; then
                userdel "$SERVICE_NAME" || warn "could not remove user $SERVICE_NAME"
            else
                warn "userdel not found; remove user $SERVICE_NAME manually"
            fi
        fi
        if getent group "$SERVICE_NAME" >/dev/null 2>&1; then
            info "removing group $SERVICE_NAME"
            if command -v groupdel >/dev/null 2>&1; then
                groupdel "$SERVICE_NAME" || warn "could not remove group $SERVICE_NAME"
            else
                warn "groupdel not found; remove group $SERVICE_NAME manually"
            fi
        fi
    else
        warn "getent not found; remove user and group $SERVICE_NAME manually if they exist"
    fi
fi

info "tdns uninstalled"
