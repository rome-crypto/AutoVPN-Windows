#!/bin/sh
set -eu
umask 077

src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$HOME"
base=.config/vpn-manager
units=.config/systemd/user
backups=.local/state/vpn-manager/backups
xray=
replace_units=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        --xray) [ "$#" -ge 2 ] || exit 2; xray=$2; shift ;;
        --replace-units) replace_units=yes ;;
        *) printf 'Usage: %s [--xray /absolute/path/to/xray] [--replace-units]\n' "$0" >&2; exit 2 ;;
    esac
    shift
done
for cmd in python3 curl sing-box systemctl flock; do
    command -v "$cmd" >/dev/null || { printf 'Missing dependency: %s\n' "$cmd" >&2; exit 1; }
done
if [ -n "$xray" ]; then
    case "$xray" in /*) ;; *) printf 'Use an absolute Xray path\n' >&2; exit 2 ;; esac
    [ -f "$xray" ] && [ -x "$xray" ] || { printf 'Xray is not executable\n' >&2; exit 1; }
elif [ ! -x "$base/bin/xray" ]; then
    printf 'Initial install requires --xray /absolute/path/to/xray\n' >&2
    exit 1
fi

mkdir -p "$base/bin" "$units" "$backups" .config/sing-box .local/bin
chmod 700 "$base" "$backups"
exec 9>>"$base/lock"
flock -xn 9 || { printf 'The manager is busy; wait for its current operation\n' >&2; exit 1; }

plan=$(mktemp -d)
trap 'rm -f -- "$plan/changes" "$plan/backup" "$plan/subscriptions.json"; rmdir -- "$plan"' EXIT
: > "$plan/changes"
: > "$plan/backup"
printf '[]\n' > "$plan/subscriptions.json"

queue() {
    source=$1 destination=$2 mode=$3 keep=${4:-no}
    if [ -L "$destination" ] || { [ -e "$destination" ] && [ ! -f "$destination" ]; }; then
        printf 'Expected a regular file: %s\n' "$destination" >&2
        exit 1
    fi
    if [ -f "$destination" ]; then
        if [ "$keep" = yes ] || cmp -s -- "$source" "$destination"; then
            return
        fi
        printf '%s\n' "$destination" >> "$plan/backup"
    fi
    printf '%s\t%s\t%s\n' "$source" "$destination" "$mode" >> "$plan/changes"
}

for name in manager.py runtime.py profiles.py health.py policy.py diagnostics.py; do
    queue "$src/$name" "$base/$name" 600
done
queue "$src/vpnctl" .local/bin/vpnctl 700
queue "$plan/subscriptions.json" "$base/subscriptions.json" 600 yes
if [ -n "$xray" ]; then
    queue "$xray" "$base/bin/xray" 700
fi
for name in sing-box.service vpn-xray.service vpn-manager.service vpn-manager.timer; do
    keep=yes
    [ "$replace_units" = no ] || keep=no
    queue "$src/systemd/$name" "$units/$name" 644 "$keep"
done

if [ ! -s "$plan/changes" ]; then
    printf 'AutoVPN is already installed. No files replaced.\n'
    exit 0
fi
if [ -f "$base/manager.py" ] &&
   systemctl --user is-active --quiet vpn-manager.timer vpn-manager.service; then
    printf 'Pause the VPN manager timer and wait for its current tick before upgrading.\n' >&2
    exit 1
fi
if [ -s "$plan/backup" ]; then
    for path in .config/sing-box/config.json "$base/xray.json" "$base/previous.json" \
                "$base/verified.json" "$base/subscriptions.json" "$base/stats.json"; do
        [ ! -f "$path" ] || printf '%s\n' "$path" >> "$plan/backup"
    done
    archive=$(mktemp "$backups/install-XXXXXXXX.tar")
    tar -cf "$archive" -T "$plan/backup"
    printf 'Backup: %s/%s\n' "$HOME" "$archive"
fi

tab=$(printf '\t')
while IFS="$tab" read -r source destination mode; do
    staged=$(mktemp "${destination}.XXXXXXXX")
    if ! install -m "$mode" -- "$source" "$staged" || ! mv -fT -- "$staged" "$destination"; then
        rm -f -- "$staged"
        exit 1
    fi
done < "$plan/changes"
printf 'AutoVPN files installed. See the Debian README for activation.\n'
