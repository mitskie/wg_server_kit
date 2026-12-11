#!/usr/bin/env bash
# Безопасное обновление только CLI/библиотек wg-manager без переустановки VPN.
set -Eeuo pipefail
umask 077

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_SRC="$SRC_DIR/lib"
[[ $EUID -eq 0 ]] || { printf 'upgrade.sh: запустите от root: sudo bash server/upgrade.sh\n' >&2; exit 1; }
[[ -f /etc/wg-manager/wg-manager.env ]] || {
    printf 'upgrade.sh: /etc/wg-manager/wg-manager.env не найден — сначала выполните установку.\n' >&2
    exit 1
}
[[ -f /usr/local/sbin/wg-manager ]] || {
    printf 'upgrade.sh: установленный /usr/local/sbin/wg-manager не найден.\n' >&2
    exit 1
}
for f in common wireguard amneziawg firewall clients backup diagnostics; do
    [[ -f "$LIB_SRC/$f.sh" ]] || { printf 'upgrade.sh: нет исходника %s.sh\n' "$f" >&2; exit 1; }
done

# shellcheck source=lib/common.sh
. "$LIB_SRC/common.sh"
wgm_load_config
wgm_lock

BACKUP_DIR="/var/backups/wg-manager/upgrade-$(date '+%Y%m%d-%H%M%S')-$$"
mkdir -p -m 700 "$BACKUP_DIR/usr/local/sbin" "$BACKUP_DIR/usr/local/lib/wg-manager/lib"
chmod 700 /var/backups/wg-manager "$BACKUP_DIR" 2>/dev/null || :
cp -a /usr/local/sbin/wg-manager "$BACKUP_DIR/usr/local/sbin/wg-manager"
for f in common wireguard amneziawg firewall clients backup diagnostics; do
    if [[ -f "/usr/local/lib/wg-manager/lib/$f.sh" ]]; then
        cp -a "/usr/local/lib/wg-manager/lib/$f.sh" "$BACKUP_DIR/usr/local/lib/wg-manager/lib/$f.sh"
    else
        : >"$BACKUP_DIR/usr/local/lib/wg-manager/lib/.missing-$f"
    fi
done

rollback() {
    install -D -m 700 "$BACKUP_DIR/usr/local/sbin/wg-manager" /usr/local/sbin/wg-manager || return 1
    local f
    for f in common wireguard amneziawg firewall clients backup diagnostics; do
        if [[ -f "$BACKUP_DIR/usr/local/lib/wg-manager/lib/.missing-$f" ]]; then
            rm -f "/usr/local/lib/wg-manager/lib/$f.sh" || return 1
        elif [[ -f "$BACKUP_DIR/usr/local/lib/wg-manager/lib/$f.sh" ]]; then
            install -D -m 700 "$BACKUP_DIR/usr/local/lib/wg-manager/lib/$f.sh" "/usr/local/lib/wg-manager/lib/$f.sh" || return 1
        fi
    done
    return 0
}

if ! install -D -m 700 "$SRC_DIR/wg-manager" /usr/local/sbin/wg-manager; then
    rollback || printf 'CRITICAL: rollback не завершился; предыдущая версия сохранена в %s\n' "$BACKUP_DIR" >&2
    exit 1
fi
for f in common wireguard amneziawg firewall clients backup diagnostics; do
    if ! install -D -m 700 "$LIB_SRC/$f.sh" "/usr/local/lib/wg-manager/lib/$f.sh"; then
        rollback || printf 'CRITICAL: rollback не завершился; предыдущая версия сохранена в %s\n' "$BACKUP_DIR" >&2
        exit 1
    fi
done

if ! bash -n /usr/local/sbin/wg-manager; then
    rollback || printf 'CRITICAL: rollback не завершился; предыдущая версия сохранена в %s\n' "$BACKUP_DIR" >&2
    exit 1
fi
for f in common wireguard amneziawg firewall clients backup diagnostics; do
    if ! bash -n "/usr/local/lib/wg-manager/lib/$f.sh"; then
        rollback || printf 'CRITICAL: rollback не завершился; предыдущая версия сохранена в %s\n' "$BACKUP_DIR" >&2
        exit 1
    fi
done
if ! /usr/local/sbin/wg-manager version; then
    rollback || printf 'CRITICAL: rollback не завершился; предыдущая версия сохранена в %s\n' "$BACKUP_DIR" >&2
    exit 1
fi

printf 'Обновлён только код wg-manager. WireGuard/AmneziaWG не перезапускались; конфиги, реестр, firewall и ключи не изменялись.\n'
printf 'Резервная копия предыдущего кода: %s\n' "$BACKUP_DIR"
