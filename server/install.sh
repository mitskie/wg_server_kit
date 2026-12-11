#!/usr/bin/env bash
# install.sh — установка vpn-server-kit на Ubuntu Server 24.04/26.04 LTS
# Идемпотентна: повторный запуск не пересоздаёт ключи, не затирает клиентов
# и не трогает чужой firewall. Подробности: docs/INSTALLATION.md.
# shellcheck shell=bash
set -Eeuo pipefail
umask 077

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=lib/common.sh
. "$SRC_DIR/lib/common.sh"

say()   { printf '%s\n' "$*" >&2; }
step()  { printf '\n== %s ==\n' "$*" >&2; }

die_install() { printf 'УСТАНОВКА ПРЕРВАНА: %s\n' "$*" >&2; exit "${1:-1}"; }

install_files() {
    step "Установка файлов менеджера"
    install -D -m 700 "$SRC_DIR/wg-manager" /usr/local/sbin/wg-manager
    local f
    for f in common wireguard amneziawg firewall clients backup diagnostics; do
        install -D -m 700 "$SRC_DIR/lib/$f.sh" "/usr/local/lib/wg-manager/lib/$f.sh"
    done
    say "установлены: /usr/local/sbin/wg-manager, /usr/local/lib/wg-manager/lib/*.sh"
}

install_check_os() {
    step "Проверка ОС"
    local osr ver
    osr="/etc/os-release"
    [[ -r "$osr" ]] || die_install 1 "нет /etc/os-release"
    local os_id
    os_id="$(sed -n 's/^ID=//p' "$osr" | tr -d '"')"
    ver="$(sed -n 's/^VERSION_ID=//p' "$osr" | tr -d '"')"
    [[ "$os_id" == "ubuntu" ]] || die_install 1 "поддерживается Ubuntu; обнаружен ID=$os_id"
    case "$ver" in
        24.04|26.04) say "Ubuntu Server $ver LTS — поддерживаемая версия (ядро $(uname -r))" ;;
        *) die_install 1 "поддерживаются Ubuntu Server 24.04 LTS и 26.04 LTS; обнаружена VERSION_ID=$ver" ;;
    esac
    (( EUID == 0 )) || die_install 1 "запустите от root: sudo bash install.sh"
}

install_packages() {
    step "Установка пакетов (wireguard-tools, nftables, qrencode, openssl)"
    local pkgs="" need=0 p
    for p in wireguard-tools nftables qrencode openssl; do
        if ! command -v "$p" >/dev/null 2>&1; then
            pkgs+=" $p"; need=1
        fi
    done
    if (( need )); then
        say "устанавливаются:$pkgs"
        if ! apt-get update -y >/dev/null 2>&1; then
            die_install 1 "apt-get update не выполнен — проверьте доступ к сети/репозиториям"
        fi
        apt-get install -y $pkgs >/dev/null 2>&1 || die_install 1 "не удалось установить пакеты"
    fi
    for p in wg wg-quick nft qrencode openssl; do
        command -v "$p" >/dev/null 2>&1 || die_install 1 "после установки не найден $p"
    done
    say "инструменты на месте: wg $(wg --version 2>/dev/null | head -n1), $(nft --version 2>/dev/null | head -n1)"
}

install_detect_env() {
    step "Определение параметров сервера"
    WG_WAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}')"
    [[ -n "$WG_WAN_IP" ]] || die_install 1 "не удалось определить внешний IPv4 (нет маршрута?)"
    WG_WAN_IF="$(ip -4 route show default 2>/dev/null | head -n1 | grep -oE 'dev [^ ]+' | cut -d' ' -f2)"
    [[ -n "$WG_WAN_IF" ]] || die_install 1 "не удалось определить внешний интерфейс"
    WG_SSH_PORTS="$(ss -H -tlnp 2>/dev/null | awk '/sshd/ { n=split($4,a,":"); print a[n] }' | sort -u)"
    [[ -n "$WG_SSH_PORTS" ]] || die_install 1 "не удалось определить SSH-порт (sshd не слушает?) — firewall не будет применён вслепую"
    say "внешний IP: $WG_WAN_IP; интерфейс: $WG_WAN_IF; SSH-порт(ы): $(printf '%s ' $WG_SSH_PORTS)"
    if (( $(wc -w <<<"$WG_SSH_PORTS") > 1 )); then
        die_install 1 "sshd слушает несколько портов ($WG_SSH_PORTS); задайте SSH_PORT в /etc/wg-manager/wg-manager.env вручную и повторите установку"
    fi
    if [[ -n "${WGM_CONFIRM:-}" ]]; then
        say "автоматический режим: параметры приняты без вопросов"
    else
        confirm "Параметры верны? WAN=$WG_WAN_IF, SSH-порт=$(printf '%s' "$WG_SSH_PORTS")" || die_install 1 "установка отменена пользователем"
    fi
}

install_write_env() {
    step "Конфигурация менеджера"
    local env_file="/etc/wg-manager/wg-manager.env"
    if [[ -f "$env_file" ]]; then
        say "конфиг $env_file существует — не перезаписывается (обновите вручную при необходимости)"
        return 0
    fi
    mkdir -p /etc/wg-manager /etc/wg-manager/registry
    chmod 700 /etc/wg-manager /etc/wg-manager/registry
    {
        printf '# wg-manager environment (v1.5.7)\n'
        printf 'WG_IFACE=wg0\nWG_PORT=51873\nWG_SUBNET=10.77.77.0/24\nWG_SERVER_IP=10.77.77.1\n'
        printf 'AWG_IFACE=awg0\nAWG_PORT=51874\nAWG_SUBNET=10.77.78.0/24\nAWG_SERVER_IP=10.77.78.1\n'
        printf 'ENDPOINT_HOST=%s\n' "$WG_WAN_IP"
        printf 'WAN_IFACE=%s\n' "$WG_WAN_IF"
        printf 'SSH_PORT=%s\n' "$(printf '%s' "$WG_SSH_PORTS")"
        printf 'PROTECTED_NETS=192.169.10.0/24 192.168.1.0/24\n'
        printf 'FIREWALL_TABLE=wgmanager\n'
        printf 'BACKUP_ITER=600000\n'
    } >"$env_file"
    chmod 600 "$env_file"
    say "записан $env_file"
}

install_sysctl() {
    step "IPv4 forwarding (sysctl drop-in)"
    local f="/etc/sysctl.d/99-wg-manager.conf"
    if ! grep -q 'net.ipv4.ip_forward=1' "$f" 2>/dev/null; then
        printf '# wg-manager: маршрутизация для VPN-клиентов\nnet.ipv4.ip_forward=1\n' >"$f"
    fi
    if command -v sysctl >/dev/null 2>&1; then
        sysctl -p "$f" >/dev/null 2>&1 || warn "не удалось применить sysctl (применится после reboot)"
    fi
    [[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" == "1" ]] || die_install 1 "ip_forward не включился"
    say "net.ipv4.ip_forward=1"
}

install_wg_conf() {
    step "Серверный ключ и конфиг wg0"
    local conf="/etc/wireguard/wg0.conf"
    mkdir -p /etc/wireguard
    chmod 700 /etc/wireguard
    if [[ -f "$conf" ]]; then
        say "конфиг $conf существует — НЕ перезаписывается (существующая установка)"
        if ! grep -q '^PrivateKey' "$conf"; then
            die_install 1 "существующий $conf без PrivateKey — исправьте вручную или удалите конфиг"
        fi
        return 0
    fi
    local key="/run/wg-manager-install.priv.$$"
    (umask 077; wg genkey >"$key") || die_install 1 "не удалось сгенерировать серверный ключ"
    chmod 600 "$key"
    local priv
    priv="$(cat "$key")"
    local pub
    pub="$(printf '%s' "$priv" | wg pubkey)" || { rm -f "$key"; die_install 1 "не удалось вычислить публичный ключ"; }
    {
        printf '[Interface]\n'
        printf 'Address = 10.77.77.1/24\n'
        printf 'ListenPort = 51873\n'
        printf 'PrivateKey = %s\n' "$priv"
    } >"$conf.tmp.$$"
    chmod 600 "$conf.tmp.$$"
    mv -f "$conf.tmp.$$" "$conf"
    rm -f -- "$key"
    say "сгенерирована серверная пара ключей; публичный ключ: $pub"
    say "конфиг создан: $conf"
}

install_registry() {
    step "Реестр клиентов"
    local reg="/etc/wg-manager/registry/wg.tsv"
    if [[ -f "$reg" ]]; then
        say "реестр wg существует — не перезаписывается"
        return 0
    fi
    mkdir -p -m 700 /etc/wg-manager/registry
    printf '# wg-manager registry v1 (proto=wg) name\tip\tpubkey\tstatus\tallowed_ips\tdns\tkeepalive\tcreated\tupdated\n' >"$reg.tmp.$$"
    chmod 600 "$reg.tmp.$$"
    mv -f "$reg.tmp.$$" "$reg"
    say "реестр инициализирован: $reg"
}

install_firewall() {
    step "Firewall (nftables, собственная таблица wgmanager)"
    # wg-manager firewall apply сам проверяет чужие таблицы, определяет SSH-порт,
    # выполняет откат при ошибке и СОХРАНЯЕТ применённый ruleset в постоянную
    # конфигурацию /etc/wg-manager/firewall.ruleset (ТЗ7 §2.1) — именно из неё
    # правила восстанавливаются после перезагрузки
    bash "$SRC_DIR/wg-manager" firewall apply || die_install 1 "firewall не применён — см. диагностику выше; установка прервана до запуска интерфейса"
}

install_systemd_firewall() {
    step "Юнит wg-manager-firewall.service (восстановление правил после reboot)"
    # ТЗ7 §2.1: механизм повторного применения правил на КАЖДОЙ загрузке.
    # Порядок: сеть (network-online) -> firewall -> wg-quick@wg0/awg-quick@awg0
    # (Before= в юните). Drop-in wg-quick@wg0.service.d/50-wg-manager.conf
    # (Requires=wg-manager-firewall.service) не даст запустить VPN без правил.
    # Drop-in для awg-quick@awg0 устанавливается командой wg-manager install-awg
    # (экземпляр AWG появляется позже) и снимается wg-manager remove-awg.
    if command -v systemctl >/dev/null 2>&1; then
        install -D -m 644 "$SRC_DIR/systemd/wg-manager-firewall.service" \
            /etc/systemd/system/wg-manager-firewall.service \
            || die_install 1 "не удалось установить /etc/systemd/system/wg-manager-firewall.service"
        install -D -m 644 "$SRC_DIR/systemd/50-wg-manager.conf" \
            "/etc/systemd/system/wg-quick@${WG_IFACE:-wg0}.service.d/50-wg-manager.conf" \
            || die_install 1 "не удалось установить drop-in для wg-quick@${WG_IFACE:-wg0}.service"
        systemctl daemon-reload >/dev/null 2>&1 || warn "systemctl daemon-reload не выполнен — выполните вручную"
        systemctl enable wg-manager-firewall.service >/dev/null 2>&1 \
            || die_install 1 "не удалось включить wg-manager-firewall.service (вручную: systemctl enable wg-manager-firewall.service) — БЕЗ него правила не восстановятся после reboot"
        # старт сейчас же проверяет работоспособность boot-пути (идемпотентен:
        # повторно применяет уже сохранённый ruleset)
        if ! systemctl start wg-manager-firewall.service >/dev/null 2>&1 \
                || ! systemctl is-active --quiet wg-manager-firewall.service 2>/dev/null; then
            die_install 1 "wg-manager-firewall.service не работает (проверьте systemctl status wg-manager-firewall.service) — установка прервана: восстановление firewall после reboot не подтверждено"
        fi
        say "firewall будет восстановлен при каждой загрузке ДО запуска wg-quick@${WG_IFACE:-wg0} (и awg-quick@awg0 после install-awg)"
    else
        warn "systemd не найден — юнит wg-manager-firewall.service НЕ установлен; после reboot применяйте правила вручную: wg-manager firewall apply"
    fi
}

install_service() {
    step "Служба wg-quick@wg0 (запуск после reboot)"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable "wg-quick@${WG_IFACE:-wg0}" >/dev/null 2>&1 || warn "не удалось включить юнит (вручную: systemctl enable wg-quick@${WG_IFACE:-wg0})"
        if ! systemctl is-active --quiet "wg-quick@${WG_IFACE:-wg0}" 2>/dev/null; then
            systemctl start "wg-quick@${WG_IFACE:-wg0}" || die_install 1 "не удалось запустить wg0: journalctl -u wg-quick@${WG_IFACE:-wg0} -n 20"
        fi
    else
        warn "systemd не найден — интерфейс не поднят автоматически"
    fi
}

install_verify() {
    step "Проверка результата"
    ip link show dev wg0 >/dev/null 2>&1 || die_install 1 "интерфейс wg0 не появился"
    wg show wg0 >/dev/null 2>&1 || die_install 1 "wg show wg0 не работает"
    say "интерфейс wg0 поднят; порт UDP 51873; подсеть 10.77.77.0/24"
    say "дальнейшие шаги:"
    say "  1) wg-manager add wg ИМЯ --stdout > phone.conf   (конфиг на локальный компьютер)"
    say "  2) wg-manager add wg ИМЯ --qr                     (QR-код для мобильного клиента)"
    say "  3) wg-manager diagnose                             (контроль состояния)"
    say "  4) AmneziaWG (необязательно): wg-manager install-awg"
    say "ВАЖНО: не закрывайте текущую SSH-сессию; откройте ВТОРУЮ сессию и убедитесь, что доступ сохранился."
}

main_install() {
    install_check_os
    install_files
    install_packages
    install_detect_env
    install_write_env
    install_sysctl
    install_wg_conf
    install_registry
    install_firewall
    install_systemd_firewall
    install_service
    install_verify
    step "Установка завершена"
    say "версия менеджера: $WG_MANAGER_VERSION; AmneziaWG устанавливается отдельно; профиль выбирается по возможностям kernel module"
    exit 0
}

main_install "$@"
