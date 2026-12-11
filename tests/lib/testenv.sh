#!/usr/bin/env bash
# testenv.sh — подготовка тестовой среды менеджера (реальные инструменты, тестовый $ROOT)
# Использует только РЕАЛЬНЫЕ утилиты (wg, awg, openssl, tar) — никаких заглушек.
# shellcheck shell=bash disable=SC2034

TEST_SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_WGM="$TEST_SRC_DIR/../server/wg-manager"

# testenv_init <имя-окружения> — создаёт изолированный корень и возвращает путь
testenv_init() {
    TEST_ENV_NAME="$1"
    TEST_ROOT="$(mktemp -d /tmp/wg-manager-test.XXXXXX)"
    export WG_MANAGER_ROOT="$TEST_ROOT"
    mkdir -p "$TEST_ROOT/etc/wireguard" \
             "$TEST_ROOT/etc/wg-manager/registry" \
             "$TEST_ROOT/etc/amnezia/amneziawg" \
             "$TEST_ROOT/run/wg-manager" \
             "$TEST_ROOT/var/lib/wg-manager" \
             "$TEST_ROOT/var/log" \
             "$TEST_ROOT/root"
    chmod 700 "$TEST_ROOT/etc/wireguard" "$TEST_ROOT/etc/wg-manager" \
             "$TEST_ROOT/etc/wg-manager/registry" "$TEST_ROOT/etc/amnezia/amneziawg" \
             "$TEST_ROOT/run/wg-manager" "$TEST_ROOT/var/lib/wg-manager"
    # конфигурация менеджера (SSH/WAN заданы явно, как на реальном сервере)
    cat >"$TEST_ROOT/etc/wg-manager/wg-manager.env" <<ENV
WG_IFACE=wg0
WG_PORT=51873
WG_SUBNET=10.77.77.0/24
WG_SERVER_IP=10.77.77.1
AWG_IFACE=awg0
AWG_PORT=51874
AWG_SUBNET=10.77.78.0/24
AWG_SERVER_IP=10.77.78.1
ENDPOINT_HOST=198.51.100.10
WAN_IFACE=eth9
SSH_PORT=2222
PROTECTED_NETS=192.169.10.0/24 192.168.1.0/24
FIREWALL_TABLE=wgmanager
BACKUP_ITER=100000
ENV
    chmod 600 "$TEST_ROOT/etc/wg-manager/wg-manager.env"
    return 0
}

# testenv_wg_init — создаёт серверный ключ (РЕАЛЬНЫЙ wg genkey) и конфиг wg0
testenv_wg_init() {
    local key="$TEST_ROOT/run/wg-install.priv"
    (umask 077; wg genkey >"$key") || return 1
    local priv
    priv="$(cat "$key")"
    {
        printf '[Interface]\n'
        printf 'Address = 10.77.77.1/24\n'
        printf 'ListenPort = 51873\n'
        printf 'PrivateKey = %s\n' "$priv"
    } >"$TEST_ROOT/etc/wireguard/wg0.conf"
    chmod 600 "$TEST_ROOT/etc/wireguard/wg0.conf"
    rm -f -- "$key"
    printf '# wg-manager registry v1 (proto=wg) name\tip\tpubkey\tstatus\tallowed_ips\tdns\tkeepalive\tcreated\tupdated\n' \
        >"$TEST_ROOT/etc/wg-manager/registry/wg.tsv"
    chmod 600 "$TEST_ROOT/etc/wg-manager/registry/wg.tsv"
    return 0
}

# testenv_awg_init — параметры AWG через генератор менеджера и конфиг awg0 (РЕАЛЬНЫЙ awg genkey)
testenv_awg_init() {
    # параметры — реальной функцией генерации менеджера
    bash "$TEST_WGM" --help >/dev/null 2>&1 || true
    # генерируем напрямую через библиотеку (без install): отдельный вызов ниже
    local stage="$TEST_ROOT/run/awg-stage"
    mkdir -p "$stage"
    # используем менеджерную функцию через источник библиотеки
    # shellcheck source=../../server/lib/amneziawg.sh
    (
        # отдельный чистый шелл: подключаем только нужные библиотеки
        WG_MANAGER_ROOT="$TEST_ROOT"
        export WG_MANAGER_ROOT
        # минимальные переменные для common.sh
        # shellcheck disable=SC1091
        . "$TEST_SRC_DIR/../server/lib/common.sh"
        # shellcheck disable=SC1091
        . "$TEST_SRC_DIR/../server/lib/amneziawg.sh"
        wgm_default_config
        awg_params_generate >"$TEST_ROOT/run/awg-params.new" || exit 1
        awg_params_store "$TEST_ROOT/run/awg-params.new" || exit 1
        exit 0
    ) || return 1
    rm -f "$TEST_ROOT/run/awg-params.new"
    local key="$TEST_ROOT/run/awg-install.priv"
    (umask 077; awg genkey >"$key") || return 1
    local priv
    priv="$(cat "$key")"
    {
        printf '[Interface]\n'
        printf 'Address = 10.77.78.1/24\n'
        printf 'ListenPort = 51874\n'
        printf 'PrivateKey = %s\n' "$priv"
        printf 'Jc = %s\n' "$(sed -n 's/^jc=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
        printf 'Jmin = %s\n' "$(sed -n 's/^jmin=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
        printf 'Jmax = %s\n' "$(sed -n 's/^jmax=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
        printf 'S1 = %s\n' "$(sed -n 's/^s1=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
        printf 'S2 = %s\n' "$(sed -n 's/^s2=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
        printf 'H1 = %s\n' "$(sed -n 's/^h1=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
        printf 'H2 = %s\n' "$(sed -n 's/^h2=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
        printf 'H3 = %s\n' "$(sed -n 's/^h3=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
        printf 'H4 = %s\n' "$(sed -n 's/^h4=//p' "$TEST_ROOT/etc/wg-manager/awg-params")"
    } >"$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf"
    chmod 600 "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf"
    rm -f -- "$key"
    printf '# wg-manager registry v1 (proto=awg) name\tip\tpubkey\tstatus\tallowed_ips\tdns\tkeepalive\tcreated\tupdated\n' \
        >"$TEST_ROOT/etc/wg-manager/registry/awg.tsv"
    chmod 600 "$TEST_ROOT/etc/wg-manager/registry/awg.tsv"
    return 0
}

# wgm_run — вызов менеджера; печатае возвращаемый код; stdout/stderr в файлы
wgm_run() {
    WGM_STDOUT="$(mktemp /tmp/wgm-out.XXXXXX)"
    WGM_STDERR="$(mktemp /tmp/wgm-err.XXXXXX)"
    WGM_RC=0
    WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" "$@" >"$WGM_STDOUT" 2>"$WGM_STDERR" || WGM_RC=$?
    return "$WGM_RC"
}

wgm_run_confirm() {
    # wgm_run_confirm <yes|no> — установка ответа на подтверждающие вопросы
    WGM_STDOUT="$(mktemp /tmp/wgm-out.XXXXXX)"
    WGM_STDERR="$(mktemp /tmp/wgm-err.XXXXXX)"
    WGM_RC=0
    WG_MANAGER_ROOT="$TEST_ROOT" WGM_CONFIRM="$1" bash "$TEST_WGM" "${@:2}" >"$WGM_STDOUT" 2>"$WGM_STDERR" || WGM_RC=$?
    return "$WGM_RC"
}

testenv_cleanup() {
    [[ -n "${TEST_ROOT:-}" ]] && rm -rf "$TEST_ROOT"
    return 0
}
