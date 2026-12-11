#!/usr/bin/env bash
# Изолированные регрессионные тесты диагностики пересечения VPN-подсетей.
# Не требуют root, wg-tools, systemd или сетевых namespace.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
TEST_ROOT="$(mktemp -d /tmp/wg-diag-subnet.XXXXXX)"
trap 'rm -rf "$TEST_ROOT"' EXIT
mkdir -p "$TEST_ROOT/etc/wg-manager" "$TEST_ROOT/proc/sys/net/ipv4"
cat >"$TEST_ROOT/etc/wg-manager/wg-manager.env" <<'ENV'
WG_IFACE=wg0
WG_PORT=51873
WG_SUBNET=10.77.77.0/24
WG_SERVER_IP=10.77.77.1
AWG_IFACE=awg0
AWG_PORT=51874
AWG_SUBNET=10.77.78.0/24
AWG_SERVER_IP=10.77.78.1
WAN_IFACE=eth9
ENV
printf '1\n' >"$TEST_ROOT/proc/sys/net/ipv4/ip_forward"

run_diag() {
    local scenario="$1" output="$2"
    WG_MANAGER_ROOT="$TEST_ROOT" DIAG_TEST_CASE="$scenario" bash -c '
        . "$1/server/lib/common.sh"
        . "$1/server/lib/firewall.sh"
        . "$1/server/lib/diagnostics.sh"
        wgm_load_config
        ip() {
            [[ "$*" == "-4 -o addr show" ]] || return 0
            printf "%s\\n" \\
                "2: eth9 inet 192.0.2.10/24 brd 192.0.2.255 scope global eth9" \\
                "3: wg0 inet 10.77.77.1/24 scope global wg0" \\
                "4: awg0 inet 10.77.78.1/24 scope global awg0"
            case "$DIAG_TEST_CASE" in
                external) printf "%s\\n" "5: br-test inet 10.77.77.50/24 scope global br-test" ;;
                unexpected) printf "%s\\n" "3: wg0 inet 10.77.77.50/24 scope global secondary wg0" ;;
            esac
        }
        diag_network
    ' _ "$PROJECT_DIR" >"$output"
}

clean="$TEST_ROOT/clean.out"
external="$TEST_ROOT/external.out"
unexpected="$TEST_ROOT/unexpected.out"
run_diag clean "$clean"
if grep -Fq 'пересекается с VPN-подсетью' "$clean"; then
    printf 'FAIL: штатные адреса wg0/awg0 ошибочно отмечены как конфликт\n' >&2
    cat "$clean" >&2
    exit 1
fi
run_diag external "$external"
grep -Fq '10.77.77.50/24 на интерфейсе br-test пересекается с VPN-подсетью 10.77.77.0/24' "$external" || {
    printf 'FAIL: пересечение на стороннем интерфейсе не обнаружено\n' >&2
    cat "$external" >&2
    exit 1
}
run_diag unexpected "$unexpected"
grep -Fq '10.77.77.50/24 на интерфейсе wg0 пересекается с VPN-подсетью 10.77.77.0/24' "$unexpected" || {
    printf 'FAIL: дополнительный адрес на wg0 не обнаружен\n' >&2
    cat "$unexpected" >&2
    exit 1
}
printf 'PASS: штатные адреса игнорируются; реальные пересечения обнаруживаются (3 сценария)\n'
