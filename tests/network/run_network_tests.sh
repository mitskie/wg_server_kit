#!/usr/bin/env bash
# Сетевые тесты nftables (ТЗ2 §4.4) на РЕАЛЬНОМ сетевом стеке Linux:
# сетевые namespace + veth-интерфейсы, имитирующие wg0/awg0/WAN/LAN,
# правила генерирует и применяет сам продукт (wg-manager firewall apply).
#
# Проверяются фактическим трафиком: доступ в интернет через NAT, блокировка
# защищённых подсетей, запрет peer-to-peer, запрет межпротокольной
# маршрутизации, conntrack-сценарии, SSH, обратный трафик, идемпотентность
# применения, семантика нескольких base chains.
#
# Честно НЕ проверяется здесь (нет соответствующего окружения):
# реальный WireGuard/AmneziaWG handshake (нет модуля ядра в контейнере),
# поведение на реальной VPS, сохранение состояния после reboot.
# shellcheck shell=bash disable=SC2034 disable=SC2154

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
export TEST_LOG="${TEST_LOG:-$PROJECT_DIR/testlogs/network.log}"
export TEST_GROUP="network"

# shellcheck source=../lib/harness.sh
. "$SCRIPT_DIR/../lib/harness.sh"
ensure_root_or_userns "$@"

MISSING_BIN=0
need_bin nft "nftables"
need_bin ip "iproute2"
need_bin ping "генерация трафика"
need_bin python3 "UDP/TCP пробы"
if (( MISSING_BIN )); then
    t_notested "network-тесты" "нет nft/ip/ping/python3 — реальное испытание сетевого стека невозможно"
    t_done
fi
_log_line "INFO\tnft\t$(nft --version 2>/dev/null | head -n1)"
_log_line "INFO\tkernel\t$(uname -r)"
_log_line "INFO\tvirt\t$(systemd-detect-virt 2>/dev/null || echo unknown)"

WG_MGR="$PROJECT_DIR/server/wg-manager"

# --- служебные --------------------------------------------------------------
NS_CLI1=""; NS_CLI2=""; NS_EXT=""; NS_LAN=""
LISTENER_LOG="$(mktemp /tmp/net-listener.XXXXXX)"

ns_exec() {
    # ns_exec <PID> <команда...> — исполнение в namespace
    nsenter -t "$1" -n "${@:2}"
}

netns_setup() {
    # дочерние namespace-держатели
    for name in CLI1 CLI2 EXT LAN; do
        unshare -n sleep 600 >/dev/null 2>&1 &
        eval "NS_$name=\$!"
    done
    sleep 0.5

    # veth-пары в текущем (fw) namespace
    ip link add wan0 type veth peer name ext0
    ip link add wg0   type veth peer name cli0
    ip link add awg0  type veth peer name cli2a
    ip link add lan0  type veth peer name lanp

    # распределяем концы
    ip link set ext0  netns "$NS_EXT"
    ip link set cli0  netns "$NS_CLI1"
    ip link set cli2a netns "$NS_CLI2"
    ip link set lanp  netns "$NS_LAN"

    # fw (текущий ns): адреса и форвардинг
    ip addr add 198.51.100.1/30 dev wan0
    ip addr add 10.77.77.1/24 dev wg0
    ip addr add 10.77.78.1/24 dev awg0
    ip addr add 192.168.1.1/24 dev lan0
    ip addr add 192.169.10.1/24 dev lan0
    ip link set wan0 up; ip link set wg0 up; ip link set awg0 up; ip link set lan0 up; ip link set lo up
    sysctl -wq net.ipv4.ip_forward=1
    ip route add default via 198.51.100.2 dev wan0

    # ext (интернет)
    ns_exec "$NS_EXT" ip addr add 198.51.100.2/30 dev ext0
    ns_exec "$NS_EXT" ip link set ext0 up; ns_exec "$NS_EXT" ip link set lo up

    # cli1 (WireGuard-клиент)
    ns_exec "$NS_CLI1" ip addr add 10.77.77.5/24 dev cli0
    ns_exec "$NS_CLI1" ip link set cli0 up; ns_exec "$NS_CLI1" ip link set lo up
    ns_exec "$NS_CLI1" ip route add default via 10.77.77.1
    ns_exec "$NS_CLI1" ip route add 10.77.78.0/24 via 10.77.77.1
    ns_exec "$NS_CLI1" ip route add 192.168.1.0/24 via 10.77.77.1
    ns_exec "$NS_CLI1" ip route add 192.169.10.0/24 via 10.77.77.1

    # cli2 (AmneziaWG-клиент)
    ns_exec "$NS_CLI2" ip addr add 10.77.78.5/24 dev cli2a
    ns_exec "$NS_CLI2" ip link set cli2a up; ns_exec "$NS_CLI2" ip link set lo up
    ns_exec "$NS_CLI2" ip route add default via 10.77.78.1
    ns_exec "$NS_CLI2" ip route add 10.77.77.0/24 via 10.77.78.1
    ns_exec "$NS_CLI2" ip route add 192.168.1.0/24 via 10.77.78.1
    ns_exec "$NS_CLI2" ip route add 192.169.10.0/24 via 10.77.78.1

    # lan (защищённые сети)
    ns_exec "$NS_LAN" ip addr add 192.168.1.2/24 dev lanp
    ns_exec "$NS_LAN" ip addr add 192.169.10.2/24 dev lanp
    ns_exec "$NS_LAN" ip link set lanp up; ns_exec "$NS_LAN" ip link set lo up
    ns_exec "$NS_LAN" ip route add default via 192.168.1.1

    return 0
}

netns_cleanup() {
    # слушатели и держатели namespace
    [[ -n "${UDP_PID:-}" ]] && kill "$UDP_PID" 2>/dev/null
    [[ -n "${UDP2_PID:-}" ]] && kill "$UDP2_PID" 2>/dev/null
    [[ -n "${SSH_PID:-}" ]] && kill "$SSH_PID" 2>/dev/null
    [[ -n "${WG_PORT_PID:-}" ]] && kill "$WG_PORT_PID" 2>/dev/null
    for name in CLI1 CLI2 EXT LAN; do
        pid="$(eval "printf '%s' \"\${NS_$name:-}\"")"
        [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
    done
    rm -f "$LISTENER_LOG"
    return 0
}
trap netns_cleanup EXIT INT TERM

# --- среда продукта (тестовый $ROOT с конфигом) -----------------------------
FWROOT="$(mktemp -d /tmp/wgm-fwroot.XXXXXX)"
mkdir -p "$FWROOT/etc/wg-manager" "$FWROOT/run/wg-manager"
cat >"$FWROOT/etc/wg-manager/wg-manager.env" <<'ENV'
WG_IFACE=wg0
WG_PORT=51873
WG_SUBNET=10.77.77.0/24
WG_SERVER_IP=10.77.77.1
AWG_IFACE=awg0
AWG_PORT=51874
AWG_SUBNET=10.77.78.0/24
AWG_SERVER_IP=10.77.78.1
ENDPOINT_HOST=198.51.100.1
WAN_IFACE=wan0
SSH_PORT=2222
PROTECTED_NETS=192.169.10.0/24 192.168.1.0/24
FIREWALL_TABLE=wgmanager
BACKUP_ITER=100000
ENV
chmod 600 "$FWROOT/etc/wg-manager/wg-manager.env"

counter_packets() {
    # counter_packets <подстрока комментария> — текущий счётчик packets правила
    nft list table inet wgmanager 2>/dev/null \
        | grep -F "$1" | grep -oE 'counter packets [0-9]+' | grep -oE '[0-9]+' \
        | awk '{s+=$1} END {print s+0}' 2>/dev/null
}

netns_setup

# Возможность форвардинга: в этом контейнере net.ipv4.ip_forward может быть
# read-only (владелец — init user namespace). Если forwarding недоступен,
# пересылаемые (FORWARD-hook) проверки честно помечаются NOT TESTED.
FORWARD_OK=0
if [[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" == "1" ]]; then
    FORWARD_OK=1
else
    sysctl -wq net.ipv4.ip_forward=1 2>/dev/null || true
    if [[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" == "1" ]]; then
        FORWARD_OK=1
    fi
fi
if (( FORWARD_OK )); then
    t_ok "среда: пересылка пакетов ядром доступна (ip_forward=1)"
else
    t_notested "поведенческие проверки FORWARD-hook" "ip_forward не включается в этом контейнере (read-only sysctl)"
    t_notested "NAT/masquerade для VPN-подсетей" "требуется пересылка; проверяется приёмочными тестами на VPS"
    t_notested "изоляция подсетей/peer-to-peer/межпротокольные запреты реальным трафиком" "требуется пересылка; семантика правил проверена генерацией и входными цепочками"
fi

# ===========================================================================
# Предварительный трафик ДО применения правил (для conntrack-теста)
# ===========================================================================
UDP_PID=""
ns_exec "$NS_LAN" python3 -u -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.168.1.2", 5555))
s.settimeout(35)
sys.stderr = open("'"$LISTENER_LOG"'", "a", buffering=1)
try:
    for i in range(200):
        data, addr = s.recvfrom(2048)
        print("GOT:" + data.decode(), file=sys.stderr)
except Exception:
    pass
' &
UDP_PID=$!
sleep 1
# установка потока ДО правил (создаём conntrack-запись)
ns_exec "$NS_CLI1" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.77.77.5", 45555))
for i in range(3):
    s.sendto(b"pre%d" % i, ("192.168.1.2", 5555))
'
sleep 1
pre_count="$(grep -c '^GOT:' "$LISTENER_LOG" 2>/dev/null || echo 0)"
if (( FORWARD_OK )); then
    t_assert_eq "conntrack-сценарий: до правил поток доходит (проверка среды)" "3" "$pre_count"
    CONNTRACK_BASE_OK=1
else
    t_notested "conntrack-сценарий (установленный поток)" "среда не пересылает пакеты"
    CONNTRACK_BASE_OK=0
fi

# ===========================================================================
# Применение правил ПРОДУКТОМ (wg-manager firewall apply, режим with-awg)
# ===========================================================================
WG_MANAGER_ROOT="$FWROOT" bash "$WG_MGR" firewall apply --with-awg >"$FWROOT/out.log" 2>&1
rc_apply=$?
t_assert_rc "firewall: wg-manager firewall apply => rc=0" 0 "$rc_apply"
if (( rc_apply != 0 )); then
    cat "$FWROOT/out.log" >&2
    t_notested "все сетевые проверки" "firewall не применился — см. log"
    t_done
fi
# проверка структуры: запреты раньше разрешающих в файле правил
WG_MANAGER_ROOT="$FWROOT" bash "$WG_MGR" firewall ruleset --with-awg >"$FWROOT/ruleset.nft" 2>/dev/null
drop_line=$(grep -n 'no WG peer-to-peer' "$FWROOT/ruleset.nft" | head -n1 | cut -d: -f1)
masq_line=$(grep -n 'masquerade' "$FWROOT/ruleset.nft" | head -n1 | cut -d: -f1)
if [[ -n "$drop_line" && -n "$masq_line" && "$drop_line" -lt "$masq_line" ]]; then
    t_ok "firewall: порядок правил — запреты раньше разрешающих/NAT"
else
    t_fail "firewall: порядок правил" "drop@$drop_line masq@$masq_line"
fi
grep -q 'flush ruleset' "$FWROOT/ruleset.nft" \
    && t_fail "firewall: flush ruleset отсутствует в правилах" "найден" \
    || t_ok "firewall: flush ruleset отсутствует в правилах"
nft list ruleset 2>/dev/null | grep -q 'table inet wgmanager' \
    && t_ok "firewall: таблица wgmanager реально существует в ядре" \
    || t_fail "firewall: таблица wgmanager реально существует" "не найдена"

# ===========================================================================
# Основные поведенческие тесты
# ===========================================================================
ping_from() {
    # ping_from <PID-namespace> <ip> — rc ping
    ns_exec "$1" ping -c 1 -W 1 "$2" >/dev/null 2>&1
    return $?
}

# --- тесты с пересылкой (FORWARD) ---
if (( FORWARD_OK )); then
    if ping_from "$NS_CLI1" 198.51.100.2; then
        t_ok "сеть: WG-клиент → IPv4 интернет РАЗРЕШЕНО"
    else
        t_fail "сеть: WG-клиент → IPv4 интернет РАЗРЕШЕНО" "ping не проходит"
    fi

# T2: AWG-клиент -> Интернет
if ping_from "$NS_CLI2" 198.51.100.2; then
    t_ok "сеть: AWG-клиент → IPv4 интернет РАЗРЕШЕНО"
else
    t_fail "сеть: AWG-клиент → IPv4 интернет РАЗРЕШЕНО" "ping не проходит"
fi

# T3/T4: WG-клиент -> защищённые подсети ЗАПРЕЩЕНО (+ счётчики)
c1_before="$(counter_packets 'WG: protected LAN blocked')"
ping_from "$NS_CLI1" 192.168.1.2; rc=$?
c1_after="$(counter_packets 'WG: protected LAN blocked')"
if (( rc != 0 )) && (( c1_after > c1_before )); then
    t_ok "сеть: WG-клиент → 192.168.1.0/24 ЗАПРЕЩЕНО (счётчик +$(( c1_after - c1_before )))"
else
    t_fail "сеть: WG-клиент → 192.168.1.0/24 ЗАПРЕЩЕНО" "rc=$rc, счётчик $c1_before→$c1_after"
fi
ping_from "$NS_CLI1" 192.169.10.2; rc=$?
c1_after2="$(counter_packets 'WG: protected LAN blocked')"
if (( rc != 0 )) && (( c1_after2 > c1_after )); then
    t_ok "сеть: WG-клиент → 192.169.10.0/24 ЗАПРЕЩЕНО"
else
    t_fail "сеть: WG-клиент → 192.169.10.0/24 ЗАПРЕЩЕНО" "rc=$rc"
fi

# T5: AWG-клиент -> обе защищённые подсети ЗАПРЕЩЕНО
c2_before="$(counter_packets 'AWG: protected LAN blocked')"
ping_from "$NS_CLI2" 192.168.1.2; rc=$?
ping_from "$NS_CLI2" 192.169.10.2; rc2=$?
c2_after="$(counter_packets 'AWG: protected LAN blocked')"
if (( rc != 0 && rc2 != 0 )) && (( c2_after > c2_before )); then
    t_ok "сеть: AWG-клиент → обе локальные сети ЗАПРЕЩЕНО"
else
    t_fail "сеть: AWG-клиент → обе локальные сети ЗАПРЕЩЕНО" "rc=$rc/$rc2"
fi

# T6: WG peer-to-peer ЗАПРЕЩЕНО
p_before="$(counter_packets 'no WG peer-to-peer')"
ping_from "$NS_CLI1" 10.77.77.7; rc=$?
p_after="$(counter_packets 'no WG peer-to-peer')"
if (( rc != 0 )) && (( p_after > p_before )); then
    t_ok "сеть: WG-клиент → другой WG-клиент ЗАПРЕЩЕНО (счётчик +$(( p_after - p_before )))"
else
    t_fail "сеть: WG-клиент → другой WG-клиент ЗАПРЕЩЕНО" "rc=$rc, счётчик $p_before→$p_after"
fi

# T7: AWG peer-to-peer ЗАПРЕЩЕНО
a_before="$(counter_packets 'no AWG peer-to-peer')"
ping_from "$NS_CLI2" 10.77.78.7; rc=$?
a_after="$(counter_packets 'no AWG peer-to-peer')"
if (( rc != 0 )) && (( a_after > a_before )); then
    t_ok "сеть: AWG-клиент → другой AWG-клиент ЗАПРЕЩЕНО"
else
    t_fail "сеть: AWG-клиент → другой AWG-клиент ЗАПРЕЩЕНО" "rc=$rc"
fi

# T8: межпротокольная маршрутизация ЗАПРЕЩЕНО в обе стороны
x1_before="$(counter_packets 'no WG-to-AWG routing')"
ping_from "$NS_CLI1" 10.77.78.5; rc=$?
x1_after="$(counter_packets 'no WG-to-AWG routing')"
if (( rc != 0 )) && (( x1_after > x1_before )); then
    t_ok "сеть: WG-клиент → AWG-клиент ЗАПРЕЩЕНО"
else
    t_fail "сеть: WG-клиент → AWG-клиент ЗАПРЕЩЕНО" "rc=$rc, счётчик $x1_before→$x1_after"
fi
x2_before="$(counter_packets 'no AWG-to-WG routing')"
ping_from "$NS_CLI2" 10.77.77.5; rc=$?
x2_after="$(counter_packets 'no AWG-to-WG routing')"
if (( rc != 0 )) && (( x2_after > x2_before )); then
    t_ok "сеть: AWG-клиент → WG-клиент ЗАПРЕЩЕНО"
else
    t_fail "сеть: AWG-клиент → WG-клиент ЗАПРЕЩЕНО" "rc=$rc"
fi

# T9: conntrack-сценарий — уже установленный поток тоже блокируется
ns_exec "$NS_CLI1" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.77.77.5", 45555))
for i in range(3):
    s.sendto(b"post%d" % i, ("192.168.1.2", 5555))
'
sleep 1
post_count="$(grep -c '^GOT:' "$LISTENER_LOG" 2>/dev/null || echo 0)"
if [[ "$post_count" == "$pre_count" ]]; then
    t_ok "conntrack: установленный поток к защищённой сети блокируется (новые пакеты не доставлены)"
else
    t_fail "conntrack: установленный поток блокируется" "до правил=$pre_count, всего=$post_count (прорвались)"
fi

else
    :
fi

# --- тесты INPUT-hook (не требуют пересылки) ---
# T10: SSH и служебный порт доступны
SSH_PID=""
ns_exec "$NS_EXT" bash -c '
python3 -u -c "
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.2", 0))
" ' >/dev/null 2>&1
# слушаем SSH-порт в fw (текущем) namespace
python3 -u -c '
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.1", 2222))
s.listen(5)
s.settimeout(25)
import sys
open("'"$FWROOT"'/ssh-ok", "w").write("ready")
try:
    conn, addr = s.accept()
    open("'"$FWROOT"'/ssh-conn", "w").write("connected from %s" % (addr[0],))
    conn.close()
except Exception:
    pass
' &
SSH_PID=$!
sleep 1
ns_exec "$NS_EXT" python3 -c '
import socket
s = socket.socket(); s.settimeout(3)
try:
    s.connect(("198.51.100.1", 2222)); print("OK")
except Exception as e:
    print("FAIL", e); raise SystemExit(1)
' >/dev/null 2>&1
rc_ssh=$?
sleep 1
if (( rc_ssh == 0 )) && [[ -f "$FWROOT/ssh-conn" ]]; then
    t_ok "сеть: SSH-доступ к серверу работает после применения правил"
else
    t_fail "сеть: SSH-доступ работает" "rc=$rc_ssh, файл=$FWROOT/ssh-conn"
fi
kill "$SSH_PID" 2>/dev/null

# T11: UDP-порт WireGuard доступен (handshake-порт)
WG_PORT_PID=""
python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.51.100.1", 51873))
s.settimeout(25)
try:
    data, addr = s.recvfrom(2048)
    open("'"$FWROOT"'/wg-port-ok", "w").write(addr[0])
except Exception:
    pass
' &
WG_PORT_PID=$!
sleep 1
ns_exec "$NS_EXT" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"handshake-probe", ("198.51.100.1", 51873))
' 2>/dev/null
sleep 1
if [[ -f "$FWROOT/wg-port-ok" ]]; then
    t_ok "сеть: UDP 51873 (WireGuard handshake) доступен из WAN"
else
    t_fail "сеть: UDP 51873 доступен" "проба не дошла"
fi
kill "$WG_PORT_PID" 2>/dev/null

# T12: NAT (masquerade): источник на внешнем узле виден как адрес сервера
UDP2_PID=""
NAT_SKIP=0
(( FORWARD_OK )) || NAT_SKIP=1
ns_exec "$NS_EXT" python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.51.100.2", 7001))
s.settimeout(25)
try:
    data, addr = s.recvfrom(2048)
    open("'"$FWROOT"'/nat-src", "w").write(addr[0])
except Exception:
    pass
' &
UDP2_PID=$!
sleep 1
ns_exec "$NS_CLI1" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"nat-probe", ("198.51.100.2", 7001))
' 2>/dev/null
sleep 1
nat_src="$(cat "$FWROOT/nat-src" 2>/dev/null || echo none)"
kill "$UDP2_PID" 2>/dev/null
if (( NAT_SKIP )); then
    t_notested "NAT: masquerade (внешний узел видит адрес сервера)" "пересылка недоступна в этой среде"
else
    t_assert_eq "NAT: masquerade — внешний узел видит адрес сервера" "198.51.100.1" "$nat_src"
fi

# T13: идемпотентность применения (второй apply не дублирует правила)
WG_MANAGER_ROOT="$FWROOT" bash "$WG_MGR" firewall apply --with-awg >/dev/null 2>&1
rc_second=$?
t_assert_rc "firewall: повторное применение => rc=0 (идемпотентность)" 0 "$rc_second"
dup_count="$(nft list table inet wgmanager 2>/dev/null | grep -c 'no WG peer-to-peer')"
t_assert_eq "firewall: правила не дублируются при повторном применении" "1" "$dup_count"

# T14: accept в base chain с МЕНЬШИМ приоритетом НЕ отменяет drop в цепочке
# с большим приоритетом (тот же hook). Проверка на input-hook — пересылка не нужна.
nft add table inet tacc14 >/dev/null 2>&1
nft add chain inet tacc14 in_acc '{ type filter hook input priority -10; policy accept; }' >/dev/null 2>&1
nft add chain inet tacc14 in_drop '{ type filter hook input priority 0; policy accept; }' >/dev/null 2>&1
BC_PORT=$(( 20000 + RANDOM % 20000 ))
nft add rule inet tacc14 in_acc udp dport "$BC_PORT" counter accept >/dev/null 2>&1
nft add rule inet tacc14 in_drop udp dport "$BC_PORT" counter drop >/dev/null 2>&1
python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", '"$BC_PORT"'))
s.settimeout(2)
try:
    s.recvfrom(1024)
    open("'"$FWROOT"'/bc-got", "w").write("GOT")
except socket.timeout:
    pass
' &
BC_PID=$!
sleep 1
ns_exec "$NS_EXT" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"probe", ("198.51.100.1", '"$BC_PORT"'))
' 2>/dev/null
sleep 2
acc_cnt="$(nft list chain inet tacc14 in_acc 2>/dev/null | grep -oE 'counter packets [0-9]+' | grep -oE '[0-9]+' | head -n1)"
drop_cnt="$(nft list chain inet tacc14 in_drop 2>/dev/null | grep -oE 'counter packets [0-9]+' | grep -oE '[0-9]+' | head -n1)"
if [[ -f "$FWROOT/bc-got" ]]; then
    t_fail "base chains: accept не финален для других цепочек" "пакет доставлен несмотря на drop"
else
    if (( ${acc_cnt:-0} > 0 )) && (( ${drop_cnt:-0} > 0 )); then
        t_ok "base chains: обе цепочки посчитали пакет, drop финален (accept не обходит drop)"
    else
        t_fail "base chains: счётчики" "acc=$acc_cnt drop=$drop_cnt"
    fi
fi
kill "$BC_PID" 2>/dev/null
rm -f "$FWROOT/bc-got"
nft delete table inet tacc14 >/dev/null 2>&1

# T15: порядок правил внутри одной цепочки (механизм дефекта v1.0.0)
# отдельная таблица: accept-раньше-drop для того же критерия
nft add table inet ordertest >/dev/null 2>&1
nft add chain inet ordertest ord '{ type filter hook input priority -10; policy accept; }' >/dev/null 2>&1
python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 0))
open("'"$FWROOT"'/ord-port", "w").write(str(s.getsockname()[1]))
s.settimeout(2)
try:
    data, addr = s.recvfrom(1024)
    open("'"$FWROOT"'/ord-got", "w").write("GOT")
except socket.timeout:
    pass
' &
ORD_PID=$!
sleep 1
port_ord="$(cat "$FWROOT/ord-port")"
# accept первым, drop вторым: пакет принимается
nft add rule inet ordertest ord udp dport "$port_ord" counter accept >/dev/null 2>&1
nft add rule inet ordertest ord udp dport "$port_ord" counter drop >/dev/null 2>&1
ns_exec "$NS_EXT" python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'ord', ('198.51.100.1', $port_ord))
" 2>/dev/null
sleep 2
if [[ -f "$FWROOT/ord-got" ]]; then
    t_ok "порядок правил: accept раньше drop — пакет проходит (первое совпадение решает)"
else
    t_fail "порядок правил: accept раньше drop" "пакет не прошёл"
fi
rm -f "$FWROOT/ord-got"
# обратный порядок: drop первым — блокируется
nft flush chain inet ordertest ord >/dev/null 2>&1
nft add rule inet ordertest ord udp dport "$port_ord" counter drop >/dev/null 2>&1
nft add rule inet ordertest ord udp dport "$port_ord" counter accept >/dev/null 2>&1
ns_exec "$NS_EXT" python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'ord', ('198.51.100.1', $port_ord))
" 2>/dev/null
sleep 2
if [[ -f "$FWROOT/ord-got" ]]; then
    t_fail "порядок правил: drop раньше accept — блокируется" "пакет прошёл"
else
    t_ok "порядок правил: drop раньше accept — блокируется (дефект v1.0.0 устранён именно этим)"
fi
kill "$ORD_PID" 2>/dev/null
nft delete table inet ordertest >/dev/null 2>&1

# T16: fw remove (таблица удаляется, чужие не затрагиваются)
WG_MANAGER_ROOT="$FWROOT" bash "$WG_MGR" firewall remove >/dev/null 2>&1
rc_rm=$?
t_assert_rc "firewall: remove => rc=0" 0 "$rc_rm"
nft list table inet wgmanager >/dev/null 2>&1 \
    && t_fail "firewall: таблица удалена" "осталась" \
    || t_ok "firewall: таблица wgmanager удалена"

# --- честная фиксация ограничений (полный перечень приёмочных позиций ТЗ3 §6) --
# Пересылаемые позиции (FORWARD, NAT, conntrack, обе защищённые подсети,
# peer-to-peer, межпротокольная изоляция) при недоступности пересылки уже
# помечены NOT TESTED выше по ходу соответствующих тестов. Здесь фиксируются
# позиции, принципиально невыполнимые в стенде; все включены в ACCEPTANCE_VPS.md.
t_notested "реальный WireGuard handshake (туннель клиент↔сервер)" "в контейнере стенда нет модуля ядра wireguard"
t_notested "реальный AmneziaWG handshake (туннель клиент↔сервер, выбранное поколение)" "в контейнере стенда нет модуля ядра amneziawg"
t_notested "клиентское подключение через Android-приложение (официальный клиент AmneziaVPN/WireGuard)" "нет Android-устройства/эмулятора в среде разработки"
t_notested "работа после reboot (firewall и сервисы)" "перезагрузка недоступна в тестовом контейнере"
t_notested "поведение nftables 1.0.9 на Ubuntu Server 24.04/26.04" "в среде испытания nftables $(nft --version 2>/dev/null | grep -oE 'nftables v[0-9.]+' || echo 'иная версия')"

rm -rf "$FWROOT"
netns_cleanup
trap - EXIT INT TERM
t_done
