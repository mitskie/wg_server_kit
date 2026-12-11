#!/usr/bin/env bash
# Regression: runtime sync must be verified, not trusted only by exit code.
set -u
TEST_TMP="$(mktemp -d)"
run_tests() (
set -Eeuo pipefail
mkdir -p "$TEST_TMP/bin" "$TEST_TMP/state" "$TEST_TMP/stage"
export STATE_DIR="$TEST_TMP/state"
export PATH="$TEST_TMP/bin:$PATH"

cat >"$TEST_TMP/bin/ip" <<'MOCK'
#!/usr/bin/env bash
[[ "$1" == "link" && "$2" == "show" ]] && exit 0
exit 1
MOCK
cat >"$TEST_TMP/bin/wg" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == "show" ]] || exit 1
case "$3" in
  listen-port) cat "$STATE_DIR/port" ;;
  peers) [[ -f "$STATE_DIR/peers" ]] && cat "$STATE_DIR/peers" || : ;;
  allowed-ips) [[ -f "$STATE_DIR/allowed" ]] && cat "$STATE_DIR/allowed" || : ;;
  *) exit 1 ;;
esac
MOCK
chmod 700 "$TEST_TMP/bin/"*

cat >"$TEST_TMP/wg0.conf" <<'CONF'
[Interface]
Address = 10.77.77.1/24
ListenPort = 51873
PrivateKey = DUMMY

[Peer]
PublicKey = AAAA
AllowedIPs = 10.77.77.2/32

[Peer]
PublicKey = BBBB
AllowedIPs = 10.77.77.3/32, 192.168.10.0/24
CONF

printf '51873\n' >"$STATE_DIR/port"
printf 'AAAA\nBBBB\n' >"$STATE_DIR/peers"
printf 'AAAA\t10.77.77.2/32\nBBBB\t10.77.77.3/32,192.168.10.0/24\n' >"$STATE_DIR/allowed"

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$PROJECT_ROOT/server/lib/common.sh"
. "$PROJECT_ROOT/server/lib/clients.sh"
WG_IFACE=wg0

txn_runtime_verify wg "$TEST_TMP/wg0.conf"

# strip для staged-файла не должен вызывать wg-quick strip (он принимает iface,
# а не путь); удаляются только директивы wg-quick, поля WireGuard сохраняются.
cat >"$TEST_TMP/quick.conf" <<'CONF'
[Interface]
Address = 10.77.77.1/24
DNS = 1.1.1.1
MTU = 1380
Table = off
PreUp = /bin/true
ListenPort = 51873
PrivateKey = DUMMY

[Peer]
PublicKey = AAAA
AllowedIPs = 10.77.77.2/32
CONF
stripped="$(proto_strip_config wg "$TEST_TMP/quick.conf")"
for quick_key in Address DNS MTU Table PreUp; do
    if grep -q "^${quick_key}[[:space:]]*=" <<<"$stripped"; then
        printf 'FAIL: quick-only directive %s survived strip\n' "$quick_key" >&2
        exit 1
    fi
done
for protocol_key in ListenPort PrivateKey PublicKey AllowedIPs; do
    if ! grep -q "^${protocol_key}[[:space:]]*=" <<<"$stripped"; then
        printf 'FAIL: protocol directive %s was removed by strip\n' "$protocol_key" >&2
        exit 1
    fi
done

printf '45239\n' >"$STATE_DIR/port"
if txn_runtime_verify wg "$TEST_TMP/wg0.conf"; then
    printf 'FAIL: stale listen port was accepted\n' >&2
    exit 1
fi
printf '51873\n' >"$STATE_DIR/port"

printf 'AAAA\n' >"$STATE_DIR/peers"
if txn_runtime_verify wg "$TEST_TMP/wg0.conf"; then
    printf 'FAIL: missing peer was accepted\n' >&2
    exit 1
fi
printf 'AAAA\nBBBB\n' >"$STATE_DIR/peers"

printf 'AAAA\t10.77.77.99/32\nBBBB\t10.77.77.3/32,192.168.10.0/24\n' >"$STATE_DIR/allowed"
if txn_runtime_verify wg "$TEST_TMP/wg0.conf"; then
    printf 'FAIL: incorrect AllowedIPs was accepted\n' >&2
    exit 1
fi
printf 'PASS: runtime port, peer set and AllowedIPs verification\n'
)

run_tests
rc=$?
rm -rf "$TEST_TMP"
exit "$rc"
