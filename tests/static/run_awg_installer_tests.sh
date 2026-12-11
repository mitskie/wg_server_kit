#!/usr/bin/env bash
# Регрессии установщика AWG: обнаружение PPA .list/.sources и проверка кандидатов.
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
export TEST_LOG="${TEST_LOG:-$PROJECT_DIR/testlogs/awg-installer.log}"
export TEST_GROUP="awg-installer"
. "$SCRIPT_DIR/../lib/harness.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf -- "$TMP_ROOT"' EXIT
. "$PROJECT_DIR/server/lib/common.sh"
. "$PROJECT_DIR/server/lib/amneziawg.sh"
WGM_ROOT="$TMP_ROOT"
mkdir -p "$TMP_ROOT/etc/apt/sources.list.d" "$TMP_ROOT/etc/wg-manager" "$TMP_ROOT/mockbin"

if awg_ppa_configured; then t_fail "PPA: отсутствующий источник не обнаруживается"; else t_ok "PPA: отсутствующий источник не обнаруживается"; fi
cat >"$TMP_ROOT/etc/apt/sources.list.d/amnezia.sources" <<'SRC'
Types: deb
URIs: https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/
Suites: resolute
Components: main
SRC
if awg_ppa_configured; then t_ok "PPA: активный deb822 .sources обнаруживается"; else t_fail "PPA: активный deb822 .sources обнаруживается"; fi
rm -f "$TMP_ROOT/etc/apt/sources.list.d/amnezia.sources"
cat >"$TMP_ROOT/etc/apt/sources.list.d/amnezia.list" <<'SRC'
deb https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu resolute main
SRC
if awg_ppa_configured; then t_ok "PPA: активный .list обнаруживается"; else t_fail "PPA: активный .list обнаруживается"; fi
cat >"$TMP_ROOT/etc/apt/sources.list.d/amnezia.list" <<'SRC'
# deb https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu resolute main
SRC
if awg_ppa_configured; then t_fail "PPA: закомментированный источник игнорируется"; else t_ok "PPA: закомментированный источник игнорируется"; fi
cat >"$TMP_ROOT/etc/apt/sources.list.d/amnezia.sources" <<'SRC'
Types: deb
URIs: https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/
Suites: resolute
Components: main
Enabled: no
SRC
if awg_ppa_configured; then t_fail "PPA: deb822 Enabled: no не считается активным"; else t_ok "PPA: deb822 Enabled: no не считается активным"; fi

cat >"$TMP_ROOT/mockbin/apt-cache" <<'MOCK'
#!/usr/bin/env bash
printf 'Package: %s\nCandidate: 1.2.3-test\n' "$2"
MOCK
chmod 755 "$TMP_ROOT/mockbin/apt-cache"
PATH="$TMP_ROOT/mockbin:$PATH"
if [[ "$(awg_package_candidate amneziawg-dkms)" == "1.2.3-test" ]]; then t_ok "APT: candidate package извлекается"; else t_fail "APT: candidate package извлекается"; fi
cat >"$TMP_ROOT/mockbin/apt-cache" <<'MOCK'
#!/usr/bin/env bash
printf 'Package: %s\nCandidate: (none)\n' "$2"
MOCK
if awg_package_candidate amneziawg-dkms >/dev/null; then t_fail "APT: отсутствующий candidate отвергается"; else t_ok "APT: отсутствующий candidate отвергается"; fi

INSTALLER="$PROJECT_DIR/server/lib/amneziawg.sh"
t_assert_file_contains "AWG installer: apt output is not redirected to /dev/null" "$INSTALLER" 'apt-get update || die'
t_assert_file_contains "AWG installer: explicit package set includes DKMS and meta-package" "$INSTALLER" 'apt-get install -y dkms amneziawg-dkms amneziawg-tools amneziawg'
t_assert_file_contains "AWG installer: DKMS status checked for running kernel" "$INSTALLER" 'dkms status -m amneziawg -k "$kver"'
t_assert_file_contains "AWG installer: module capability probe for 3.1 remains present" "$INSTALLER" 'awg_probe_kernel_profile "$requested"'
t_assert_file_contains "AWG 3.1 probe: RandomTrailers is the generation marker" "$INSTALLER" "grep -Eq '^RandomTrailers"
if grep -q "grep -Eq '\^DisableCookies" "$INSTALLER"; then
    t_fail "AWG 3.1 probe: DisableCookies is not a mandatory generation marker"
else
    t_ok "AWG 3.1 probe: DisableCookies is not a mandatory generation marker"
fi
t_assert_file_contains "AWG probe: strip errors are surfaced" "$INSTALLER" 'awg-quick strip "$conf" >"$stripped" 2>"$stage/strip.err"'
t_assert_file_contains "AWG probe: setconf errors are surfaced" "$INSTALLER" 'awg setconf "$probe" "$stripped" >/dev/null 2>"$stage/setconf.err"'
t_assert_file_contains "AWG probe: temporary interface cleanup is checked" "$INSTALLER" 'ip link del dev "$probe" >/dev/null 2>"$stage/ip-del.err"'


# Генерация/валидация всех документированных профилей без kernel module.
# Для 3.x подменяется только `awg genkey`; реальный setconf/probe этим не имитируется.
cat >"$TMP_ROOT/mockbin/awg" <<'MOCK'
#!/usr/bin/env bash
[[ "${1:-}" == "genkey" ]] || exit 1
printf '%s\n' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
MOCK
chmod 755 "$TMP_ROOT/mockbin/awg"
for generation in 1.0 1.5 2.0 3.0 3.1; do
    WG_MANAGER_PROTOCOL_AWG_GENERATION="$generation"
    profile="$TMP_ROOT/profile-$generation"
    rendered="$TMP_ROOT/render-$generation"
    if awg_params_generate >"$profile" && awg_params_validate_file "$profile" && \
       cp "$profile" "$(wgm_awg_params)" && awg_render_interface_params >"$rendered"; then
        case "$generation" in
            2.0) grep -q '^S3 = ' "$rendered" && grep -q '^H1 = .*-' "$rendered" || { t_fail "AWG profile $generation: S3/S4 and H ranges"; continue; } ;;
            3.0) grep -q '^HeaderProtectionKey = ' "$rendered" && ! grep -q '^RandomTrailers = ' "$rendered" || { t_fail "AWG profile $generation: 3.0 fields"; continue; } ;;
            3.1) grep -q '^HeaderProtectionKey = ' "$rendered" && grep -q '^RandomTrailers = on$' "$rendered" && ! grep -q '^DisableCookies = ' "$rendered" || { t_fail "AWG profile $generation: 3.1 fields"; continue; } ;;
        esac
        t_ok "AWG profile $generation: generate + validate + render"
    else
        t_fail "AWG profile $generation: generate + validate + render"
    fi
done

# Mocked round-trip of the kernel capability probe. The showconf deliberately
# omits DisableCookies: that independent optional switch must not reject 3.1.
cat >"$TMP_ROOT/mockbin/awg" <<'MOCK'
#!/usr/bin/env bash
case "${1:-}" in
    genkey) printf '%s\n' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' ;;
    setconf)
        if [[ "${MOCK_AWG_FAIL_SETCONF:-0}" == "1" ]]; then
            printf '%s\n' 'mock kernel rejected parameter' >&2
            exit 1
        fi
        [[ -n "${3:-}" && -f "$3" ]] || { printf "missing config filename\n" >&2; exit 2; }
        cat "$3" >/dev/null
        ;;
    showconf)
        printf '%s\n' \
            'HeaderProtectionKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' \
            'RandomTrailers = true'
        ;;
    *) exit 2 ;;
esac
MOCK
cat >"$TMP_ROOT/mockbin/awg-quick" <<'MOCK'
#!/usr/bin/env bash
[[ "${1:-}" == "strip" ]] || exit 2
cat "$2"
MOCK
cat >"$TMP_ROOT/mockbin/ip" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$MOCK_IP_LOG"
exit 0
MOCK
chmod 755 "$TMP_ROOT/mockbin/awg" "$TMP_ROOT/mockbin/awg-quick" "$TMP_ROOT/mockbin/ip"
export MOCK_IP_LOG="$TMP_ROOT/ip.log"
if awg_probe_kernel_profile 3.1; then
    t_ok "AWG 3.1 probe: succeeds when RandomTrailers is present and optional DisableCookies is absent"
else
    t_fail "AWG 3.1 probe: succeeds when RandomTrailers is present and optional DisableCookies is absent"
fi
if MOCK_AWG_FAIL_SETCONF=1 awg_probe_kernel_profile 3.1 >"$TMP_ROOT/probe.out" 2>"$TMP_ROOT/probe.err"; then
    t_fail "AWG probe: setconf failure is surfaced as failure"
elif grep -q 'awg setconf отклонил параметры ядром: mock kernel rejected parameter' "$TMP_ROOT/probe.err" && \
     grep -q 'link del dev awgp' "$MOCK_IP_LOG"; then
    t_ok "AWG probe: setconf error is reported and temporary interface cleanup runs"
else
    t_fail "AWG probe: setconf error is reported and temporary interface cleanup runs"
fi

WG_MANAGER_PROTOCOL_AWG_GENERATION="1.5"
profile="$TMP_ROOT/profile-1.5-cps"
awg_params_generate >"$profile"
printf 'i1=<r 148>\n' >>"$profile"
if awg_params_validate_file "$profile" && cp "$profile" "$(wgm_awg_params)" && \
   awg_render_client_cps_params >"$TMP_ROOT/cps-client" && awg_render_interface_params >"$TMP_ROOT/cps-server" && \
   grep -Fq 'I1 = <r 148>' "$TMP_ROOT/cps-client" && ! grep -q '^I1 = ' "$TMP_ROOT/cps-server"; then
    t_ok "AWG 1.5 CPS: I1 рендерится клиенту, но не серверу"
else
    t_fail "AWG 1.5 CPS: I1 рендерится клиенту, но не серверу"
fi

# Regression: awg-quick validates staged conf.new only when presented under the
# interface config name awg0.conf. The source staged file must remain untouched.
WG_MANAGER_PROTOCOL_AWG_GENERATION=3.1
export WG_MANAGER_PROTOCOL_AWG_GENERATION
profile="$TMP_ROOT/profile-3.1-validation"
awg_params_generate >"$profile"
cp "$profile" "$(wgm_awg_params)"
mkdir -p "$(dirname "$(wgm_awg_conf)")" "$TMP_ROOT/stage"
printf '%s\n' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' >"$TMP_ROOT/server.key"
{
    printf '[Interface]\nAddress = 10.77.78.1/24\nListenPort = 51874\nPrivateKey = %s\n' \
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
    awg_render_interface_params
} >"$(wgm_awg_conf)"
AWG_SERVER_IP=10.77.78.1
AWG_PORT=51874
export AWG_SERVER_IP AWG_PORT
cat >"$TMP_ROOT/mockbin/awg-quick" <<'MOCK'
#!/usr/bin/env bash
[[ "${1:-}" == strip && "$(basename "${2:-}")" == awg0.conf && -f "${2:-}" ]] || {
    printf 'expected strip of awg0.conf, got: %s\n' "${2:-}" >&2
    exit 2
}
# Ensure the copied file contains the generation 3.1 profile.
grep -q '^RandomTrailers = on$' "$2"
MOCK
chmod 755 "$TMP_ROOT/mockbin/awg-quick"
cat >"$TMP_ROOT/stage/conf.new" <<CONF
[Interface]
Address = 10.77.78.1/24
ListenPort = 51874
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
$(awg_render_interface_params)
CONF
if awg_conf_structure_check "$TMP_ROOT/stage/conf.new"; then
    t_ok "AWG config validation: staged conf.new is checked as awg0.conf"
else
    t_fail "AWG config validation: staged conf.new is checked as awg0.conf"
fi
[[ -f "$TMP_ROOT/stage/conf.new" ]] && t_ok "AWG config validation: source staging file is preserved" || \
    t_fail "AWG config validation: source staging file is preserved"

t_done
