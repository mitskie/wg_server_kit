#!/usr/bin/env bash
# Unit-тесты (ТЗ2 §4.2): CLI и аргументы, PersistentKeepalive, реестр,
# IP/DNS/AllowedIPs, AWG-параметры поколений 1.0/1.5/2.0/3.x, криптосхема backup,
# откат файлового уровня при сбоях, exit-коды.
# Все ключи генерируются РЕАЛЬНЫМИ утилитами wg/awg; заглушки используются
# ТОЛЬКО для инжекции сбоев (см. тесты rollback-*).
# shellcheck shell=bash disable=SC2034 disable=SC2154

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
export TEST_LOG="${TEST_LOG:-$PROJECT_DIR/testlogs/unit.log}"
export TEST_GROUP="unit"

# shellcheck source=../lib/harness.sh
. "$SCRIPT_DIR/../lib/harness.sh"
ensure_root_or_userns "$@"

MISSING_BIN=0
need_bin wg "генерация/проверка ключей WireGuard"
need_bin wg-quick "валидация конфигураций"
need_bin openssl "криптосхема backup"
if (( MISSING_BIN )); then
    t_notested "unit-тесты" "отсутствуют базовые утилиты (wg/wg-quick/openssl)"
    t_done
fi
HAVE_AWG=1; need_bin awg "инструменты AmneziaWG" || HAVE_AWG=0

# shellcheck source=../lib/testenv.sh
. "$SCRIPT_DIR/../lib/testenv.sh"

log_note() { printf '%s\n' "$*" >>"$TEST_LOG"; }
log_note "INFO\twg\t$(wg --version 2>/dev/null | head -n1)"
log_note "INFO\twg-quick\t$(wg-quick --help 2>&1 | head -n1 | grep -o 'wg-quick.*' || echo present)"
log_note "INFO\topenssl\t$(openssl version)"
[[ $HAVE_AWG -eq 1 ]] && log_note "INFO\tawg\t$(awg --version 2>/dev/null | head -n1)"

# ===========================================================================
# Группа 1. CLI: обработка аргументов (замечание аудита §3.4)
# ===========================================================================
testenv_init "cli"
testenv_wg_init

# --- 1.1 главный случай аудита: 'wg-manager add wg' без имени ---
wgm_run add wg
t_assert_rc "CLI: add wg (без NAME) => rc=2" 2 "$WGM_RC"
t_assert_file_not_contains "CLI: add wg без NAME — нет unbound variable" "$WGM_STDERR" "unbound variable"

# --- 1.2 все команды без обязательных аргументов ---
for args in \
    "add" "add wg" "add awg" "add badproto x" "add wg x --unknown-opt" \
    "add wg x --ip" "add wg x --dns" "add wg x --allowed-ips" "add wg x --keepalive" \
    "list badproto" "list wg extra" \
    "show" "show wg" "show badproto" "show wg missing-name" "show wg x extra" \
    "renew" "renew wg" "renew wg x --bad" \
    "disable" "disable wg" "disable badproto x" "disable wg" \
    "enable" "enable wg" "enable badproto x" \
    "remove" "remove wg" "remove wg missingname extra" \
    "firewall badsubcmd" "firewall apply --badopt" \
    "restore" "restore /nonexistent.wgmb" \
    "rebuild badproto" "rebuild wg extra" \
    "status extra-arg" "diagnose extra-arg" \
    "backup x y z" \
    "" ; do
    # shellcheck disable=SC2086
    wgm_run $args
    t_assert_rc "CLI: '$args' без/с лишними аргументами => rc=2" 2 "$WGM_RC"
done

# пустая строка как аргумент (специальные символы)
wgm_run add wg ""
t_assert_rc "CLI: add wg '' (пустое имя) => rc=2" 2 "$WGM_RC"
wgm_run add wg "имя с пробелами"
t_assert_rc "CLI: имя с пробелами => rc=2" 2 "$WGM_RC"
wgm_run add wg "../etc-passwd"
t_assert_rc "CLI: имя с path-подобным значением => rc=2" 2 "$WGM_RC"
wgm_run add wg $'\t'
t_assert_rc "CLI: имя из табуляции => rc=2" 2 "$WGM_RC"

# --- 1.3 неизвестная команда/опции ---
wgm_run totally-unknown
t_assert_rc "CLI: неизвестная команда => rc=2" 2 "$WGM_RC"
wgm_run --badopt
t_assert_rc "CLI: неизвестная опция менеджера => rc=2" 2 "$WGM_RC"

# --- 1.4 валидные вызовы ---
wgm_run version
t_assert_rc "CLI: version => rc=0" 0 "$WGM_RC"
t_assert_file_contains "CLI: version выводит номер" "$WGM_STDOUT" "wg-manager 1.5.0"
wgm_run help
t_assert_rc "CLI: help => rc=0" 0 "$WGM_RC"
t_assert_file_contains "CLI: help содержит коды выхода" "$WGM_STDOUT" "Коды выхода"
wgm_run status
t_assert_rc "CLI: status (без клиентов) => rc=0" 0 "$WGM_RC"
wgm_run list
t_assert_rc "CLI: list (пустой) => rc=0" 0 "$WGM_RC"
wgm_run list wg
t_assert_rc "CLI: list wg (пустой) => rc=0" 0 "$WGM_RC"

testenv_cleanup

# ===========================================================================
# Группа 2. PersistentKeepalive (замечание аудита §3.2)
# ===========================================================================
testenv_init "keepalive"
testenv_wg_init

conf_field() { sed -n "s/^$2 = //p" "$1" | tail -n1; }

# 2.1 отсутствие по умолчанию
wgm_run add wg ka-default --stdout
t_assert_rc "keepalive: add без --keepalive => rc=0" 0 "$WGM_RC"
t_assert_file_not_contains "keepalive: строки нет по умолчанию (выдача)" "$WGM_STDOUT" "PersistentKeepalive"
t_assert_file_not_contains "keepalive: строки нет в серверном конфиге" "$TEST_ROOT/etc/wireguard/wg0.conf" "PersistentKeepalive"

# 2.2 явное значение 25
wgm_run add wg ka-25 --keepalive 25 --stdout
t_assert_rc "keepalive: --keepalive 25 => rc=0" 0 "$WGM_RC"
grep -q '^PersistentKeepalive = 25$' "$WGM_STDOUT" \
    && t_ok "keepalive: явно заданное 25 присутствует в выдаче" \
    || t_fail "keepalive: явно заданное 25 присутствует в выдаче" "$(grep Keepalive "$WGM_STDOUT" || echo 'строка отсутствует')"

# 2.3 другое допустимое значение
wgm_run add wg ka-120 --keepalive 120 --stdout
t_assert_rc "keepalive: --keepalive 120 => rc=0" 0 "$WGM_RC"
t_assert_file_contains "keepalive: значение 120 в выдаче" "$WGM_STDOUT" "PersistentKeepalive = 120"

# 2.4 недопустимые значения
for bad in 0 65536 -5 abc 25x "2 5" 000025; do
    wgm_run add wg "ka-bad" --keepalive "$bad" --stdout
    t_assert_rc "keepalive: '$bad' отклонено => rc=2" 2 "$WGM_RC"
done

# 2.5 сохранение при повторной генерации (renew)
wgm_run renew wg ka-25 --stdout
t_assert_rc "keepalive: renew сохраняет записанное значение => rc=0" 0 "$WGM_RC"
t_assert_file_contains "keepalive: renew выдаёт профиль со значением 25" "$WGM_STDOUT" "PersistentKeepalive = 25"
# в реестре значение сохраняется
reg_line="$(awk -F'\t' '$1=="ka-25"' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
[[ "$(awk -F'\t' '$1=="ka-25"{print $7}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")" == "25" ]] \
    && t_ok "keepalive: значение 25 хранится в реестре" \
    || t_fail "keepalive: значение 25 хранится в реестре" "$reg_line"
# а для клиента по умолчанию — пустое
[[ "$(awk -F'\t' '$1=="ka-default"{print $7}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")" == "" ]] \
    && t_ok "keepalive: пустое значение в реестре по умолчанию" \
    || t_fail "keepalive: пустое значение в реестре по умолчанию"

testenv_cleanup

# ===========================================================================
# Группа 3. Клиент: IP/DNS/AllowedIPs/структура конфига
# ===========================================================================
testenv_init "clients"
testenv_wg_init

# 3.1 автоматическое назначение IP (первый свободный = .2, затем .3)
wgm_run add wg auto1 --stdout >/dev/null
t_assert_rc "клиент: add auto1 => rc=0" 0 "$WGM_RC"
wgm_run add wg auto2 --stdout >/dev/null
t_assert_rc "клиент: add auto2 => rc=0" 0 "$WGM_RC"
ip1="$(awk -F'\t' '$1=="auto1"{print $2}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
ip2="$(awk -F'\t' '$1=="auto2"{print $2}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
t_assert_eq "клиент: auto1 получил 10.77.77.2" "10.77.77.2" "$ip1"
t_assert_eq "клиент: auto2 получил 10.77.77.3" "10.77.77.3" "$ip2"

# 3.2 ручное назначение
wgm_run add wg manual --ip 10.77.77.50 --stdout >/dev/null
t_assert_rc "клиент: add с ручным IP => rc=0" 0 "$WGM_RC"
t_assert_eq "клиент: ручной IP сохранён" "10.77.77.50" \
    "$(awk -F'\t' '$1=="manual"{print $2}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"

# 3.3 дублирование имени / IP / некорректный IP / вне подсети / адрес сервера
wgm_run add wg auto1 --stdout
t_assert_rc "клиент: дубликат имени => rc=2" 2 "$WGM_RC"
wgm_run add wg dup-ip --ip 10.77.77.2 --stdout
t_assert_rc "клиент: дубликат IP => rc=2" 2 "$WGM_RC"
wgm_run add wg badip --ip 10.77.77.999 --stdout
t_assert_rc "клиент: некорректный IP => rc=2" 2 "$WGM_RC"
wgm_run add wg outnet --ip 10.66.0.5 --stdout
t_assert_rc "клиент: IP вне подсети => rc=2" 2 "$WGM_RC"
wgm_run add wg srvip --ip 10.77.77.1 --stdout
t_assert_rc "клиент: адрес сервера отклонён => rc=2" 2 "$WGM_RC"

# 3.4 DNS необязателен
wgm_run add wg nodns --stdout >/dev/null
wgm_run show wg nodns
t_assert_rc "клиент: show без DNS => rc=0" 0 "$WGM_RC"
t_assert_file_contains "клиент: show подтверждает отсутствие DNS" "$WGM_STDOUT" "строка DNS отсутствует"
wgm_run add wg withdns --dns 1.1.1.1 --stdout >/dev/null
dns_conf="$(mktemp)"
# повторная выдача конфига невозможна (ключ не хранится) — проверяем реестр:
t_assert_eq "клиент: DNS сохранён в реестре" "1.1.1.1" \
    "$(awk -F'\t' '$1=="withdns"{print $6}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
rm -f "$dns_conf"
wgm_run add wg baddns --dns 999.999.1.1 --stdout
t_assert_rc "клиент: некорректный DNS => rc=2" 2 "$WGM_RC"

# 3.5 AllowedIPs
t_assert_eq "клиент: AllowedIPs по умолчанию 0.0.0.0/0" "0.0.0.0/0" \
    "$(awk -F'\t' '$1=="auto1"{print $5}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
wgm_run add wg split --allowed-ips 10.5.0.0/16,192.168.0.0/16 --stdout
t_assert_rc "клиент: пользовательские AllowedIPs => rc=0" 0 "$WGM_RC"
t_assert_eq "клиент: пользовательские AllowedIPs сохранены" "10.5.0.0/16,192.168.0.0/16" \
    "$(awk -F'\t' '$1=="split"{print $5}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
wgm_run add wg badallowed --allowed-ips "not-a-cidr" --stdout
t_assert_rc "клиент: некорректные AllowedIPs => rc=2" 2 "$WGM_RC"

# 3.6 структура выданного конфига и ключи
wgm_run add wg struct --dns 1.1.1.1,8.8.8.8 --stdout
t_assert_rc "клиент: add для структурной проверки => rc=0" 0 "$WGM_RC"
client_conf="$WGM_STDOUT"
grep -q '^\[Interface\]' "$client_conf" && t_ok "конфиг: [Interface]" || t_fail "конфиг: [Interface]"
grep -q '^\[Peer\]' "$client_conf" && t_ok "конфиг: [Peer]" || t_fail "конфиг: [Peer]"
priv="$(conf_field "$client_conf" PrivateKey)"
is_valid_pubkey_test() { [[ "$1" =~ ^[A-Za-z0-9+/]{43}=$ ]]; }
is_valid_pubkey_test "$priv" && t_ok "конфиг: приватный ключ корректного формата" || t_fail "конфиг: приватный ключ"
pub_from_priv="$(printf '%s' "$priv" | wg pubkey)"
reg_pub="$(awk -F'\t' '$1=="struct"{print $3}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
t_assert_eq "конфиг: pubkey(priv) == pubkey в реестре (реальное wg pubkey)" "$pub_from_priv" "$reg_pub"
srv_pub="$(sed -n 's/^PrivateKey = //p' "$TEST_ROOT/etc/wireguard/wg0.conf" | wg pubkey)"
t_assert_eq "конфиг: PublicKey в [Peer] — публичный ключ сервера" "$srv_pub" "$(conf_field "$client_conf" PublicKey)"
t_assert_eq "конфиг: Endpoint" "198.51.100.10:51873" "$(conf_field "$client_conf" Endpoint)"
t_assert_eq "конфиг: Address = ip/32" "$(awk -F'\t' '$1=="struct"{print $2}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")/32" "$(conf_field "$client_conf" Address)"
[[ "$(conf_field "$client_conf" DNS)" == "1.1.1.1,8.8.8.8" ]] \
    && t_ok "конфиг: DNS из нескольких адресов" || t_fail "конфиг: DNS из нескольких адресов"

# 3.7 приватный ключ клиента не остался нигде
leftovers="$(find "$TEST_ROOT/run/wg-manager" -type f ! -name 'manager.lock' 2>/dev/null)"
if [[ -z "$leftovers" ]]; then
    t_ok "клиент: временные файлы ключей удалены после операции"
else
    t_fail "клиент: временные файлы ключей удалены" "$leftovers"
fi
grep -q 'PrivateKey' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" 2>/dev/null \
    && t_fail "клиент: в реестре нет приватных ключей" "обнаружен PrivateKey" \
    || t_ok "клиент: в реестре нет приватных ключей"
grep -q "$priv" "$TEST_ROOT/var/log/wg-manager.log" 2>/dev/null \
    && t_fail "клиент: приватный ключ не попадает в журнал" "обнаружен в логе" \
    || t_ok "клиент: приватный ключ не попадает в журнал"

# 3.8 валидация серверного конфига РЕАЛЬНЫМ wg-quick strip
if wg-quick strip "$TEST_ROOT/etc/wireguard/wg0.conf" >/dev/null 2>&1; then
    t_ok "конфиг: серверный wg0.conf валиден (реальный wg-quick strip)"
else
    t_fail "конфиг: серверный wg0.conf валиден (реальный wg-quick strip)" "$(wg-quick strip "$TEST_ROOT/etc/wireguard/wg0.conf" 2>&1 | head -n2)"
fi

# 3.9 выдача QR-кодом реальным qrencode (QR содержит приватный ключ)
if command -v qrencode >/dev/null 2>&1; then
    wgm_run add wg qrclient --qr
    t_assert_rc "QR: add --qr => rc=0" 0 "$WGM_RC"
    if grep -q '█' "$WGM_STDERR" 2>/dev/null; then
        t_ok "QR: QR-код выведен в терминал (реальный qrencode)"
    else
        t_fail "QR: QR-код выведен в терминал" "символов QR не найдено"
    fi
    grep -q "QR-код выведен" "$WGM_STDERR" 2>/dev/null \
        && t_ok "QR: предупреждение о секретности QR выведено" \
        || t_fail "QR: предупреждение о секретности QR" "не найдено"
else
    t_notested "QR: генерация qrencode" "утилита qrencode недоступна"
fi

# 3.10 smoke диагностики (read-only)
wgm_run diagnose
if grep -q "Итог: OK=" "$WGM_STDOUT" 2>/dev/null; then
    t_ok "диагностика: сводка выводится (read-only smoke)"
else
    t_fail "диагностика: сводка выводится" "строка Итог не найдена"
fi
if grep -q "PrivateKey = [A-Za-z0-9+/]" "$WGM_STDOUT" 2>/dev/null; then
    t_fail "диагностика: приватные ключи не выводятся" "обнаружен ключ"
else
    t_ok "диагностика: приватные ключи не выводятся"
fi

testenv_cleanup

# ===========================================================================
# Группа 4. Откат файлового уровня при сбоях (замечание аудита §3.5)
# ===========================================================================
testenv_init "rollback"
testenv_wg_init
wgm_run add wg base --stdout >/dev/null
reg_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
conf_before="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"

# 4.1 инжекция сбоя генерации ключа (заглушка ТОЛЬКО для сбоя; функциональные
#     тесты выше используют реальный wg)
fakebin="$(mktemp -d)"
printf '#!/usr/bin/env bash\nexit 42\n' >"$fakebin/wg"
chmod +x "$fakebin/wg"
reg_bak="$TEST_ROOT/etc/wg-manager/registry/wg.tsv"
PATH="$fakebin:$PATH" WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" add wg failing --stdout >/dev/null 2>&1
rc_fakewg=$?
t_assert_rc "откат: сбой генерации ключа => rc=1 (не 0)" 1 "$rc_fakewg"
t_assert_eq "откат: реестр не изменён после сбоя генерации" "$reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
t_assert_eq "откат: конфиг не изменён после сбоя генерации" "$conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
journal_exists=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_exists=1
t_assert_eq "откат: журнал транзакции снят" 0 "$journal_exists"

# 4.2 отказ входных данных: серверный конфиг недоступен (заменён каталогом).
#     Операция обязана завершиться с RC_PRE=4, не изменив реестр и не оставив следов
mv "$TEST_ROOT/etc/wireguard/wg0.conf" "$TEST_ROOT/etc/wireguard/wg0.conf.bak"
mkdir "$TEST_ROOT/etc/wireguard/wg0.conf"
WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" add wg failing2 --stdout >/dev/null 2>&1
rc_ro=$?
t_assert_rc "отказ: нечитаемый серверный конфиг => rc=4 (PREREQUISITE)" 4 "$rc_ro"
rmdir "$TEST_ROOT/etc/wireguard/wg0.conf"
mv "$TEST_ROOT/etc/wireguard/wg0.conf.bak" "$TEST_ROOT/etc/wireguard/wg0.conf"
t_assert_eq "отказ: реестр не изменён" "$reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
t_assert_eq "отказ: конфиг не изменён" "$conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
journal_exists2=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_exists2=1
t_assert_eq "отказ: журнал транзакции снят" 0 "$journal_exists2"

rm -rf "$fakebin"

testenv_cleanup

# ===========================================================================
# Группа 5. AWG: профили поколений 1.0/1.5/2.0/3.x и конфиги (замечание аудита §3.3)
# ===========================================================================
testenv_init "awg"
testenv_wg_init

# 5.0 валидация диапазонов официальными ограничениями (напрямую через библиотеку)
awg_check() {
    (
        WG_MANAGER_ROOT="$TEST_ROOT"
        export WG_MANAGER_ROOT
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/common.sh"
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/amneziawg.sh"
        wgm_default_config
        if awg_params_validate "$@" >/dev/null 2>&1; then exit 0; else exit 1; fi
    )
}
awg_check 5 40 80 60 70 11111 22222 33333 444444 && t_ok "AWG: допустимый набор параметров принят" || t_fail "AWG: допустимый набор параметров принят"
awg_check 129 40 80 60 70 11111 22222 33333 444444 && t_fail "AWG: Jc=129 отклонён" || t_ok "AWG: Jc=129 отклонён"
awg_check 0 40 80 60 70 11111 22222 33333 444444 && t_fail "AWG: Jc=0 отклонён" || t_ok "AWG: Jc=0 отклонён"
awg_check 5 80 40 60 70 11111 22222 33333 444444 && t_fail "AWG: Jmin<Jmax нарушение отклонено" || t_ok "AWG: Jmin<Jmax нарушение отклонено"
awg_check 5 40 1281 60 70 11111 22222 33333 444444 && t_fail "AWG: Jmax>1280 отклонён" || t_ok "AWG: Jmax>1280 отклонён"
awg_check 5 40 80 1133 70 11111 22222 33333 444444 && t_fail "AWG: S1>1132 отклонён" || t_ok "AWG: S1>1132 отклонён"
awg_check 5 40 80 60 1189 11111 22222 33333 444444 && t_fail "AWG: S2>1188 отклонён" || t_ok "AWG: S2>1188 отклонён"
awg_check 5 40 80 60 116 11111 22222 33333 444444 && t_fail "AWG: S1+56=S2 отклонён" || t_ok "AWG: S1+56=S2 отклонён"
awg_check 5 40 80 60 70 11111 11111 33333 444444 && t_fail "AWG: неуникальные H отклонены" || t_ok "AWG: неуникальные H отклонены"
awg_check 5 40 80 60 70 4 22222 33333 444444 && t_fail "AWG: H<5 отклонён" || t_ok "AWG: H<5 отклонён"
awg_check 5 40 80 60 70 11111 22222 33333 2147483648 && t_fail "AWG: H>int32 отклонён" || t_ok "AWG: H>int32 отклонён"

# 5.1 генератор: 200 случайных наборов обязаны проходить валидацию
gen_ok=0
for i in $(seq 1 200); do
    vals="$(WG_MANAGER_ROOT="$TEST_ROOT" bash -c \
        '. "$1/lib/common.sh"; . "$1/lib/amneziawg.sh"; wgm_default_config; awg_params_generate' \
        _ "$PROJECT_DIR/server" 2>/dev/null | awk -F= '$1 != "generation" {print $2}' | tr '\n' ' ')"
    # shellcheck disable=SC2086
    if awg_check $vals; then gen_ok=$(( gen_ok + 1 )); fi
done
if (( gen_ok == 200 )); then
    t_ok "AWG: 200 сгенерированных наборов в пределах официальных диапазонов"
else
    t_fail "AWG: 200 сгенерированных наборов в пределах диапазонов" "прошли только $gen_ok/200"
fi

# 5.1a профили поколений: генерация, валидация и формат клиентских CPS-полей.
awg_profile_check() {
    local generation="$1"
    (
        export WG_MANAGER_ROOT="$TEST_ROOT"
        . "$PROJECT_DIR/server/lib/common.sh"
        . "$PROJECT_DIR/server/lib/amneziawg.sh"
        wgm_default_config
        WG_MANAGER_PROTOCOL_AWG_GENERATION="$generation"
        local profile="$TEST_ROOT/awg-profile-$generation"
        awg_params_generate >"$profile" || exit 1
        awg_params_validate_file "$profile" || exit 1
        cp "$profile" "$(wgm_awg_params)" || exit 1
        awg_render_interface_params >"$TEST_ROOT/awg-render-$generation" || exit 1
        case "$generation" in
            2.0)
                grep -q '^S3 = ' "$TEST_ROOT/awg-render-$generation" &&
                grep -q '^H1 = [0-9].*-' "$TEST_ROOT/awg-render-$generation" ;;
            3.0)
                grep -q '^HeaderProtectionKey = ' "$TEST_ROOT/awg-render-$generation" &&
                ! grep -q '^RandomTrailers = ' "$TEST_ROOT/awg-render-$generation" ;;
            3.1)
                grep -q '^HeaderProtectionKey = ' "$TEST_ROOT/awg-render-$generation" &&
                grep -q '^RandomTrailers = on$' "$TEST_ROOT/awg-render-$generation" ;;
            *) return 0 ;;
        esac
    )
}
for generation in 1.0 1.5 2.0; do
    if awg_profile_check "$generation"; then
        t_ok "AWG: профиль $generation генерируется и проходит валидацию"
    else
        t_fail "AWG: профиль $generation генерируется и проходит валидацию"
    fi
done
if (( HAVE_AWG )); then
    for generation in 3.0 3.1; do
        if awg_profile_check "$generation"; then
            t_ok "AWG: профиль $generation генерируется и проходит валидацию"
        else
            t_fail "AWG: профиль $generation генерируется и проходит валидацию"
        fi
    done
else
    t_notested "AWG: профили 3.0/3.1" "awg-tools не установлен"
fi
(
    export WG_MANAGER_ROOT="$TEST_ROOT"
    . "$PROJECT_DIR/server/lib/common.sh"
    . "$PROJECT_DIR/server/lib/amneziawg.sh"
    wgm_default_config
    WG_MANAGER_PROTOCOL_AWG_GENERATION="1.5"
    awg_params_generate >"$(wgm_awg_params)"
    printf 'i1=<r 148>\n' >>"$(wgm_awg_params)"
    awg_params_validate_file "$(wgm_awg_params)" &&
    awg_render_client_cps_params >"$TEST_ROOT/awg-cps-client" &&
    awg_render_interface_params >"$TEST_ROOT/awg-cps-server" &&
    grep -Fq 'I1 = <r 148>' "$TEST_ROOT/awg-cps-client" &&
        ! grep -q '^I1 = ' "$TEST_ROOT/awg-cps-server"
) && t_ok "AWG 1.5: CPS I1 выдаётся клиенту, но не попадает в серверный конфиг" \
  || t_fail "AWG 1.5: CPS I1 выдаётся клиенту, но не попадает в серверный конфиг"

if (( HAVE_AWG )); then
    # 5.2 полная среда AWG + add awg
    testenv_awg_init
    wgm_run add awg awgcli --stdout
    t_assert_rc "AWG: add awg => rc=0" 0 "$WGM_RC"
    # параметры совпадают в серверном и клиентском конфигах
    for k in Jc Jmin Jmax S1 S2 H1 H2 H3 H4; do
        srv="$(sed -n "s/^$k = //p" "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" | tail -n1)"
        cli="$(sed -n "s/^$k = //p" "$WGM_STDOUT" | tail -n1)"
        t_assert_eq "AWG: $k совпадает в конфигах сервера и клиента" "$srv" "$cli"
    done
    # 5.3 валидация AWG-конфигов РЕАЛЬНЫМИ утилитами awg-quick
    if awg-quick strip "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" >/dev/null 2>&1; then
        t_ok "AWG: серверный awg0.conf валиден (реальный awg-quick strip)"
    else
        t_fail "AWG: серверный awg0.conf валиден (реальный awg-quick strip)" "$(awg-quick strip "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" 2>&1 | head -n2)"
    fi
    # клиентский конфиг тоже должен проходить strip (awg-quick требует имя <iface>.conf)
    cp "$WGM_STDOUT" "$TEST_ROOT/run/awgcli.conf"
    if awg-quick strip "$TEST_ROOT/run/awgcli.conf" >/dev/null 2>&1; then
        t_ok "AWG: клиентский конфиг валиден (реальный awg-quick strip)"
    else
        t_fail "AWG: клиентский конфиг валиден (реальный awg-quick strip)" "$(awg-quick strip "$TEST_ROOT/run/awgcli.conf" 2>&1 | head -n2)"
    fi
    rm -f "$TEST_ROOT/run/awgcli.conf"
    # 5.4 ключи AWG = ключи WireGuard (та же curve25519): awg pubkey согласован с реестром
    priv="$(sed -n 's/^PrivateKey = //p' "$WGM_STDOUT" | head -n1)"
    pub_from_priv="$(printf '%s' "$priv" | awg pubkey 2>/dev/null || printf '%s' "$priv" | wg pubkey)"
    reg_pub="$(awk -F'\t' '$1=="awgcli"{print $3}' "$TEST_ROOT/etc/wg-manager/registry/awg.tsv")"
    t_assert_eq "AWG: pubkey(priv) == pubkey в реестре" "$pub_from_priv" "$reg_pub"
else
    t_notested "AWG: конфигурации и параметры" "утилиты awg/awg-quick недоступны в этом окружении"
fi

testenv_cleanup

# ===========================================================================
# Группа 6. Криптосхема backup (замечание аудита §3.7)
# ===========================================================================
testenv_init "crypto"
testenv_wg_init

# 6.1 HMAC-конструкция ipad/opad совпадает с эталонной реализацией openssl mac
keyhex="$(printf 'passphrase-123' | openssl enc -aes-256-ctr -pbkdf2 -iter 10000 -S A1B2C3D4E5F60718 -P -pass stdin | sed -n 's/^key=//p')"
workdir="$(mktemp -d)"
ipad_fmt=""; opad_fmt=""
i=0
while (( i < 64 )); do
    if (( i < 32 )); then b="${keyhex:$(( i * 2 )):2}"; else b="00"; fi
    ipad_fmt+="\\x$(printf '%02x' "$(( 0x$b ^ 0x36 ))")"
    opad_fmt+="\\x$(printf '%02x' "$(( 0x$b ^ 0x5c ))")"
    i=$(( i + 1 ))
done
printf '%b' "$ipad_fmt" >"$workdir/ipad.bin"
printf '%b' "$opad_fmt" >"$workdir/opad.bin"
printf 'message-to-mac\n' >"$workdir/msg"
cat "$workdir/ipad.bin" "$workdir/msg" | openssl dgst -sha256 -binary >"$workdir/inner"
cat "$workdir/opad.bin" "$workdir/inner" | openssl dgst -sha256 -binary >"$workdir/mac"
mine="$(od -An -tx1 -v "$workdir/mac" | tr -d ' \n')"
ref="$(openssl mac -digest SHA256 -macopt "hexkey:$keyhex" HMAC <"$workdir/msg" | tr 'A-F' 'a-f')"
t_assert_eq "crypto: HMAC(ipad/opad через openssl dgst) == эталон openssl mac" "$mine" "$ref"

# 6.2 шифрование AES-256-CTR: раундтрип с паролем через stdin
printf 'plaintext-roundtrip-check-0123456789\n' >"$workdir/pt"
printf 'secret-pass-1\n' | openssl enc -aes-256-ctr -salt -pbkdf2 -iter 10000 -pass stdin -in "$workdir/pt" -out "$workdir/ct"
printf 'secret-pass-1\n' | openssl enc -d -aes-256-ctr -pbkdf2 -iter 10000 -pass stdin -in "$workdir/ct" -out "$workdir/dec"
cmp -s "$workdir/pt" "$workdir/dec" && t_ok "crypto: AES-256-CTR раундтрип" || t_fail "crypto: AES-256-CTR раундтрип"

# 6.3 неверный пароль => расшифровка даёт мусор => HMAC обязана это ловить
printf 'wrong-pass-2\n' | openssl enc -d -aes-256-ctr -pbkdf2 -iter 10000 -pass stdin -in "$workdir/ct" -out "$workdir/baddec" 2>/dev/null
cmp -s "$workdir/pt" "$workdir/baddec" && t_fail "crypto: неверный пароль даёт мусор (ожидаемо)" || t_ok "crypto: неверный пароль даёт мусор (для HMAC-детекта)"
rm -rf "$workdir"

# 6.4 диапазон итераций PBKDF2 (замечание №2 ТЗ3) — валидатор библиотеки
iter_check() {
    # iter_check <значение> — проверка is_backup_iter напрямую из common.sh
    (
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/common.sh"
        if is_backup_iter "$1"; then exit 0; else exit 1; fi
    )
}
iter_check 100000 && t_ok "PBKDF2-диапазон: 100000 (минимум) допустим" || t_fail "PBKDF2-диапазон: 100000 (минимум) допустим"
iter_check 5000000 && t_ok "PBKDF2-диапазон: 5000000 (максимум) допустим" || t_fail "PBKDF2-диапазон: 5000000 (максимум) допустим"
iter_check 600000 && t_ok "PBKDF2-диапазон: 600000 (умолчание) допустим" || t_fail "PBKDF2-диапазон: 600000 (умолчание) допустим"
iter_check 99999 && t_fail "PBKDF2-диапазон: 99999 (меньше минимума) отклонён" || t_ok "PBKDF2-диапазон: 99999 (меньше минимума) отклонён"
iter_check 5000001 && t_fail "PBKDF2-диапазон: 5000001 (больше максимума) отклонён" || t_ok "PBKDF2-диапазон: 5000001 (больше максимума) отклонён"
iter_check 99999999 && t_fail "PBKDF2-диапазон: 99999999 (дефектный максимум v1.1.0) отклонён" || t_ok "PBKDF2-диапазон: 99999999 (дефектный максимум v1.1.0) отклонён"
for bad in "" "abc" "12x" "0x2710" " 100000" "100000 " "-1" "1e5"; do
    iter_check "$bad" && t_fail "PBKDF2-диапазон: '$bad' (некорректное значение) отклонён" || t_ok "PBKDF2-диапазон: '$bad' (некорректное значение) отклонён"
done
# пустая переменная не должна случайно считаться допустимой (и не должна приводить к 0)
iter_check "" && t_fail "PBKDF2-диапазон: пустое значение отклонено" || t_ok "PBKDF2-диапазон: пустое значение отклонено"

# ===========================================================================
# Группа 7. ТЗ7 (v1.5.0): имена юнитов, блокировки, персистентность
# ===========================================================================
testenv_init "tz7"

# 7.1 ПРАВИЛЬНЫЕ имена systemd-юнитов (ТЗ7 §2.2): WG -> wg-quick@wg0,
#     AWG -> awg-quick@awg0 (v1.4.1 ошибочно использовал wg-quick@awg0)
unit_name_check() {
    (
        WG_MANAGER_ROOT="$TEST_ROOT"
        export WG_MANAGER_ROOT
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/common.sh"
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/amneziawg.sh"
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/clients.sh"
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/backup.sh"
        wgm_default_config
        printf '%s' "$(proto_unit_name "$1")"
    )
}
t_assert_eq "ТЗ7 2.2: proto_unit_name wg => wg-quick@wg0" "wg-quick@wg0" "$(unit_name_check wg)"
t_assert_eq "ТЗ7 2.2: proto_unit_name awg => awg-quick@awg0" "awg-quick@awg0" "$(unit_name_check awg)"
t_assert_eq "ТЗ7 2.2: awg_quick_unit => awg-quick@awg0" "awg-quick@awg0" \
    "$(WG_MANAGER_ROOT="$TEST_ROOT" bash -c '. "$1/lib/common.sh"; . "$1/lib/amneziawg.sh"; wgm_default_config; awg_quick_unit' _ "$PROJECT_DIR/server")"
# в исходниках сервера запрещено живое (некомментарное) имя wg-quick@awg0
if grep -rn 'wg-quick@awg0' "$PROJECT_DIR/server/lib" "$PROJECT_DIR/server/wg-manager" "$PROJECT_DIR/server/install.sh" 2>/dev/null \
        | grep -v '^[^:]*:[0-9]*: *#' | grep -v 'awg-quick@awg0' | grep -q .; then
    t_fail "ТЗ7 2.2: в коде не осталось имени wg-quick@awg0" "найдено живое использование (не комментарий)"
else
    t_ok "ТЗ7 2.2: в коде не осталось живого имени wg-quick@awg0 (только комментарии об исправлении)"
fi

# 7.2 (ТЗ7 §2.2) проверка шаблона awg-quick@.service: файловый путь (WGM_ROOT)
tmpl_check() {
    (
        WG_MANAGER_ROOT="$TEST_ROOT"
        export WG_MANAGER_ROOT
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/common.sh"
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/amneziawg.sh"
        wgm_default_config
        if awg_unit_template_check >/dev/null 2>&1; then exit 0; else exit 1; fi
    )
}
tmpl_check && t_fail "ТЗ7 2.2: без шаблона awg-quick@.service => отказ" || t_ok "ТЗ7 2.2: без шаблона awg-quick@.service => отказ (установка невозможна)"
mkdir -p "$TEST_ROOT/usr/lib/systemd/system"
printf '# mock template\n[Unit]\nDescription=awg\n[Service]\nExecStart=/bin/true\n' >"$TEST_ROOT/usr/lib/systemd/system/awg-quick@.service"
tmpl_check && t_ok "ТЗ7 2.2: шаблон awg-quick@.service найден (файловый путь)" || t_fail "ТЗ7 2.2: шаблон awg-quick@.service найден (файловый путь)"
rm -rf "$TEST_ROOT/usr/lib/systemd"
# порядок в cmd_install_awg: проверка шаблона РАНЬШЕ инициализации конфигурации
line_check="$(grep -n 'awg_unit_template_check' "$PROJECT_DIR/server/lib/amneziawg.sh" | head -n1 | cut -d: -f1)"
line_init="$(grep -n 'awg_init_conf$' "$PROJECT_DIR/server/lib/amneziawg.sh" | head -n1 | cut -d: -f1)"
if [[ -n "$line_check" && -n "$line_init" && "$line_check" -lt "$line_init" ]]; then
    t_ok "ТЗ7 2.2: install-awg проверяет шаблон ДО создания конфигурации/правил"
else
    t_fail "ТЗ7 2.2: install-awg проверяет шаблон ДО создания конфигурации/правил" "порядок вызовов нарушен"
fi

# 7.3 (ТЗ7 §2.6) персистентное хранилище: журнал и restore-staging в /var/lib/wg-manager
path_check() {
    (
        WG_MANAGER_ROOT="$TEST_ROOT"
        export WG_MANAGER_ROOT
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/common.sh"
        # shellcheck disable=SC1091
        . "$PROJECT_DIR/server/lib/clients.sh"
        wgm_default_config
        printf '%s' "$("$1")"
    )
}
t_assert_eq "ТЗ7 2.6: журнал транзакций в /var/lib/wg-manager (постоянное)" "$TEST_ROOT/var/lib/wg-manager/journal.active" "$(path_check txn_journal_path)"
t_assert_eq "ТЗ7 2.6: state-каталог /var/lib/wg-manager" "$TEST_ROOT/var/lib/wg-manager" "$(path_check wgm_state_dir)"
t_assert_eq "ТЗ7 2.1: сохранённый ruleset в /etc/wg-manager/firewall.ruleset" "$TEST_ROOT/etc/wg-manager/firewall.ruleset" \
    "$(WG_MANAGER_ROOT="$TEST_ROOT" bash -c '. "$1/lib/common.sh"; . "$1/lib/firewall.sh"; wgm_default_config; fw_saved_ruleset_path' _ "$PROJECT_DIR/server")"

# 7.4 (ТЗ7 §2.5) реентерабельность wgm_lock: повторный вызов в том же процессе
#     НЕ должен вешать вторую блокировку (само-взаимоблокировка) — мгновенный возврат
lock_twice_rc="$(timeout 8 bash -c '
    WG_MANAGER_ROOT="$1"; export WG_MANAGER_ROOT
    . "$2/server/lib/common.sh"
    wgm_lock || exit 10
    wgm_lock || exit 11
    exit 0
' _ "$TEST_ROOT" "$PROJECT_DIR" 2>/dev/null; echo $?)"
t_assert_eq "ТЗ7 2.5: повторный wgm_lock в том же процессе — без само-блокировки" "0" "${lock_twice_rc%%$'\n'}"
# конкурентная блокировка: внешний держатель занимает manager.lock на 3 секунды;
# второй процесс ОБЯЗАН дождаться освобождения и получить блокировку (сериализация
# параллельных firewall apply/remove/restore/install-awg/remove-awg, ТЗ7 §2.5)
lockdir="$TEST_ROOT/run/wg-manager"
mkdir -p "$lockdir"
flock -x "$lockdir/manager.lock" sleep 3 & lockholder=$!
sleep 0.3
second_rc="$(timeout 12 bash -c '
    WG_MANAGER_ROOT="$1"; export WG_MANAGER_ROOT
    . "$2/server/lib/common.sh"
    if wgm_lock 2>/dev/null; then exit 0; else exit 1; fi
' _ "$TEST_ROOT" "$PROJECT_DIR" 2>/dev/null; echo $?)"
kill "$lockholder" 2>/dev/null; wait "$lockholder" 2>/dev/null
t_assert_eq "ТЗ7 2.5: конкурентный wgm_lock ждёт освобождения и получает блокировку" "0" "${second_rc%%$'\n'}"

testenv_cleanup

t_done
