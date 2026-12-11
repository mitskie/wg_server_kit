#!/usr/bin/env bash
# Интеграционные тесты (ТЗ2 §4.3): полный жизненный цикл клиентов,
# согласованность реестр<->конфиг<->runtime-файлы, откат и восстановление
# после прерываний (SIGKILL/обрыв выдачи), блокировки параллельных операций,
# backup/restore end-to-end, враждебные архивы, отсутствие секретов.
# shellcheck shell=bash disable=SC2034 disable=SC2154

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
export TEST_LOG="${TEST_LOG:-$PROJECT_DIR/testlogs/integration.log}"
export TEST_GROUP="integration"

# shellcheck source=../lib/harness.sh
. "$SCRIPT_DIR/../lib/harness.sh"
ensure_root_or_userns "$@"

MISSING_BIN=0
need_bin wg "инструменты WireGuard"
need_bin wg-quick "валидация конфигураций"
need_bin openssl "криптосхема backup"
need_bin tar "контейнер backup"
need_bin nft "обязательный этап firewall при restore (v1.2.0)"
if (( MISSING_BIN )); then
    t_notested "integration-тесты" "отсутствуют базовые утилиты (в т.ч. nft — обязательный этап firewall восстановления)"
    t_done
fi
REAL_WG="$(command -v wg)"
REAL_QUICK="$(command -v wg-quick)"

# shellcheck source=../lib/testenv.sh
. "$SCRIPT_DIR/../lib/testenv.sh"

reg_enabled_pubkeys() { awk -F'\t' '$4=="enabled"{print $3}' "$1" | sort; }
conf_pubkeys() { awk '/^PublicKey/{print $3}' "$1" | sort; }
assert_consistent() {
    # assert_consistent <имя-теста> <registry> <conf>
    local a b
    a="$(reg_enabled_pubkeys "$2")"
    b="$(conf_pubkeys "$3")"
    t_assert_eq "$1" "$a" "$b"
}

# ===========================================================================
# 1. Полный жизненный цикл клиентов
# ===========================================================================
testenv_init "lifecycle"
testenv_wg_init

for name in alpha beta gamma; do
    wgm_run add wg "$name" --stdout >/dev/null
    t_assert_rc "жизненный цикл: add $name => rc=0" 0 "$WGM_RC"
done
t_assert_eq "жизненный цикл: реестр содержит 3 записи" "3" \
    "$(grep -vc '^#' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
assert_consistent "жизненный цикл: реестр==конфиг после 3 add" \
    "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" "$TEST_ROOT/etc/wireguard/wg0.conf"

wgm_run list
t_assert_rc "жизненный цикл: list => rc=0" 0 "$WGM_RC"
t_assert_file_contains "жизненный цикл: list показывает alpha" "$WGM_STDOUT" "alpha"
wgm_run list wg
t_assert_file_contains "жизненный цикл: list wg показывает beta" "$WGM_STDOUT" "beta"
wgm_run show wg beta
t_assert_rc "жизненный цикл: show => rc=0" 0 "$WGM_RC"
t_assert_file_not_contains "жизненный цикл: show не содержит приватных ключей" "$WGM_STDOUT" "PrivateKey = "

# --- disable/enable ---
beta_pub="$(awk -F'\t' '$1=="beta"{print $3}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
wgm_run_confirm yes disable wg beta
t_assert_rc "жизненный цикл: disable => rc=0" 0 "$WGM_RC"
t_assert_eq "жизненный цикл: статус disabled в реестре" "disabled" \
    "$(awk -F'\t' '$1=="beta"{print $4}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
grep -q "$beta_pub" "$TEST_ROOT/etc/wireguard/wg0.conf" \
    && t_fail "жизненный цикл: disable убирает peer из конфига" "peer остался" \
    || t_ok "жизненный цикл: disable убирает peer из конфига"
wgm_run_confirm yes enable wg beta
t_assert_rc "жизненный цикл: enable => rc=0" 0 "$WGM_RC"
grep -q "$beta_pub" "$TEST_ROOT/etc/wireguard/wg0.conf" \
    && t_ok "жизненный цикл: enable возвращает peer в конфиг" \
    || t_fail "жизненный цикл: enable возвращает peer в конфиг" "peer отсутствует"
assert_consistent "жизненный цикл: реестр==конфиг после enable" \
    "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" "$TEST_ROOT/etc/wireguard/wg0.conf"

# --- renew: старый ключ отзывается ---
old_beta_pub="$beta_pub"
wgm_run_confirm yes renew wg beta --stdout
t_assert_rc "жизненный цикл: renew => rc=0" 0 "$WGM_RC"
cp "$WGM_STDOUT" "$TEST_ROOT/run/renew-beta.conf"
new_beta_pub="$(awk -F'\t' '$1=="beta"{print $3}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
t_assert_ne "жизненный цикл: renew меняет публичный ключ" "$old_beta_pub" "$new_beta_pub"
grep -q "$old_beta_pub" "$TEST_ROOT/etc/wireguard/wg0.conf" \
    && t_fail "жизненный цикл: старый ключ удалён из конфига" "остался" \
    || t_ok "жизненный цикл: старый ключ удалён из конфига"
grep -q "$new_beta_pub" "$TEST_ROOT/etc/wireguard/wg0.conf" \
    && t_ok "жизненный цикл: новый ключ в конфиге" \
    || t_fail "жизненный цикл: новый ключ в конфиге" "отсутствует"
# согласованность выданного конфига
priv="$(sed -n 's/^PrivateKey = //p' "$TEST_ROOT/run/renew-beta.conf" | head -n1)"
t_assert_eq "жизненный цикл: выдача renew соответствует реестру" "$new_beta_pub" "$(printf '%s' "$priv" | wg pubkey)"
rm -f "$TEST_ROOT/run/renew-beta.conf"

# --- remove: подтверждение и полное удаление ---
wgm_run remove wg gamma
t_assert_rc "жизненный цикл: remove без подтверждения => rc=2" 2 "$WGM_RC"
wgm_run_confirm yes remove wg gamma
t_assert_rc "жизненный цикл: remove с подтверждением => rc=0" 0 "$WGM_RC"
t_assert_eq "жизненный цикл: после remove в реестре 2 записи" "2" \
    "$(grep -vc '^#' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
assert_consistent "жизненный цикл: реестр==конфиг после remove" \
    "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" "$TEST_ROOT/etc/wireguard/wg0.conf"

# --- rebuild из реестра (источник истины) ---
sed -i '/# client: alpha/,+3d' "$TEST_ROOT/etc/wireguard/wg0.conf"
grep -q 'alpha' "$TEST_ROOT/etc/wireguard/wg0.conf" \
    && t_fail "rebuild: конфиг повреждён перед тестом" "alpha не удалён" \
    || t_ok "rebuild: конфиг повреждён перед тестом (peer удалён)"
wgm_run rebuild wg
t_assert_rc "rebuild: rc=0" 0 "$WGM_RC"
alpha_pub="$(awk -F'\t' '$1=="alpha"{print $3}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
grep -q "$alpha_pub" "$TEST_ROOT/etc/wireguard/wg0.conf" \
    && t_ok "rebuild: peer alpha восстановлен из реестра" \
    || t_fail "rebuild: peer alpha восстановлен из реестра" "отсутствует"
assert_consistent "rebuild: реестр==конфиг" \
    "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" "$TEST_ROOT/etc/wireguard/wg0.conf"

# --- конфиг после жизненного цикла валиден реальным wg-quick strip ---
wg-quick strip "$TEST_ROOT/etc/wireguard/wg0.conf" >/dev/null 2>&1 \
    && t_ok "жизненный цикл: итоговый конфиг валиден (wg-quick strip)" \
    || t_fail "жизненный цикл: итоговый конфиг валиден (wg-quick strip)" "strip error"

testenv_cleanup

# ===========================================================================
# 2. Сбой выдачи (обрыв pipe) => откат транзакции (ТЗ §3.5/§3.6)
# ===========================================================================
testenv_init "emit-fail"
testenv_wg_init
wgm_run add wg first --stdout >/dev/null
reg_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"

# выдача в закрытый pipe (имитация обрыва SSH)
WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" add wg pipebreak --stdout 2>/dev/null | head -c 0 >/dev/null
sleep 1
pipe_gone=0
grep -q 'pipebreak' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" && pipe_gone=1
t_assert_eq "обрыв выдачи: peer откачен из реестра" 0 "$pipe_gone"
t_assert_eq "обрыв выдачи: реестр неизменён" "$reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"

# выдача в /dev/full (ошибка записи)
WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" add wg fullfail --stdout >/dev/full 2>/dev/null
rc_full=$?
grep -q 'fullfail' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" \
    && t_fail "сбой записи: peer откачен" "остался в реестре" \
    || t_ok "сбой записи: peer откачен"
t_assert_eq "сбой записи: реестр неизменён" "$reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
leftovers="$(find "$TEST_ROOT/run/wg-manager" -type f ! -name 'manager.lock' 2>/dev/null)"
[[ -z "$leftovers" ]] \
    && t_ok "сбой записи: секретные временные файлы удалены" \
    || t_fail "сбой записи: секретные временные файлы удалены" "$leftovers"

testenv_cleanup

# ===========================================================================
# 3. Восстановление после SIGKILL в середине транзакции
# ===========================================================================
testenv_init "kill-recovery"
testenv_wg_init
wgm_run add wg prekill --stdout >/dev/null
reg_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"

fakebin="$(mktemp -d)"
cat >"$fakebin/wg" <<'FW'
#!/usr/bin/env bash
if [[ "$1" == "genkey" ]]; then sleep 8; fi
exec "$REAL_WG_PATH" "$@"
FW
chmod +x "$fakebin/wg"
WG_MANAGER_ROOT="$TEST_ROOT" PATH="$fakebin:$PATH" REAL_WG_PATH="$REAL_WG" \
    bash "$TEST_WGM" add wg killed-mid --stdout >/dev/null 2>&1 &
victim=$!
sleep 2
kill -9 "$victim" 2>/dev/null
wait "$victim" 2>/dev/null
sleep 1
journal_present=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_present=1
t_assert_eq "SIGKILL: журнал остался (состояние прервано)" 1 "$journal_present"

# следующая команда должна восстановить состояние из резервных копий
wgm_run list
t_assert_rc "SIGKILL: восстановление проходит без ошибки" 0 "$WGM_RC"
t_assert_file_contains "SIGKILL: выдано сообщение о восстановлении" "$WGM_STDERR" "прерванная операция"
t_assert_eq "SIGKILL: реестр восстановлен" "$reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
journal_after=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_after=1
t_assert_eq "SIGKILL: журнал снят после восстановления" 0 "$journal_after"
grep -q 'killed-mid' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" \
    && t_fail "SIGKILL: прерванный peer не закрепился" "присутствует" \
    || t_ok "SIGKILL: прерванный peer не закрепился"
rm -rf "$fakebin"

testenv_cleanup

# ===========================================================================
# 4. Параллельные операции (блокировка flock)
# ===========================================================================
testenv_init "parallel"
testenv_wg_init
( WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" add wg par1 --stdout >/dev/null 2>&1 ) &
p1=$!
( WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" add wg par2 --stdout >/dev/null 2>&1 ) &
p2=$!
( WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" add wg par3 --stdout >/dev/null 2>&1 ) &
p3=$!
wait "$p1"; r1=$?
wait "$p2"; r2=$?
wait "$p3"; r3=$?
t_assert_rc "параллельность: add par1 => rc=0" 0 "$r1"
t_assert_rc "параллельность: add par2 => rc=0" 0 "$r2"
t_assert_rc "параллельность: add par3 => rc=0" 0 "$r3"
t_assert_eq "параллельность: все 3 записи в реестре, IP уникальны" "3" \
    "$(awk -F'\t' '$1 ~ /^par[123]$/ {print $2}' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" | sort -u | wc -l)"
assert_consistent "параллельность: реестр==конфиг" \
    "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" "$TEST_ROOT/etc/wireguard/wg0.conf"
# отсутствие дублей peer'ов в конфиге
dupes="$(conf_pubkeys "$TEST_ROOT/etc/wireguard/wg0.conf" | uniq -d)"
t_assert_eq "параллельность: дублей peer'ов нет" "" "$dupes"

testenv_cleanup

# ===========================================================================
# 5. Backup / restore (замечание аудита §3.7)
# ===========================================================================
testenv_init "backup"
testenv_wg_init
wgm_run add wg bk-client1 --stdout >/dev/null
wgm_run add wg bk-client2 --stdout >/dev/null
original_priv="$(sed -n 's/^PrivateKey = //p' "$TEST_ROOT/etc/wireguard/wg0.conf")"
original_pub="$(printf '%s' "$original_priv" | wg pubkey)"
registry_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"

PASSFILE="$TEST_ROOT/root/.bakpass"
printf 'integration-test-password-42\n' >"$PASSFILE"
chmod 600 "$PASSFILE"
BAKFILE="$TEST_ROOT/root/backup.wgmb"

WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$PASSFILE" bash "$TEST_WGM" backup "$BAKFILE"
t_assert_rc "backup: создание => rc=0" 0 "$?"
[[ -f "$BAKFILE" ]] && t_ok "backup: файл создан" || t_fail "backup: файл создан"
t_assert_eq "backup: права файла 600" "600" "$(stat -c %a "$BAKFILE")"
head -c 9 "$BAKFILE" | grep -q 'WGKITBAK1' \
    && t_ok "backup: формат WGKITBAK1" \
    || t_fail "backup: формат WGKITBAK1" "$(head -c 9 "$BAKFILE")"

# содержимое зашифровано: имена клиентов не видны в файле
grep -aq 'bk-client1' "$BAKFILE" \
    && t_fail "backup: содержимое зашифровано (имя клиента не встречается)" "найдено открытым текстом" \
    || t_ok "backup: содержимое зашифровано (имя клиента не встречается)"
# приватные ключи клиентов в архив не попадают (их нет на диске вовсе, проверим восстановленный реестр ниже)

# --- сохраняем артефакты для последующих сред ---
PRESERVE_DIR="$(mktemp -d /tmp/wgm-preserve.XXXXXX)"
chmod 700 "$PRESERVE_DIR"
cp "$BAKFILE" "$PRESERVE_DIR/backup.wgmb"
cp "$PASSFILE" "$PRESERVE_DIR/pass"
BAKFILE="$PRESERVE_DIR/backup.wgmb"
PASSFILE="$PRESERVE_DIR/pass"
testenv_cleanup

# --- restore в чистое окружение (имитация чистой Ubuntu) ---
testenv_init "restore-fresh"
# пустой корень без конфигов (wg0.conf и реестра нет)
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$PASSFILE" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$BAKFILE" >/dev/null 2>&1
rc_restore=$?
t_assert_rc "restore: в чистое окружение => rc=0" 0 "$rc_restore"
restored_priv="$(sed -n 's/^PrivateKey = //p' "$TEST_ROOT/etc/wireguard/wg0.conf")"
t_assert_eq "restore: приватный ключ сервера совпадает" "$original_priv" "$restored_priv"
restored_pub="$(printf '%s' "$restored_priv" | wg pubkey)"
t_assert_eq "restore: публичный ключ соответствует приватному" "$original_pub" "$restored_pub"
t_assert_eq "restore: реестр восстановлен" "$registry_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
grep -q 'PrivateKey' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" \
    && t_fail "restore: в реестре нет приватных ключей клиентов" "PrivateKey найден" \
    || t_ok "restore: в реестре нет приватных ключей клиентов"
# восстановленный конфиг валиден реальным wg-quick strip
wg-quick strip "$TEST_ROOT/etc/wireguard/wg0.conf" >/dev/null 2>&1 \
    && t_ok "restore: восстановленный wg0.conf валиден (wg-quick strip)" \
    || t_fail "restore: восстановленный wg0.conf валиден (wg-quick strip)"
# обязательный этап firewall при restore v1.2.0: таблица реально применена
nft list table inet wgmanager >/dev/null 2>&1 \
    && t_ok "restore: firewall применён и таблица wgmanager существует (обязательный этап)" \
    || t_fail "restore: firewall применён (обязательный этап)" "таблица wgmanager не найдена"
# журнал снят и временных материалов не осталось
journal_fresh=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_fresh=1
t_assert_eq "restore: журнал снят после всех обязательных этапов" 0 "$journal_fresh"
leftover_dirs_fresh="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null | wc -l)"
t_assert_eq "restore: временный каталог восстановления удалён" 0 "$leftover_dirs_fresh"
testenv_cleanup

# --- restore с неверным паролем ---
testenv_init "restore-wrongpass"
testenv_wg_init
wgm_run add wg wp-client --stdout >/dev/null
reg_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
conf_before="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
BADPASS="$TEST_ROOT/root/.badpass"
printf 'totally-wrong-password\n' >"$BADPASS"
chmod 600 "$BADPASS"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$BADPASS" bash "$TEST_WGM" restore "$BAKFILE" >/dev/null 2>&1
rc_wrong=$?
t_assert_rc "restore: неверный пароль => rc=2" 2 "$rc_wrong"
t_assert_eq "restore: неверный пароль — состояние не тронуто (реестр)" "$reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
t_assert_eq "restore: неверный пароль — состояние не тронуто (конфиг)" "$conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$BADPASS" bash "$TEST_WGM" restore "$BAKFILE" 2>&1 | grep -q 'НЕВЕРНЫЙ ПАРОЛЬ' \
    && t_ok "restore: понятное сообщение о неверном пароле" \
    || t_fail "restore: понятное сообщение о неверном пароле"
testenv_cleanup

# --- restore повреждённого архива ---
testenv_init "restore-corrupt"
testenv_wg_init
GOODPASS="$TEST_ROOT/root/.goodpass"
printf 'integration-test-password-42\n' >"$GOODPASS"
chmod 600 "$GOODPASS"
CORRUPT="$TEST_ROOT/root/corrupt.wgmb"
size_bak="$(stat -c %s "$BAKFILE")"
# инвертируем байт в середине блоба
dd if="$BAKFILE" of="$CORRUPT" bs=1 count=$(( size_bak / 2 )) status=none
dd if=/dev/zero of="$CORRUPT" bs=1 count=$(( size_bak - size_bak / 2 )) oflag=append conv=notrunc status=none
chmod 600 "$CORRUPT"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$GOODPASS" bash "$TEST_WGM" restore "$CORRUPT" >/dev/null 2>&1
rc_corrupt=$?
t_assert_rc "restore: повреждённый архив => rc=2" 2 "$rc_corrupt"
# усечённый архив
TRUNC="$TEST_ROOT/root/trunc.wgmb"
head -c $(( size_bak - 100 )) "$BAKFILE" >"$TRUNC"
chmod 600 "$TRUNC"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$GOODPASS" bash "$TEST_WGM" restore "$TRUNC" >/dev/null 2>&1
rc_trunc=$?
t_assert_rc "restore: усечённый архив => rc=2" 2 "$rc_trunc"
testenv_cleanup

# --- restore архива с враждебным содержимым (path traversal) ---
testenv_init "restore-malicious"
testenv_wg_init
mal="$(mktemp -d)"
mkdir -p "$mal/payload/etc/wireguard"
printf '[Interface]\nAddress = 10.77.77.1/24\nListenPort = 51873\nPrivateKey = %s\n' "$(wg genkey)" >"$mal/payload/etc/wireguard/wg0.conf"
# враждебные записи: path traversal и симлинк
mkdir -p "$mal/payload/evil"
printf 'evil\n' >"$mal/payload/evil/evil.txt"
ln -s /etc/shadow "$mal/payload/etc/wireguard/shadow-link"
( cd "$mal/payload" && tar -czf "$mal/inner.tar.gz" etc/wireguard/wg0.conf etc/wireguard/shadow-link ) >/dev/null 2>&1
PASS='malicious-test-pass'
iter=100000
salt2='0123456789abcdef'
blob="$(mktemp)"
printf '%s\n' "$PASS" | openssl enc -aes-256-ctr -salt -pbkdf2 -iter "$iter" -pass stdin -in "$mal/inner.tar.gz" -out "$blob" 2>/dev/null
keyhex="$(printf '%s\n' "$PASS" | openssl enc -aes-256-ctr -pbkdf2 -iter "$iter" -S "$salt2" -P -pass stdin | sed -n 's/^key=//p')"
# построение HMAC теми же примитивами
cryptdir="$(mktemp -d)"
ipad_fmt=""; opad_fmt=""
for i in $(seq 0 63); do
    if (( i < 32 )); then b="${keyhex:$(( i * 2 )):2}"; else b="00"; fi
    ipad_fmt+="\\x$(printf '%02x' "$(( 0x$b ^ 0x36 ))")"
    opad_fmt+="\\x$(printf '%02x' "$(( 0x$b ^ 0x5c ))")"
done
printf '%b' "$ipad_fmt" >"$cryptdir/ipad.bin"
printf '%b' "$opad_fmt" >"$cryptdir/opad.bin"
body="$(mktemp)"
{ printf 'WGKITBAK1\n'; printf '%s %s\n' "$iter" "$salt2"; cat "$blob"; } >"$body"
cat "$cryptdir/ipad.bin" "$body" | openssl dgst -sha256 -binary >"$cryptdir/inner"
cat "$cryptdir/opad.bin" "$cryptdir/inner" | openssl dgst -sha256 -binary >"$cryptdir/mac"
mac="$(od -An -tx1 -v "$cryptdir/mac" | tr -d ' \n')"
MALFILE="$TEST_ROOT/root/malicious.wgmb"
{ cat "$body"; printf '\n%s\n' "$mac"; } >"$MALFILE"
chmod 600 "$MALFILE"
MALPASSFILE="$TEST_ROOT/root/.malpass"
printf '%s\n' "$PASS" >"$MALPASSFILE"
chmod 600 "$MALPASSFILE"
reg_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$MALPASSFILE" bash "$TEST_WGM" restore "$MALFILE" >/dev/null 2>&1
rc_mal=$?
t_assert_rc "restore: архив с симлинками/посторонними путями => rc=2" 2 "$rc_mal"
t_assert_eq "restore: враждебный архив не изменил систему" "$reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
[[ -e "$TEST_ROOT/etc/wireguard/shadow-link" ]] \
    && t_fail "restore: симлинк не извлечён" "создан" \
    || t_ok "restore: симлинк не извлечён"
rm -rf "$mal" "$cryptdir" "$blob" "$body"
testenv_cleanup
rm -rf "$PRESERVE_DIR"


# ===========================================================================
# 6. Транзакционность restore (замечание №1 ТЗ3): SIGKILL в шести точках
#    + сценарий «AWG до restore не существовал, в backup присутствует»
#    + откат при ошибке обязательного этапа (несогласованность реестр↔конфиг)
# ===========================================================================

TX_KEEP="$(mktemp -d /tmp/wgm-txkeep.XXXXXX)"
chmod 700 "$TX_KEEP"
mkdir -p "$TX_KEEP/killstate"

wait_restore_pause() {
    # wait_restore_pause <точка> [таймаут-с] — ожидание маркера точки остановки
    local point="$1" timeout="${2:-20}" i mark
    for (( i = 0; i < timeout * 2; i++ )); do
        mark="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 2 -name pause.mark -print -quit 2>/dev/null)"
        if [[ -n "$mark" && "$(cat "$mark" 2>/dev/null)" == "$point" ]]; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

bak_craft_file() {
    # bak_craft_file <outfile> <строка-заголовка> <пароль> <payload_dir> —
    # ручная сборка архива теми же примитивами OpenSSL, что использует продукт
    # (для проверки ЗАГОЛОВКОВ: итерации за/вне диапазона, мусор, пусто).
    # Шифрование выполняется с допустимым iter=100000 — предмет проверки
    # здесь заголовок, а не время шифрования.
    local out="$1" params="$2" pass="$3" pdir="$4"
    local inner blob keyhex salt2 cryptdir body mac enc_iter
    salt2='0123456789abcdef'
    enc_iter="100000"
    inner="$(mktemp)"; blob="$(mktemp)"; cryptdir="$(mktemp -d)"
    tar -czf "$inner" -C "$pdir" etc/wireguard/wg0.conf etc/wg-manager/registry/wg.tsv 2>/dev/null
    printf '%s\n' "$pass" | openssl enc -aes-256-ctr -salt -pbkdf2 -iter "$enc_iter" -pass stdin -in "$inner" -out "$blob" 2>/dev/null
    keyhex="$(printf '%s\n' "$pass" | openssl enc -aes-256-ctr -pbkdf2 -iter "$enc_iter" -S "$salt2" -P -pass stdin | sed -n 's/^key=//p')"
    local ipad_fmt="" opad_fmt="" i b
    for i in $(seq 0 63); do
        if (( i < 32 )); then b="${keyhex:$(( i * 2 )):2}"; else b="00"; fi
        ipad_fmt+="\\x$(printf '%02x' "$(( 0x$b ^ 0x36 ))")"
        opad_fmt+="\\x$(printf '%02x' "$(( 0x$b ^ 0x5c ))")"
    done
    printf '%b' "$ipad_fmt" >"$cryptdir/ipad.bin"
    printf '%b' "$opad_fmt" >"$cryptdir/opad.bin"
    body="$(mktemp)"
    { printf 'WGKITBAK1\n'; printf '%s\n' "$params"; cat "$blob"; } >"$body"
    cat "$cryptdir/ipad.bin" "$body" | openssl dgst -sha256 -binary >"$cryptdir/inner"
    cat "$cryptdir/opad.bin" "$cryptdir/inner" | openssl dgst -sha256 -binary >"$cryptdir/mac"
    mac="$(od -An -tx1 -v "$cryptdir/mac" | tr -d ' \n')"
    { cat "$body"; printf '\n%s\n' "$mac"; } >"$out"
    chmod 600 "$out"
    rm -rf "$inner" "$blob" "$cryptdir" "$body"
}

bak_make_wg_payload() {
    # bak_make_wg_payload <dir> <peer_pubkey> — согласованный wg-пейлоад:
    # wg0.conf содержит peer <pub>, реестр содержит того же peer (согласованы)
    local d="$1" pub="$2"
    mkdir -p "$d/etc/wireguard" "$d/etc/wg-manager/registry"
    {
        printf '[Interface]\n'
        printf 'Address = 10.77.77.1/24\n'
        printf 'ListenPort = 51873\n'
        printf 'PrivateKey = %s\n' "$(wg genkey)"
        printf '# client: crafted\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.77.9/32\n' "$pub"
    } >"$d/etc/wireguard/wg0.conf"
    printf '# wg-manager registry v1 (proto=wg) name\tip\tpubkey\tstatus\tallowed_ips\tdns\tkeepalive\tcreated\tupdated\ncrafted\t10.77.77.9\t%s\tenabled\t0.0.0.0/0\t\t\t2026-01-01T00:00:00\t2026-01-01T00:00:00\n' \
        "$pub" >"$d/etc/wg-manager/registry/wg.tsv"
}

# --- источник: среда WG+AWG и РЕАЛЬНАЯ копия через менеджер -------------------
testenv_init "tx-source"
testenv_wg_init
HAVE_AWG_IT=0
if command -v awg >/dev/null 2>&1 && command -v awg-quick >/dev/null 2>&1; then
    testenv_awg_init && HAVE_AWG_IT=1
fi
wgm_run add wg tx-client --stdout >/dev/null
t_assert_rc "транзакции restore: исходный клиент создан" 0 "$WGM_RC"
TX_BAKFILE="$TX_KEEP/full.wgmb"
TX_PASSFILE="$TX_KEEP/pass"
printf 'tx-integration-pass-77\n' >"$TX_PASSFILE"
chmod 600 "$TX_PASSFILE"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$TX_PASSFILE" bash "$TEST_WGM" backup "$TX_BAKFILE" >/dev/null 2>&1
t_assert_rc "транзакции restore: копия WG+AWG создана менеджером" 0 "$?"
testenv_cleanup

# --- 6.1 SIGKILL в пяти ранних точках (чистая среда) ---------------------------
# После SIGKILL следующая команда обязана: удалить созданные файлы (маркеры
# отсутствия), вернуть существовавшие, снять журнал и удалить временный каталог.
sigkill_restore_at() {
    # sigkill_restore_at <точка> <имя-теста>
    local point="$1" label="$2"
    testenv_init "kill-$point"
    WGM_TEST_RESTORE_PAUSE="$point" WG_MANAGER_ROOT="$TEST_ROOT" \
        WGM_PASSFILE="$TX_PASSFILE" WGM_CONFIRM=yes \
        bash "$TEST_WGM" restore "$TX_BAKFILE" >/dev/null 2>&1 &
    local victim=$!
    if ! wait_restore_pause "$point" 20; then
        kill -9 "$victim" 2>/dev/null
        wait "$victim" 2>/dev/null
        t_fail "$label (дождались точки остановки)" "маркер точки '$point' не появился за 20 с"
        testenv_cleanup
        return 1
    fi
    kill -9 "$victim" 2>/dev/null
    wait "$victim" 2>/dev/null
    # состояние на момент убийства — по точке
    local killed_wg=0 killed_reg=0 killed_awg=0 killed_env=0 j_present=0 fw_applied_state=0
    [[ -f "$TEST_ROOT/etc/wireguard/wg0.conf" ]] && killed_wg=1
    [[ -f "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" ]] && killed_reg=1
    [[ -f "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" ]] && killed_awg=1
    [[ -f "$TEST_ROOT/etc/wg-manager/wg-manager.env" ]] && killed_env=1
    [[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && j_present=1
    grep -q '^fw_applied=1$' "$TEST_ROOT/var/lib/wg-manager/journal.active" 2>/dev/null && fw_applied_state=1
    # до запуска restore фиксируем, какие целевые файлы существуют (кроме env-файла
    # тестовой среды их не должно быть)
    local pre_env=0
    [[ -f "$TEST_ROOT/etc/wg-manager/wg-manager.env" ]] && pre_env=1
    local pre_env_content=""
    (( pre_env )) && pre_env_content="$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
    # рядом с архивом ничего не создано
    local near_files
    near_files="$(find "$TX_KEEP" -mindepth 1 -maxdepth 1 ! -name full.wgmb ! -name pass ! -path "$TX_KEEP/killstate" 2>/dev/null | wc -l)"
    # следующая команда выполняет восстановление прерванной операции
    wgm_run list
    t_assert_rc "$label: восстановление после SIGKILL => rc=0" 0 "$WGM_RC"
    t_assert_file_contains "$label: сообщение о прерванном restore" "$WGM_STDERR" "ПРЕРВАННОЕ восстановление"
    # файлы, которых не существовало до restore, — удалены откатом;
    # существовавшие (env тестовой среды) — возвращены байтово
    local -a remains=()
    local chk
    for chk in "etc/wireguard/wg0.conf" "etc/wg-manager/registry/wg.tsv" \
               "etc/amnezia/amneziawg/awg0.conf" "etc/wg-manager/registry/awg.tsv" \
               "etc/wg-manager/awg-params"; do
        [[ -e "$TEST_ROOT/$chk" ]] && remains+=("$chk")
    done
    t_assert_eq "$label: созданные restore файлы удалены откатом" "" "${remains[*]}"
    if (( pre_env )); then
        t_assert_eq "$label: существовавший env возвращён байтово" "$pre_env_content" "$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
    else
        [[ -e "$TEST_ROOT/etc/wg-manager/wg-manager.env" ]] \
            && t_fail "$label: env не существовал — удалён откатом" "файл остался" \
            || t_ok "$label: env не существовал — удалён откатом"
    fi
    # журнал снят, временные каталоги удалены
    local j_after=0
    [[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && j_after=1
    t_assert_eq "$label: журнал снят после отката" 0 "$j_after"
    local tmp_after
    tmp_after="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null | wc -l)"
    t_assert_eq "$label: временный каталог восстановления удалён" 0 "$tmp_after"
    t_assert_eq "$label: рядом с архивом временных файлов нет" 0 "$near_files"
    # сохраняем фактическое состояние на момент убийства для контроля точки
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$killed_wg" "$killed_reg" "$killed_awg" "$killed_env" "$j_present" "$fw_applied_state" \
        >"$TX_KEEP/killstate/$point"
    testenv_cleanup
    return 0
}

sigkill_restore_at before-files "SIGKILL до установки первого файла"
read -r kw kr ka ke jp fwa < <(tr '\t' ' ' <"$TX_KEEP/killstate/before-files")
t_assert_eq "SIGKILL до первого файла: wg0.conf ещё не установлен" 0 "$kw"
t_assert_eq "SIGKILL до первого файла: реестр ещё не установлен" 0 "$kr"
t_assert_eq "SIGKILL до первого файла: журнал активен" 1 "$jp"

sigkill_restore_at after-first-file "SIGKILL после установки первого файла"
read -r kw kr ka ke jp fwa < <(tr '\t' ' ' <"$TX_KEEP/killstate/after-first-file")
t_assert_eq "SIGKILL после первого файла: wg0.conf уже установлен" 1 "$kw"
t_assert_eq "SIGKILL после первого файла: реестр wg ещё не установлен" 0 "$kr"
t_assert_eq "SIGKILL после первого файла: журнал активен" 1 "$jp"

sigkill_restore_at after-wg-before-awg "SIGKILL между установкой WG и AWG"
read -r kw kr ka ke jp fwa < <(tr '\t' ' ' <"$TX_KEEP/killstate/after-wg-before-awg")
t_assert_eq "SIGKILL между WG и AWG: wg0.conf установлен" 1 "$kw"
t_assert_eq "SIGKILL между WG и AWG: реестр wg установлен" 1 "$kr"
t_assert_eq "SIGKILL между WG и AWG: awg0.conf ещё не установлен" 0 "$ka"
t_assert_eq "SIGKILL между WG и AWG: журнал активен" 1 "$jp"

sigkill_restore_at after-files "SIGKILL после установки всех файлов, до runtime"
read -r kw kr ka ke jp fwa < <(tr '\t' ' ' <"$TX_KEEP/killstate/after-files")
t_assert_eq "SIGKILL после всех файлов: wg0.conf установлен" 1 "$kw"
t_assert_eq "SIGKILL после всех файлов: awg0.conf установлен" 1 "$ka"
t_assert_eq "SIGKILL после всех файлов: env установлен" 1 "$ke"
t_assert_eq "SIGKILL после всех файлов: журнал активен" 1 "$jp"

sigkill_restore_at after-runtime "SIGKILL после runtime, до firewall"
read -r kw kr ka ke jp fwa < <(tr '\t' ' ' <"$TX_KEEP/killstate/after-runtime")
t_assert_eq "SIGKILL после runtime: все файлы установлены" 1 "$ke"
t_assert_eq "SIGKILL после runtime: журнал активен (не снят до всех этапов)" 1 "$jp"
t_assert_eq "SIGKILL после runtime: журнал фиксирует fw_applied=0" "0" "$fwa"

# --- 6.2 SIGKILL после firewall, но до снятия журнала (среда с env+firewall) --
# Пред-состояние: установленная WG-система с env и ПРИМЕНЁННЫМ firewall.
testenv_init "kill-fw"
testenv_wg_init
wgm_run add wg kfw-client --stdout >/dev/null
# применяем firewall (фиксируем пред-состояние для проверки отката firewall)
wgm_run firewall apply >/dev/null 2>&1
t_assert_rc "SIGKILL после firewall: firewall применён в пред-состоянии" 0 "$WGM_RC"
kfw_conf_before="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
kfw_reg_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
WGM_TEST_RESTORE_PAUSE="after-firewall" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$TX_PASSFILE" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$TX_BAKFILE" >/dev/null 2>&1 &
victim_fw=$!
if ! wait_restore_pause "after-firewall" 30; then
    kill -9 "$victim_fw" 2>/dev/null; wait "$victim_fw" 2>/dev/null
    t_fail "SIGKILL после firewall (дождались точки)" "маркер не появился"
else
    kill -9 "$victim_fw" 2>/dev/null
    wait "$victim_fw" 2>/dev/null
    # журнал: firewall уже применён restore'ом, журнал ещё активен
    t_assert_file_contains "SIGKILL после firewall: журнал активен и фиксирует fw_applied=1" "$TEST_ROOT/var/lib/wg-manager/journal.active" "fw_applied=1"
    # следующая команда: откат файлов → runtime → firewall
    wgm_run list
    t_assert_rc "SIGKILL после firewall: восстановление => rc=0" 0 "$WGM_RC"
    # файлы возвращены к исходному состоянию (байтово)
    t_assert_eq "SIGKILL после firewall: wg0.conf возвращён байтово" "$kfw_conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
    t_assert_eq "SIGKILL после firewall: реестр возвращён байтово" "$kfw_reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
    # AWG-файлов до restore не существовало — откат обязан их удалить
    awg_left=0
    [[ -e "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" ]] && awg_left=1
    t_assert_eq "SIGKILL после firewall: созданные AWG-файлы удалены откатом" 0 "$awg_left"
    # firewall: применён заново из откаченного состояния (fw_before=1)
    nft list table inet wgmanager >/dev/null 2>&1 \
        && t_ok "SIGKILL после firewall: таблица wgmanager возвращена (fw_before=1)" \
        || t_fail "SIGKILL после firewall: таблица wgmanager возвращена" "таблица отсутствует"
    jfw_after=0
    [[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && jfw_after=1
    t_assert_eq "SIGKILL после firewall: журнал снят" 0 "$jfw_after"
fi
testenv_cleanup

# --- 6.3 Сценарий ТЗ3: AWG-конфигурации до restore НЕ существовало -----------
# а в backup она присутствует. Полное восстановление создаёт её (rc=0),
# прерванное — обязано удалить созданные AWG-файлы и вернуть WG-файлы байтово.
testenv_init "awg-absent-full"
testenv_wg_init
wgm_run add wg awabs-client --stdout >/dev/null
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$TX_PASSFILE" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$TX_BAKFILE" >/dev/null 2>&1
t_assert_rc "AWG-сценарий: полное восстановление (AWG появляется) => rc=0" 0 "$?"
[[ -f "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" ]] \
    && t_ok "AWG-сценарий: awg0.conf создан полным восстановлением" \
    || t_fail "AWG-сценарий: awg0.conf создан полным восстановлением" "файл отсутствует"
testenv_cleanup

testenv_init "awg-absent-kill"
testenv_wg_init
wgm_run add wg awabs-client --stdout >/dev/null
abs2_conf_before="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
abs2_reg_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
WGM_TEST_RESTORE_PAUSE="after-first-file" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$TX_PASSFILE" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$TX_BAKFILE" >/dev/null 2>&1 &
victim_abs=$!
if ! wait_restore_pause "after-first-file" 20; then
    kill -9 "$victim_abs" 2>/dev/null; wait "$victim_abs" 2>/dev/null
    t_fail "AWG-сценарий (дождались точки)" "маркер не появился"
else
    kill -9 "$victim_abs" 2>/dev/null
    wait "$victim_abs" 2>/dev/null
    wgm_run list
    t_assert_rc "AWG-сценарий: восстановление после SIGKILL => rc=0" 0 "$WGM_RC"
    # WG-файлы возвращены к ИСХОДНОМУ содержимому (не из backup)
    t_assert_eq "AWG-сценарий: wg0.conf байтово возвращён" "$abs2_conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
    t_assert_eq "AWG-сценарий: реестр байтово возвращён" "$abs2_reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
    # AWG-файлов до restore не существовало — откат обязан удалить созданные
    awg_files_left="$(find "$TEST_ROOT/etc/amnezia" "$TEST_ROOT/etc/wg-manager/registry" -type f \
        \( -name 'awg0.conf' -o -name 'awg.tsv' \) 2>/dev/null | wc -l)"
    t_assert_eq "AWG-сценарий: AWG-конфиг и реестр удалены откатом" 0 "$awg_files_left"
    [[ -e "$TEST_ROOT/etc/wg-manager/awg-params" ]] \
        && t_fail "AWG-сценарий: awg-params удалён откатом" "остался" \
        || t_ok "AWG-сценарий: awg-params удалён откатом"
fi
testenv_cleanup

# --- 6.4 Откат при ошибке обязательного этапа: несогласованность реестр↔конфиг
# Архив собран теми же примитивами, staging-проверки проходит (пара conf+registry
# присутствует), но peer в реестре ≠ peer в конфиге: после установки файлов
# обязательный этап согласованности обязан провалиться и откатить файлы.
testenv_init "tx-inconsistent"
testenv_wg_init
wgm_run add wg inc-client --stdout >/dev/null
inc_conf_before="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
inc_reg_before="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
INC_DIR="$(mktemp -d /tmp/wgm-inc.XXXXXX)"
priv_a="$(wg genkey)"; pub_a="$(printf '%s' "$priv_a" | wg pubkey)"
priv_b="$(wg genkey)"; pub_b="$(printf '%s' "$priv_b" | wg pubkey)"
mkdir -p "$INC_DIR/payload/etc/wireguard" "$INC_DIR/payload/etc/wg-manager/registry"
{
    printf '[Interface]\nAddress = 10.77.77.1/24\nListenPort = 51873\nPrivateKey = %s\n' "$(wg genkey)"
    printf '# client: crafted-a\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.77.9/32\n' "$pub_a"
} >"$INC_DIR/payload/etc/wireguard/wg0.conf"
printf '# wg-manager registry v1 (proto=wg) name\tip\tpubkey\tstatus\tallowed_ips\tdns\tkeepalive\tcreated\tupdated\ncrafted-b\t10.77.77.9\t%s\tenabled\t0.0.0.0/0\t\t\t2026-01-01T00:00:00\t2026-01-01T00:00:00\n' \
    "$pub_b" >"$INC_DIR/payload/etc/wg-manager/registry/wg.tsv"
INC_FILE="$TEST_ROOT/root/inconsistent.wgmb"
INC_PASS="$TEST_ROOT/root/.incpass"
printf 'inconsistent-pass-99\n' >"$INC_PASS"
chmod 600 "$INC_PASS"
bak_craft_file "$INC_FILE" "100000 0123456789abcdef" 'inconsistent-pass-99' "$INC_DIR/payload"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$INC_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$INC_FILE" >/dev/null 2>&1
inc_rc=$?
t_assert_rc "откат: несогласованный архив => rc=1 (не успех при частичном восстановлении)" 1 "$inc_rc"
# файлы байтово возвращены к исходным
t_assert_eq "откат: wg0.conf байтово возвращён" "$inc_conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
t_assert_eq "откат: реестр байтово возвращён" "$inc_reg_before" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
# журнал снят, «restore ok» НЕ записан — записан rollback
j_inc=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && j_inc=1
t_assert_eq "откат: журнал снят" 0 "$j_inc"
grep -q "$(printf 'restore\trollback')" "$TEST_ROOT/var/log/wg-manager.log" 2>/dev/null \
    && t_ok "откат: журнал администрирования фиксирует rollback (не 'ok')" \
    || t_fail "откат: журнал администрирования фиксирует rollback" "запись не найдена"
grep -q "$(printf 'restore\tok')" "$TEST_ROOT/var/log/wg-manager.log" 2>/dev/null \
    && t_fail "откат: 'restore ok' не пишется при неполном восстановлении" "найден 'ok'" \
    || t_ok "откат: 'restore ok' не пишется при неполном восстановлении"
rm -rf "$INC_DIR"
testenv_cleanup

# ===========================================================================
# 7. Диапазон итераций PBKDF2 (замечание №2 ТЗ3): 100000..5000000
# ===========================================================================

# 7.1 минимальное допустимое значение — реальный продукт (менеджер)
testenv_init "iter-min"
testenv_wg_init
MIN_PASS="$TX_KEEP/.minpass"
MIN_BAK="$TX_KEEP/min.wgmb"
printf 'iter-min-pass-11\n' >"$MIN_PASS"
chmod 600 "$MIN_PASS"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$MIN_PASS" bash "$TEST_WGM" backup "$MIN_BAK" >/dev/null 2>&1
t_assert_rc "PBKDF2: BACKUP_ITER=100000 (минимум) — копия создаётся" 0 "$?"
head -n2 "$MIN_BAK" | tail -n1 | grep -q '^100000 ' \
    && t_ok "PBKDF2: заголовок копии содержит минимум 100000" \
    || t_fail "PBKDF2: заголовок копии содержит минимум 100000" "$(head -n2 "$MIN_BAK" | tail -n1)"
testenv_cleanup
testenv_init "iter-min-restore"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$MIN_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$MIN_BAK" >/dev/null 2>&1
t_assert_rc "PBKDF2: восстановление копии с iter=100000 => rc=0" 0 "$?"
testenv_cleanup

# 7.2 максимальное допустимое значение — реальный продукт
testenv_init "iter-max"
testenv_wg_init
sed -i 's/^BACKUP_ITER=.*/BACKUP_ITER=5000000/' "$TEST_ROOT/etc/wg-manager/wg-manager.env"
MAX_PASS="$TX_KEEP/.maxpass"
MAX_BAK="$TX_KEEP/max.wgmb"
printf 'iter-max-pass-22\n' >"$MAX_PASS"
chmod 600 "$MAX_PASS"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$MAX_PASS" bash "$TEST_WGM" backup "$MAX_BAK" >/dev/null 2>&1
t_assert_rc "PBKDF2: BACKUP_ITER=5000000 (максимум) — копия создаётся" 0 "$?"
head -n2 "$MAX_BAK" | tail -n1 | grep -q '^5000000 ' \
    && t_ok "PBKDF2: заголовок копии содержит максимум 5000000" \
    || t_fail "PBKDF2: заголовок копии содержит максимум 5000000" "$(head -n2 "$MAX_BAK" | tail -n1)"
testenv_cleanup
testenv_init "iter-max-restore"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$MAX_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$MAX_BAK" >/dev/null 2>&1
t_assert_rc "PBKDF2: восстановление копии с iter=5000000 => rc=0" 0 "$?"
testenv_cleanup

# 7.3 значения меньше минимума / больше максимума — отвергаются конфигурацией
for baditer in 99999 5000001 60000; do
    testenv_init "iter-bad-$baditer"
    testenv_wg_init
    sed -i "s/^BACKUP_ITER=.*/BACKUP_ITER=$baditer/" "$TEST_ROOT/etc/wg-manager/wg-manager.env"
    WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" status >/dev/null 2>&1
    t_assert_rc "PBKDF2: BACKUP_ITER=$baditer отвергается при загрузке конфигурации" 1 "$?"
    testenv_cleanup
done

# 7.4 заголовки за пределами диапазона — отвергаются ДО выполнения PBKDF2 (быстро)
testenv_init "iter-header"
testenv_wg_init
hdr_conf_before="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
HDR_DIR="$(mktemp -d /tmp/wgm-hdr.XXXXXX)"
priv_hdr="$(wg genkey)"
pub_hdr="$(printf '%s' "$priv_hdr" | wg pubkey)"
bak_make_wg_payload "$HDR_DIR/payload" "$pub_hdr"
for hdr in "99999 0123456789abcdef" "5000001 0123456789abcdef" "99999999 0123456789abcdef" \
           "12345678901234567890 0123456789abcdef" "abc 0123456789abcdef" "0123456789ABCDEF" \
           " 0123456789abcdef"; do
    hdr_file="$TEST_ROOT/root/hdr-$(printf '%s' "$hdr" | tr -c 'a-zA-Z0-9' '_').wgmb"
    bak_craft_file "$hdr_file" "$hdr" 'iter-hdr-pass' "$HDR_DIR/payload"
    chmod 600 "$hdr_file"
    t_hdr0="$EPOCHREALTIME"
    WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$TX_PASSFILE" bash "$TEST_WGM" restore "$hdr_file" >/dev/null 2>&1
    hdr_rc=$?
    t_hdr1="$EPOCHREALTIME"
    hdr_dur="$(awk -v a="$t_hdr0" -v b="$t_hdr1" 'BEGIN { printf "%.2f", b - a }')"
    t_assert_rc "PBKDF2: заголовок '$hdr' => rc=2 (отвергнут)" 2 "$hdr_rc"
    awk -v d="$hdr_dur" 'BEGIN { exit (d < 5.0) ? 0 : 1 }' \
        && t_ok "PBKDF2: заголовок '$hdr' отвергается БЫСТРО (${hdr_dur}с < 5с, PBKDF2 не выполнялась)" \
        || t_fail "PBKDF2: заголовок '$hdr' отвергается быстро" "заняло ${hdr_dur}с — похоже на выполнение PBKDF2"
    rm -f "$hdr_file"
done
# ни при одном недопустимом заголовке система не изменилась (содержимое то же)
t_assert_eq "PBKDF2: недопустимые заголовки не изменяют систему" "$hdr_conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
rm -rf "$HDR_DIR"
testenv_cleanup

# ===========================================================================
# 8. Безопасность временных файлов restore (замечание №3 ТЗ3)
# ===========================================================================

# 8.1 временные материалы: restore-стaging и журнал — в постоянном хранилище
#     /var/lib/wg-manager (root-only, ТЗ7 2.6), права 700/600; рядом с архивом ничего не создаётся
testenv_init "tmpsec"
testenv_wg_init
wgm_run add wg tmp-client --stdout >/dev/null
TMP_PASS="$TX_KEEP/.tmppass"
TMP_BAK="$TX_KEEP/tmp.wgmb"
printf 'tmp-sec-pass-33\n' >"$TMP_PASS"
chmod 600 "$TMP_PASS"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$TMP_PASS" bash "$TEST_WGM" backup "$TMP_BAK" >/dev/null 2>&1
t_assert_rc "врем. файлы: копия создана" 0 "$?"
# подготовка «атаки»: заранее созданные символьные ссылки рядом с архивом
# по уязвимому шаблону прошлой версии (<backup>.<body|blob>.<pid>)
CANARY="$TEST_ROOT/root/canary.txt"
printf 'canary\n' >"$CANARY"
sleep 1
for pat in "tmp.wgmb.body.1" "tmp.wgmb.blob.1" "tmp.wgmb.body.$$" "tmp.wgmb.blob.$$" \
           "tmp.wgmb.body.99999" "tmp.wgmb.blob.99999" "tmp.wgmb.tmp.$$"; do
    ln -sf "$CANARY" "$TEST_ROOT/root/$pat"
done
# восстановление с точкой остановки: инспектируем права и расположение
WGM_TEST_RESTORE_PAUSE="after-first-file" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$TMP_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$TMP_BAK" >/dev/null 2>&1 &
victim_tmp=$!
if ! wait_restore_pause "after-first-file" 20; then
    kill -9 "$victim_tmp" 2>/dev/null; wait "$victim_tmp" 2>/dev/null
    t_fail "врем. файлы: дождались точки остановки" "маркер не появился"
else
    # временный каталог существует и находится В run-каталоге, права 700
    stage_dir="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d -print -quit 2>/dev/null)"
    t_assert_eq "врем. файлы: каталог восстановления в постоянном хранилище /var/lib/wg-manager (ТЗ7 2.6), не рядом с архивом" "1" "$([[ -n "$stage_dir" ]] && echo 1 || echo 0)"
    t_assert_eq "врем. файлы: права каталога восстановления 700" "700" "$(stat -c %a "$stage_dir" 2>/dev/null || echo none)"
    t_assert_eq "врем. файлы: права журнала 600" "600" "$(stat -c %a "$TEST_ROOT/var/lib/wg-manager/journal.active" 2>/dev/null || echo none)"
    bad_modes="$(find "$stage_dir" -type f ! -perm 600 2>/dev/null | wc -l)"
    t_assert_eq "врем. файлы: все файлы внутри каталога 600" 0 "$bad_modes"
    # рядом с архивом — только заранее размещённые файлы, НОВЫХ нет
    near_new="$(find "$TEST_ROOT/root" -maxdepth 1 -type f -newer "$CANARY" ! -name 'tmp.wgmb*' ! -name 'canary.txt' ! -name '.tmppass' 2>/dev/null | wc -l)"
    t_assert_eq "врем. файлы: рядом с архивом новых файлов не создано" 0 "$near_new"
    kill -9 "$victim_tmp" 2>/dev/null
    wait "$victim_tmp" 2>/dev/null
    wgm_run list
    t_assert_rc "врем. файлы: восстановление после SIGKILL => rc=0" 0 "$WGM_RC"
fi
testenv_cleanup

# 8.2 canary и символьные ссылки не тронуты; полный прогон — без следов
testenv_init "tmpsec2"
testenv_wg_init
CANARY2="$TEST_ROOT/root/canary.txt"
printf 'canary2\n' >"$CANARY2"
sleep 1
for pat in "tmp.wgmb.body.1" "tmp.wgmb.blob.1" "tmp.wgmb.body.$$"; do
    ln -sf "$CANARY2" "$TEST_ROOT/root/$pat"
done
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$TMP_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$TMP_BAK" >/dev/null 2>&1
t_assert_rc "врем. файлы: полное восстановление => rc=0" 0 "$?"
# canary не перезаписан (содержимое прежнее)
t_assert_eq "врем. файлы: canary не тронут symlink-атакой (следования по ссылкам нет)" "canary2" "$(cat "$CANARY2" 2>/dev/null)"
# символьные ссылки на месте (не заменены реальными файлами)
links_ok=0
[[ -L "$TEST_ROOT/root/tmp.wgmb.body.1" && -L "$TEST_ROOT/root/tmp.wgmb.blob.1" && -L "$TEST_ROOT/root/tmp.wgmb.body.$$" ]] && links_ok=1
t_assert_eq "врем. файлы: символьные ссылки не заменены (запись рядом с архивом не выполняется)" 1 "$links_ok"
# следов рядом с архивом нет
rest_dirs="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null | wc -l)"
t_assert_eq "врем. файлы: временный каталог удалён после завершения" 0 "$rest_dirs"
j_tmp2=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && j_tmp2=1
t_assert_eq "врем. файлы: журнал снят" 0 "$j_tmp2"
testenv_cleanup

# 8.3 очистка при обработке сигналов (SIGTERM во время паузы)
testenv_init "tmpsig"
testenv_wg_init
sig_conf_before="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
WGM_TEST_RESTORE_PAUSE="before-files" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$TMP_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$TMP_BAK" >/dev/null 2>&1 &
victim_sig=$!
if ! wait_restore_pause "before-files" 20; then
    kill -9 "$victim_sig" 2>/dev/null; wait "$victim_sig" 2>/dev/null
    t_fail "сигналы: дождались точки остановки" "маркер не появился"
else
    kill -TERM "$victim_sig" 2>/dev/null
    wait "$victim_sig" 2>/dev/null
    sig_rc=$?
    t_assert_rc "сигналы: SIGTERM во время restore => rc=130 (перехвачен и отработан)" 130 "$sig_rc"
    sig_dirs="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null | wc -l)"
    t_assert_eq "сигналы: временные материалы удалены при обработке сигнала" 0 "$sig_dirs"
    j_sig=0
    [[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && j_sig=1
    t_assert_eq "сигналы: журнал снят (откат выполнен)" 0 "$j_sig"
    t_assert_eq "сигналы: файлы не изменены (до установки ничего не дошло)" "$sig_conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
fi
testenv_cleanup

# SIGTERM после установки первого файла: откат обязан вернуть всё
testenv_init "tmpsig2"
testenv_wg_init
wgm_run add wg tsig-client --stdout >/dev/null
tsig_conf_before="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
WGM_TEST_RESTORE_PAUSE="after-first-file" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$TMP_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$TMP_BAK" >/dev/null 2>&1 &
victim_sig2=$!
if ! wait_restore_pause "after-first-file" 20; then
    kill -9 "$victim_sig2" 2>/dev/null; wait "$victim_sig2" 2>/dev/null
    t_fail "сигналы: дождались точки остановки (после первого файла)" "маркер не появился"
else
    kill -TERM "$victim_sig2" 2>/dev/null
    wait "$victim_sig2" 2>/dev/null
    t_assert_rc "сигналы: SIGTERM после установки файла => rc=130" 130 "$?"
    t_assert_eq "сигналы: wg0.conf байтово возвращён откатом" "$tsig_conf_before" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
    sig2_dirs="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null | wc -l)"
    t_assert_eq "сигналы: временные материалы удалены" 0 "$sig2_dirs"
fi
testenv_cleanup

# ===========================================================================
# 9. ТЗ4 §1: restore по ПОЛНОМУ каноническому перечню целей.
#    Три сценария (полные и прерванные SIGKILL): backup без AWG → сервер без
#    AWG; backup без AWG → сервер с AWG; backup с AWG → сервер без AWG.
#    Правило: файл, отсутствующий в backup, после успешного restore
#    отсутствует; при откате возвращается исходное состояние каждого файла,
#    включая ранее существовавшие.
# ===========================================================================
TX4_KEEP="$(mktemp -d /tmp/wgm-tx4.XXXXXX)"
chmod 700 "$TX4_KEEP"

# возможность работы с реальными dummy-интерфейсами (ядро Linux, netns):
# dummy-интерфейс — реальный сетевой объект ядра (не заглушка), iface_exists
# видит его так же, как production-интерфейс
DUMMY_IFACE_OK=0
if command -v ip >/dev/null 2>&1 && ip link add wgmprobe0 type dummy >/dev/null 2>&1; then
    ip link del wgmprobe0 2>/dev/null
    DUMMY_IFACE_OK=1
fi

# --- источник A: копия БЕЗ AWG (сервер только с WG) ---------------------------
testenv_init "tx4-src-noawg"
testenv_wg_init
wgm_run add wg tx4-client --stdout >/dev/null
t_assert_rc "ТЗ4§1: исходный клиент wg создан" 0 "$WGM_RC"
NOAWG_BAK="$TX4_KEEP/noawg.wgmb"
NOAWG_PASS="$TX4_KEEP/noawg-pass"
printf 'tx4-noawg-pass-88\n' >"$NOAWG_PASS"
chmod 600 "$NOAWG_PASS"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$NOAWG_PASS" bash "$TEST_WGM" backup "$NOAWG_BAK" >/dev/null 2>&1
t_assert_rc "ТЗ4§1: копия БЕЗ AWG создана менеджером" 0 "$?"
NOAWG_WG_CONF_CONTENT="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
NOAWG_WG_REG_CONTENT="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
testenv_cleanup

# --- источник B: копия С AWG ---------------------------------------------------
testenv_init "tx4-src-awg"
testenv_wg_init
HAVE_AWG_TX4=0
if command -v awg >/dev/null 2>&1 && command -v awg-quick >/dev/null 2>&1; then
    testenv_awg_init && HAVE_AWG_TX4=1
fi
wgm_run add wg tx4a-client --stdout >/dev/null
AWG_BAK="$TX4_KEEP/awg.wgmb"
AWG_PASS="$TX4_KEEP/awg-pass"
printf 'tx4-awg-pass-99\n' >"$AWG_PASS"
chmod 600 "$AWG_PASS"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$AWG_PASS" bash "$TEST_WGM" backup "$AWG_BAK" >/dev/null 2>&1
t_assert_rc "ТЗ4§1: копия С AWG создана менеджером" 0 "$?"
AWG_WG_CONF_CONTENT="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
AWG_WG_REG_CONTENT="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
if (( HAVE_AWG_TX4 )); then
    AWG_CONF_CONTENT="$(cat "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf")"
    AWG_REG_CONTENT="$(cat "$TEST_ROOT/etc/wg-manager/registry/awg.tsv")"
    AWG_PARAMS_CONTENT="$(cat "$TEST_ROOT/etc/wg-manager/awg-params")"
else
    t_notested "ТЗ4§1: сценарии с AWG (копия с AWG, сервер с AWG)" "утилиты awg/awg-quick отсутствуют в этом окружении"
fi
testenv_cleanup

# --- 9.1 сценарий 1 (полный): backup без AWG → сервер без AWG ------------------
testenv_init "tx4-s1-full"
testenv_wg_init
wgm_run add wg s1-client --stdout >/dev/null
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$NOAWG_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$NOAWG_BAK" >/dev/null 2>&1
t_assert_rc "ТЗ4§1(1): backup без AWG → сервер без AWG, полный restore => rc=0" 0 "$?"
t_assert_eq "ТЗ4§1(1): wg0.conf установлен из копии" "$NOAWG_WG_CONF_CONTENT" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
t_assert_eq "ТЗ4§1(1): реестр wg установлен из копии" "$NOAWG_WG_REG_CONTENT" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
s1_awg_left=0
for f in etc/amnezia/amneziawg/awg0.conf etc/wg-manager/registry/awg.tsv etc/wg-manager/awg-params; do
    [[ -e "$TEST_ROOT/$f" ]] && s1_awg_left=$(( s1_awg_left + 1 ))
done
t_assert_eq "ТЗ4§1(1): AWG-файлы отсутствуют (их не было ни на сервере, ни в копии)" 0 "$s1_awg_left"
journal_tx4=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_tx4=1
t_assert_eq "ТЗ4§1(1): журнал снят после полного restore" 0 "$journal_tx4"
testenv_cleanup

# --- 9.2 сценарий 2 (полный): backup без AWG → сервер С AWG ---------------------
# КЛЮЧЕВАЯ проверка ТЗ4 §1.3-§1.4: прежние AWG-файлы НЕ остаются на месте;
# AWG-runtime (работающий интерфейс) останавливается restore'ом
if (( HAVE_AWG_TX4 )); then
testenv_init "tx4-s2-full"
testenv_wg_init
testenv_awg_init
wgm_run add wg s2-client --stdout >/dev/null
S2_ENV_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
if (( DUMMY_IFACE_OK )); then
    ip link add awg0 type dummy 2>/dev/null && t_ok "ТЗ4§1(2): работающий интерфейс awg0 создан (dummy ядра)" \
        || t_fail "ТЗ4§1(2): работающий интерфейс awg0 создан (dummy ядра)" "ip link add не выполнен"
fi
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$NOAWG_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$NOAWG_BAK" >/dev/null 2>&1
t_assert_rc "ТЗ4§1(2): backup без AWG → сервер с AWG, полный restore => rc=0" 0 "$?"
s2_awg_left=0
for f in etc/amnezia/amneziawg/awg0.conf etc/wg-manager/registry/awg.tsv etc/wg-manager/awg-params; do
    [[ -e "$TEST_ROOT/$f" ]] && s2_awg_left=$(( s2_awg_left + 1 ))
done
t_assert_eq "ТЗ4§1(2): AWG-конфигурация, AWG-реестр и AWG-параметры УДАЛЕНЫ успешным restore" 0 "$s2_awg_left"
t_assert_eq "ТЗ4§1(2): wg0.conf установлен из копии" "$NOAWG_WG_CONF_CONTENT" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
t_assert_eq "ТЗ4§1(2): реестр wg установлен из копии" "$NOAWG_WG_REG_CONTENT" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
if (( DUMMY_IFACE_OK )); then
    if ip link show dev awg0 >/dev/null 2>&1; then
        t_fail "ТЗ4§1(2): runtime AWG остановлен (интерфейс awg0 удалён restore'ом)" "интерфейс остался работать"
        ip link del awg0 2>/dev/null
    else
        t_ok "ТЗ4§1(2): runtime AWG остановлен (интерфейс awg0 удалён restore'ом)"
    fi
fi
journal_tx4=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_tx4=1
t_assert_eq "ТЗ4§1(2): журнал снят" 0 "$journal_tx4"
grep -q "$(printf 'restore\tok')" "$TEST_ROOT/var/log/wg-manager.log" 2>/dev/null \
    && t_ok "ТЗ4§1(2): в журнал администрирования записано 'restore ok' (полное восстановление)" \
    || t_fail "ТЗ4§1(2): в журнале администрирования 'restore ok'" "запись не найдена"
testenv_cleanup
fi

# --- 9.3 сценарий 3 (полный): backup с AWG → сервер без AWG ---------------------
if (( HAVE_AWG_TX4 )); then
testenv_init "tx4-s3-full"
testenv_wg_init
wgm_run add wg s3-client --stdout >/dev/null
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$AWG_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$AWG_BAK" >/dev/null 2>&1
t_assert_rc "ТЗ4§1(3): backup с AWG → сервер без AWG, полный restore => rc=0" 0 "$?"
t_assert_eq "ТЗ4§1(3): wg0.conf установлен из копии" "$AWG_WG_CONF_CONTENT" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
t_assert_eq "ТЗ4§1(3): реестр wg установлен из копии" "$AWG_WG_REG_CONTENT" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
[[ -f "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" ]] \
    && t_ok "ТЗ4§1(3): awg0.conf установлен из копии" \
    || t_fail "ТЗ4§1(3): awg0.conf установлен из копии" "файл отсутствует"
[[ -f "$TEST_ROOT/etc/wg-manager/registry/awg.tsv" ]] \
    && t_ok "ТЗ4§1(3): AWG-реестр установлен из копии" \
    || t_fail "ТЗ4§1(3): AWG-реестр установлен из копии" "файл отсутствует"
[[ -f "$TEST_ROOT/etc/wg-manager/awg-params" ]] \
    && t_ok "ТЗ4§1(3): AWG-параметры установлены из копии" \
    || t_fail "ТЗ4§1(3): AWG-параметры установлены из копии" "файл отсутствует"
testenv_cleanup
fi

# --- 9.4 сценарий 1 + SIGKILL: полный откат файлов и runtime -------------------
testenv_init "tx4-s1-kill"
testenv_wg_init
wgm_run add wg s1k-client --stdout >/dev/null
S1K_CONF_BEFORE="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
S1K_REG_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
WGM_TEST_RESTORE_PAUSE="after-files" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$NOAWG_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$NOAWG_BAK" >/dev/null 2>&1 &
victim_tx4=$!
if ! wait_restore_pause "after-files" 20; then
    kill -9 "$victim_tx4" 2>/dev/null; wait "$victim_tx4" 2>/dev/null
    t_fail "ТЗ4§1(1)+SIGKILL (дождались точки)" "маркер не появился"
else
    kill -9 "$victim_tx4" 2>/dev/null
    wait "$victim_tx4" 2>/dev/null
    wgm_run list
    t_assert_rc "ТЗ4§1(1)+SIGKILL: восстановление после SIGKILL => rc=0" 0 "$WGM_RC"
    t_assert_eq "ТЗ4§1(1)+SIGKILL: wg0.conf байтово возвращён" "$S1K_CONF_BEFORE" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
    t_assert_eq "ТЗ4§1(1)+SIGKILL: реестр wg байтово возвращён" "$S1K_REG_BEFORE" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
    s1k_awg_left=0
    for f in etc/amnezia/amneziawg/awg0.conf etc/wg-manager/registry/awg.tsv etc/wg-manager/awg-params; do
        [[ -e "$TEST_ROOT/$f" ]] && s1k_awg_left=$(( s1k_awg_left + 1 ))
    done
    t_assert_eq "ТЗ4§1(1)+SIGKILL: AWG-файлов нет после отката" 0 "$s1k_awg_left"
    journal_tx4=0
    [[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_tx4=1
    t_assert_eq "ТЗ4§1(1)+SIGKILL: журнал снят после отката" 0 "$journal_tx4"
fi
testenv_cleanup

# --- 9.5 сценарий 2 + SIGKILL: AWG-файлы сервера возвращаются откатом -----------
# §1.5: при откате возвращается исходное состояние КАЖДОГО файла, включая
# ранее существовавшие (restore успел их удалить — откат обязан восстановить)
if (( HAVE_AWG_TX4 )); then
testenv_init "tx4-s5-kill"
testenv_wg_init
testenv_awg_init
wgm_run add wg s5-client --stdout >/dev/null
S5_CONF_BEFORE="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
S5_REG_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
S5_AWG_CONF_BEFORE="$(cat "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf")"
S5_AWG_REG_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/registry/awg.tsv")"
S5_AWG_PARAMS_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/awg-params")"
S5_ENV_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
WGM_TEST_RESTORE_PAUSE="after-files" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$NOAWG_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$NOAWG_BAK" >/dev/null 2>&1 &
victim_tx4=$!
if ! wait_restore_pause "after-files" 20; then
    kill -9 "$victim_tx4" 2>/dev/null; wait "$victim_tx4" 2>/dev/null
    t_fail "ТЗ4§1(2)+SIGKILL (дождались точки)" "маркер не появился"
else
    kill -9 "$victim_tx4" 2>/dev/null
    wait "$victim_tx4" 2>/dev/null
    wgm_run list
    t_assert_rc "ТЗ4§1(2)+SIGKILL: восстановление после SIGKILL => rc=0" 0 "$WGM_RC"
    t_assert_eq "ТЗ4§1(2)+SIGKILL: AWG-конфигурация байтово возвращена" "$S5_AWG_CONF_BEFORE" "$(cat "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf")"
    t_assert_eq "ТЗ4§1(2)+SIGKILL: AWG-реестр байтово возвращён" "$S5_AWG_REG_BEFORE" "$(cat "$TEST_ROOT/etc/wg-manager/registry/awg.tsv")"
    t_assert_eq "ТЗ4§1(2)+SIGKILL: AWG-параметры байтово возвращены" "$S5_AWG_PARAMS_BEFORE" "$(cat "$TEST_ROOT/etc/wg-manager/awg-params")"
    t_assert_eq "ТЗ4§1(2)+SIGKILL: wg0.conf байтово возвращён" "$S5_CONF_BEFORE" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
    t_assert_eq "ТЗ4§1(2)+SIGKILL: реестр wg байтово возвращён" "$S5_REG_BEFORE" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
    t_assert_eq "ТЗ4§1(2)+SIGKILL: env байтово возвращён" "$S5_ENV_BEFORE" "$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
    journal_tx4=0
    [[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_tx4=1
    t_assert_eq "ТЗ4§1(2)+SIGKILL: журнал снят" 0 "$journal_tx4"
fi
testenv_cleanup
fi

# --- 9.6 сценарий 3 + SIGKILL: созданные restore AWG-файлы удалены откатом -----
if (( HAVE_AWG_TX4 )); then
testenv_init "tx4-s6-kill"
testenv_wg_init
wgm_run add wg s6-client --stdout >/dev/null
S6_CONF_BEFORE="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
S6_REG_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
S6_ENV_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
WGM_TEST_RESTORE_PAUSE="after-files" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$AWG_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$AWG_BAK" >/dev/null 2>&1 &
victim_tx4=$!
if ! wait_restore_pause "after-files" 20; then
    kill -9 "$victim_tx4" 2>/dev/null; wait "$victim_tx4" 2>/dev/null
    t_fail "ТЗ4§1(3)+SIGKILL (дождались точки)" "маркер не появился"
else
    kill -9 "$victim_tx4" 2>/dev/null
    wait "$victim_tx4" 2>/dev/null
    wgm_run list
    t_assert_rc "ТЗ4§1(3)+SIGKILL: восстановление после SIGKILL => rc=0" 0 "$WGM_RC"
    s6_awg_left=0
    for f in etc/amnezia/amneziawg/awg0.conf etc/wg-manager/registry/awg.tsv etc/wg-manager/awg-params; do
        [[ -e "$TEST_ROOT/$f" ]] && s6_awg_left=$(( s6_awg_left + 1 ))
    done
    t_assert_eq "ТЗ4§1(3)+SIGKILL: созданные restore AWG-файлы удалены откатом" 0 "$s6_awg_left"
    t_assert_eq "ТЗ4§1(3)+SIGKILL: wg0.conf байтово возвращён" "$S6_CONF_BEFORE" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
    t_assert_eq "ТЗ4§1(3)+SIGKILL: реестр wg байтово возвращён" "$S6_REG_BEFORE" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
    t_assert_eq "ТЗ4§1(3)+SIGKILL: env байтово возвращён" "$S6_ENV_BEFORE" "$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
fi
testenv_cleanup
fi

# ===========================================================================
# 10. ТЗ4 §2: откат с ОТСУТСТВУЮЩЕЙ конфигурацией и РАБОТАЮЩИМ интерфейсом
#     обязан завершаться RC_STATE (код 3), а не предупреждением.
#     Реальный путь: сервер без AWG-конфигурации, но с работающим awg0
#     (dummy-интерфейс ядра), backup С AWG; runtime-этап restore'а не может
#     применить конфиг к не-wireguard-интерфейсу => restore_fail => откат:
#     конфиг отсутствует, интерфейс работает => RC_STATE.
# ===========================================================================
if (( HAVE_AWG_TX4 && DUMMY_IFACE_OK )); then
testenv_init "tx4-rcstate"
testenv_wg_init
wgm_run add wg rc2-client --stdout >/dev/null
RC2_CONF_BEFORE="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
RC2_REG_BEFORE="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
ip link add awg0 type dummy 2>/dev/null \
    && t_ok "ТЗ4§2: работающий интерфейс awg0 (dummy ядра) создан" \
    || t_fail "ТЗ4§2: работающий интерфейс awg0 (dummy ядра) создан" "ip link add не выполнен"
RC2_ERR="$TX4_KEEP/rc2.err"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$AWG_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$AWG_BAK" >/dev/null 2>"$RC2_ERR"
rc2_rc=$?
t_assert_rc "ТЗ4§2: конфигурация отсутствует + интерфейс работает: откат НЕуспешен => rc=3 (RC_STATE)" 3 "$rc2_rc"
# журнал СОХРАНЁН (не снят): состояние неизвестно, откат не подтверждён
journal_rc2=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_rc2=1
t_assert_eq "ТЗ4§2: журнал восстановления СОХРАНЁН" 1 "$journal_rc2"
t_assert_file_contains "ТЗ4§2: явное сообщение: исходное состояние runtime неопределимо" "$RC2_ERR" "неопределимо"
t_assert_file_contains "ТЗ4§2: явное сообщение администратору о НЕИЗВЕСТНОМ состоянии" "$RC2_ERR" "НЕИЗВЕСТНО"
# WG-файлы откат вернул байтово; AWG-файлы удалены (их не было исходно)
t_assert_eq "ТЗ4§2: wg0.conf байтово возвращён откатом" "$RC2_CONF_BEFORE" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
t_assert_eq "ТЗ4§2: реестр wg байтово возвращён откатом" "$RC2_REG_BEFORE" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
rc2_awg_left=0
for f in etc/amnezia/amneziawg/awg0.conf etc/wg-manager/registry/awg.tsv etc/wg-manager/awg-params; do
    [[ -e "$TEST_ROOT/$f" ]] && rc2_awg_left=$(( rc2_awg_left + 1 ))
done
t_assert_eq "ТЗ4§2: AWG-файлы удалены откатом (исходно отсутствовали)" 0 "$rc2_awg_left"
grep -q "$(printf 'restore\tcritical')" "$TEST_ROOT/var/log/wg-manager.log" 2>/dev/null \
    && t_ok "ТЗ4§2: журнал администрирования фиксирует 'restore critical'" \
    || t_fail "ТЗ4§2: журнал администрирования фиксирует 'restore critical'" "запись не найдена"
# операции изменения конфигурации блокируются, пока журнал активен
wgm_run add wg blocked-tx4 --stdout >/dev/null 2>&1
t_assert_rc "ТЗ4§2: операции изменения конфигурации блокируются (rc=3)" 3 "$WGM_RC"
# ручное разрешение (как предписывает сообщение): удалить журнал и материалы
rm -f -- "$TEST_ROOT/var/lib/wg-manager/journal.active"
rm -rf -- "$TEST_ROOT/run/wg-manager"/restore.* "$TEST_ROOT/var/lib/wg-manager"/restore.* 2>/dev/null
ip link del awg0 2>/dev/null
wgm_run list >/dev/null 2>&1
t_assert_rc "ТЗ4§2: после ручного разрешения блокировка снята (rc=0)" 0 "$WGM_RC"
testenv_cleanup
else
    t_notested "ТЗ4§2: откат при отсутствующей конфигурации и работающем интерфейсе" "нет awg-утилит или возможности создавать интерфейсы (ip link add dummy) в этом окружении"
fi

# ===========================================================================
# 11. ТЗ4 §3: журнал существует, staging-каталог отсутствует.
#     Журнал НЕ удаляется автоматически; RC_STATE; изменения конфигурации
#     блокируются до ручного разрешения; выводится инструкция диагностики.
# ===========================================================================
testenv_init "tx4-nojstage"
testenv_wg_init
wgm_run add wg jstage-client --stdout >/dev/null
JSTAGE_CONF_BEFORE="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
cat >"$TEST_ROOT/var/lib/wg-manager/journal.active" <<'JOURNAL'
op=restore
stage=/nonexistent-restore-stage-gone
targets=etc/wireguard/wg0.conf etc/wg-manager/registry/wg.tsv etc/amnezia/amneziawg/awg0.conf etc/wg-manager/registry/awg.tsv etc/wg-manager/awg-params etc/wg-manager/wg-manager.env
fw_before=0
fw_applied=0
runtime_wg=0
runtime_awg=0
JOURNAL
chmod 600 "$TEST_ROOT/var/lib/wg-manager/journal.active"
wgm_run list >/dev/null 2>&1
t_assert_rc "ТЗ4§3: журнал без staging-каталога => rc=3 (RC_STATE)" 3 "$WGM_RC"
journal_jstage=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && journal_jstage=1
t_assert_eq "ТЗ4§3: журнал НЕ удалён автоматически" 1 "$journal_jstage"
t_assert_file_contains "ТЗ4§3: сообщение об невозможности подтвердить состояние" "$WGM_STDERR" "НЕВОЗМОЖНО подтвердить"
t_assert_file_contains "ТЗ4§3: инструкция диагностики в сообщении" "$WGM_STDERR" "wg-manager diagnose"
t_assert_file_contains "ТЗ4§3: инструкция по ручному разрешению (rm журнала)" "$WGM_STDERR" "rm "
# read-only команда status работает (диагностика доступна)
wgm_run status >/dev/null 2>&1
t_assert_rc "ТЗ4§3: read-only status доступен при блокировке" 0 "$WGM_RC"
# операции изменения конфигурации блокируются
wgm_run add wg blocked-jstage --stdout >/dev/null 2>&1
t_assert_rc "ТЗ4§3: операции изменения конфигурации блокируются (rc=3)" 3 "$WGM_RC"
t_assert_eq "ТЗ4§3: система не изменена (конфиг)" "$JSTAGE_CONF_BEFORE" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
# ручное разрешение снимает блокировку
rm -f -- "$TEST_ROOT/var/lib/wg-manager/journal.active"
wgm_run list >/dev/null 2>&1
t_assert_rc "ТЗ4§3: после ручного удаления журнала блокировка снята (rc=0)" 0 "$WGM_RC"
testenv_cleanup

# ===========================================================================
# 12. ТЗ4 §4: безопасное создание временного файла backup (mktemp + rename)
# ===========================================================================

# --- 12.1 symlink-атака по ПРЕДСКАЗУЕМОМУ временному имени (<backup>.tmp.<pid>) --
testenv_init "tx4-baksymlink"
testenv_wg_init
wgm_run add wg sym-client --stdout >/dev/null
# увеличенные итерации PBKDF2 дают окно для размещения symlink до записи
sed -i 's/^BACKUP_ITER=.*/BACKUP_ITER=2000000/' "$TEST_ROOT/etc/wg-manager/wg-manager.env"
SYMPASS="$TX4_KEEP/.sympass"
printf 'tx4-sym-pass-55\n' >"$SYMPASS"
chmod 600 "$SYMPASS"
OUTDIR="$TEST_ROOT/root"
SYM_OUT="$OUTDIR/sym.wgmb"
CANARY="$OUTDIR/canary.txt"
printf 'sym-canary-content\n' >"$CANARY"
chmod 600 "$CANARY"
sleep 1
PIDFILE="$TX4_KEEP/mgr.pid"
( WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$SYMPASS" \
    bash -c "echo \$\$ >'$PIDFILE'; exec '$TEST_WGM' backup '$SYM_OUT'" \
    >/dev/null 2>&1 ) &
bk_sym=$!
mgr_pid=""
for _i in $(seq 1 60); do
    [[ -s "$PIDFILE" ]] && { mgr_pid="$(cat "$PIDFILE")"; break; }
    sleep 0.2
done
[[ -n "$mgr_pid" ]] \
    && t_ok "ТЗ4§4: PID менеджера получен для предсказуемого имени" \
    || t_fail "ТЗ4§4: PID менеджера получен для предсказуемого имени" "pid-файл не появился"
if [[ -n "$mgr_pid" ]]; then
    # Заранее созданная символическая ссылка по ПРЕДСКАЗУЕМОМУ временному имени
    # прежней уязвимой схемы (<backup>.tmp.<pid>): canary-файл не должен измениться
    ln -sf "$CANARY" "$OUTDIR/sym.wgmb.tmp.$mgr_pid"
    ln -sf "$CANARY" "$OUTDIR/sym.wgmb.tmp.$$"
fi
wait "$bk_sym" 2>/dev/null
bk_sym_rc=$?
t_assert_rc "ТЗ4§4: backup при заранее созданном symlink по предсказуемому имени => rc=0" 0 "$bk_sym_rc"
t_assert_eq "ТЗ4§4: canary-файл НЕ изменён symlink-атакой" "sym-canary-content" "$(cat "$CANARY")"
if [[ -n "$mgr_pid" ]]; then
    [[ -L "$OUTDIR/sym.wgmb.tmp.$mgr_pid" ]] \
        && t_ok "ТЗ4§4: symlink по предсказуемому имени не тронут (по нему не писали)" \
        || t_fail "ТЗ4§4: symlink по предсказуемому имени не тронут" "ссылка заменена или удалена"
    rm -f -- "$OUTDIR/sym.wgmb.tmp.$mgr_pid"
fi
rm -f -- "$OUTDIR/sym.wgmb.tmp.$$" 2>/dev/null
[[ -f "$SYM_OUT" && ! -L "$SYM_OUT" ]] \
    && t_ok "ТЗ4§4: итоговый файл — регулярный файл (не symlink)" \
    || t_fail "ТЗ4§4: итоговый файл — регулярный файл" "не существует или symlink"
head -c 9 "$SYM_OUT" 2>/dev/null | grep -q 'WGKITBAK1' \
    && t_ok "ТЗ4§4: итоговый файл имеет формат WGKITBAK1" \
    || t_fail "ТЗ4§4: итоговый файл имеет формат WGKITBAK1" "магическая строка не найдена"
t_assert_eq "ТЗ4§4: права итогового файла 600" "600" "$(stat -c %a "$SYM_OUT" 2>/dev/null || echo none)"
# временных файлов в каталоге назначения не осталось
sym_leftovers="$(find "$OUTDIR" -maxdepth 1 -name 'wgmb.tmp.*' 2>/dev/null | wc -l)"
t_assert_eq "ТЗ4§4: после успешного backup временных файлов нет" 0 "$sym_leftovers"
testenv_cleanup

# --- 12.2 symlink-атака на САМОМ выходном пути: rename не следует по ссылке ------
testenv_init "tx4-baksymlink2"
testenv_wg_init
wgm_run add wg sym2-client --stdout >/dev/null
OUTDIR2="$TEST_ROOT/root"
SYM2_OUT="$OUTDIR2/attack.wgmb"
CANARY2="$OUTDIR2/canary2.txt"
printf 'sym2-canary-content\n' >"$CANARY2"
chmod 600 "$CANARY2"
sleep 1
ln -sf "$CANARY2" "$SYM2_OUT"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$SYMPASS" \
    bash "$TEST_WGM" backup "$SYM2_OUT" >/dev/null 2>&1
t_assert_rc "ТЗ4§4: backup при symlink на выходном пути => rc=0" 0 "$?"
t_assert_eq "ТЗ4§4: canary по ссылке на выходном пути НЕ перезаписан" "sym2-canary-content" "$(cat "$CANARY2")"
[[ -f "$SYM2_OUT" && ! -L "$SYM2_OUT" ]] \
    && t_ok "ТЗ4§4: выходной путь заменён регулярным файлом (по ссылке не писали)" \
    || t_fail "ТЗ4§4: выходной путь заменён регулярным файлом" "остался symlink или отсутствует"
sym2_leftovers="$(find "$OUTDIR2" -maxdepth 1 -name 'wgmb.tmp.*' 2>/dev/null | wc -l)"
t_assert_eq "ТЗ4§4: временных файлов нет (выходной путь через symlink)" 0 "$sym2_leftovers"
testenv_cleanup

# --- 12.3 недопустимые пути назначения: каталог и несуществующий каталог ----------
testenv_init "tx4-bakdir"
testenv_wg_init
wgm_run add wg dir-client --stdout >/dev/null
BAKDIR_OUT="$TEST_ROOT/root/backup-as-dir"
mkdir -m 700 "$BAKDIR_OUT"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$SYMPASS" \
    bash "$TEST_WGM" backup "$BAKDIR_OUT" >/dev/null 2>&1
t_assert_rc "ТЗ4§4: путь-каталог => rc=2 (usage)" 2 "$?"
dir_inside="$(find "$BAKDIR_OUT" -mindepth 1 2>/dev/null | wc -l)"
t_assert_eq "ТЗ4§4: в каталог-цель ничего не записано" 0 "$dir_inside"
dir_tmp="$(find "$TEST_ROOT/root" -maxdepth 1 -name 'wgmb.tmp.*' 2>/dev/null | wc -l)"
t_assert_eq "ТЗ4§4: временный файл очищен при ошибке (путь-каталог)" 0 "$dir_tmp"
dir_stage="$(find "$TEST_ROOT/run/wg-manager" "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 \( -name 'stage.*' -o -name 'restore.*' \) -type d 2>/dev/null | wc -l)"
t_assert_eq "ТЗ4§4: staging-каталог операции вычищен" 0 "$dir_stage"
dir_journal=0
[[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && dir_journal=1
t_assert_eq "ТЗ4§4: журнала нет" 0 "$dir_journal"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$SYMPASS" \
    bash "$TEST_WGM" backup "$TEST_ROOT/root/no-such-dir/x.wgmb" >/dev/null 2>&1
t_assert_rc "ТЗ4§4: несуществующий каталог назначения => rc=2" 2 "$?"
nodir_tmp="$(find "$TEST_ROOT/root" -maxdepth 1 -name 'wgmb.tmp.*' 2>/dev/null | wc -l)"
t_assert_eq "ТЗ4§4: следов не осталось (несуществующий каталог)" 0 "$nodir_tmp"
testenv_cleanup

# --- 12.4 очистка временного файла при ошибке записи (лимит размера файла) --------
# Реальная ошибка записи без подмен: ulimit -f (RLIM_FSIZE) — запись хвоста HMAC
# в 66 байт сверх лимита завершает внешний cat с SIGXFSZ; код обязан очистить
# временный файл, staging-каталог и журнал. Граница подбирается адаптивно.
TX4_LIM_OK=0
TX4_LIM_UNIT=0
probe_f="$TX4_KEEP/cal-f"
TX4_LIM_UNIT="$(bash -c 'ulimit -f 1 2>/dev/null; head -c 100000 /dev/zero >'"$probe_f"' 2>/dev/null; stat -c %s '"$probe_f"' 2>/dev/null' 2>/dev/null || echo 0)"
rm -f -- "$probe_f"
[[ "$TX4_LIM_UNIT" =~ ^[0-9]+$ ]] && (( TX4_LIM_UNIT >= 512 )) && TX4_LIM_OK=1 || TX4_LIM_OK=0
if (( TX4_LIM_OK )); then
    testenv_init "tx4-baklimit"
    testenv_wg_init
    wgm_run add wg lim-client --stdout >/dev/null
    LIM_OUT="$TEST_ROOT/root/limited.wgmb"
    lim_found=0
    lim_L=0
    for attempt in $(seq 1 8); do
        probe_out="$TEST_ROOT/root/probe.wgmb"
        WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$SYMPASS" \
            bash "$TEST_WGM" backup "$probe_out" >/dev/null 2>&1 || true
        [[ -f "$probe_out" ]] || { rm -f -- "$probe_out"; continue; }
        probe_size="$(stat -c %s "$probe_out")"
        rm -f -- "$probe_out"
        body_size=$(( probe_size - 66 ))
        lim_L=$(( (body_size + TX4_LIM_UNIT - 1) / TX4_LIM_UNIT ))
        gap=$(( lim_L * TX4_LIM_UNIT - body_size ))
        if (( gap <= 65 )); then
            lim_found=1
            break
        fi
        # добиваем размер комментария в реестре, чтобы закрыть границу;
        # rebuild НЕ выполняется: он перерисовывает реестр и удаляет комментарии
        need=$(( gap - 60 ))
        (( need < 1 )) && need=1
        pad="$(tr -dc 'a-zA-Z0-9' </dev/urandom 2>/dev/null | head -c "$need")"
        printf '# pad %s\n' "$pad" >>"$TEST_ROOT/etc/wg-manager/registry/wg.tsv"
    done
    if (( lim_found )); then
        bash -c "ulimit -f $lim_L; exec env WG_MANAGER_ROOT='$TEST_ROOT' WGM_PASSFILE='$SYMPASS' bash '$TEST_WGM' backup '$LIM_OUT'" \
            >/dev/null 2>&1
        lim_rc=$?
        if [[ "$lim_rc" == "1" ]]; then
            t_ok "ТЗ4§4: ошибка записи (лимит размера файла) => rc=1 (ошибка операции)"
        else
            t_fail "ТЗ4§4: ошибка записи (лимит размера файла) => rc=1" "получен rc=$lim_rc (граница лимита сместилась)"
        fi
        lim_tmp="$(find "$TEST_ROOT/root" -maxdepth 1 -name 'wgmb.tmp.*' 2>/dev/null | wc -l)"
        t_assert_eq "ТЗ4§4: временный файл УДАЛЁН при ошибке записи" 0 "$lim_tmp"
        lim_out_exists=0
        [[ -e "$LIM_OUT" ]] && lim_out_exists=1
        t_assert_eq "ТЗ4§4: несозданный итоговый файл не оставлен" 0 "$lim_out_exists"
        lim_stage="$(find "$TEST_ROOT/run/wg-manager" "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 \( -name 'stage.*' -o -name 'restore.*' \) -type d 2>/dev/null | wc -l)"
        t_assert_eq "ТЗ4§4: staging-каталог очищен при ошибке записи" 0 "$lim_stage"
        lim_journal=0
        [[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && lim_journal=1
        t_assert_eq "ТЗ4§4: журнал отсутствует" 0 "$lim_journal"
    else
        t_notested "ТЗ4§4: очистка временного файла при ошибке записи (ulimit -f)" "не удалось детерминированно выставить границу размера файла за 8 попыток в этом окружении"
    fi
    testenv_cleanup
else
    t_notested "ТЗ4§4: очистка временного файла при ошибке записи (ulimit -f)" "лимит размера файлов (ulimit -f) не работает в этом окружении"
fi

# --- честная фиксация ограничений транзакционных тестов --------------------
t_notested "runtime-этап restore на живом интерфейсе (wg syncconf/awg syncconf)" "в стенде нет модуля ядра wireguard/amneziawg — runtime-этап завершается без ошибки (интерфейс не поднят), но фактическая перезагрузка runtime проверяется приёмочными испытаниями на VPS"
t_notested "откат firewall при сбое внутри nft -f (реальная ошибка применения)" "не воспроизводится без подмен: сгенерированный ruleset валиден; механизм отката firewall задействуется в тестах SIGKILL (fw_applied=1) и проверяется кодом"
t_notested "перезапуск ИСХОДНО работавшего интерфейса при откате (restore_start_runtime)" "в стенде нет модуля ядра amneziawg/wireguard: подъём интерфейса невозможен (фиксируется честно RC_STATE); проверяется приёмочными испытаниями на VPS. Примечание v1.4.0 (ТЗ5 §6.1): функция поднимает ТОЛЬКО runtime — enable-состояние юнита восстанавливается отдельно (restore_unit_state) и проверено группой tests/systemd на mock systemctl"
t_notested "остановка AWG-runtime реальным systemctl (юнит awg-quick@awg0)" "в стенде systemd не запущен; удаление работающего интерфейса проверено напрямую через ip link del (ядро); в v1.4.0 ошибки systemctl более НЕ маскируются предупреждением (ТЗ5 §5: проверка фактического состояния, неудача — откат/RC_STATE); полная матрица состояний systemd с mock systemctl — группа tests/systemd; реальный systemd — docs/reports/REAL_SYSTEMD_TESTS.md (приёмочные испытания на VPS)"


# ===========================================================================
# Группа 9. ТЗ7 (v1.5.0): remove --yes, персистентность firewall, блокировки,
#            безопасное удаление AWG, персистентный staging restore
# ===========================================================================

# --- 9.1 (ТЗ7 §2.4) remove --yes БЕЗ TTY и БЕЗ WGM_CONFIRM -------------------
testenv_init "tz7-remove-yes"
testenv_wg_init
wgm_run add wg rm-yes-cli --stdout >/dev/null
t_assert_rc "ТЗ7 2.4: клиент для remove --yes добавлен" 0 "$WGM_RC"
# удаление С --yes без TTY (stdin=/dev/null) и без WGM_CONFIRM: интерактивного
# запроса быть НЕ должно (v1.4.1 принимал флаг, но confirm всё равно спрашивал)
WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" remove wg rm-yes-cli --yes </dev/null >/dev/null 2>&1
t_assert_rc "ТЗ7 2.4: remove wg ИМЯ --yes без TTY => rc=0" 0 "$?"
t_assert_eq "ТЗ7 2.4: клиент реально удалён из реестра" 0 "$(awk -F'\t' 'NR>1' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" | wc -l)"
t_assert_eq "ТЗ7 2.4: peer удалён из конфига" 0 "$(grep -c '^PublicKey' "$TEST_ROOT/etc/wireguard/wg0.conf")"
# обратная семантика: БЕЗ --yes и без TTY — подтверждение получить нельзя => отказ
wgm_run add wg rm-no-cli --stdout >/dev/null
WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" remove wg rm-no-cli </dev/null >/dev/null 2>&1
t_assert_rc "ТЗ7 2.4: remove без --yes без TTY => отказ rc=2" 2 "$?"
t_assert_eq "ТЗ7 2.4: клиент НЕ удалён при отказе подтверждения" 1 "$(awk -F'\t' 'NR>1' "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" | wc -l)"
testenv_cleanup

# --- 9.2 (ТЗ7 §2.4) remove-awg --yes: подтверждение отключается --------------
testenv_init "tz7-remove-awg-yes"
testenv_wg_init
# AWG не установлен: remove-awg --yes проходит дальше подтверждения и завершает
# свою логику без интерактивного запроса (stdin=/dev/null, без WGM_CONFIRM)
WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" remove-awg --yes </dev/null >/dev/null 2>&1
t_assert_rc "ТЗ7 2.4: remove-awg --yes без TTY => подтверждение не запрашивается" 0 "$?"
# БЕЗ --yes и без TTY — отказ, как у remove
WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" remove-awg </dev/null >/dev/null 2>&1
t_assert_rc "ТЗ7 2.4: remove-awg без --yes без TTY => отказ rc=2" 2 "$?"
testenv_cleanup

# --- 9.3 (ТЗ7 §2.1) персистентность firewall: сохранение + восстановление -----
# Реальный nftables (группа выполняется в user namespace с настоящим nft):
# apply сохраняет применённый ruleset; boot восстанавливает правила ПОСЛЕ
# «пропажи» таблицы (модель перезагрузки); повторный boot идемпотентен;
# fw_remove удаляет и сохранённую конфигурацию; boot без неё — безопасный отказ
testenv_init "tz7-fw-persist"
testenv_wg_init
SAVEDFW="$TEST_ROOT/etc/wg-manager/firewall.ruleset"
wgm_run firewall apply >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1: firewall apply => rc=0" 0 "$WGM_RC"
t_assert_eq "ТЗ7 2.1: применённый ruleset СОХРАНЁН (постоянная конфигурация)" 1 "$([[ -s "$SAVEDFW" ]] && echo 1 || echo 0)"
t_assert_eq "ТЗ7 2.1: права сохранённого ruleset 600" "600" "$(stat -c %a "$SAVEDFW" 2>/dev/null)"
for frag in 'udp dport 51873' 'tcp dport 2222' 'masquerade' 'no WG peer-to-peer'; do
    t_assert_file_contains "ТЗ7 2.1: сохранённый ruleset содержит '$frag'" "$SAVEDFW" "$frag"
done
t_assert_file_not_contains "ТЗ7 2.1: сохранённый ruleset НЕ содержит AWG-правил (конфига AWG нет)" "$SAVEDFW" 'udp dport 51874'
# «перезагрузка»: правила в ядре пропали (модель потери таблицы при reboot)
nft delete table inet wgmanager 2>/dev/null
t_assert_eq "ТЗ7 2.1: таблица удалена (модель reboot: правил в ядре нет)" 0 "$(nft list table inet wgmanager >/dev/null 2>&1 && echo 1 || echo 0)"
wgm_run firewall boot >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1: firewall boot восстанавливает правила из сохранённой конфигурации" 0 "$WGM_RC"
t_assert_eq "ТЗ7 2.1: таблица wgmanager восстановлена после boot" 1 "$(nft list table inet wgmanager >/dev/null 2>&1 && echo 1 || echo 0)"
nft list table inet wgmanager >"$TEST_ROOT/run/fw-boot-check.nft" 2>/dev/null
t_assert_file_contains "ТЗ7 2.1: восстановленная таблица содержит запрет WG peer-to-peer" "$TEST_ROOT/run/fw-boot-check.nft" 'no WG peer-to-peer'
t_assert_file_contains "ТЗ7 2.1: восстановленная таблица содержит NAT" "$TEST_ROOT/run/fw-boot-check.nft" 'masquerade'
rm -f "$TEST_ROOT/run/fw-boot-check.nft"
# идемпотентность повторного применения
wgm_run firewall boot >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1: повторный firewall boot идемпотентен (rc=0)" 0 "$WGM_RC"
wgm_run firewall boot >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1: третий firewall boot идемпотентен (rc=0)" 0 "$WGM_RC"
# fw_remove удаляет и сохранённую конфигурацию
wgm_run firewall remove >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1: firewall remove => rc=0" 0 "$WGM_RC"
t_assert_eq "ТЗ7 2.1: сохранённая конфигурация удалена вместе с правилами" 0 "$([[ -e "$SAVEDFW" ]] && echo 1 || echo 0)"
# boot без сохранённой конфигурации — безопасный отказ (VPN не должен
# подниматься без правил: юнит wg-manager-firewall.service завершается ошибкой)
wgm_run firewall boot >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1: boot без сохранённой конфигурации => безопасный отказ rc=1" 1 "$WGM_RC"
testenv_cleanup

# --- 9.4 (ТЗ7 §2.1.9) правила AWG не остаются после удаления AWG --------------
testenv_init "tz7-fw-awg-rules"
testenv_wg_init
SAVEDFW2="$TEST_ROOT/etc/wg-manager/firewall.ruleset"
wgm_run firewall apply --with-awg >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1.9: apply --with-awg => rc=0" 0 "$WGM_RC"
t_assert_file_contains "ТЗ7 2.1.9: сохранённый ruleset содержит AWG-правила" "$SAVEDFW2" 'udp dport 51874'
t_assert_file_contains "ТЗ7 2.1.9: сохранённый ruleset содержит NAT AWG" "$SAVEDFW2" 'NAT AWG'
# удаление AWG: правила AWG исчезают, правила WG остаются (перегенерация whole-ruleset)
wgm_run firewall apply --without-awg >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1.9: apply --without-awg => rc=0" 0 "$WGM_RC"
t_assert_file_not_contains "ТЗ7 2.1.9: правила AWG НЕ остаются после удаления AWG" "$SAVEDFW2" 'udp dport 51874'
t_assert_file_not_contains "ТЗ7 2.1.9: NAT AWG НЕ остаётся после удаления AWG" "$SAVEDFW2" 'NAT AWG'
t_assert_file_contains "ТЗ7 2.1.9: правила WG сохраняются при изменении конфигурации AWG" "$SAVEDFW2" 'udp dport 51873'
t_assert_file_contains "ТЗ7 2.1.9: NAT WG сохраняется при изменении конфигурации AWG" "$SAVEDFW2" 'NAT WG'
t_assert_file_contains "ТЗ7 2.1.9: запрет WG peer-to-peer сохраняется" "$SAVEDFW2" 'no WG peer-to-peer'
wgm_run firewall remove >/dev/null 2>&1
t_assert_rc "ТЗ7 2.1.9: очистка firewall после сценария" 0 "$WGM_RC"
testenv_cleanup

# --- 9.5 (ТЗ7 §2.5) сериализация firewall apply общей блокировкой -------------
testenv_init "tz7-fw-lock"
testenv_wg_init
LOCKM="$TEST_ROOT/run/wg-manager/manager.lock"
mkdir -p "$TEST_ROOT/run/wg-manager"
# держатель занимает manager.lock на 3 секунды; firewall apply обязан ДОЖДАТЬСЯ
# освобождения (общий механизм блокировки менеджера), затем применить правила
flock -x "$LOCKM" sleep 3 & lockholder=$!
sleep 0.3
fw_start="$(date +%s)"
wgm_run firewall apply >/dev/null 2>&1
fw_rc="$WGM_RC"
fw_elapsed=$(( $(date +%s) - fw_start ))
kill "$lockholder" 2>/dev/null; wait "$lockholder" 2>/dev/null
t_assert_rc "ТЗ7 2.5: firewall apply дождался блокировки и применил правила" 0 "$fw_rc"
if (( fw_elapsed >= 2 )); then
    t_ok "ТЗ7 2.5: firewall apply ожидал общего лока (сериализация; ${fw_elapsed}s)"
else
    t_fail "ТЗ7 2.5: firewall apply ожидал общего лока (сериализация)" "прошёл за ${fw_elapsed}s — блокировка не задействована"
fi
t_assert_eq "ТЗ7 2.5: правила применены после ожидания (таблица существует)" 1 "$(nft list table inet wgmanager >/dev/null 2>&1 && echo 1 || echo 0)"
# firewall remove — тоже под общей блокировкой
flock -x "$LOCKM" sleep 2 & lockholder2=$!
sleep 0.3
wgm_run firewall remove >/dev/null 2>&1
rmrc="$WGM_RC"
kill "$lockholder2" 2>/dev/null; wait "$lockholder2" 2>/dev/null
t_assert_rc "ТЗ7 2.5: firewall remove дождался блокировки и удалил правила" 0 "$rmrc"
testenv_cleanup

# --- 9.6 (ТЗ7 §2.3) remove-awg с вручную запущенным интерфейсом (вне systemd) --
# интерфейс awg0 существует (dummy), юнит systemd не активен (systemd в стенде
# не запущен): остановка выполняется резервным путём (ip link del), конфиг
# AWG заранее не создавался — удаление завершается безопасно
testenv_init "tz7-rmawg-manual"
testenv_wg_init
if ip link add awg0 type dummy 2>/dev/null; then
    HAVE_DUMMY_AWG=1
else
    HAVE_DUMMY_AWG=0
fi
if (( HAVE_DUMMY_AWG )); then
    WG_MANAGER_ROOT="$TEST_ROOT" bash "$TEST_WGM" remove-awg --yes </dev/null >/dev/null 2>&1
    t_assert_rc "ТЗ7 2.3: remove-awg при вручную запущенном awg0 => rc=0" 0 "$?"
    t_assert_eq "ТЗ7 2.3: интерфейс awg0 остановлен и исчез" 0 "$(ip link show dev awg0 >/dev/null 2>&1 && echo 1 || echo 0)"
else
    t_notested "ТЗ7 2.3: remove-awg при вручную запущенном awg0" "user namespace не позволяет создать dummy-интерфейс awg0"
fi
testenv_cleanup

# --- 9.6a (ТЗ7 §2.3/§2.1.9) ошибка firewall должна прервать remove-awg -----
# Регрессия v1.5.0: раньше ошибка fw_apply without-awg только предупреждалась,
# после чего конфиг переносился и команда логировала remove-awg ok — сохранённый
# ruleset мог продолжить открывать AWG-порт после reboot.
testenv_init "tz7-rmawg-fw-failure"
testenv_wg_init
mkdir -p "$TEST_ROOT/etc/systemd/system/awg-quick@awg0.service.d"
printf '[Interface]\nAddress = 10.77.78.1/24\n' >"$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf"
chmod 600 "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf"
printf '[Unit]\nRequires=wg-manager-firewall.service\n' >"$TEST_ROOT/etc/systemd/system/awg-quick@awg0.service.d/50-wg-manager.conf"
printf 'previous-confirmed-ruleset\n' >"$TEST_ROOT/etc/wg-manager/firewall.ruleset"
mkdir -p "$TEST_ROOT/run/fail-bin"
cat >"$TEST_ROOT/run/fail-bin/nft" <<'NFTFAIL'
#!/usr/bin/env bash
if [[ "$1 $2" == "list tables" ]]; then exit 0; fi
if [[ "$1 $2 $3" == "list table inet" ]]; then exit 1; fi
if [[ "$1 $2" == "-c -f" ]]; then
    printf 'injected nft validation failure\n' >&2
    exit 1
fi
exit 1
NFTFAIL
chmod 700 "$TEST_ROOT/run/fail-bin/nft"
PATH="$TEST_ROOT/run/fail-bin:$PATH" WG_MANAGER_ROOT="$TEST_ROOT" WGM_CONFIRM=yes \
    bash "$TEST_WGM" remove-awg --yes </dev/null >/dev/null 2>&1
rmawg_fw_rc=$?
if (( rmawg_fw_rc != 0 )); then
    t_ok "ТЗ7 2.3: ошибка применения firewall без AWG прерывает remove-awg"
else
    t_fail "ТЗ7 2.3: ошибка применения firewall без AWG прерывает remove-awg" "команда неожиданно завершилась rc=0"
fi
t_assert_eq "ТЗ7 2.3: конфиг AWG сохранён при ошибке firewall" 1 \
    "$([[ -f "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" ]] && echo 1 || echo 0)"
t_assert_eq "ТЗ7 2.3: drop-in AWG сохранён при ошибке firewall" 1 \
    "$([[ -f "$TEST_ROOT/etc/systemd/system/awg-quick@awg0.service.d/50-wg-manager.conf" ]] && echo 1 || echo 0)"
t_assert_eq "ТЗ7 2.3: предыдущий boot-ruleset не изменён при ошибке firewall" \
    "previous-confirmed-ruleset" "$(cat "$TEST_ROOT/etc/wg-manager/firewall.ruleset")"
testenv_cleanup

# --- 9.7 (ТЗ7 §2.6) staging и журнал прерванного restore — в /var/lib -------
# (постоянное хранилище, «переживает» перезагрузку по построению путей)
testenv_init "tz7-persist-stage"
testenv_wg_init
wgm_run add wg persist-cli --stdout >/dev/null
PS_PASS="$TX_KEEP/ps-pass"
PS_BAK="$TX_KEEP/ps.wgmb"
printf 'tz7-persist-pass-99\n' >"$PS_PASS"
chmod 600 "$PS_PASS"
WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$PS_PASS" bash "$TEST_WGM" backup "$PS_BAK" >/dev/null 2>&1
t_assert_rc "ТЗ7 2.6: копия создана" 0 "$?"
WGM_TEST_RESTORE_PAUSE="after-first-file" WG_MANAGER_ROOT="$TEST_ROOT" \
    WGM_PASSFILE="$PS_PASS" WGM_CONFIRM=yes \
    bash "$TEST_WGM" restore "$PS_BAK" >/dev/null 2>&1 &
persist_pid=$!
if ! wait_restore_pause "after-first-file" 20; then
    kill -9 "$persist_pid" 2>/dev/null; wait "$persist_pid" 2>/dev/null
    t_fail "ТЗ7 2.6: дождались точки остановки restore" "маркер не появился"
else
    kill -9 "$persist_pid" 2>/dev/null
    wait "$persist_pid" 2>/dev/null
    t_assert_eq "ТЗ7 2.6: журнал прерванного restore — в постоянном /var/lib/wg-manager" 1 \
        "$([[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && echo 1 || echo 0)"
    ps_stage="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d | wc -l)"
    t_assert_eq "ТЗ7 2.6: staging прерванного restore — в постоянном /var/lib/wg-manager" 1 "$ps_stage"
    t_assert_eq "ТЗ7 2.6: материалов restore в /run НЕТ (tmpfs не участвует)" 0 \
        "$(find "$TEST_ROOT/run/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null | wc -l)"
    # следующий запуск менеджера откатывает прерванный restore (журнал+staging пережили «перезагрузку»)
    wgm_run list >/dev/null 2>&1
    t_assert_rc "ТЗ7 2.6: recovery прерванного restore по постоянному журналу => rc=0" 0 "$WGM_RC"
    ps_after="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d | wc -l)"
    t_assert_eq "ТЗ7 2.6: staging удалён после успешного отката" 0 "$ps_after"
    t_assert_eq "ТЗ7 2.6: журнал снят после успешного отката" 0 "$([[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]] && echo 1 || echo 0)"
fi
testenv_cleanup


rm -rf "$TX_KEEP" "$TX4_KEEP"

t_done
