#!/usr/bin/env bash
# backup.sh — шифрованные резервные копии и восстановление
#
# КРИПТОСХЕМА (замена прежней AES-256-CBC без аутентификации, замечание аудита §3.7 ТЗ2):
#   шифрование    : AES-256-CTR (openssl enc), случайная соль внутри Salted__-блоба
#   выработка ключа: PBKDF2-HMAC-SHA256, N итераций (по умолчанию 600000)
#   аутентификация: HMAC-SHA256 (encrypt-then-MAC) поверх всего файла;
#                   ключ MAC выводится тем же PBKDF2 из независимой случайной соли salt2
#   секреты       : пароль — stdin (никогда в argv), ключи — tmpfs-файлы 0600
# HMAC вычисляется конструкцией ipad/opad через `openssl dgst` (вход только stdin),
# что не помещает ключ MAC в argv; корректность конструкции проверена побайтово
# против эталонной реализации `openssl mac ... HMAC` (см. tests/unit).
#
# ДИАПАЗОН ИТЕРАЦИЙ PBKDF2 (замечание №2 ТЗ3): 100000..5000000 (см. common.sh).
# Число итераций из заголовка архива проверяется ДО любого вызова OpenSSL —
# недопустимый заголовок отвергается быстро, затратная PBKDF2 не запускается.
#
# ТРАНЗАКЦИОННОСТЬ RESTORE (замечание №1 ТЗ3). До изменения файлов фиксируется
# ПОЛНОЕ исходное состояние всех целевых файлов: существование, содержимое,
# права; для отсутствовавших — явные маркеры отсутствия. Журнал снимается
# только после завершения ВСЕХ обязательных этапов (установка файлов →
# согласованность реестр↔конфиг → runtime WG/AWG → firewall с проверками).
# Ошибка любого этапа → откат файлов, runtime и firewall с проверкой результата;
# неудачный откат — RC_STATE (состояние неизвестно). Прерванный SIGKILL'ом
# restore откатывается при следующем запуске менеджера (restore_recover).
#
# ТЗ4 (v1.3.0), финальные исправления:
#   §1 перечень целей restore — ПОЛНЫЙ канонический (а не только файлы из архива):
#      файл, отсутствующий в backup, после успешного restore также отсутствует
#      (AWG-конфигурация, AWG-реестр, AWG-параметры, env); runtime протокола
#      без конфигурации останавливается; откат возвращает каждый файл, включая
#      ранее существовавшие, и исходное состояние runtime (журнал фиксирует
#      runtime_wg/runtime_awg на начало операции).
#   §2 откат runtime: конфигурация отсутствует, интерфейс работает — откат
#      НЕуспешен (RC_STATE=3), предупреждение успехом не считается, журнал
#      сохраняется, администратору явно сообщается «состояние неизвестно».
#   §3 журнал без staging-каталога: исходное состояние подтвердить нельзя —
#      журнал НЕ удаляется, RC_STATE, изменения конфигурации блокируются
#      до ручного разрешения (инструкция диагностики в сообщении).
#   §4 временный файл backup: mktemp (O_CREAT|O_EXCL, права 600 ДО записи,
#      не следует по символическим ссылкам) в каталоге назначения + атомарный
#      rename; предсказуемое имя <backup>.tmp.<pid> больше не используется.
#
# ТЗ5 (v1.4.0) — восстановление ИСХОДНОГО состояния systemd при откате restore:
#   §3/§4 до любых изменений фиксируется состояние systemd-юнита каждого
#      протокола (имя юнита — из фактической реализации проекта: wg-quick@<iface>;
#      полный токен systemctl is-enabled, не сводить к enabled/disabled) и
#      записывается в журнал (unit_state_wg/unit_state_awg + unit_load_*);
#      недостоверное состояние — отказ ДО начала изменений (RC_OP);
#   §5 restore_stop_runtime: каждая операция с systemd проверяется по
#      ФАКТИЧЕСКОМУ состоянию (exit code не маскируется успехом, успех exit
#      кода не считается успехом при противоречии фактическому состоянию);
#   §6 откат возвращает ОБА измерения: runtime (только исходно работавший
#      интерфейс; безусловный enable работавшего запрещён) и enable/mask-
#      состояние юнита (enabled/enabled-runtime/disabled/disabled-runtime/
#      masked/masked-runtime — соответствующей командой; static/indirect/
#      generated/transient/not-found — не трогаются), с проверкой итога;
#      runtime и enable-состояние не подменяют друг друга;
#   §7 неполный откат — RC_STATE, журнал/staging сохраняются, изменяющие
#      операции блокируются (механизм активного журнала), status и diagnose
#      остаются доступны;
#   §8 recovery после SIGKILL дополнен проверкой/восстановлением systemd;
#      журнал старого формата v1.3.0 (без unit_state_*) — безопасная обработка:
#      откат файлов/runtime выполнен по возможности, но состояние systemd
#      подтвердить нельзя — RC_STATE, журнал сохраняется, разблокировка
#      вручную (см. docs/BACKUP_RESTORE.md).
#
# ТЗ6 (v1.4.1) — раздельная обработка ПОСТОЯННОЙ и runtime-областей systemd:
#   §3 enabled и enabled-runtime обрабатываются РАЗДЕЛЬНО: обычный
#      systemctl disable НЕ удаляет runtime-ссылки включения (область /run) —
#      для runtime-включения применяется disable --runtime, для постоянного —
#      disable; после снятия постоянного включения остаток enabled-runtime
#      снимается runtime-операцией и итог не считается успешным, пока
#      фактическое состояние включённо;
#   §4 masked и masked-runtime восстанавливаются раздельно (mask / mask
#      --runtime), включая кросс-переходы (снятие постоянной маски при возврате
#      runtime-маски и наоборот) парой unmask+mask в нужных областях;
#   §5 полный документированный перечень токенов is-enabled (man systemd
#      255 / src/shared/unit-file.c: enabled, enabled-runtime, linked,
#      linked-runtime, alias, masked, masked-runtime, static, disabled,
#      indirect, generated, transient, bad, not-found; токенов disabled-runtime/
#      indirect-runtime/generated-runtime в systemd 255 НЕ существует —
#      распознаются защитно как НЕподдерживаемые); состояния БЕЗ надёжного
#      обратного преобразования (linked/linked-runtime/alias/bad и пр.) —
#      отказ ДО НАЧАЛА изменений (RC_OP, с названным конкретным токеном);
#      неизвестное состояние не превращается в disabled;
#   §7 mock systemctl в тестах моделирует постоянную и runtime-области
#      РАЗДЕЛЬНО (tests/systemd/run_systemd_restore_tests.sh).
#
# ВРЕМЕННЫЕ ФАЙЛЫ (замечание №3 ТЗ3): все материалы восстановления создаются
# в уникальном каталоге mktemp (O_CREAT|O_EXCL, 700) внутри run-каталога
# (/run/wg-manager — tmpfs в производстве); файлы 600. Рядом с архивом ничего
# не создаётся. Очистка — при успехе, ошибках, сигналах и после восстановления.
#
# Формат файла:
#   строка 1: "WGKITBAK1" \n
#   строка 2: "<iter> <salt2hex>" \n
#   блоб     : openssl-блоб "Salted__" + 8 байт соли + шифротекст (AES-256-CTR)
#   хвост    : "\n" + HMAC-SHA256 hex (64 символа) + "\n"
# MAC покрывает все байты от начала файла до конца блоба.
# Проверка подлинности выполняется ДО расшифровки и ДО распаковки.
# shellcheck shell=bash

BAK_MAGIC="WGKITBAK1"
BAK_VERSION="1"

# Канонический порядок установки файлов восстановления: конфиг и реестр WG
# раньше AWG (точки останова тестов «после первого файла» и «между WG и AWG»
# различимы), env — последним.
WGM_RESTORE_CANON=(
    "etc/wireguard/wg0.conf"
    "etc/wg-manager/registry/wg.tsv"
    "etc/amnezia/amneziawg/awg0.conf"
    "etc/wg-manager/registry/awg.tsv"
    "etc/wg-manager/awg-params"
    "etc/wg-manager/wg-manager.env"
)

# ---------------------------------------------------------------------------
# Вспомогательные криптофункции
# ---------------------------------------------------------------------------
bak_derive_key_hex() {
    # печатает key-hex = PBKDF2-SHA256(BAK_PASS, salt2, iter)[0:32]; пароль через stdin
    local salt2="$1" iter="$2" derived key
    derived="$(printf '%s\n' "${BAK_PASS:?}" | openssl enc -aes-256-ctr -pbkdf2 -iter "$iter" -S "$salt2" -P -pass stdin 2>/dev/null)" || return 1
    key="$(sed -n 's/^key=//p' <<<"$derived")"
    [[ -n "$key" ]] || return 1
    printf '%s' "$key"
}

bak_build_hmac_pads() {
    # bak_build_hmac_pads <key_hex> <dir> — ipad/opad по 64 байта, 0600
    local key_hex="$1" dir="$2" i byte_hex ipad_fmt="" opad_fmt=""
    for (( i = 0; i < 64; i++ )); do
        if (( i < 32 )); then
            byte_hex="${key_hex:$(( i * 2 )):2}"
        else
            byte_hex="00"
        fi
        ipad_fmt+="\\x$(printf '%02x' "$(( 0x$byte_hex ^ 0x36 ))")"
        opad_fmt+="\\x$(printf '%02x' "$(( 0x$byte_hex ^ 0x5c ))")"
    done
    printf '%b' "$ipad_fmt" >"$dir/ipad.bin" && chmod 600 "$dir/ipad.bin"
    printf '%b' "$opad_fmt" >"$dir/opad.bin" && chmod 600 "$dir/opad.bin"
}

bak_hmac_file() {
    # bak_hmac_file <stage_dir> <message_file> — HMAC-SHA256 hex (ключ в ipad/opad)
    local dir="$1" msg="$2"
    cat "$dir/ipad.bin" "$msg" | openssl dgst -sha256 -binary >"$dir/inner.bin"
    cat "$dir/opad.bin" "$dir/inner.bin" | openssl dgst -sha256 -binary >"$dir/mac.bin"
    od -An -tx1 -v "$dir/mac.bin" | tr -d ' \n'
    rm -f "$dir/inner.bin" "$dir/mac.bin"
}

bak_random_hex() {
    od -An -tx1 -N8 /dev/urandom | tr -d ' \n'
}

# ---------------------------------------------------------------------------
# Состав резервной копии (белый список)
# ---------------------------------------------------------------------------
backup_collect_payload() {
    # backup_collect_payload <payload_dir> — копирует только файлы белого списка
    local payload="$1" p
    mkdir -p "$payload/etc/wireguard" "$payload/etc/wg-manager/registry" 2>/dev/null || return 1
    chmod 700 "$payload/etc/wireguard" "$payload/etc/wg-manager/registry" 2>/dev/null || return 1
    local -a files=()
    if [[ -f "$(wgm_wg_conf)" ]]; then
        files+=("etc/wireguard/wg0.conf")
        cp -p "$(wgm_wg_conf)" "$payload/etc/wireguard/wg0.conf" || return 1
    fi
    if [[ -f "$(wgm_awg_conf)" ]]; then
        mkdir -p "$payload/etc/amnezia/amneziawg"
        chmod 700 "$payload/etc/amnezia/amneziawg"
        files+=("etc/amnezia/amneziawg/awg0.conf")
        cp -p "$(wgm_awg_conf)" "$payload/etc/amnezia/amneziawg/awg0.conf" || return 1
    fi
    for p in wg awg; do
        if [[ -f "$(reg_file "$p")" ]]; then
            files+=("etc/wg-manager/registry/$p.tsv")
            cp -p "$(reg_file "$p")" "$payload/etc/wg-manager/registry/$p.tsv" || return 1
        fi
    done
    if [[ -f "$(wgm_awg_params)" ]]; then
        files+=("etc/wg-manager/awg-params")
        cp -p "$(wgm_awg_params)" "$payload/etc/wg-manager/awg-params" || return 1
    fi
    if [[ -f "$(wgm_manager_env)" ]]; then
        files+=("etc/wg-manager/wg-manager.env")
        cp -p "$(wgm_manager_env)" "$payload/etc/wg-manager/wg-manager.env" || return 1
    fi
    if command -v nft >/dev/null 2>&1 && nft list table inet "$(fw_table)" >/dev/null 2>&1; then
        nft list table inet "$(fw_table)" >"$payload/firewall.nft" 2>/dev/null || true
        [[ -s "$payload/firewall.nft" ]] && files+=("firewall.nft")
    fi
    if (( ${#files[@]} == 0 )); then
        msg "нет файлов для резервного копирования — сначала выполните установку"
        return 1
    fi
    {
        printf 'format_version=%s\ncreated=%s\nmanager_version=%s\n' "$BAK_VERSION" "$(timestamp_now)" "$WG_MANAGER_VERSION"
        local awg_generation
        awg_generation="$(awg_params_get generation 2>/dev/null || :)"
        [[ -n "$awg_generation" ]] || awg_generation="1.0"
        printf 'awg_generation=%s\n' "$awg_generation"
        printf 'files=%s\n' "${files[*]}"
        local f
        for f in "${files[@]}"; do
            printf 'sha256 %s  %s\n' "$(sha256sum "$payload/$f" | awk '{print $1}')" "$f"
        done
    } >"$payload/manifest.txt"
    files+=("manifest.txt")
    printf '%s\n' "${files[@]}"
}

# ---------------------------------------------------------------------------
# Создание резервной копии
# ---------------------------------------------------------------------------
cmd_backup() {
    # cmd_backup <путь|auto>
    local out_path="$1"
    require_cmd openssl "криптография резервных копий"
    require_cmd tar "упаковка"
    wgm_load_config
    wgm_lock
    wgm_sweep_run
    txn_recover

    # диапазон итераций PBKDF2 проверяется ДО любых затратных операций
    # (замечание №2 ТЗ3); конфигурация уже проверена при загрузке — здесь
    # проверяется и значение по умолчанию, и итоговая величина
    is_backup_iter "${BACKUP_ITER:-600000}" \
        || die "$RC_OP" "BACKUP_ITER вне допустимого диапазона $BACKUP_ITER_MIN..$BACKUP_ITER_MAX (отклонено до выполнения PBKDF2)"

    local run_stage payload files_list
    run_stage="$(wgm_new_stage_dir)"
    payload="$run_stage/payload"
    files_list="$(backup_collect_payload "$payload")" || { rm -rf "$run_stage"; die "$RC_OP" "не удалось собрать файлы резервной копии"; }
    if ! grep -q '^etc/wireguard/wg0.conf$' <<<"$files_list"; then
        rm -rf "$run_stage"
        die "$RC_OP" "серверный конфиг WireGuard отсутствует — сначала выполните установку"
    fi

    # пароль: двойной ввод с tty либо однократно из --passfile
    local pass pass2
    read_password pass
    if [[ -z "${WGM_PASSFILE:-}" ]]; then
        read_password pass2
        [[ "$pass" == "$pass2" ]] || { rm -rf "$run_stage"; die "$RC_USAGE" "пароли не совпадают"; }
    fi
    (( ${#pass} >= 8 )) || { rm -rf "$run_stage"; die "$RC_USAGE" "пароль короче 8 символов — отклонён"; }

    local iter salt2 key_hex
    iter="${BACKUP_ITER:-600000}"
    salt2="$(bak_random_hex)"
    BAK_PASS="$pass"
    key_hex="$(bak_derive_key_hex "$salt2" "$iter")" || { rm -rf "$run_stage"; unset BAK_PASS pass pass2; die "$RC_OP" "ошибка выработки ключа (PBKDF2)"; }
    bak_build_hmac_pads "$key_hex" "$run_stage" || { rm -rf "$run_stage"; unset BAK_PASS pass pass2 key_hex; die "$RC_OP" "ошибка подготовки HMAC"; }

    local inner="$run_stage/inner.tar.gz"
    # shellcheck disable=SC2046 # разбиение по словам безопасно: имена из белого списка без пробелов
    ( cd "$payload" && tar -czf "$inner" $(grep -v '^manifest.txt$' <<<"$files_list") manifest.txt ) >/dev/null 2>&1 || {
        rm -rf "$run_stage"; unset BAK_PASS pass pass2 key_hex
        die "$RC_OP" "ошибка упаковки"; }

    local blob="$run_stage/blob.bin"
    if ! printf '%s\n' "$pass" | openssl enc -aes-256-ctr -salt -pbkdf2 -iter "$iter" -pass stdin -in "$inner" -out "$blob" 2>/dev/null; then
        rm -rf "$run_stage"; unset BAK_PASS pass pass2 key_hex
        die "$RC_OP" "ошибка шифрования резервной копии"
    fi

    local body="$run_stage/body.bin"
    {
        printf '%s\n' "$BAK_MAGIC"
        printf '%s %s\n' "$iter" "$salt2"
        cat "$blob"
    } >"$body"

    local mac_hex
    mac_hex="$(bak_hmac_file "$run_stage" "$body")"
    [[ ${#mac_hex} -eq 64 ]] || { rm -rf "$run_stage"; unset BAK_PASS pass pass2 key_hex; die "$RC_OP" "ошибка вычисления HMAC"; }

    [[ -z "$out_path" || "$out_path" == "auto" ]] && out_path="$(wgm /root/wg-manager-backup-$(date '+%Y%m%d-%H%M%S').wgmb)"
    # Безопасное создание итогового файла (ТЗ4 §4). Прежняя схема
    # `${out_path}.tmp.$$` с перенаправлением `>` уязвима к symlink-атаке
    # по предсказуемому имени. Теперь:
    #   - путь назначения не должен быть каталогом (проверка до создания);
    #   - временный файл — mktemp (O_CREAT|O_EXCL — эксклюзивное создание,
    #     не следует по заранее подменённым символическим ссылкам), права 600
    #     устанавливаются ДО записи содержимого;
    #   - временный файл создаётся в каталоге назначения (тот же каталог =>
    #     атомарный rename(2) готового файла в конечное место);
    #   - rename не следует по символической ссылке в месте назначения —
    #     сама ссылка заменяется, произвольный файл по ней НЕ перезаписывается;
    #   - временный файл удаляется при любой ошибке записи/переименования.
    [[ -d "$out_path" ]] && { rm -rf "$run_stage"; unset BAK_PASS pass pass2 key_hex; die "$RC_USAGE" "путь резервной копии является каталогом: $out_path"; }
    local out_dir tmp_out
    out_dir="$(dirname -- "$out_path")"
    [[ -d "$out_dir" ]] || { rm -rf "$run_stage"; unset BAK_PASS pass pass2 key_hex; die "$RC_USAGE" "каталог назначения не существует: $out_dir"; }
    tmp_out="$(mktemp "$out_dir/wgmb.tmp.XXXXXXXX")" \
        || { rm -rf "$run_stage"; unset BAK_PASS pass pass2 key_hex; die "$RC_OP" "не удалось создать временный файл в $out_dir"; }
    if ! cat "$body" >"$tmp_out" 2>/dev/null; then
        rm -f -- "$tmp_out"
        rm -rf "$run_stage"
        unset BAK_PASS pass pass2 key_hex
        die "$RC_OP" "ошибка записи файла резервной копии"
    fi
    # хвост HMAC пишется через ВНЕШНИЙ cat: при исчерпании лимита размера файла
    # (SIGXFSZ при ulimit -f, ENOSPC) ошибка достаётся дочернему процессу и
    # ОБРАБАТЫВАЕТСЯ здесь — с очисткой временного файла, а не убивает shell
    if ! printf '\n%s\n' "$mac_hex" | cat >>"$tmp_out" 2>/dev/null; then
        rm -f -- "$tmp_out"
        rm -rf "$run_stage"
        unset BAK_PASS pass pass2 key_hex
        die "$RC_OP" "ошибка записи файла резервной копии (хвост HMAC)"
    fi
    if ! mv -f -- "$tmp_out" "$out_path"; then
        rm -f -- "$tmp_out"
        rm -rf "$run_stage"
        unset BAK_PASS pass pass2 key_hex
        die "$RC_OP" "ошибка атомарного переименования в $out_path"
    fi
    chmod 600 "$out_path"

    rm -rf "$run_stage"
    unset BAK_PASS pass pass2 key_hex
    log_admin "backup" "ok" "file=$out_path iter=$iter"
    msg "резервная копия создана: $out_path"
    msg "Скачайте копию на внешний компьютер (scp) и храните вне VPS; файл имеет права 0600."
    return 0
}

# ---------------------------------------------------------------------------
# Восстановление
# ---------------------------------------------------------------------------
restore_allowed_entry() {
    local e="$1"
    [[ "$e" =~ ^(etc/wireguard/wg0\.conf|etc/amnezia/amneziawg/awg0\.conf|etc/wg-manager/registry/(wg|awg)\.tsv|etc/wg-manager/awg-params|etc/wg-manager/wg-manager\.env|firewall\.nft|manifest\.txt)$ ]]
}

restore_staging_checks() {
    # restore_staging_checks <inner_dir> — структурные проверки восстановленных файлов
    local inner_dir="$1"
    [[ -f "$inner_dir/etc/wireguard/wg0.conf" ]] || { msg "в архиве нет wg0.conf"; return 1; }
    grep -q '^PrivateKey' "$inner_dir/etc/wireguard/wg0.conf" || { msg "wg0.conf без PrivateKey"; return 1; }
    grep -q '^ListenPort' "$inner_dir/etc/wireguard/wg0.conf" || { msg "wg0.conf без ListenPort"; return 1; }
    # конфиг и реестр каждого протокола присутствуют ПАРОЙ: ровно один из них
    # оставил бы систему несогласованной после восстановления
    local p conf_n reg_n
    for p in wg awg; do
        conf_n=0; reg_n=0
        if [[ "$p" == "wg" ]]; then
            [[ -f "$inner_dir/etc/wireguard/wg0.conf" ]] && conf_n=1
        else
            [[ -f "$inner_dir/etc/amnezia/amneziawg/awg0.conf" ]] && conf_n=1
        fi
        [[ -f "$inner_dir/etc/wg-manager/registry/$p.tsv" ]] && reg_n=1
        (( conf_n == reg_n )) || { msg "в архиве конфиг протокола $p присутствует без реестра (или наоборот) — восстановление отклонено"; return 1; }
    done
    if [[ -f "$inner_dir/etc/wg-manager/awg-params" ]]; then
        awg_params_validate_file "$inner_dir/etc/wg-manager/awg-params" || {
            msg "профиль AmneziaWG в архиве повреждён или не поддерживается"
            return 1
        }
    fi
    return 0
}

# --- журнал восстановления ---------------------------------------------------
restore_journal_path() { txn_journal_path; }

restore_journal_write() {
    # restore_journal_write <fw_applied> — (пере)запись журнала АТОМАРНО
    # (tmp + rename): частично записанный журнал не может появиться даже при SIGKILL.
    # ТЗ4 §1/§2: журнал фиксирует ИСХОДНОЕ состояние runtime на начало restore
    # (runtime_wg/runtime_awg); повторная запись перед этапом firewall
    # использует значения, зафиксированные ДО изменений, — текущее состояние
    # runtime к этому моменту уже могло измениться.
    # ТЗ5 §4: журнал фиксирует ИСХОДНОЕ состояние systemd-юнитов (unit_state_wg/
    # unit_state_awg — полный токен systemctl is-enabled, раздельно для WG и
    # AWG; masked/static/not-found и runtime-варианты различаются) и вспомога-
    # тельное Load-состояние (unit_load_*; пусто при недоступном менеджере —
    # решение принимается по unit_state_*). Поля пишутся ВСЕГДА (в т.ч.
    # no-systemd): отсутствие поля = журнал старого формата v1.3.0 (см.
    # restore_recover — безопасная обработка без молчаливого disabled).
    local fw_applied="${1:-0}"
    local jtmp="$WGM_RESTORE_STAGE/journal.tmp"
    {
        printf 'op=restore\n'
        printf 'stage=%s\n' "$WGM_RESTORE_STAGE"
        printf 'targets=%s\n' "$WGM_RESTORE_TARGETS"
        printf 'fw_before=%s\n' "$WGM_RESTORE_FW_BEFORE"
        printf 'fw_applied=%s\n' "$fw_applied"
        printf 'runtime_wg=%s\n' "${WGM_RESTORE_RUNTIME_WG:-0}"
        printf 'runtime_awg=%s\n' "${WGM_RESTORE_RUNTIME_AWG:-0}"
        printf 'unit_state_wg=%s\n' "${WGM_RESTORE_UNIT_WG:-}"
        printf 'unit_state_awg=%s\n' "${WGM_RESTORE_UNIT_AWG:-}"
        printf 'unit_load_wg=%s\n' "${WGM_RESTORE_UNIT_LOAD_WG:-}"
        printf 'unit_load_awg=%s\n' "${WGM_RESTORE_UNIT_LOAD_AWG:-}"
    } >"$jtmp" || return 1
    mv -f "$jtmp" "$(restore_journal_path)" || return 1
    return 0
}

restore_test_pause() {
    # ТОЛЬКО ДЛЯ ТЕСТОВ (docs/TESTING.md, «точки остановки restore»):
    # детерминированные паузы для инъекции SIGKILL/сигналов в заданной точке
    # восстановления. В производственном режиме (переменная окружения
    # WGM_TEST_RESTORE_PAUSE не задана) функция полностью инертна.
    local point="$1"
    [[ "${WGM_TEST_RESTORE_PAUSE:-}" == "$point" ]] || return 0
    printf '%s\n' "$point" >"$(staged_file pause.mark)" 2>/dev/null || true
    sleep 30 &
    wait "$!" 2>/dev/null || true
    rm -f -- "$(staged_file pause.mark)" 2>/dev/null || true
    return 0
}

restore_temp_cleanup() {
    # удаление временных материалов restore, если журнала нет; при активном
    # журнале каталог НЕ трогаем — он нужен для отката после сбоя
    local stage="${WGM_RESTORE_STAGE:-}"
    [[ -n "$stage" ]] || return 0
    if [[ -f "$(restore_journal_path)" ]]; then
        return 0
    fi
    rm -rf -- "$stage"
    WGM_RESTORE_STAGE=""
    WGM_STAGE_DIR=""
    return 0
}

restore_on_signal() {
    # обработка сигналов во время restore: откат (если изменения начаты),
    # снятие журнала и очистка временных материалов
    local journal
    journal="$(restore_journal_path)"
    msg "получен сигнал — восстановление прерывается"
    if [[ -f "$journal" ]]; then
        if restore_rollback "$journal"; then
            rm -f -- "$journal"
            exit 130
        fi
        die "$RC_STATE" "ОТКАТ ВОССТАНОВЛЕНИЯ ПО СИГНАЛУ НЕ УДАЛСЯ — состояние НЕИЗВЕСТНО; выполните wg-manager diagnose (журнал: $journal)"
    fi
    exit 130
}

# --- systemd-юниты протоколов при restore (ТЗ5 §3-§6) -------------------------
proto_unit_name() {
    # proto_unit_name <proto> — имя systemd-юнита протокола (ТЗ7 §2.2 —
    # ПРАВИЛЬНОЕ соответствие служб):
    #   WG  -> wg-quick@wg0.service  (шаблон wg-quick@.service пакета wireguard-tools);
    #   AWG -> awg-quick@awg0.service (шаблон awg-quick@.service пакета amneziawg).
    # v1.4.1 использовал для AWG имя wg-quick@awg0 — НЕВЕРНО: пакет amneziawg
    # управляет awg0 собственным шаблоном awg-quick@.service. Исправлено во
    # ВСЕХ местах проекта: install-awg/remove-awg, диагностика, backup,
    # restore/rollback, тесты, документация.
    case "$1" in
        wg)  printf 'wg-quick@%s' "${WG_IFACE:-wg0}" ;;
        awg) printf 'awg-quick@%s' "${AWG_IFACE:-awg0}" ;;
        *)   return 1 ;;
    esac
}

wgm_unit_state() {
    # wgm_unit_state <proto> — полный токен enable-состояния юнита (ТЗ6 §5:
    # полный ДОКУМЕНТИРОВАННЫЙ перечень systemctl is-enabled по man systemd
    # 255 и src/shared/unit-file.c — unit_file_state_table):
    #   enabled|enabled-runtime|disabled|static|indirect|generated|transient|
    #   masked|masked-runtime|not-found|linked|linked-runtime|alias|bad —
    #   достоверное состояние (systemctl is-enabled не требует работающего
    #   менеджера; bad реальным systemctl не печатается, но распознаётся);
    #   disabled-runtime|indirect-runtime|generated-runtime — токенов,
    #   возвращаемых systemd 255, НЕ существует (в отличие от v1.4.0, где
    #   они ошибочно обрабатывались как «поддерживаемые»): распознаются
    #   защитно и относятся к НЕподдерживаемым для восстановления (§5.5);
    #   no-systemd — systemctl отсутствует: юнитами управлять нечем и нечем
    #                было их менять (состояние определено достоверно);
    #   unknown    — состояние НЕ удалось достоверно определить. ТЗ5 §3:
    #                записывать такое как обычное disabled ЗАПРЕЩЕНО;
    #                вызывающая сторона обязана прекратить операцию до
    #                начала изменений.
    # Токен не сводится к enabled/disabled: masked/static/runtime-варианты
    # различаются и восстанавливаются по-разному (restore_unit_state).
    # Различие поддерживаемых и неподдерживаемых токенов — wgm_unit_restorable
    # (linked/linked-runtime/alias/bad НЕ считаются эквивалентом enabled).
    local proto="$1" unit out
    unit="$(proto_unit_name "$proto")" || return 1
    command -v systemctl >/dev/null 2>&1 || { printf 'no-systemd'; return 0; }
    out="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
    case "$out" in
        enabled|enabled-runtime|disabled|disabled-runtime|static|indirect|\
        indirect-runtime|generated|generated-runtime|transient|masked|\
        masked-runtime|not-found|linked|linked-runtime|alias|bad)
            printf '%s' "$out"
            return 0
            ;;
        *)  printf 'unknown'; return 0 ;;
    esac
}

wgm_unit_restorable() {
    # wgm_unit_restorable <токен> — поддержка ТОЧНОГО восстановления состояния
    # юнита при restore/rollback (ТЗ6 §5.3/§5.5):
    #   0 — состояние поддерживается: обратное преобразование реализовано
    #       штатными командами systemctl в нужной области (enabled/enabled-
    #       runtime/disabled/masked/masked-runtime) либо состояние не требует
    #       команд вовсе и точное восстановление = неизменность (static/
    #       indirect/generated/transient/not-found/no-systemd);
    #   1 — точное восстановление штатными командами НЕ гарантируется
    #       (linked/linked-runtime/alias — символические ссылки с иными
    #       правилами установки; bad; недокументированные токены
    #       disabled-runtime/indirect-runtime/generated-runtime; unknown).
    # Такие состояния ОТКЛОНЯЮТСЯ cmd_restore ДО начала изменений: безопасный
    # отказ предпочтительнее ложного успешного восстановления (ТЗ6 §14).
    case "$1" in
        enabled|enabled-runtime|disabled|masked|masked-runtime|static|\
        indirect|generated|transient|not-found|no-systemd)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

wgm_unit_loadstate() {
    # wgm_unit_loadstate <proto> — LoadState юнита (systemctl show; требует
    # работающего менеджера). ВСПОМОГАТЕЛЬНОЕ поле журнала ТЗ5 §3: пусто при
    # недоступном менеджере — решение о восстановлении принимается по полному
    # токену unit_state_* (is-enabled работает и без менеджера).
    local proto="$1" unit out
    unit="$(proto_unit_name "$proto")" || return 1
    command -v systemctl >/dev/null 2>&1 || return 0
    out="$(systemctl show "$unit" -p LoadState --value 2>/dev/null)" || return 0
    printf '%s' "$out"
}

restore_unit_do() {
    # restore_unit_do <unit> <аргументы systemctl...> — выполнение операции с
    # юнитом при откате. Код возврата команды НЕ критерий успеха (ТЗ5 §5,
    # ТЗ6 §4/§6): ошибка фиксируется предупреждением (не маскируется
    # успехом), итог всегда оценивается вызывающей стороной по ФАКТИЧЕСКОМУ
    # состоянию. Ошибка команды при уже верном состоянии допустима; «успех»
    # команды при неизменившемся состоянии успехом не считается.
    local u="$1"; shift
    if ! systemctl "$@" >/dev/null 2>&1; then
        warn "откат: systemctl $* (юнит $u) вернул ошибку — проверяю фактическое состояние"
    fi
    return 0
}

restore_unit_state() {
    # restore_unit_state <proto> <исходный токен> — возврат ИСХОДНОГО
    # enable/mask-состояния юнита при откате. Области ПОСТОЯННЫХ (/etc) и
    # RUNTIME (/run) настроек обрабатываются РАЗДЕЛЬНО (ТЗ6 §4/§6 — systemd
    # различает их: обычный disable/mask/unmask действует только в постоянной
    # области, вариант --runtime — только в runtime):
    #   enabled          -> systemctl enable           (постоянная область);
    #   enabled-runtime  -> systemctl enable --runtime (runtime-область;
    #                        возникшее постоянное включение снимается — иначе
    #                        фактический токен останется 'enabled');
    #   disabled         -> полное отключение ОБЕИХ областей: disable +
    #                        disable --runtime (остаток enabled-runtime);
    #   masked           -> mask; masked-runtime -> mask --runtime; кросс-
    #                        переходы (постоянная<->runtime маска) — парой
    #                        unmask+mask в нужных областях, runtime-маска не
    #                        заменяется постоянной и наоборот;
    #   static/indirect/generated/transient/not-found — юнит НЕ трогается
    #   (искусственный enable статического и подмена состояния отсутствующего
    #   юнита запрещены; точное восстановление = неизменность).
    # Команда не выполняется, если юнит уже в исходном состоянии (без
    # реальной необходимости disable/mask не выполняются). Успех подтверждается
    # ФАКТИЧЕСКИМ состоянием после ВСЕХ операций (exit code не критерий).
    local proto="$1" want="$2" unit cur
    unit="$(proto_unit_name "$proto")" || return 1
    [[ "$want" == "no-systemd" ]] && return 0
    command -v systemctl >/dev/null 2>&1 || {
        # systemctl исчез между фиксацией состояния и откатом — управлять
        # юнитом недоступно, подтвердить возврат состояния нельзя
        warn "откат: systemctl недоступен — состояние юнита $unit подтвердить нельзя"
        return 1
    }
    # ТЗ5 §5: команды без реальной необходимости не выполняются — если юнит
    # уже в исходном состоянии, ничего не предпринимаем (факт проверен)
    cur="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
    [[ "$cur" == "$want" ]] && return 0
    case "$want" in
        enabled)
            # постоянное включение: возникшая маска снимается в своей области
            # (маска блокирует включение), затем включение постоянной области
            if [[ "$cur" == "masked-runtime" ]]; then
                restore_unit_do "$unit" unmask --runtime "$unit"
            elif [[ "$cur" == "masked" ]]; then
                restore_unit_do "$unit" unmask "$unit"
            fi
            restore_unit_do "$unit" enable "$unit"
            ;;
        enabled-runtime)
            # ТОЛЬКО runtime-включение: возникшее постоянное включение
            # снимается (иначе фактический токен останется 'enabled' —
            # runtime-включение не считается постоянным и наоборот), маска —
            # в своей области; затем включение runtime-области
            if [[ "$cur" == "masked-runtime" ]]; then
                restore_unit_do "$unit" unmask --runtime "$unit"
            elif [[ "$cur" == "masked" ]]; then
                restore_unit_do "$unit" unmask "$unit"
            fi
            if [[ "$cur" == "enabled" ]]; then
                restore_unit_do "$unit" disable "$unit"
            fi
            restore_unit_do "$unit" enable --runtime "$unit"
            ;;
        disabled)
            # полное отключение ОБЕИХ областей: возникшая маска снимается в
            # своей области; постоянное включение — disable; runtime-включение
            # (или остаток enabled-runtime после disable) — disable --runtime;
            # между шагами состояние перечитывается фактически
            if [[ "$cur" == "masked-runtime" ]]; then
                restore_unit_do "$unit" unmask --runtime "$unit"
            elif [[ "$cur" == "masked" ]]; then
                restore_unit_do "$unit" unmask "$unit"
            fi
            cur="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
            if [[ "$cur" == "enabled" ]]; then
                restore_unit_do "$unit" disable "$unit"
            fi
            cur="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
            if [[ "$cur" == "enabled-runtime" ]]; then
                restore_unit_do "$unit" disable --runtime "$unit"
            fi
            ;;
        masked)
            # постоянная маска: возникшая runtime-маска снимается, чтобы итогом
            # был именно masked, без скрытых следов другой области
            if [[ "$cur" == "masked-runtime" ]]; then
                restore_unit_do "$unit" unmask --runtime "$unit"
            fi
            restore_unit_do "$unit" mask "$unit"
            ;;
        masked-runtime)
            # ТОЛЬКО runtime-маска: возникшая постоянная маска снимается (иначе
            # фактический токен останется 'masked' — постоянная настройка не
            # подменяет runtime-настройку), затем маска runtime-области
            if [[ "$cur" == "masked" ]]; then
                restore_unit_do "$unit" unmask "$unit"
            fi
            restore_unit_do "$unit" mask --runtime "$unit"
            ;;
        static|indirect|indirect-runtime|generated|generated-runtime|transient|not-found)
            # исходное состояние юнита не требовало enable/disable/mask —
            # команды НЕ выполняются (ТЗ5 §5: disable/mask без необходимости);
            # итоговая проверка ниже подтверждает фактическую неизменность
            ;;
        *)
            # непризнанный или невосстановимый штатными командами токен
            # (linked/linked-runtime/alias/bad и пр.) — точное восстановление
            # невозможно; сюда ведёт только внешнее изменение состояния юнита
            # в середине транзакции (cmd_restore отклоняет такие токены ДО
            # изменений — ТЗ6 §5.5)
            warn "откат: состояние юнита $unit '$want' не восстанавливается штатными командами"
            return 1
            ;;
    esac
    cur="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
    if [[ "$cur" != "$want" ]]; then
        warn "откат: юнит $unit не возвращён в исходное состояние '$want' (фактически: '${cur:-не определено}')"
        return 1
    fi
    return 0
}

# --- управление runtime протокола при restore (ТЗ4 §1, ТЗ5 §5) ----------------
restore_stop_runtime() {
    # restore_stop_runtime <proto> — остановка runtime протокола, конфигурация
    # которого отсутствует в восстановленных файлах (ТЗ4 §1: после успешного
    # restore система соответствует backup: нет конфигурации — нет и работающего
    # интерфейса/включённого юнита; правило применяется к AWG-конфигурации,
    # AWG-реестру и AWG-параметрам). ТЗ5 §5: исходное состояние юнита к этому
    # моменту УЖЕ зафиксировано в журнале (до изменений); каждая операция
    # проверяется по ФАКТИЧЕСКОМУ состоянию после выполнения — ошибка
    # systemctl не маскируется успехом, а «успех» exit-кода при противоре-
    # чии фактическому состоянию успехом не считается. wg-quick down не
    # годится (требует уже удалённого конфига) — интерфейс удаляется
    # напрямую (то же, что делает wg-quick down ядром).
    local proto="$1" iface unit cur
    iface="$(proto_iface "$proto")"
    unit="$(proto_unit_name "$proto")" || return 1
    # 1) остановка юнита — только если он ФАКТИЧЕСКИ active
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            systemctl stop "$unit" >/dev/null 2>&1 || true
            # фактическая проверка: юнит обязан перестать быть active
            # (ошибка stop'а при уже остановленном юните — допустима:
            # состояние уже требуемое)
            if systemctl is-active --quiet "$unit" 2>/dev/null; then
                warn "restore: systemctl stop не остановил юнит $unit — фактическое состояние юнита не изменилось"
                return 1
            fi
        fi
    fi
    # 2) удаление работающего интерфейса — фактический runtime-результат
    if iface_exists "$iface"; then
        command -v ip >/dev/null 2>&1 || return 1
        ip link del dev "$iface" >/dev/null 2>&1 || return 1
    fi
    iface_exists "$iface" && return 1
    # 3) юнит не должен быть включён: конфигурации после restore нет — юнит
    #    не должен запускаться и после reboot. Области включения обрабатываются
    #    РАЗДЕЛЬНО (ТЗ6 §3): systemd различает постоянное (ссылки /etc) и
    #    runtime (ссылки /run) автозапуск — обычный systemctl disable НЕ
    #    удаляет runtime-ссылки, и наоборот; для enabled применяется операция
    #    постоянной области, для enabled-runtime — операция runtime-области;
    #    после disable постоянного включения остаток enabled-runtime снимается
    #    runtime-операцией (токен enabled не различает «постоянное» и
    #    «постоянное+runtime»), и итог не считается успешным, пока фактическое
    #    состояние остаётся включённым. Команды выполняются ТОЛЬКО при
    #    фактическом включённом состоянии; ошибка команды не маскируется
    #    успехом (фиксируется предупреждением), итог проверяется по
    #    ФАКТИЧЕСКОМУ состоянию после каждой операции (ТЗ5 §5, ТЗ6 §3.4–3.6).
    if command -v systemctl >/dev/null 2>&1; then
        cur="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
        if [[ "$cur" == "enabled" ]]; then
            # постоянное включение: операция изменения постоянного состояния
            if ! systemctl disable "$unit" >/dev/null 2>&1; then
                warn "restore: systemctl disable $unit вернул ошибку — оцениваю фактическое состояние"
            fi
            cur="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
        fi
        if [[ "$cur" == "enabled-runtime" ]]; then
            # runtime-включение (или остаток после disable): операция
            # runtime-области — обычный disable здесь НЕдостаточен и
            # достаточным НЕ считается
            if ! systemctl disable --runtime "$unit" >/dev/null 2>&1; then
                warn "restore: systemctl disable --runtime $unit вернул ошибку — оцениваю фактическое состояние"
            fi
            cur="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
        fi
        case "$cur" in
            enabled|enabled-runtime)
                warn "restore: юнит $unit остался включённым (фактическое состояние: '$cur') — отключение не подтверждено"
                return 1
                ;;
            disabled|disabled-runtime|static|indirect|indirect-runtime|\
            generated|generated-runtime|transient|masked|masked-runtime|\
            not-found|linked|linked-runtime|alias|bad)
                # юнит уже не включён ни в одной области (или не является
                # включаемым) — команда не нужна; исходное состояние
                # сохранено в журнале для отката (restore_unit_state)
                ;;
            *)
                # фактическое enable-состояние определить не удалось —
                # молчаливое продолжение небезопасно (ТЗ5 §5)
                warn "restore: не удалось определить фактическое enable-состояние юнита $unit ('${cur:-пусто}')"
                return 1
                ;;
        esac
    fi
    return 0
}

restore_start_runtime() {
    # restore_start_runtime <proto> — возврат интерфейса в работающее состояние
    # при откате, если он ИСХОДНО работал (ТЗ4 §1: откат возвращает не только
    # файлы, но и runtime). ТЗ5 §6.1: функция поднимает ТОЛЬКО runtime —
    # enable-состояние юнита восстанавливается ОТДЕЛЬНО (restore_unit_state):
    # безусловный enable исходно работавшего интерфейса ЗАПРЕЩЁН — он
    # подменял бы исходное enable-состояние юнита (enabled+работает и
    # disabled+работает — разные исходные состояния, требующие разного
    # возврата; runtime и enable-состояние не подменяют друг друга).
    # Фактический результат — наличие интерфейса; exit код старта не критерий.
    local proto="$1" iface unit quick
    iface="$(proto_iface "$proto")"
    unit="$(proto_unit_name "$proto")" || return 1
    iface_exists "$iface" && return 0
    if command -v systemctl >/dev/null 2>&1; then
        # максимально-усердный запуск юнита (например, поднялся не через
        # wg-quick): фактический результат проверяется ниже по интерфейсу
        systemctl start "$unit" >/dev/null 2>&1 || true
    fi
    if ! iface_exists "$iface"; then
        quick="$(proto_quick "$proto")"
        command -v "$quick" >/dev/null 2>&1 || return 1
        ( "$quick" up "$iface" ) >/dev/null 2>&1 || return 1
    fi
    iface_exists "$iface" || return 1
    return 0
}

restore_rollback() {
    # restore_rollback <journal> — полный откат к исходному состоянию:
    #   файлы по ПОЛНОМУ каноническому перечню целей (копии + ЯВНЫЕ маркеры
    #   отсутствия; ТЗ4 §1) → проверка файлов (существование/содержимое/права)
    #   → runtime: ИСХОДНОЕ состояние каждого протокола (ТЗ4 §2 — работающий
    #   интерфейс при отсутствии конфигурации делает откат НЕуспешным)
    #   → systemd: ИСХОДНОЕ enable/mask-состояние юнита WG и AWG (ТЗ5 §6.2 —
    #   restore_unit_state по токену из журнала; static/…/not-found не трогаются,
    #   безусловный enable запрещён) → firewall (если restore его применял) →
    #   итоговая согласованность реестр↔конфиг.
    # Возврат: 0 — откат подтверждён; RC_STATE (3) — откат НЕ удался
    # (состояние неизвестно; журнал сохраняется вызывающей стороной).
    local journal="$1"
    local stage targets fw_before fw_applied rt_wg rt_awg ust_wg ust_awg
    [[ -f "$journal" ]] || return "$RC_STATE"
    stage="$(sed -n 's/^stage=//p' "$journal")"
    targets="$(sed -n 's/^targets=//p' "$journal")"
    fw_before="$(sed -n 's/^fw_before=//p' "$journal")"
    fw_applied="$(sed -n 's/^fw_applied=//p' "$journal")"
    rt_wg="$(sed -n 's/^runtime_wg=//p' "$journal")"
    rt_awg="$(sed -n 's/^runtime_awg=//p' "$journal")"
    ust_wg="$(sed -n 's/^unit_state_wg=//p' "$journal")"
    ust_awg="$(sed -n 's/^unit_state_awg=//p' "$journal")"
    [[ -n "$stage" && -d "$stage" && -n "$targets" ]] || return "$RC_STATE"
    local old="$stage/old"
    [[ -d "$old" ]] || return "$RC_STATE"
    WGM_STAGE_DIR="$stage"

    local -a tarr
    read -r -a tarr <<<"$targets"
    local t flat dst bak mode rc=0 p

    # 1) файлы: существовавшие — вернуть (копия + атомарная установка),
    #    отсутствовавшие — УДАЛИТЬ созданные восстановлением
    for t in "${tarr[@]}"; do
        flat="${t//\//_}"
        dst="$(wgm /"$t")"
        if [[ -f "$old/$flat.ABSENT" ]]; then
            rm -f -- "$dst" || rc=1
        elif [[ -f "$old/$flat" ]]; then
            mode="600"
            [[ -f "$old/$flat.mode" ]] && mode="$(cat "$old/$flat.mode" 2>/dev/null)"
            cp -p -- "$old/$flat" "$old/$flat.rst" || rc=1
            atomic_install "$old/$flat.rst" "$dst" "$mode" || rc=1
        else
            warn "откат: нет зафиксированного исходного состояния для $t"
            rc=1
        fi
    done
    (( rc )) && return "$RC_STATE"

    # 2) проверка отката файлов: существование, побайтовое содержимое, права
    for t in "${tarr[@]}"; do
        flat="${t//\//_}"
        dst="$(wgm /"$t")"
        if [[ -f "$old/$flat.ABSENT" ]]; then
            if [[ -e "$dst" ]]; then
                warn "откат: $t до restore отсутствовал, но всё ещё существует"
                return "$RC_STATE"
            fi
        elif [[ -f "$old/$flat" ]]; then
            [[ -f "$dst" ]] || { warn "откат: $t не восстановлен"; return "$RC_STATE"; }
            cmp -s -- "$old/$flat" "$dst" || { warn "откат: содержимое $t не совпадает с исходным"; return "$RC_STATE"; }
            local want_mode got_mode
            want_mode="600"
            [[ -f "$old/$flat.mode" ]] && want_mode="$(cat "$old/$flat.mode" 2>/dev/null)"
            got_mode="$(stat -c %a "$dst")"
            [[ "$got_mode" == "$want_mode" ]] || { warn "откат: права $t: $got_mode (исходные $want_mode)"; return "$RC_STATE"; }
        fi
    done

    # 3) runtime — вернуть ИСХОДНОЕ состояние каждого протокола (ТЗ4 §1/§2,
    #    ТЗ5 §6.1). Исходное состояние интерфейсов зафиксировано в журнале
    #    (runtime_wg/runtime_awg) ДО каких-либо изменений; интерфейс запускается
    #    ТОЛЬКО если исходно работал; отсутствие интерфейса — НЕ доказательство
    #    полного восстановления (ТЗ5 §8): итог проверяется ниже явно.
    wgm_load_config || return "$RC_STATE"
    for p in wg awg; do
        local iface conf rt_key
        iface="$(proto_iface "$p")"
        conf="$(proto_conf_path "$p")"
        rt_key="$rt_wg"
        [[ "$p" == "awg" ]] && rt_key="$rt_awg"
        if [[ -f "$conf" ]]; then
            if iface_exists "$iface"; then
                txn_runtime_restore "$p" "$conf" || { warn "откат: не удалось вернуть runtime $p к исходному конфигу"; rc=1; }
            elif [[ "$rt_key" == "1" ]]; then
                restore_start_runtime "$p" || { warn "откат: не удалось перезапустить исходно работавший интерфейс $iface (протокол $p)"; rc=1; }
            fi
        elif iface_exists "$iface"; then
            # ТЗ4 §2: конфигурация протокола отсутствует, интерфейс остаётся
            # работающим — исходное состояние runtime неопределимо и не может
            # быть восстановлено; предупреждение успехом НЕ считается
            warn "откат: конфиг $p отсутствует, интерфейс $iface работает — исходное состояние runtime неопределимо"
            rc=1
        fi
        # ТЗ5 §6.1/§8: итоговая фактическая проверка runtime — интерфейс
        # существует ⇔ исходно работал (не запускать исходно не работавший;
        # работавший обязан быть снова поднят)
        if [[ "$rt_key" == "1" ]] && ! iface_exists "$iface"; then
            warn "откат: интерфейс $iface исходно работал, но не восстановлен"
            rc=1
        elif [[ "$rt_key" != "1" ]] && iface_exists "$iface"; then
            warn "откат: интерфейс $iface исходно не работал, но остался поднятым"
            rc=1
        fi
    done

    # 3а) systemd — вернуть ИСХОДНОЕ enable/mask-состояние юнитов (ТЗ5 §6.2).
    #     Токен каждого протокола взят из журнала ДО изменений. Измерения
    #     runtime и systemd НЕ подменяют друг друга: сбой одного не отменяет
    #     попытку восстановления другого. Журнал без поля unit_state_*
    #     (старый формат v1.3.0) — состояние НЕ известно: молчаливое
    #     «disabled» запрещено, юнит НЕ трогается (подмена запрещена),
    #     откат не может считаться успешным (RC_STATE в итоге).
    for p in wg awg; do
        local ust_key
        ust_key="$ust_wg"
        [[ "$p" == "awg" ]] && ust_key="$ust_awg"
        if [[ -z "$ust_key" ]]; then
            warn "откат: журнал без зафиксированного состояния systemd-юнита протокола $p (старый формат v1.3.0) — исходное enable/mask-состояние подтвердить нельзя"
            rc=1
            continue
        fi
        restore_unit_state "$p" "$ust_key" \
            || { warn "откат: не удалось вернуть исходное enable/mask-состояние юнита протокола $p"; rc=1; }
    done

    # 4) firewall — только если restore успел его применить (fw_applied=1)
    if [[ "$fw_applied" == "1" ]]; then
        if [[ "$fw_before" == "1" ]]; then
            ( fw_apply "auto" "${WGM_RESTORE_FW_FORCE:-}" ) >/dev/null 2>&1 || { warn "откат: не удалось вернуть прежний firewall"; rc=1; }
            fw_verify_table || { warn "откат: firewall не прошёл проверку после отката"; rc=1; }
        else
            ( fw_remove ) >/dev/null 2>&1 || { warn "откат: не удалось удалить применённый restore'ом firewall"; rc=1; }
            if fw_table_exists; then
                warn "откат: таблица firewall должна отсутствовать, но существует"
                rc=1
            fi
        fi
    fi
    (( rc )) && return "$RC_STATE"

    # 5) итоговая согласованность реестр↔конфиг
    for p in wg awg; do
        if [[ -f "$(reg_file "$p")" && -f "$(proto_conf_path "$p")" ]]; then
            reg_conf_consistency "$(reg_file "$p")" "$(proto_conf_path "$p")" \
                || { warn "откат: реестр и конфиг $p несогласованы после отката"; rc=1; }
        fi
    done
    (( rc )) && return "$RC_STATE"
    return 0
}

restore_fail() {
    # restore_fail <этап> — ошибка обязательного этапа: полный откат
    # с проверкой; код зависит от результата отката. «restore ok» в журнал
    # администрирования НЕ пишется ни при каком исходе этой ветки (ТЗ5 §7:
    # различаются ошибка restore с полностью успешным откатом и ошибка с
    # неудачным откатом — последняя даёт RC_STATE с сохранённым журналом).
    local stage_name="$1"
    local journal
    journal="$(restore_journal_path)"
    if restore_rollback "$journal"; then
        rm -f -- "$journal"
        restore_temp_cleanup
        log_admin "restore" "rollback" "stage=$stage_name"
        die "$RC_OP" "восстановление НЕ завершено (этап: $stage_name); выполнен откат к исходному состоянию (файлы, runtime, systemd-юниты, firewall проверены) — проверьте wg-manager diagnose"
    fi
    log_admin "restore" "critical" "stage=$stage_name"
    die "$RC_STATE" "ОТКАТ НЕ УДАЛСЯ (этап: $stage_name) — состояние НЕИЗВЕСТНО; ЖУРНАЛ СОХРАНЁН: $journal. Изменяющие операции менеджера заблокированы (код 3) до ручного разрешения: выполните wg-manager diagnose, сверьте файлы/runtime/systemctl is-enabled wg-quick@wg0 awg-quick@awg0, при расхождении восстановите вручную и снимите блокировку: rm \"$journal\""
}

cmd_restore() {
    # cmd_restore <файл> [--force-firewall] — транзакционное восстановление.
    # Обязательные этапы (ошибка любого → откат с проверкой):
    #   формат → диапазон PBKDF2 (до затрат) → HMAC → расшифровка → структурные
    #   проверки → подтверждение → фиксация исходного состояния (файлы →
    #   runtime → systemd-юниты; недостоверное состояние юнита — отказ ДО
    #   изменений) → журнал → атомарная установка → согласованность → runtime
    #   (протокол без конфигурации — остановка с проверкой) → firewall →
    #   снятие журнала.
    local file="$1" fw_force="${2:-}"
    [[ -f "$file" ]] || die "$RC_USAGE" "файл резервной копии не найден: $file"
    require_cmd openssl "криптография резервных копий"
    require_cmd tar "распаковка"
    require_cmd nft "применение firewall после восстановления"
    wgm_load_config
    wgm_lock
    wgm_sweep_run
    txn_recover
    WGM_RESTORE_FW_FORCE="$fw_force"

    # уникальный временный каталог восстановления (ТЗ7 §2.6 — ПРЕДПОЧТИТЕЛЬНЫЙ
    # вариант): ПОСТОЯННОЕ хранилище /var/lib/wg-manager (root-only, 0700,
    # mktemp O_CREAT|O_EXCL — без следования по подменённым именам). Журнал и
    # staging переживают перезагрузку/потерю питания: прерванный restore
    # откатывается при следующем запуске менеджера и ПОСЛЕ ПЕРЕЗАГРУЗКИ.
    # РЯДОМ С АРХИВОМ временные файлы не создаются (замечание №3 ТЗ3).
    local run_stage
    run_stage="$(wgm_new_restore_stage)"
    WGM_RESTORE_STAGE="$run_stage"
    WGM_STAGE_DIR="$run_stage"
    trap 'restore_temp_cleanup' EXIT
    trap 'restore_on_signal' INT TERM HUP

    local size iter salt2 stored_mac payload_size
    size="$(stat -c %s "$file")"
    (( size > 200 )) || die "$RC_USAGE" "файл слишком мал для формата резервной копии"
    stored_mac="$(tail -c 65 "$file" | head -c 64)"
    [[ "$stored_mac" =~ ^[0-9a-f]{64}$ ]] || die "$RC_USAGE" "неверный формат файла (HMAC не найден)"
    payload_size=$(( size - 66 ))
    local body blob
    body="$run_stage/body.bin"
    head -c "$payload_size" "$file" >"$body" 2>/dev/null || die "$RC_OP" "не удалось прочитать архив"
    local first_line params_line blob_off
    first_line="$(head -n1 "$body")"
    [[ "$first_line" == "$BAK_MAGIC" ]] || die "$RC_USAGE" "это не файл резервной копии wg-manager"
    params_line="$(tail -c +11 "$body" | head -n1)"
    [[ "$params_line" =~ ^([0-9]+)\ ([0-9a-f]{16})$ ]] || die "$RC_USAGE" "неверный формат заголовка"
    iter="${BASH_REMATCH[1]}"
    salt2="${BASH_REMATCH[2]}"
    # ДИАПАЗОН ИТЕРАЦИЙ PBKDF2 ПРОВЕРЯЕТСЯ ДО ЛЮБОГО ВЫЗОВА OpenSSL (замечание №2
    # ТЗ3): недопустимый заголовок (в т.ч. 99 999 999 итераций, пустое или
    # нечисловое значение) отвергается быстро, затратная PBKDF2 не запускается
    is_backup_iter "$iter" || die "$RC_USAGE" "недопустимое число итераций PBKDF2 в заголовке: '${iter:-пусто}' (допустимо $BACKUP_ITER_MIN..$BACKUP_ITER_MAX) — отклонено ДО выполнения PBKDF2"
    blob_off=$(( 11 + ${#params_line} ))
    blob="$run_stage/blob.bin"
    tail -c +"$(( blob_off + 1 ))" "$body" >"$blob" || die "$RC_OP" "не удалось извлечь блоб"

    local pass key_hex
    read_password pass
    BAK_PASS="$pass"
    key_hex="$(bak_derive_key_hex "$salt2" "$iter")" || { unset BAK_PASS pass key_hex; die "$RC_OP" "ошибка выработки ключа (PBKDF2, iter=$iter)"; }
    bak_build_hmac_pads "$key_hex" "$run_stage" || { unset BAK_PASS pass key_hex; die "$RC_OP" "ошибка подготовки HMAC"; }
    local mac_hex
    mac_hex="$(bak_hmac_file "$run_stage" "$body")"
    if [[ "${mac_hex,,}" != "${stored_mac,,}" ]]; then
        unset BAK_PASS pass key_hex
        die "$RC_USAGE" "НЕВЕРНЫЙ ПАРОЛЬ или ПОВРЕЖДЁННЫЙ архив: HMAC не совпал; изменений в системе нет"
    fi

    # расшифровка (пароль уже аутентифицирован MAC'ом)
    local inner="$run_stage/inner.tar.gz"
    if ! printf '%s\n' "$pass" | openssl enc -d -aes-256-ctr -pbkdf2 -iter "$iter" -pass stdin -in "$blob" -out "$inner" 2>/dev/null; then
        unset BAK_PASS pass key_hex
        die "$RC_OP" "ошибка расшифровки (архив повреждён)"
    fi
    unset BAK_PASS pass key_hex
    rm -f -- "$body" "$blob" "$run_stage/ipad.bin" "$run_stage/opad.bin"

    # проверка списка файлов: белый список, отсутствие обхода путей и дублей
    local listing e bad=0 dup=0
    listing="$(tar -tzf "$inner" 2>/dev/null)" || die "$RC_OP" "архив не читается (tar)"
    local -a seen=()
    while IFS= read -r e; do
        [[ -z "$e" ]] && continue
        restore_allowed_entry "$e" || { msg "запрещённый путь в архиве: $e"; bad=1; continue; }
        [[ "$e" == /* || "$e" == *..* ]] && { msg "абсолютный путь или .. в архиве: $e"; bad=1; continue; }
        local dup_e
        for dup_e in ${seen[@]+"${seen[@]}"}; do
            [[ "$dup_e" == "$e" ]] && { msg "дублирующийся путь: $e"; dup=1; }
        done
        seen+=("$e")
    done <<<"$listing"
    if (( bad || dup )); then
        die "$RC_USAGE" "архив содержит недопустимые записи — восстановление отклонено"
    fi
    local types
    types="$(tar -tvzf "$inner" 2>/dev/null | awk '{print $1}')"
    if grep -qv '^-' <<<"$types"; then
        die "$RC_USAGE" "архив содержит не-файлы (симлинки/каталоги/устройства) — отклонено"
    fi

    local inner_dir="$run_stage/inner"
    mkdir -p "$inner_dir"
    chmod 700 "$inner_dir"
    tar -xzf "$inner" -C "$inner_dir" --no-same-owner 2>/dev/null || die "$RC_OP" "ошибка распаковки"
    rm -f -- "$inner"

    restore_staging_checks "$inner_dir" || die "$RC_USAGE" "восстановленные файлы не прошли проверку"

    confirm "Восстановить файлы из резервной копии (текущие будут заменены)?" || {
        die "$RC_USAGE" "восстановление отменено администратором"
    }

    # --- фиксация ПОЛНОГО исходного состояния ВСЕХ целевых файлов (ТЗ4 §1):
    # используется ПОЛНЫЙ канонический перечень, а не только файлы из архива:
    # существование, содержимое, права; для отсутствовавших — явный маркер
    # отсутствия. Файл, отсутствующий в backup, после успешного restore
    # обязан отсутствовать (правило применяется к AWG-конфигурации, AWG-реестру,
    # AWG-параметрам и env); при откате возвращается исходное состояние КАЖДОГО
    # файла, включая ранее существовавшие.
    local -a targets=("${WGM_RESTORE_CANON[@]}")
    local t flat dst
    local old_dir="$run_stage/old"
    mkdir -m 700 -p "$old_dir" || die "$RC_OP" "не удалось подготовить каталог отката"
    for t in "${targets[@]}"; do
        flat="${t//\//_}"
        dst="$(wgm /"$t")"
        if [[ -f "$dst" ]]; then
            cp -p -- "$dst" "$old_dir/$flat" || die "$RC_OP" "не удалось зафиксировать исходное состояние $t"
            stat -c %a "$dst" >"$old_dir/$flat.mode" || die "$RC_OP" "не удалось зафиксировать права $t"
        else
            : >"$old_dir/$flat.ABSENT" || die "$RC_OP" "не удалось записать маркер отсутствия $t"
        fi
    done

    # --- исходное состояние runtime (ТЗ4 §1/§2): фиксируется ДО любых изменений
    # в журнал (runtime_wg/runtime_awg); откат возвращает и runtime исходно
    # работавших протоколов, а не только файлы
    local runtime_wg_state=0 runtime_awg_state=0
    iface_exists "$(proto_iface wg)" && runtime_wg_state=1
    iface_exists "$(proto_iface awg)" && runtime_awg_state=1
    WGM_RESTORE_RUNTIME_WG="$runtime_wg_state"
    WGM_RESTORE_RUNTIME_AWG="$runtime_awg_state"

    # --- исходное состояние systemd-юнитов (ТЗ5 §3/§4 + ТЗ6 §5): фиксируется
    # ДО любых изменений в журнал — ПОЛНЫЙ токен enable-состояния (unit_state_wg/
    # unit_state_awg) и вспомогательное Load-состояние (unit_load_*). Runtime
    # и enable-состояние фиксируются РАЗДЕЛЬНО; masked-состояние входит в токен.
    # Состояние, которое нельзя достоверно определить, НЕ записывается как
    # обычное disabled: операция прекращается ДО НАЧАЛА ИЗМЕНЕНИЙ (ТЗ5 §3) —
    # система остаётся нетронутой, код RC_OP (изменений не было). Токен без
    # надёжного обратного преобразования (linked/linked-runtime/alias/bad/
    # недокументированные) — также отказ до изменений с названным состоянием
    # (ТЗ6 §5.5); поддерживаемые токены: enabled, enabled-runtime, disabled,
    # masked, masked-runtime, static, indirect, generated, transient,
    # not-found, no-systemd (см. wgm_unit_restorable).
    local unit_state_wg unit_state_awg
    unit_state_wg="$(wgm_unit_state wg)"
    unit_state_awg="$(wgm_unit_state awg)"
    if [[ "$unit_state_wg" == "unknown" || "$unit_state_awg" == "unknown" ]]; then
        local bad_unit_name
        bad_unit_name="$(proto_unit_name wg)"
        [[ "$unit_state_wg" == "unknown" ]] || bad_unit_name="$(proto_unit_name awg)"
        die "$RC_OP" "не удалось достоверно определить исходное состояние systemd-юнита $bad_unit_name (вывод systemctl is-enabled пуст/недостоверен) — восстановление НЕ НАЧАТО, изменений в системе нет; проверьте systemctl is-enabled $bad_unit_name и работоспособность systemd (wg-manager diagnose)"
    fi
    # ТЗ6 §5.5: состояния БЕЗ надёжного обратного преобразования (linked /
    # linked-runtime / alias / bad / недокументированные токены) — отказ
    # ДО НАЧАЛА ИЗМЕНЕНИЙ с названным конкретным состоянием юнита: безопасный
    # отказ предпочтительнее ложного успешного восстановления (ТЗ6 §14);
    # неизвестное состояние НЕ преобразуется в disabled (ТЗ6 §5.1)
    local _rp _rst _run2
    for _rp in wg awg; do
        _rst="$unit_state_wg"
        [[ "$_rp" == "awg" ]] && _rst="$unit_state_awg"
        if ! wgm_unit_restorable "$_rst"; then
            _run2="$(proto_unit_name "$_rp")"
            die "$RC_OP" "исходное состояние systemd-юнита $_run2 — '$_rst' — НЕ поддерживается для транзакционного восстановления (точный возврат штатными командами systemctl для такого состояния не гарантируется: linked/alias/недокументированные токены) — восстановление НЕ НАЧАТО, изменений в системе нет; приведите юнит в поддерживаемое состояние (поддерживаются: enabled, enabled-runtime, disabled, masked, masked-runtime, static, indirect, generated, transient, not-found): systemctl is-enabled $_run2, wg-manager diagnose; после ручного исправления повторите restore"
        fi
    done
    WGM_RESTORE_UNIT_WG="$unit_state_wg"
    WGM_RESTORE_UNIT_AWG="$unit_state_awg"
    WGM_RESTORE_UNIT_LOAD_WG="$(wgm_unit_loadstate wg)"
    WGM_RESTORE_UNIT_LOAD_AWG="$(wgm_unit_loadstate awg)"

    # --- состояние firewall до операции (для отката)
    local fw_before=0
    if fw_table_exists; then fw_before=1; fi
    WGM_RESTORE_TARGETS="${targets[*]}"
    WGM_RESTORE_FW_BEFORE="$fw_before"

    # --- журнал ДО первого изменения файлов (снимается только после ВСЕХ этапов)
    restore_journal_write 0 || die "$RC_OP" "не удалось записать журнал восстановления"

    # --- атомарная установка в каноническом порядке (WG раньше AWG) ----------
    # ТЗ4 §1: файлы, ОТСУТСТВУЮЩИЕ в backup, УДАЛЯЮТСЯ — после успешного restore
    # система обязана соответствовать резервной копии (необязательный файл без
    # пары в архиве не оставляется на сервере).
    restore_test_pause before-files
    local n=0 failed_install=""
    for t in "${targets[@]}"; do
        if [[ "$t" == "etc/amnezia/amneziawg/awg0.conf" && $n -gt 0 ]]; then
            restore_test_pause after-wg-before-awg
        fi
        dst="$(wgm /"$t")"
        if [[ -f "$inner_dir/$t" ]]; then
            mkdir -p "$(dirname "$dst")" || { failed_install="$t"; break; }
            if ! atomic_install "$inner_dir/$t" "$dst" 600; then
                failed_install="$t"
                break
            fi
        else
            rm -f -- "$dst" || { failed_install="$t"; break; }
        fi
        n=$(( n + 1 ))
        if (( n == 1 )); then
            restore_test_pause after-first-file
        fi
    done
    if [[ -n "$failed_install" ]]; then
        restore_fail "установка файла $failed_install"
    fi
    restore_test_pause after-files

    # --- обязательный этап: согласованность реестра и конфигов ------------------
    wgm_load_config
    local rc_consist=0 p
    for p in wg awg; do
        if [[ -f "$(reg_file "$p")" && -f "$(proto_conf_path "$p")" ]]; then
            reg_conf_consistency "$(reg_file "$p")" "$(proto_conf_path "$p")" || rc_consist=1
        fi
    done
    if (( rc_consist )); then
        restore_fail "несогласованность реестра и конфигов после установки файлов"
    fi

    # --- обязательный этап: runtime WG/AWG с проверкой (ТЗ4 §1) ---------------
    # Протокол с конфигурацией — применение восстановленного конфига (syncconf);
    # протокол БЕЗ конфигурации (отсутствует в backup) — ОСТАНОВКА runtime:
    # после успешного restore файлы, реестры и runtime согласованы со snapshot'ом
    for p in wg awg; do
        if [[ -f "$(proto_conf_path "$p")" ]]; then
            if ! ( txn_apply_runtime "$p" "$(proto_conf_path "$p")" ) >>"$run_stage/runtime.log" 2>&1; then
                restore_fail "применение восстановленного конфига $p к runtime"
            fi
        else
            if ! ( restore_stop_runtime "$p" ) >>"$run_stage/runtime.log" 2>&1; then
                restore_fail "остановка runtime протокола $p (конфигурация отсутствует в восстановленных файлах)"
            fi
        fi
    done
    restore_test_pause after-runtime

    # --- обязательный этап: firewall с проверкой (write-ahead в журнал) ---------
    restore_journal_write 1 || die "$RC_OP" "не удалось обновить журнал восстановления"
    if ! ( fw_apply "auto" "$fw_force" ) >"$run_stage/fw_apply.log" 2>&1; then
        sed 's/^/  /' "$run_stage/fw_apply.log" >&2 || true
        restore_fail "применение восстановленного firewall"
    fi
    fw_verify_table || restore_fail "проверка применённого firewall"
    restore_test_pause after-firewall

    # --- все обязательные этапы завершены: снятие журнала и очистка ------------
    rm -f -- "$(restore_journal_path)"
    rm -rf -- "$run_stage"
    WGM_RESTORE_STAGE=""
    WGM_STAGE_DIR=""
    trap - INT TERM HUP EXIT
    log_admin "restore" "ok" "file=$file"
    msg "восстановление завершено: файлы из копии установлены (отсутствующие в копии — удалены), реестр↔конфиг согласованы, runtime и firewall приведены и проверены"
    msg "исходное состояние systemd-юнитов зафиксировано в журнале транзакции и при откате было бы возвращено (включённые протоколы без конфигурации в копии остановлены и отключены)"
    msg "клиенты подключатся с прежними ключами; проверьте wg-manager diagnose"
    return 0
}

# ---------------------------------------------------------------------------
# Восстановление прерванной операции restore (вызывается из txn_recover)
# ---------------------------------------------------------------------------
restore_recover() {
    # restore_recover — обработка журнала прерванного (SIGKILL/обрыв)
    # восстановления:
    #   журнал + СУЩЕСТВУЮЩИЙ staging-каталог → полный откат (файлы →
    #   проверка → runtime → systemd-юниты → firewall) с проверкой каждого
    #   шага (ТЗ5 §8); успешен только ПОЛНОСТЬЮ подтверждённый откат —
    #   после него журнал и staging удаляются; неудачный откат — RC_STATE
    #   (журнал И staging сохраняются, изменяющие операции блокируются);
    #   журнал БЕЗ staging-каталога (ТЗ4 §3) — исходное состояние системы
    #   НЕВОЗМОЖНО подтвердить: журнал НЕ удаляется автоматически, возврат
    #   RC_STATE, операции изменения конфигурации блокируются до РУЧНОГО
    #   разрешения (инструкция диагностики — в сообщении);
    #   журнал СТАРОГО ФОРМАТА v1.3.0 (без unit_state_*; ТЗ5 §4) — состояние
    #   systemd-юнитов НЕ зафиксировано: файлы/runtime/firewall откатываются
    #   по возможности, но enable/mask-состояние юнитов подтвердить НЕЛЬЗЯ —
    #   успеха НЕ заявляем, RC_STATE, журнал сохраняется, разблокировка
    #   вручную после проверки systemctl is-enabled (см. сообщение).
    local journal stage
    journal="$(restore_journal_path)"
    [[ -f "$journal" ]] || return 0
    stage="$(sed -n 's/^stage=//p' "$journal")"
    if [[ -z "$stage" || ! -d "$stage" ]]; then
        log_admin "restore" "critical" "journal-without-stage"
        die "$RC_STATE" "обнаружен журнал прерванного восстановления БЕЗ staging-каталога — исходное состояние системы НЕВОЗМОЖНО подтвердить автоматически; состояние НЕИЗВЕСТНО. ЖУРНАЛ СОХРАНЁН и НЕ удалён: $journal. Операции изменения конфигурации ЗАБЛОКИРОВАНЫ (код 3) до ручного разрешения. Диагностика: 1) wg-manager diagnose; 2) сверьте целевые файлы из журнала (targets=) с ожидаемым состоянием — содержимое, права, отсутствие; 3) проверьте runtime: wg show wg0, awg show awg0 (если применимо), systemctl status wg-quick@wg0 awg-quick@awg0; 4) проверьте enable/mask-состояние юнитов: systemctl is-enabled wg-quick@wg0 awg-quick@awg0 (верните исходное командами systemctl enable|disable|mask); 5) при необходимости верните файлы из внешней копии вручную; 6) после ручного восстановления снимите блокировку: rm "$journal" и повторите wg-manager diagnose."
    fi
    # ТЗ5 §4: старый формат журнала v1.3.0 — НОВЫЕ поля отсутствуют.
    # Отсутствие поля НЕ трактуется молча как «disabled»: выполняется откат
    # фиксируемых измерений (файлы/runtime/firewall), юниты НЕ трогаются,
    # итог — RC_STATE с отдельной инструкцией (журнал сохраняется).
    if ! grep -q '^unit_state_' "$journal"; then
        warn "обнаружено ПРЕРВАННОЕ восстановление (журнал СТАРОГО ФОРМАТА v1.3.0) — исходное состояние systemd-юнитов НЕ зафиксировано"
        restore_rollback "$journal" || true   # best-effort: файлы/runtime/firewall
        log_admin "restore" "critical" "old-format-journal"
        die "$RC_STATE" "журнал прерванного восстановления СТАРОГО ФОРМАТА (v1.3.0, без unit_state_*): файлы и runtime откачены по возможности, но ИСХОДНОЕ enable/mask-состояние systemd-юнитов НЕ зафиксировано и подтвердить нельзя — состояние НЕИЗВЕСТНО. ЖУРНАЛ СОХРАНЁН: $journal (staging сохранён); изменяющие операции ЗАБЛОКИРОВАНЫ (код 3). Восстановите вручную: 1) systemctl is-enabled wg-quick@wg0 и awg-quick@awg0; 2) верните исходное состояние командами systemctl enable|disable|mask при расхождении; 3) проверьте файлы (targets= в журнале) и runtime (wg show wg0 / awg show awg0); 4) снимите блокировку: rm \"$journal\"; 5) wg-manager diagnose."
    fi
    warn "обнаружено ПРЕРВАННОЕ восстановление — выполняется полный откат (файлы → runtime → systemd-юниты → firewall)"
    if restore_rollback "$journal"; then
        rm -f -- "$journal"
        rm -rf -- "$stage"
        msg "откат прерванного восстановления завершён; система возвращена в состояние до restore (файлы, runtime, systemd-юниты, firewall)"
        msg "запустите wg-manager diagnose и повторите restore при необходимости"
        return 0
    fi
    log_admin "restore" "critical" "rollback-failed"
    die "$RC_STATE" "ОТКАТ ПРЕРВАННОГО ВОССТАНОВЛЕНИЯ НЕ УДАЛСЯ — состояние НЕИЗВЕСТНО (журнал и staging СОХРАНЕНЫ для ручного восстановления); выполните wg-manager diagnose (журнал: $journal). Изменяющие операции менеджера заблокированы (код 3) до ручного разрешения: 1) проверьте файлы (targets=) и runtime (wg show wg0 / awg show awg0); 2) проверьте enable/mask-состояние юнитов: systemctl is-enabled wg-quick@wg0 awg-quick@awg0; 3) восстановите расхождения вручную; 4) снимите блокировку: rm \"$journal\"; 5) wg-manager diagnose. Определение состояния до начала изменений (ошибка is-enabled) и «restore ok» при этом НЕ заявляются."
}
