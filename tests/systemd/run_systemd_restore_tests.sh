#!/usr/bin/env bash
# run_systemd_restore_tests.sh — ТЗ5 (v1.4.0) + ТЗ6 (v1.4.1): восстановление
# ИСХОДНОГО состояния systemd-юнитов WireGuard/AmneziaWG при откате restore
# с РАЗДЕЛЬНОЙ обработкой постоянной (/etc) и runtime (/run) областей.
#
# Покрытие (ТЗ5 §9 — сохранено полностью):
#   §9.1 матрица enable-состояний юнита (enabled, enabled-runtime, disabled,
#        disabled-runtime, static, indirect, generated, transient, masked,
#        masked-runtime, not-found) × runtime-состояний (работает/не работает):
#        исходное состояние → начало restore → искусственная ошибка restore →
#        rollback → проверка файлов, runtime, systemd, содержимого журнала.
#        Юниты обоих протоколов (wg-quick@wg0 — WG; awg-quick@awg0 — AWG, имя
#        взято из фактической реализации проекта) проверяются в каждом
#        сценарии раздельно.
#   §9.2 ошибки systemctl: stop/disable/enable/mask; нестандартный вывод
#        is-enabled; ошибка is-active; systemd недоступен; юнит удалён;
#        юнит замаскирован; «команда успешна, но фактическое состояние не
#        изменилось»; «команда с ошибкой, но фактическое состояние уже
#        требуемое» — в каждом сценарии проверяется фактическое состояние.
#   §9.3 RC_STATE: полный rollback — успешное восстановление; неполный —
#        код 3, журнал и staging сохранены, изменяющие операции заблокированы,
#        status и diagnose доступны; после ручного устранения recovery
#        завершается успешно.
#   Дополнительно: старый формат журнала v1.3.0 (без unit_state_*) —
#        безопасная обработка (без молчаливого disabled).
#
# Покрытие (ТЗ6 §8 — v1.4.1):
#   §8.1 enabled-runtime для WG и AWG раздельно: корректное runtime-отключение
#        (disable --runtime; обычный disable НЕ считается достаточным —
#        отрицательная проверка noeffect-disable-rt), фактическое состояние
#        после отключения, rollback возвращает исходное enabled-runtime,
#        постоянное состояние не изменяется ошибочно;
#   §8.2 masked-runtime: операции с маской при restore не выполняются,
#        rollback возвращает именно masked-runtime (не masked — кросс-переход
#        unmask+mask --runtime), фактический результат через is-enabled;
#   §8.3 linked/linked-runtime/alias/bad/disabled-runtime — определение
#        исходного состояния, безопасный ОТКАЗ ДО ИЗМЕНЕНИЙ (rc=RC_OP,
#        названный токен, файлы/runtime/журнал нетронуты); static/indirect/
#        generated/transient/not-found — прежнее корректное поведение;
#   §8.4 ошибки systemctl по каждой операции (disable, disable --runtime,
#        enable, enable --runtime, mask, mask --runtime, unmask,
#        unmask --runtime, is-enabled, is-active): фактическое состояние
#        после выполнения, а не только код возврата;
#   §8.5 RC_STATE: успешный/неуспешный rollback, код 3, сохранение журнала и
#        staging, блокировка изменяющих операций, доступность status/diagnose,
#        успешное ручное recovery (для новых runtime-путей).
#
# MOCK systemctl — ЕДИНСТВЕННАЯ подмена в этой группе (ТЗ5 §9.4 допускает mock
# для unit-тестирования; ТЗ6 §7 требует модель с РАЗДЕЛЬНЫМИ постоянным и
# runtime-состоянием; mock НЕ заменяет проверку на реальном systemd —
# реальное systemd-окружение отсутствует в стенде: менеджер systemd в
# контейнере не запущен, соответствующие проверки честно помечаются NOT
# TESTED и вынесены в docs/reports/REAL_SYSTEMD_TESTS.md). Все остальные
# инструменты (wg, wg-quick, awg, awg-quick, openssl, tar, nft, ip) — реальные.
# shellcheck shell=bash disable=SC2034 disable=SC2154

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
export TEST_LOG="${TEST_LOG:-$PROJECT_DIR/testlogs/systemd.log}"
export TEST_GROUP="systemd"

# shellcheck source=../lib/harness.sh
. "$SCRIPT_DIR/../lib/harness.sh"
ensure_root_or_userns "$@"

MISSING_BIN=0
need_bin wg "инструменты WireGuard"
need_bin wg-quick "валидация конфигураций"
need_bin openssl "криптосхема backup"
need_bin tar "контейнер backup"
need_bin nft "обязательный этап firewall при restore"
if (( MISSING_BIN )); then
    t_notested "systemd-группа (инструменты)" "отсутствуют базовые утилиты (wg/wg-quick/openssl/tar/nft)"
    t_done
fi

# shellcheck source=../lib/testenv.sh
. "$SCRIPT_DIR/../lib/testenv.sh"

# ---------------------------------------------------------------------------
# Подготовка mock systemctl (unit-уровень; см. шапку файла)
# ---------------------------------------------------------------------------
MOCK_BASE="$(mktemp -d /tmp/wgm-sysmock.XXXXXX)"
chmod 700 "$MOCK_BASE"
MOCK_BIN="$MOCK_BASE/bin"
MOCK_SYS="$MOCK_BASE/sys"
mkdir -p "$MOCK_BIN" "$MOCK_SYS"
chmod 700 "$MOCK_SYS"
ORIG_PATH="$PATH"

# Модель состояний mock'а РАЗДЕЛЯЕТ постоянную и runtime-области systemd, как
# в реальном systemd 255 (src/shared/unit-file.c — unit_file_state_table,
# find_symlinks_in_scope, unit_file_lookup_state). На каждый юнит:
#   <unit>.pen    — постоянное включение (ссылки [Install] в /etc/systemd);
#   <unit>.ren    — runtime-включение (ссылки в /run/systemd);
#   <unit>.pmask  — постоянная маска (/etc/systemd/system/<unit> → /dev/null);
#   <unit>.rmask  — runtime-маска (/run/systemd/units/<unit> → /dev/null);
#   <unit>.exists — файл юнита существует (иначе not-found);
#   <unit>.kind   — static|indirect|generated|transient|linked|linked-rt|
#                  alias|bad|normal (normal = есть [Install]);
#   <unit>.active — 1/0 — runtime-состояние службы/интерфейса;
#   <unit>.forced — принудительный токен (недостижимые моделированием:
#                  disabled-runtime и другие недокументированные).
# Приоритет is-enabled как в systemd: pmask→masked; rmask→masked-runtime;
# pen→enabled («best outcome», немедленно); ren→enabled-runtime;
# !exists→not-found; иначе kind (normal→disabled).
# ОБЛАСТИ ОПЕРАЦИЙ (ключевое требование ТЗ6 §3/§7): disable БЕЗ --runtime
# удаляет ТОЛЬКО pen и НЕ трогает runtime-включение; disable --runtime —
# ТОЛЬКО ren; enable/mask/unmask — аналогично в своей области.
# Маркеры-инъекции: broken, isenabled-garbage, isactive-error, fail-stop,
# fail-start, fail-disable[-rt], fail-enable[-rt], fail-mask[-rt],
# fail-unmask[-rt], noeffect-disable[-rt], noeffect-enable[-rt],
# noeffect-mask[-rt], err-but-effect (rc!=0 ПОСЛЕ применения изменения).
cat >"$MOCK_BIN/systemctl" <<'MOCK'
#!/usr/bin/env bash
# mock systemctl — ТОЛЬКО для unit-тестирования restore (ТЗ5 §9.4, ТЗ6 §7).
# Состояние юнитов — раздельные флаги областей (см. шапку тест-файла);
# операции меняют ТОЛЬКО свою область; is-enabled выводит токен по
# документированному приоритету systemd.
S="${WGM_MOCK_SYS:?WGM_MOCK_SYS not set}"
verb="${1:-}"
[[ -n "$verb" ]] && shift
runtime=0
quiet=0
while [[ "${1:-}" == "--runtime" || "${1:-}" == "--quiet" ]]; do
    [[ "${1:-}" == "--runtime" ]] && runtime=1
    [[ "${1:-}" == "--quiet" ]] && quiet=1
    shift
done
unit="${1:-}"
pen="$S/$unit.pen"; ren="$S/$unit.ren"
pmask="$S/$unit.pmask"; rmask="$S/$unit.rmask"
exists="$S/$unit.exists"; kind="$S/$unit.kind"
active="$S/$unit.active"; forced="$S/$unit.forced"
ops="$S/ops.log"; ops2="$S/ops2.log"
scope="cfg"
(( runtime )) && scope="rt"
note() {
    # ops.log: «verb unit» (формат v1.4.0, совместимость прежних проверок);
    # ops2.log: «verb<TAB>область<TAB>unit» (проверки ТЗ6 области операции)
    printf '%s %s\n' "$verb" "${unit:-?}" >>"$ops" 2>/dev/null || true
    printf '%s\t%s\t%s\n' "$verb" "$scope" "${unit:-?}" >>"$ops2" 2>/dev/null || true
}
tok() {
    # токен is-enabled по модели (приоритет как в systemd 255)
    if [[ -f "$forced" ]]; then cat "$forced"; return 0; fi
    if [[ -f "$pmask" ]]; then printf 'masked'; return 0; fi
    if [[ -f "$rmask" ]]; then printf 'masked-runtime'; return 0; fi
    if [[ -f "$pen" ]]; then printf 'enabled'; return 0; fi
    if [[ -f "$ren" ]]; then printf 'enabled-runtime'; return 0; fi
    if [[ ! -f "$exists" ]]; then printf 'not-found'; return 0; fi
    case "$(cat "$kind" 2>/dev/null)" in
        static|indirect|generated|transient|alias|bad) printf '%s' "$(cat "$kind")" ;;
        linked)    printf 'linked' ;;
        linked-rt) printf 'linked-runtime' ;;
        *)        printf 'disabled' ;;
    esac
    return 0
}
isact() { [[ "$(cat "$active" 2>/dev/null)" == "1" ]]; }
case "$verb" in
    is-enabled)
        note
        if [[ -f "$S/isenabled-garbage" ]]; then printf 'garbage\n'; exit 1; fi
        if [[ -f "$S/broken" ]]; then exit 1; fi
        t="$(tok)"
        printf '%s\n' "$t"
        case "$t" in
            enabled|enabled-runtime) exit 0 ;;
            not-found) exit 4 ;;
            *) exit 1 ;;
        esac
        ;;
    is-active)
        note
        if [[ -f "$S/isactive-error" ]]; then exit 3; fi
        if [[ -f "$S/broken" ]]; then exit 1; fi
        if isact; then
            (( quiet )) || printf 'active\n'
            exit 0
        fi
        (( quiet )) || printf 'inactive\n'
        exit 3
        ;;
    stop)
        note
        [[ -f "$S/broken" ]] && exit 1
        [[ -f "$S/fail-stop" ]] && exit 1
        # остановка НЕ меняет enable/mask-области (как в systemd)
        printf '0' >"$active"
        exit 0
        ;;
    start)
        note
        [[ -f "$S/broken" ]] && exit 1
        [[ -f "$S/fail-start" ]] && exit 1
        # запуск замаскированного в любой области юнита невозможен
        if [[ -f "$pmask" || -f "$rmask" ]]; then exit 1; fi
        printf '1' >"$active"
        exit 0
        ;;
    disable)
        note
        [[ -f "$S/broken" ]] && exit 1
        if (( runtime )); then
            [[ -f "$S/fail-disable-rt" ]] && exit 1
            [[ -f "$S/noeffect-disable-rt" ]] && exit 0
        else
            [[ -f "$S/fail-disable" ]] && exit 1
            [[ -f "$S/noeffect-disable" ]] && exit 0
        fi
        t="$(tok)"
        case "$t" in
            static|bad) exit 1 ;;      # юнит не является включаемым
            not-found) exit 0 ;;       # нечего отключать (наблюдаемое поведение)
        esac
        # ОБЛАСТЬ операции: обычный disable удаляет ТОЛЬКО постоянное
        # включение (pen) и НЕ трогает runtime-включение (ren) — ключевое
        # поведение ТЗ6 §3; disable --runtime — наоборот
        if (( runtime )); then rm -f -- "$ren"; else rm -f -- "$pen"; fi
        if [[ -f "$S/err-but-effect" ]]; then exit 1; fi
        exit 0
        ;;
    enable)
        note
        [[ -f "$S/broken" ]] && exit 1
        if (( runtime )); then
            [[ -f "$S/fail-enable-rt" ]] && exit 1
            [[ -f "$S/noeffect-enable-rt" ]] && exit 0
        else
            [[ -f "$S/fail-enable" ]] && exit 1
            [[ -f "$S/noeffect-enable" ]] && exit 0
        fi
        t="$(tok)"
        case "$t" in
            static|bad) exit 1 ;;      # включение статического/битого невозможно
            not-found) exit 1 ;;       # включение отсутствующего юнита — ошибка
        esac
        if (( runtime )); then printf '1' >"$ren"; else printf '1' >"$pen"; fi
        if [[ -f "$S/err-but-effect" ]]; then exit 1; fi
        exit 0
        ;;
    mask)
        note
        [[ -f "$S/broken" ]] && exit 1
        if (( runtime )); then
            [[ -f "$S/fail-mask-rt" ]] && exit 1
            [[ -f "$S/noeffect-mask-rt" ]] && exit 0
        else
            [[ -f "$S/fail-mask" ]] && exit 1
            [[ -f "$S/noeffect-mask" ]] && exit 0
        fi
        # маска создаётся ТОЛЬКО в своей области: mask — постоянную (pmask),
        # mask --runtime — runtime (rmask); одну маску другой НЕ подменяет
        if (( runtime )); then printf '1' >"$rmask"; else printf '1' >"$pmask"; fi
        if [[ -f "$S/err-but-effect" ]]; then exit 1; fi
        exit 0
        ;;
    unmask)
        note
        [[ -f "$S/broken" ]] && exit 1
        if (( runtime )); then
            [[ -f "$S/fail-unmask-rt" ]] && exit 1
        else
            [[ -f "$S/fail-unmask" ]] && exit 1
        fi
        # снятие маски ТОЛЬКО в своей области: обычный unmask удаляет pmask,
        # unmask --runtime — rmask; несуществующая маска — rc=0 без изменений
        if (( runtime )); then rm -f -- "$rmask"; else rm -f -- "$pmask"; fi
        if [[ -f "$S/err-but-effect" ]]; then exit 1; fi
        exit 0
        ;;
    show)
        note
        [[ -f "$S/broken" ]] && exit 1
        if [[ -f "$pmask" || -f "$rmask" ]]; then
            printf 'masked\n'
        elif [[ ! -f "$exists" ]]; then
            printf 'not-found\n'
        else
            printf 'loaded\n'
        fi
        exit 0
        ;;
    daemon-reload)
        # ТЗ7 §2.2/§2.3: manager вызывает daemon-reload после установки/снятия
        # drop-in юнита; для модели состояния это no-op
        note
        exit 0
        ;;
    list-unit-files)
        # ТЗ7 §2.2: шаблон юнита найден, если в модели есть файл
        # $S/templates/<unit>; вывод — строка «<unit> static» (формат systemctl)
        note
        if [[ -n "${unit:-}" && -f "$S/templates/$unit" ]]; then
            printf '%s static\n' "$unit"
            exit 0
        fi
        exit 1
        ;;
    *) exit 1 ;;
esac
MOCK
chmod 755 "$MOCK_BIN/systemctl"

mock_reset() {
    # чистое состояние: юниты отсутствуют (not-found), маркеры сняты
    rm -rf "$MOCK_SYS"
    mkdir -p "$MOCK_SYS"
    chmod 700 "$MOCK_SYS"
    : >"$MOCK_SYS/ops.log"
    : >"$MOCK_SYS/ops2.log"
}
mock_set_unit() {  # <unit> <токен> [active 0|1] — установить исходное состояние
    local u="$1" t="$2" d="$MOCK_SYS"
    rm -f -- "$d/$u.pen" "$d/$u.ren" "$d/$u.pmask" "$d/$u.rmask" \
           "$d/$u.exists" "$d/$u.kind" "$d/$u.active" "$d/$u.forced"
    case "$t" in
        enabled)         : >"$d/$u.exists"; : >"$d/$u.pen" ;;
        enabled-runtime) : >"$d/$u.exists"; : >"$d/$u.ren" ;;
        disabled)        : >"$d/$u.exists" ;;
        static|indirect|generated|transient)
                         : >"$d/$u.exists"; printf '%s' "$t" >"$d/$u.kind" ;;
        linked)          : >"$d/$u.exists"; printf 'linked'    >"$d/$u.kind" ;;
        linked-runtime) : >"$d/$u.exists"; printf 'linked-rt' >"$d/$u.kind" ;;
        alias)           : >"$d/$u.exists"; printf 'alias'     >"$d/$u.kind" ;;
        bad)             : >"$d/$u.exists"; printf 'bad'       >"$d/$u.kind" ;;
        masked)          : >"$d/$u.exists"; : >"$d/$u.pmask" ;;
        masked-runtime)  : >"$d/$u.exists"; : >"$d/$u.rmask" ;;
        not-found)       : ;;  # юнит отсутствует — файлов состояния нет
        *)               printf '%s' "$t" >"$d/$u.forced" ;;  # недокументированные (disabled-runtime и т.п.)
    esac
    if [[ -n "${3:-}" ]]; then printf '%s' "$3" >"$d/$u.active"; fi
}
mock_token() {  # фактический токен is-enabled по модели (приоритет systemd)
    local u="$1" d="$MOCK_SYS" k
    if [[ -f "$d/$u.forced" ]]; then cat "$d/$u.forced"; return 0; fi
    if [[ -f "$d/$u.pmask" ]]; then printf 'masked'; return 0; fi
    if   [[ -f "$d/$u.rmask" ]]; then printf 'masked-runtime'; return 0; fi
    if   [[ -f "$d/$u.pen"  ]]; then printf 'enabled'; return 0; fi
    if   [[ -f "$d/$u.ren"  ]]; then printf 'enabled-runtime'; return 0; fi
    if   [[ ! -f "$d/$u.exists" ]]; then printf 'not-found'; return 0; fi
    k="$(cat "$d/$u.kind" 2>/dev/null || true)"
    case "$k" in
        static|indirect|generated|transient|alias|bad) printf '%s' "$k" ;;
        linked)    printf 'linked' ;;
        linked-rt) printf 'linked-runtime' ;;
        *)         printf 'disabled' ;;
    esac
    return 0
}
mock_has() {  # mock_has <unit> <pen|ren|pmask|rmask> — флаг области: 1/0
    [[ -f "$MOCK_SYS/$1.$2" ]] && printf 1 || printf 0
}
mock_mark()   { : >"$MOCK_SYS/$1"; }
mock_unmark() { rm -f -- "$MOCK_SYS/$1"; }
mock_ops()    { cat "$MOCK_SYS/ops.log" 2>/dev/null; }
mock_ops2()   { cat "$MOCK_SYS/ops2.log" 2>/dev/null; }
mock_op_scoped() {  # mock_op_scoped <verb> <cfg|rt> <unit> — выполнялась ли операция в области
    awk -F'\t' -v v="$1" -v s="$2" -v u="$3" \
        '$1==v && $2==s && $3==u {found=1} END{exit !found}' \
        "$MOCK_SYS/ops2.log" 2>/dev/null
}

# --- вызовы менеджера с mock systemctl в PATH -------------------------------
mock_env_base() {
    printf 'WG_MANAGER_ROOT=%s\nWGM_MOCK_SYS=%s\nPATH=%s\n' \
        "$TEST_ROOT" "$MOCK_SYS" "$MOCK_BIN:$ORIG_PATH"
}

wgm_run_m() {
    # обычный вызов менеджера с mock systemctl
    WGM_STDOUT="$(mktemp /tmp/wgm-out.XXXXXX)"
    WGM_STDERR="$(mktemp /tmp/wgm-err.XXXXXX)"
    WGM_RC=0
    env WG_MANAGER_ROOT="$TEST_ROOT" WGM_MOCK_SYS="$MOCK_SYS" PATH="$MOCK_BIN:$ORIG_PATH" \
        bash "$TEST_WGM" "$@" >"$WGM_STDOUT" 2>"$WGM_STDERR" || WGM_RC=$?
    return "$WGM_RC"
}

wgm_run_m_restore() {
    # wgm_run_m_restore <файл-копии> — restore с passfile/confirm
    WGM_STDOUT="$(mktemp /tmp/wgm-out.XXXXXX)"
    WGM_STDERR="$(mktemp /tmp/wgm-err.XXXXXX)"
    WGM_RC=0
    env WG_MANAGER_ROOT="$TEST_ROOT" WGM_MOCK_SYS="$MOCK_SYS" PATH="$MOCK_BIN:$ORIG_PATH" \
        WGM_PASSFILE="$CUR_PASSFILE" WGM_CONFIRM=yes \
        bash "$TEST_WGM" restore "$1" >"$WGM_STDOUT" 2>"$WGM_STDERR" || WGM_RC=$?
    return "$WGM_RC"
}

restore_kill_at() {
    # restore_kill_at <точка-паузы> <файл-копии> — restore в фоне до точки,
    # затем SIGKILL; возврат 0 если точка была достигнута.
    # v1.4.1 (инфраструктура, ожидания НЕ изменены): вместе с жертвой
    # завершаются и её дочерние процессы (sleep паузы) — осиротевший
    # «sleep 30» наследует открытый FD файловой блокировки менеджера и держит
    # flock до 30 секунд (очередной вызов менеджера ожидал блокировку без
    # необходимости: на корректность проверок не влияло — только на время
    # прогона). PID'ы детей собираются ДО kill: после смерти жертвы они
    # перевоспитываются в init (PPID=1), и pgrep -P их уже не находит.
    local point="$1" bakfile="$2"
    local -a _kids=()
    local _vc
    env WGM_TEST_RESTORE_PAUSE="$point" WG_MANAGER_ROOT="$TEST_ROOT" \
        WGM_MOCK_SYS="$MOCK_SYS" PATH="$MOCK_BIN:$ORIG_PATH" \
        WGM_PASSFILE="$CUR_PASSFILE" WGM_CONFIRM=yes \
        bash "$TEST_WGM" restore "$bakfile" >/dev/null 2>&1 &
    local victim=$!
    local i mark
    for (( i = 0; i < 40; i++ )); do
        mark="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 2 -name pause.mark -print -quit 2>/dev/null)"
        if [[ -n "$mark" && "$(cat "$mark" 2>/dev/null)" == "$point" ]]; then
            while read -r _vc; do _kids+=("$_vc"); done < <(pgrep -P "$victim" 2>/dev/null || true)
            kill -9 "$victim" ${_kids[@]+"${_kids[@]}"} 2>/dev/null
            wait "$victim" 2>/dev/null
            return 0
        fi
        sleep 0.5
    done
    while read -r _vc; do _kids+=("$_vc"); done < <(pgrep -P "$victim" 2>/dev/null || true)
    kill -9 "$victim" ${_kids[@]+"${_kids[@]}"} 2>/dev/null
    wait "$victim" 2>/dev/null
    return 1
}

# --- архив с ИСКУССТВЕННОЙ ошибкой restore (несогласованность реестр↔конфиг) --
# тот же приём, что в integration-группе: файлы корректны по отдельности,
# staging-проверки проходят, но peer в реестре ≠ peer в конфиге → обязательный
# этап согласованности проваливается ПОСЛЕ установки файлов → restore_fail →
# полный откат (файлы → runtime → systemd → firewall) с проверкой.
bak_craft_inconsistent() {
    # bak_craft_inconsistent <outfile> <пароль>
    local out="$1" pass="$2"
    local d inner blob keyhex salt2 cryptdir body mac enc_iter
    salt2='0123456789abcdef'
    enc_iter="100000"
    d="$(mktemp -d)"
    mkdir -p "$d/etc/wireguard" "$d/etc/wg-manager/registry"
    {
        printf '[Interface]\n'
        printf 'Address = 10.77.77.1/24\n'
        printf 'ListenPort = 51873\n'
        printf 'PrivateKey = %s\n' "$(wg genkey)"
        printf '# client: crafted\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.77.9/32\n' "$(wg genkey | wg pubkey)"
    } >"$d/etc/wireguard/wg0.conf"
    printf '# wg-manager registry v1 (proto=wg) name\tip\tpubkey\tstatus\tallowed_ips\tdns\tkeepalive\tcreated\tupdated\ncrafted-b\t10.77.77.9\t%s\tenabled\t0.0.0.0/0\t\t\t2026-01-01T00:00:00\t2026-01-01T00:00:00\n' \
        "$(wg genkey | wg pubkey)" >"$d/etc/wg-manager/registry/wg.tsv"
    inner="$(mktemp)"; blob="$(mktemp)"; cryptdir="$(mktemp -d)"; body="$(mktemp)"
    tar -czf "$inner" -C "$d" etc/wireguard/wg0.conf etc/wg-manager/registry/wg.tsv 2>/dev/null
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
    { printf 'WGKITBAK1\n'; printf '%s\n' "$enc_iter $salt2"; cat "$blob"; } >"$body"
    cat "$cryptdir/ipad.bin" "$body" | openssl dgst -sha256 -binary >"$cryptdir/inner"
    cat "$cryptdir/opad.bin" "$cryptdir/inner" | openssl dgst -sha256 -binary >"$cryptdir/mac"
    mac="$(od -An -tx1 -v "$cryptdir/mac" | tr -d ' \n')"
    { cat "$body"; printf '\n%s\n' "$mac"; } >"$out"
    chmod 600 "$out"
    rm -rf "$d" "$inner" "$blob" "$cryptdir" "$body"
}

CUR_PASSFILE="$MOCK_BASE/inconsistent-pass"
printf 'tz5-systemd-pass-77\n' >"$CUR_PASSFILE"
chmod 600 "$CUR_PASSFILE"

# общий архив с искусственной ошибкой (создаётся один раз)
INC_BAK="$MOCK_BASE/inconsistent.wgmb"
bak_craft_inconsistent "$INC_BAK" 'tz5-systemd-pass-77'

DUMMY_IFACE_OK=0
if unshare -Urn true 2>/dev/null && ip link add wgmnsm type dummy 2>/dev/null; then
    ip link del wgmnsm 2>/dev/null
    DUMMY_IFACE_OK=1
fi

# WG-юнит и AWG-юнит проекта (фактическая реализация: wg-quick@wg0 / awg-quick@awg0)
UWG="wg-quick@wg0"
UAWG="awg-quick@awg0"

# unit-драйвер restore_stop_runtime для WG (ТЗ6 §8.1: тесты для WG и AWG
# раздельно): любой КОРРЕКТНЫЙ backup обязан содержать wg0.conf (staging-
# проверка restore_staging_checks), поэтому остановка WG-runtime через полный
# cmd_restore недостижима — функция покрывается прямым unit-вызовом с mock
# systemctl в PATH (подмена ТОЛЬКО на unit-уровне, как в v1.4.0)
STOPDRV="$MOCK_BASE/stopdrv.sh"
cat >"$STOPDRV" <<'DRV'
#!/usr/bin/env bash
# unit-драйвер: прямой вызов restore_stop_runtime <proto> с mock systemctl
set -Eeuo pipefail
umask 077
LIBDIR="${1:?libdir}"
PROTO="${2:?proto}"
. "$LIBDIR/common.sh"
. "$LIBDIR/wireguard.sh"
. "$LIBDIR/amneziawg.sh"
. "$LIBDIR/firewall.sh"
. "$LIBDIR/clients.sh"
. "$LIBDIR/backup.sh"
wgm_load_config
restore_stop_runtime "$PROTO"
DRV
chmod 700 "$STOPDRV"

# быстрая подготовка среды: конфиг+реестр+клиент
prep_env() {
    local name="$1"
    testenv_init "$name"
    testenv_wg_init
    wgm_run add wg client01 --stdout >/dev/null
    return 0
}

snap_env() {
    SNAP_CONF="$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
    SNAP_REG="$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
    SNAP_ENV="$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
    return 0
}

check_files_restored() {
    # проверка байтового возврата файлов (wg0.conf, реестр, env)
    t_assert_eq "$1: wg0.conf байтово возвращён" "$SNAP_CONF" "$(cat "$TEST_ROOT/etc/wireguard/wg0.conf")"
    t_assert_eq "$1: реестр wg байтово возвращён" "$SNAP_REG" "$(cat "$TEST_ROOT/etc/wg-manager/registry/wg.tsv")"
    t_assert_eq "$1: env байтово возвращён" "$SNAP_ENV" "$(cat "$TEST_ROOT/etc/wg-manager/wg-manager.env")"
}

journal_exists() {
    [[ -f "$TEST_ROOT/var/lib/wg-manager/journal.active" ]]
}

# ===========================================================================
# Подготовка: согласованная wg-only копия (д reaches runtime-этапа restore)
# ===========================================================================
WG_BAK="$MOCK_BASE/wgonly.wgmb"
WG_PASS="$MOCK_BASE/wgonly-pass"
printf 'tz5-wgonly-pass-88\n' >"$WG_PASS"
chmod 600 "$WG_PASS"
prep_env "src-wgonly"
env WG_MANAGER_ROOT="$TEST_ROOT" WGM_PASSFILE="$WG_PASS" WGM_CONFIRM=yes \
    PATH="$MOCK_BIN:$ORIG_PATH" bash "$TEST_WGM" backup "$WG_BAK" >/dev/null 2>&1
t_assert_rc "подготовка: согласованная wg-only копия создана" 0 "$?"
testenv_cleanup

# ===========================================================================
# A. §9.1 матрица enable-состояний: откат возвращает исходное состояние юнита
#    (архив с искусственной ошибкой restore — несогласованность реестр↔конфиг;
#    проверяются файлы, systemd-состояние обоих юнитов, журнал, 'restore ok')
# ===========================================================================
MATRIX_TOKENS="enabled enabled-runtime disabled disabled-runtime static indirect generated transient masked masked-runtime not-found"
for T in $MATRIX_TOKENS; do
    prep_env "mtx-$T"
    snap_env
    mock_reset
    mock_set_unit "$UWG" "$T"
    mock_set_unit "$UAWG" "$T"
    wgm_run_m_restore "$INC_BAK"
    t_assert_rc "матрица[$T]: ошибка restore => rc=1 (откат полностью успешен)" 1 "$WGM_RC"
    check_files_restored "матрица[$T]"
    t_assert_eq "матрица[$T]: юнит WG возвращён в исходное '$T'" "$T" "$(mock_token "$UWG")"
    t_assert_eq "матрица[$T]: юнит AWG возвращён в исходное '$T'" "$T" "$(mock_token "$UAWG")"
    if journal_exists; then
        t_fail "матрица[$T]: журнал снят после успешного отката"
    else
        t_ok "матрица[$T]: журнал снят после успешного отката"
    fi
    if grep -q "$(printf 'restore\tok')" "$TEST_ROOT/var/log/wg-manager.log" 2>/dev/null; then
        t_fail "матрица[$T]: 'restore ok' не пишется при откате" "найден 'ok'"
    else
        t_ok "матрица[$T]: 'restore ok' не пишется при откате"
    fi
    testenv_cleanup
done

# ===========================================================================
# B. §9.1 строки «работает»: откат обязан вернуть и runtime, и systemd-состояние.
#    В стенде нет модуля ядра wireguard/amneziawg: setconf на dummy-интерфейсе
#    невозможен — откат runtime не подтверждается, менеджер честно возвращает
#    RC_STATE=3 (журнал и файлы при этом восстановлены, юнит не подменён).
#    На реальном systemd/VPS — docs/reports/REAL_SYSTEMD_TESTS.md (NOT TESTED).
# ===========================================================================
if (( DUMMY_IFACE_OK )); then
    for T in enabled disabled static; do
        prep_env "rt-$T"
        snap_env
        mock_reset
        mock_set_unit "$UWG" "$T" 0
        ip link add wg0 type dummy 2>/dev/null
        wgm_run_m_restore "$INC_BAK"
        t_assert_rc "матрица[$T+работает]: неполный откат (runtime в стенде не восстановим) => rc=3" 3 "$WGM_RC"
        check_files_restored "матрица[$T+работает]"
        t_assert_eq "матрица[$T+работает]: юнит WG остался в '$T' (не подменён)" "$T" "$(mock_token "$UWG")"
        if journal_exists; then
            t_ok "матрица[$T+работает]: журнал СОХРАНЁН при неполном откате"
        else
            t_fail "матрица[$T+работает]: журнал СОХРАНЁН при неполном откате" "журнал снят"
        fi
        ip link del wg0 2>/dev/null
        testenv_cleanup
    done
else
    t_notested "матрица[enabled|disabled|static + работает]: runtime-возврат интерфейса" "в этом окружении dummy-интерфейсы не создаются"
fi

# ===========================================================================
# C. §9.1/§8 полный цикл: restore изменяет systemd (disable протокола без
#    конфигурации в копии) → SIGKILL → recovery → откат возвращает ИСХОДНОЕ
#    состояние юнита. Проверяются файлы, runtime, systemd, содержимое журнала.
#    Для static/not-found/masked и runtime-вариантов assert'ируется, что юнит
#    НЕ трогался командами enable/disable/mask (ТЗ5 §5/§6.2).
#    ИЗМЕНЕНИЕ v1.4.1 (ТЗ6 §5.5, осознанное, НЕ «ради PASS»): токен
#    disabled-runtime исключён из полного цикла — отнесён к НЕподдерживаемым
#    (в systemd 255 не существует, точный возврат не гарантируется) и
#    отклоняется ДО начала изменений (см. секцию I): точка остановки
#    after-runtime при отказе недостижима. Остальные сценарии без изменений.
# ===========================================================================
for T in enabled disabled static not-found enabled-runtime masked masked-runtime; do
    prep_env "cyc-$T"
    snap_env
    mock_reset
    mock_set_unit "$UWG" "enabled"
    mock_set_unit "$UAWG" "$T"
    CUR_PASSFILE="$WG_PASS"
    if restore_kill_at after-runtime "$WG_BAK"; then
        cur_journal="$TEST_ROOT/var/lib/wg-manager/journal.active"
        t_assert_file_contains "цикл[$T]: журнал фиксирует unit_state_awg=$T (ДО изменений)" "$cur_journal" "unit_state_awg=$T"
        t_assert_file_contains "цикл[$T]: журнал фиксирует unit_state_wg=enabled" "$cur_journal" "unit_state_wg=enabled"
        t_assert_file_contains "цикл[$T]: журнал фиксирует runtime_awg=0" "$cur_journal" "runtime_awg=0"
        grep -q '^unit_state_' "$cur_journal" 2>/dev/null \
            && t_ok "цикл[$T]: журнал НОВОГО формата (поля unit_state_*)" \
            || t_fail "цикл[$T]: журнал НОВОГО формата (поля unit_state_*)" "полей нет"
        wgm_run_m list
        t_assert_rc "цикл[$T]: recovery после SIGKILL => rc=0" 0 "$WGM_RC"
        check_files_restored "цикл[$T]"
        t_assert_eq "цикл[$T]: юнит AWG возвращён в '$T'" "$T" "$(mock_token "$UAWG")"
        t_assert_eq "цикл[$T]: юнит WG остался 'enabled'" "enabled" "$(mock_token "$UWG")"
        if journal_exists; then
            t_fail "цикл[$T]: журнал снят после полного отката"
        else
            t_ok "цикл[$T]: журнал снят после полного отката"
        fi
        ops="$(mock_ops)"
        case "$T" in
            enabled)
                if grep -q "^disable $UAWG" <<<"$ops" && grep -q "^enable $UAWG" <<<"$ops"; then
                    t_ok "цикл[$T]: disable при restore + enable при откате (полный цикл)"
                else
                    t_fail "цикл[$T]: disable при restore + enable при откате" "нет обеих команд в журнале операций"
                fi
                ;;
            enabled-runtime)
                if grep -q "^disable $UAWG" <<<"$ops" && grep -q "^enable $UAWG" <<<"$ops"; then
                    t_ok "цикл[$T]: disable при restore + enable --runtime при откате"
                else
                    t_fail "цикл[$T]: disable + enable --runtime" "нет обеих команд"
                fi
                ;;
            disabled|disabled-runtime|static|not-found|masked|masked-runtime)
                if grep -qE "^(enable|disable|mask|unmask) $UAWG" <<<"$ops"; then
                    t_fail "цикл[$T]: юнит AWG НЕ трогался (enable/disable/mask отсутствуют)" "команды найдены"
                else
                    t_ok "цикл[$T]: юнит AWG НЕ трогался (static/disabled/masked не подменяются)"
                fi
                ;;
        esac
        if grep -q "^unmask" <<<"$ops"; then
            t_fail "цикл[$T]: unmask не используется механизмом восстановления" "unmask вызван"
        else
            t_ok "цикл[$T]: unmask не используется механизмом восстановления"
        fi
    else
        t_fail "цикл[$T]: дождались точки after-runtime" "маркер не появился"
    fi
    testenv_cleanup
done

# ===========================================================================
# D. §9.2 ошибки systemctl (каждый сценарий проверяет ФАКТИЧЕСКОЕ состояние)
# ===========================================================================
# D1. ошибка systemctl disable при остановке: не маскируется успехом
prep_env "d1-disable-err"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled"
mock_mark fail-disable
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§9.2[disable-ошибка]: rc=1 (НЕ успех; v1.3.0 маскировал предупреждением)" 1 "$WGM_RC"
t_assert_eq "§9.2[disable-ошибка]: юнит AWG остался 'enabled' (факт не изменился)" "enabled" "$(mock_token "$UAWG")"
grep -q "остановка runtime протокола awg" "$WGM_STDERR" 2>/dev/null \
    && t_ok "§9.2[disable-ошибка]: явное сообщение о неудаче этапа остановки" \
    || t_fail "§9.2[disable-ошибка]: явное сообщение о неудаче этапа остановки" "сообщение не найдено"
d1_ops="$(mock_ops)"
if grep -q "^disable $UAWG" <<<"$d1_ops" && grep -q "^is-enabled $UAWG" <<<"$d1_ops"; then
    t_ok "§9.2[disable-ошибка]: команда выполнена, результат проверен фактически"
else
    t_fail "§9.2[disable-ошибка]: команда выполнена, результат проверен фактически" "нет следов команды/проверки"
fi
if journal_exists; then
    t_fail "§9.2[disable-ошибка]: журнал снят (откат успешен)" "журнал остался"
else
    t_ok "§9.2[disable-ошибка]: журнал снят (откат успешен)"
fi
testenv_cleanup

# D2. ошибка systemctl stop: юнит остался active — ошибка не маскируется
if (( DUMMY_IFACE_OK )); then
    prep_env "d2-stop-err"
    snap_env
    mock_reset
    mock_set_unit "$UWG" "enabled"
    mock_set_unit "$UAWG" "enabled" 1
    mock_mark fail-stop
    ip link add awg0 type dummy 2>/dev/null
    CUR_PASSFILE="$WG_PASS"
    wgm_run_m_restore "$WG_BAK"
    t_assert_rc "§9.2[stop-ошибка]: rc=3 (состояние неизвестно; v1.3.0 — успех с предупреждением)" 3 "$WGM_RC"
    grep -q "остановка runtime протокола awg" "$WGM_STDERR" 2>/dev/null \
        && t_ok "§9.2[stop-ошибка]: явное сообщение о неудаче этапа остановки" \
        || t_fail "§9.2[stop-ошибка]: явное сообщение о неудаче этапа остановки" "сообщение не найдено"
    d2_stage="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d -print -quit 2>/dev/null)"
    if [[ -n "$d2_stage" && -s "$d2_stage/runtime.log" ]] && grep -q "не остановил юнит" "$d2_stage/runtime.log" 2>/dev/null; then
        t_ok "§9.2[stop-ошибка]: сообщение о фактическом состоянии в журнале этапа"
    else
        t_fail "§9.2[stop-ошибка]: сообщение о фактическом состоянии в журнале этапа" "не найдено"
    fi
    if journal_exists; then
        t_ok "§9.2[stop-ошибка]: журнал СОХРАНЁН при RC_STATE"
    else
        t_fail "§9.2[stop-ошибка]: журнал СОХРАНЁН при RC_STATE" "журнал удалён"
    fi
    ip link del awg0 2>/dev/null
    testenv_cleanup
else
    t_notested "§9.2[stop-ошибка]: работающий awg0 (dummy)" "dummy-интерфейсы не создаются в этом окружении"
fi

# D3. нестандартный вывод is-enabled: отказ ДО НАЧАЛА изменений
prep_env "d3-garbage"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "disabled"
mock_mark isenabled-garbage
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§9.2[is-enabled мусор]: отказ до изменений => rc=1" 1 "$WGM_RC"
check_files_restored "§9.2[is-enabled мусор]"
if journal_exists; then
    t_fail "§9.2[is-enabled мусор]: журнал не создан (изменения не начаты)" "журнал существует"
else
    t_ok "§9.2[is-enabled мусор]: журнал не создан (изменения не начаты)"
fi
grep -q "НЕ НАЧАТО" "$WGM_STDERR" 2>/dev/null \
    && t_ok "§9.2[is-enabled мусор]: явное сообщение об отказе до изменений" \
    || t_fail "§9.2[is-enabled мусор]: явное сообщение об отказе до изменений" "сообщение не найдено"
testenv_cleanup

# D4. systemd недоступен (все вызовы systemctl ломаются): отказ до изменений
prep_env "d4-broken"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "disabled"
mock_mark broken
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§9.2[systemd недоступен]: отказ до изменений => rc=1" 1 "$WGM_RC"
check_files_restored "§9.2[systemd недоступен]"
grep -q "НЕ НАЧАТО" "$WGM_STDERR" 2>/dev/null \
    && t_ok "§9.2[systemd недоступен]: явное сообщение об отказе до изменений" \
    || t_fail "§9.2[systemd недоступен]: явное сообщение" "не найдено"
testenv_cleanup

# D5. ошибка is-active: не активен по systemd — фактический runtime
#     проверяется по интерфейсу (не фатально, не маскируется)
prep_env "d5-isactive-err"
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled"
mock_mark isactive-error
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§9.2[is-active ошибка]: restore завершается по фактическому состоянию => rc=0" 0 "$WGM_RC"
t_assert_eq "§9.2[is-active ошибка]: юнит AWG после остановки = disabled" "disabled" "$(mock_token "$UAWG")"
if journal_exists; then
    t_fail "§9.2[is-active ошибка]: журнал снят (успех)" "журнал остался"
else
    t_ok "§9.2[is-active ошибка]: журнал снят (успех)"
fi
testenv_cleanup

# D6. юнит замаскирован: disable без необходимости НЕ выполняется
prep_env "d6-masked-stop"
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "masked"
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§9.2[замаскирован]: restore успешен (юнит не трогается)" 0 "$WGM_RC"
t_assert_eq "§9.2[замаскирован]: юнит AWG остался 'masked'" "masked" "$(mock_token "$UAWG")"
grep -qE "^(disable|enable|mask|unmask) $UAWG" "$(mock_ops)" \
    && t_fail "§9.2[замаскирован]: команды к юниту не выполнялись" "команды найдены" \
    || t_ok "§9.2[замаскирован]: команды к юниту не выполнялись (без необходимости)"
testenv_cleanup

# D7. юнит отсутствует (not-found): состояние не подменяется
prep_env "d7-notfound-stop"
mock_reset
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§9.2[junit удалён]: restore успешен" 0 "$WGM_RC"
t_assert_eq "§9.2[junit удалён]: юнит AWG остался 'not-found' (не создан/не подменён)" "not-found" "$(mock_token "$UAWG")"
testenv_cleanup

# ===========================================================================
# E. §9.2 «команда↔фактическое состояние» при откате (state flip после
#    фиксации — внешнее изменение юнита между началом restore и откатом)
# ===========================================================================
# E1. enable с ошибкой: исходно enabled, restore отключил (конфига AWG нет в
#     копии), откат не смог включить => неполный откат => RC_STATE=3
prep_env "e1-enable-err"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled"
mock_mark fail-enable
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-runtime "$WG_BAK"; then
    wgm_run_m list
    t_assert_rc "§9.2[enable-ошибка]: неполный откат => rc=3" 3 "$WGM_RC"
    t_assert_eq "§9.2[enable-ошибка]: юнит AWG остался 'disabled' (факт)" "disabled" "$(mock_token "$UAWG")"
    if journal_exists; then
        t_ok "§9.2[enable-ошибка]: журнал СОХРАНЁН при RC_STATE"
    else
        t_fail "§9.2[enable-ошибка]: журнал СОХРАНЁН при RC_STATE" "журнал удалён"
    fi
    if [[ -n "$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null)" ]]; then
        t_ok "§9.2[enable-ошибка]: staging СОХРАНЁН при RC_STATE"
    else
        t_fail "§9.2[enable-ошибка]: staging СОХРАНЁН при RC_STATE" "staging удалён"
    fi
    mock_unmark fail-enable
    mock_set_unit "$UAWG" "enabled"   # ручное устранение (systemctl enable вручную)
    wgm_run_m list
    t_assert_rc "§9.2[enable-ошибка]: после ручного устранения recovery успешен => rc=0" 0 "$WGM_RC"
    if journal_exists; then
        t_fail "§9.2[enable-ошибка]: журнал снят после успешного recovery" "журнал остался"
    else
        t_ok "§9.2[enable-ошибка]: журнал снят после успешного recovery"
    fi
else
    t_fail "§9.2[enable-ошибка]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# E2. «команда успешна, но состояние не изменилось»: noeffect-enable
prep_env "e2-noeffect"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled"
mock_mark noeffect-enable
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-runtime "$WG_BAK"; then
    wgm_run_m list
    t_assert_rc "§9.2[успех команды, состояние не изменилось]: rc=3 (факт проверен)" 3 "$WGM_RC"
    t_assert_eq "§9.2[noeffect]: юнит AWG остался 'disabled'" "disabled" "$(mock_token "$UAWG")"
else
    t_fail "§9.2[noeffect]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# E3. «команда с ошибкой, но фактическое состояние уже требуемое»: err-but-effect
prep_env "e3-err-but-effect"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled"
mock_mark err-but-effect
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-runtime "$WG_BAK"; then
    wgm_run_m list
    t_assert_rc "§9.2[ошибка команды, состояние уже требуемое]: rc=0 (факт подтверждён)" 0 "$WGM_RC"
    t_assert_eq "§9.3[err-but-effect]: юнит AWG возвращён в 'enabled'" "enabled" "$(mock_token "$UAWG")"
    if journal_exists; then
        t_fail "§9.2[err-but-effect]: журнал снят" "остался"
    else
        t_ok "§9.2[err-but-effect]: журнал снят"
    fi
else
    t_fail "§9.2[err-but-effect]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# E4. ошибка disable при откате (исходно disabled, внешне включён после фиксации)
prep_env "e4-disable-err"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "disabled"
mock_mark fail-disable
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "enabled"   # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§9.2[disable-ошибка при откате]: rc=3" 3 "$WGM_RC"
    t_assert_eq "§9.2[disable-ошибка при откате]: юнит AWG остался 'enabled' (факт)" "enabled" "$(mock_token "$UAWG")"
else
    t_fail "§9.2[disable-ошибка при откате]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# E5. ошибка mask при откате (исходно masked, внешне disabled после фиксации)
prep_env "e5-mask-err"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "masked"
mock_mark fail-mask
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "disabled"  # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§9.2[mask-ошибка]: rc=3 (исходное masked не возвращено)" 3 "$WGM_RC"
    t_assert_eq "§9.2[mask-ошибка]: юнит AWG остался 'disabled' (факт)" "disabled" "$(mock_token "$UAWG")"
else
    t_fail "§9.2[mask-ошибка]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# E6. «mask успешна, но состояние не изменилось»: noeffect-mask
prep_env "e6-noeffect-mask"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "masked"
mock_mark noeffect-mask
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "disabled"
    wgm_run_m list
    t_assert_rc "§9.2[noeffect-mask]: rc=3" 3 "$WGM_RC"
    t_assert_eq "§9.2[noeffect-mask]: юнит AWG остался 'disabled'" "disabled" "$(mock_token "$UAWG")"
else
    t_fail "§9.2[noeffect-mask]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# ===========================================================================
# F. §9.3 RC_STATE: блокировка изменяющих операций, доступность status и
#    diagnose, сохранение журнала/staging, ручное завершение recovery
# ===========================================================================
prep_env "f1-rcstate"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled"
mock_mark fail-enable
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-runtime "$WG_BAK"; then
    wgm_run_m list
    t_assert_rc "§9.3: неполный откат => rc=3" 3 "$WGM_RC"
    if journal_exists; then
        t_ok "§9.3: журнал сохранён при коде 3"
    else
        t_fail "§9.3: журнал сохранён при коде 3" "журнал удалён"
    fi
    if [[ -n "$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null)" ]]; then
        t_ok "§9.3: staging сохранён при коде 3"
    else
        t_fail "§9.3: staging сохранён при коде 3" "staging удалён"
    fi
    # изменяющие операции заблокированы (activate journal => txn_recover => rc=3)
    wgm_run_m add wg blocked-client --stdout >/dev/null 2>&1
    t_assert_rc "§9.3: изменяющая операция (add) заблокирована => rc=3" 3 "$WGM_RC"
    # status доступен (не вызывает txn_recover)
    wgm_run_m status
    t_assert_rc "§9.3: status доступен => rc=0" 0 "$WGM_RC"
    # diagnose доступен и не меняет состояние (read-only)
    : >"$MOCK_SYS/ops.log"
    wgm_run_m diagnose >/dev/null 2>&1
    diag_rc=$?
    if (( diag_rc <= 1 )); then
        t_ok "§9.3: diagnose доступен (rc=$diag_rc)"
    else
        t_fail "§9.3: diagnose доступен" "rc=$diag_rc"
    fi
    grep -qE "^(stop|disable|enable|mask|unmask|start)" "$(mock_ops)" \
        && t_fail "§9.3: diagnose не меняет состояние служб" "найдены изменяющие команды" \
        || t_ok "§9.3: diagnose не меняет состояние служб (только запросы)"
    grep -q "журнал ПРЕРВАННОГО restore" "$WGM_STDOUT" 2>/dev/null \
        && t_ok "§9.3: diagnose сообщает журнал restore" \
        || t_fail "§9.3: diagnose сообщает журнал restore" "не найдено"
    grep -q "staging restore доступен" "$WGM_STDOUT" 2>/dev/null \
        && t_ok "§9.3: diagnose сообщает состояние staging" \
        || t_fail "§9.3: diagnose сообщает состояние staging" "не найдено"
    grep -q "исходное состояние systemd-юнитов" "$WGM_STDOUT" 2>/dev/null \
        && t_ok "§9.3: diagnose сообщает исходное состояние юнитов из журнала" \
        || t_fail "§9.3: diagnose сообщает исходное состояние юнитов" "не найдено"
    if grep -q "$(printf 'restore\tok')" "$TEST_ROOT/var/log/wg-manager.log" 2>/dev/null; then
        t_fail "§9.3: ложное 'restore ok' отсутствует" "найдено"
    else
        t_ok "§9.3: ложное 'restore ok' отсутствует"
    fi
    # ручное устранение: systemctl enable вручную + снятие инъекции ошибки
    mock_unmark fail-enable
    mock_set_unit "$UAWG" "enabled"
    wgm_run_m list
    t_assert_rc "§9.3: после ручного устранения recovery завершён => rc=0" 0 "$WGM_RC"
    if journal_exists; then
        t_fail "§9.3: журнал снят после успешного recovery" "остался"
    else
        t_ok "§9.3: журнал снят после успешного recovery"
    fi
    # блокировка снята: изменяющая операция снова работает
    wgm_run_m add wg after-unblock --stdout >/dev/null 2>&1
    t_assert_rc "§9.3: после разблокировки изменяющие операции работают => rc=0" 0 "$WGM_RC"
else
    t_fail "§9.3: дождались точки" "маркер не появился"
fi
testenv_cleanup

# ===========================================================================
# G. §4 старый формат журнала v1.3.0 (без unit_state_*): безопасная обработка
#    (файлы/runtime откатываются по возможности, юниты НЕ трогаются,
#    молчаливое «disabled» запрещено, RC_STATE + журнал сохранён)
# ===========================================================================
prep_env "g-oldfmt"
snap_env
old_stage="$TEST_ROOT/var/lib/wg-manager/restore.OLDFMT"
mkdir -m 700 -p "$old_stage/old"
cp -p "$TEST_ROOT/etc/wireguard/wg0.conf" "$old_stage/old/etc_wireguard_wg0.conf"
stat -c %a "$TEST_ROOT/etc/wireguard/wg0.conf" >"$old_stage/old/etc_wireguard_wg0.conf.mode"
cp -p "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" "$old_stage/old/etc_wg-manager_registry_wg.tsv"
stat -c %a "$TEST_ROOT/etc/wg-manager/registry/wg.tsv" >"$old_stage/old/etc_wg-manager_registry_wg.tsv.mode"
cp -p "$TEST_ROOT/etc/wg-manager/wg-manager.env" "$old_stage/old/etc_wg-manager_wg-manager.env"
stat -c %a "$TEST_ROOT/etc/wg-manager/wg-manager.env" >"$old_stage/old/etc_wg-manager_wg-manager.env.mode"
: >"$old_stage/old/etc_amnezia_amneziawg_awg0.conf.ABSENT"
: >"$old_stage/old/etc_wg-manager_registry_awg.tsv.ABSENT"
: >"$old_stage/old/etc_wg-manager_awg-params.ABSENT"
# «частично выполненный» restore v1.3.0 успел подменить wg0.conf мусором
printf 'PrivateKey = broken-by-old-restore\n' >"$TEST_ROOT/etc/wireguard/wg0.conf"
# журнал СТАРОГО формата: те же поля, что писал v1.3.0, БЕЗ unit_state_*
{
    printf 'op=restore\n'
    printf 'stage=%s\n' "$old_stage"
    printf 'targets=%s\n' "etc/wireguard/wg0.conf etc/wg-manager/registry/wg.tsv etc/amnezia/amneziawg/awg0.conf etc/wg-manager/registry/awg.tsv etc/wg-manager/awg-params etc/wg-manager/wg-manager.env"
    printf 'fw_before=0\nfw_applied=0\nruntime_wg=0\nruntime_awg=0\n'
} >"$TEST_ROOT/var/lib/wg-manager/journal.active"
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "disabled"
wgm_run_m list
t_assert_rc "§4[старый формат]: RC_STATE — состояние systemd не подтверждается => rc=3" 3 "$WGM_RC"
check_files_restored "§4[старый формат]"
t_assert_eq "§4[старый формат]: юнит WG НЕ тронут (enabled)" "enabled" "$(mock_token "$UWG")"
t_assert_eq "§4[старый формат]: юнит AWG НЕ тронут (disabled)" "disabled" "$(mock_token "$UAWG")"
grep -qE "^(enable|disable|mask|unmask) " "$(mock_ops)" \
    && t_fail "§4[старый формат]: к юнитам команд НЕ выполнялось" "команды найдены" \
    || t_ok "§4[старый формат]: к юнитам команд НЕ выполнялось (подмена запрещена)"
grep -q "СТАРОГО ФОРМАТА" "$WGM_STDERR" 2>/dev/null \
    && t_ok "§4[старый формат]: явное сообщение о старом формате" \
    || t_fail "§4[старый формат]: явное сообщение о старом формате" "не найдено"
if journal_exists; then
    t_ok "§4[старый формат]: журнал сохранён (ручное разрешение)"
else
    t_fail "§4[старый формат]: журнал сохранён (ручное разрешение)" "журнал удалён"
fi
# изменяющие операции заблокированы до ручного разрешения
wgm_run_m add wg oldfmt-blocked --stdout >/dev/null 2>&1
t_assert_rc "§4[старый формат]: изменяющие операции заблокированы => rc=3" 3 "$WGM_RC"
# status доступен
wgm_run_m status
t_assert_rc "§4[старый формат]: status доступен => rc=0" 0 "$WGM_RC"
# diagnose видит старый формат
wgm_run_m diagnose >/dev/null 2>&1
grep -q "СТАРОГО ФОРМАТА" "$WGM_STDOUT" 2>/dev/null \
    && t_ok "§4[старый формат]: diagnose распознаёт старый формат журнала" \
    || t_fail "§4[старый формат]: diagnose распознаёт старый формат" "не найдено"
# ручное снятие блокировки
rm -f -- "$TEST_ROOT/var/lib/wg-manager/journal.active"
wgm_run_m list
t_assert_rc "§4[старый формат]: после rm журнала операции разблокированы => rc=0" 0 "$WGM_RC"
testenv_cleanup

# ===========================================================================
# H. systemd отсутствует (нет systemctl): состояние юнитов не фиксируется
#    как disabled — фиксируется 'no-systemd' и восстановление тривиально
#    подтверждается (юнитов не было — нечего возвращать)
# ===========================================================================
FARM="$MOCK_BASE/nosys-bin"
mkdir -p "$FARM"
farm_fail=0
for c in awk sed grep cat cmp cp mv rm mkdir chmod dirname date head tail find sleep sort uniq wc cut stat sha256sum od tr mktemp flock ip openssl tar gzip nft bash wg wg-quick qrencode; do
    p="$(command -v "$c" 2>/dev/null)"
    if [[ -n "$p" ]]; then
        ln -sf "$p" "$FARM/$c"
    else
        farm_fail=1
    fi
done
if (( farm_fail )); then
    t_notested "§3[no-systemd]: farm без systemctl" "не найдены утилиты для окружения без systemctl"
else
    prep_env "h-nosystemd"
    snap_env
    # вызов менеджера в PATH без systemctl — capture фиксирует 'no-systemd'
    WGM_STDOUT="$(mktemp /tmp/wgm-out.XXXXXX)"
    WGM_STDERR="$(mktemp /tmp/wgm-err.XXXXXX)"
    WGM_RC=0
    env WGM_TEST_RESTORE_PAUSE=after-first-file WG_MANAGER_ROOT="$TEST_ROOT" \
        WGM_PASSFILE="$WG_PASS" WGM_CONFIRM=yes PATH="$FARM" \
        bash "$TEST_WGM" restore "$WG_BAK" >"$WGM_STDOUT" 2>"$WGM_STDERR" &
    victim_ns=$!
    ns_ok=0
    for (( i = 0; i < 40; i++ )); do
        mark="$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 2 -name pause.mark -print -quit 2>/dev/null)"
        if [[ -n "$mark" && "$(cat "$mark" 2>/dev/null)" == "after-first-file" ]]; then
            ns_ok=1
            break
        fi
        sleep 0.5
    done
    kill -9 "$victim_ns" 2>/dev/null
    wait "$victim_ns" 2>/dev/null
    if (( ns_ok )); then
        t_assert_file_contains "§3[no-systemd]: журнал фиксирует unit_state_wg=no-systemd" "$TEST_ROOT/var/lib/wg-manager/journal.active" "unit_state_wg=no-systemd"
        t_assert_file_contains "§3[no-systemd]: журнал фиксирует unit_state_awg=no-systemd" "$TEST_ROOT/var/lib/wg-manager/journal.active" "unit_state_awg=no-systemd"
        # recovery в окружении без systemctl: откат успешен, rc=0
        WGM_RC=0
        env WG_MANAGER_ROOT="$TEST_ROOT" PATH="$FARM" \
            bash "$TEST_WGM" list >/dev/null 2>&1 || WGM_RC=$?
        t_assert_rc "§3[no-systemd]: recovery без systemctl => rc=0" 0 "$WGM_RC"
        if journal_exists; then
            t_fail "§3[no-systemd]: журнал снят" "остался"
        else
            t_ok "§3[no-systemd]: журнал снят"
        fi
    else
        t_fail "§3[no-systemd]: дождались точки" "маркер не появился"
    fi
    testenv_cleanup
fi

# ===========================================================================
# I. ТЗ6 §5.5/§8.3: неподдерживаемые состояния (linked, linked-runtime,
#    alias, bad, disabled-runtime) — определение исходного состояния и
#    БЕЗОПАСНЫЙ ОТКАЗ ДО ИЗМЕНЕНИЙ: rc=RC_OP, в сообщении назван конкретный
#    токен юнита, конфигурационные файлы/runtime не изменены, журнал не
#    создаётся, изменяющих команд systemctl не выполнялось. Для static /
#    indirect / generated / transient / not-found — прежнее корректное
#    поведение сохранено (матрица A и цикл C).
# ===========================================================================
for T in linked linked-runtime alias bad disabled-runtime; do
    prep_env "i-$T"
    snap_env
    mock_reset
    mock_set_unit "$UWG" "enabled"
    mock_set_unit "$UAWG" "$T"
    CUR_PASSFILE="$MOCK_BASE/inconsistent-pass"
    wgm_run_m_restore "$INC_BAK"
    t_assert_rc "отказ[$T]: неподдерживаемое состояние => rc=1 (RC_OP, изменений нет)" 1 "$WGM_RC"
    check_files_restored "отказ[$T]"
    t_assert_eq "отказ[$T]: юнит AWG в исходном '$T' (runtime не менялся)" "$T" "$(mock_token "$UAWG")"
    t_assert_eq "отказ[$T]: юнит WG в исходном 'enabled'" "enabled" "$(mock_token "$UWG")"
    if journal_exists; then
        t_fail "отказ[$T]: журнал не создаётся (изменения не начаты)" "журнал существует"
    else
        t_ok "отказ[$T]: журнал не создаётся (изменения не начаты)"
    fi
    grep -q "'$T'" "$WGM_STDERR" 2>/dev/null \
        && t_ok "отказ[$T]: сообщение называет конкретное состояние '$T'" \
        || t_fail "отказ[$T]: сообщение называет конкретное состояние '$T'" "токен не найден в сообщении"
    grep -q "НЕ НАЧАТО" "$WGM_STDERR" 2>/dev/null \
        && t_ok "отказ[$T]: явное сообщение об отказе до изменений" \
        || t_fail "отказ[$T]: явное сообщение об отказе до изменений" "не найдено"
    if grep -qE "^(enable|disable|mask|unmask|start|stop) " "$(mock_ops)"; then
        t_fail "отказ[$T]: изменяющих команд systemctl не выполнялось" "команды найдены"
    else
        t_ok "отказ[$T]: изменяющих команд systemctl не выполнялось (только запросы)"
    fi
    testenv_cleanup
done

# ===========================================================================
# J. ТЗ6 §8.1: enabled-runtime для WG и AWG РАЗДЕЛЬНО. Модель mock'а
#    соответствует реальному systemd: обычный disable НЕ удаляет runtime-
#    включение — успех возможен ТОЛЬКО операцией runtime-области
#    (disable --runtime); постоянное состояние юнита не изменяется ошибочно;
#    обычный disable НЕ считается достаточным (отрицательные проверки).
# ===========================================================================
# J1 (AWG, успешный restore): runtime-включение снято runtime-операцией,
#     постоянная область не навязана
prep_env "j1-awg-ert"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled-runtime"
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§8.1[awg]: restore при исходном enabled-runtime => rc=0 (v1.4.0 здесь завершался ошибкой)" 0 "$WGM_RC"
t_assert_eq "§8.1[awg]: runtime-включение СНЯТО (фактический is-enabled)" "disabled" "$(mock_token "$UAWG")"
t_assert_eq "§8.1[awg]: runtime-область действительно очищена (ren)" "0" "$(mock_has "$UAWG" ren)"
t_assert_eq "§8.1[awg]: постоянное включение НЕ создано (pen)" "0" "$(mock_has "$UAWG" pen)"
if mock_op_scoped disable rt "$UAWG"; then
    t_ok "§8.1[awg]: отключение выполнено операцией disable --runtime (область rt)"
else
    t_fail "§8.1[awg]: отключение выполнено операцией disable --runtime" "операция в области rt не найдена"
fi
if mock_op_scoped disable cfg "$UAWG"; then
    t_fail "§8.1[awg]: обычный disable к юниту НЕ применялся" "найден disable в постоянной области"
else
    t_ok "§8.1[awg]: обычный disable к юниту НЕ применялся (недостаточен — отрицательная проверка ТЗ6 §8.1)"
fi
t_assert_eq "§8.1[awg]: юнит WG остался 'enabled'" "enabled" "$(mock_token "$UWG")"
if journal_exists; then
    t_fail "§8.1[awg]: журнал снят (успех)" "журнал остался"
else
    t_ok "§8.1[awg]: журнал снят (успех)"
fi
testenv_cleanup

# J2 (AWG, полный цикл): restore снял runtime-включение → SIGKILL → откат
#     вернул ИМЕННО enabled-runtime; постоянная область не навязана
prep_env "j2-awg-ert-cycle"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled-runtime"
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-runtime "$WG_BAK"; then
    wgm_run_m list
    t_assert_rc "§8.1[awg, цикл]: recovery после SIGKILL => rc=0" 0 "$WGM_RC"
    check_files_restored "§8.1[awg, цикл]"
    t_assert_eq "§8.1[awg, цикл]: юнит AWG возвращён в 'enabled-runtime'" "enabled-runtime" "$(mock_token "$UAWG")"
    t_assert_eq "§8.1[awg, цикл]: runtime-область восстановлена (ren)" "1" "$(mock_has "$UAWG" ren)"
    t_assert_eq "§8.1[awg, цикл]: постоянное состояние не навязано (pen)" "0" "$(mock_has "$UAWG" pen)"
    if mock_op_scoped enable rt "$UAWG"; then
        t_ok "§8.1[awg, цикл]: возврат операцией enable --runtime (область rt)"
    else
        t_fail "§8.1[awg, цикл]: возврат операцией enable --runtime" "не найдена"
    fi
    if mock_op_scoped enable cfg "$UAWG"; then
        t_fail "§8.1[awg, цикл]: безусловный enable НЕ выполнялся" "найден enable в постоянной области"
    else
        t_ok "§8.1[awg, цикл]: безусловный enable НЕ выполнялся (запрещён ТЗ6 §6)"
    fi
    if journal_exists; then t_fail "§8.1[awg, цикл]: журнал снят" "остался"; else t_ok "§8.1[awg, цикл]: журнал снят"; fi
else
    t_fail "§8.1[awg, цикл]: дождались точки after-runtime" "маркер не появился"
fi
testenv_cleanup

# J3 (отрицательная, ТЗ6 §8.1.9): команда disable --runtime вернула успех,
#     но фактическое состояние НЕ изменилось — успехом НЕ считается
prep_env "j3-ert-noeffect"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled-runtime"
mock_mark noeffect-disable-rt
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§8.1[noeffect-rt]: «успех команды, состояние не изменилось» => rc=1 (откат)" 1 "$WGM_RC"
t_assert_eq "§8.1[noeffect-rt]: юнит остался включённым фактически" "enabled-runtime" "$(mock_token "$UAWG")"
check_files_restored "§8.1[noeffect-rt]"
if journal_exists; then t_fail "§8.1[noeffect-rt]: журнал снят (откат успешен)" "остался"; else t_ok "§8.1[noeffect-rt]: журнал снят (откат успешен)"; fi
testenv_cleanup

# J4 (ошибка disable --runtime): rc≠0, состояние не изменилось — неуспех, откат
prep_env "j4-ert-fail"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled-runtime"
mock_mark fail-disable-rt
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§8.1[fail-disable-rt]: ошибка команды => rc=1 (откат; ошибка не маскируется)" 1 "$WGM_RC"
t_assert_eq "§8.1[fail-disable-rt]: юнит остался 'enabled-runtime' (факт)" "enabled-runtime" "$(mock_token "$UAWG")"
check_files_restored "§8.1[fail-disable-rt]"
if journal_exists; then t_fail "§8.1[fail-disable-rt]: журнал снят (откат успешен)" "остался"; else t_ok "§8.1[fail-disable-rt]: журнал снят (откат успешен)"; fi
testenv_cleanup

# J5 (WG, unit-уровень): прямой вызов restore_stop_runtime wg — успех и
#     отрицательный вариант; область операции проверяется по ops2
prep_env "j5-wg-ert"
mock_reset
mock_set_unit "$UWG" "enabled-runtime" 1
STOPDRV_RC=0
env WG_MANAGER_ROOT="$TEST_ROOT" WGM_MOCK_SYS="$MOCK_SYS" PATH="$MOCK_BIN:$ORIG_PATH" \
    bash "$STOPDRV" "$PROJECT_DIR/server/lib" wg >"$MOCK_BASE/stopdrv.out" 2>"$MOCK_BASE/stopdrv.err" || STOPDRV_RC=$?
t_assert_rc "§8.1[wg, unit]: restore_stop_runtime wg при enabled-runtime => rc=0" 0 "$STOPDRV_RC"
t_assert_eq "§8.1[wg, unit]: юнит WG после остановки = disabled (факт)" "disabled" "$(mock_token "$UWG")"
t_assert_eq "§8.1[wg, unit]: runtime-область очищена (ren)" "0" "$(mock_has "$UWG" ren)"
t_assert_eq "§8.1[wg, unit]: постоянное включение не создано (pen)" "0" "$(mock_has "$UWG" pen)"
if mock_op_scoped disable rt "$UWG"; then
    t_ok "§8.1[wg, unit]: отключение операцией disable --runtime"
else
    t_fail "§8.1[wg, unit]: отключение операцией disable --runtime" "не найдена"
fi
if mock_op_scoped disable cfg "$UWG"; then
    t_fail "§8.1[wg, unit]: обычный disable НЕ применялся (недостаточен)" "найден"
else
    t_ok "§8.1[wg, unit]: обычный disable НЕ применялся (недостаточен — отрицательная проверка)"
fi
mock_reset
mock_set_unit "$UWG" "enabled-runtime" 1
mock_mark fail-disable-rt
STOPDRV_RC=0
env WG_MANAGER_ROOT="$TEST_ROOT" WGM_MOCK_SYS="$MOCK_SYS" PATH="$MOCK_BIN:$ORIG_PATH" \
    bash "$STOPDRV" "$PROJECT_DIR/server/lib" wg >/dev/null 2>&1 || STOPDRV_RC=$?
t_assert_rc "§8.1[wg, unit]: ошибка disable --runtime => rc=1 (факт не изменился)" 1 "$STOPDRV_RC"
t_assert_eq "§8.1[wg, unit, ошибка]: юнит остался 'enabled-runtime'" "enabled-runtime" "$(mock_token "$UWG")"
testenv_cleanup

# J6 (WG, откат): исходное enabled-runtime юнита WG, внешнее изменение —
#     откат возвращает ИМЕННО enabled-runtime (enable --runtime)
prep_env "j6-wg-ert-rollback"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled-runtime"
mock_set_unit "$UAWG" "disabled"
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UWG" "disabled"    # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§8.1[wg, откат]: recovery => rc=0" 0 "$WGM_RC"
    check_files_restored "§8.1[wg, откат]"
    t_assert_eq "§8.1[wg, откат]: юнит WG возвращён в 'enabled-runtime'" "enabled-runtime" "$(mock_token "$UWG")"
    t_assert_eq "§8.1[wg, откат]: runtime-область (ren) восстановлена" "1" "$(mock_has "$UWG" ren)"
    t_assert_eq "§8.1[wg, откат]: постоянная область не навязана (pen)" "0" "$(mock_has "$UWG" pen)"
    if mock_op_scoped enable rt "$UWG"; then
        t_ok "§8.1[wg, откат]: возврат операцией enable --runtime"
    else
        t_fail "§8.1[wg, откат]: возврат операцией enable --runtime" "не найдена"
    fi
else
    t_fail "§8.1[wg, откат]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# ===========================================================================
# K. ТЗ6 §8.2: masked-runtime — операции с маской при restore не выполняются;
#    rollback возвращает ИМЕННО masked-runtime (не masked), включая кросс-
#    переходы (постоянная<->runtime маска) с проверкой фактического итога.
# ===========================================================================
# K1 (AWG, успешный restore): маска не трогается, runtime-маска не
#     подменяется постоянной
prep_env "k1-awg-mrt"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "masked-runtime"
CUR_PASSFILE="$WG_PASS"
wgm_run_m_restore "$WG_BAK"
t_assert_rc "§8.2[awg]: restore при исходном masked-runtime => rc=0 (юнит не трогается)" 0 "$WGM_RC"
t_assert_eq "§8.2[awg]: юнит AWG остался 'masked-runtime'" "masked-runtime" "$(mock_token "$UAWG")"
t_assert_eq "§8.2[awg]: runtime-маска сохранена (rmask)" "1" "$(mock_has "$UAWG" rmask)"
t_assert_eq "§8.2[awg]: постоянная маска НЕ навязана (pmask)" "0" "$(mock_has "$UAWG" pmask)"
if grep -qE "^(enable|disable|mask|unmask) $UAWG" "$(mock_ops)"; then
    t_fail "§8.2[awg]: команд к юниту не выполнялось (без необходимости)" "команды найдены"
else
    t_ok "§8.2[awg]: команд к юниту не выполнялось (маска не менялась)"
fi
testenv_cleanup

# K2 (AWG, кросс-переход при откате): исходно masked-runtime, маска внешне
#     заменена ПОСТОЯННОЙ — откат возвращает именно masked-runtime:
#     unmask (постоянная) + mask --runtime; итог проверен фактически
prep_env "k2-awg-mrt-cross"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "masked-runtime"
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "masked"    # внешняя замена runtime-маски постоянной
    wgm_run_m list
    t_assert_rc "§8.2[кросс masked-runtime<-masked]: recovery => rc=0 (исходное возвращено)" 0 "$WGM_RC"
    check_files_restored "§8.2[кросс]"
    t_assert_eq "§8.2[кросс]: юнит AWG возвращён в 'masked-runtime' (НЕ masked)" "masked-runtime" "$(mock_token "$UAWG")"
    t_assert_eq "§8.2[кросс]: постоянная маска снята (pmask)" "0" "$(mock_has "$UAWG" pmask)"
    t_assert_eq "§8.2[кросс]: runtime-маска восстановлена (rmask)" "1" "$(mock_has "$UAWG" rmask)"
    if mock_op_scoped unmask cfg "$UAWG" && mock_op_scoped mask rt "$UAWG"; then
        t_ok "§8.2[кросс]: пара unmask (пост.) + mask --runtime (runtime) выполнена"
    else
        t_fail "§8.2[кросс]: пара unmask + mask --runtime" "не найдены обе операции"
    fi
else
    t_fail "§8.2[кросс]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# K3 (WG, откат): исходно masked-runtime юнита WG, внешнее изменение —
#     откат возвращает masked-runtime операцией mask --runtime
prep_env "k3-wg-mrt"
snap_env
mock_reset
mock_set_unit "$UWG" "masked-runtime"
mock_set_unit "$UAWG" "disabled"
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UWG" "disabled"    # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§8.2[wg, откат]: recovery => rc=0" 0 "$WGM_RC"
    t_assert_eq "§8.2[wg, откат]: юнит WG возвращён в 'masked-runtime'" "masked-runtime" "$(mock_token "$UWG")"
    t_assert_eq "§8.2[wg, откат]: runtime-маска восстановлена (rmask)" "1" "$(mock_has "$UWG" rmask)"
    t_assert_eq "§8.2[wg, откат]: постоянная маска не навязана (pmask)" "0" "$(mock_has "$UWG" pmask)"
    if mock_op_scoped mask rt "$UWG"; then
        t_ok "§8.2[wg, откат]: маска возвращена операцией mask --runtime"
    else
        t_fail "§8.2[wg, откат]: маска возвращена операцией mask --runtime" "не найдена"
    fi
else
    t_fail "§8.2[wg, откат]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# K4 (AWG, обратный кросс-переход): исходно masked (постоянная), внешне
#     заменена runtime — откат возвращает именно masked: unmask --runtime +
#     mask (постоянная); runtime-маска не остаётся скрытым следом
prep_env "k4-awg-m-cross"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "masked"
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "masked-runtime"    # внешняя замена постоянной маски runtime
    wgm_run_m list
    t_assert_rc "§8.2[кросс masked<-masked-runtime]: recovery => rc=0" 0 "$WGM_RC"
    t_assert_eq "§8.2[кросс2]: юнит AWG возвращён в 'masked' (НЕ masked-runtime)" "masked" "$(mock_token "$UAWG")"
    t_assert_eq "§8.2[кросс2]: постоянная маска восстановлена (pmask)" "1" "$(mock_has "$UAWG" pmask)"
    t_assert_eq "§8.2[кросс2]: runtime-маска снята (rmask)" "0" "$(mock_has "$UAWG" rmask)"
    if mock_op_scoped unmask rt "$UAWG" && mock_op_scoped mask cfg "$UAWG"; then
        t_ok "§8.2[кросс2]: пара unmask --runtime + mask (пост.) выполнена"
    else
        t_fail "§8.2[кросс2]: пара unmask --runtime + mask" "не найдены обе операции"
    fi
else
    t_fail "§8.2[кросс2]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# ===========================================================================
# L. ТЗ6 §8.4/§8.5: ошибки systemctl ПО КАЖДОЙ операции областей — проверка
#    фактического состояния, а не кода возврата (обычные disable/enable/
#    mask/unmask, is-enabled, is-active, stop — покрыты секциями D/E);
#    §8.5 RC_STATE для новых runtime-путей: журнал/staging сохранены,
#    изменяющие операции заблокированы, status/diagnose доступны, ручное
#    устранение завершает recovery успехом.
# ===========================================================================
# L1: ошибка enable --runtime при откате — неполный откат => RC_STATE=3,
#     полная цепочка §8.5
prep_env "l1-fail-enable-rt"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled-runtime"
mock_mark fail-enable-rt
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-runtime "$WG_BAK"; then
    wgm_run_m list
    t_assert_rc "§8.4[fail-enable-rt]: неполный откат => rc=3" 3 "$WGM_RC"
    t_assert_eq "§8.4[fail-enable-rt]: юнит остался 'disabled' (факт)" "disabled" "$(mock_token "$UAWG")"
    if journal_exists; then t_ok "§8.4[fail-enable-rt]: журнал СОХРАНЁН"; else t_fail "§8.4[fail-enable-rt]: журнал СОХРАНЁН" "удалён"; fi
    if [[ -n "$(find "$TEST_ROOT/var/lib/wg-manager" -maxdepth 1 -name 'restore.*' -type d 2>/dev/null)" ]]; then
        t_ok "§8.4[fail-enable-rt]: staging СОХРАНЁН"
    else
        t_fail "§8.4[fail-enable-rt]: staging СОХРАНЁН" "staging удалён"
    fi
    wgm_run_m add wg l1-blocked --stdout >/dev/null 2>&1
    t_assert_rc "§8.4[fail-enable-rt]: изменяющая операция заблокирована => rc=3" 3 "$WGM_RC"
    wgm_run_m status
    t_assert_rc "§8.4[fail-enable-rt]: status доступен => rc=0" 0 "$WGM_RC"
    : >"$MOCK_SYS/ops.log"
    wgm_run_m diagnose >/dev/null 2>&1
    diag_rc=$?
    if (( diag_rc <= 1 )); then
        t_ok "§8.4[fail-enable-rt]: diagnose доступен (rc=$diag_rc)"
    else
        t_fail "§8.4[fail-enable-rt]: diagnose доступен" "rc=$diag_rc"
    fi
    if grep -qE "^(stop|disable|enable|mask|unmask|start) " "$(mock_ops)"; then
        t_fail "§8.4[fail-enable-rt]: diagnose не меняет состояние" "изменяющие команды найдены"
    else
        t_ok "§8.4[fail-enable-rt]: diagnose не меняет состояние (read-only)"
    fi
    mock_unmark fail-enable-rt
    mock_set_unit "$UAWG" "enabled-runtime"   # ручное устранение (systemctl enable --runtime вручную)
    wgm_run_m list
    t_assert_rc "§8.4[fail-enable-rt]: после ручного устранения recovery => rc=0" 0 "$WGM_RC"
    if journal_exists; then t_fail "§8.4[fail-enable-rt]: журнал снят" "остался"; else t_ok "§8.4[fail-enable-rt]: журнал снят"; fi
else
    t_fail "§8.4[fail-enable-rt]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# L2: «успех команды, состояние не изменилось» для enable --runtime => rc=3
prep_env "l2-noeffect-enable-rt"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "enabled-runtime"
mock_mark noeffect-enable-rt
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-runtime "$WG_BAK"; then
    wgm_run_m list
    t_assert_rc "§8.4[noeffect-enable-rt]: rc=3 (факт проверен, а не rc команды)" 3 "$WGM_RC"
    t_assert_eq "§8.4[noeffect-enable-rt]: юнит остался 'disabled'" "disabled" "$(mock_token "$UAWG")"
    if journal_exists; then t_ok "§8.4[noeffect-enable-rt]: журнал СОХРАНЁН"; else t_fail "§8.4[noeffect-enable-rt]: журнал СОХРАНЁН" "удалён"; fi
else
    t_fail "§8.4[noeffect-enable-rt]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# L3: ошибка mask --runtime при откате (исходно masked-runtime) => rc=3
prep_env "l3-fail-mask-rt"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "masked-runtime"
mock_mark fail-mask-rt
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "disabled"    # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§8.4[fail-mask-rt]: неполный откат => rc=3" 3 "$WGM_RC"
    t_assert_eq "§8.4[fail-mask-rt]: юнит остался 'disabled' (факт)" "disabled" "$(mock_token "$UAWG")"
    if journal_exists; then t_ok "§8.4[fail-mask-rt]: журнал СОХРАНЁН"; else t_fail "§8.4[fail-mask-rt]: журнал СОХРАНЁН" "удалён"; fi
    mock_unmark fail-mask-rt
    mock_set_unit "$UAWG" "masked-runtime"    # ручное устранение
    wgm_run_m list
    t_assert_rc "§8.4[fail-mask-rt]: после ручного устранения => rc=0" 0 "$WGM_RC"
else
    t_fail "§8.4[fail-mask-rt]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# L4: ошибка unmask --runtime при откате (want=disabled, cur=masked-runtime)
prep_env "l4-fail-unmask-rt"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "disabled"
mock_mark fail-unmask-rt
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "masked-runtime"    # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§8.4[fail-unmask-rt]: неполный откат => rc=3" 3 "$WGM_RC"
    t_assert_eq "§8.4[fail-unmask-rt]: юнит остался 'masked-runtime' (факт)" "masked-runtime" "$(mock_token "$UAWG")"
    if journal_exists; then t_ok "§8.4[fail-unmask-rt]: журнал СОХРАНЁН"; else t_fail "§8.4[fail-unmask-rt]: журнал СОХРАНЁН" "удалён"; fi
    mock_unmark fail-unmask-rt
    mock_set_unit "$UAWG" "disabled"     # ручное устранение
    wgm_run_m list
    t_assert_rc "§8.4[fail-unmask-rt]: после ручного устранения => rc=0" 0 "$WGM_RC"
else
    t_fail "§8.4[fail-unmask-rt]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# L5: ошибка обычного unmask при откате (want=disabled, cur=masked)
prep_env "l5-fail-unmask"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "disabled"
mock_mark fail-unmask
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "masked"    # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§8.4[fail-unmask]: неполный откат => rc=3" 3 "$WGM_RC"
    t_assert_eq "§8.4[fail-unmask]: юнит остался 'masked' (факт)" "masked" "$(mock_token "$UAWG")"
    if journal_exists; then t_ok "§8.4[fail-unmask]: журнал СОХРАНЁН"; else t_fail "§8.4[fail-unmask]: журнал СОХРАНЁН" "удалён"; fi
    mock_unmark fail-unmask
    mock_set_unit "$UAWG" "disabled"     # ручное устранение
    wgm_run_m list
    t_assert_rc "§8.4[fail-unmask]: после ручного устранения => rc=0" 0 "$WGM_RC"
else
    t_fail "§8.4[fail-unmask]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# L6: «успех mask --runtime без изменения состояния» => rc=3
prep_env "l6-noeffect-mask-rt"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "masked-runtime"
mock_mark noeffect-mask-rt
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "disabled"    # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§8.4[noeffect-mask-rt]: rc=3 (факт проверен, не rc команды)" 3 "$WGM_RC"
    t_assert_eq "§8.4[noeffect-mask-rt]: юнит остался 'disabled' (факт)" "disabled" "$(mock_token "$UAWG")"
    if journal_exists; then t_ok "§8.4[noeffect-mask-rt]: журнал СОХРАНЁН"; else t_fail "§8.4[noeffect-mask-rt]: журнал СОХРАНЁН" "удалён"; fi
    mock_unmark noeffect-mask-rt
    mock_set_unit "$UAWG" "masked-runtime"    # ручное устранение
    wgm_run_m list
    t_assert_rc "§8.4[noeffect-mask-rt]: после ручного устранения => rc=0" 0 "$WGM_RC"
else
    t_fail "§8.4[noeffect-mask-rt]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# L7: ошибка disable --runtime при откате (want=disabled, cur=enabled-runtime)
prep_env "l7-fail-disable-rt"
snap_env
mock_reset
mock_set_unit "$UWG" "enabled"
mock_set_unit "$UAWG" "disabled"
mock_mark fail-disable-rt
CUR_PASSFILE="$WG_PASS"
if restore_kill_at after-first-file "$WG_BAK"; then
    mock_set_unit "$UAWG" "enabled-runtime"    # внешнее изменение после фиксации
    wgm_run_m list
    t_assert_rc "§8.4[fail-disable-rt, откат]: неполный откат => rc=3" 3 "$WGM_RC"
    t_assert_eq "§8.4[fail-disable-rt, откат]: юнит остался 'enabled-runtime' (факт)" "enabled-runtime" "$(mock_token "$UAWG")"
    if journal_exists; then t_ok "§8.4[fail-disable-rt, откат]: журнал СОХРАНЁН"; else t_fail "§8.4[fail-disable-rt, откат]: журнал СОХРАНЁН" "удалён"; fi
    mock_unmark fail-disable-rt
    mock_set_unit "$UAWG" "disabled"     # ручное устранение
    wgm_run_m list
    t_assert_rc "§8.4[fail-disable-rt, откат]: после ручного устранения => rc=0" 0 "$WGM_RC"
else
    t_fail "§8.4[fail-disable-rt, откат]: дождались точки" "маркер не появился"
fi
testenv_cleanup

# ===========================================================================
# Честная фиксация ограничений стенда (ТЗ5 §9.4/§11, ТЗ6 §9: не имитировать
# реальный systemd; реальные тесты — docs/reports/REAL_SYSTEMD_TESTS.md)
# ===========================================================================
t_notested "реальные systemd-юниты на Ubuntu Server 24.04/26.04 (реальный systemctl, reboot-persistence)" "в стенде менеджер systemd не запущен (PID 1 — не systemd): допускается только mock для unit-тестов; реальная проверка — docs/reports/REAL_SYSTEMD_TESTS.md и приёмочные испытания на тестовой VPS"
t_notested "реальная перезагрузка (reboot persistence) enable/mask-состояния юнитов" "требует тестовой VPS с реальным systemd; в стенде не воспроизводимо"
t_notested "токен disabled-runtime на реальном systemd 255" "токен не существует в systemd 255 (man systemctl / src/shared/unit-file.c: unit_file_state_table его не содержит) — воспроизвести невозможно; обработан защитно как НЕподдерживаемый (отказ до изменений, секция I)"
t_notested "различие текущей загрузки и постоянной конфигурации для runtime-состояний на реальном systemd" "требует реального systemd с перезагрузкой; покрыто mock-моделью раздельных областей (ТЗ6 §7) — docs/reports/REAL_SYSTEMD_TESTS.md"

# ===========================================================================
# ТЗ7 (v1.5.0) §2.2/§2.3: безопасное удаление AWG и проверка шаблона юнита.
# Правильная служба AWG: awg-quick@awg0 (весь файл выше уже использует её).
# Сценарии remove-awg (mock systemctl + РЕАЛЬНЫЕ ip/nft/awg-инструменты;
# интерфейс awg0 — реальный dummy-интерфейс в user namespace):
#   A: AWG запущен через systemd (юнит active) — stop с проверкой факта,
#      затем остановка интерфейса, disable обеих областей, перенос конфига,
#      снятие drop-in, firewall без AWG;
#   B: AWG запущен ВРУЧНУЮ (юнит не активен) — остановка инструментами AWG
#      (awg-quick down / ip link del) с проверкой исчезновения интерфейса;
#   C: остановить интерфейс НЕ УДАЁТСЯ — удаление ПРЕРЫВАЕТСЯ ошибкой,
#      конфигурация и правила НЕ удаляются (моки awg-quick и ip отказывают);
#   D: остановка службы не подтверждена (fail-stop) — отказ до удаления.
# ===========================================================================

AWGDRV="$MOCK_BASE/awgdrv.sh"
cat >"$AWGDRV" <<'DRV'
#!/usr/bin/env bash
# unit-драйвер remove-awg: полный менеджер с mock systemctl в PATH
set -Eeuo pipefail
umask 077
LIBDIR="${1:?libdir}"
shift
. "$LIBDIR/common.sh"
. "$LIBDIR/wireguard.sh"
. "$LIBDIR/amneziawg.sh"
. "$LIBDIR/firewall.sh"
. "$LIBDIR/clients.sh"
. "$LIBDIR/backup.sh"
. "$LIBDIR/diagnostics.sh"
wgm_load_config
cmd_remove_awg "$@"
DRV
chmod 700 "$AWGDRV"

# моки инструментов для сценария C (остановка интерфейса невозможна):
# awg-quick down — отказ; ip link del — отказ; ip link show dev awg0 — «существует»
AWGFAIL="$MOCK_BASE/awgfail-bin"
mkdir -p "$AWGFAIL"
cp "$MOCK_BIN/systemctl" "$AWGFAIL/systemctl"
cat >"$AWGFAIL/awg-quick" <<'MOCKAQ'
#!/usr/bin/env bash
# mock awg-quick: моделирует НЕУДАЧУ остановки интерфейса AWG
[[ "$1" == "down" ]] && exit 1
exit 1
MOCKAQ
cat >"$AWGFAIL/ip" <<'MOCKIP'
#!/usr/bin/env bash
# mock ip: awg0 «существует» (link show rc=0), удаление невозможно (rc=1)
if [[ "$1" == "link" && "$2" == "show" ]]; then exit 0; fi
if [[ "$1" == "link" && "$2" == "del" ]]; then exit 1; fi
exit 0
MOCKIP
chmod 755 "$AWGFAIL/awg-quick" "$AWGFAIL/ip"

awg_drv() {
    # awg_drv <путь-PATH> <аргументы...> — вызов драйвера remove-awg
    local pth="$1"; shift
    env WG_MANAGER_ROOT="$TEST_ROOT" WGM_MOCK_SYS="$MOCK_SYS" PATH="$pth" \
        bash "$AWGDRV" "$PROJECT_DIR/server/lib" "$@" >/dev/null 2>&1
}

# подготовка окружения AWG для сценариев remove-awg
prep_awg_env() {
    testenv_init "$1"
    testenv_wg_init
    mkdir -p "$TEST_ROOT/etc/amnezia/amneziawg"
    printf '[Interface]\nAddress = 10.77.78.1/24\nListenPort = 51874\nPrivateKey = %s\n' \
        "$(printf 'test' | head -c 44)" >"$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf"
    chmod 600 "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf"
    mock_reset
    mock_set_unit "$UWG" "enabled"
}

# --- A: AWG запущен через systemd (юнит active, интерфейс существует) --------
prep_awg_env "tz7-rmawg-systemd"
if ip link add awg0 type dummy 2>/dev/null; then
    mock_set_unit "$UAWG" "enabled" 1
    if awg_drv "$MOCK_BIN:$ORIG_PATH" no; then
        t_ok "ТЗ7 2.3[A systemd]: remove-awg => rc=0 (служба активна)"
    else
        t_fail "ТЗ7 2.3[A systemd]: remove-awg => rc=0 (служба активна)" "код $?"
    fi
    t_assert_eq "ТЗ7 2.3[A systemd]: юнит отключён (факт is-enabled)" "disabled" "$(mock_token "$UAWG")"
    t_assert_eq "ТЗ7 2.3[A systemd]: юнит остановлен (факт is-active=0)" "0" "$(cat "$MOCK_SYS/$UAWG.active" 2>/dev/null || echo none)"
    t_assert_eq "ТЗ7 2.3[A systemd]: интерфейс awg0 исчез" 0 "$(ip link show dev awg0 >/dev/null 2>&1 && echo 1 || echo 0)"
    t_assert_eq "ТЗ7 2.3[A systemd]: конфиг awg0 сохранён в .removed" 1 \
        "$(ls "$TEST_ROOT/etc/wg-manager"/awg0.conf.removed.* 2>/dev/null | wc -l)"
    t_assert_eq "ТЗ7 2.3[A systemd]: drop-in awg-quick@awg0 снят" 0 \
        "$([[ -d "$TEST_ROOT/etc/systemd/system/awg-quick@awg0.service.d" ]] && echo 1 || echo 0)"
    t_assert_eq "ТЗ7 2.3[A systemd]: firewall без AWG применён (таблица wgmanager)" 1 \
        "$(nft list table inet wgmanager >/dev/null 2>&1 && echo 1 || echo 0)"
    nft list table inet wgmanager >"$TEST_ROOT/run/rmawg-a.nft" 2>/dev/null
    t_assert_file_not_contains "ТЗ7 2.3[A systemd]: правила AWG не остаются после удаления" "$TEST_ROOT/run/rmawg-a.nft" 'dport 51874'
    t_assert_file_contains "ТЗ7 2.3[A systemd]: правила WG сохранены" "$TEST_ROOT/run/rmawg-a.nft" 'dport 51873'
    rm -f "$TEST_ROOT/run/rmawg-a.nft"
else
    t_notested "ТЗ7 2.3[A systemd]: remove-awg при активной службе" "user namespace не позволяет создать dummy-интерфейс awg0"
fi
testenv_cleanup

# --- B: AWG запущен вручную (юнит НЕ активен, интерфейс существует) ----------
prep_awg_env "tz7-rmawg-manual"
if ip link add awg0 type dummy 2>/dev/null; then
    mock_set_unit "$UAWG" "enabled" 0
    if awg_drv "$MOCK_BIN:$ORIG_PATH" no; then
        t_ok "ТЗ7 2.3[B вручную]: remove-awg => rc=0"
    else
        t_fail "ТЗ7 2.3[B вручную]: remove-awg => rc=0" "код $?"
    fi
    t_assert_eq "ТЗ7 2.3[B вручную]: интерфейс awg0 остановлен и исчез" 0 "$(ip link show dev awg0 >/dev/null 2>&1 && echo 1 || echo 0)"
    t_assert_eq "ТЗ7 2.3[B вручную]: юнит отключён" "disabled" "$(mock_token "$UAWG")"
    t_assert_eq "ТЗ7 2.3[B вручную]: конфиг awg0 перенесён" 1 \
        "$(ls "$TEST_ROOT/etc/wg-manager"/awg0.conf.removed.* 2>/dev/null | wc -l)"
else
    t_notested "ТЗ7 2.3[B вручную]: remove-awg при ручном запуске" "user namespace не позволяет создать dummy-интерфейс awg0"
fi
testenv_cleanup

# --- C: остановить интерфейс НЕ удалось — удаление ПРЕРЫВАЕТСЯ ----------------
# (моки awg-quick и ip отказывают; конфигурация и правила обязаны остаться)
prep_awg_env "tz7-rmawg-unstoppable"
if ip link add awg0 type dummy 2>/dev/null; then
    mock_set_unit "$UAWG" "enabled" 1
    # PATH: моки awg-quick/ip ПЕРЕД реальными инструментами (затеняют только их),
    # остальное (bash/flock/date/nft) — реальное
    if awg_drv "$AWGFAIL:$ORIG_PATH" no; then
        t_fail "ТЗ7 2.3[C нестоп]: интерфейс не остановлен => rc=1 (удаление прервано)" "команда сообщила успех"
    else
        rc_c=$?
        if [[ "$rc_c" == "1" ]]; then
            t_ok "ТЗ7 2.3[C нестоп]: интерфейс не остановлен => rc=1 (удаление прервано)"
        else
            t_fail "ТЗ7 2.3[C нестоп]: интерфейс не остановлен => rc=1" "получен rc=$rc_c"
        fi
    fi
    t_assert_eq "ТЗ7 2.3[C нестоп]: конфиг awg0 НЕ удалён (нужен работающему интерфейсу)" 1 \
        "$([[ -f "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" ]] && echo 1 || echo 0)"
    t_assert_eq "ТЗ7 2.3[C нестоп]: файла .removed НЕ создано" 0 \
        "$(ls "$TEST_ROOT/etc/wg-manager"/awg0.conf.removed.* 2>/dev/null | wc -l)"
    ip link del dev awg0 2>/dev/null
else
    t_notested "ТЗ7 2.3[C нестоп]: remove-awg при неостанавливаемом интерфейсе" "user namespace не позволяет создать dummy-интерфейс awg0"
fi
testenv_cleanup

# --- D: stop службы не подтверждён фактическим состоянием (fail-stop) ---------
prep_awg_env "tz7-rmawg-failstop"
if ip link add awg0 type dummy 2>/dev/null; then
    mock_set_unit "$UAWG" "enabled" 1
    mock_mark fail-stop
    if awg_drv "$MOCK_BIN:$ORIG_PATH" no; then
        t_fail "ТЗ7 2.3[D fail-stop]: служба не остановлена => rc=1 (удаление прервано)" "команда сообщила успех"
    else
        rc_d=$?
        if [[ "$rc_d" == "1" ]]; then
            t_ok "ТЗ7 2.3[D fail-stop]: служба не остановлена => rc=1 (удаление прервано)"
        else
            t_fail "ТЗ7 2.3[D fail-stop]: служба не остановлена => rc=1" "получен rc=$rc_d"
        fi
    fi
    t_assert_eq "ТЗ7 2.3[D fail-stop]: конфиг awg0 НЕ удалён" 1 \
        "$([[ -f "$TEST_ROOT/etc/amnezia/amneziawg/awg0.conf" ]] && echo 1 || echo 0)"
    mock_unmark fail-stop
    ip link del dev awg0 2>/dev/null
else
    t_notested "ТЗ7 2.3[D fail-stop]: remove-awg при неудачном stop" "user namespace не позволяет создать dummy-интерфейс awg0"
fi
testenv_cleanup

# --- E (ТЗ7 §2.2/§2.1.7): drop-in awg-quick@awg0 устанавливается и снимается -
prep_awg_env "tz7-dropin"
(
    set -e
    WG_MANAGER_ROOT="$TEST_ROOT" WGM_MOCK_SYS="$MOCK_SYS" PATH="$MOCK_BIN:$ORIG_PATH" \
    bash -c '
        set -e
        . "$1/lib/common.sh"
        . "$1/lib/wireguard.sh"
        . "$1/lib/amneziawg.sh"
        wgm_default_config
        awg_unit_dropin_install
    ' _ "$PROJECT_DIR/server"
) 2>/dev/null && t_ok "ТЗ7 2.2: drop-in awg-quick@awg0 установлен" || t_fail "ТЗ7 2.2: drop-in awg-quick@awg0 установлен" "функция вернула ошибку"
DPAWG="$TEST_ROOT/etc/systemd/system/awg-quick@awg0.service.d/50-wg-manager.conf"
t_assert_eq "ТЗ7 2.1.7: файл drop-in существует" 1 "$([[ -f "$DPAWG" ]] && echo 1 || echo 0)"
t_assert_file_contains "ТЗ7 2.1.7: drop-in содержит Requires=wg-manager-firewall.service" "$DPAWG" 'Requires=wg-manager-firewall.service'
t_assert_file_contains "ТЗ7 2.1.7: drop-in содержит After=wg-manager-firewall.service" "$DPAWG" 'After=wg-manager-firewall.service'
t_assert_eq "ТЗ7 2.1.7: права drop-in 644" "644" "$(stat -c %a "$DPAWG" 2>/dev/null)"
(
    set -e
    WG_MANAGER_ROOT="$TEST_ROOT" WGM_MOCK_SYS="$MOCK_SYS" PATH="$MOCK_BIN:$ORIG_PATH" \
    bash -c '
        set -e
        . "$1/lib/common.sh"
        . "$1/lib/wireguard.sh"
        . "$1/lib/amneziawg.sh"
        wgm_default_config
        awg_unit_dropin_remove
    ' _ "$PROJECT_DIR/server"
) 2>/dev/null && t_ok "ТЗ7 2.2: drop-in снят при удалении AWG" || t_fail "ТЗ7 2.2: drop-in снят при удалении AWG" "функция вернула ошибку"
t_assert_eq "ТЗ7 2.1.7: каталог drop-in удалён" 0 "$([[ -d "$TEST_ROOT/etc/systemd/system/awg-quick@awg0.service.d" ]] && echo 1 || echo 0)"
testenv_cleanup

# --- F (ТЗ7 §2.2): awg_unit_template_check через systemctl list-unit-files ----
# mock: шаблон зарегистрирован в $MOCK_SYS/templates/
prep_awg_env "tz7-template"
tmpl_drv() {
    env WG_MANAGER_ROOT="$TEST_ROOT" WGM_MOCK_SYS="$MOCK_SYS" PATH="$MOCK_BIN:$ORIG_PATH" \
    bash -c '
        . "$1/lib/common.sh"
        . "$1/lib/wireguard.sh"
        . "$1/lib/amneziawg.sh"
        wgm_default_config
        if awg_unit_template_check >/dev/null 2>&1; then exit 0; else exit 1; fi
    ' _ "$PROJECT_DIR/server" >/dev/null 2>&1
}
tmpl_drv && t_fail "ТЗ7 2.2: list-unit-files без шаблона => отказ" || t_ok "ТЗ7 2.2: list-unit-files без шаблона => отказ"
mkdir -p "$MOCK_SYS/templates"
: >"$MOCK_SYS/templates/awg-quick@.service"
tmpl_drv && t_ok "ТЗ7 2.2: list-unit-files находит шаблон awg-quick@.service" || t_fail "ТЗ7 2.2: list-unit-files находит шаблон awg-quick@.service" "функция вернула отказ"
rm -rf "$MOCK_SYS/templates"
testenv_cleanup

rm -rf -- "$MOCK_BASE"
t_done
