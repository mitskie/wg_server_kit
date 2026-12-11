#!/usr/bin/env bash
# common.sh — базовая библиотека wg-manager
# Все абсолютные пути строятся от префикса WGM_ROOT (по умолчанию "/",
# переопределяется переменной окружения WG_MANAGER_ROOT для тестов).
# Библиотека не выполняет сторонних команд при подключении.
# shellcheck shell=bash

WG_MANAGER_VERSION="1.5.7"
WG_MANAGER_PROTOCOL_AWG_GENERATION="1.0"   # поколение профиля AWG; установщик выбирает доступное
WGM_AWG_RESET_PROFILE=0

# Коды выхода (документированы в wg-manager help)
RC_OK=0      # успешное завершение
RC_OP=1      # ошибка операции (состояние восстановлено или не менялось)
RC_USAGE=2   # ошибка использования команды (аргументы)
RC_STATE=3   # критично: откат не удался / состояние неизвестно
RC_PRE=4     # отсутствует необходимый компонент (например, AWG не установлен)

# Диапазон итераций PBKDF2 резервных копий (замечание повторного аудита №2, ТЗ3).
# Обоснование: OWASP Password Storage Cheat Sheet (2023) рекомендует для
# PBKDF2-HMAC-SHA256 не менее 600 000 итераций — это значение по умолчанию.
# Нижняя граница 100 000: меньшие значения считаются недостаточно стойкими и
# отвергаются (как при создании копии, так и по заголовку при восстановлении).
# Верхняя граница 5 000 000 ограничивает стоимость одной операции выработки ключа
# (несколько секунд CPU) — число итераций из заголовка архива не может запустить
# затратную PBKDF2-атаку на CPU (максимум дефектной версии был 99 999 999).
BACKUP_ITER_MIN=100000
BACKUP_ITER_MAX=5000000

# ---------------------------------------------------------------------------
# Пути
# ---------------------------------------------------------------------------
WGM_ROOT="${WG_MANAGER_ROOT:-/}"

wgm() { printf '%s%s' "${WGM_ROOT%/}" "$1"; }

wgm_etc_dir()       { wgm /etc/wg-manager; }
wgm_registry_dir()  { wgm /etc/wg-manager/registry; }
wgm_run_dir()       { wgm /run/wg-manager; }
# Постоянный (выживает перезагрузку) каталог состояния менеджера — root-only:
# журнал транзакций, staging восстановления, сохранённый ruleset firewall.
# ТЗ7 §2.6: критичные журналы/staging больше НЕ живут в tmpfs /run.
wgm_state_dir()     { wgm /var/lib/wg-manager; }
wgm_log_file()      { wgm /var/log/wg-manager.log; }
wgm_wg_conf()       { wgm /etc/wireguard/wg0.conf; }
wgm_awg_conf_dir()  { wgm /etc/amnezia/amneziawg; }
wgm_awg_conf()      { wgm /etc/amnezia/amneziawg/awg0.conf; }
wgm_awg_params()    { wgm /etc/wg-manager/awg-params; }
wgm_manager_env()   { wgm /etc/wg-manager/wg-manager.env; }
wgm_sysctl_file()   { wgm /etc/sysctl.d/99-wg-manager.conf; }

reg_file() {
    # $1 = wg|awg
    case "$1" in
        wg)  wgm /etc/wg-manager/registry/wg.tsv ;;
        awg) wgm /etc/wg-manager/registry/awg.tsv ;;
        *)   return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# Сообщения и журнал административных операций (без секретов)
# ---------------------------------------------------------------------------
msg()   { printf '%s\n' "$*" >&2; }
warn()  { printf 'ВНИМАНИЕ: %s\n' "$*" >&2; }
note()  { printf 'ЗАМЕЧАНИЕ: %s\n' "$*" >&2; }

die() {
    # die <код> <сообщение>
    local rc="${1:-$RC_OP}"
    shift
    printf 'ОШИБКА: %s\n' "$*" >&2
    exit "$rc"
}

log_admin() {
    # log_admin <операция> <результат> <объект>; секреты передавать запрещено
    local op="$1" result="$2" object="$3"
    local logfile
    logfile="$(wgm_log_file)"
    if mkdir -p "$(dirname "$logfile")" 2>/dev/null; then
        printf '%s\t%s\t%s\t%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$op" "$result" "$object" >>"$logfile" 2>/dev/null || true
    fi
}

# ---------------------------------------------------------------------------
# Конфигурация менеджера (никакого eval и source: разбор по белому списку)
# ---------------------------------------------------------------------------
wgm_default_config() {
    WG_IFACE="wg0";   WG_PORT="51873";   WG_SUBNET="10.77.77.0/24";   WG_SERVER_IP="10.77.77.1"
    AWG_IFACE="awg0"; AWG_PORT="51874";  AWG_SUBNET="10.77.78.0/24";  AWG_SERVER_IP="10.77.78.1"
    ENDPOINT_HOST=""      # пусто => определяется при установке и сохраняется в конфиг
    WAN_IFACE=""          # пусто => автоопределение по маршруту по умолчанию
    SSH_PORT=""           # пусто => автоопределение; при неизвестном — firewall не применяется
    PROTECTED_NETS="192.169.10.0/24 192.168.1.0/24"
    FIREWALL_TABLE="wgmanager"
    FIREWALL_FAMILY="inet"
    BACKUP_ITER="600000"  # итерации PBKDF2 для резервных копий
}

wgm_load_config() {
    wgm_default_config
    local f line key val
    f="$(wgm_manager_env)"
    [[ -f "$f" ]] || return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue
        if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
            key="${BASH_REMATCH[1]}"
            val="${BASH_REMATCH[2]}"
            # обрезка пробелов на концах
            val="${val#"${val%%[![:space:]]*}"}"
            val="${val%"${val##*[![:space:]]}"}"
            case "$key" in
                WG_IFACE|AWG_IFACE)
                    [[ "$val" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] || die "$RC_OP" "недопустимое значение $key в $f"
                    ;;
                WG_PORT|AWG_PORT|SSH_PORT)
                    is_uint16 "$val" || die "$RC_OP" "недопустимое значение $key в $f"
                    ;;
                BACKUP_ITER)
                    # диапазон PBKDF2 (замечание №2 ТЗ3); прежде проверялся
                    # is_uint16 и ЛЕГАЛЬНОЕ значение 600000 отвергалось
                    is_backup_iter "$val" || die "$RC_OP" "недопустимое значение $key в $f (допустимо $BACKUP_ITER_MIN..$BACKUP_ITER_MAX)"
                    ;;
                WG_SUBNET|AWG_SUBNET)
                    is_cidr4 "$val" || die "$RC_OP" "недопустимое значение $key в $f"
                    ;;
                WG_SERVER_IP|AWG_SERVER_IP)
                    is_ipv4 "$val" || die "$RC_OP" "недопустимое значение $key в $f"
                    ;;
                ENDPOINT_HOST|WAN_IFACE)
                    [[ -z "$val" || "$val" =~ ^[a-zA-Z0-9_.:-]{1,64}$ ]] || die "$RC_OP" "недопустимое значение $key в $f"
                    ;;
                PROTECTED_NETS)
                    local n
                    for n in $val; do is_cidr4 "$n" || die "$RC_OP" "недопустимое значение $key в $f"; done
                    ;;
                FIREWALL_TABLE)
                    [[ "$val" =~ ^[a-zA-Z_][a-zA-Z0-9_]{0,28}$ ]] || die "$RC_OP" "недопустимое значение $key в $f"
                    ;;
                *) die "$RC_OP" "неизвестный ключ $key в $f" ;;
            esac
            declare -g "$key=$val"
        else
            die "$RC_OP" "некорректная строка в $f: $line"
        fi
    done <"$f"
}

# ---------------------------------------------------------------------------
# Валидация
# ---------------------------------------------------------------------------
is_uint16() { [[ "$1" =~ ^(0|[1-9][0-9]*)$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
is_uint32() { [[ "$1" =~ ^(0|[1-9][0-9]*)$ ]] && (( ${#1} <= 10 )) && (( 10#$1 <= 4294967295 )); }

is_backup_iter() {
    # допустимое число итераций PBKDF2 (см. BACKUP_ITER_MIN/MAX выше)
    [[ "$1" =~ ^[0-9]+$ ]] && (( ${#1} <= 16 )) \
        && (( 10#$1 >= BACKUP_ITER_MIN && 10#$1 <= BACKUP_ITER_MAX ))
}

is_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    local o
    for o in "${BASH_REMATCH[@]:1:4}"; do (( o <= 255 )) || return 1; done
    return 0
}

is_cidr4() {
    # группы сохраняются в локальные переменные ДО вложенного вызова is_ipv4,
    # который перезаписывает BASH_REMATCH
    local ip prefix
    [[ "$1" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})/([0-9]{1,2})$ ]] || return 1
    ip="${BASH_REMATCH[1]}"
    prefix="${BASH_REMATCH[2]}"
    is_ipv4 "$ip" || return 1
    (( prefix >= 0 && prefix <= 32 )) || return 1
    return 0
}

ip_to_int() {
    # ip_to_int <IPv4> — печатает число (10# — защита от восьмеричной интерпретации)
    is_ipv4 "$1" || return 1
    local a b c d
    IFS=. read -r a b c d <<<"$1"
    printf '%d' "$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))"
}

int_to_ip() {
    # int_to_ip <число>
    local n="$1" a b c d
    a=$(( (n >> 24) & 255 )); b=$(( (n >> 16) & 255 )); c=$(( (n >> 8) & 255 )); d=$(( n & 255 ))
    printf '%d.%d.%d.%d' "$a" "$b" "$c" "$d"
}

cidr_to_ints() {
    # cidr_to_ints <cidr> — печатает "base prefix"
    local base prefix
    base="$(ip_to_int "${1%/*}")" || return 1
    prefix="${1#*/}"
    printf '%d %d' "$base" "$prefix"
}

ip_in_subnet() {
    # ip_in_subnet <ip> <cidr>
    local ip_int base prefix mask
    ip_int="$(ip_to_int "$1")" || return 1
    read -r base prefix <<<"$(cidr_to_ints "$2")"
    [[ -n "$base" ]] || return 1
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    (( (ip_int & mask) == (base & mask) ))
}

subnet_host_range() {
    # subnet_host_range <cidr> — печатает "first last" (без сетевого и широковещательного)
    local base prefix size first last
    read -r base prefix <<<"$(cidr_to_ints "$1")"
    size=$(( 1 << (32 - prefix) ))
    first=$(( base + 1 ))
    last=$(( base + size - 2 ))
    if (( prefix == 31 )); then first=$(( base )); last=$(( base + 1 )); fi
    if (( prefix == 32 )); then first=$(( base )); last=$(( base )); fi
    printf '%d %d' "$first" "$last"
}

is_valid_name() {
    # имя клиента: буквы/цифры, '_' '.' '-', 1..32 символа, не начинается с '-'/'.'
    [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]]
}

is_valid_pubkey() {
    [[ "$1" =~ ^[A-Za-z0-9+/]{43}=$ ]]
}

is_valid_keepalive() {
    is_uint16 "$1"
}

is_valid_dns() {
    # пусто допустимо (DNS необязателен); иначе список IPv4 через запятую
    [[ -z "$1" ]] && return 0
    local items item
    IFS=',' read -r -a items <<<"$1"
    for item in "${items[@]}"; do is_ipv4 "$item" || return 1; done
    return 0
}

normalize_allowed_ips() {
    # печатает нормализованный список через запятую; голый IP => /32
    local out="" entries entry ip
    IFS=',' read -r -a entries <<<"$1"
    for entry in "${entries[@]}"; do
        [[ -z "$entry" ]] && continue
        ip="$entry"
        [[ "$ip" == */* ]] || ip="${ip}/32"
        out+="${out:+,}${ip}"
    done
    printf '%s' "$out"
}

is_valid_allowed_ips() {
    local entries entry ip prefix
    IFS=',' read -r -a entries <<<"$1"
    (( ${#entries[@]} > 0 )) || return 1
    for entry in "${entries[@]}"; do
        [[ "$entry" =~ ^([^/]*)/([0-9]{1,2})$ ]] || return 1
        ip="${BASH_REMATCH[1]}"
        prefix="${BASH_REMATCH[2]}"
        is_ipv4 "$ip" || return 1
        (( prefix >= 0 && prefix <= 32 )) || return 1
    done
    return 0
}

# ---------------------------------------------------------------------------
# Проверки окружения
# ---------------------------------------------------------------------------
require_root() {
    (( EUID == 0 )) || die "$RC_OP" "команда должна выполняться от root (sudo wg-manager ...)"
}

require_cmd() {
    # require_cmd <имя> <назначение>
    command -v "$1" >/dev/null 2>&1 && return 0
    die "$RC_PRE" "не найдена программа '$1' ($2). Установите пакет: см. docs/INSTALLATION.md"
}

iface_exists() {
    command -v ip >/dev/null 2>&1 || return 1
    ip link show dev "$1" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Блокировка параллельных операций (без eval: динамический дескриптор bash)
# ---------------------------------------------------------------------------
WGM_LOCK_FD=""
WGM_LOCK_HELD=0

wgm_lock() {
    # ТЗ7 §2.5: ЕДИНЫЙ механизм блокировки для всех изменяющих операций
    # (restore, install-awg, remove-awg, firewall apply/remove/boot, операции
    # с клиентами). Реентерабельность: повторный вызов в ТОМ ЖЕ процессе
    # (внутренние вызовы функций уже под общим локом) — бездействие, а не
    # повторный flock по новому дескриптору (иначе — само-взаимоблокировка).
    if (( WGM_LOCK_HELD )); then
        return 0
    fi
    local lockdir
    lockdir="$(wgm_run_dir)"
    mkdir -p "$lockdir" 2>/dev/null || die "$RC_OP" "не удалось создать $lockdir"
    # постоянное хранилище состояния (журнал/staging restore, ТЗ7 §2.6) —
    # создаётся при первой же блокировке: root-only 0700
    mkdir -p -m 700 "$(wgm_state_dir)" 2>/dev/null || die "$RC_OP" "не удалось создать $(wgm_state_dir)"
    exec {WGM_LOCK_FD}>"$lockdir/manager.lock" || die "$RC_OP" "не удалось открыть файл блокировки"
    if ! flock -x -w 30 "$WGM_LOCK_FD"; then
        die "$RC_OP" "не удалось получить блокировку (параллельная операция активна?)"
    fi
    WGM_LOCK_HELD=1
    return 0
}

# ---------------------------------------------------------------------------
# Атомарная запись и резервные копии внутри транзакций
# ---------------------------------------------------------------------------
atomic_install() {
    # atomic_install <tmp> <dst> <mode> — атомарный перенос (тот же каталог => rename)
    local tmp="$1" dst="$2" mode="$3"
    [[ -f "$tmp" ]] || { msg "atomic_install: нет временного файла $tmp"; return 1; }
    mkdir -p "$(dirname "$dst")" || return 1
    chmod "$mode" "$tmp" || return 1
    mv -f "$tmp" "$dst" || return 1
    return 0
}

staged_file() {
    # staged_file <имя> — путь к поименованному файлу в текущей staging-папке
    printf '%s/%s' "${WGM_STAGE_DIR:?}" "$1"
}

# ---------------------------------------------------------------------------
# Взаимодействие с пользователем
# ---------------------------------------------------------------------------
confirm() {
    # confirm <вопрос>; в тестах env WGM_CONFIRM=yes|no
    if [[ -n "${WGM_CONFIRM:-}" ]]; then
        [[ "$WGM_CONFIRM" == "yes" ]] && return 0
        return 1
    fi
    local reply
    read -r -p "$1 [yes/No]: " reply </dev/tty || return 1
    [[ "$reply" == "yes" || "$reply" == "y" || "$reply" == "да" ]]
}

read_password() {
    # read_password <имя_переменной> — пароль с tty без эха; поддержка --passfile (0600)
    local __var="$1" __pw
    if [[ -n "${WGM_PASSFILE:-}" ]]; then
        [[ -r "$WGM_PASSFILE" ]] || die "$RC_USAGE" "файл пароля недоступен: $WGM_PASSFILE"
        IFS= read -r __pw <"$WGM_PASSFILE" || die "$RC_OP" "не удалось прочитать файл пароля"
        printf -v "$__var" '%s' "$__pw"
        return 0
    fi
    read -r -s -p "Пароль резервной копии: " __pw </dev/tty || die "$RC_OP" "не удалось прочитать пароль"
    printf '\n' >&2
    printf -v "$__var" '%s' "$__pw"
}

# ---------------------------------------------------------------------------
# Временные каталоги и очистка
# ---------------------------------------------------------------------------
wgm_new_stage_dir() {
    local d
    d="$(wgm_run_dir)/stage.$$.$RANDOM"
    mkdir -p "$d" || die "$RC_OP" "не удалось создать $d"
    chmod 700 "$d" || die "$RC_OP" "не удалось установить права на $d"
    printf '%s' "$d"
}

wgm_new_restore_stage() {
    # каталог восстановления (ТЗ7 §2.6 — ПРЕДПОЧТИТЕЛЬНЫЙ вариант): ПОСТОЯННОЕ
    # хранилище /var/lib/wg-manager — root-only (0700), переживает перезагрузку
    # и потерю питания; создание — mktemp (O_CREAT|O_EXCL, без следования по
    # подменённым именам), права 700. Рядом с архивом ничего не создаётся
    # (замечание №3 ТЗ3). Содержимое — копии серверных конфигов/реестров
    # (секреты серверного уровня, защита как у живых файлов: 0600/0700);
    # клиентские приватные ключи в restore-staging НЕ попадают.
    local d
    d="$(mktemp -d "$(wgm_state_dir)/restore.XXXXXXXX")" \
        || die "$RC_OP" "не удалось создать временный каталог восстановления"
    chmod 700 "$d" 2>/dev/null || true
    printf '%s' "$d"
}

wgm_sweep_run() {
    # удаляем осиротевшие staging-каталоги старше 60 минут;
    # НЕ трогаем каталог, на который ссылается активный журнал транзакции.
    # ТЗ7 §2.6: чистятся ОБА хранилища staging: tmpfs /run/wg-manager
    # (клиентские транзакции) и постоянное /var/lib/wg-manager (restore).
    local run journal keep_stage d
    run="$(wgm_run_dir)"
    journal="$(wgm_state_dir)/journal.active"
    keep_stage=""
    if [[ -f "$journal" ]]; then
        keep_stage="$(sed -n 's/^stage=//p' "$journal" 2>/dev/null || true)"
    fi
    for d in "$run" "$(wgm_state_dir)"; do
        [[ -d "$d" ]] || continue
        if [[ -n "$keep_stage" ]]; then
            find "$d" -maxdepth 1 \( -name 'stage.*' -o -name 'restore.*' -o -name 'issue.*' \) -type d \
                -mmin +60 ! -path "$keep_stage" -exec rm -rf {} + 2>/dev/null
        else
            find "$d" -maxdepth 1 \( -name 'stage.*' -o -name 'restore.*' -o -name 'issue.*' \) -type d \
                -mmin +60 -exec rm -rf {} + 2>/dev/null
        fi
    done
    return 0
}

wgm_wipe_secrets() {
    # wgm_wipe_secrets <файл...> — удаление временных файлов с секретами (tmpfs)
    local f
    for f in "$@"; do
        [[ -n "$f" && -f "$f" ]] && rm -f -- "$f"
    done
    return 0
}

timestamp_now() { date '+%Y-%m-%dT%H:%M:%S'; }
