#!/usr/bin/env bash
# clients.sh — реестр клиентов, транзакционный движок и операции с peer'ами
#
# ТРАНЗАКЦИОННОСТЬ (замечание аудита §3.5 ТЗ2):
# Три состояния — постоянный конфиг, реестр, runtime интерфейса — согласованы
# за счёт следующего порядка:
#   1. блокировка (flock);
#   2. staging-каталог в tmpfs с резервными копиями изменяемых файлов;
#   3. журнал активной транзакции (journal.active);
#   4. генерация НОВЫХ версий реестра и конфига (конфиг всегда
#      перерисовывается из реестра целиком);
#   5. валидация новых файлов (структура + согласованность реестр<->конфиг);
#   6. применение runtime (wg set peer remove + wg syncconf) из НОВОГО файла
#      с проверкой результата;
#   7. атомарная установка постоянных файлов (rename);
#   8. контроль пост-состояния;
#   9. снятие журнала, выдача клиентского конфига;
#  10. при ошибке на любом шаге — откат к резервным копиям (файлы + runtime
#      через setconf) с ПОСЛЕДУЮЩЕЙ ПРОВЕРКОЙ отката; неуспех отката —
#      код выхода RC_STATE (состояние неизвестно) и диагностика.
# Прерванные транзакции (SIGKILL/обрыв SSH) восстанавливаются при следующем
# запуске по журналу (см. txn_recover).
# shellcheck shell=bash

# ---------------------------------------------------------------------------
# Диспетчер по протоколу
# ---------------------------------------------------------------------------
proto_registry_file() { reg_file "$1"; }

proto_iface() {
    case "$1" in
        wg)  printf '%s' "${WG_IFACE:-wg0}" ;;
        awg) printf '%s' "${AWG_IFACE:-awg0}" ;;
        *)   return 1 ;;
    esac
}

proto_conf_path() {
    case "$1" in
        wg)  wgm_wg_conf ;;
        awg) wgm_awg_conf ;;
        *)   return 1 ;;
    esac
}

proto_tool() {
    case "$1" in
        wg)  printf '%s' "wg" ;;
        awg) printf '%s' "awg" ;;
        *)   return 1 ;;
    esac
}

proto_quick() {
    case "$1" in
        wg)  printf '%s' "wg-quick" ;;
        awg) printf '%s' "awg-quick" ;;
        *)   return 1 ;;
    esac
}

proto_subnet() {
    case "$1" in
        wg)  printf '%s' "${WG_SUBNET:?}" ;;
        awg) printf '%s' "${AWG_SUBNET:?}" ;;
    esac
}

proto_server_ip() {
    case "$1" in
        wg)  printf '%s' "${WG_SERVER_IP:?}" ;;
        awg) printf '%s' "${AWG_SERVER_IP:?}" ;;
    esac
}

proto_port() {
    case "$1" in
        wg)  printf '%s' "${WG_PORT:?}" ;;
        awg) printf '%s' "${AWG_PORT:?}" ;;
    esac
}

proto_ready() {
    case "$1" in
        wg)
            command -v wg >/dev/null 2>&1 || { msg "утилита wg не установлена"; return 1; }
            [[ -f "$(wgm_wg_conf)" ]] || { msg "конфиг wg0 отсутствует — выполните установку"; return 1; }
            return 0
            ;;
        awg)
            awg_check_ready
            ;;
    esac
}

proto_render_client_conf() {
    # proto_render_client_conf <proto> <priv_file> <ip> <dns> <allowed> <keepalive>
    case "$1" in
        wg)  wg_render_client_conf "$2" "$3" "$4" "$5" "$6" ;;
        awg) awg_render_client_conf "$2" "$3" "$4" "$5" "$6" ;;
    esac
}

proto_conf_check() {
    # proto_conf_check <proto> <file>
    case "$1" in
        wg)  wg_conf_structure_check "$2" ;;
        awg) awg_conf_structure_check "$2" ;;
    esac
}

proto_endpoint_host() {
    # хост для Endpoint клиентского конфига
    if [[ -n "${ENDPOINT_HOST:-}" ]]; then
        printf '%s' "$ENDPOINT_HOST"
        return 0
    fi
    local wan_ip
    wan_ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}')" || true
    [[ -n "$wan_ip" ]] || die "$RC_OP" "не удалось определить внешний IP; задайте ENDPOINT_HOST в wg-manager.env"
    printf '%s' "$wan_ip"
}

# ---------------------------------------------------------------------------
# Реестр клиентов (TSV: name ip pubkey status allowed dns keepalive created updated)
# ---------------------------------------------------------------------------
REG_NAMES=(); REG_IPS=(); REG_PUBKEYS=(); REG_STATUS=()
REG_ALLOWED=(); REG_DNS=(); REG_KEEP=(); REG_CREATED=(); REG_UPDATED=()
REG_COUNT=0

reg_load() {
    # reg_load <proto>
    local proto="$1" f line
    REG_NAMES=(); REG_IPS=(); REG_PUBKEYS=(); REG_STATUS=()
    REG_ALLOWED=(); REG_DNS=(); REG_KEEP=(); REG_CREATED=(); REG_UPDATED=()
    REG_COUNT=0
    f="$(proto_registry_file "$proto")"
    [[ -f "$f" ]] || return 0
    # разбор через awk: пустые поля (dns/keepalive) сохраняются;
    # bash read -a схлопывает подряд идущие таб-разделители
    local raw
    while IFS= read -r raw; do
        [[ -z "$raw" ]] && continue
        [[ "$raw" =~ ^# ]] && continue
        local -a fields=()
        IFS=$'\x01' read -r -a fields <<<"$(awk -F'\t' '{o="";for(i=1;i<=NF;i++)o=o (i>1?"\001":"") $i; printf "%s", o}' <<<"$raw")"
        (( ${#fields[@]} == 9 )) || die "$RC_STATE" "реестр $f повреждён (строка с ${#fields[@]} полями): $raw"
        REG_NAMES+=("${fields[0]}")
        REG_IPS+=("${fields[1]}")
        REG_PUBKEYS+=("${fields[2]}")
        REG_STATUS+=("${fields[3]}")
        REG_ALLOWED+=("${fields[4]}")
        REG_DNS+=("${fields[5]}")
        REG_KEEP+=("${fields[6]}")
        REG_CREATED+=("${fields[7]}")
        REG_UPDATED+=("${fields[8]}")
        REG_COUNT=$(( REG_COUNT + 1 ))
    done <"$f"
}

reg_save_to_file() {
    # reg_save_to_file <proto> <файл> — записывает текущие массивы реестра
    local proto="$1" out="$2" i
    {
        printf '# wg-manager registry v1 (proto=%s) name\tip\tpubkey\tstatus\tallowed_ips\tdns\tkeepalive\tcreated\tupdated\n' "$proto"
        for (( i = 0; i < REG_COUNT; i++ )); do
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                "${REG_NAMES[i]}" "${REG_IPS[i]}" "${REG_PUBKEYS[i]}" "${REG_STATUS[i]}" \
                "${REG_ALLOWED[i]}" "${REG_DNS[i]}" "${REG_KEEP[i]}" \
                "${REG_CREATED[i]}" "${REG_UPDATED[i]}"
        done
    } >"$out" || return 1
    return 0
}

reg_find_by_name() {
    # reg_find_by_name <proto> <name> — индекс в массивах или 1
    local i
    for (( i = 0; i < REG_COUNT; i++ )); do
        [[ "${REG_NAMES[i]}" == "$1" ]] && { echo "$i"; return 0; }
    done
    return 1
}

reg_find_by_ip() {
    local i
    for (( i = 0; i < REG_COUNT; i++ )); do
        [[ "${REG_IPS[i]}" == "$1" ]] && { echo "$i"; return 0; }
    done
    return 1
}

reg_find_by_pub() {
    local i
    for (( i = 0; i < REG_COUNT; i++ )); do
        [[ "${REG_PUBKEYS[i]}" == "$1" ]] && { echo "$i"; return 0; }
    done
    return 1
}

reg_alloc_ip() {
    # reg_alloc_ip <proto> — свободный IP в подсети протокола
    local proto="$1" subnet first last i candidate
    subnet="$(proto_subnet "$proto")"
    read -r first last <<<"$(subnet_host_range "$subnet")"
    for (( i = first; i <= last; i++ )); do
        candidate="$(int_to_ip "$i")"
        [[ "$candidate" == "$(proto_server_ip "$proto")" ]] && continue
        if reg_find_by_ip "$candidate" >/dev/null; then
            continue
        fi
        printf '%s' "$candidate"
        return 0
    done
    return 1
}

reg_enabled_pubkeys() {
    # печатает публичные ключи enabled-записей (для сверки с конфигом)
    local i
    for (( i = 0; i < REG_COUNT; i++ )); do
        [[ "${REG_STATUS[i]}" == "enabled" ]] && printf '%s\n' "${REG_PUBKEYS[i]}"
    done
    return 0
}

reg_conf_consistency() {
    # reg_conf_consistency <registry_file> <conf_file> — peer-сеты реестра и конфига совпадают
    local registry="$1" conf="$2"
    local a b
    a="$(awk -F'\t' '$4=="enabled" {print $3}' "$registry" | sort)"
    b="$(awk '/^PublicKey/ {print $3}' "$conf" | sort)"
    [[ -z "$a" && -z "$b" ]] && return 0
    [[ "$a" == "$b" ]] || { msg "несоответствие реестра и конфига: peer-сеты различаются"; return 1; }
    return 0
}

# ---------------------------------------------------------------------------
# Транзакционный движок
# ---------------------------------------------------------------------------
WGM_STAGE_DIR=""
WGM_TXN_ACTIVE=0
WGM_TXN_JOURNAL=""
WGM_TXN_PROTO=""

# Журнал транзакции — в ПОСТОЯННОМ хранилище /var/lib/wg-manager (ТЗ7 §2.6):
# переживает перезагрузку/потерю питания, права root-only; сам staging
# клиентских транзакций остаётся в tmpfs /run (там лежат приватные ключи
# клиентов — они не должны попадать на постоянный диск).
txn_journal_path() { wgm /var/lib/wg-manager/journal.active; }

txn_setup() {
    # txn_setup <proto> <op> <name>
    WGM_STAGE_DIR="$(wgm_new_stage_dir)"
    WGM_TXN_ACTIVE=1
    WGM_TXN_JOURNAL="$(txn_journal_path)"
    WGM_TXN_PROTO="$1"
    local proto="$1" op="$2" name="$3"
    # резервные копии изменяемых файлов ДО каких-либо изменений
    local reg conf
    reg="$(proto_registry_file "$proto")"
    conf="$(proto_conf_path "$proto")"
    if [[ -f "$reg" ]]; then
        cp -p "$reg" "$(staged_file registry.bak)" || die "$RC_OP" "не удалось создать резервную копию реестра"
    else
        : >"$(staged_file registry.bak.absent)" || die "$RC_OP" "не удалось создать маркер отсутствия реестра"
    fi
    if [[ -f "$conf" ]]; then
        cp -p "$conf" "$(staged_file conf.bak)" || die "$RC_OP" "не удалось создать резервную копию конфига"
    else
        : >"$(staged_file conf.bak.absent)" || die "$RC_OP" "не удалось создать маркер отсутствия конфига"
    fi
    # журнал активной транзакции (без секретов)
    printf 'stage=%s\nproto=%s\nop=%s\nname=%s\n' "$WGM_STAGE_DIR" "$proto" "$op" "$name" >"$WGM_TXN_JOURNAL"
    trap 'txn_on_signal' INT TERM HUP
    return 0
}

txn_on_signal() {
    msg "получен сигнал — выполняется откат транзакции"
    txn_rollback "signal" || true
    exit 130
}

txn_clear_journal() {
    [[ -n "$WGM_TXN_JOURNAL" && -f "$WGM_TXN_JOURNAL" ]] && rm -f -- "$WGM_TXN_JOURNAL"
    return 0
}

txn_finish_ok() {
    # успешное завершение: журнал снят, staging удалён, ловушки сброшены
    txn_clear_journal
    [[ -n "$WGM_STAGE_DIR" && -d "$WGM_STAGE_DIR" ]] && rm -rf -- "$WGM_STAGE_DIR"
    WGM_STAGE_DIR=""
    WGM_TXN_ACTIVE=0
    trap - INT TERM HUP
    return 0
}

txn_rollback() {
    # откат к состоянию до транзакции; проверка отката.
    # протокол берётся из глобального WGM_TXN_PROTO: после снятия журнала
    # (выдача конфига) откат по-прежнему обязан работать
    local proto="${WGM_TXN_PROTO:-}"
    [[ -z "$proto" ]] && return 0
    local reg conf rc=0
    reg="$(proto_registry_file "$proto")"
    conf="$(proto_conf_path "$proto")"
    if [[ -f "$(staged_file registry.bak)" ]]; then
        atomic_install "$(staged_file registry.bak)" "$reg" 600 || rc=1
    elif [[ -f "$(staged_file registry.bak.absent)" ]]; then
        rm -f -- "$reg" || rc=1
    fi
    if [[ -f "$(staged_file conf.bak)" ]]; then
        atomic_install "$(staged_file conf.bak)" "$conf" 600 || rc=1
    elif [[ -f "$(staged_file conf.bak.absent)" ]]; then
        rm -f -- "$conf" || rc=1
    fi
    if (( rc )); then
        die "$RC_STATE" "ОТКАТ НЕ УДАЛСЯ: не удалось восстановить файлы из $WGM_STAGE_DIR. Состояние НЕИЗВЕСТНО — проверьте wg-manager diagnose"
    fi
    # восстановление runtime из откаченного конфига
    if ! txn_runtime_restore "$proto" "$conf"; then
        die "$RC_STATE" "ОТКАТ НЕ УДАЛСЯ: не удалось восстановить runtime интерфейса. Состояние НЕИЗВЕСТНО — wg-manager diagnose; wg-manager rebuild"
    fi
    # проверка отката
    if ! reg_conf_consistency "$reg" "$conf"; then
        die "$RC_STATE" "ОТКАТ ВЫПОЛНЕН, но реестр и конфиг несогласованы — wg-manager rebuild"
    fi
    txn_clear_journal
    [[ -n "$WGM_STAGE_DIR" && -d "$WGM_STAGE_DIR" ]] && rm -rf -- "$WGM_STAGE_DIR"
    WGM_STAGE_DIR=""
    WGM_TXN_ACTIVE=0
    trap - INT TERM HUP
    msg "транзакция откачена; система возвращена в состояние до операции"
    return 0
}

txn_recover() {
    # восстановление после прерванной транзакции (вызывается до операций)
    local journal stage proto op
    journal="$(txn_journal_path)"
    [[ -f "$journal" ]] || return 0
    stage="$(sed -n 's/^stage=//p' "$journal")"
    proto="$(sed -n 's/^proto=//p' "$journal")"
    op="$(sed -n 's/^op=//p' "$journal")"
    if [[ "$op" == "restore" ]]; then
        # прерванное восстановление резервной копии — свой порядок возврата
        restore_recover "${stage:-}"
        return 0
    fi
    if [[ -z "$stage" || -z "$proto" || ! -d "$stage" ]]; then
        rm -f -- "$journal"
        warn "обнаружен журнал транзакции без staging-каталога — журнал удалён"
        return 0
    fi
    WGM_STAGE_DIR="$stage"
    WGM_TXN_JOURNAL="$journal"
    WGM_TXN_PROTO="$proto"
    warn "обнаружена прерванная операция — выполняется восстановление из резервных копий"
    txn_rollback "recovery"
    WGM_TXN_PROTO=""
    return 0
}

txn_runtime_verify() {
    # txn_runtime_verify <proto> <config> — сверяет runtime с конфигом без чтения приватных ключей.
    # Проверяются ListenPort, точный набор peer public keys и AllowedIPs каждого peer.
    local proto="$1" conf="$2" iface tool expected_port actual_port
    local expected_peers actual_peers expected_allowed actual_allowed
    iface="$(proto_iface "$proto")"
    iface_exists "$iface" || return 0
    tool="$(proto_tool "$proto")"
    command -v "$tool" >/dev/null 2>&1 || return 1
    [[ -r "$conf" ]] || return 1

    expected_port="$(awk '
        /^\[Interface\][[:space:]]*$/ { in_iface=1; next }
        /^\[/ { in_iface=0 }
        in_iface && /^[[:space:]]*ListenPort[[:space:]]*=/ {
            sub(/^[^=]*=[[:space:]]*/, ""); gsub(/[[:space:]]/, ""); print; exit
        }' "$conf")"
    actual_port="$("$tool" show "$iface" listen-port 2>/dev/null)" || return 1
    if [[ -z "$expected_port" || "$actual_port" != "$expected_port" ]]; then
        msg "runtime $proto: ListenPort не совпадает с конфигом (ожидался ${expected_port:-не задан}, фактически ${actual_port:-неизвестен})"
        return 1
    fi

    expected_peers="$(awk '
        /^\[Peer\][[:space:]]*$/ { in_peer=1; next }
        /^\[/ { in_peer=0 }
        in_peer && /^[[:space:]]*PublicKey[[:space:]]*=/ {
            sub(/^[^=]*=[[:space:]]*/, ""); gsub(/[[:space:]]/, ""); print
        }' "$conf" | sort)"
    actual_peers="$("$tool" show "$iface" peers 2>/dev/null | sed '/^[[:space:]]*$/d' | sort)" || return 1
    if [[ "$actual_peers" != "$expected_peers" ]]; then
        msg "runtime $proto: набор peer public keys не совпадает с конфигом"
        return 1
    fi

    expected_allowed="$(awk '
        /^\[/ {
            if (in_peer && key != "") print key " " allowed
            in_peer=0
            if ($0 ~ /^\[Peer\][[:space:]]*$/) {
                in_peer=1; key=""; allowed=""
            }
            next
        }
        in_peer && /^[[:space:]]*PublicKey[[:space:]]*=/ {
            sub(/^[^=]*=[[:space:]]*/, ""); gsub(/[[:space:]]/, ""); key=$0
        }
        in_peer && /^[[:space:]]*AllowedIPs[[:space:]]*=/ {
            sub(/^[^=]*=[[:space:]]*/, ""); gsub(/[[:space:]]/, ""); allowed=$0
        }
        END { if (in_peer && key != "") print key " " allowed }
    ' "$conf" | sed 's/[[:space:]]//g' | sort)"
    actual_allowed="$("$tool" show "$iface" allowed-ips 2>/dev/null | sed 's/[[:space:]]//g' | sed '/^$/d' | sort)" || return 1
    if [[ "$actual_allowed" != "$expected_allowed" ]]; then
        msg "runtime $proto: AllowedIPs peer'ов не совпадают с конфигом"
        return 1
    fi
    return 0
}

proto_strip_config() {
    # proto_strip_config <wg|awg> <config-file>
    # wg-quick/awg-quick strip принимают имя интерфейса, а не произвольный
    # путь к staged-файлу. Для транзакционных временных конфигов удаляем
    # только директивы quick-уровня, сохраняя все параметры самого протокола.
    local proto="$1" conf="$2"
    [[ "$proto" == "wg" || "$proto" == "awg" ]] || return 2
    [[ -r "$conf" ]] || return 1
    awk '
        /^\[Interface\][[:space:]]*$/ { in_iface=1; print; next }
        /^\[Peer\][[:space:]]*$/ { in_iface=0; print; next }
        /^\[/ { in_iface=0; print; next }
        in_iface && /^[[:space:]]*(Address|DNS|MTU|Table|PreUp|PostUp|PreDown|PostDown|SaveConfig)[[:space:]]*=/ { next }
        { print }
    ' "$conf"
}

txn_runtime_restore() {
    # txn_runtime_restore <proto> <conf_restored> — точное восстановление runtime
    local proto="$1" conf="$2" iface tool
    iface="$(proto_iface "$proto")"
    iface_exists "$iface" || return 0
    tool="$(proto_tool "$proto")"
    command -v "$tool" >/dev/null 2>&1 || { msg "утилита $tool недоступна — runtime не восстановлен"; return 1; }
    if ! "$tool" setconf "$iface" <(proto_strip_config "$proto" "$conf") 2>>"$(staged_file runtime.err)"; then
        return 1
    fi
    txn_runtime_verify "$proto" "$conf" || {
        msg "runtime $proto не восстановлен до состояния конфигурации"
        return 1
    }
    return 0
}

txn_apply_runtime() {
    # txn_apply_runtime <proto> <conf_new> <removed_pub...> — применение нового конфига к runtime:
    #   1) точечные удаления (wg set peer ... remove) — работают даже при пустом новом конфиге;
    #   2) syncconf из нового конфига (добавление/обновление peer'ов).
    local proto="$1" conf="$2"; shift 2
    local removes=("$@") iface tool pub out
    iface="$(proto_iface "$proto")"
    iface_exists "$iface" || return 0   # интерфейс не поднят — runtime применять не нужно
    tool="$(proto_tool "$proto")"
    command -v "$tool" >/dev/null 2>&1 || die "$RC_PRE" "утилита $tool не найдена"
    for pub in "${removes[@]}"; do
        out="$("$tool" set "$iface" peer "$pub" remove 2>&1)" && continue
        if [[ "$out" == *"No such peer"* || "$out" == *"not exist"* ]]; then
            continue
        fi
        msg "ошибка удаления peer из runtime: $out"
        return 1
    done
    if ! "$tool" syncconf "$iface" <(proto_strip_config "$proto" "$conf") 2>>"$(staged_file runtime.err)"; then
        return 1
    fi
    # Не доверяем только коду возврата syncconf: подтверждаем фактический runtime.
    txn_runtime_verify "$proto" "$conf" || {
        msg "runtime $proto не совпадает с новым конфигом после syncconf"
        return 1
    }
    return 0
}

txn_commit_files() {
    # txn_commit_files <proto> <registry_new> <conf_new> — атомарная установка постоянных файлов
    local proto="$1" registry_new="$2" conf_new="$3"
    local reg conf
    reg="$(proto_registry_file "$proto")"
    conf="$(proto_conf_path "$proto")"
    mkdir -p "$(dirname "$reg")" "$(dirname "$conf")" || return 1
    chmod 700 "$(dirname "$reg")" 2>/dev/null || warn "не удалось выставить права 700 на $(dirname "$reg")"
    atomic_install "$registry_new" "$reg" 600 || return 1
    atomic_install "$conf_new" "$conf" 600 || return 1
    return 0
}

txn_verify_post() {
    # контроль пост-состояния: реестр и конфиг согласованы и структура корректна
    local proto="$1"
    local reg conf
    reg="$(proto_registry_file "$proto")"
    conf="$(proto_conf_path "$proto")"
    reg_conf_consistency "$reg" "$conf" || return 1
    proto_conf_check "$proto" "$conf" || return 1
    return 0
}

# ---------------------------------------------------------------------------
# Выдача клиентского конфига (приватный ключ только в tmpfs; stdout чист)
# ---------------------------------------------------------------------------
issue_client_conf() {
    # issue_client_conf <conf_file> <режим stdout|qr|tty>
    # Возвращает 0 при успешной выдаче; сбой выдачи (обрыв pipe/SSH) откатывается вызывающим кодом.
    local conf_file="$1" mode="${2:-stdout}" rc=0
    case "$mode" in
        stdout)
            cat "$conf_file" || rc=1
            ;;
        qr)
            require_cmd qrencode "генерация QR-кода"
            qrencode -t ansiutf8 -o - <"$conf_file" >&2 || rc=1
            msg "QR-код выведен в терминал (содержит приватный ключ — обращайтесь как с секретом)."
            ;;
        tty)
            if command -v qrencode >/dev/null 2>&1; then
                qrencode -t ansiutf8 -o - <"$conf_file" >&2 || rc=1
            fi
            msg "Конфиг сохранён во временный файл; для передачи на компьютер: wg-manager show (см. help)."
            ;;
        *)
            die "$RC_USAGE" "неизвестный режим выдачи: $mode"
            ;;
    esac
    return "$rc"
}

# ---------------------------------------------------------------------------
# Операции
# ---------------------------------------------------------------------------
op_add() {
    # op_add <proto> <name> <ip|auto> <dns> <allowed_ips> <keepalive> <режим выдачи>
    local proto="$1" name="$2" ip="$3" dns="$4" allowed="$5" keepalive="$6" emit_mode="$7"
    proto_ready "$proto" || die "$RC_PRE" "протокол '$proto' не готов к добавлению клиентов"

    # --- валидация ---
    is_valid_name "$name" || die "$RC_USAGE" "недопустимое имя клиента: '$name' (буквы/цифры/'_'/'.'/'-', до 32 симв)"
    is_valid_dns "$dns" || die "$RC_USAGE" "недопустимый DNS: '$dns' (пусто или IPv4 через запятую)"
    allowed="$(normalize_allowed_ips "$allowed")"
    is_valid_allowed_ips "$allowed" || die "$RC_USAGE" "недопустимые AllowedIPs: '$allowed'"
    [[ -z "$keepalive" ]] || is_valid_keepalive "$keepalive" || die "$RC_USAGE" "PersistentKeepalive должен быть целым 1..65535"

    wgm_lock
    wgm_sweep_run
    txn_recover
    reg_load "$proto"
    reg_find_by_name "$name" >/dev/null && die "$RC_USAGE" "клиент '$name' уже существует (протокол $proto)"
    if [[ "$ip" == "auto" ]]; then
        ip="$(reg_alloc_ip "$proto")" || die "$RC_OP" "нет свободных IP в подсети $(proto_subnet "$proto")"
    else
        is_ipv4 "$ip" || die "$RC_USAGE" "недопустимый IP: '$ip'"
        ip_in_subnet "$ip" "$(proto_subnet "$proto")" || die "$RC_USAGE" "IP $ip вне подсети $(proto_subnet "$proto")"
        [[ "$ip" != "$(proto_server_ip "$proto")" ]] || die "$RC_USAGE" "IP $ip — адрес сервера"
        reg_find_by_ip "$ip" >/dev/null && die "$RC_USAGE" "IP $ip уже занят (протокол $proto)"
    fi

    txn_setup "$proto" "add" "$name"

    # --- генерация ключей (приватный ключ только в tmpfs) ---
    local tool priv_file pub
    tool="$(proto_tool "$proto")"
    require_cmd "$tool" "инструменты протокола"
    priv_file="$(staged_file client.priv)"
    (umask 077; "$tool" genkey >"$priv_file") || { msg "ошибка генерации ключа"; txn_rollback; exit "$RC_OP"; }
    chmod 600 "$priv_file"
    pub="$(printf '%s' "$(cat "$priv_file")" | "$tool" pubkey)" || { msg "ошибка вычисления публичного ключа"; txn_rollback; exit "$RC_OP"; }
    is_valid_pubkey "$pub" || { msg "сгенерирован некорректный публичный ключ"; txn_rollback; exit "$RC_OP"; }

    # --- новые версии реестра и конфига ---
    REG_NAMES+=("$name"); REG_IPS+=("$ip"); REG_PUBKEYS+=("$pub"); REG_STATUS+=("enabled")
    REG_ALLOWED+=("$allowed"); REG_DNS+=("$dns"); REG_KEEP+=("$keepalive")
    REG_CREATED+=("$(timestamp_now)"); REG_UPDATED+=("$(timestamp_now)")
    REG_COUNT=$(( REG_COUNT + 1 ))

    local registry_new conf_new
    registry_new="$(staged_file registry.new)"
    conf_new="$(staged_file conf.new)"
    reg_save_to_file "$proto" "$registry_new" || { txn_rollback; exit "$RC_OP"; }
    case "$proto" in
        wg)  wg_render_server_conf "$registry_new" >"$conf_new" ;;
        awg) awg_render_server_conf "$registry_new" >"$conf_new" ;;
    esac
    [[ -s "$conf_new" ]] || { msg "не удалось сгенерировать новый конфиг"; txn_rollback; exit "$RC_OP"; }

    # --- валидация новых файлов ---
    proto_conf_check "$proto" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    reg_conf_consistency "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }

    # --- runtime из нового файла (старые постоянные файлы ещё не тронуты) ---
    if ! txn_apply_runtime "$proto" "$conf_new"; then
        msg "не удалось применить новую конфигурацию к runtime; выполняется откат runtime к прежнему конфигу"
        local conf
        conf="$(proto_conf_path "$proto")"
        txn_runtime_restore "$proto" "$conf" || die "$RC_STATE" "runtime не восстановлен — состояние неизвестно"
        txn_rollback
        die "$RC_OP" "ошибка применения конфигурации; система возвращена в исходное состояние"
    fi

    # --- клиентский конфиг во временном файле (tmpfs) ---
    local client_conf
    client_conf="$(staged_file client.conf)"
    proto_render_client_conf "$proto" "$priv_file" "$ip" "$dns" "$allowed" "$keepalive" >"$client_conf" || {
        txn_rollback; exit "$RC_OP"; }
    chmod 600 "$client_conf"

    # --- атомарная установка постоянных файлов ---
    txn_commit_files "$proto" "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }

    # --- контроль пост-состояния ---
    txn_verify_post "$proto" || {
        msg "пост-состояние несогласовано — откат"
        txn_rollback
        die "$RC_STATE" "пост-проверка не пройдена; состояние откачено"
    }
    txn_clear_journal

    # --- выдача клиентского конфига; сбой выдачи => откат peer ---
    if ! issue_client_conf "$client_conf" "$emit_mode"; then
        msg "ВЫДАЧА НЕ ЗАВЕРШЕНА (обрыв SSH/pipe) — peer откачивается"
        txn_rollback
        wgm_wipe_secrets "$client_conf" "$priv_file"
        die "$RC_OP" "выдача не завершена; peer удалён. Повторите команду; конфиг предыдущей попытки недействителен"
    fi
    wgm_wipe_secrets "$client_conf" "$priv_file"
    txn_finish_ok
    log_admin "add-$proto" "ok" "name=$name ip=$ip"
    if [[ "$emit_mode" == "stdout" ]]; then
        msg "клиент '$name' ($proto) добавлен: $ip; конфиг выведен в stdout" >&2
    else
        msg "клиент '$name' ($proto) добавлен: $ip" >&2
    fi
    return 0
}

op_renew() {
    # op_renew <proto> <name> <режим выдачи> — новая пара ключей, старый ключ отзывается
    local proto="$1" name="$2" emit_mode="$3"
    proto_ready "$proto" || die "$RC_PRE" "протокол '$proto' не готов"
    is_valid_name "$name" || die "$RC_USAGE" "недопустимое имя клиента: '$name'"
    wgm_lock
    wgm_sweep_run
    txn_recover
    reg_load "$proto"
    local idx
    idx="$(reg_find_by_name "$name")" || die "$RC_USAGE" "клиент '$name' ($proto) не найден"
    local old_pub="${REG_PUBKEYS[idx]}" ip="${REG_IPS[idx]}" dns="${REG_DNS[idx]}"
    local allowed="${REG_ALLOWED[idx]}" keepalive="${REG_KEEP[idx]}"

    txn_setup "$proto" "renew" "$name"

    local tool priv_file pub
    tool="$(proto_tool "$proto")"
    require_cmd "$tool" "инструменты протокола"
    priv_file="$(staged_file client.priv)"
    (umask 077; "$tool" genkey >"$priv_file") || { msg "ошибка генерации ключа"; txn_rollback; exit "$RC_OP"; }
    chmod 600 "$priv_file"
    pub="$(printf '%s' "$(cat "$priv_file")" | "$tool" pubkey)" || { msg "ошибка вычисления публичного ключа"; txn_rollback; exit "$RC_OP"; }
    is_valid_pubkey "$pub" || { msg "сгенерирован некорректный публичный ключ"; txn_rollback; exit "$RC_OP"; }

    # замена ключа в реестре (ip/dns/allowed/keepalive сохраняются как записанные)
    REG_PUBKEYS[idx]="$pub"
    REG_UPDATED[idx]="$(timestamp_now)"

    local registry_new conf_new
    registry_new="$(staged_file registry.new)"
    conf_new="$(staged_file conf.new)"
    reg_save_to_file "$proto" "$registry_new" || { txn_rollback; exit "$RC_OP"; }
    case "$proto" in
        wg)  wg_render_server_conf "$registry_new" >"$conf_new" ;;
        awg) awg_render_server_conf "$registry_new" >"$conf_new" ;;
    esac
    [[ -s "$conf_new" ]] || { msg "не удалось сгенерировать новый конфиг"; txn_rollback; exit "$RC_OP"; }
    proto_conf_check "$proto" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    reg_conf_consistency "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }

    # старый ключ отзывается из runtime (и отсутствует в новом конфиге)
    if ! txn_apply_runtime "$proto" "$conf_new" "$old_pub"; then
        msg "не удалось применить renew к runtime; восстанавливаем прежнее состояние"
        local conf
        conf="$(proto_conf_path "$proto")"
        txn_runtime_restore "$proto" "$conf" || die "$RC_STATE" "runtime не восстановлен — состояние неизвестно"
        txn_rollback
        die "$RC_OP" "ошибка renew; система возвращена в исходное состояние (старый ключ продолжает работать)"
    fi

    local client_conf
    client_conf="$(staged_file client.conf)"
    proto_render_client_conf "$proto" "$priv_file" "$ip" "$dns" "$allowed" "$keepalive" >"$client_conf" || {
        txn_rollback; exit "$RC_OP"; }
    chmod 600 "$client_conf"

    txn_commit_files "$proto" "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    txn_verify_post "$proto" || { txn_rollback; die "$RC_STATE" "пост-проверка не пройдена; состояние откачено"; }
    # старый ключ больше не должен присутствовать в постоянном конфиге
    if grep -q "$old_pub" "$(proto_conf_path "$proto")"; then
        txn_rollback
        die "$RC_STATE" "старый ключ остался в конфиге после renew"
    fi
    txn_clear_journal

    if ! issue_client_conf "$client_conf" "$emit_mode"; then
        msg "ВЫДАЧА НОВОГО КОНФИГА НЕ ЗАВЕРШЕНА — откат (старый ключ возвращается)"
        txn_rollback
        wgm_wipe_secrets "$client_conf" "$priv_file"
        die "$RC_OP" "renew откачен: прежний ключ продолжает работать; повторите renew"
    fi
    wgm_wipe_secrets "$client_conf" "$priv_file"
    txn_finish_ok
    log_admin "renew-$proto" "ok" "name=$name ip=$ip"
    msg "клиент '$name' ($proto): ключи ротированы; старый конфиг недействителен" >&2
    return 0
}

op_set_status() {
    # op_set_status <proto> <name> <enabled|disabled>
    local proto="$1" name="$2" newstatus="$3"
    proto_ready "$proto" || die "$RC_PRE" "протокол '$proto' не готов"
    is_valid_name "$name" || die "$RC_USAGE" "недопустимое имя клиента: '$name'"
    wgm_lock
    wgm_sweep_run
    txn_recover
    reg_load "$proto"
    local idx
    idx="$(reg_find_by_name "$name")" || die "$RC_USAGE" "клиент '$name' ($proto) не найден"
    [[ "${REG_STATUS[idx]}" == "$newstatus" ]] && die "$RC_USAGE" "клиент '$name' уже в статусе $newstatus"
    local pub="${REG_PUBKEYS[idx]}"

    txn_setup "$proto" "status-$newstatus" "$name"
    REG_STATUS[idx]="$newstatus"
    REG_UPDATED[idx]="$(timestamp_now)"

    local registry_new conf_new
    registry_new="$(staged_file registry.new)"
    conf_new="$(staged_file conf.new)"
    reg_save_to_file "$proto" "$registry_new" || { txn_rollback; exit "$RC_OP"; }
    case "$proto" in
        wg)  wg_render_server_conf "$registry_new" >"$conf_new" ;;
        awg) awg_render_server_conf "$registry_new" >"$conf_new" ;;
    esac
    [[ -s "$conf_new" ]] || { msg "не удалось сгенерировать новый конфиг"; txn_rollback; exit "$RC_OP"; }
    proto_conf_check "$proto" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    reg_conf_consistency "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }

    local removes=()
    [[ "$newstatus" == "disabled" ]] && removes=("$pub")
    if ! txn_apply_runtime "$proto" "$conf_new" "${removes[@]}"; then
        local conf
        conf="$(proto_conf_path "$proto")"
        txn_runtime_restore "$proto" "$conf" || die "$RC_STATE" "runtime не восстановлен — состояние неизвестно"
        txn_rollback
        die "$RC_OP" "ошибка применения $newstatus; система возвращена в исходное состояние"
    fi
    txn_commit_files "$proto" "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    txn_verify_post "$proto" || { txn_rollback; die "$RC_STATE" "пост-проверка не пройдена; состояние откачено"; }
    txn_finish_ok
    log_admin "status-$proto" "$newstatus" "name=$name"
    msg "клиент '$name' ($proto): статус изменён на $newstatus" >&2
    return 0
}

op_remove() {
    # op_remove <proto> <name>
    local proto="$1" name="$2"
    proto_ready "$proto" || die "$RC_PRE" "протокол '$proto' не готов"
    is_valid_name "$name" || die "$RC_USAGE" "недопустимое имя клиента: '$name'"
    wgm_lock
    wgm_sweep_run
    txn_recover
    reg_load "$proto"
    local idx
    idx="$(reg_find_by_name "$name")" || die "$RC_USAGE" "клиент '$name' ($proto) не найден"
    local pub="${REG_PUBKEYS[idx]}" ip="${REG_IPS[idx]}"

    txn_setup "$proto" "remove" "$name"
    # удаляем запись
    local -a N=() I=() P=() S=() A=() D=() K=() C=() U=()
    local i
    for (( i = 0; i < REG_COUNT; i++ )); do
        [[ $i -eq $idx ]] && continue
        N+=("${REG_NAMES[i]}"); I+=("${REG_IPS[i]}"); P+=("${REG_PUBKEYS[i]}"); S+=("${REG_STATUS[i]}")
        A+=("${REG_ALLOWED[i]}"); D+=("${REG_DNS[i]}"); K+=("${REG_KEEP[i]}")
        C+=("${REG_CREATED[i]}"); U+=("${REG_UPDATED[i]}")
    done
    REG_NAMES=("${N[@]-}"); REG_IPS=("${I[@]-}"); REG_PUBKEYS=("${P[@]-}"); REG_STATUS=("${S[@]-}")
    REG_ALLOWED=("${A[@]-}"); REG_DNS=("${D[@]-}"); REG_KEEP=("${K[@]-}")
    REG_CREATED=("${C[@]-}"); REG_UPDATED=("${U[@]-}")
    REG_COUNT=$(( REG_COUNT - 1 ))
    (( REG_COUNT < 0 )) && REG_COUNT=0

    local registry_new conf_new
    registry_new="$(staged_file registry.new)"
    conf_new="$(staged_file conf.new)"
    reg_save_to_file "$proto" "$registry_new" || { txn_rollback; exit "$RC_OP"; }
    case "$proto" in
        wg)  wg_render_server_conf "$registry_new" >"$conf_new" ;;
        awg) awg_render_server_conf "$registry_new" >"$conf_new" ;;
    esac
    [[ -s "$conf_new" ]] || { msg "не удалось сгенерировать новый конфиг"; txn_rollback; exit "$RC_OP"; }
    proto_conf_check "$proto" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    reg_conf_consistency "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }

    if ! txn_apply_runtime "$proto" "$conf_new" "$pub"; then
        local conf
        conf="$(proto_conf_path "$proto")"
        txn_runtime_restore "$proto" "$conf" || die "$RC_STATE" "runtime не восстановлен — состояние неизвестно"
        txn_rollback
        die "$RC_OP" "ошибка удаления peer из runtime; система возвращена в исходное состояние"
    fi
    txn_commit_files "$proto" "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    txn_verify_post "$proto" || { txn_rollback; die "$RC_STATE" "пост-проверка не пройдена; состояние откачено"; }
    if grep -q "$pub" "$(proto_conf_path "$proto")" 2>/dev/null; then
        txn_rollback
        die "$RC_STATE" "peer остался в конфиге после remove"
    fi
    txn_finish_ok
    log_admin "remove-$proto" "ok" "name=$name ip=$ip"
    msg "клиент '$name' ($proto) удалён полностью (реестр, конфиг, runtime)" >&2
    return 0
}

op_rebuild() {
    # op_rebuild <proto> — конфиг перерисовывается из реестра (источник истины) и применяется
    local proto="$1"
    proto_ready "$proto" || die "$RC_PRE" "протокол '$proto' не готов"
    wgm_lock
    wgm_sweep_run
    txn_recover
    reg_load "$proto"

    txn_setup "$proto" "rebuild" "-"
    local registry_new conf_new
    registry_new="$(staged_file registry.new)"
    conf_new="$(staged_file conf.new)"
    reg_save_to_file "$proto" "$registry_new" || { txn_rollback; exit "$RC_OP"; }
    case "$proto" in
        wg)  wg_render_server_conf "$registry_new" >"$conf_new" ;;
        awg) awg_render_server_conf "$registry_new" >"$conf_new" ;;
    esac
    [[ -s "$conf_new" ]] || { msg "не удалось сгенерировать конфиг"; txn_rollback; exit "$RC_OP"; }
    proto_conf_check "$proto" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    reg_conf_consistency "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    if ! txn_apply_runtime "$proto" "$conf_new"; then
        local conf
        conf="$(proto_conf_path "$proto")"
        txn_runtime_restore "$proto" "$conf" || die "$RC_STATE" "runtime не восстановлен — состояние неизвестно"
        txn_rollback
        die "$RC_OP" "rebuild не применён; система возвращена в исходное состояние"
    fi
    txn_commit_files "$proto" "$registry_new" "$conf_new" || { txn_rollback; exit "$RC_OP"; }
    txn_verify_post "$proto" || { txn_rollback; die "$RC_STATE" "пост-проверка не пройдена; состояние откачено"; }
    txn_finish_ok
    log_admin "rebuild-$proto" "ok" "peers=$REG_COUNT"
    msg "конфиг $proto перестроен из реестра ($REG_COUNT записей)" >&2
    return 0
}
