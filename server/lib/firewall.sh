#!/usr/bin/env bash
# firewall.sh — генерация, применение и откат nftables-правил менеджера
#
# АРХИТЕКТУРА (устранение замечания аудита о порядке правил):
#  1. Запрещающие правила стоят РАНЬШЕ разрешающих в каждой цепочке — первое
#     совпавшее терминальное правило завершает обработку цепочки.
#  2. Запреты не содержат условия ct state — они действуют и для уже
#     установленных соединений (нельзя обойти через существующие conntrack-состояния).
#  3. Менеджер владеет ТОЛЬКО собственной таблицей inet wgmanager; чужие таблицы
#     не создаются, не изменяются и не удаляются; flush ruleset не используется.
#  4. Цепочки имеют policy accept — таблица добавляет только запреты и NAT,
#     не влияя на чужой и служебный трафик сервера.
#  5. Применение — одна транзакция nft -f (add table + flush table + полный блок),
#     идемпотентная при повторном запуске (проверено эмпирически).
#  6. При ошибке применения восстанавливается снимок прежнего состояния таблицы.
#
# ВАЖНО (семантика nftables): accept в одной base chain не отменяет drop в другой
# base chain того же hook; accept финален только в последней цепочке приоритета.
# Поэтому при обнаружении чужих таблиц с input/forward-цепочками менеджер требует
# явного подтверждения.
# shellcheck shell=bash

fw_table() { printf '%s' "${FIREWALL_TABLE:-wgmanager}"; }

# Сохранённый ruleset — ПОСТОЯННАЯ конфигурация firewall менеджера (ТЗ7 §2.1.3):
# правила восстановляются после перезагрузки из ЭТОГО файла, а не из временных
# файлов в /run. Права 0600 (root-only); файл не содержит секретов.
fw_saved_ruleset_path() { wgm /etc/wg-manager/firewall.ruleset; }

fw_ssh_port() {
    # определение фактического SSH-порта: конфиг менеджера -> слушающие порты sshd -> sshd_config
    if [[ -n "${SSH_PORT:-}" ]]; then
        printf '%s' "$SSH_PORT"
        return 0
    fi
    local ports="" cfg
    if command -v ss >/dev/null 2>&1; then
        ports="$(ss -H -tlnp 2>/dev/null | awk '/sshd/ { n=split($4,a,":"); print a[n] }' | sort -u | grep -E '^[0-9]+$' || true)"
    fi
    if [[ -z "$ports" ]]; then
        cfg="$(wgm /etc/ssh/sshd_config)"
        if [[ -f "$cfg" ]]; then
            ports="$(grep -E '^[[:space:]]*Port[[:space:]]+[0-9]+' "$cfg" | head -n1 | grep -oE '[0-9]+' || true)"
        fi
    fi
    [[ -n "$ports" ]] || return 1
    local count
    count="$(printf '%s\n' "$ports" | wc -l)"
    if (( count > 1 )); then
        warn "sshd слушает несколько портов ($(printf '%s,' "$ports")); используется первый"
    fi
    printf '%s' "$ports" | head -n1
}

fw_wan_iface() {
    if [[ -n "${WAN_IFACE:-}" ]]; then
        printf '%s' "$WAN_IFACE"
        return 0
    fi
    ip -4 route show default 2>/dev/null | head -n1 | grep -oE 'dev [^ ]+' | cut -d' ' -f2
}

fw_generate_ruleset() {
    # fw_generate_ruleset [auto|with-awg|without-awg] — печатает файл правил nft
    local mode="${1:-auto}" include_awg=0
    local wan ssh_port
    case "$mode" in
        auto)
            if [[ -f "$(wgm_awg_conf)" && -f "$(wgm_awg_params)" ]]; then
                include_awg=1
            fi
            ;;
        with-awg)    include_awg=1 ;;
        without-awg)  include_awg=0 ;;
        *)            die "$RC_USAGE" "неизвестный режим firewall: $mode" ;;
    esac
    wan="$(fw_wan_iface)" || die "$RC_OP" "не удалось определить внешний интерфейс (WAN_IFACE в wg-manager.env)"
    [[ -n "$wan" ]] || die "$RC_OP" "не удалось определить внешний интерфейс (WAN_IFACE в wg-manager.env)"
    ssh_port="$(fw_ssh_port)" || die "$RC_OP" "SSH-порт неизвестен — применение firewall запрещено (см. docs/SECURITY.md)"

    local t
    t="$(fw_table)"

    local protected=""
    local n
    for n in ${PROTECTED_NETS:-"192.169.10.0/24 192.168.1.0/24"}; do
        protected+="${protected:+, }${n}"
    done
    protected="{$protected}"

    cat <<RULESET
add table inet ${t}
flush table inet ${t}
table inet ${t} {
    chain input_mgmt {
        type filter hook input priority filter; policy accept;
        udp dport ${WG_PORT} counter accept comment "wg-manager: WireGuard handshake"
        tcp dport ${ssh_port} counter accept comment "wg-manager: SSH"
RULESET
    if (( include_awg )); then
        printf '\t\tudp dport %s counter accept comment "wg-manager: AmneziaWG handshake"\n' "${AWG_PORT}"
    fi
    cat <<RULESET2
    }

    chain forward_vpn {
        type filter hook forward priority filter; policy accept;

        # --- ЗАПРЕТЫ (раньше разрешающих; без условия ct — действует и для установленных соединений) ---
        iifname "${WG_IFACE}" oifname "${WG_IFACE}" counter drop comment "no WG peer-to-peer"
RULESET2
    if (( include_awg )); then
        cat <<RULESET3
        iifname "${AWG_IFACE}" oifname "${AWG_IFACE}" counter drop comment "no AWG peer-to-peer"
        iifname "${WG_IFACE}" oifname "${AWG_IFACE}" counter drop comment "no WG-to-AWG routing"
        iifname "${AWG_IFACE}" oifname "${WG_IFACE}" counter drop comment "no AWG-to-WG routing"
RULESET3
    fi
    cat <<RULESET4
        iifname "${WG_IFACE}" ip daddr ${protected} counter drop comment "WG: protected LAN blocked"
RULESET4
    if (( include_awg )); then
        printf '\t\tiifname "%s" ip daddr %s counter drop comment "AWG: protected LAN blocked"\n' "${AWG_IFACE}" "$protected"
    fi
    cat <<RULESET5
        iifname "${WG_IFACE}" ip daddr ${WG_SUBNET} counter drop comment "WG: no routing into VPN subnet"
RULESET5
    if (( include_awg )); then
        cat <<RULESET6
        iifname "${AWG_IFACE}" ip daddr ${AWG_SUBNET} counter drop comment "AWG: no routing into VPN subnet"
RULESET6
    fi
    cat <<RULESET7

        # --- NAT (разрешение исходящего трафика VPN-клиентов через WAN) ---
    }

    chain postrouting_vpn {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr ${WG_SUBNET} oifname "${wan}" counter masquerade comment "wg-manager: NAT WG"
RULESET7
    if (( include_awg )); then
        printf '\t\tip saddr %s oifname "%s" counter masquerade comment "wg-manager: NAT AWG"\n' "${AWG_SUBNET}" "$wan"
    fi
    printf '    }\n}\n'
}

fw_table_exists() {
    nft list table inet "$(fw_table)" >/dev/null 2>&1
}

fw_detect_foreign() {
    # печатает чужие таблицы с base-цепочками input/forward (потенциальный конфликт)
    require_cmd nft "nftables"
    local out table family name rest
    out="$(nft list tables 2>/dev/null)" || return 0
    while read -r table; do
        [[ -z "$table" ]] && continue
        family="${table%% *}"
        name="${table##* }"
        if [[ "$name" == "$(fw_table)" && "$family" == "inet" ]]; then
            continue
        fi
        if nft list table "$family" "$name" 2>/dev/null | grep -qE 'hook (input|forward)'; then
            printf '%s\n' "$table"
        fi
    done <<<"$out"
    return 0
}

fw_apply() {
    # fw_apply <режим auto|with-awg|without-awg> [--force]
    # Применяет ruleset и СОХРАНЯЕТ его в постоянную конфигурацию менеджера
    # (/etc/wg-manager/firewall.ruleset, ТЗ7 §2.1): именно из неё правила
    # восстанавливаются после перезагрузки (wg-manager firewall boot /
    # юнит wg-manager-firewall.service). При неудаче применения сохранённый
    # файл возвращается к прежней версии — сохранённая конфигурация всегда
    # соответствует последнему ПОДТВЕРЖДЁННОМУ состоянию firewall.
    local mode="${1:-auto}" force="${2:-no}"
    require_cmd nft "nftables"
    local run ruleset snapshot=""
    run="$(wgm_run_dir)"
    mkdir -p "$run" || die "$RC_OP" "не удалось создать $run"
    ruleset="$run/ruleset.nft"

    # блокировка чужих firewall-таблиц с input/forward-цепочками
    local foreign
    foreign="$(fw_detect_foreign)"
    if [[ -n "$foreign" && "$force" != "--force" ]]; then
        msg "Обнаружены чужие nftables-таблицы с input/forward-цепочками:"
        printf '%s\n' "$foreign" >&2
        msg "Их правила могут фильтровать VPN-трафик независимо от таблицы менеджера."
        if [[ -n "${WGM_CONFIRM:-}" ]]; then
            die "$RC_OP" "подтвердите применение при наличии чужого firewall: --force (или env WGM_CONFIRM=yes)"
        fi
        confirm "Применять правила менеджера при наличии указанных таблиц?" || \
            die "$RC_OP" "применение отменено администратором; действующие правила не изменены"
    fi

    fw_generate_ruleset "$mode" >"$ruleset" || die "$RC_OP" "не удалось сгенерировать ruleset"

    # снимок текущего состояния собственной таблицы (для отката)
    local had_table=0
    if fw_table_exists; then
        had_table=1
        snapshot="$run/fw-snapshot-$$.nft"
        nft list table inet "$(fw_table)" >"$snapshot" 2>/dev/null || true
    fi

    # предпроверка и применение — две транзакции; применение атомарно само по себе.
    # Сохранённая конфигурация НЕ трогается до подтверждённого применения: при
    # любой ошибке (nft -c/nft -f/проверка) файл $saved остаётся с прежним
    # содержимым — соответствующим последнему подтверждённому состоянию firewall.
    if ! nft -c -f "$ruleset" >/dev/null 2>&1; then
        local err
        err="$(nft -c -f "$ruleset" 2>&1 | head -n3)"
        msg "nft -c отклонил ruleset: $err"
        rm -f "$ruleset" "$snapshot"
        die "$RC_OP" "правила не применены (ошибка проверки nft -c); система не изменена"
    fi
    if ! nft -f "$ruleset" >/dev/null 2>&1; then
        msg "Ошибка применения nft -f — выполняется откат к прежнему состоянию"
        if (( had_table )) && [[ -s "${snapshot:-/nonexistent}" ]]; then
            if nft -f "$snapshot" >/dev/null 2>&1; then
                rm -f "$ruleset" "$snapshot"
                fw_verify_table || die "$RC_STATE" "откат выполнен, но таблица не прошла проверку — состояние firewall неизвестно"
                die "$RC_OP" "правила не применены; прежняя таблица восстановлена (проверена)"
            fi
            die "$RC_STATE" "ОТКАТ НЕ УДАЛСЯ: восстановление снимка не удалось. Проверьте 'nft list table inet $(fw_table)' вручную"
        else
            # таблицы до применения не было — удаляем возможные остатки и завершаемся ошибкой
            if nft list table inet "$(fw_table)" >/dev/null 2>&1; then
                nft delete table inet "$(fw_table)" 2>/dev/null || \
                    die "$RC_STATE" "не удалось удалить частично созданную таблицу — проверьте firewall вручную"
            fi
            rm -f "$ruleset"
            die "$RC_OP" "правила не применены (таблица менеджера отсутствовала и не создана)"
        fi
    fi

    fw_verify_table || { rm -f "$ruleset"; die "$RC_STATE" "таблица применена, но проверка после применения не прошла — состояние firewall неизвестно"; }

    # применение ПОДТВЕРЖДЕНО — фиксируем тот же ruleset в постоянной конфигурации
    # (ТЗ7 §2.1.3): атомарная установка (временный файл в каталоге назначения +
    # rename), права 600. Содержимое = РОВНО ТО, что применено сейчас.
    local saved saved_tmp
    saved="$(fw_saved_ruleset_path)"
    mkdir -p "$(dirname "$saved")" 2>/dev/null || { rm -f "$ruleset"; die "$RC_OP" "не удалось подготовить $(dirname "$saved")"; }
    saved_tmp="$(mktemp "$(dirname "$saved")/ruleset.tmp.XXXXXXXX")" || { rm -f "$ruleset"; die "$RC_OP" "не удалось создать временный файл для $saved"; }
    if ! cp -- "$ruleset" "$saved_tmp"; then
        rm -f "$saved_tmp" "$ruleset"
        die "$RC_OP" "не удалось подготовить сохраняемую конфигурацию firewall"
    fi
    chmod 600 "$saved_tmp"
    if ! mv -f -- "$saved_tmp" "$saved"; then
        rm -f "$saved_tmp" "$ruleset"
        die "$RC_OP" "не удалось сохранить постоянную конфигурацию firewall ($saved); правила ПРИМЕНЕНЫ, но для восстановления после reboot НЕ сохранены — выполните wg-manager firewall apply повторно"
    fi
    rm -f "$ruleset" "${snapshot:-}"
    log_admin "firewall-apply" "ok" "table=$(fw_table) saved=$saved"
    msg "nftables: таблица inet $(fw_table) применена (порт WG ${WG_PORT}; SSH ${SSH_PORT}; WAN: $(fw_wan_iface))"
    msg "правила сохранены в $saved — восстановление после reboot: юнит wg-manager-firewall.service"
    return 0
}

fw_verify_table() {
    # проверка после применения: таблица существует и содержит ключевые запреты
    fw_table_exists || return 1
    local listing
    listing="$(nft list table inet "$(fw_table)" 2>/dev/null)"
    [[ -z "$listing" ]] && return 1
    grep -q 'hook forward' <<<"$listing" || return 1
    grep -q 'hook input' <<<"$listing" || return 1
    grep -q 'hook postrouting' <<<"$listing" || return 1
    grep -q 'no WG peer-to-peer' <<<"$listing" || return 1
    return 0
}

fw_boot_apply() {
    # fw_boot_apply — повторное применение firewall из СОХРАНЁННОЙ конфигурации
    # менеджера (ТЗ7 §2.1.1–2.1.7). Вызывается юнитом wg-manager-firewall.service
    # на каждой загрузке ДО запуска wg-quick@wg0/awg-quick@awg0 (порядок —
    # After=network-online.target, Before=wg-quick@*.service; юниты VPN имеют
    # Requires=wg-manager-firewall.service — при неудаче применения VPN НЕ
    # запускается с отсутствующими обязательными правилами маршрутизации/NAT/
    # изоляции).
    # Свойства: без интерактивных подтверждений (boot-контекст); идемпотентно
    # (add table + flush table + полный блок — только СОБСТВЕННАЯ таблица
    # менеджера, чужие таблицы не затрагиваются, flush ruleset НЕ используется);
    # применение — только после проверки nft -c; после применения — fw_verify_table.
    # Ошибки: сохранённая конфигурация отсутствует/повреждена/не применяется —
    # RC_OP с явным сообщением (юнит завершается ошибкой и блокирует VPN).
    require_cmd nft "nftables"
    local saved
    saved="$(fw_saved_ruleset_path)"
    if [[ ! -f "$saved" ]]; then
        die "$RC_OP" "сохранённая конфигурация firewall отсутствует ($saved) — сначала выполните wg-manager firewall apply; правила НЕ восстановлены, VPN не должен запускаться без обязательных правил (юнит wg-manager-firewall.service завершён ошибкой)"
    fi
    [[ -s "$saved" ]] || die "$RC_OP" "сохранённая конфигурация firewall пуста ($saved) — выполните wg-manager firewall apply"
    if ! nft -c -f "$saved" >/dev/null 2>&1; then
        local err
        err="$(nft -c -f "$saved" 2>&1 | head -n3)"
        die "$RC_OP" "сохранённая конфигурация firewall ($saved) не прошла проверку nft -c: $err — правила НЕ восстановлены; выполните wg-manager firewall apply вручную"
    fi
    if ! nft -f "$saved" >/dev/null 2>&1; then
        die "$RC_OP" "не удалось повторно применить сохранённую конфигурацию firewall ($saved) — правила НЕ восстановлены; проверьте nft list ruleset вручную"
    fi
    fw_verify_table || die "$RC_STATE" "firewall восстановлен из $saved, но проверка таблицы не прошла — состояние неизвестно; проверьте nft list table inet $(fw_table)"
    log_admin "firewall-boot" "ok" "table=$(fw_table)"
    msg "nftables: правила восстановлены из $saved (таблица inet $(fw_table))"
    return 0
}

fw_remove() {
    require_cmd nft "nftables"
    # удаляем и сохранённую конфигурацию: после снятия правил менеджера их
    # восстановление после reboot не должно происходить (ТЗ7 §2.1.5/2.1.7)
    local saved
    saved="$(fw_saved_ruleset_path)"
    if [[ -f "$saved" ]] && ! rm -f -- "$saved"; then
        die "$RC_OP" "не удалось удалить сохранённую конфигурацию firewall ($saved) — удалите вручную"
    fi
    if fw_table_exists; then
        nft delete table inet "$(fw_table)" || die "$RC_OP" "не удалось удалить таблицу inet $(fw_table)"
        msg "nftables: таблица inet $(fw_table) удалена; сохранённая конфигурация $saved удалена (чужие таблицы не затронуты)"
        log_admin "firewall-remove" "ok" "table=$(fw_table)"
    else
        if [[ -e "$saved" ]]; then
            msg "nftables: таблица inet $(fw_table) не существует; сохранённая конфигурация удалена"
        else
            msg "nftables: таблица inet $(fw_table) не существует — нечего удалять (сохранённая конфигурация также отсутствует)"
        fi
    fi
    return 0
}

fw_status() {
    # статус firewall (read-only)
    local have_nft=0
    command -v nft >/dev/null 2>&1 && have_nft=1
    if (( have_nft )); then
        if fw_table_exists; then
            msg "firewall: таблица inet $(fw_table) присутствует"
            nft list table inet "$(fw_table)" 2>/dev/null | sed 's/^/  /' >&2
        else
            msg "firewall: таблица inet $(fw_table) ОТСУТСТВУЕТ (wg-manager firewall apply)"
        fi
        # сохранённая конфигурация (восстановление после reboot — ТЗ7 §2.1)
        local saved
        saved="$(fw_saved_ruleset_path)"
        if [[ -s "$saved" ]]; then
            msg "firewall: сохранённая конфигурация присутствует: $saved (восстановление после reboot: wg-manager-firewall.service)"
        else
            msg "firewall: сохранённая конфигурация ОТСУТСТВУЕТ ($saved) — после reboot правила НЕ восстановятся; выполните wg-manager firewall apply"
        fi
        local foreign
        foreign="$(fw_detect_foreign)"
        if [[ -n "$foreign" ]]; then
            warn "обнаружены чужие таблицы с input/forward-цепочками (могут влиять на VPN-трафик):"
            printf '%s\n' "$foreign" | sed 's/^/  /' >&2
        else
            msg "чужие таблицы с input/forward-цепочками не обнаружены"
        fi
    else
        msg "firewall: утилита nft не найдена"
    fi
    return 0
}
