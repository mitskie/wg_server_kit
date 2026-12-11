#!/usr/bin/env bash
# diagnostics.sh — диагностика состояния (строга read-only, без секретов)
# Статусы: OK / WARN / ERROR / NOT INST
# shellcheck shell=bash

DIAG_OK=0; DIAG_WARN=0; DIAG_ERR=0

diag() {
    # diag <OK|WARN|ERROR|NOTINST> <сообщение>
    local lvl="$1"; shift
    case "$lvl" in
        OK)      printf '[ OK ]    %s\n' "$*"; DIAG_OK=$(( DIAG_OK + 1 )) ;;
        WARN)    printf '[ WARNING] %s\n' "$*"; DIAG_WARN=$(( DIAG_WARN + 1 )) ;;
        ERROR)   printf '[ ERROR ] %s\n' "$*"; DIAG_ERR=$(( DIAG_ERR + 1 )) ;;
        NOTINST) printf '[NOT INST] %s\n' "$*"; DIAG_WARN=$(( DIAG_WARN + 1 )) ;;
        INFO)    printf '[ info ]  %s\n' "$*" ;;
    esac
    return 0
}

diag_sys_info() {
    local os_version os_name kver virt
    if [[ -r "$(wgm /etc/os-release)" ]]; then
        os_name="$(sed -n 's/^PRETTY_NAME=//p' "$(wgm /etc/os-release)" | tr -d '"')"
        os_version="$(sed -n 's/^VERSION_ID=//p' "$(wgm /etc/os-release)" | tr -d '"')"
    else
        os_name="неизвестная ОС"; os_version="?"
    fi
    diag INFO "ОС: $os_name (ядро $(uname -r)), менеджер wg-manager v$WG_MANAGER_VERSION"
    local os_id
    os_id="$(sed -n 's/^ID=//p' "$(wgm /etc/os-release)" | tr -d '"')"
    if [[ "$os_id" == "ubuntu" && ( "$os_version" == "24.04" || "$os_version" == "26.04" ) ]]; then
        diag OK "поддерживаемая ОС: Ubuntu $os_version LTS"
    else
        diag WARN "ОС вне заявленной матрицы: ID=${os_id:-?}, VERSION_ID=$os_version (поддерживаются Ubuntu 24.04/26.04 LTS)"
    fi
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        virt="$(systemd-detect-virt 2>/dev/null || echo none)"
        diag INFO "виртуализация: ${virt:-none}"
    fi
    # заголовки ядра (важно для DKMS AWG)
    local kver
    kver="$(uname -r)"
    if [[ -d "$(wgm /lib/modules/$kver)/build" || -d "/lib/modules/$kver/build" ]]; then
        diag OK "заголовки ядра $kver присутствуют"
    else
        diag NOTINST "заголовки ядра $kver отсутствуют (linux-headers-$kver) — DKMS AWG невозможен"
    fi
}

diag_network() {
    local fwd
    fwd="$(cat "$(wgm /proc/sys/net/ipv4/ip_forward)" 2>/dev/null || echo '?')"
    if [[ "$fwd" == "1" ]]; then
        diag OK "IPv4 forwarding включён (net.ipv4.ip_forward=1)"
    else
        diag ERROR "IPv4 forwarding не включён ($fwd) — NAT для клиентов работать не будет"
    fi
    local wan
    wan="$(fw_wan_iface 2>/dev/null || true)"
    if [[ -n "$wan" ]]; then
        diag OK "внешний интерфейс (WAN): $wan"
    else
        diag WARN "внешний интерфейс не определён (нет маршрута по умолчанию?)"
    fi
    # Конфликты подсетей с адресами хоста. Штатный адрес сервера на
    # соответствующем VPN-интерфейсе не является конфликтом: он обязан
    # находиться внутри своей VPN-подсети. При этом адреса на любых других
    # интерфейсах (и дополнительные/неожиданные адреса на wg0/awg0)
    # по-прежнему считаются потенциальным пересечением.
    local net iface ip nets
    nets="$WG_SUBNET $AWG_SUBNET"
    while read -r iface ip; do
        [[ -z "$iface" || -z "$ip" ]] && continue
        for net in $nets; do
            if ip_in_subnet "${ip%/*}" "$net" 2>/dev/null; then
                case "$net:$iface:${ip%/*}" in
                    "$WG_SUBNET:$WG_IFACE:$WG_SERVER_IP"|"$AWG_SUBNET:$AWG_IFACE:$AWG_SERVER_IP")
                        continue
                        ;;
                esac
                diag WARN "адрес $ip на интерфейсе $iface пересекается с VPN-подсетью $net"
            fi
        done
    done < <(ip -4 -o addr show 2>/dev/null | awk '{gsub(/@.*/, "", $2); print $2, $4}')
}

diag_udp_port() {
    # diag_udp_port <proto> <port> <назначение>
    # Для WireGuard-подобного kernel socket ss может не дать надёжного
    # подтверждения. Источник истины — listen-port самого интерфейса.
    local proto="$1" port="$2" what="$3" iface tool actual
    iface="$(proto_iface "$proto")"
    tool="$(proto_tool "$proto")"
    actual="$("$tool" show "$iface" listen-port 2>/dev/null || true)"
    if [[ "$actual" == "$port" ]]; then
        diag OK "UDP $port ($what): интерфейс сообщает listening port $actual"
    elif [[ -z "$actual" || "$actual" == "0" ]]; then
        diag WARN "UDP $port ($what) не настроен в runtime-интерфейсе $iface"
    else
        diag ERROR "UDP-порт $what не совпадает: конфиг=$port, runtime=$actual"
    fi
}

diag_proto() {
    # diag_proto <wg|awg>
    local p="$1" iface tool conf reg
    iface="$(proto_iface "$p")"
    tool="$(proto_tool "$p")"
    conf="$(proto_conf_path "$p")"
    reg="$(proto_registry_file "$p")"
    if ! command -v "$tool" >/dev/null 2>&1; then
        diag NOTINST "утилита $tool не установлена ($p)"
        return 0
    fi
    diag OK "утилита $tool установлена: $("$tool" --version 2>/dev/null | head -n1 || echo '?')"
    if [[ "$p" == "awg" ]]; then
        local awg_generation
        awg_generation="$(awg_params_get generation 2>/dev/null || :)"
        awg_generation="${awg_generation:-1.0}"
        diag INFO "профиль AmneziaWG: $awg_generation"
        if [[ -f "$(wgm_awg_params)" ]]; then
            if awg_params_valid_stored; then
                diag OK "параметры маскировки AWG в допустимых диапазонах"
            else
                diag ERROR "файл параметров AWG вне допустимых диапазонов или повреждён"
            fi
        else
            diag NOTINST "файл параметров AWG отсутствует (install-awg)"
        fi
    fi
    if [[ -f "$conf" ]]; then
        local perms
        perms="$(stat -c %a "$conf")"
        if [[ "$perms" == "600" ]]; then
            diag OK "конфиг $conf существует, права 600"
        else
            diag WARN "конфиг $conf имеет права $perms (рекомендуется 600)"
        fi
        if [[ -f "$(wgm_sysctl_file)" || "$p" == "wg" ]]; then :; fi
        if [[ ! -f "$(wgm_sysctl_file)" ]]; then
            diag WARN "sysctl drop-in $(wgm_sysctl_file) отсутствует"
        fi
        if ! proto_conf_check "$p" "$conf"; then
            diag ERROR "конфиг $conf не прошёл структурную проверку"
        else
            diag OK "конфиг $conf структурно корректен"
        fi
    else
        if [[ "$p" == "wg" ]]; then
            diag ERROR "конфиг wg0.conf отсутствует — WireGuard не установлен"
        else
            diag NOTINST "конфиг awg0.conf отсутствует — AmneziaWG не установлен"
        fi
        return 0
    fi
    if [[ -f "$reg" ]]; then
        local rperms
        rperms="$(stat -c %a "$reg")"
        [[ "$rperms" == "600" ]] || diag WARN "реестр $reg имеет права $rperms (рекомендуется 600)"
        if grep -qE 'Private[Kk]ey[[:space:]]*=' "$reg" 2>/dev/null; then
            diag ERROR "в реестре $p обнаружена приватная информация (PrivateKey) — недопустимо"
        else
            diag OK "реестр $p не содержит приватных ключей"
        fi
        local nentries
        nentries="$(awk -F'\t' '$4=="enabled" || $4=="disabled" {n++} END{print n+0}' "$reg")"
        diag INFO "реестр $p: записей — $nentries"
        if reg_conf_consistency "$reg" "$conf"; then
            diag OK "реестр и конфиг $p согласованы"
        else
            diag ERROR "реестр и конфиг $p НЕ согласованы — выполните wg-manager rebuild $p"
        fi
    else
        if [[ "$p" == "wg" ]]; then
            diag WARN "реестр $p отсутствует (конфиг есть) — при добавлении клиентов будет создан"
        else
            diag NOTINST "реестр $p отсутствует"
        fi
    fi
    # runtime
    if iface_exists "$iface"; then
        local peers_out
        peers_out="$("$tool" show "$iface" 2>/dev/null | awk '/^peer:/{n++} END{print n+0}')"
        diag OK "интерфейс $iface поднят; peer'ов в runtime: $peers_out"
        if command -v ss >/dev/null 2>&1; then
            diag_udp_port "$p" "$(proto_port "$p")" "$p"
        fi
    else
        if [[ "$p" == "wg" ]]; then
            diag WARN "интерфейс $iface не поднят: systemctl start wg-quick@$iface"
        else
            diag WARN "интерфейс $iface не поднят (AWG не запущен или не установлен)"
        fi
    fi
    # systemd (ТЗ5 §10: ПОЛНОЕ состояние юнита — enabled/masked/static/
    # runtime-варианты различаются, не сводить к enabled/disabled; read-only).
    # ТЗ7 §2.2: правильные службы — wg-quick@wg0 (WG) и awg-quick@awg0 (AWG)
    local unit
    unit="$(proto_unit_name "$p" 2>/dev/null || true)"
    [[ -n "$unit" ]] || unit="$(proto_quick "$p")@$(printf '%s' "$iface")"
    if command -v systemctl >/dev/null 2>&1; then
        local ustate uactive
        # || true: is-enabled возвращает rc!=0 для disabled/static/not-found —
        # присвоение не должно завершать менеджер (set -Eeuo pipefail)
        ustate="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            uactive="active"
        else
            uactive="не active"
        fi
        case "$ustate" in
            enabled)
                diag OK "юнит $unit: enabled (запуск после reboot); systemd: $uactive"
                ;;
            enabled-runtime)
                diag WARN "юнит $unit: enabled-runtime — включение только до reboot; systemd: $uactive"
                ;;
            disabled|disabled-runtime)
                diag WARN "юнит $unit: $ustate — НЕ включён (после reboot запуск не выполнится); systemd: $uactive"
                ;;
            masked|masked-runtime)
                diag WARN "юнит $unit: $ustate — юнит замаскирован (запуск в принципе невозможен); systemd: $uactive"
                ;;
            static|indirect|indirect-runtime|generated|generated-runtime|transient)
                diag INFO "юнит $unit: $ustate (enable/disable не требуется — юнит не предназначен для включения); systemd: $uactive"
                ;;
            linked|linked-runtime|alias|bad)
                # ТЗ6 §5.5/§10: фактическое состояние сообщается как есть;
                # для транзакционного restore такие токены НЕ поддерживаются
                # (точный возврат не гарантируется) — manager отклонит restore
                # до изменений; приведите юнит в поддерживаемое состояние вручную
                diag WARN "юнит $unit: $ustate — состояние НЕ поддерживается для транзакционного restore (будет отказ до изменений); systemd: $uactive"
                ;;
            not-found)
                diag WARN "юнит $unit не найден (not-found: пакет/юнит отсутствует) — включение после reboot не определено"
                ;;
            *)
                diag WARN "юнит $unit: нестандартное состояние '$ustate' — проверьте вручную: systemctl is-enabled $unit"
                ;;
        esac
    else
        diag WARN "systemctl не найден — состояние юнита $unit определить нельзя"
    fi
}

diag_firewall() {
    if ! command -v nft >/dev/null 2>&1; then
        diag NOTINST "утилита nft (nftables) не найдена"
        return 0
    fi
    diag OK "nftables: $(nft --version 2>/dev/null | head -n1 || echo "?")"
    if fw_table_exists; then
        diag OK "таблица inet $(fw_table) применена"
        # счётчики запретов (доказательство срабатывания) — read-only
        nft list table inet "$(fw_table)" 2>/dev/null | grep -E 'drop|masquerade' | sed 's/^/           /' || true
        local foreign
        foreign="$(fw_detect_foreign)"
        if [[ -n "$foreign" ]]; then
            diag WARN "чужие таблицы с input/forward-цепочками (могут фильтровать VPN-трафик): $(printf '%s,' "$foreign")"
        fi
    else
        diag WARN "таблица inet $(fw_table) отсутствует: wg-manager firewall apply"
    fi
    # ПЕРСИСТЕНТНОСТЬ FIREWALL (ТЗ7 §2.1, read-only): сохранённая конфигурация,
    # юнит wg-manager-firewall.service и drop-ins юнитов VPN. Всё это — условия
    # восстановления правил после reboot; диагностика сообщает факты без изменений.
    local saved
    saved="$(fw_saved_ruleset_path)"
    if [[ -s "$saved" ]]; then
        diag OK "сохранённая конфигурация firewall присутствует: $saved (восстановление после reboot)"
    else
        diag WARN "сохранённая конфигурация firewall ОТСУТСТВУЕТ ($saved): после reboot правила НЕ восстановятся — wg-manager firewall apply"
    fi
    if command -v systemctl >/dev/null 2>&1; then
        local fstate
        # || true: is-enabled вернёт rc!=0 для disabled/… — присвоение не должно
        # прерывать менеджер (set -Eeuo pipefail)
        fstate="$(systemctl is-enabled wg-manager-firewall.service 2>/dev/null || true)"
        case "$fstate" in
            enabled)
                diag OK "юнит wg-manager-firewall.service: enabled (правила применяются при загрузке)"
                ;;
            masked|masked-runtime)
                diag ERROR "юнит wg-manager-firewall.service: $fstate — восстановление firewall при загрузке НЕВОЗМОЖНО; снимите маску: systemctl unmask wg-manager-firewall.service"
                ;;
            "")
                diag WARN "юнит wg-manager-firewall.service не найден (не установлен?) — повторная установка: bash install.sh (или systemctl enable wg-manager-firewall.service)"
                ;;
            *)
                diag WARN "юнит wg-manager-firewall.service: $fstate — после reboot правила могут не восстановиться; systemctl enable wg-manager-firewall.service"
                ;;
        esac
        local dp
        dp="$(wgm "/etc/systemd/system/wg-quick@${WG_IFACE:-wg0}.service.d/50-wg-manager.conf")"
        if [[ -f "$dp" ]]; then
            if grep -q 'Requires=wg-manager-firewall.service' "$dp" 2>/dev/null; then
                diag OK "drop-in wg-quick@${WG_IFACE:-wg0} защищает запуск VPN без firewall"
            else
                diag WARN "drop-in $dp существует, но не содержит Requires=wg-manager-firewall.service — переустановите: bash install.sh"
            fi
        else
            diag WARN "drop-in для wg-quick@${WG_IFACE:-wg0} (Requires=wg-manager-firewall.service) ОТСУТСТВУЕТ — VPN может запуститься без firewall после reboot; переустановите: bash install.sh"
        fi
        if [[ -f "$(awg_conf_path)" ]]; then
            local dpawg
            dpawg="$(wgm "/etc/systemd/system/awg-quick@${AWG_IFACE:-awg0}.service.d/50-wg-manager.conf")"
            if [[ -f "$dpawg" ]]; then
                diag OK "drop-in awg-quick@${AWG_IFACE:-awg0} защищает запуск VPN без firewall"
            else
                diag WARN "drop-in для awg-quick@${AWG_IFACE:-awg0} (Requires=wg-manager-firewall.service) ОТСУТСТВУЕТ — AWG может запуститься без firewall после reboot; повторный install-awg или wg-manager install-awg"
            fi
        fi
    else
        diag WARN "systemctl не найден — состояние юнита wg-manager-firewall.service проверить нельзя"
    fi
}

diag_backup_health() {
    local logfile
    logfile="$(wgm_log_file)"
    if [[ -f "$logfile" ]] && grep -qE 'Private[Kk]ey|BEGIN.*KEY' "$logfile" 2>/dev/null; then
        diag ERROR "в журнале $logfile обнаружены секреты — недопустимо"
    fi
    if [[ -f "$(wgm_manager_env)" ]]; then
        local eperms
        eperms="$(stat -c %a "$(wgm_manager_env)")"
        [[ "$eperms" == "600" ]] || diag WARN "конфиг менеджера имеет права $eperms (рекомендуется 600)"
    fi
    if [[ -n "${ENDPOINT_HOST:-}" ]]; then
        diag OK "Endpoint для клиентских конфигов: $ENDPOINT_HOST"
    else
        diag WARN "ENDPOINT_HOST не задан — определяется автоматически при каждой выдаче"
    fi
}

diag_restore_state() {
    # ТЗ5 §10: состояние журнала restore — read-only, диагностика НЕ меняет
    # состояние служб и файлов. Сообщает: активный журнал, staging, исходные
    # runtime/состояние юнитов из журнала, соответствие текущего runtime,
    # возможность восстановления и блокировку изменяющих операций.
    local journal op stage
    journal="$(txn_journal_path)"
    [[ -f "$journal" ]] || return 0
    op="$(sed -n 's/^op=//p' "$journal")"
    if [[ "$op" != "restore" ]]; then
        diag WARN "обнаружен журнал незавершённой транзакции клиентов (op=$op): следующая операция менеджера выполнит восстановление"
        return 0
    fi
    diag WARN "обнаружен журнал ПРЕРВАННОГО restore: следующая операция менеджера выполнит откат (журнал: $journal)"
    stage="$(sed -n 's/^stage=//p' "$journal")"
    if [[ -d "$stage" ]]; then
        diag OK "staging restore доступен: $stage — автоматическое восстановление возможно"
    else
        diag ERROR "staging restore ($stage) НЕ найден — автоматический откат НЕВОЗМОЖЕН; ручное разрешение по инструкции в сообщении кода 3"
    fi
    if grep -q '^unit_state_' "$journal"; then
        diag INFO "исходное состояние systemd-юнитов (журнал): wg=$(sed -n 's/^unit_state_wg=//p' "$journal") awg=$(sed -n 's/^unit_state_awg=//p' "$journal")"
        local rt_wg rt_awg iface_wg iface_awg
        rt_wg="$(sed -n 's/^runtime_wg=//p' "$journal")"
        rt_awg="$(sed -n 's/^runtime_awg=//p' "$journal")"
        iface_wg="$(proto_iface wg)"
        iface_awg="$(proto_iface awg)"
        if [[ "$rt_wg" == "1" ]] && ! iface_exists "$iface_wg"; then
            diag WARN "wg: исходно интерфейс работал, сейчас не поднят — при откате будет поднят (или RC_STATE при неудаче)"
        fi
        if [[ "$rt_wg" != "1" ]] && iface_exists "$iface_wg"; then
            diag WARN "wg: исходно интерфейс НЕ работал, сейчас поднят — при откате будет остановлен"
        fi
        if [[ "$rt_awg" == "1" ]] && ! iface_exists "$iface_awg"; then
            diag WARN "awg: исходно интерфейс работал, сейчас не поднят — при откате будет поднят (или RC_STATE при неудаче)"
        fi
        if [[ "$rt_awg" != "1" ]] && iface_exists "$iface_awg"; then
            diag WARN "awg: исходно интерфейс НЕ работал, сейчас поднят — при откате будет остановлен"
        fi
    else
        diag ERROR "журнал СТАРОГО ФОРМАТА (v1.3.0, без unit_state_*): исходное состояние systemd-юнитов НЕ зафиксировано — сверка и ручное восстановление по systemctl is-enabled wg-quick@wg0 awg-quick@awg0"
    fi
    diag WARN "изменяющие операции менеджера ЗАБЛОКИРОВАНЫ до завершения отката/ручного разрешения (код 3); status и diagnose доступны"
    return 0
}

cmd_diagnose() {
    require_root
    wgm_load_config
    diag_restore_state
    printf '== Диагностика wg-manager (read-only) ==\n'
    diag_sys_info
    diag_network
    printf -- '-- WireGuard --\n'
    diag_proto "wg"
    printf -- '-- AmneziaWG --\n'
    diag_proto "awg"
    printf -- '-- Firewall --\n'
    diag_firewall
    printf -- '-- Прочее --\n'
    diag_backup_health
    printf '== Итог: OK=%d, WARNING=%d, ERROR=%d ==\n' "$DIAG_OK" "$DIAG_WARN" "$DIAG_ERR"
    if (( DIAG_ERR > 0 )); then
        msg "обнаружены ошибки — исправьте их до эксплуатации; подробности выше"
        return 1
    fi
    return 0
}
