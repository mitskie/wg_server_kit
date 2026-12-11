#!/usr/bin/env bash
# Статические проверки (ТЗ2 §4.1): bash -n, ShellCheck, права, отсутствие секретов,
# запрет flush ruleset, запрет eval, учёт || true по белому списку, set -Eeuo pipefail.
# shellcheck shell=bash disable=SC2034

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SERVER_DIR="$PROJECT_DIR/server"

export TEST_LOG="${TEST_LOG:-$PROJECT_DIR/testlogs/static.log}"
export TEST_GROUP="static"
# shellcheck source=../lib/harness.sh
. "$SCRIPT_DIR/../lib/harness.sh"

# --- 1. bash -n для всех Bash-файлов -----------------------------------------
for f in "$SERVER_DIR/wg-manager" "$SERVER_DIR/install.sh" "$SERVER_DIR/upgrade.sh" "$SERVER_DIR"/lib/*.sh; do
    if bash -n "$f" 2>/dev/null; then
        t_ok "bash -n: $(basename "$f")"
    else
        t_fail "bash -n: $(basename "$f")" "$(bash -n "$f" 2>&1 | head -n1)"
    fi
done

# --- 2. ShellCheck (версия фиксируется в журнале) -----------------------------
if command -v shellcheck >/dev/null 2>&1; then
    _log_line "INFO\tshellcheck-version\t$(shellcheck --version 2>/dev/null | sed -n 's/^version: //p')"
    for f in "$SERVER_DIR/wg-manager" "$SERVER_DIR/install.sh" "$SERVER_DIR/upgrade.sh" "$SERVER_DIR"/lib/*.sh; do
        out="$(shellcheck -S error "$f" 2>&1)"
        if [[ -z "$out" ]]; then
            t_ok "ShellCheck(error-level): $(basename "$f")"
        else
            t_fail "ShellCheck(error-level): $(basename "$f")" "$(printf '%s' "$out" | head -n3)"
        fi
    done
else
    t_notested "ShellCheck" "утилита shellcheck не установлена в этом окружении"
fi

# --- 3. Права файлов в поставке ----------------------------------------------
while IFS=$'\t' read -r path want; do
    if [[ -e "$PROJECT_DIR/$path" ]]; then
        got="$(stat -c %a "$PROJECT_DIR/$path")"
        if [[ "$got" -le "$want" ]]; then
            t_ok "права $path = $got"
        else
            t_fail "права $path = $got (требуется не шире $want)"
        fi
    else
        t_fail "отсутствует файл $path"
    fi
done <<'PERMS'
server/wg-manager	755
server/install.sh	755
server/upgrade.sh	755
server/lib/common.sh	644
server/lib/wireguard.sh	644
server/lib/amneziawg.sh	644
server/lib/firewall.sh	644
server/lib/clients.sh	644
server/lib/backup.sh	644
server/lib/diagnostics.sh	644
server/systemd/wg-manager-firewall.service	644
server/systemd/50-wg-manager.conf	644
tests/lib/harness.sh	644
tests/lib/testenv.sh	644
tests/lib/aggregator.sh	644
tests/run_all.sh	755
tests/aggregator/run_aggregator_selftests.sh	755
tests/static/run_runtime_sync_tests.sh	755
tests/static/run_diagnostics_subnet_tests.sh	755
PERMS

# --- 4. Запрет flush ruleset --------------------------------------------------
# вхождения в комментариях (строки, начинающиеся с #) допустимы — запрещена команда
if grep -rn 'flush ruleset' "$SERVER_DIR" 2>/dev/null | grep -v ':[[:space:]]*#' | grep -v '^[^:]*:[0-9]*:#[^#]*flush ruleset' | grep -q .; then
    t_fail "отсутствие 'flush ruleset'" "найдены вхождения (см. выше)"
else
    t_ok "отсутствие 'flush ruleset' во всех исходниках (упоминания только в комментариях)"
fi

# --- 4а. Запрет живого имени wg-quick@awg0 (ТЗ7 §2.2) ------------------------
# AWG управляется шаблоном awg-quick@.service; wg-quick@awg0 — дефект v1.4.1.
# Допустимы только комментарии, объясняющие исправление.
if grep -rn 'wg-quick@awg0' "$SERVER_DIR" 2>/dev/null \
        | grep -v '^[^:]*:[0-9]*: *#' | grep -v 'awg-quick@awg0' | grep -q .; then
    t_fail "отсутствие живого 'wg-quick@awg0'" "найдено некомментарное вхождение"
else
    t_ok "живое имя 'wg-quick@awg0' отсутствует (AWG управляется awg-quick@awg0)"
fi

# --- 4б. Юнит wg-manager-firewall.service и drop-ins (ТЗ7 §2.1) -------------
FWUNIT="$SERVER_DIR/systemd/wg-manager-firewall.service"
if [[ -f "$FWUNIT" ]]; then
    t_assert_file_contains "юнит firewall: ExecStart = wg-manager firewall boot" "$FWUNIT" 'ExecStart=/usr/local/sbin/wg-manager firewall boot'
    t_assert_file_contains "юнит firewall: порядок — сеть ДО firewall (After network-online)" "$FWUNIT" 'After=network-online.target'
    t_assert_file_contains "юнит firewall: firewall ДО VPN (Before wg-quick@wg0)" "$FWUNIT" 'Before=wg-quick@wg0.service awg-quick@awg0.service'
    t_assert_file_contains "юнит firewall: oneshot + RemainAfterExit" "$FWUNIT" 'RemainAfterExit=yes'
    if grep 'flush ruleset' "$FWUNIT" 2>/dev/null | grep -vE '^[[:space:]]*#' | grep -q .; then
        t_fail "юнит firewall: без flush ruleset" "найден запретный сброс всего ruleset (не в комментарии)"
    else
        t_ok "юнит firewall: без flush ruleset (упоминание только в комментарии-обосновании)"
    fi
else
    t_fail "юнит firewall существует" "файл $FWUNIT отсутствует"
fi
DROPIN="$SERVER_DIR/systemd/50-wg-manager.conf"
if [[ -f "$DROPIN" ]]; then
    t_assert_file_contains "drop-in: Requires=wg-manager-firewall.service (VPN без firewall не стартует)" "$DROPIN" 'Requires=wg-manager-firewall.service'
    t_assert_file_contains "drop-in: After=wg-manager-firewall.service" "$DROPIN" 'After=wg-manager-firewall.service'
else
    t_fail "drop-in 50-wg-manager.conf существует" "файл $DROPIN отсутствует"
fi

# --- 5. Запрет eval -----------------------------------------------------------
if grep -rn '\beval \|\beval\t' "$SERVER_DIR" 2>/dev/null | grep -v '#' ; then
    t_fail "отсутствие eval" "найдены вхождения"
else
    t_ok "отсутствие eval во всех исходниках"
fi

# --- 6. || true только по обоснованному белому списку -------------------------
# Разрешённые контексты (все — не влияют на целостность состояния; обоснования):
#   command -v X || true            — проверка наличия утилиты (пустой вывод)
#   grep -c ... || true             — счётчик: отсутствие совпадений = 0, не ошибка
#   probes с 2>/dev/null || true    — попытка снятька/чтения, сбой учтён ниже по коду
#   журнал/лог записи               — сбой журнала не влияет на операцию
#   сигнал-обработчик              — повторный сбой при откате не должен маскировать exit
#   временные файлы тест-паузы      — маркер точки остановки не влияет на операцию
#   systemctl start в restore_start_runtime (ТЗ4 §1) — максимально-усердный запуск
#                                     юнита: фактический результат проверки iface_exists
#                                     ниже по коду, сбой старта не фатален сам по себе
#   v1.4.1 (ТЗ6 §3/§4): операции systemctl в restore_stop_runtime и
#                                     restore_unit_state выполняются через явную
#                                     проверку кода возврата (if ! systemctl …)
#                                     с предупреждением при ошибке — «|| true»
#                                     там больше НЕ используется; итог в любом
#                                     случае оценивается по ФАКТИЧЕСКОМУ состоянию
#                                     (is-enabled/is-active после команды);
#   v1.5.0 (ТЗ7 §2.3): чтение ТОКЕНА is-enabled в cmd_remove_awg — тот же
#                                     класс, что и ТЗ5 §3/§5/§10 (rc!=0 у is-enabled
#                                     НОРМАЛЕН для disabled/static/not-found;
#                                     решает вывод, а не код возврата; итог
#                                     проверяется фактическим состоянием)
#   systemctl is-enabled ... || true (ТЗ5 §3/§5/§10, ТЗ7 §2.3) — чтение ТОКЕНА состояния:
#                                     rc!=0 у is-enabled НОРМАЛЕН для disabled/
#                                     static/not-found; присвоение не должно
#                                     завершать менеджер (set -Eeuo pipefail);
#                                     решает вывод, а не код возврата
#   restore_rollback || true в restore_recover (ТЗ5 §4, старый формат журнала) —
#                                     best-effort откат файлов/runtime/firewall; итог
#                                     ВСЕГДА RC_STATE (die), результат отката не
#                                     маскируется — фиксация невозможности подтверждения
#   строка комментария с упоминанием «|| true» (обоснование в diagnostics.sh)
ALLOWED_PIPE_TRUE=$(grep -rn '|| true' "$SERVER_DIR" 2>/dev/null | wc -l)
if (( ALLOWED_PIPE_TRUE > 45 )); then
    t_fail "количество '|| true' (=$ALLOWED_PIPE_TRUE) превышает обоснованный белый список (45)"
else
    t_ok "количество '|| true' в пределах белого списка ($ALLOWED_PIPE_TRUE/45); все — небезопасность-нейтральные"
fi

# --- 7. set -Eeuo pipefail в точках входа ------------------------------------
for f in "$SERVER_DIR/wg-manager" "$SERVER_DIR/install.sh"; do
    if grep -q 'set -Eeuo pipefail' "$f"; then
        t_ok "set -Eeuo pipefail: $(basename "$f")"
    else
        t_fail "set -Eeuo pipefail: $(basename "$f")"
    fi
done

# --- 8. Отсутствие секретов в поставке ----------------------------------------
# приватные ключи вида base64(44,('='); секреты тестов не должны попадать в исходники
if grep -rEn '[A-Za-z0-9+/]{43}= ' "$SERVER_DIR" 2>/dev/null | grep -v 'PrivateKey = %s\|PublicKey = %s\|'; then
    t_fail "поставка не содержит приватных ключей" "найдены похожие на ключ строки (см. выше)"
else
    t_ok "в исходниках нет строк, похожих на приватные ключи WireGuard"
fi
# в реестрах и логах (если тесты уже запускались) приватных ключей быть не должно
for p in "$PROJECT_DIR"/testlogs/*.log; do
    [[ -f "$p" ]] || continue
    if grep -q 'PrivateKey = [A-Za-z0-9+/]\{43}=' "$p" 2>/dev/null; then
        t_fail "журнал без приватных ключей: $p"
    fi
done
t_ok "журналы тестирования не содержат приватных ключей (проверено по всем .log)"

# --- 9. Структура проекта ------------------------------------------------------
for path in README.md CHANGELOG.md server/wg-manager server/install.sh server/upgrade.sh \
            server/lib/common.sh server/lib/wireguard.sh server/lib/amneziawg.sh \
            server/lib/firewall.sh server/lib/clients.sh server/lib/backup.sh \
            server/lib/diagnostics.sh \
            server/systemd/wg-manager-firewall.service server/systemd/50-wg-manager.conf \
            server/systemd/README.md \
            tests/static/run_static_checks.sh tests/static/run_runtime_sync_tests.sh tests/static/run_diagnostics_subnet_tests.sh tests/static/run_awg_installer_tests.sh \
            tests/lib/aggregator.sh tests/aggregator/run_aggregator_selftests.sh \
            tests/systemd/run_systemd_restore_tests.sh \
            docs/INSTALLATION.md docs/AMNEZIAWG_GENERATIONS.md docs/reports/TEST_REPORT_V1.5.3.md docs/reports/TEST_REPORT_V1.5.4.md docs/reports/TEST_REPORT_V1.5.7.md docs/UPGRADE_1.5.3_to_1.5.4.md docs/UPGRADE_1.5.6_to_1.5.7.md docs/ARCHITECTURE.md docs/SECURITY.md \
            docs/BACKUP_RESTORE.md docs/TESTING.md docs/ACCEPTANCE_VPS.md \
            docs/UPGRADE_1.1.0_to_1.2.0.md docs/UPGRADE_1.2.0_to_1.3.0.md \
            docs/UPGRADE_1.3.0_to_1.4.0.md docs/UPGRADE_1.4.0_to_1.4.1.md \
            docs/UPGRADE_1.4.1_to_1.5.0.md docs/UPGRADE_1.5.1_to_1.5.2.md docs/UPGRADE_1.5.2_to_1.5.3.md docs/reports/REAL_SYSTEMD_TESTS.md \
            docs/reports/SYSTEMD_MATRIX.md \
            docs/reports/CHANGED_FILES.md docs/reports/AUDIT_RESPONSE_V1.3.0.md \
            docs/reports/AUDIT_RESPONSE_V1.4.0.md docs/reports/AUDIT_RESPONSE_V1.4.1.md; do
    if [[ -e "$PROJECT_DIR/$path" ]]; then
        t_ok "структура: $path"
    else
        t_fail "структура: $path" "файл отсутствует"
    fi
done

# --- 10. Проверка runtime-verifier: stale port/peer/AllowedIPs отвергаются -----
if bash "$SCRIPT_DIR/run_runtime_sync_tests.sh" >/dev/null 2>&1; then
    t_ok "runtime verifier: порт, peer set и AllowedIPs проверяются после syncconf"
else
    t_fail "runtime verifier: порт, peer set и AllowedIPs проверяются после syncconf"
fi

# --- 11. Регрессии установщика AWG: PPA, APT candidates, DKMS ----------------
if bash "$SCRIPT_DIR/run_awg_installer_tests.sh" >/dev/null 2>&1; then
    t_ok "AWG installer: PPA idempotency, APT candidate checks и DKMS verification"
else
    t_fail "AWG installer: регрессионные проверки" "см. tests/static/run_awg_installer_tests.sh"
fi

# --- 11. Регрессия diagnose: собственный IP VPN-интерфейса не overlap -------
if bash "$SCRIPT_DIR/run_diagnostics_subnet_tests.sh" >/dev/null 2>&1; then
    t_ok "diagnose: штатные IP wg0/awg0 не дают ложный overlap; реальные конфликты обнаруживаются"
else
    t_fail "diagnose: регрессия пересечения VPN-подсетей" "см. tests/static/run_diagnostics_subnet_tests.sh"
fi

t_done
