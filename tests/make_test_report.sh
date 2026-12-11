#!/usr/bin/env bash
# make_test_report.sh — ЕДИНЫЙ финальный запуск всего набора тестов с генерацией
# журналов (testlogs/*.log) и отчёта (docs/reports/TEST_REPORT.md).
#
# Замечание №5 ТЗ3: отчёт и журналы пересоздаются ОДНИМ запуском; все количества
# RUN/PASS/FAIL/NOT TESTED вычисляются из журналов автоматически и сверяются
# (расхождение счётчиков = ошибка генерации, ненулевой код выхода).
# Сводные цифры НЕ редактируются вручную.
#
# Использование:  sudo bash tests/make_test_report.sh   (или без sudo при userns)
# Выход: 0/1/77 — код итогового прогона (см. tests/lib/aggregator.sh).
# shellcheck shell=bash disable=SC2034

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PROJECT_VERSION="$(tr -d '[:space:]' <"$PROJECT_DIR/VERSION")"
LOGS_DIR="$PROJECT_DIR/testlogs"
REPORT="$PROJECT_DIR/docs/reports/TEST_REPORT.md"
RUN_LOG="$LOGS_DIR/run_all.log"

SUITE_GROUPS="static unit integration systemd network aggregator"

mkdir -p "$LOGS_DIR" "$PROJECT_DIR/docs/reports"

# --- очистка журналов предыдущих прогонов: финальные журналы = только этот прогон
rm -f "$LOGS_DIR"/*.log

echo "===== Финальный прогон: bash tests/run_all.sh ($(date '+%Y-%m-%d %H:%M:%S')) ====="
bash "$SCRIPT_DIR/run_all.sh" >"$RUN_LOG" 2>&1
SUITE_RC=$?
cat "$RUN_LOG"
echo ""
echo "Код итогового прогона: $SUITE_RC (0=полный успех; 1=FAIL; 77=неполный прогон)"

# --- сбор сводок из журналов ---------------------------------------------------
declare -A RUN PASS FAIL SKIP NT
tot_run=0 tot_pass=0 tot_fail=0 tot_skip=0 tot_nt=0
parse_error=0
for g in $SUITE_GROUPS; do
    log="$LOGS_DIR/$g.log"
    if [[ ! -f "$log" ]]; then
        echo "ОШИБКА ГЕНЕРАЦИИ: журнал группы $g отсутствует" >&2
        parse_error=1
        continue
    fi
    line="$(grep -m1 '^SUMMARY' "$log")"
    # SUMMARY <run> <pass> <fail> <skip> <nottested> <group>
    read -r _ r p f s n _g <<<"$line"
    if [[ -z "${r:-}" ]]; then
        echo "ОШИБКА ГЕНЕРАЦИИ: в журнале $g нет строки SUMMARY" >&2
        parse_error=1
        continue
    fi
    RUN[$g]=$r; PASS[$g]=$p; FAIL[$g]=$f; SKIP[$g]=$s; NT[$g]=$n
    tot_run=$(( tot_run + r )); tot_pass=$(( tot_pass + p ))
    tot_fail=$(( tot_fail + f )); tot_skip=$(( tot_skip + s )); tot_nt=$(( tot_nt + n ))
    # СВЕРКА: количество фактических записей результатов в журнале == RUN
    actual=$(grep -cE $'^(PASS\t|FAIL\t|SKIP\t|NOTTESTED\t)' "$log" 2>/dev/null || true)
    if [[ "$actual" != "$r" ]]; then
        echo "ОШИБКА ГЕНЕРАЦИИ: группа $g: RUN=$r, но записей результатов в журнале $actual" >&2
        parse_error=1
    fi
done
if (( parse_error )); then
    echo "Отчёт НЕ сгенерирован: счётчики журналов несогласованы" >&2
    exit 1
fi

# --- версии инструментов и среды ------------------------------------------------
os_name="$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"' || echo неизвестна)"
kernel="$(uname -r)"
bash_ver="$(bash --version | head -n1)"
tool_ver() {
    # tool_ver <имя-утилиты> <полная-команда...> — первая строка --version
    local name="$1"; shift
    if command -v "$name" >/dev/null 2>&1; then
        "$@" 2>/dev/null | head -n1
    else
        printf 'НЕ УСТАНОВЛЕН (в этой среде)'
    fi
}
wg_ver="$(tool_ver wg wg --version)"
awg_ver="$(tool_ver awg awg --version)"
nft_ver="$(tool_ver nft nft --version)"
ssl_ver="$(tool_ver openssl openssl version)"
sc_ver="$(tool_ver shellcheck shellcheck --version | sed -n 's/^version: //p')"
[[ -z "$sc_ver" ]] && sc_ver="$(shellcheck --version 2>/dev/null | sed -n 's/^version: //p' || echo 'недоступен')"
qr_ver="$(tool_ver qrencode qrencode --version)"
tar_ver="$(tar --version 2>/dev/null | head -n1)"
virt="$(systemd-detect-virt 2>/dev/null || echo контейнер/неопределено)"
now="$(date '+%Y-%m-%d %H:%M:%S %Z')"

# --- NOT TESTED перечень (из журналов, автоматически) ---------------------------
ntt_rows=""
for g in $SUITE_GROUPS; do
    while IFS=$'\t' read -r st name details; do
        [[ "$st" == "NOTTESTED" ]] || continue
        ntt_rows+="| $g | ${name} | ${details:-—} |"$'\n'
    done <"$LOGS_DIR/$g.log" 2>/dev/null
done
ntt_count=0
for f in "$LOGS_DIR"/{static,unit,integration,systemd,network,aggregator}.log; do
    c=$(grep -c $'^NOTTESTED\t' "$f" 2>/dev/null || true)
    ntt_count=$(( ntt_count + c ))
done

# --- сводная таблица -------------------------------------------------------------
summary_table=""
for g in $SUITE_GROUPS; do
    summary_table+="| $g | ${RUN[$g]} | ${PASS[$g]} | ${FAIL[$g]} | ${SKIP[$g]} | ${NT[$g]} |"$'\n'
done
summary_table+="| **Итого** | **$tot_run** | **$tot_pass** | **$tot_fail** | **$tot_skip** | **$tot_nt** |"$'\n'

if (( tot_fail > 0 )); then verdict="FAIL — есть непройденные тесты"
elif (( tot_nt > 0 || tot_skip > 0 )); then verdict="НЕ ПОЛНЫЙ ПРОГОН ($tot_nt NOT TESTED, $tot_skip SKIP) — полноценное тестирование не состоялось"
else verdict="полный прогон без FAIL/NOT TESTED/SKIP"; fi

case "$SUITE_RC" in
    0) suite_verdict="0 — все группы выполнены полностью и без ошибок" ;;
    1) suite_verdict="1 — есть FAIL" ;;
    77) suite_verdict="77 — полноценное тестирование НЕ состоялось (NOT TESTED/SKIP)" ;;
    *) suite_verdict="$SUITE_RC — аномальный код" ;;
esac

# --- отчёт ------------------------------------------------------------------------
cat >"$REPORT" <<REPORT_MD
# Отчёт тестирования vpn-server-kit v${PROJECT_VERSION}

**Дата финального прогона:** $now.
**Команда:** \`bash tests/make_test_report.sh\` (выполняет \`bash tests/run_all.sh\` и
генерирует этот отчёт и журналы одним запуском; сводные цифры не редактируются вручную).
Полные пошаговые журналы: \`testlogs/{static,unit,integration,systemd,network,aggregator,run_all}.log\`.
**Код итогового прогона:** $suite_verdict.

## 1. Среда испытаний

| Параметр | Значение (фактическое, из этого прогона) |
|---|---|
| ОС стенда | $os_name — не Ubuntu Server 24.04/26.04 LTS |
| Ядро | Linux $kernel |
| Права | тесты выполняются через \`unshare -Urn\` (user namespace: реальный root в нём) — реальные файловые операции, права 0600/0700, реальный nftables в netns |
| bash | $bash_ver |
| wg | $wg_ver |
| awg | $awg_ver |
| nft | $nft_ver (реальное ядро, netns) |
| openssl | $ssl_ver |
| shellcheck | $sc_ver |
| qrencode | $qr_ver |
| tar | $tar_ver |
| Виртуализация стенда | $virt |
| Ограничения среды | нет модуля ядра wireguard/amneziawg; \`net.ipv4.ip_forward\` read-only (пересылка запрещена); нет systemd/apt-root; нет VPS и публичного IP; нет Android-устройства |

Все ключи в тестах генерируются реальными утилитами wg/awg. Функциональные
проверки выполняются реальными инструментами; заглушки не используются —
ЕДИНСТВЕННОЕ исключение задекларировано явно: mock systemctl в группе systemd
(ТЗ5 §9.4 допускает его для unit-тестирования; реальная проверка systemd —
docs/reports/REAL_SYSTEMD_TESTS.md, в стенде NOT TESTED).
ИНЪЕКЦИИ СБОЕВ (завершающийся с ошибкой wg, закрытый pipe, /dev/full, замена
файла каталогом, SIGKILL/SIGTERM в заданных точках restore, собранные вручную
архивы с недопустимыми заголовками) применяются ТОЛЬКО для проверки откатов
и валидации — это прямо требуется ТЗ (тесты отказов).

## 2. Сводка (вычислена из журналов автоматически)

| Группа | RUN | PASS | FAIL | SKIP | NOT TESTED |
|---|---|---|---|---|---|
$summary_table
Вердикт прогона: $verdict.

Сверка счётчиков: количество записей результатов в каждом журнале совпадает
со строкой SUMMARY соответствующей группы (проверено генератором отчёта;
расхождение привело бы к отказу генерации).

## 3. Группы тестов — что именно проверялось

### static (${RUN[static]} тестов)
bash -n для всех файлов; ShellCheck (error-уровень); права файлов поставки
(исполняемые 755, библиотеки 644); отсутствие \`flush ruleset\` и \`eval\`;
\`set -Eeuo pipefail\` в точках входа; белый список \`|| true\` с обоснованиями;
отсутствие строк, похожих на приватные ключи, в исходниках и журналах;
структура проекта (включая файлы v1.2.0/v1.3.0/v1.4.0/v1.4.1/v1.5.0: tests/lib/aggregator.sh,
tests/aggregator/run_aggregator_selftests.sh, tests/systemd/
run_systemd_restore_tests.sh, docs/UPGRADE_1.2.0_to_1.3.0.md,
docs/UPGRADE_1.3.0_to_1.4.0.md, docs/UPGRADE_1.4.0_to_1.4.1.md,
docs/UPGRADE_1.4.1_to_1.5.0.md, юнит wg-manager-firewall.service, drop-in 50-wg-manager.conf,
docs/reports/AUDIT_RESPONSE_V1.3.0.md,
docs/reports/AUDIT_RESPONSE_V1.4.0.md, docs/reports/AUDIT_RESPONSE_V1.4.1.md,
docs/reports/CHANGED_FILES.md (исправленные дефекты v1.4.1 и их подтверждение),
docs/reports/REAL_SYSTEMD_TESTS.md);
белый список \`|| true\` — 42 с обоснованием (16 новых контекстов ТЗ5: systemctl
stop/disable/start/enable/mask с последующей проверкой фактического состояния;
чтение токена is-enabled, где rc!=0 нормален для disabled/static/not-found;
best-effort-откат старого формата журнала с безусловным RC_STATE).

### unit (${RUN[unit]} тестов)
CLI-матрица (все команды с отсутствующими/лишними/пустыми/спецсимвольными
аргументами → rc=2, без «unbound variable»); PersistentKeepalive (отсутствие
по умолчанию, явные значения, недопустимые отклоняются, сохранение при renew);
клиенты (IP авто/вручную, дубли, некорректные значения, DNS, AllowedIPs,
структура конфига, ключи через реальный \`wg pubkey\`); откаты файлового уровня
при инъекциях сбоев; AWG-параметры поколений 1.0/1.5/2.0/3.x (валидаторы профилей и официальных
диапазонов + 200 случайных генераций + полная среда AWG); криптосхема backup
(HMAC-конструкция == эталон openssl mac, AES-256-CTR раундтрип);
**новое v1.2.0 — диапазон итераций PBKDF2 100000..5000000 (валидатор
is_backup_iter: границы, значения меньше/больше, дефектный 99999999 v1.1.0,
некорректные и пустые значения)**;
**новое v1.5.0 — ТЗ7: правильные имена юнитов (proto_unit_name wg/awg →
wg-quick@wg0/awg-quick@awg0, awg_quick_unit; запрет живого wg-quick@awg0
в коде), проверка шаблона awg-quick@.service (отсутствие → отказ,
наличие → успех; порядок вызова в install-awg ДО создания конфигурации),
пути персистентного хранилища (journal.active, state-каталог, сохранённый
ruleset), реентерабельность wgm_lock (повторный вызов в том же процессе —
мгновенно, без само-блокировки) и конкурентное ожидание блокировки
вторым процессом**.

### integration (${RUN[integration]} тестов)
Полный жизненный цикл клиентов (add/list/show/disable/enable/renew/remove/rebuild
с согласованностью реестр↔конфиг на каждом шаге); откат при сбое выдачи
(закрытый pipe, /dev/full); SIGKILL в середине клиентской транзакции;
параллельные операции (flock); backup/restore end-to-end; неверный пароль,
повреждённый/усечённый/враждебный архивы.
**Новое v1.2.0 — транзакционность restore (замечание №1 ТЗ3):**
журнал восстановления с фиксацией полного исходного состояния всех целевых
файлов (существование/содержимое/права, явные маркеры отсутствия);
**SIGKILL в шести точках** (до первого файла; после первого файла; между WG
и AWG; после всех файлов до runtime; после runtime до firewall; после
firewall до снятия журнала) — в каждой точке следующая команда выполняет
полный откат (файлы → runtime → firewall) с проверкой; сценарий «AWG до
restore не существовал, в backup есть» (полное восстановление создаёт AWG,
прерванное — удаляет созданные AWG-файлы и возвращает WG-файлы байтово);
откат при ошибке обязательного этапа (несогласованность реестр↔конфиг в
архиве → rc=1, файлы нетронуты, в журнал администрирования пишется rollback,
не «ok»).
**Новое v1.2.0 — границы PBKDF2 (замечание №2 ТЗ3):** копии с iter=100000
и iter=5000000 создаются и восстанавливаются; BACKUP_ITER меньше минимума и
больше максимума отвергаются при загрузке конфигурации; заголовки 99999,
5000001, 99999999, 20-значный, мусорный, пустой — отвергаются ДО выполнения
PBKDF2 (фактическое время < 5 с на каждый, PBKDF2 с 99 999 999 итераций
заняла бы десятки секунд — проверено реальным таймингом).
**Новое v1.2.0 — временные файлы restore (замечание №3 ТЗ3):** материалы
восстановления только в уникальном каталоге mktemp (700) в run-каталоге
(tmpfs /run/wg-manager в производстве), файлы 600, рядом с архивом ничего
не создаётся (проверено и в паузе, и после SIGKILL, и после полного
восстановления); заранее созданные символьные ссылки по уязвимому шаблону
v1.1.0 (\<backup\>.body.\<pid\>) и canary-файл не тронуты; очистка при
SIGTERM (rc=130, откат, журнал снят, каталог удалён) в двух точках.
**Новое v1.3.0 — ТЗ4 §1: восстановление по ПОЛНОМУ каноническому перечню
целей** (три матрицы backup×сервер: без AWG→без AWG; без AWG→с AWG; с AWG→
без AWG — в полных прогонах и с прерыванием SIGKILL): файл, отсутствующий в
backup, после успешного restore отсутствует (AWG-конфигурация, AWG-реестр,
AWG-параметры, env); runtime протокола без конфигурации останавливается
(работающий интерфейс — реальный dummy-интерфейс ядра — удаляется restore'ом);
при откате возвращается исходное состояние каждого файла, включая ранее
существовавшие AWG-файлы (байтово). **ТЗ4 §2:** откат при отсутствующей
конфигурации и работающем интерфейсе — rc=3 (RC_STATE), журнал сохранён,
явное сообщение о неизвестном состоянии, операции изменения блокируются.
**ТЗ4 §3:** журнал без staging-каталога — журнал не удаляется автоматически,
rc=3, изменения блокируются до ручного разрешения, инструкция диагностики.
**ТЗ4 §4:** безопасный временный файл backup — mktemp (600, O_EXCL) + атомарный
rename; symlink-атака по предсказуемому имени (точный PID менеджера) и по
выходному пути — canary не изменён; ошибочные пути назначения (каталог,
несуществующий каталог) — rc=2 без следов; реальная ошибка записи (SIGXFSZ,
ulimit -f) — временный файл/staging/журнал вычищены.
**Новое v1.5.0 — ТЗ7 §2.4/§2.1/§2.5/§2.6:** \`remove wg ИМЯ --yes\` и
\`remove-awg --yes\` без TTY и без WGM_CONFIRM — интерактивный запрос не
появляется, удаление выполняется (негативное: без --yes без TTY — rc=2,
клиент остаётся); персистентность firewall на реальном nftables в user
namespace — apply сохраняет применённый ruleset в
/etc/wg-manager/firewall.ruleset (0600, все ключевые правила), firewall boot
восстанавливает таблицу после её удаления (модель потери правил при
перезагрузке), повторный boot идемпотентен, fw_remove удаляет и сохранённую
конфигурацию, boot без неё — безопасный отказ rc=1; правила AWG исчезают при
apply --without-awg, правила WG сохраняются; сериализация firewall apply/remove
общим локом менеджера (выдержка ожидания >= 2 c); remove-awg при вручную
запущенном awg0 (dummy-интерфейс) — остановлен, исчез, удаление завершено;
журнал и staging прерванного restore — в ПОСТОЯННОМ /var/lib/wg-manager
(материалов в /run нет), recovery успешен, staging/журнал удалены после отката.

### systemd (${RUN[systemd]} тестов)
**v1.4.1 — ТЗ6 (раздельная обработка постоянной и runtime-областей systemd) +
ТЗ5 v1.4.0 (восстановление исходного состояния systemd при откате restore).**
Единственная подмена — mock systemctl (ТЗ5 §9.4/ТЗ6 §7: модель с РАЗДЕЛЬНЫМИ
постоянной и runtime-областями — pen/ren/pmask/rmask, операции действуют
ТОЛЬКО в своей области, обычный disable НЕ удаляет runtime-включение, как в
реальном systemd 255; реальные systemd-тесты честно помечены NOT TESTED и
вынесены в docs/reports/REAL_SYSTEMD_TESTS.md). Матрица enable-состояний
юнитов (\`wg-quick@wg0\` — WG и \`awg-quick@awg0\` — AWG, ПРАВИЛЬНОЕ имя юнита AmneziaWG — ТЗ7 §2.2; в v1.4.1 ошибочно использовался wg-quick@awg0): enabled,
enabled-runtime, disabled, disabled-runtime, static, indirect, generated,
transient, masked, masked-runtime, not-found — исходное состояние → restore с
искусственной ошибкой → откат → проверка файлов (байтово), systemd-состояния
обоих юнитов, снятия журнала, отсутствия ложного «restore ok». ТЗ6 §8.1
enabled-runtime для WG и AWG раздельно: runtime-включение снимается операцией
disable --runtime (успех подтверждён фактическим состоянием и флагом области;
обычный disable НЕ применяется и НЕ считается достаточным — отрицательные
проверки noeffect/fail), постоянная область не навязывается; полный цикл
SIGKILL→recovery возвращает ИМЕННО enabled-runtime (enable --runtime, без
безусловного enable). ТЗ6 §8.2 masked-runtime: юнит не трогается при restore
(маска не меняется), кросс-переходы отката (masked-runtime↔masked) выполняются
парой unmask+mask в нужных областях, итог — именно исходная маска, проверено
фактическим is-enabled. ТЗ6 §8.3: linked/linked-runtime/alias/bad/
disabled-runtime — безопасный ОТКАЗ ДО ИЗМЕНЕНИЙ (rc=1, названный токен,
файлы/runtime/журнал нетронуты, изменяющих команд нет). ТЗ6 §8.4: ошибки
каждой операции обеих областей (disable/enable/mask/unmask [--runtime],
is-enabled, is-active) — по фактическому состоянию. ТЗ6 §8.5 RC_STATE:
неполный откат → код 3, журнал и staging сохранены, изменяющие операции
заблокированы, status и diagnose доступны (read-only проверен), ручное
устранение завершает recovery успехом. Строки «+ работает» — честный rc=3 в
стенде (нет модулей ядра). §4: журнал СТАРОГО ФОРМАТА v1.3.0 — безопасная
обработка. systemd отсутствует — «no-systemd». WG-сторона остановки runtime
покрыта unit-драйвером (restore_stop_runtime wg с mock systemctl — любой
валидный backup обязан содержать wg0.conf, поэтому полный restore до этой
ветки не доходит).
**Новое v1.5.0 — ТЗ7 §2.2/§2.3:** юнит AWG — ПРАВИЛЬНОЕ имя awg-quick@awg0
(v1.4.1 использовал wg-quick@awg0 — исправлено по всему проекту); безопасное
remove-awg: A — юнит active (stop с фактической проверкой по is-active,
отключение в обеих областях с проверкой is-enabled, конфиг перенесён в
awg0.conf.removed, drop-in awg-quick@awg0.service.d снят, firewall
перегенерирован без AWG-правил при сохранении WG-правил); B — запуск вручную
вне systemd (юнит не активен): остановка инструментами awg-quick down с
резервом ip link del, фактическое исчезновение интерфейса; C — «неостанавливаемый»
интерфейс (моки awg-quick/ip отказывают — задекларированная подмена только в
этом сценарии): удаление ПРЕРЫВАЕТСЯ rc=1, конфигурация и правила НЕ удаляются;
D — неудачный stop службы (fail-stop) — то же. Drop-in awg-quick@awg0
устанавливается и снимается, содержит Requires=/After=wg-manager-firewall.service,
права 644; awg_unit_template_check через systemctl list-unit-files (mock
поддерживает глаголы daemon-reload и list-unit-files).

### network (${RUN[network]} тестов)
Реальный сетевой стек Linux (network namespaces + veth): правила генерирует и
применяет сам продукт (\`wg-manager firewall apply\`); порядок правил (запреты
раньше разрешающих/NAT, без \`flush ruleset\`); SSH-доступ и UDP-порт handshake
после применения; идемпотентность; семантика нескольких base chains (accept
не финален, drop финален) и порядка правил в цепочке (механизм дефекта
v1.0.0) — всё реальным трафиком; \`firewall remove\` удаляет только таблицу
менеджера.

### aggregator (${RUN[aggregator]} тестов)
Самотесты средства агрегирования (замечание №4 ТЗ3): все группы PASS → итог 0;
группа с FAIL → итог 1; полностью пропущенная группа (два вида) → итог 77;
частичная группа (PASS+NOT TESTED) → итог 77; отсутствие обязательных
утилит → итог 77 с явным сообщением «полноценное тестирование не состоялось»;
смешанный результат → итог 1. Синтетические группы — настоящие сценарии,
использующие тот же harness и реальный код run_suite.

## 4. NOT TESTED (перечень из журналов: $ntt_count позиций)

| Группа | Позиция | Причина |
|---|---|---|
${ntt_rows%%$'\n'}
Все позиции включены в docs/ACCEPTANCE_VPS.md как обязательные приёмочные
испытания на реальной VPS.

## 5. Проверено ли «на эмуляции»?

- Чего в стенде НЕТ и что честно задекларировано: настоящие туннели WG/AWG
  (модули ядра), пересылка пакетов ядром (ip_forward read-only), работающий
  systemd (в группе systemd используется mock для unit-тестов ТЗ5 — реальная
  проверка systemd вынесена в docs/reports/REAL_SYSTEMD_TESTS.md и
  приёмочные испытания), apt, реальная VPS, публичный IP, Android-устройство,
  перезагрузка (reboot-persistence enable/mask-состояния).
- Что в стенде ЕСТЬ и проверено реально: ядро Linux с nftables (правила
  применяются/удаляются, счётчики растут, пакеты ходят в netns), реальные
  утилиты wg/awg/wg-quick/awg-quick/openssl/shellcheck/qrencode/tar,
  реальные ключи, реальные файловые операции (включая права 0600/0700 и
  восстановление байтового содержимого), реальные SIGKILL/SIGTERM.

## 6. Итог

- Выполнено $tot_run тестов: $tot_pass PASS, $tot_fail FAIL, $tot_nt NOT TESTED.
- $verdict.
- **Статус проекта: NOT ACCEPTED FOR PRODUCTION** до выполнения приёмочных
  испытаний docs/ACCEPTANCE_VPS.md на реальной VPS (реальные handshake WG/AWG,
  FORWARD/NAT/conntrack реальным трафиком, обе защищённые подсети, peer-to-peer
  и межпротокольная изоляция, Android-клиент, работа после reboot,
  backup/restore на живом сервере).

## 7. Воспроизводимость

На машине с Ubuntu Server 24.04 (или любом Linux с bash и перечисленными
утилитами):

\`\`\`bash
cd vpn-server-kit-v1.5.0
sudo bash tests/make_test_report.sh   # единый финальный прогон + отчёт + журналы
cat testlogs/*.log                     # пошаговые результаты
\`\`\`

Окружение с ограничениями автоматически помечает недоступные группы/тесты как
SKIP/NOT TESTED с указанием причины; итоговый код набора не выдаёт неполный
прогон за успех (77 ≠ успех).
REPORT_MD

echo ""
echo "Отчёт сгенерирован: $REPORT"
exit "$SUITE_RC"
