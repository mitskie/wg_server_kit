#!/usr/bin/env bash
# Самотесты агрегатора тестов (замечание №4 ТЗ3).
# Проверяют само средство агрегирования (tests/lib/aggregator.sh + harness):
#   1. все группы PASS                         -> итог 0
#   2. одна группа FAIL                        -> итог 1
#   3. одна группа полностью NOT TESTED        -> итог 77
#   4. одна группа частично PASS и NOT TESTED  -> итог 77
#   5. отсутствие обязательных утилит          -> итог 77 + явное сообщение,
#      что полноценное тестирование не состоялось
#   6. смешанный результат                     -> итог 1
# Синтетические группы — настоящие сценарии, использующие ТОТ ЖЕ harness
# (t_ok/t_fail/t_notested/t_done) и реальный код run_suite; имитаций нет.
# shellcheck shell=bash disable=SC2034 disable=SC2154

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
export TEST_LOG="${TEST_LOG:-$PROJECT_DIR/testlogs/aggregator.log}"
export TEST_GROUP="aggregator"

# shellcheck source=../lib/harness.sh
. "$SCRIPT_DIR/../lib/harness.sh"

WORK="$(mktemp -d /tmp/wgm-aggself.XXXXXX)"
trap 'rm -rf -- "$WORK"' EXIT INT TERM

mkgroup() {
    # mkgroup <имя> <тело сценария> — синтетическая группа с настоящим harness
    local name="$1" body="$2"
    mkdir -p "$WORK/$name"
    cat >"$WORK/$name/run.sh" <<SCRIPT
#!/usr/bin/env bash
export TEST_LOG="$WORK/$name/group.log"
export TEST_GROUP="$name"
# shellcheck source=../../tests/lib/harness.sh
. "$SCRIPT_DIR/../lib/harness.sh"
$body
t_done
SCRIPT
    chmod +x "$WORK/$name/run.sh"
}

suite_run() {
    # suite_run <entry...> — печатает вывод run_suite и возвращает её код
    local out rc
    out="$(bash -c '
        . "$1"
        shift
        run_suite "$@"
    ' _ "$SCRIPT_DIR/../lib/aggregator.sh" "$@" 2>&1)"
    rc=$?
    printf '%s\n' "$out"
    return $rc
}

# ===========================================================================
# Сценарий 1: все группы PASS -> итог 0
# ===========================================================================
mkgroup g1 't_ok "тест-1"'
mkgroup g2 't_ok "тест-2"'
out1="$(suite_run "g1:$WORK/g1/run.sh" "g2:$WORK/g2/run.sh")"
rc1=$?
t_assert_rc "агрегатор: все группы PASS => итог 0" 0 "$rc1"
grep -q 'все группы выполнены полностью и без ошибок' <<<"$out1" \
    && t_ok "агрегатор: сообщение о полном успехе" \
    || t_fail "агрегатор: сообщение о полном успехе" "не найдено в выводе"
grep -q 'RESULT g1 RUN=1 PASS=1 FAIL=0 SKIP=0 NOTTESTED=0' <<<"$out1" \
    && t_ok "агрегатор: сводка показывает RUN/PASS/FAIL/NOT TESTED/SKIP" \
    || t_fail "агрегатор: сводка показывает RUN/PASS/FAIL/NOT TESTED/SKIP" "строка RESULT не найдена"

# ===========================================================================
# Сценарий 2: одна группа FAIL -> итог 1
# ===========================================================================
mkgroup okgroup 't_ok "тест"'
mkgroup failgroup 't_ok "хороший"; t_fail "плохой"'
out2="$(suite_run "okgroup:$WORK/okgroup/run.sh" "failgroup:$WORK/failgroup/run.sh")"
rc2=$?
t_assert_rc "агрегатор: группа с FAIL => итог 1" 1 "$rc2"
grep -q 'RESULT failgroup RUN=2 PASS=1 FAIL=1 SKIP=0 NOTTESTED=0' <<<"$out2" \
    && t_ok "агрегатор: FAIL отражается в сводке группы" \
    || t_fail "агрегатор: FAIL отражается в сводке группы" "RESULT не совпадает"
grep -q 'Полный успех НЕ достигнут' <<<"$out2" \
    && t_ok "агрегатор: итог не выдаётся за полный успех при FAIL" \
    || t_fail "агрегатор: итог не выдаётся за полный успех при FAIL" "сообщение не найдено"

# ===========================================================================
# Сценарий 3: группа полностью NOT TESTED (два вида) -> итог 77
# ===========================================================================
# вид a: группа, все тесты которой отмечены NOT TESTED
mkgroup ntgroup 't_notested "тест" "среда недоступна"'
# вид b: группа завершается до первого теста (как ensure_root_or_userns)
mkdir -p "$WORK/skippedgroup"
printf '#!/usr/bin/env bash\nexit 77\n' >"$WORK/skippedgroup/run.sh"
chmod +x "$WORK/skippedgroup/run.sh"
mkgroup refgroup 't_ok "тест"'
out3="$(suite_run "refgroup:$WORK/refgroup/run.sh" "ntgroup:$WORK/ntgroup/run.sh" "skippedgroup:$WORK/skippedgroup/run.sh")"
rc3=$?
t_assert_rc "агрегатор: полностью пропущенная группа => итог 77 (не 0)" 77 "$rc3"
grep -q 'полноценное тестирование НЕ состоялось' <<<"$out3" \
    && t_ok "агрегатор: однозначное сообщение, что полный прогон не состоялся" \
    || t_fail "агрегатор: сообщение о неполном прогоне" "не найдено"
grep -q 'ЧАСТИЧНО/ПРОПУЩЕНО' <<<"$out3" \
    && t_ok "агрегатор: полностью пропущенная группа показана как ЧАСТИЧНО/ПРОПУЩЕНО" \
    || t_fail "агрегатор: полностью пропущенная группа показана как ЧАСТИЧНО/ПРОПУЩЕНО" "статус не найден"
grep -q 'результат не получен' <<<"$out3" \
    && t_ok "агрегатор: группа без строки RESULT помечена явно" \
    || t_fail "агрегатор: группа без строки RESULT помечена явно" "пометка не найдена"

# ===========================================================================
# Сценарий 4: группа частично PASS и NOT TESTED -> итог 77 (не успех)
# ===========================================================================
mkgroup partgroup 't_ok "выполненный"; t_notested "невыполнимый" "нет среды"'
out4="$(suite_run "partgroup:$WORK/partgroup/run.sh")"
rc4=$?
t_assert_rc "агрегатор: частичная группа (PASS+NOT TESTED) => итог 77" 77 "$rc4"
grep -q 'RESULT partgroup RUN=2 PASS=1 FAIL=0 SKIP=0 NOTTESTED=1' <<<"$out4" \
    && t_ok "агрегатор: частичный результат показан явно (PASS=1, NOT TESTED=1)" \
    || t_fail "агрегатор: частичный результат показан явно" "RESULT не совпадает"

# ===========================================================================
# Сценарий 5: отсутствие обязательных утилит => итог 77 + явное сообщение
# ===========================================================================
mkgroup missgroup 'MISSING_BIN=0
need_bin wgm-agg-self-definitely-missing "обязательная утилита сценария"
if (( MISSING_BIN )); then
    t_notested "группа" "отсутствуют обязательные утилиты"
fi'
out5="$(suite_run "missgroup:$WORK/missgroup/run.sh")"
rc5=$?
t_assert_rc "агрегатор: запуск без обязательных утилит => итог 77" 77 "$rc5"
grep -q 'полноценное тестирование НЕ состоялось' <<<"$out5" \
    && t_ok "агрегатор: без утилит прямо сообщается, что полный прогон не состоялся" \
    || t_fail "агрегатор: без утилит прямо сообщается, что полный прогон не состоялся" "сообщение не найдено"

# ===========================================================================
# Сценарий 6: смешанный результат (PASS + FAIL + частичная) => итог 1
# ===========================================================================
out6="$(suite_run "refgroup:$WORK/refgroup/run.sh" "failgroup:$WORK/failgroup/run.sh" "ntgroup:$WORK/ntgroup/run.sh")"
rc6=$?
t_assert_rc "агрегатор: смешанный результат с FAIL => итог 1" 1 "$rc6"
grep -q 'FAIL' <<<"$out6" \
    && t_ok "агрегатор: в смешанном итоге FAIL не скрыт" \
    || t_fail "агрегатор: в смешанном итоге FAIL не скрыт" "FAIL не найден"

t_done
