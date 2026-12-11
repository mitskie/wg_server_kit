#!/usr/bin/env bash
# harness.sh — лёгкий тестовый фреймворк (TAP-подобный вывод + журнал)
# Результаты: PASS / FAIL / SKIP (средство недоступно) / NOT TESTED (окружение не позволяет)
# shellcheck shell=bash disable=SC2034

TESTS_RUN=0; TESTS_PASS=0; TESTS_FAIL=0; TESTS_SKIP=0; TESTS_NOTTESTED=0
TEST_LOG="${TEST_LOG:?TEST_LOG not set}"
TEST_GROUP="${TEST_GROUP:-tests}"
mkdir -p "$(dirname "$TEST_LOG")"

_log_line() {
    printf '%s\n' "$*" >>"$TEST_LOG"
}

t_result() {
    # t_result <PASS|FAIL|SKIP|NOTTESTED> <имя> <детали>
    local status="$1" name="$2" details="${3:-}"
    TESTS_RUN=$(( TESTS_RUN + 1 ))
    local line
    case "$status" in
        PASS)      TESTS_PASS=$(( TESTS_PASS + 1 ));      line="ok" ;;
        FAIL)      TESTS_FAIL=$(( TESTS_FAIL + 1 ));      line="not ok" ;;
        SKIP)      TESTS_SKIP=$(( TESTS_SKIP + 1 ));      line="ok # SKIP" ;;
        NOTTESTED) TESTS_NOTTESTED=$(( TESTS_NOTTESTED + 1 )); line="ok # NOT TESTED" ;;
        *)         line="?" ;;
    esac
    printf '%s %d — %s [%s]\n' "$line" "$TESTS_RUN" "$name" "$TEST_GROUP"
    _log_line "$(printf '%s\t%s\t%s\t%s' "$status" "$name" "$details")"
    return 0
}

t_ok()        { t_result "PASS" "$1" "${2:-}"; }
t_fail()      { t_result "FAIL" "$1" "${2:-}"; }
t_skip()      { t_result "SKIP" "$1" "${2:-}"; }
t_notested()  { t_result "NOTTESTED" "$1" "${2:-}"; }

t_assert_eq() {
    # t_assert_eq <имя> <ожидание> <факт>
    if [[ "$2" == "$3" ]]; then
        t_ok "$1"
    else
        t_fail "$1" "ожидалось: '$2'; получено: '$3'"
    fi
}

t_assert_ne() {
    if [[ "$2" != "$3" ]]; then
        t_ok "$1"
    else
        t_fail "$1" "значения совпали ('$2'), ожидалось различие"
    fi
}

t_assert_rc() {
    # t_assert_rc <имя> <ожидаемый rc> <фактический rc>
    if [[ "$2" == "$3" ]]; then
        t_ok "$1"
    else
        t_fail "$1" "ожидался rc=$2, получен rc=$3"
    fi
}

t_assert_file_contains() {
    # t_assert_file_contains <имя> <файл> <подстрока>
    if grep -qF "$3" "$2" 2>/dev/null; then
        t_ok "$1"
    else
        t_fail "$1" "файл $2 не содержит '$3'"
    fi
}

t_assert_file_not_contains() {
    if grep -qF "$3" "$2" 2>/dev/null; then
        t_fail "$1" "файл $2 содержит '$3' (не должен)"
    else
        t_ok "$1"
    fi
}

t_done() {
    printf '\n== %s: RUN=%d PASS=%d FAIL=%d SKIP=%d NOT TESTED=%d ==\n' \
        "$TEST_GROUP" "$TESTS_RUN" "$TESTS_PASS" "$TESTS_FAIL" "$TESTS_SKIP" "$TESTS_NOTTESTED"
    _log_line "$(printf 'SUMMARY\t%s\t%s\t%s\t%s\t%s\t%s' "$TESTS_RUN" "$TESTS_PASS" "$TESTS_FAIL" "$TESTS_SKIP" "$TESTS_NOTTESTED" "$TEST_GROUP")"
    # машиночитаемая строка для агрегатора (tests/lib/aggregator.sh)
    printf 'RESULT %s RUN=%d PASS=%d FAIL=%d SKIP=%d NOTTESTED=%d\n' \
        "$TEST_GROUP" "$TESTS_RUN" "$TESTS_PASS" "$TESTS_FAIL" "$TESTS_SKIP" "$TESTS_NOTTESTED"
    # Коды выхода группы (замечание №4 ТЗ3 — полностью пропущенная группа
    # больше не «пройдена»):
    #   1  — есть FAIL;
    #   77 — группа не выполнена полностью (NOT TESTED/SKIP присутствуют или
    #         ни одного теста не выполнено) — НЕ успех, а честный неполный прогон;
    #   0  — все выполненные тесты PASS и пропусков нет.
    if (( TESTS_FAIL > 0 )); then
        exit 1
    fi
    if (( TESTS_NOTTESTED > 0 || TESTS_SKIP > 0 || TESTS_RUN == 0 )); then
        exit 77
    fi
    exit 0
}

# ---------------------------------------------------------------------------
# Проверка средств окружения (без подмен: нет средства — честный NOT TESTED/SKIP)
# ---------------------------------------------------------------------------
ensure_root_or_userns() {
    # тесты менеджера запускаются от root; при отсутствии root пробуем userns
    if (( EUID == 0 )); then
        return 0
    fi
    if command -v unshare >/dev/null 2>&1 && unshare -Urn true 2>/dev/null; then
        exec unshare -Urn bash "$0" "$@"
    fi
    echo "SKIP: требуется root или user namespaces (unshare -Urn)" >&2
    exit 77
}

need_bin() {
    # need_bin <бинарник> <назначение> — при отсутствии помечает группу как SKIP
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "SKIP: не найдена утилита '$1' ($2) — все зависимые тесты будут пропущены" >&2
        MISSING_BIN=1
        return 1
    fi
    return 0
}
