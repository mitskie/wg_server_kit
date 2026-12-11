#!/usr/bin/env bash
# aggregator.sh — агрегатор результатов групп тестов (замечание №4 ТЗ3).
#
# Правила агрегирования:
#   группа:  rc=0  — полный прогон без FAIL/NOT TESTED/SKIP      -> PASS (полный)
#            rc=1  — есть FAIL                                     -> FAIL
#            rc=77 — полностью пропущенная либо частичная группа
#                    (NOT TESTED/SKIP присутствуют)                -> ЧАСТИЧНО/ПРОПУЩЕНО
#            иное  — аномальное завершение                        -> FAIL
#   итог:    любой FAIL  -> 1;  иначе любой 77 -> 77;  иначе 0.
# Итоговый код 77 НЕ означает успех: полноценное тестирование НЕ состоялось —
# это печатается явно. Сводка показывает PASS / FAIL / NOT TESTED / SKIP.
# shellcheck shell=bash disable=SC2034

AGG_FAILED=0
AGG_PARTIAL=0
AGG_FULL=0

# run_suite <name:script> [...] — запускает группы, печатает сводку,
# возвращает итоговый код набора (0/1/77)
run_suite() {
    local -a groups=("$@")
    (( ${#groups[@]} > 0 )) || { echo "run_suite: не задано ни одной группы" >&2; return 2; }
    local entry name script rc tmp result_line
    local -a summary_rows=()
    printf '===== Сводка тестов (PASS / FAIL / NOT TESTED / SKIP) =====\n'
    for entry in "${groups[@]}"; do
        name="${entry%%:*}"
        script="${entry#*:}"
        echo ""
        echo "===== Группа: $name ====="
        tmp="$(mktemp)"
        bash "$script" >"$tmp" 2>&1
        rc=$?
        cat "$tmp"
        result_line="$(grep -m1 '^RESULT ' "$tmp")"
        if [[ -z "$result_line" ]]; then
            result_line="RESULT $name RUN=0 PASS=0 FAIL=0 SKIP=0 NOTTESTED=0 (результат не получен)"
        fi
        local st
        case "$rc" in
            0)  st="PASS (полный)";      AGG_FULL=$(( AGG_FULL + 1 )) ;;
            1)  st="FAIL";               AGG_FAILED=$(( AGG_FAILED + 1 )) ;;
            77) st="ЧАСТИЧНО/ПРОПУЩЕНО"; AGG_PARTIAL=$(( AGG_PARTIAL + 1 )) ;;
            *)  st="FAIL (код $rc)";     AGG_FAILED=$(( AGG_FAILED + 1 )) ;;
        esac
        summary_rows+=("$(printf '%-12s %s  [%s]' "$name" "$result_line" "$st")")
        rm -f "$tmp"
    done
    echo ""
    echo "===== Итоговая сводка ====="
    local row
    for row in "${summary_rows[@]}"; do
        printf '%s\n' "$row"
    done
    echo ""
    if (( AGG_FAILED > 0 )); then
        echo "ИТОГ: FAIL — есть группы с ошибками (групп с ошибками: $AGG_FAILED). Полный успех НЕ достигнут."
        return 1
    fi
    if (( AGG_PARTIAL > 0 )); then
        echo "ИТОГ: НЕ ПОЛНЫЙ ПРОГОН — $AGG_PARTIAL группа(ы) выполнены частично или пропущены целиком (NOT TESTED/SKIP)."
        echo "ВНИМАНИЕ: полноценное тестирование НЕ состоялось — результаты неполные; итоговый код 77 не является успехом."
        return 77
    fi
    echo "ИТОГ: все группы выполнены полностью и без ошибок."
    return 0
}
