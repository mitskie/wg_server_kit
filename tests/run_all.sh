#!/usr/bin/env bash
# run_all.sh — последовательный запуск всех групп тестов со сводкой.
# Агрегирование и итоговые коды — tests/lib/aggregator.sh (замечание №4 ТЗ3):
#   0 — все группы выполнены полностью и без ошибок;
#   1 — есть FAIL;
#   77 — полноценное тестирование НЕ состоялось (группы частично пропущены).
# Требования к окружению см. tests/README.md и docs/TESTING.md.
# shellcheck shell=bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=lib/aggregator.sh
. "$SCRIPT_DIR/lib/aggregator.sh"

run_suite \
    "static:$SCRIPT_DIR/static/run_static_checks.sh" \
    "unit:$SCRIPT_DIR/unit/run_unit_tests.sh" \
    "integration:$SCRIPT_DIR/integration/run_integration_tests.sh" \
    "systemd:$SCRIPT_DIR/systemd/run_systemd_restore_tests.sh" \
    "network:$SCRIPT_DIR/network/run_network_tests.sh" \
    "aggregator:$SCRIPT_DIR/aggregator/run_aggregator_selftests.sh"
exit $?
