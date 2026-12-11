# Тесты vpn-server-kit

Группы тестов и порядок запуска (`bash tests/run_all.sh`):

| Группа | Что проверяет | Требования |
|---|---|---|
| `static` | bash -n, ShellCheck, права, отсутствие секретов/eval/flush ruleset, отсутствие живого `wg-quick@awg0`, содержимое юнита wg-manager-firewall.service и drop-in 50-wg-manager.conf (ТЗ7 §2.1/§2.2), структура | bash, shellcheck (опционально) |
| `unit` | CLI и аргументы, PersistentKeepalive, реестр, IP/DNS/AllowedIPs, AWG-параметры, криптосхема, PBKDF2, откат файлового уровня; ТЗ7: имена юнитов (awg-quick@awg0), шаблон awg-quick@.service, персистентные пути, реентерабельность/конкуренция wgm_lock | root или userns (`unshare -Urn`), wg, wg-quick, openssl, awg/awg-quick (для AWG-тестов) |
| `integration` | полный жизненный цикл, транзакции, откат после SIGKILL/обрыва выдачи, блокировки, backup/restore end-to-end, враждебные архивы; транзакционность restore (SIGKILL в 6 точках, AWG-сценарий, откат при ошибке этапа, границы PBKDF2, временные файлы restore, сигналы); ТЗ4 §1–§4 (канонический перечень целей, RC_STATE, журнал без staging, безопасный временный файл); **ТЗ7: remove --yes без TTY, персистентность firewall (сохранение ruleset, boot после потери таблицы, идемпотентность, безопасный отказ без конфигурации), правила AWG/WG при with/without-awg, сериализация лока, remove-awg при ручном запуске; отказ `nft -c` при удалении AWG (конфиг, drop-in и предыдущий boot-ruleset сохраняются); персистентный staging/журнал restore в /var/lib/wg-manager** | то же + tar, nft (обязательный этап firewall restore) |
| `systemd` | **ТЗ6 (v1.4.1) + ТЗ5 (v1.4.0): восстановление исходного состояния systemd-юнитов при откате restore с РАЗДЕЛЬНОЙ обработкой постоянной (/etc) и runtime (/run) областей** — матрица enable-состояний wg-quick@wg0/**awg-quick@awg0** (исправленное имя юнита AWG, ТЗ7 §2.2; включая runtime-варианты, masked/static/not-found, linked/alias), §8.1 enabled-runtime, §8.2 masked-runtime, §8.3 безопасный отказ до изменений для linked/alias, §8.4 ошибки операций по фактическому состоянию, §8.5 RC_STATE-блокировки, старый формат журнала, отсутствие systemctl. **ТЗ7 (v1.5.0): безопасное remove-awg — сценарии A (юнит active: stop с проверкой факта, отключение, перенос конфига, снятие drop-in, firewall без AWG), B (ручной запуск: остановка awg-quick down/ip link del, исчезновение интерфейса), C (неостанавливаемый интерфейс: удаление ПРЕРЫВАЕТСЯ rc=1, конфигурация/правила НЕ удаляются), D (неудачный stop службы); drop-in awg-quick@awg0 (Requires=wg-manager-firewall.service) устанавливается/снимается; awg_unit_template_check (list-unit-files)**. Единственная подмена — mock systemctl (+ моки awg-quick/ip ТОЛЬКО в сценарии «неостанавливаемый интерфейс») | root или userns, wg, wg-quick, openssl, tar, nft |
| `network` | реальное поведение nftables на живом сетевом стеке (netns): изоляция, NAT, conntrack, порядок правил, несколько base chains; явные NOT TESTED по позициям ТЗ3 §6 | то же + nft, ip, ping, python3 |
| `aggregator` | самотесты средства агрегирования (итоговые коды 0/1/77, честные сводки) | bash |

Итоговые коды: 0 — полный успех всех групп; 1 — есть FAIL; 77 — полноценное
тестирование НЕ состоялось (группы частично пропущены; выводится явно).

Правила честности результатов (ТЗ2):
- PASS ставится только по фактическому результату команды;
- если окружение не позволяет провести испытание — фиксируется SKIP/NOT TESTED с указанием причины;
- тесты отказов (сбой генерации ключа, read-only каталог) используют ИНЖЕКЦИЮ сбоя; функциональные проверки всегда выполняются реальными утилитами wg/awg/openssl;
- VPS-испытания (handshake, реальный интернет, reboot) выносятся в docs/ACCEPTANCE_VPS.md и в среде разработки не выполняются.
