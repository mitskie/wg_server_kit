# VPN Server Kit v1.5.8

Автономный терминальный менеджер WireGuard и AmneziaWG для **Ubuntu Server 24.04/26.04 LTS**.
Управление — только CLI/SSH; веб-интерфейсы, Docker и лишние службы не используются.

## Возможности

- Установка WireGuard на чистую Ubuntu Server 24.04/26.04 LTS (идемпотентный `install.sh`).
- Опциональная установка AmneziaWG из официального PPA (`wg-manager install-awg`).
- Управление клиентами: `add` / `list` / `show` / `renew` / `disable` / `enable` / `remove` / `rebuild`.
- Генерация ключей на сервере; приватные ключи клиентов **не хранятся** постоянно.
- Выдача конфигов: `--stdout` (файл по SSH) или QR-код (`qrencode`, содержит приватный ключ!).
- Firewall nftables в собственной таблице `inet wgmanager`: запреты раньше разрешающих,
  stateless-запреты (нельзя обойти через conntrack), чужие таблицы не трогаются;
  восстановление после перезагрузки — юнит `wg-manager-firewall.service`.
- Транзакционность: реестр (источник истины) ↔ постоянный конфиг ↔ runtime согласованы;
- при любой ошибке — откат с проверкой; прерванные операции восстанавливаются по журналу.
- Шифрованные резервные копии: AES-256-CTR + PBKDF2-SHA256 (диапазон итераций
  100000..5000000, проверка ДО выполнения) + HMAC-SHA256 (проверка подлинности
  ДО расшифровки и распаковки).
- Транзакционное восстановление: фиксация полного исходного состояния (по
  ПОЛНОМУ каноническому перечню целей: файлы, runtime, systemd-юниты
  wg-quick@wg0/awg-quick@awg0, firewall), журнал до всех обязательных этапов
  (файлы → согласованность → runtime → firewall), полный откат при любом сбое
  (включая возврат ранее существовавших файлов, исходного runtime и исходного
  enable/mask-состояния юнитов — по областям постоянной/runtime), восстановление
  после SIGKILL и ПОСЛЕ перезагрузки (журнал и staging — в постоянном хранилище
  /var/lib/wg-manager); файл,
  отсутствующий в backup, после успешного restore отсутствует (включая
  AWG-файлы и остановку их runtime).
- Диагностика `wg-manager diagnose` (read-only, статусы OK/WARNING/ERROR/NOT INSTALLED).

## Быстрый старт

```bash
sudo bash server/install.sh            # установка WireGuard + firewall + юнит восстановления
sudo wg-manager install-awg --generation auto  # (необязательно) AWG; выбор по возможностям ядра
sudo wg-manager add wg phone1 --stdout > phone1.conf   # конфиг клиента в файл
sudo wg-manager add wg phone2 --qr                      # QR-код для мобильного клиента
sudo wg-manager diagnose
```

Подробная установка и настройка: [docs/INSTALLATION.md](docs/INSTALLATION.md).
Поколения AWG: [docs/AMNEZIAWG_GENERATIONS.md](docs/AMNEZIAWG_GENERATIONS.md).
Практическая настройка параметров AWG и клиентских профилей:
[docs/AMNEZIAWG_CONFIGURATION.md](docs/AMNEZIAWG_CONFIGURATION.md).
Сетевая архитектура и firewall: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/FIREWALL.md](docs/FIREWALL.md).
Модель ключей: [docs/SECURITY.md](docs/SECURITY.md). Резервные копии: [docs/BACKUP_RESTORE.md](docs/BACKUP_RESTORE.md).

## Сетевая архитектура (по согласованию)

| Параметр | WireGuard | AmneziaWG |
|---|---|---|
| Интерфейс | `wg0` | `awg0` |
| UDP-порт | `51873` | `51874` |
| Подсеть | `10.77.77.0/24` | `10.77.78.0/24` |
| Адрес сервера | `10.77.77.1` | `10.77.78.1` |

- Клиентский IPv4-трафик по умолчанию идёт через VPN (`AllowedIPs = 0.0.0.0/0`).
- `PersistentKeepalive` по умолчанию **не задаётся** (строка отсутствует в конфиге).
- `DNS` в клиентском профиле необязателен; пустое значение → строка DNS отсутствует.
- Клиенты не имеют доступа друг к другу; маршрутизация wg0 ↔ awg0 запрещена.
- IPv6 внутри VPN не используется; **IPv6-трафик клиента через VPN не защищён**
  (см. docs/SECURITY.md, «IPv6»).

## Состав комплекта

```
server/wg-manager          — единый CLI-менеджер
server/install.sh         — установка на Ubuntu Server 24.04/26.04 LTS
server/upgrade.sh         — обновление только CLI/библиотек без рестарта VPN
server/lib/*.sh            — библиотеки (common, wireguard, amneziawg, firewall,
                             clients, backup, diagnostics)
server/systemd/            — юнит wg-manager-firewall.service и drop-in
                             50-wg-manager.conf (устанавливаются install.sh)
tests/{static,unit,integration,network}/ — автоматические тесты (см. tests/README.md)
docs/                      — документация и отчёты (исследование, тестирование, приёмка)
```

## Справка и коды выхода

`sudo wg-manager help` — полный синтаксис. Коды выхода: `0` — успех; `1` — ошибка операции
(состояние откачено или не менялось); `2` — ошибка аргументов; `3` — критично: откат не удался,
состояние неизвестно; `4` — отсутствует необходимый компонент.
