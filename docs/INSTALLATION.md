# Установка на Ubuntu Server 24.04/26.04 LTS

Полная процедура с пояснениями каждого шага. Требования к VPS: Ubuntu Server 24.04 LTS или 26.04 LTS,
1 vCPU / 1 ГБ RAM достаточно, выделенный публичный IPv4, доступ по SSH.

## 0. Подготовка

Не закрывайте текущую SSH-сессию до конца установки. Желательно иметь доступ к
консоли восстановления VPS (через панель провайдера) на случай блокировки firewall —
комплект не трогает чужие правила и не меняет порт SSH, но аккуратность не помешает.

Проверьте, что apt имеет доступ к репозиториям Ubuntu (main):

```bash
sudo apt-get update
```

## 1. Получение и распаковка комплекта

Загрузите `vpn-server-kit-v1.5.8.zip` на сервер и проверьте контрольную сумму:

```bash
sha256sum -c vpn-server-kit-v1.5.8.zip.sha256
unzip -q vpn-server-kit-v1.5.8.zip
cd vpn-server-kit-v1.5.8
```

## Установка AmneziaWG (после базовой установки WireGuard)

Команда `sudo wg-manager install-awg --generation 3.1`:

- не добавляет PPA повторно, если активный источник Amnezia уже настроен;
- не скрывает вывод `apt-get`/`add-apt-repository`, поэтому причина ошибки видна в терминале;
- проверяет кандидаты `dkms`, `amneziawg-dkms`, `amneziawg-tools` и `amneziawg`, затем устанавливает их явно;
- проверяет статус DKMS именно для запущенного ядра, наличие `awg`/`awg-quick`, загрузку модуля и systemd-шаблон;
- для поколения 2.0/3.0/3.1 проверяет приём параметров временным AWG-интерфейсом до создания `awg0.conf`.

Установка пакетов сама по себе не означает, что интерфейс AWG поднят или клиент подключался: это отдельные проверки.

## 2. Установка WireGuard

```bash
sudo bash server/install.sh
```

Что делает установщик (по шагам, все действия идемпотентны):

1. Проверяет ОС (Ubuntu 24.04/26.04 LTS) и права root.
2. Копирует `wg-manager` в `/usr/local/sbin/` и библиотеки в `/usr/local/lib/wg-manager/lib/`.
3. Устанавливает пакеты `wireguard-tools nftables qrencode openssl` (уже установленные не трогает).
4. Определяет внешний интерфейс, внешний IP и фактический порт SSH; показывает их и
   запрашивает подтверждение. Если sshd слушает несколько портов — установка
   останавливается с инструкцией задать `SSH_PORT` вручную.
5. Записывает `/etc/wg-manager/wg-manager.env` (существующий не перезаписывает).
6. Создаёт `/etc/sysctl.d/99-wg-manager.conf` с `net.ipv4.ip_forward=1` и применяет.
7. Генерирует серверную пару ключей WireGuard и `wg0.conf`
   (существующий конфиг и ключи НЕ перезаписываются).
8. Инициализирует реестр клиентов `/etc/wg-manager/registry/wg.tsv`.
9. Применяет nftables-правила (`wg-manager firewall apply`): собственная таблица
   `inet wgmanager`, атомарно, с проверкой и откатом; при наличии чужих таблиц с
   input/forward-цепочками — запрос подтверждения. Применённый ruleset
   СОХРАНЯЕТСЯ в `/etc/wg-manager/firewall.ruleset` (постоянная конфигурация
   firewall — именно из неё восстанавливаются правила после перезагрузки).
10. Устанавливает юнит `wg-manager-firewall.service`
    (→ `/etc/systemd/system/`) и drop-in `wg-quick@wg0.service.d/50-wg-manager.conf`,
    выполняет `systemctl daemon-reload`, включает юнит и запускает его (проверка
    boot-пути сразу при установке). Юнит повторно применяет сохранённый ruleset
    на КАЖДОЙ загрузке: сеть (network-online) → firewall → `wg-quick@wg0` (и
    `awg-quick@awg0` после install-awg). Drop-in с `Requires=` не даёт запустить
    VPN, если восстановление firewall завершилось ошибкой.
11. Включает и запускает `wg-quick@wg0` (systemd; запуск после перезагрузки).

Повторный запуск безопасен: ключи не перезаписываются, клиенты не теряются,
peer'ы не дублируются, firewall не перезаписывает чужие таблицы.

## 3. Первичная проверка после установки (обязательный минимум)

Выполните ровно в этом порядке (подробная матрица — docs/ACCEPTANCE_VPS.md):

```bash
sudo wg-manager status          # wg0 поднят, порт 51873, firewall применён
sudo wg-manager diagnose        # без ERROR; обратите внимание на блок Firewall:
                                #   сохранённая конфигурация присутствует,
                                #   юнит wg-manager-firewall.service: enabled,
                                #   drop-in wg-quick@wg0 на месте
systemctl is-enabled wg-manager-firewall.service   # ожидается: enabled
systemctl status wg-manager-firewall.service --no-pager   # active (exited)
nft list table inet wgmanager | head -20   # цепочки input/forward/nat с правилами
sudo wg-manager add wg test1 --stdout > test1.conf   # проверка выдачи конфига
sudo wg-manager remove wg test1 --yes      # удаление без запроса (проверка --yes)
```

Откройте ВТОРУЮ SSH-сессию и убедитесь, что доступ сохранился.

Проверка после перезагрузки (см. также docs/ACCEPTANCE_VPS.md §9):

```bash
sudo reboot
# после загрузки:
systemctl status wg-manager-firewall.service --no-pager  # активен от загрузки
nft list table inet wgmanager | head -20                  # правила ВОССТАНОВЛЕНЫ
systemctl is-active wg-quick@wg0                          # active (запущен ПОСЛЕ firewall)
sudo wg-manager diagnose
```

## 4. Добавление клиентов

Конфиг в файл на локальном компьютере (нужен только ssh/scp на вашей стороне):

```bash
sudo wg-manager add wg phone1 --stdout > phone1.conf    # на локальной машине через ssh
```

QR-код для мобильного клиента (содержит приватный ключ — секрет!):

```bash
sudo wg-manager add wg phone2 --qr
```

Необязательные параметры:

```bash
sudo wg-manager add wg laptop1 \
    --ip 10.77.77.10 \
    --dns 1.1.1.1,8.8.8.8 \
    --allowed-ips 0.0.0.0/0 \
    --keepalive 25
```

- `--ip` — ручной адрес (по умолчанию автоматический из подсети 10.77.77.0/24);
- `--dns` — DNS в клиентском конфиге (необязателен; без него строки DNS не будет);
- `--allowed-ips` — маршруты клиента (по умолчанию `0.0.0.0/0` — весь IPv4-трафик);
- `--keepalive` — PersistentKeepalive (по умолчанию НЕ задаётся вообще).

## 5. Установка AmneziaWG (необязательно)

Требования: заголовки текущего ядра (`linux-headers-$(uname -r)` устанавливаются
автоматически), возможность загрузки сторонних модулей ядра (определяется фактической
загрузкой, не названием виртуализации) и доступ к PPA `ppa:amnezia/ppa`.

```bash
sudo wg-manager install-awg --generation auto
```

Шаги (официальный путь из README amneziawg-linux-kernel-module):
`apt install software-properties-common python3-launchpadlib gnupg2 linux-headers-$(uname -r)`
→ `add-apt-repository ppa:amnezia/ppa` → `apt-get install amneziawg` → проверка
`awg`/`awg-quick`/`modinfo`/`modprobe amneziawg` → **проверка, что система
предоставляет шаблон юнита `awg-quick@.service`** (при отсутствии — установка
завершается понятной ошибкой ДО создания конфигурации и правил firewall) →
capability probe поколений 3.1 → 3.0 → 2.0 → 1.0 и генерация параметров выбранного профиля →
создание `awg0.conf` → применение firewall с портом AWG →
`systemctl enable --now awg-quick@awg0` → установка drop-in
`awg-quick@awg0.service.d/50-wg-manager.conf` (AWG не запускается без
firewall после перезагрузки).

Выбор поколения можно задать явно: `--generation 1.0`, `1.5`, `2.0`, `3.0` или `3.1`.
`1.5` поддерживает необязательное клиентское поле CPS `I1`; `2.0` и новее — цепочку `I1`–`I5`;
их значения задаются в `/etc/wg-manager/awg-params` (поля `i1`…`i5`).
Поколения 2.0/3.x требуют соответствующих возможностей AWG kernel module и
`awg-tools`; проверка выполняется созданием временного интерфейса и удалением
его после проверки. `auto` выбирает максимальную поддерживаемую версию.

Профиль уже установленного AWG автоматически не меняется. Для осознанной
миграции после `remove-awg` используйте `install-awg --generation 3.1 --reset-profile`
(перед этим создайте backup и будьте готовы повторно выдать конфиги всем клиентам).
Подробная процедура описана в [AMNEZIAWG_GENERATIONS.md](AMNEZIAWG_GENERATIONS.md);
практическая настройка параметров и обновление клиентских профилей — в
[AMNEZIAWG_CONFIGURATION.md](AMNEZIAWG_CONFIGURATION.md).

Смена параметров
может сделать ранее выданные клиентские конфиги несовместимыми. Для профиля
2.0/3.x требуется совместимый AmneziaWG-клиент. Обычный WireGuard-клиент
не поддерживает AWG-параметры.

**При любой ошибке WireGuard продолжает работать без изменений.** Конфиги WG не
трогаются; диагностика объясняет причину; повторная попытка безопасна.
Клиенты AWG: `sudo wg-manager add awg phone3 --qr`.

Подробное описание отличий профилей, CPS-полей и ограничений совместимости:
[AMNEZIAWG_GENERATIONS.md](AMNEZIAWG_GENERATIONS.md).

## 6. Приёмочные испытания

Перед вводом в эксплуатацию выполните [docs/ACCEPTANCE_VPS.md](ACCEPTANCE_VPS.md)
(изоляция подсетей, peer-to-peer, NAT, SSH, reboot, backup/restore).

## Частые вопросы по установке

**Старый wg0.conf уже есть** — установщик не перезаписывает его: для импорта
существующей установки перенесите peer'ы в реестр вручную или начните с чистого
конфига. См. [UPGRADE_1.0.0_to_1.1.0.md](UPGRADE_1.0.0_to_1.1.0.md).

**nftables-таблица не применяется** — проверьте `nft list ruleset` и журнал
`journalctl`; менеджер не применяет правила при неизвестном SSH-порте и не
изменяет чужие таблицы без подтверждения.

**AWG не ставится** — типичная причина: провайдер не позволяет загрузку модулей
ядра или нет заголовков. `wg-manager diagnose` покажет точную причину;
WireGuard работает независимо.

**Удаление AmneziaWG** — `sudo wg-manager remove-awg [--purge-packages] [--yes]`:
менеджер останавливает службу `awg-quick@awg0` И интерфейс awg0 (в т.ч.
запущенный вручную, вне systemd — через `awg-quick down`); если остановить
интерфейс не удалось, удаление ПРЕРЫВАЕТСЯ ошибкой, а конфигурация и правила
firewall сохраняются (они нужны работающему интерфейсу). Правила AWG исчезают
из firewall, правила WG не затрагиваются.
