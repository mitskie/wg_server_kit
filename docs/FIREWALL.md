# Firewall (nftables)

## Принципы

1. Менеджер владеет **только собственной таблицей** `inet wgmanager`
   (имя настраивается `FIREWALL_TABLE` в `wg-manager.env`).
2. `flush ruleset` не используется. Чужие таблицы не создаются, не изменяются
   и не удаляются.
3. Цепочки имеют `policy accept`: таблица добавляет только запреты и NAT,
   не влияя на служебный и чужой трафик сервера.
4. **Запреты стоят раньше разрешающих** (исправление дефекта v1.0.0):
   в nftables первое совпавшее терминальное правило (`accept`/`drop`) завершает
   обработку цепочки — «разрешить wg0→WAN» перед запретами делало бы запреты
   недостижимыми для уже принятых пакетов.
5. Запреты **не содержат условия ct state**: они срабатывают и для новых, и для
   установленных соединений (обход через существующие conntrack-состояния
   невозможен).
6. Семантика нескольких base chains: `accept` в одной base chain НЕ финален —
   пакет продолжает обход цепочек с большим приоритетом того же hook, и `drop`
   там снимает его (проверено реальным трафиком; см. tests/network). Поэтому
   при обнаружении чужих таблиц с input/forward-цепочками менеджер останавливается
   и запрашивает подтверждение: чужие правила могут фильтровать VPN-трафик так же,
   как и наши — их запреты мы не можем и не должны переопределять.
7. (v1.5.0, ТЗ7 §2.1) **Восстановление после перезагрузки**: применённый ruleset
   сохраняется в постоянную конфигурацию менеджера
   `/etc/wg-manager/firewall.ruleset` (0600) и повторно применяется на КАЖДОЙ
   загрузке юнитом `wg-manager-firewall.service` — см. следующий раздел.
8. (v1.5.0, ТЗ7 §2.5) `firewall apply|remove|boot` выполняются под ОБЩЕЙ
   блокировкой менеджера (как restore/install-awg/remove-awg) — параллельное
   изменение firewall двумя процессами исключено.

## Правила (сгенерированный набор)

Просмотр без применения: `sudo wg-manager firewall ruleset [--with-awg|--without-awg]`.

```
table inet wgmanager {
    chain input_mgmt {
        type filter hook input priority filter; policy accept;
        udp dport 51873 counter accept comment "wg-manager: WireGuard handshake"
        tcp dport 2222  counter accept comment "wg-manager: SSH"        # фактический порт SSH
        udp dport 51874 counter accept comment "wg-manager: AmneziaWG handshake"   # только если AWG установлен
    }
    chain forward_vpn {
        type filter hook forward priority filter; policy accept;
        # ---- запреты (раньше разрешающих; без ct state) ----
        iifname "wg0"  oifname "wg0"  counter drop comment "no WG peer-to-peer"
        iifname "awg0" oifname "awg0" counter drop comment "no AWG peer-to-peer"
        iifname "wg0"  oifname "awg0" counter drop comment "no WG-to-AWG routing"
        iifname "awg0" oifname "wg0" counter drop comment "no AWG-to-WG routing"
        iifname "wg0"  ip daddr { 192.169.10.0/24, 192.168.1.0/24 } counter drop comment "WG: protected LAN blocked"
        iifname "awg0" ip daddr { 192.169.10.0/24, 192.168.1.0/24 } counter drop comment "AWG: protected LAN blocked"
        iifname "wg0"  ip daddr 10.77.77.0/24 counter drop comment "WG: no routing into VPN subnet"
        iifname "awg0" ip daddr 10.77.78.0/24 counter drop comment "AWG: no routing into VPN subnet"
    }
    chain postrouting_vpn {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.77.77.0/24 oifname "<WAN>" counter masquerade comment "wg-manager: NAT WG"
        ip saddr 10.77.78.0/24 oifname "<WAN>" counter masquerade comment "wg-manager: NAT AWG"
    }
}
```

Счётчики `counter` на правилах — доказательство срабатывания: `wg-manager firewall status`
и `wg-manager diagnose` показывают их значения.

## Восстановление правил после перезагрузки (v1.5.0, ТЗ7 §2.1)

Механизм (устанавливается `install.sh`):

1. `wg-manager firewall apply` применяет ruleset (атомарная транзакция `nft -f`,
   проверка `nft -c` до и таблицы после) и СОХРАНЯЕТ его в
   `/etc/wg-manager/firewall.ruleset` — постоянную конфигурацию firewall
   (права 0600, атомарная запись tmp+rename). При неудаче применения сохранённый
   файл НЕ меняется (соответствует последнему подтверждённому состоянию);
   правила восстанавливаются из НЕЁ, а не из временных файлов /run.
2. Юнит `wg-manager-firewall.service` (Type=oneshot, RemainAfterExit=yes)
   на КАЖДОЙ загрузке выполняет `/usr/local/sbin/wg-manager firewall boot` —
   повторное применение сохранённого ruleset (`nft -c` → `nft -f` → проверка).
   Порядок запуска (ТЗ7 §2.1.2): `After=network-online.target` (сеть доступна) →
   firewall восстановлен → `Before=wg-quick@wg0.service awg-quick@awg0.service`
   (VPN запускается только после firewall).
3. Drop-ins `/etc/systemd/system/wg-quick@wg0.service.d/50-wg-manager.conf`
   и `/etc/systemd/system/awg-quick@awg0.service.d/50-wg-manager.conf`
   (второй создаётся `install-awg`, снимается `remove-awg`) содержат
   `Requires=wg-manager-firewall.service`: при неудаче восстановления firewall
   VPN **не запускается** — не поднимается без обязательных правил
   маршрутизации, NAT и изоляции (ТЗ7 §2.1.7).
4. Идемпотентность: паттерн `add table` + `flush table` + полный блок —
   повторное применение (в т.ч. дважды за загрузку) не дублирует правила;
   обрабатывается только собственная таблица `inet wgmanager`, чужие таблицы
   не затрагиваются, `flush ruleset` НЕ используется.
5. `wg-manager firewall remove` удаляет таблицу И сохранённую конфигурацию —
   после сознательного снятия правил их восстановление при загрузке не должно
   происходить (запуск VPN без правил заблокирован падением юнита + `Requires=`).
6. `firewall boot` без сохранённой конфигурации — безопасный отказ (код 1):
   юнит завершается ошибкой, VPN не стартует.

Правила AWG не остаются после `remove-awg` и не теряются правила WG при
изменении конфигурации AWG: каждое применение генерирует ruleset ЦЕЛИКОМ в
режиме `auto`/`with-awg`/`without-awg` и сохраняет его (ТЗ7 §2.1.9).

Восстановление после `reboot` проверяется приёмочными испытаниями
(docs/ACCEPTANCE_VPS.md §9; в стенде разработки реальная перезагрузка
невозможна — см. docs/reports/TEST_REPORT.md, честный список NOT TESTED).

## Применение и откат

```
sudo wg-manager firewall apply [--force] [--with-awg|--without-awg]
sudo wg-manager firewall status
sudo wg-manager firewall remove
sudo wg-manager firewall boot     # повторное применение СОХРАНЁННОЙ конфигурации
                                  # (юнит wg-manager-firewall.service при загрузке;
                                  # вручную — для проверки/восстановления)
```

- `apply`: определяет SSH-порт (конфиг → слушающие порты sshd → sshd_config; при
  неизвестном — отказ), WAN-интерфейс; делает снимок текущей таблицы (если есть);
  проверяет набор `nft -c`; применяет **единой атомарной транзакцией** `nft -f`
  (паттерн `add table` + `flush table` + полный блок — идемпотентен, не дублирует
  правила при повторном запуске); проверяет таблицу после применения; сохраняет
  применённый ruleset в `/etc/wg-manager/firewall.ruleset` (постоянная конфигурация).
- Ошибка применения → восстановление снимка (проверяемое) либо удаление
  частично созданной таблицы; неуспех отката — код выхода 3.
- `remove` удаляет только нашу таблицу и сохранённую конфигурацию.
- `boot` — без интерактивных запросов: применяет сохранённый ruleset с
  проверками; безопасный отказ (код 1) при его отсутствии/повреждении.
- `apply`/`remove`/`boot` сериализованы общей блокировкой менеджера (ТЗ7 §2.5).

## Взаимодействие с другими firewall

- Если на сервере есть другие nftables-таблицы с input/forward-цепочками (в т.ч.
  созданные awg-quick), менеджер сообщит о них и потребует подтверждения при
  `apply`. Их правила могут как разрешать, так и запрещать VPN-трафик; менеджер
  не переопределяет чужие решения.
- UFW/iptables-nft: если используются, их таблицы будут обнаружены тем же механизмом.
- Повторная установка (`install.sh`) не меняет чужие правила.

## Что НЕ гарантируется

- **Менеджер НЕ является ограничительным firewall всего сервера** (ТЗ7 §3):
  входящая цепочка `input_mgmt` имеет `policy accept` — менеджер управляет
  ТОЛЬКО собственными правилами VPN (запреты маршрутизации, NAT, изоляция
  клиентов) и не гарантирует закрытие остальных входящих портов VPS. Для
  ограничения остальных портов требуется отдельная настройка firewall
  провайдера (security group / облачный firewall) или осознанно настроенная
  политика хоста; правила менеджера не выдают себя за полную защиту сервера.
  Реализация ограничительной политики INPUT (если будет согласована) —
  отдельное изменение с проверкой сохранности SSH-доступа и защитой от
  блокировки администратора; молча не вводится.
- Правила `input_mgmt` (accept) не «пробивают» чужие запреты: accept не финален
  между цепочками. Если чужой firewall запрещает порт 51873 — VPN-рукопожатия не
  будет; решается конфигурацией того firewall.
- Полное поведение FORWARD/NAT проверяется приёмочными испытаниями на VPS
  (docs/ACCEPTANCE_VPS.md); в тестовом стенде разработки forwarding был
  ограничен контейнером — см. docs/reports/TEST_REPORT.md (честный список NOT TESTED).
