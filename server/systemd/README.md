# systemd

Комплект использует ШТАТНЫЕ юниты пакетов для VPN-интерфейсов — собственных
демонов для VPN нет. С v1.5.0 (ТЗ7 §2.1) устанавливается ОДИН собственный
юнит менеджера для восстановления firewall при загрузке.

## Правильное соответствие служб (ТЗ7 §2.2)

- WireGuard: `wg-quick@wg0.service` — шаблон `wg-quick@.service` пакета
  wireguard-tools; включается и запускается установщиком (install.sh);
- AmneziaWG: `awg-quick@awg0.service` — шаблон `awg-quick@.service` пакета
  amneziawg; включается/запускается `wg-manager install-awg`, останавливается
  и отключается `wg-manager remove-awg`, состояние фиксируется/восстанавливается
  транзакциями restore/rollback (backup.sh: proto_unit_name).

  v1.4.1 ошибочно управлял awg0 чужим шаблоном wg-quick@ (экземпляр wg-quick для
  awg0) — исправлено по всему проекту (CLI, диагностика, backup/restore,
  rollback, тесты, документация).
  При установке AWG менеджер проверяет, что система действительно предоставляет
  шаблон `awg-quick@.service` (awg_unit_template_check): при его отсутствии
  установка AWG завершается понятной ошибкой ДО создания конфигурации и правил
  firewall — успех не сообщается, если AWG не может работать как служба.

## Юниты и drop-ins, поставляемые комплектом

Файлы этого каталога УСТАНАВЛИВАЮТСЯ в систему сценарием install.sh:

- `wg-manager-firewall.service` → `/etc/systemd/system/wg-manager-firewall.service`
  (включается вместе с установкой). Type=oneshot; на каждой загрузке выполняет
  `/usr/local/sbin/wg-manager firewall boot` — повторное применение
  СОХРАНЁННОЙ конфигурации firewall (`/etc/wg-manager/firewall.ruleset`,
  пишется при каждом успешном `wg-manager firewall apply`). Порядок запуска
  (ТЗ7 §2.1.2): `After=network-online.target` (сеть доступна) →
  `Before=wg-quick@wg0.service awg-quick@awg0.service` (firewall восстановлен
  ДО VPN). Идемпотентен (add table + flush table + полный блок — только
  собственная таблица inet wgmanager (сброс ВСЕГО ruleset НЕ используется); чужие
  таблицы не затрагиваются).
- `50-wg-manager.conf` → drop-in `/etc/systemd/system/wg-quick@wg0.service.d/50-wg-manager.conf`
  (установка WG) и `/etc/systemd/system/awg-quick@awg0.service.d/50-wg-manager.conf`
  (создаётся `wg-manager install-awg`, снимается `wg-manager remove-awg`).
  Содержит `Requires=wg-manager-firewall.service` + `After=...` — VPN-юнит
  не запускается, если восстановление firewall завершилось ошибкой (ТЗ7
  §2.1.7: без обязательных правил маршрутизации, NAT и изоляции VPN не
  поднимается).

После установки/изменения юнитов выполняется `systemctl daemon-reload`
(установщиком и командами install-awg/remove-awg).

Перезагрузка конфигурации WG без разрыва сессий (штатный механизм юнита):
`systemctl reload wg-quick@wg0`.
