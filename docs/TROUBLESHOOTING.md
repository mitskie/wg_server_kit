# Типовые неисправности

## Диагностика всегда начинается отсюда

```bash
sudo wg-manager diagnose
```

Статусы: OK / WARNING / ERROR / NOT INSTALLED; код выхода 1 при наличии ERROR.
Диагностика read-only и не изменяет конфигурацию.

## Клиент не подключается (handshake нет)

1. `sudo wg-manager diagnose` — интерфейс поднят? порт слушается? firewall применён?
2. Проверьте, разрешён ли UDP-порт у провайдера и в firewall VPS. Если меняете
   `WG_PORT` или `AWG_PORT` в `/etc/wg-manager/wg-manager.env`, выполните
   `sudo wg-manager rebuild wg` или `sudo wg-manager rebuild awg` для
   соответствующего протокола, затем `sudo wg-manager firewall apply`.
3. После смены порта обновите `Endpoint` в клиентских профилях или выдайте
   новые профили. Клиент должен подключаться к актуальному UDP-порту.
4. Проверьте совпадение публичного ключа сервера, Endpoint и порта в профиле;
   время на устройствах должно быть синхронизировано.
5. Для AWG используйте совместимый AmneziaWG-клиент, поддерживающий выбранное
   поколение (1.0, 1.5, 2.0, 3.0 или 3.1). Обычный WireGuard-клиент не
   обрабатывает параметры AWG.

## Реестр и конфиг рассогласованы

Причины: ручное редактирование, прерванная операция (менеджер сам восстанавливает
состояние, но проверьте), редактирование конфига. Решение:

```bash
sudo wg-manager rebuild wg      # конфиг перерисовывается из реестра и применяется
sudo wg-manager rebuild awg
```

## Прерванная операция / зависший журнал

Если предыдущая команда была убита (обрыв SSH, kill -9), следующий запуск
менеджера восстановит состояние из резервных копий и сообщит об этом в stderr.
Проверка: `sudo wg-manager diagnose` предупредит о журнале; `wg-manager list`
завершит восстановление.

## RC_STATE=3 после restore: ручное восстановление (ТЗ5 §7/§13.11 + ТЗ6 §10)

Код 3 означает: откат незавершённого restore НЕ удался полностью — состояние
системы НЕИЗВЕСТНО. Менеджер сохранил журнал транзакции
(`/var/lib/wg-manager/journal.active`) и staging-каталог (`stage=` в журнале),
**заблокировал изменяющие операции** (add/remove/renew/disable/enable/rebuild/
restore/backup и т.п. завершаются кодом 3, пока журнал активен); read-only
`status` и `diagnose` доступны.

Порядок ручного восстановления:

```bash
# 1. Оценка: что не восстановлено (сообщается в stderr при коде 3)
sudo wg-manager diagnose        # журнал restore, staging, исходные состояния
sudo cat /var/lib/wg-manager/journal.active   # targets=, runtime_*, unit_state_*

# 2. Файлы: сверьте каждый из targets= с ожидаемым (содержимое/права/
#    отсутствие); при необходимости верните из внешней резервной копии

# 3. Runtime интерфейсов: должно выполняться runtime_wg/runtime_awg из журнала
wg show wg0 2>/dev/null || true
awg show awg0 2>/dev/null || true
# если исходно работали, но не подняты:
sudo systemctl start wg-quick@wg0        # или awg-quick up awg0 / wg-quick up wg0 вручную
# если исходно НЕ работали, но подняты — остановите

# 4. Состояние systemd-юнитов: верните unit_state_wg/unit_state_awg из журнала.
#    ВАЖНО (v1.4.1): области постоянная (/etc) и runtime (/run) различаются —
#    команда без --runtime действует ТОЛЬКО на постоянную область, с --runtime —
#    ТОЛЬКО на runtime. Сверяйте фактический токен ПОСЛЕ каждой команды.
systemctl is-enabled wg-quick@wg0 awg-quick@awg0
sudo systemctl enable           wg-quick@wg0   # если в журнале enabled
sudo systemctl enable --runtime wg-quick@wg0   # если в журнале enabled-runtime
sudo systemctl disable          wg-quick@wg0   # если disabled (и затем проверка:
sudo systemctl disable --runtime  wg-quick@wg0   #  остаток enabled-runtime — тоже снять)
sudo systemctl mask             awg-quick@awg0  # если masked
sudo systemctl mask --runtime    awg-quick@awg0  # если masked-runtime
# если юнит в «чужой» области: снимите маску/включение ИМЕННО в той области:
sudo systemctl unmask           awg-quick@awg0  # снятие постоянной маски
sudo systemctl unmask --runtime   awg-quick@awg0  # снятие runtime-маски
# static/indirect/generated/transient/not-found — юнит НЕ трогайте

# 5. Firewall: при fw_applied=1 сверьте таблицу (wg-manager firewall status)

# 6. Снимите блокировку (ТОЛЬКО после устранения расхождений)
sudo rm /var/lib/wg-manager/journal.active   # постоянное хранилище (ТЗ7 2.6)
sudo wg-manager diagnose                # изменяющие операции разблокированы
```

Особые случаи:

- **Журнал без staging-каталога** (stage= в журнале указывает на
  несуществующий каталог): исходное состояние файлов подтвердить нельзя —
  восстановите файлы из внешней копии по перечню targets=, затем пункты 3–6.
- **Журнал СТАРОГО ФОРМАТА v1.3.0** (в журнале нет строк `unit_state_*`):
  файлы/runtime обычно уже откачены менеджером по возможности, но исходное
  состояние systemd-юнитов НЕ зафиксировано — проверьте и при расхождении
  верните `systemctl is-enabled wg-quick@wg0 awg-quick@awg0` вручную
  (enable/disable/mask — по областям, см. пункт 4 — по вашему ожидаемому
  состоянию), затем пункты 3–6.
- **Исходное состояние linked/alias** (отказ restore ДО изменений): сам
  restore не выполнялся и ничего не менял; чтобы разрешить транзакцию в
  будущем — приведите юнит в поддерживаемое состояние (включите/отключите/
  размаскируйте штатной командой соответствующей области) и повторите restore.
- Не удаляйте журнал «для разблокировки», пока расхождения не устранены:
  блокировка — защита от изменений при неизвестном состоянии.

## Firewall не применяется

- «SSH-порт неизвестен»: задайте `SSH_PORT` в `wg-manager.env` вручную.
- Обнаружены чужие таблицы с input/forward-цепочками: подтвердите применение
  (`--force` или ответ yes) либо приведите чужой firewall в порядок.
- «nft -c отклонил ruleset»: проверьте `wg-manager firewall ruleset` и значения
  в `wg-manager.env` (WAN_IFACE, порты, подсети).

## SSH-доступ потерян

Менеджер не меняет порт/конфигурацию SSH. Восстановление — консоль VPS:
`nft delete table inet wgmanager` удалит правила менеджера (чужие таблицы не тронет).

## Обновление ядра сломало AWG (DKMS)

`amneziawg-dkms` пересобирается не под каждое ядро (зафиксированные сбои на
некоторых 6.8.x). WireGuard при этом работает. Восстановление AWG:

```bash
sudo apt install --reinstall linux-headers-$(uname -r)
sudo wg-manager install-awg       # безопасная повторная попытка
```

Если модуль не собирается: `sudo wg-manager remove-awg` — WireGuard продолжит
работать; клиенты awg временно отключены.

## Backup: «НЕВЕРНЫЙ ПАРОЛЬ или ПОВРЕЖДЁННЫЙ архив»

Так и задумано: HMAC не совпал — файл изменён либо пароль неверен. Изменений
в системе нет. Проверьте копию файла (sha256) и пароль.

## После перезагрузки интерфейсы не поднялись

```bash
systemctl status wg-quick@wg0
journalctl -u wg-quick@wg0 -n 30
sudo wg-manager diagnose
```

Частая причина — конфиг повреждён вручную: `wg-manager rebuild wg` восстановит
его из реестра.

## Клиентский конфиг утерян

Приватный ключ клиента на сервере не хранится (модель безопасности). Перевыпуск:

```bash
sudo wg-manager renew wg NAME --stdout > new.conf    # старый ключ отзывается
```
