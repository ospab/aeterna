# Сборка

## Что нужно

- Rust nightly с компонентом `rust-src` (ядро и пользовательские программы используют
  `build-std` и JSON-описания целей).
- Стабильный Rust для хост-утилит (`tools/tmt`). Его выбирает `rust-toolchain.toml`.
- Для ISO: `xorriso`, `mtools` и `mkfs.vfat`. На Windows их даёт WSL. Ядро, пользовательские
  программы, оба загрузчика и образ диска собираются прямо в Git Bash.
- Ассемблер не нужен. Код реального режима в BIOS-загрузчике написан как `global_asm!` в Rust
  (см. [Загрузка](boot.md)). Только `dd` кладёт второй этап BIOS в `bios.img`.
- Для DOOM нужен компилятор C в WSL/Linux. `target/doom/libdoom.a` после первой сборки
  переиспользуется.

## Цели сборки

```bash
./build.sh kernel   # только ядро: быстрая проверка компиляции (номер сборки «dev»)
./build.sh          # ядро + оба загрузчика + гибридный ISO для BIOS и UEFI: isos/ospab-os-v2-N.iso
./build.sh image    # ядро + оба загрузчика + образ диска GPT (раздел BIOS boot + FAT32 ESP): isos/ospab-os-v2-N.img (без WSL)
```

На Windows ISO собирается через WSL:

```
wsl.exe -d Debian -e bash -lc 'cd /mnt/d/ospab-projects/ospab.os-v2 && ./build.sh'
```

`build.sh` делает по порядку:

1. Собирает библиотеку DOOM, если нет `target/doom/libdoom.a`.
2. Собирает программы ring 3 в `user/` без `RUSTFLAGS`, иначе они перебьют скрипт компоновщика.
3. Для ISO с пакетами (`ISO_PACKAGES` не пуст): собирает программы в `apps/` и утилиту `tmt`,
   упаковывает все манифесты из `apps/pkg/` (кроме `ospab-base`) в `apps/dist/`. Если пакет не
   упаковался, скрипт предупреждает; остаётся файл прежней сборки.
4. Собирает ядро для `x86_64-ospab.json`.
5. Собирает UEFI-загрузчик ospab-boot в `boot/uefi` и BIOS-загрузчик в `boot/bios`
   (`scripts/bios-image.sh`).
6. Собирает гибридный ISO через `scripts/mkiso.sh` (xorriso: El Torito для BIOS и UEFI, MBR и GPT
   для USB-флешек) или образ диска через `tools/mkimage.rs`.

## Пакеты на ISO

`ISO_PACKAGES` — список пакетов из `apps/dist/` через пробел. Имя без версии (`desktop`) означает
самый новый файл, имя файла (`desktop-0.2.0.tmt`) — именно его. Если переменная не задана, берётся
список из `build.sh`. Live-система устанавливает эти
пакеты при загрузке (строка лога `Packages: N from the boot medium installed`), а установщик
предлагает их без сети.

```bash
./build.sh                          # обычный набор
ISO_PACKAGES="desktop testbox ostp" ./build.sh
ISO_PACKAGES="" ./build.sh          # без пакетов
```

- ISO передаёт все выбранные пакеты приложений одним загрузочным модулем. Лимита в 13 пакетов
  нет; остаются ограничения размера носителя, образа EFI и доступной оперативной памяти.
- Хостовая утилита `tmt` сжимает каталог, когда это помогает уместить его в EFI-образе.
  После распаковки байты пакетов и их контрольные суммы не меняются. Это не подпись пакетов.
- Если выбранного пакета нет в `apps/dist/`, сборка останавливается. Системные обновления
  в набор приложений не входят.
- Образ EFI внутри ISO должен быть меньше 31 МиБ, иначе `scripts/mkiso.sh` останавливается.
- В образе диска (`./build.sh image`) пакетов нет.
- Пакетам `c-examples` и `lua` сначала нужна библиотека C ([Программы на C](dev/c-programs.md)).

ISO грузится на машинах с BIOS и с UEFI, с CD и с USB-флешки
(`dd if=ospab-os-v2-N.iso of=/dev/sdX bs=4M`).

## Номер сборки

`N` — следующий свободный номер среди `isos/ospab-os-v2-*.iso` и `*.img`. Он вшивается в ядро
вместе с коротким хешем коммита (`+` значит, что есть незакоммиченные изменения) и датой по UTC:

```
# uname -a
ÆTERNA ospab 1.1.3 #195 e8f4f4f+ 2026-10-09 x86_64 ospab.os
```

Версия — major.minor из `Cargo.toml` плюс номер сборки минус 192 (сборка 193 — это 1.1.1). Сборки
до 192 включительно имеют версию 1.1.0. Сборка без номера — `1.1-dev`. Правило записано в
`build.rs`.

Переменные окружения:

| Переменная | Действие |
|---|---|
| `ISO_PATH` | записать ISO по этому пути вместо нумерованного имени (номер сборки станет `dev`) |
| `ISO_ROOT` | папка, где собирается дерево ISO; параллельным сборкам нужны разные |
| `OSPAB_BUILD` | задать номер сборки вручную |

## Другие части

| Часть | Команда |
|---|---|
| UEFI-загрузчик ospab-boot | `cd boot/uefi && cargo build --release` |
| BIOS-загрузчик ospab-boot | `scripts/bios-image.sh` (пишет `boot/bios/target/bios.img`) |
| ISO из готовых частей | `scripts/mkiso.sh [OUT.iso]` (в WSL/Linux; переменные `KERNEL`, `LOADER`, `BIOS`, `CFG`, `ISO_ROOT`) |
| Программы для пакетов и репозиторий | `bash apps/build.sh [repo DIR]` или `.\apps\build.ps1 [-Repo DIR]` |
| Хост-утилита tmt | `bash tools/tmt/build.sh` |
| Библиотека C | `scripts/build-libc.sh`, проверка `scripts/check-libc.sh` (WSL/Linux) |
| Чужие программы (Lua) | `ports/port.sh build all` (WSL/Linux), см. [Рецепты портов](dev/ports.md) |
| Макеты графики (на хосте) | см. `gui/` |

## Автотест

`scripts/smoke-test.ps1` грузит ISO в QEMU без окна и ждёт в последовательном журнале приглашения
Plum либо запуска оболочки ring 3. Потом вводит команды, делает снимок экрана и проваливает тест
при любом `[ FAIL ]`, панике или исключении. В ring 3 проверьте вывод команд на снимке:

```powershell
& scripts\smoke-test.ps1 -Firmware uefi -Disk ide -Audio hda -Commands "uname -a","date -e" -Shutdown
```

Параметры: `-Iso`, `-Firmware bios|uefi`, `-Disk none|ide|ahci|nvme`,
`-Nic e1000|pcnet|vmxnet3|virtio`, `-Audio none|hda|ac97|es1370`, `-TimeoutSec`, `-Commands`,
`-Shutdown`.

## Самопроверка при загрузке

Каждая загрузка выполняет проверки ring 3: переход туда и обратно, две задачи с блокирующими
системными вызовами, проверку указателей, состояние AVX, ELF-программу, модель процессов
(`user/proctest`: каналы, `spawn`, `wait`, `seed`) и утечки кадров. Остальные группы идут только
с параметром командной строки ядра `selftest=ipc`, `selftest=mem`, `selftest=sched` или
`selftest=all`.

## Советы

- Если сборки из Windows и из WSL делят `target/`, WSL может взять устаревшее ядро. Сверяйте номер
  сборки в логе загрузки.
- Часть исходников использует окончания строк CRLF. `sed` и `grep` из Git Bash отбрасывают символ
  возврата каретки, поэтому для правок скриптами берите редактор или `perl`.
