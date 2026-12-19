# Рецепты портов

Рецепт описывает, как собрать чужую программу для ospab.os: где её исходники, как их компилировать,
какие файлы попадут в пакет. Рецепты лежат в `ports/`. Остальное делает скрипт `ports/port.sh`.
Сначала прочитайте [Портирование программы](porting.md): там сказано, можно ли программу вообще
перенести.

Рецепты нужны для программ на C. Программы на Rust живут крейтами в `apps/`.

## Собрать по рецепту

В WSL или Linux, нужны `clang`, `lld`, `make`, `patch` и `curl`:

```
scripts/build-libc.sh              # один раз: библиотека C
ports/port.sh list                 # что есть
ports/port.sh build lua            # -> ports/out/lua-5.4.7-1.tmt
ports/port.sh build all
```

Исходники скачиваются в `third_party/`, их SHA-256 проверяется. Если архив уже там, он не
скачивается снова. Программа собирается в `/tmp/oos-ports`.

`apps/build.sh`, `apps/build.ps1` и `./build.sh` копируют пакеты из `ports/out/` в `apps/dist/`.
Оттуда они попадают в репозиторий и, если названы в `ISO_PACKAGES`, на ISO.

| Порт | Версия | Лицензия |
|---|---|---|
| `lua` | 5.4.7 | MIT |
| `tcc` | 0.9.27 | LGPL-2.1 |
| `openssl` | 3.5.10 | Apache-2.0 |
| `zlib` | 1.4 | Zlib |
| `libpng` | 1.6.59 | libpng-2.0 |
| `pngcheck` | 4.0.1 | MIT/X11-style |
| `ca-certificates` | 2026.12.3 | MPL-2.0 |
| `curl` | 8.24.0-1 | curl |
| `wget` | 1.25.0-1 | GPL-3.0-or-later |

Сначала соберите статический SDK OpenSSL, затем программы загрузки:

```sh
bash ports/port.sh build openssl ca-certificates curl wget
bash ports/port.sh build zlib libpng pngcheck
```

`/usr/bin/curl --version` позволяет отличить порт от встроенного `curl` AETERNA.
Обе программы зависят от отдельного пакета `ca-certificates`: он ставит общее хранилище
в `/etc/ssl/cert.pem`. Для частного CA укажите его публичный сертификат через
`curl --cacert ФАЙЛ` или `wget --ca-certificate=ФАЙЛ`. В этих сборках нет IPv6.
См. [заметки о порте Wget](../../../ports/wget/PORT-NOTES.md) (англ.).

Сборка `zlib` кладёт `libz.a`, заголовки и `zlib.pc` в `$OOS_WORK/zlib/dest/usr`
(по умолчанию `/tmp/oos-ports/zlib/dest/usr`). `pngcheck` и `libpng` используют эту целевую
сборку. При статической линковке программа указывает `libpng16.a` перед `libz.a` и берёт
заголовки из `$OOS_WORK/libpng/dest/usr/include/libpng16`.

## Написать рецепт

```
ports/port.sh new hello            # создаёт ports/hello/recipe.sh
ports/port.sh scan hello           # собирает и ищет недостающие функции
ports/port.sh build hello
```

Рецепт - это файл для shell:

```bash
VERSION=1.0
REV=0
DESCRIPTION="One line for the package list"
LICENSE=MIT
HOMEPAGE=https://example.org/
URL=https://example.org/hello-1.0.tar.gz
SHA256=...
TRY='hello --version'
DEPENDS=()
RIGHTS=()

build() {
    oos_configure --disable-threads
    oos_make
    put -x hello /usr/bin/hello
    put LICENSE /usr/share/licenses/hello
}
```

| Настройка | Значение |
|---|---|
| `VERSION` | Версия программы |
| `REV` | Увеличьте, если изменился только рецепт. Версия пакета тогда `VERSION-REV` |
| `URL`, `SHA256` | Официальный архив выпуска (HTTPS) и его контрольная сумма |
| `TRY` | Команда, которая в ospab.os показывает, что порт работает |
| `DEPENDS` | Пакеты, которые ему нужны |
| `RIGHTS` | Что ему можно без вопроса ([Права](../rights.md)) |
| `SOURCE_KIND` | `tar` (по умолчанию) или `file` для исходного файла без распаковки |
| `NEEDS_LIBC` | `1` (по умолчанию) или `0` для пакета данных |
| `GUI` | `tui` (по умолчанию), `gui` или `both` |

`build()` работает в распакованных исходниках. Первая неудачная команда её останавливает. В ней есть:

| Имя | Что это |
|---|---|
| `$CC`, `$AR`, `$RANLIB`, `$CFLAGS` | Компилятор для ospab.os (`scripts/oos-cc`) и его параметры |
| `$HOST`, `$JOBS` | Имя цели для `configure`, число параллельных задач |
| `$PORT` | Папка рецепта, для файлов, которые вы добавляете |
| `oos_configure ПАРАМЕТРЫ` | `./configure` с настройками для ospab.os |
| `oos_make ПАРАМЕТРЫ` | `make` с компилятором для ospab.os |
| `put [-x] ФАЙЛ /путь` | Положить файл в пакет. `-x` для программ |

Маленьким программам `configure` не нужен: компилируйте файлы прямо, как `ports/lua/recipe.sh`.

Патчи лежат в `ports/<имя>/patches/*.patch`. Они накладываются по порядку имён командой `patch -p1`.
Держите их маленькими, изменения прячьте в `#ifdef __ospab__`.

## Недостающие функции

Некоторые функции в библиотеке C есть, но всегда возвращают ошибку, например `fork` и `symlink`.
Программа с ними собирается, но потом не работает. `scan` их перечисляет:

```
[hello] scan: these functions exist but always return an error:
    symlink
```

Посмотрите в исходниках на каждую. Часто она относится к части, которую можно выключить. `scan`
читает файлы `.o`, поэтому компилируйте и компонуйте двумя шагами.

## Перед коммитом рецепта

- Сравните контрольную сумму с той, которую публикует проект.
- Установите пакет и выполните команду из `TRY` в ospab.os. Если рецепт только собирается, он не готов.
- Положите в пакет текст лицензии, в `/usr/share/licenses/<имя>`.
- Добавьте программу в таблицу выше и в [Пакеты](../packages.md).
- В git идут рецепт и патчи. Исходники и пакеты остаются вне git.
