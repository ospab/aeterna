# Программы на C

В ospab.os есть библиотека C, поэтому ПО на C можно собирать для ring 3: программа компилируется
`scripts/oos-cc`, статически линкуется с musl, упаковывается `tmt` и ставится как любой другой
пакет. Здесь описано, как собирать, что библиотека умеет и чего в ней нет.

## Библиотека

| | |
|---|---|
| Библиотека | musl 1.2.5 (лицензия MIT), `libc.a` с `libm` внутри; заголовки musl |
| Линковка | только статическая, без динамического загрузчика, без PIE, адрес загрузки 4 МиБ |
| Слой ОС | `libc/overlay/src/oos/oos_syscall.c`: номера системных вызовов Linux, которые использует musl, переводятся в вызовы ospab.os |
| Стартовые файлы | `crt1.o`, `crti.o`, `crtn.o` из musl; аргументы, `environ`, TLS, конструкторы, `atexit`, `exit` |
| Скрипт компоновщика | `libc/oos.ld` (ставится как `sysroot/lib/oos.ld`) |

Почему musl: он маленький, написан для статической линковки, достаточно полный для CPython
(POSIX stdio, заглушки locale, `printf` и `strtod` с long double, `qsort`, `regex`, `iconv`,
`dirent`, `time`, математика), его лицензия (MIT) совместима с AGPL-3.0. Для порта нужен только
слой, который переводит номера вызовов Linux в вызовы этого ядра, поэтому сама библиотека не
меняется (заменены `syscall_arch.h` и два ассемблерных файла). relibc (Rust) требует сборки
большого крейта на nightly и менее распространён; в picolibc и newlib нет `dirent`, `stat`,
часовых поясов, `locale` и `iconv`, которые нужны CPython.

## Сборка библиотеки

В WSL или Linux (нужны `clang`, `lld`, `ar`, `make`, `tar`, `curl`):

```
scripts/build-libc.sh
```

Скрипт скачивает `musl-1.2.5.tar.gz` в `third_party/`, проверяет sha256, распаковывает,
накладывает `libc/overlay/` и собирает. Результат лежит в `sysroot/` (`include/`, `lib/`).
`third_party/` и `sysroot/` в git не попадают. `OOS_WORK=/tmp/musl-src` собирает в файловой системе
Linux, это примерно втрое быстрее, чем на смонтированном диске Windows.

## Компиляция программы

```
scripts/oos-cc hello.c -o hello
scripts/oos-cc -O2 -c part.c -o part.o      # только компиляция (-c, -S, -E)
scripts/oos-cc a.o b.o -o prog -lm          # линковка
```

`oos-cc` вызывает `clang --target=x86_64-unknown-none-elf` с заголовками sysroot, `-fno-pic`,
стартовыми файлами musl, скриптом компоновщика и `lld`. Другой компилятор задаётся через
`OOS_CC`. Остальные параметры передаются компилятору. `-lm` принимается (математика в `libc.a`).

Бинарник упаковывается как любой пакет. В манифесте (`apps/pkg/c-examples.toml`):

```
[[files]]
src = "../c-examples/out/c-hello"
dest = "/usr/bin/c-hello"
```

`apps/c-examples/build.sh` собирает примеры и упаковывает их.

## Запуск

```
# curl -o /tmp/c.tmt http://10.0.2.2:8000/c-examples-0.1.0.tmt
# tomato install /tmp/c.tmt
# c-hello foo bar
```

(Пакеты на установочном носителе (`/packages`) нужны только установщику; живая система их не
видит. Как отдать пакет по сети, см. [Первая программа](first-program.md).)

Код возврата `main` становится кодом завершения процесса.

## Что работает

| Область | Примечания |
|---|---|
| stdio | семейство `printf` с float и `long double`, `scanf`, `fopen`/`fread`/`fwrite`/`fseek`/`ftell`, `fgets`, буферизация; stdout построчный |
| Файлы | флаги `open`: `O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_EXCL`, `O_DIRECTORY`; `lseek`, `pread`, `pwrite`, `stat`, `fstat`, `access`, `unlink`, `rename`, `mkdir`, `rmdir` |
| Каталоги | `opendir`, `readdir`, `rewinddir`, `closedir`, `scandir`; одновременно не более 8, имена в списке не более 16 КиБ |
| Рабочий каталог | `getcwd`, `chdir`. Хранится внутри программы (см. ниже) |
| Память | `malloc`, `calloc`, `realloc`, `free`, `posix_memalign`, `mmap` (анонимная; отображение файла — частная копия), `munmap` |
| Строки, ctype, `qsort`, `bsearch`, `strtol`, `strtod`, `regex`, `iconv`, locale | полностью, из musl (только локаль C/UTF-8) |
| Математика | весь `libm`, включая long double |
| Время | `time`, `gettimeofday`, `clock_gettime` (`CLOCK_REALTIME` — настенные часы, остальные монотонные), `nanosleep`, `sleep`, `usleep`, `strftime`, `gmtime`, `localtime` (UTC), `mktime`, `timegm` |
| Процесс | `argc`/`argv`, `exit`, `atexit`, `abort`, конструкторы (`init_array`), `getpid`, `getenv`, `setenv`, `putenv`, `environ` (в начале пуст), `rand`, `getrandom` |
| Терминал | `isatty` истинно для дескрипторов 0, 1 и 2; `TIOCGWINSZ` даёт 80 x 25 |
| TLS | переменные `__thread` работают в главном потоке (musl задаёт базу FS системным вызовом 380) |
| Сигналы | `signal` и `sigaction` принимают обработчики и никогда их не вызывают; `raise` и `kill` себя завершают процесс с кодом 128 + сигнал |

## Чего нет

Эти вызовы возвращают -1 с `errno` = `ENOSYS` (или ничего не делают, где указано):

- `fork`, `vfork`, `exec*`, `system`, `popen`, `wait*`, `posix_spawn`: у ядра нет создания
  процессов для программ ring 3.
- Потоки: `pthread_create` возвращает `EAGAIN`. Блокировки работают в одном потоке. `futex` —
  заглушка.
- Сигналы не доставляются. `sigprocmask`, `sigaltstack` и таймеры вроде `alarm` ничего не делают.
- Сокеты: пока не подключены. В ядре они есть ([ABI системных вызовов](../syscall-abi.md),
  «Сокеты»); `socket`, `connect` и другие возвращают `ENOSYS`.
- `dup`, `dup2`, `pipe`, `select`, `epoll`, `ftruncate`, `truncate`, `symlink`, `readlink`,
  `link`, `chmod` (принимается, без действия), `utimes` (принимается, без действия).
- `poll` считает все дескрипторы готовыми.
- `dlopen`: динамической загрузки нет.
- Базы passwd и group, `getpwnam`, сетевые службы имён (`getaddrinfo`).
- `brk` и `sbrk` не работают; `malloc` использует `mmap`. `mremap` не работает (`realloc`
  копирует).

Отличия от Unix, которые заметят программы:

- У ядра нет рабочего каталога. Программа стартует в `/` и ведёт свой; каталог оболочки не
  передаётся. Относительные пути склеиваются с ним внутри библиотеки. `chdir` действует только на
  эту программу.
- `stat` даёт размер и признак каталога. Права 0644 у файлов и 0755 у каталогов, времена равны 0,
  номера inode выдуманы.
- Ядро сообщает почти обо всех сбоях с файлами одной ошибкой (-1). Библиотека выбирает `ENOENT`,
  `EEXIST`, `EISDIR`, `ENOTDIR`, `ENOTEMPTY`, `EACCES` или `EBADF` по тому, что проверила первым.
- `clock()` считает от загрузки системы, а не от старта программы.
- `getrandom` берёт байты из счётчика тактов и часов: годится для затравки хэшей, не для ключей.
  `/dev/urandom` нет.
- Стек 64 КиБ (`getrlimit(RLIMIT_STACK)` отвечает 60 КиБ). Не кладите на него большие массивы.
- Файлы в слое RAM попадают на диск с задержкой; `fsync` ничего не делает.
- Пути не длиннее 255 символов.

## Системные вызовы, добавленные для библиотеки

| Номер | Имя | Что делает |
|---|---|---|
| 380 | `set_fs_base(addr)` | Задаёт указатель потока (базу FS) процесса; ядро восстанавливает её при каждом переключении |
| 381 | `clock_real_ns()` | Настенные часы, наносекунды с 1970-01-01 UTC |

Загрузчик теперь также передаёт `AT_PHDR`, `AT_PHENT` и `AT_PHNUM` во вспомогательном векторе,
чтобы библиотека находила сегмент TLS. Подробности: [ABI системных вызовов](../syscall-abi.md).

## Пример: Lua

`scripts/build-lua.sh` собирает Lua 5.4.7 (MIT) без патчей в пакет `lua`:

```
# lua -e "print(1+1)"
2
# lua /usr/share/lua/demo.lua
```

Запускайте в WSL после `scripts/build-libc.sh`. Стандартная библиотека работает, кроме
`os.execute` и `io.popen` (нет процессов) и `require` для C-модулей (нет `dlopen`).

## Файлы

| Путь | Что |
|---|---|
| `libc/overlay/` | Файлы, накладываемые на дерево musl: `syscall_arch.h`, `src/oos/oos_syscall.c`, `src/oos/oos_cp.c` |
| `libc/oos.ld` | Скрипт компоновщика |
| `scripts/build-libc.sh`, `scripts/oos-cc`, `scripts/build-lua.sh` | Сборка библиотеки, компиляция, сборка Lua |
| `apps/c-examples/` | Примеры программ и `build.sh` |
| `third_party/`, `sysroot/` | Скачанные исходники и результат сборки, не в git |
