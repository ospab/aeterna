# Программы на C

В ospab.os есть библиотека C, поэтому ПО на C можно собирать для ring 3: программа компилируется
`scripts/oos-cc`, статически линкуется с musl, упаковывается `tmt` и ставится как любой другой
пакет. Здесь описано, как собирать, что библиотека умеет и чего в ней нет.

## Библиотека

| | |
|---|---|
| Библиотека | musl 1.2.5 (лицензия MIT), `libc.a` с `libm` внутри; заголовки musl |
| Линковка | только статическая, без динамического загрузчика, без PIE, адрес загрузки 4 МиБ |
| Слой ОС | родной: каждый файл musl, делавший системный вызов, заменён кодом из `libc/overlay/`, который вызывает ядро ospab.os напрямую (`<oos/sys.h>`). Слоя вызовов Linux нет |
| Стартовые файлы | `crt1.o`, `crti.o`, `crtn.o` из musl; аргументы, `environ`, TLS, конструкторы, `atexit`, `exit` |
| Скрипт компоновщика | `libc/oos.ld` (ставится как `sysroot/lib/oos.ld`) |

Почему musl: он маленький, написан для статической линковки, достаточно полный для CPython
(POSIX stdio, заглушки locale, `printf` и `strtod` с long double, `qsort`, `regex`, `iconv`,
`dirent`, `time`, математика), его лицензия (MIT) совместима с AGPL-3.0. Часть musl, не зависящая от
ОС, используется как есть (строки, буферизация stdio, `printf`, `scanf`, `malloc`, математика,
`qsort`, `regex`, форматирование времени, locale). Часть, говорящая с операционной системой, не от
musl: файлы с системными вызовами Linux удалены (`libc/removed.txt`) и заменены файлами, которые
используют вызовы ospab.os. relibc (Rust) требует сборки большого крейта на nightly и менее
распространён; в picolibc и newlib нет `dirent`, `stat`, часовых поясов, `locale` и `iconv`, которые
нужны CPython.

В AETERNA версия нативного Python проверяется командой `python3 -V`. Пакет устанавливает
CPython 3.14.11 в `/usr/bin/python3`, а стандартная библиотека остаётся в `/usr/lib/python3.14`.
Если программе нужен `sys.executable`, запускайте Python по полному пути: при запуске по имени
этот атрибут может быть пустым.

## Как собирается библиотека

```
архив musl 1.2.5  ->  удалить файлы из libc/removed.txt  ->  наложить libc/overlay/  ->  make
                                                                                    ->  scripts/check-libc.sh
```

| Путь (в `libc/overlay/`) | Что |
|---|---|
| `include/oos/sys.h` | `oos_syscall0` .. `oos_syscall5`: инструкция SYSCALL с соглашением ядра, номера вызовов (`OOS_SYS_*`), коды ошибок ядра (`OOS_E_*`) и `oos_ret()`, превращающая ошибку ядра в `errno`. Ставится как `<oos/sys.h>`; единственное место с этой инструкцией |
| `src/internal/syscall.h` | Заменяет заголовок musl. В нём нет `__syscall`, `syscall_cp` и `SYS_xxx`, поэтому файл musl, который их ещё использует, не скомпилируется |
| `arch/x86_64/bits/syscall.h.in` | Пустой. В `<sys/syscall.h>` нет номеров Linux |
| `src/oos/oos_fs.c` | Файлы, каталоги, рабочий каталог, `stat`, `ioctl`, `fcntl`, `isatty`: `open`, `openat`, `close`, `read`, `write`, `readv`, `writev`, `pread`, `pwrite`, `lseek`, `fstat`, `fstatat`, `access`, `mkdir`, `unlink`, `rmdir`, `rename`, `remove`, `getcwd`, `chdir` и чтение каталогов под `readdir` |
| `src/oos/oos_misc.c` | Время (`clock_gettime`, `nanosleep`), память (`mmap`, `munmap`, `mremap`, `brk`), `getrandom`, `_Exit`, `abort`, идентификаторы процесса, `uname`, `getrlimit`, сигналы (принимаются, не доставляются) |
| `src/oos/oos_thread.c` | Один поток: `__set_thread_area` (вызов 380), мьютексы, условные переменные и барьеры без futex, `pthread_create` даёт `EAGAIN` |
| `src/oos/oos_proc.c` | Каналы, дубликаты и процессы: `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `posix_spawn` (с файловыми действиями), `posix_spawnp`, `waitpid`, `wait4`, `popen`, `pclose` |
| `src/oos/oos_net.c` | Сокеты, `poll`, `select` и тот шаг резолвера musl, который спрашивает сервер: вместо него отвечает ядро |
| `src/oos/oos_enosys.c` | Функции, которые ядро не умеет: `fork`, `exec*`, `syscall()`, планирование, таймеры. Возвращают -1 с `errno` = `ENOSYS` |
| `src/stdio`, `src/env`, `src/malloc`, `src/dirent`, `src/conf`, `src/time/__map_file.c` | Копии файлов musl, где строки с системными вызовами заменены на вызовы библиотеки или `oos_syscallN` |
| `libc/removed.txt` | Удаляемые файлы musl. Каждый из них делал системный вызов Linux |

`scripts/check-libc.sh` запускается в конце `scripts/build-libc.sh` и роняет сборку, если объект
ссылается на старую прослойку, если объект вне `libc/overlay/` содержит инструкцию SYSCALL или если в
`libc.a` есть неопределённый символ, который ничто не определяет.

### Как добавить обёртку системного вызова

1. Найдите вызов ядра в `core/syscall/mod.rs` и в [ABI системных вызовов](../syscall-abi.md). Если
   номера нет в `include/oos/sys.h`, добавьте константу `OOS_SYS_*`.
2. Напишите функцию в файле под `libc/overlay/src/oos/` (или добавьте в `oos_misc.c`):

   ```c
   #include <oos/sys.h>
   int example(int arg)
   {
       return oos_ret(oos_syscall1(OOS_SYS_EXAMPLE, arg), EINVAL) < 0 ? -1 : 0;
   }
   ```

   `oos_ret(r, e)` возвращает `r`, если он не отрицательный, иначе задаёт `errno` (по коду ядра или
   `e`, если код не подошёл) и возвращает -1. Соглашение допускает до пяти аргументов.
3. Если имя есть в `libc/overlay/src/oos/oos_enosys.c`, удалите заглушку. Если то же имя определяет
   файл musl, добавьте его путь в `libc/removed.txt`. Для внутреннего имени musl (например
   `__fstat`) определите его и сделайте `weak_alias` для публичного, как в `oos_fs.c`.
4. Запустите `scripts/build-libc.sh`. Проверка покажет неопределённые или дважды определённые
   символы.

## Сборка библиотеки

В WSL или Linux (нужны `clang`, `lld`, `ar`, `make`, `tar`, `curl`):

```
scripts/build-libc.sh
```

Скрипт скачивает `musl-1.2.5.tar.gz` в `third_party/`, проверяет sha256, распаковывает, удаляет
файлы из `libc/removed.txt`, накладывает `libc/overlay/`, собирает и запускает `scripts/check-libc.sh`. Результат лежит в `sysroot/` (`include/`, `lib/`).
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
| Файлы | флаги `open`: `O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_EXCL`, `O_DIRECTORY`; `lseek`, `pread`, `pwrite`, `stat`, `fstat`, `access`, `unlink`, `rename`, `mkdir`, `rmdir`, `truncate`, `ftruncate`, `posix_fallocate`, `utimensat`, `futimens`, `utimes` |
| Каталоги | `opendir`, `readdir`, `rewinddir`, `closedir`, `scandir`; до 8 дескрипторов каталогов вместе с дублями, имена в списке не более 16 КиБ |
| Рабочий каталог | `getcwd`, `chdir`. Хранится внутри программы (см. ниже) |
| Память | `malloc`, `calloc`, `realloc`, `free`, `posix_memalign`, `mmap` (анонимная; отображение файла — частная копия), `munmap` |
| Строки, ctype, `qsort`, `bsearch`, `strtol`, `strtod`, `regex`, `iconv`, locale | полностью, из musl (только локаль C/UTF-8) |
| Математика | весь `libm`, включая long double |
| Время | `time`, `gettimeofday`, `clock_gettime` (`CLOCK_REALTIME` — настенные часы, остальные монотонные), `nanosleep`, `sleep`, `usleep`, `strftime`, `gmtime`, `localtime` (UTC), `mktime`, `timegm` |
| Процесс | `argc`/`argv`, `exit`, `atexit`, `abort`, конструкторы (`init_array`), `getpid`, `getppid`, `getenv`, `setenv`, `putenv`, `environ` (то, что передал родитель), `rand`, `getrandom` |
| Дескрипторы | `pipe`, `pipe2` (`O_CLOEXEC`, `O_NONBLOCK`), `dup`, `dup2`, `dup3`, `fcntl` (`F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`), `O_CLOEXEC` в `open`. `fstat` канала даёт `S_IFIFO`, консоли — `S_IFCHR`; `lseek` для них даёт `ESPIPE` |
| Процессы | `posix_spawn` и `posix_spawnp` (файловые действия `addclose`, `adddup2`, `addopen`), `waitpid`, `wait`, `wait3`, `wait4` (расход ресурсов нулевой), `popen`, `pclose`. См. «Процессы» ниже |
| Сеть | IPv4: `socket` (TCP, UDP), `bind`, `connect`, `listen`, `accept`, `accept4`, `shutdown`, `send`, `recv`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `getsockname`, `getpeername`, `getsockopt`, `setsockopt`, `getaddrinfo`, `gethostbyname`. См. «Сеть» ниже |
| Ожидание | `poll`, `ppoll`, `select`, `pselect` для файлов, каналов, сокетов и терминала; `O_NONBLOCK`, `FIONBIO` |
| Терминал | `isatty` истинно для дескриптора, который указывает на консоль или терминал. `TIOCGWINSZ` даёт размер терминала (80 x 25 на консоли ядра). `tcsetattr` понимает `ICANON` и `ECHO` в терминале и не работает на консоли ядра |
| TLS | переменные `__thread` работают в главном потоке (musl задаёт базу FS системным вызовом 380) |
| Сигналы | `signal` и `sigaction` принимают обработчики и никогда их не вызывают; `raise` и `kill` себя завершают процесс с кодом 128 + сигнал |

### Устройство /dev/null

`/dev/null` — символьное устройство, а не файл в оперативной памяти.
Чтение сразу возвращает конец файла, запись отбрасывает данные, а
перемещение позиции с допустимым началом отсчёта возвращает ноль.
При открытии действуют обычные проверки прав. Пакету, которому нужно
писать в это устройство, достаточно разрешения `write /dev/null`.
Проверка в гостевой системе: `tests/dev-cycle/null-probe.c`.

## Чего нет

Эти вызовы возвращают -1 с `errno` = `ENOSYS` (или ничего не делают, где указано):

- `fork`, `vfork`, `execve` и семейство `exec*`, `fexecve`, `waitid`: `fork` нет, а процесс не
  может заменить собственный образ. Запускайте программу через `posix_spawn` (ниже).
- `system` и `popen` вызывают `posix_spawn("/bin/sh", "-c", ...)`. В образе всегда есть
  `/bin/sh` (оболочка ring 3, см. [Оболочка](../shell.md)), какая бы консоль ни работала. `os.execute`
  и `io.popen` в Lua используют те же вызовы.
- Потоки: `pthread_create` возвращает `EAGAIN`. Блокировки работают в одном потоке. `futex` —
  заглушка.
- Сигналы не доставляются. `sigprocmask`, `sigaltstack` и таймеры вроде `alarm` ничего не делают.
- IPv6, сокеты Unix с именем, сырые сокеты, `getifaddrs`, `if_nametoindex`.
- `symlink`, `readlink`, `link`, `fchdir`, `statvfs`, `mknod`, таймеры (`setitimer`, `timer_create`),
  `clock_settime`, вызовы планирования, очереди сообщений, псевдотерминалы. `chmod`, `chown` и
  `fsync` принимаются и ничего не делают. `epoll` нет совсем: программа с ним не компонуется.
- `dlopen`: динамической загрузки нет.
- Базы passwd и group, `getpwnam`.
- `brk` и `sbrk` не работают; `malloc` использует `mmap`. `mremap` не работает (`realloc`
  копирует).
- `syscall()` возвращает `ENOSYS`; в `<sys/syscall.h>` нет номеров. Программа, которой нужен вызов
  ядра, использует `<oos/sys.h>`.

Отличия от Unix, которые заметят программы:

- `fcntl(F_DUPFD)` и `fcntl(F_DUPFD_CLOEXEC)` дублируют дескриптор каталога внутри процесса.
  У дескрипторов общая позиция чтения списка, но у каждого свой флаг `FD_CLOEXEC`, и закрывать
  их можно по отдельности. Дескрипторы каталогов не передаются через `posix_spawn`.
  Файловое упражнение `c-ls` проверяет общую позицию, флаги и закрытие оригинала.
- У ядра нет рабочего каталога. Программа стартует в `/` и ведёт свой; каталог оболочки не
  передаётся. Относительные пути склеиваются с ним внутри библиотеки. `chdir` действует только на
  эту программу.
- `stat` даёт размер, времена и признак каталога. Права 0644 у файлов и 0755 у каталогов. Номер
  inode получен из пути: у переименованного файла он другой. FAT хранит только время последнего
  изменения, с шагом в две секунды.
- Ядро сообщает почти обо всех сбоях с файлами одной ошибкой (-1). Библиотека выбирает `ENOENT`,
  `EEXIST`, `EISDIR`, `ENOTDIR`, `ENOTEMPTY`, `EACCES` или `EBADF` по тому, что проверила первым.
- `clock()` считает от загрузки системы, а не от старта программы.
- `getrandom` вызывает вызов ядра 353 (RDRAND). На процессоре без RDRAND он даёт `ENOTSUP` (QEMU
  нужен `-cpu max`). `/dev/urandom` нет.
- Стек 1 МиБ (`getrlimit(RLIMIT_STACK)` отвечает 1020 КиБ), он не растёт. Не кладите на него большие массивы.
- Файлы в слое RAM попадают на диск с задержкой; `fsync` ничего не делает.
- Пути не длиннее 255 символов.

## Процессы

Одна программа запускает другую через `posix_spawn`. Ядро загружает ELF-файл и даёт потомку
ровно те дескрипторы, которые определил `posix_spawn`: все дескрипторы вызывающего без
`FD_CLOEXEC`, изменённые файловыми действиями в том порядке, в каком их добавили (`addclose`,
`adddup2`, `addopen`). Потомок получает переданные аргументы и окружение, состояния сигналов у
него нет, а стартует он в `/` (рабочий каталог не передаётся). Атрибуты запуска принимаются и
игнорируются. `posix_spawnp` ищет файл в `$PATH` (по умолчанию `/usr/bin:/bin`).

Обычное правило для каналов: делайте их через `pipe2(fds, O_CLOEXEC)`, а концы потомка
ставьте на 0 и 1 через `adddup2` (он снимает флаг). С обычным `pipe` потомок унаследует и
остальные концы и не дождётся конца своего ввода.

```c
int in[2], out[2];
pipe2(in, O_CLOEXEC); pipe2(out, O_CLOEXEC);
posix_spawn_file_actions_t fa;
posix_spawn_file_actions_init(&fa);
posix_spawn_file_actions_adddup2(&fa, in[0], 0);
posix_spawn_file_actions_adddup2(&fa, out[1], 1);
pid_t pid;
posix_spawn(&pid, "/usr/bin/c-cat", &fa, NULL, (char *[]){ "c-cat", NULL }, environ);
close(in[0]); close(out[1]);              /* у потомка свои копии */
write(in[1], "hello\n", 6); close(in[1]); /* потомок увидит конец ввода */
/* read(out[0], ...) до нуля, затем: */
int status; waitpid(pid, &status, 0);     /* WEXITSTATUS(status) */
```

`waitpid` собирает потомков, запущенных этим процессом (`pid` -1 или 0 — любой потомок). Если их
нет, возвращает -1 с `ECHILD`. Потомок, которого завершило ядро (сбой), виден как
`WIFSIGNALED` с сигналом 9. Сигналов и `SIGPIPE` нет: запись в канал без читателей даёт -1 с
`EPIPE`. Полный пример — `apps/c-examples/pipe_spawn.c` (пакет `c-examples`, программа
`c-pipe`).

## Сеть

Сокет — это дескриптор: с ним работают `read`, `write`, `close`, `fdopen`, `poll` и `O_NONBLOCK`, его
можно передать потомку через `posix_spawn`. Пример: `apps/c-examples/net.c` (`c-net`).
Команда `c-net --local-pair` проверяет обмен байтами между двумя процессами через унаследованный
неблокирующий сокет, включая `poll`, закрытие соединения и EOF, без IP-трафика.

- Программе нужно право на сеть. Если пользователь отказал, `connect` и `getaddrinfo` не
  срабатывают ([Права](../rights.md)).
- Имена разрешает ядро: `/etc/hosts`, свой кэш, затем DNS. Адреса только IPv4.
- Сигналов нет. Запись в закрытое соединение даёт `EPIPE` без `SIGPIPE`; ни один вызов не
  заканчивается с `EINTR`.
- В датаграмме не больше 1472 байт; более длинная даёт `EMSGSIZE`.
- Большинство настроек `setsockopt` принимаются и ничего не меняют. `SO_RCVTIMEO` и `SO_SNDTIMEO`
  работают. Данные уходят сразу, как с `TCP_NODELAY`.
- `socketpair(AF_UNIX, SOCK_STREAM)` работает. Передать через него дескриптор нельзя.
- На всю систему 64 сокета и 32 соединения TCP.

## Системные вызовы, добавленные для библиотеки

| Номер | Имя | Что делает |
|---|---|---|
| 380 | `set_fs_base(addr)` | Задаёт указатель потока (базу FS) процесса; ядро восстанавливает её при каждом переключении |
| 381 | `clock_real_ns()` | Настенные часы, наносекунды с 1970-01-01 UTC |
| 400–406 | `pipe`, `dup`, `dup3`, `fcntl`, `spawn`, `wait`, `getppid` | Каналы, дескрипторы и процессы: [ABI системных вызовов](../syscall-abi.md), «Процессы и дескрипторы» |
| 412–416, 420 | `socket`, `sock_ctl`, `sock_write`, `sock_read`, `poll`, `socketpair` | Сокеты как дескрипторы, ожидание |
| 417–419 | `truncate`, `file_info`, `set_times` | Размер и время файлов |

Загрузчик теперь также передаёт `AT_PHDR`, `AT_PHENT` и `AT_PHNUM` во вспомогательном векторе,
чтобы библиотека находила сегмент TLS. Подробности: [ABI системных вызовов](../syscall-abi.md).

## Пример: Lua

`ports/port.sh build lua` собирает Lua 5.4.7 (MIT) без патчей в пакет `lua`
([Рецепты портов](ports.md)):

```
# lua -e "print(1+1)"
2
# lua /usr/share/lua/demo.lua
```

Запускайте в WSL после `scripts/build-libc.sh`. Стандартная библиотека работает, кроме
`require` для C-модулей (нет `dlopen`). `os.execute` и `io.popen` запускают `/bin/sh`; он есть
в обычном образе.

## Компиляция в ospab.os: tcc

Пакет `tcc` — это TinyCC 0.9.27 (LGPL-2.1) с заголовками и статической C-библиотекой. Он
компилирует C прямо в ospab.os, без ПК:

```
# tcc -o /tmp/hello /usr/share/tcc/hello.c
# /tmp/hello
Hello from tcc on ospab.os: fib(20) = 6765, pi = 3.1416 (27 chars, 1 args)
```

- Каждая программа собирается статически, `-static` не нужен. tcc определяет `__ospab__`.
- Пути: заголовки в `/usr/include` и `/usr/lib/tcc/include`, библиотека и стартовые файлы в
  `/usr/lib`, вспомогательная библиотека tcc в `/usr/lib/tcc/libtcc1.a`.
- tcc может читать `/usr/include`. Ваши исходники и выходной файл вне `/tmp` запрашиваются, как у
  любой программы ([Права](../rights.md)).
- `tcc -run` не работает: ему нужна память, одновременно записываемая и исполняемая.

tcc собирает сам себя из исходников, которые пакет кладёт в `/usr/share/tcc/src`:

```
# tcc -o /tmp/tcc /usr/share/tcc/src/tcc.c
# rights allow /tmp/tcc read /usr/include
# /tmp/tcc -o /tmp/tcc2 /usr/share/tcc/src/tcc.c
```

Второе и третье поколения — один и тот же файл. У программы вне `/usr/bin` нет своих прав, поэтому
новому компилятору нужен `rights allow` для заголовков.

В рецепте `ports/tcc` три патча. Два из них чинят статическую линковку в 0.9.27: вызовы через
`R_X86_64_PLT32`, которые выдаёт clang, получали слоты PLT, которые никто не заполнял, а GOT
заполнялась уже после удаления секций релокаций.

## Файлы

| Путь | Что |
|---|---|
| `libc/overlay/` | Файлы, накладываемые на дерево musl (см. «Как собирается библиотека») |
| `libc/removed.txt` | Файлы musl, удаляемые перед сборкой |
| `libc/oos.ld` | Скрипт компоновщика |
| `scripts/build-libc.sh`, `scripts/check-libc.sh`, `scripts/oos-cc` | Сборка библиотеки, её проверка, компиляция |
| `ports/` | Рецепты для чужих программ |
| `apps/c-examples/` | Примеры программ и `build.sh` |
| `third_party/`, `sysroot/` | Скачанные исходники и результат сборки, не в git |
