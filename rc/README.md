# rc

Экспериментальный компилятор подмножества Rust с собственным синтаксическим анализом. Из одного файла он генерирует GNU-ассемблер x86‑64 для ABI Windows или System V.

Прототип принимает одну функцию `pub extern "C" fn` с нулём, одним или двумя параметрами `i32`. Тело состоит из выражения с именами параметров, десятичными литералами, скобками и операциями `+`, `-`, `*`. При переполнении сохраняются младшие 32 бита результата, как у `rustc -C overflow-checks=off`. Объектный файл и исполняемую программу пока создают внешние ассемблер и линкер.

Из каталога `rc` под Windows с установленными Rust GNU и GCC:

```powershell
cargo +stable-x86_64-pc-windows-gnu build --offline --target x86_64-pc-windows-gnu
.\target\x86_64-pc-windows-gnu\debug\rc.exe win64 examples/score.rs target/score.s
gcc target/score.s examples/check.c -o target/check.exe
.\target\check.exe
```

Для повторной генерации укажите новое имя файла. `rc` останавливается, если выходной файл уже существует.
