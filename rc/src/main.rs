use std::fmt::Write as _;
use std::{env, fs, process::ExitCode};

struct Compiler<'a> {
    rest: &'a str,
    source_len: usize,
    params: Vec<&'a str>,
    asm: String,
}

impl<'a> Compiler<'a> {
    fn error(&self, expected: &str) -> String {
        format!("байт {}: ожидается {expected}", self.source_len - self.rest.len() + 1)
    }

    fn skip_whitespace(&mut self) {
        self.rest = self.rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
    }

    fn take(&mut self, token: &str) -> bool {
        self.skip_whitespace();
        if let Some(after) = self.rest.strip_prefix(token) {
            self.rest = after;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, token: &str) -> Result<(), String> {
        self.take(token).then_some(()).ok_or_else(|| self.error(token))
    }

    fn ident(&mut self) -> Result<&'a str, String> {
        self.skip_whitespace();
        let is_start = |b: u8| b.is_ascii_alphabetic() || b == b'_';
        if !self.rest.bytes().next().is_some_and(is_start) {
            return Err(self.error("идентификатор ASCII"));
        }
        let len = self.rest.bytes().take_while(|b| is_start(*b) || b.is_ascii_digit()).count();
        let (ident, after) = self.rest.split_at(len);
        if ident == "_" {
            return Err(self.error("имя"));
        }
        self.rest = after;
        Ok(ident)
    }

    fn keyword(&mut self, keyword: &str) -> Result<(), String> {
        let at_keyword = self.rest;
        if self.ident()? == keyword {
            Ok(())
        } else {
            self.rest = at_keyword.trim_start_matches(|c: char| c.is_ascii_whitespace());
            Err(self.error(keyword))
        }
    }

    fn name(&mut self) -> Result<&'a str, String> {
        let name = self.ident()?;
        if matches!(name,
            "as" | "break" | "const" | "continue" | "crate" | "else" | "enum" | "extern"
            | "false" | "fn" | "for" | "if" | "impl" | "in" | "let" | "loop" | "match" | "mod"
            | "move" | "mut" | "pub" | "ref" | "return" | "self" | "Self" | "static" | "struct"
            | "super" | "trait" | "true" | "type" | "unsafe" | "use" | "where" | "while"
            | "async" | "await" | "dyn" | "abstract" | "become" | "box" | "do" | "final"
            | "macro" | "override" | "priv" | "try" | "typeof" | "unsized" | "virtual" | "yield"
        ) {
            return Err(format!("зарезервированное имя: {name}"));
        }
        Ok(name)
    }

    fn operand(&mut self, depth: u8) -> Result<(), String> {
        if self.take("(") {
            if depth == 64 {
                return Err("вложенность скобок превышает 64".into());
            }
            self.expr(0, depth + 1)?;
            return self.expect(")");
        }
        let digits = self.rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            let (literal, after) = self.rest.split_at(digits);
            let value: i32 = literal.parse().map_err(|_| self.error("неотрицательный литерал i32"))?;
            self.rest = after;
            writeln!(self.asm, "    movl ${value}, %eax").unwrap();
            return Ok(());
        }
        let name = self.ident()?;
        let index = self.params.iter().position(|&param| param == name)
            .ok_or_else(|| format!("неизвестный параметр: {name}"))?;
        writeln!(self.asm, "    movl {}(%rbp), %eax", -4 - 4 * index as i32).unwrap();
        Ok(())
    }

    fn expr(&mut self, min_precedence: u8, depth: u8) -> Result<(), String> {
        self.operand(depth)?;
        loop {
            self.skip_whitespace();
            let (op, precedence) = match self.rest.as_bytes().first() {
                Some(b'+') => ("addl", 1),
                Some(b'-') => ("subl", 1),
                Some(b'*') => ("imull", 2),
                _ => return Ok(()),
            };
            if precedence < min_precedence {
                return Ok(());
            }
            self.rest = &self.rest[1..];
            self.asm.push_str("    pushq %rax\n");
            self.expr(precedence + 1, depth)?;
            writeln!(self.asm, "    movl %eax, %r10d\n    popq %rax\n    {op} %r10d, %eax").unwrap();
        }
    }

    fn function(mut self, windows: bool) -> Result<String, String> {
        if self.take("#[") {
            self.keyword("no_mangle")?;
            self.expect("]")?;
        }
        self.keyword("pub")?;
        self.keyword("extern")?;
        self.expect("\"C\"")?;
        self.keyword("fn")?;
        let name = self.name()?;
        self.expect("(")?;
        while !self.take(")") {
            if self.params.len() == 2 {
                return Err(self.error("не более двух параметров"));
            }
            let name = self.name()?;
            if self.params.contains(&name) {
                return Err(format!("повторное имя параметра: {name}"));
            }
            self.expect(":")?;
            self.keyword("i32")?;
            self.params.push(name);
            if !self.take(",") {
                self.expect(")")?;
                break;
            }
        }
        self.expect("->")?;
        self.keyword("i32")?;
        self.expect("{")?;
        let registers = if windows { ["%ecx", "%edx"] } else { ["%edi", "%esi"] };
        writeln!(self.asm, ".text\n.globl {name}").unwrap();
        if windows {
            writeln!(self.asm, ".seh_proc {name}").unwrap();
        }
        writeln!(self.asm, "{name}:\n    pushq %rbp").unwrap();
        if windows {
            self.asm.push_str(
                "    .seh_pushreg %rbp\n    subq $16, %rsp\n    .seh_stackalloc 16\n    leaq 16(%rsp), %rbp\n    .seh_setframe %rbp, 16\n    .seh_endprologue\n",
            );
        } else {
            self.asm.push_str("    movq %rsp, %rbp\n    subq $16, %rsp\n");
        }
        for (index, register) in registers.iter().take(self.params.len()).enumerate() {
            writeln!(self.asm, "    movl {register}, {}(%rbp)", -4 - 4 * index as i32).unwrap();
        }
        self.expr(0, 0)?;
        self.expect("}")?;
        self.skip_whitespace();
        if !self.rest.is_empty() {
            return Err(self.error("конец файла"));
        }
        if windows {
            self.asm.push_str("    leaq 0(%rbp), %rsp\n    popq %rbp\n    ret\n    .seh_endproc\n");
        } else {
            self.asm.push_str("    leave\n    ret\n.section .note.GNU-stack,\"\",@progbits\n");
        }
        Ok(self.asm)
    }
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [abi, input, output] = args.as_slice() else {
        return Err("использование: rc <win64|sysv> <исходник.rs> <вывод.s>".into());
    };
    let windows = match abi.to_str() {
        Some("win64") => true,
        Some("sysv") => false,
        _ => return Err("ABI должен быть win64 или sysv".into()),
    };
    let source = fs::read_to_string(input).map_err(|e| format!("{}: {e}", input.to_string_lossy()))?;
    let asm = Compiler { rest: &source, source_len: source.len(), params: Vec::new(), asm: String::new() }
        .function(windows)
        .map_err(|e| format!("{}: {e}", input.to_string_lossy()))?;
    use std::io::Write;
    fs::File::create_new(output).and_then(|mut file| file.write_all(asm.as_bytes()))
        .map_err(|e| format!("{}: {e}", output.to_string_lossy()))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rc: {error}");
            ExitCode::FAILURE
        }
    }
}
