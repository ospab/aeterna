// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Short usage notes for the shell and selected AETERNA commands.

use alloc::format;
use alloc::string::String;

const INDEX: &str = concat!(
    "AETERNA sh help\n",
    "Usage: help [TOPIC]\n",
    "  Shell:    cd\n",
    "  Files:    ls, wc\n",
    "  System:   ps, free\n",
    "  Network:  netstat, curl\n",
    "Examples: help ps, help curl.\n",
    "Keys: Tab completes, Up/Down recalls history, Ctrl+C interrupts.\n",
    "Use kcmd help for the kernel shell's command list.\n",
);

fn topic(args: &[String]) -> Result<&'static str, String> {
    let name = match args {
        [] => return Ok(INDEX),
        [arg] => arg.as_str(),
        _ => return Err(String::from("usage: help [TOPIC]")),
    };
    Ok(match name {
        "help" | "--help" => INDEX,
        "cd" => concat!(
            "Usage: cd [DIR | -]\n",
            "Change the shell's working directory (PWD). With no argument, use HOME.\n",
            "cd - returns to the previous directory (OLDPWD) and prints it.\n",
        ),
        "ls" => concat!(
            "Usage: ls [-a] [-l] [-d] [-1] [--] [PATH ...]\n",
            "List paths or directory contents. With no path, list the current directory.\n",
            "  -a  include names starting with a dot\n",
            "  -l  show a directory marker and byte size; no permission bits\n",
            "  -d  list directory operands themselves instead of their contents\n",
            "  -1  print one entry per line\n",
        ),
        "ps" => concat!(
            "Usage: ps [aux] [-A | -e | -p PID[,PID] | --pid PID[,PID]]\n",
            "List live scheduler tasks. -A and -e are the same as the default.\n",
            "  aux            add priority and memory charged by the kernel (KiB)\n",
            "  -p, --pid      select decimal PIDs; repeat to select more PIDs\n",
            "  -h, --help     show the command's help\n",
            "The form --pid=PID[,PID] also works. No matching PID exits 1.\n",
            "A PID filter cannot be combined with -A or -e.\n",
        ),
        "free" => concat!(
            "Usage: free [--help]\n",
            "Read /proc/meminfo and show physical allocator and kernel heap usage.\n",
            "The heap is already included in used physical memory.\n",
        ),
        "netstat" => concat!(
            "Usage: netstat [-i | --interfaces | --wifi | --wifi-scan-results | --help]\n",
            "  no arguments     interface, ARP cache and default gateway view (kernel)\n",
            "  -i, --interfaces NIC link and stack RX/TX counters from /proc/net/dev\n",
            "  --wifi           report Wi-Fi status when available\n",
            "  --wifi-scan-results show cached Wi-Fi networks without starting a scan\n",
            "  -h, --help       show the command's help\n",
        ),
        "wc" => concat!(
            "Usage: wc [-l] [-w] [-c] [--] [FILE ...]\n",
            "  -l  count newline bytes\n",
            "  -w  count whitespace-separated words\n",
            "  -c  count bytes\n",
            "With no options, show all three counts. Use - or no operands to read stdin.\n",
        ),
        "curl" => concat!(
            "Usage: curl [-IiLvs] [-o FILE] [-H HEADER] [-X METHOD] [-d DATA] URL\n",
            "AETERNA's kernel HTTP/1.x client: one HTTP/HTTPS URL, 512 KiB per response.\n",
            "  -I, --head      request headers only; -i, --include adds headers to output\n",
            "  -L, --location  follow supported redirects\n",
            "  -v, --verbose   show request and response headers\n",
            "  -s, --silent    suppress some diagnostics and notices, not the body\n",
            "  -o, --output    save the body to a file; not with -I or -i\n",
            "  -H, --header    add a header in 'Name: value' form\n",
            "  -X, --request   choose an uppercase method\n",
            "  -d, --data      send literal form data (default method POST); no @file\n",
            "  -h, --help      show command help; -V, --version shows the version\n",
        ),
        _ => return Err(format!("help: no topic for {name:?}; run help for the list")),
    })
}

/// Print a built-in topic without looking up or running a command.
pub(crate) fn run(args: &[String], out: impl FnOnce(&str), err: impl FnOnce(&str)) -> i32 {
    match topic(args) {
        Ok(text) => {
            out(text);
            0
        }
        Err(message) => {
            err(&message);
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(name: &str) -> &'static str {
        topic(&[String::from(name)]).unwrap()
    }

    #[test]
    fn index_has_the_documented_topics_and_kernel_help_is_explicit() {
        let index = topic(&[]).unwrap();
        assert_eq!(get("help"), index);
        assert_eq!(get("--help"), index);
        for name in ["cd", "ls", "ps", "free", "netstat", "wc", "curl"] {
            assert!(index.contains(name));
            assert!(get(name).starts_with(&format!("Usage: {name} ")));
        }
        assert!(index.contains("kcmd help"));
    }

    #[test]
    fn flags_describe_the_local_tools_not_upstream_versions() {
        assert!(get("cd").contains("OLDPWD"));
        assert!(get("ls").contains("no permission bits"));
        assert!(get("ls").contains("-1  print one entry per line"));
        assert!(get("ps").contains("--pid") && get("ps").contains("charged"));
        assert!(!get("ps").contains("-ef"));
        assert!(get("free").contains("/proc/meminfo"));
        assert!(get("netstat").contains("stack RX/TX"));
        assert!(get("wc").contains("count bytes") && !get("wc").contains("-m"));
        assert!(get("curl").contains("HTTP/1.x") && get("curl").contains("no @file"));
    }

    #[test]
    fn rejects_unknown_topics_and_multiple_operands() {
        let unknown = topic(&[String::from("missing")]).unwrap_err();
        assert!(unknown.contains("no topic for"));
        let bad = topic(&[String::from("ps"), String::from("wc")]).unwrap_err();
        assert_eq!(bad, "usage: help [TOPIC]");
        assert!(!topic(&[String::from("\u{1b}[2J")]).unwrap_err().contains('\u{1b}'));
    }

    #[test]
    fn builtin_routes_text_and_errors_to_different_streams() {
        let mut output = String::new();
        let mut error = String::new();
        let ok = run(&[String::from("ps")], |s| output.push_str(s), |s| error.push_str(s));
        assert_eq!(ok, 0);
        assert!(output.starts_with("Usage: ps") && error.is_empty());
        output.clear();

        let bad = run(&[String::from("missing")], |s| output.push_str(s), |s| error.push_str(s));
        assert_eq!(bad, 2);
        assert!(output.is_empty() && error.contains("no topic for"));
    }
}
