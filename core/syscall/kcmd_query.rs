// SPDX-License-Identifier: AGPL-3.0-only

/// Dispatch only named reads that do not enter the privileged command bridge.
/// Callers of this module must execute these using data APIs, without command
/// scopes, an interactive approval dialog, or the shared Plum console state.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Query<'a> {
    Uname(&'a str),
    TomatoSystem,
    TomatoRecord { name: &'a str, files_only: bool },
}

pub(super) fn select<'a>(args: &[&'a str]) -> Option<Query<'a>> {
    match args {
        ["uname"] => Some(Query::Uname("-s")),
        ["uname", arg @ ("-a" | "--all" | "-s" | "-n" | "-r" | "-m" | "-p" | "-v")] => Some(Query::Uname(arg)),
        ["tomato", "system"] => Some(Query::TomatoSystem),
        ["tomato", "-Qi", name] => Some(Query::TomatoRecord { name, files_only: false }),
        ["tomato", "-Ql", name] => Some(Query::TomatoRecord { name, files_only: true }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_queries_match() {
        assert_eq!(select(&["uname", "-a"]), Some(Query::Uname("-a")));
        assert_eq!(select(&["tomato", "system"]), Some(Query::TomatoSystem));
        assert_eq!(select(&["tomato", "-Qi", "calc"]), Some(Query::TomatoRecord { name: "calc", files_only: false }));
        assert_eq!(select(&["tomato", "-Ql", "calc"]), Some(Query::TomatoRecord { name: "calc", files_only: true }));
        for args in [
            &["uname", "-a", "extra"][..],
            &["uname", "-abr"],
            &["tomato", "system", "-y"],
            &["tomato", "system\ninstall"],
            &["tomato", "install", "calc"],
            &["tomato", "-Syu"],
            &["tomato", "-Qi", "calc", "cowsay"],
            &["hostname", "changed"],
            &["shutdown"],
        ] {
            assert_eq!(select(args), None);
        }
    }
}
