// SPDX-License-Identifier: AGPL-3.0-only
//! Interactive TUI browser application for Surf in terminal environments (`no_std + alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::net::DocumentFetcher;
use crate::tui::render_html;
use crate::url::Url;

#[cfg(feature = "ring3")]
use liboos::{print, println};

/// Dump a URL's rendered text directly to standard output without interactive pager.
#[cfg(feature = "ring3")]
pub fn dump_url(url_str: &str, width: usize) {
    let url = Url::parse(url_str);
    let resp = DocumentFetcher::fetch(&url);
    let doc = render_html(&resp.html, width);

    println!("=== {} ===", doc.title);
    println!("URL: {}\n", url.as_str());

    for line in &doc.lines {
        println!("{}", line.to_string(width));
    }
}

#[cfg(feature = "ring3")]
fn read_line() -> Option<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = liboos::read(0, &mut b);
        if n <= 0 {
            if line.is_empty() {
                return None;
            }
            break;
        }
        match b[0] {
            b'\n' => break,
            b'\r' => {}
            0x08 | 0x7f => {
                while let Some(c) = line.pop() {
                    if c & 0xC0 != 0x80 {
                        break;
                    }
                }
            }
            ch => line.push(ch),
        }
    }
    String::from_utf8(line).ok()
}

/// Interactive TUI pager and browser loop.
#[cfg(feature = "ring3")]
pub fn run_interactive(start_url: &str, width: usize, page_height: usize) {
    let mut current_url = Url::parse(start_url);
    let mut history: Vec<Url> = Vec::new();
    let mut forward: Vec<Url> = Vec::new();

    let actual_width = if width < 40 { 80 } else { width };
    let actual_page_height = if page_height < 5 { 20 } else { page_height };

    let mut doc = {
        let resp = DocumentFetcher::fetch(&current_url);
        render_html(&resp.html, actual_width)
    };
    let mut scroll_offset = 0usize;

    loop {
        let total_lines = doc.lines.len();
        let end_line = (scroll_offset + actual_page_height).min(total_lines);

        // Header (pure ASCII, no misaligning box borders)
        println!();
        println!("================================================================================");
        println!("SURF TUI :: {}", doc.title);
        println!("URL: {}", current_url.as_str());
        println!("--------------------------------------------------------------------------------");

        if total_lines == 0 {
            println!("  (Empty page)");
        } else {
            for i in scroll_offset..end_line {
                println!("{}", doc.lines[i].to_string(actual_width));
            }
        }

        println!("--------------------------------------------------------------------------------");
        let page_info = if total_lines > 0 {
            format!("[Lines {}-{} of {}]", scroll_offset + 1, end_line, total_lines)
        } else {
            String::from("[Empty]")
        };

        println!(
            "{} | [Enter/n] Next | [p] Prev | [g] URL | [1-{}] Link | [b] Back | [q] Quit",
            page_info,
            doc.links.len()
        );
        print!("surf> ");

        let input = match read_line() {
            Some(s) => s,
            None => break,
        };
        let cmd = input.trim();

        if cmd.is_empty() || cmd == "n" || cmd == "next" {
            if end_line < total_lines {
                scroll_offset += actual_page_height;
            } else {
                println!("  -- End of document --");
            }
            continue;
        }

        if cmd == "p" || cmd == "prev" {
            scroll_offset = scroll_offset.saturating_sub(actual_page_height);
            continue;
        }

        if cmd == "t" || cmd == "top" {
            scroll_offset = 0;
            continue;
        }

        if cmd == "q" || cmd == "quit" || cmd == "exit" {
            println!("Goodbye from Surf TUI.");
            break;
        }

        if cmd == "b" || cmd == "back" {
            if let Some(prev) = history.pop() {
                forward.push(current_url);
                current_url = prev;
                let resp = DocumentFetcher::fetch(&current_url);
                doc = render_html(&resp.html, actual_width);
                scroll_offset = 0;
            } else {
                println!("  (History is empty)");
            }
            continue;
        }

        if cmd == "f" || cmd == "forward" {
            if let Some(next) = forward.pop() {
                history.push(current_url);
                current_url = next;
                let resp = DocumentFetcher::fetch(&current_url);
                doc = render_html(&resp.html, actual_width);
                scroll_offset = 0;
            } else {
                println!("  (No forward history)");
            }
            continue;
        }

        if cmd == "r" || cmd == "reload" {
            let resp = DocumentFetcher::fetch(&current_url);
            doc = render_html(&resp.html, actual_width);
            scroll_offset = 0;
            continue;
        }

        if cmd == "h" || cmd == "help" || cmd == "?" {
            println!();
            println!("Surf TUI Commands:");
            println!("  [Enter] / n     - Scroll to next page");
            println!("  p               - Scroll to previous page");
            println!("  t               - Jump to top of page");
            println!("  <1-{}>          - Follow numbered link", doc.links.len());
            println!("  g <url>         - Navigate to custom URL (e.g. doc://architecture, about:home)");
            println!("  b               - Go back in history");
            println!("  f               - Go forward in history");
            println!("  r               - Reload current page");
            println!("  q               - Quit Surf TUI");
            continue;
        }

        // Check if user entered a link index
        if let Ok(num) = cmd.parse::<usize>() {
            if num >= 1 && num <= doc.links.len() {
                let (_, ref target_url) = doc.links[num - 1];
                let resolved = current_url.resolve(target_url);
                history.push(current_url);
                forward.clear();
                current_url = resolved;
                let resp = DocumentFetcher::fetch(&current_url);
                doc = render_html(&resp.html, actual_width);
                scroll_offset = 0;
                continue;
            } else {
                println!("  Unknown link [{}]. Valid links: 1-{}", num, doc.links.len());
                continue;
            }
        }

        // Check if user entered "g <url>" or typed a full url directly
        let nav_target = if let Some(target) = cmd.strip_prefix("g ") {
            Some(target.trim())
        } else if let Some(target) = cmd.strip_prefix("go ") {
            Some(target.trim())
        } else if cmd.contains("://") || cmd.starts_with("about:") || cmd.starts_with('/') {
            Some(cmd)
        } else {
            None
        };

        if let Some(target) = nav_target {
            let new_url = Url::parse(target);
            history.push(current_url);
            forward.clear();
            current_url = new_url;
            let resp = DocumentFetcher::fetch(&current_url);
            doc = render_html(&resp.html, actual_width);
            scroll_offset = 0;
            continue;
        }

        println!("  Unknown command '{}'. Type 'h' for help.", cmd);
    }
}
