// SPDX-License-Identifier: AGPL-3.0-only
//! Bytes to text. UTF-8 is the default; Latin-1, Windows-1252 and Windows-1251 are
//! recognised when the server or the page declares them.

use alloc::string::String;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charset {
    Utf8,
    Latin1,
    Win1252,
    Win1251,
}

/// Map a charset label (`utf-8`, `ISO-8859-1`, `cp1251`, ...) to a supported charset.
pub fn from_label(label: &str) -> Option<Charset> {
    let l = label.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
    match l.as_str() {
        "utf-8" | "utf8" | "us-ascii" | "ascii" => Some(Charset::Utf8),
        "iso-8859-1" | "latin1" | "latin-1" | "iso8859-1" | "l1" => Some(Charset::Latin1),
        "windows-1252" | "cp1252" | "x-cp1252" => Some(Charset::Win1252),
        "windows-1251" | "cp1251" | "x-cp1251" => Some(Charset::Win1251),
        _ => None,
    }
}

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() { return None; }
    (0..=hay.len() - needle.len()).find(|&i| hay[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

fn charset_in(text: &[u8]) -> Option<Charset> {
    let i = find_ci(text, b"charset")?;
    let mut j = i + 7;
    while j < text.len() && (text[j] == b' ' || text[j] == b'=') { j += 1; }
    let start = j;
    if j < text.len() && (text[j] == b'"' || text[j] == b'\'') { j += 1; }
    let from = j;
    while j < text.len() && (text[j].is_ascii_alphanumeric() || text[j] == b'-' || text[j] == b'_') { j += 1; }
    let _ = start;
    let label = core::str::from_utf8(&text[from..j]).ok()?;
    from_label(label)
}

/// Decide the charset: HTTP header, byte order mark, `<meta>` in the first 2 KiB.
pub fn detect(body: &[u8], content_type: &str) -> Option<Charset> {
    if let Some(c) = charset_in(content_type.as_bytes()) { return Some(c); }
    if body.starts_with(&[0xEF, 0xBB, 0xBF]) { return Some(Charset::Utf8); }
    let head = &body[..body.len().min(2048)];
    charset_in(head)
}

const WIN1252_80: [u16; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
];

const WIN1251_80: [u16; 64] = [
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021, 0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
    0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x0020, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
    0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7, 0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
    0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7, 0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457,
];

fn single_byte(body: &[u8], cs: Charset) -> String {
    let mut s = String::with_capacity(body.len());
    for &b in body {
        let cp: u32 = match cs {
            Charset::Latin1 => b as u32,
            Charset::Win1252 => if (0x80..0xA0).contains(&b) { WIN1252_80[(b - 0x80) as usize] as u32 } else { b as u32 },
            Charset::Win1251 => {
                if b < 0x80 { b as u32 }
                else if b < 0xC0 { WIN1251_80[(b - 0x80) as usize] as u32 }
                else { 0x0410 + (b as u32 - 0xC0) }
            }
            Charset::Utf8 => b as u32,
        };
        s.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
    }
    s
}

/// Decode a response body. Without a declaration, valid UTF-8 is taken as UTF-8 and anything
/// else as Windows-1252.
pub fn decode(body: &[u8], content_type: &str) -> String {
    let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
    match detect(body, content_type) {
        Some(Charset::Utf8) => String::from_utf8_lossy(body).into_owned(),
        Some(cs) => single_byte(body, cs),
        None => match core::str::from_utf8(body) {
            Ok(s) => String::from(s),
            Err(_) => single_byte(body, Charset::Win1252),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_default() {
        assert_eq!(decode("привет".as_bytes(), "text/html"), "привет");
    }

    #[test]
    fn header_wins() {
        assert_eq!(decode(&[0xE9], "text/html; charset=ISO-8859-1"), "é");
        assert_eq!(decode(&[0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2], "text/html; charset=windows-1251"), "Привет");
    }

    #[test]
    fn meta_sniff() {
        let b = b"<html><head><meta charset=\"windows-1251\"></head>\xCF";
        assert!(decode(b, "").ends_with('П'));
        let b2 = b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\">\xE9";
        assert!(decode(b2, "").ends_with('é'));
    }

    #[test]
    fn invalid_utf8_falls_back() {
        assert_eq!(decode(&[0x93, b'a', 0x94], ""), "\u{201C}a\u{201D}");
    }
}
