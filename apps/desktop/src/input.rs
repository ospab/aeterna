// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Keyboard decoder for desktop: turns raw events from `liboos::screen::key_event()`
//! into `oos_ui::event::Event`s (Key down/up, modifiers, text).

use oos_ui::event::{Event, Key, Modifiers};

static mut EXT: bool = false;
static mut LSHIFT: bool = false;
static mut RSHIFT: bool = false;
static mut HELD: u8 = 0;
static mut CAPS: bool = false;

const LCTRL: u8 = 1 << 0;
const RCTRL: u8 = 1 << 1;
const LALT: u8 = 1 << 2;
const RALT: u8 = 1 << 3;
const LMETA: u8 = 1 << 4;
const RMETA: u8 = 1 << 5;

fn modifier_transition(held: u8, side: u8, pressed: bool) -> u8 {
    if pressed { held | side } else { held & !side }
}

fn set_side(side: u8, pressed: bool) {
    unsafe { HELD = modifier_transition(HELD, side, pressed); }
}

pub fn reset() {
    unsafe {
        EXT = false;
        LSHIFT = false;
        RSHIFT = false;
        HELD = 0;
    }
}

fn mods() -> Modifiers {
    unsafe { Modifiers {
        shift: LSHIFT || RSHIFT,
        ctrl: HELD & (LCTRL | RCTRL) != 0,
        alt: HELD & (LALT | RALT) != 0,
        meta: HELD & (LMETA | RMETA) != 0,
    } }
}

const NORMAL: &[u8; 0x3A] = b"\x00\x001234567890-=\x08\tqwertyuiop[]\n\x00asdfghjkl;'`\x00\\zxcvbnm,./\x00*\x00 ";
const SHIFTED: &[u8; 0x3A] = b"\x00\x00!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\x00ASDFGHJKL:\"~\x00|ZXCVBNM<>?\x00*\x00 ";

/// Next keyboard event, if any.
pub fn poll_key() -> Option<Event> {
    let ev = liboos::screen::key_event()?;
    let ext = ev.extended;
    let up = !ev.pressed;
    let code = ev.code;

    let key = if ext {
        match code {
            0x1C => Key::Enter,
            0x1D => { set_side(RCTRL, !up); Key::Ctrl }
            0x38 => { set_side(RALT, !up); Key::Alt }
            0x47 => Key::Home,
            0x48 => Key::Up,
            0x49 => Key::PageUp,
            0x4B => Key::Left,
            0x4D => Key::Right,
            0x4F => Key::End,
            0x50 => Key::Down,
            0x51 => Key::PageDown,
            0x53 => Key::Delete,
            0x5B => { set_side(LMETA, !up); Key::Meta }
            0x5C => { set_side(RMETA, !up); Key::Meta }
            0x35 => Key::Char('/'),
            _ => return None,
        }
    } else {
        match code {
            0x01 => Key::Escape,
            0x0E => Key::Backspace,
            0x0F => Key::Tab,
            0x1C => Key::Enter,
            0x1D => { set_side(LCTRL, !up); Key::Ctrl }
            0x2A => { unsafe { LSHIFT = !up; } Key::Shift }
            0x36 => { unsafe { RSHIFT = !up; } Key::Shift }
            0x38 => { set_side(LALT, !up); Key::Alt }
            0x3A => { if !up { unsafe { CAPS = !CAPS; } } return None; }
            0x3B..=0x44 => Key::F(code - 0x3A),
            0x57 => Key::F(11),
            0x58 => Key::F(12),
            0x47 => Key::Home,
            0x48 => Key::Up,
            0x49 => Key::PageUp,
            0x4B => Key::Left,
            0x4D => Key::Right,
            0x4F => Key::End,
            0x50 => Key::Down,
            0x51 => Key::PageDown,
            0x53 => Key::Delete,
            c if (c as usize) < NORMAL.len() && NORMAL[c as usize] >= 0x20 => {
                let m = mods();
                let mut ch = if m.shift { SHIFTED[c as usize] } else { NORMAL[c as usize] } as char;
                if unsafe { CAPS } && ch.is_ascii_alphabetic() {
                    ch = if m.shift { ch.to_ascii_lowercase() } else { ch.to_ascii_uppercase() };
                }
                Key::Char(ch)
            }
            _ => return None,
        }
    };

    let mods = mods();
    let text = match key {
        Key::Char(c) if !up && !mods.ctrl && !mods.alt && !mods.meta => Some(c),
        _ => None,
    };

    Some(if up {
        Event::KeyUp { key, mods }
    } else {
        Event::KeyDown { key, mods, text }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_is_side_specific_and_press_is_idempotent() {
        for (left, right) in [(LCTRL, RCTRL), (LALT, RALT), (LMETA, RMETA)] {
            for (first, second) in [(left, right), (right, left)] {
                let held = modifier_transition(0, first, true);
                assert_eq!(modifier_transition(held, first, true), first);
                let held = modifier_transition(held, second, true);
                assert_eq!(modifier_transition(held, first, false), second);
                assert_eq!(modifier_transition(second, second, false), 0);
            }
        }
        assert_eq!(modifier_transition(LCTRL | RMETA, LCTRL, false), RMETA);
    }
}
