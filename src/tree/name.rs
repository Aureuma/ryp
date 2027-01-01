//! Rules for names in an archive. They are the same on every system and in both directions.

use std::ffi::OsStr;
use std::fmt::Write;

use anyhow::bail;

use super::LIMITS;

/// Checks one path component: portable, not empty, and not a way out of its directory.
pub fn check(name: &str) -> anyhow::Result<()> {
    if let Some(problem) = problem(name) {
        bail!("Invalid name '{}': it {}", escape(name.as_bytes()), problem);
    }
    Ok(())
}

/// A name or path for messages, with control characters and invalid text escaped.
pub fn printable(name: &OsStr) -> String {
    escape(name.as_encoded_bytes())
}

/// `printable` for bytes that should be UTF-8.
pub(super) fn escape(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_control() || changes_layout(c) {
                text.extend(c.escape_unicode());
            } else {
                text.push(c);
            }
        }
        for byte in chunk.invalid() {
            write!(text, "\\x{byte:02x}").expect("writing to a string does not fail");
        }
    }
    text
}

/// Characters outside the control category that reorder the text around them or break the line.
fn changes_layout(c: char) -> bool {
    matches!(
        c,
        '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn problem(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        Some("is empty")
    } else if name.len() > LIMITS.name_bytes {
        Some("is longer than 1024 bytes")
    } else if name == "." || name == ".." {
        Some("refers to a folder")
    } else if name.contains(['/', '\\']) {
        Some("contains a slash or a backslash")
    } else if name.contains(char::is_control) {
        Some("contains a control character")
    } else if name.contains(['<', '>', ':', '"', '|', '?', '*']) {
        Some("contains one of < > : \" | ? *")
    } else if name.ends_with([' ', '.']) {
        Some("ends with a space or a dot")
    } else if is_device(name) {
        Some("is reserved for a device on Windows")
    } else {
        None
    }
}

/// Windows ignores the extension of a device name, and spaces before the extension.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
        || stem.split_at_checked(3).is_some_and(|(port, number)| {
            (port.eq_ignore_ascii_case("COM") || port.eq_ignore_ascii_case("LPT"))
                && matches!(
                    number,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_names_are_accepted() {
        let longest = "é".repeat(512);
        for name in [
            "a",
            ".note",
            "...a",
            " leading space",
            "two words.tar.gz",
            "it's (1) [copy] & more; $HOME ~ %20 #1!",
            "café",
            "cafe\u{301}",
            "日本語",
            "👩\u{200d}💻",
            "CONSOLE",
            "COM",
            "COM0",
            "COM10",
            "COM⁴",
            "LPT-1",
            "CONIN",
            "a.con",
            ".con",
            &longest,
        ] {
            assert!(check(name).is_ok(), "{name:?} was rejected");
        }
    }

    #[test]
    fn names_that_are_not_portable_are_rejected() {
        let too_long = "é".repeat(512) + "a";
        for (name, reason) in [
            ("", "is empty"),
            (".", "refers to a folder"),
            ("..", "refers to a folder"),
            ("...", "ends with"),
            ("/", "slash"),
            ("/etc", "slash"),
            ("../a", "slash"),
            ("a\\b", "slash"),
            ("C:", "contains one of"),
            ("a:stream", "contains one of"),
            ("a ", "ends with"),
            ("a.", "ends with"),
            (&too_long, "longer than 1024 bytes"),
        ] {
            let message = check(name).unwrap_err().to_string();
            assert!(message.contains(reason), "{name:?}: {message}");
        }
        for c in "<>:\"|?*".chars() {
            assert!(check(&format!("a{c}b")).is_err(), "{c:?} was accepted");
        }
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}') {
            let message = check(&format!("a{c}b")).unwrap_err().to_string();
            assert!(message.contains("control character"), "{c:?}: {message}");
            assert!(!message.contains(c), "{c:?} is not escaped");
        }
    }

    #[test]
    fn device_names_are_rejected_in_any_case_and_with_any_extension() {
        let ports = ["COM", "LPT"].into_iter().flat_map(|port| {
            "123456789¹²³"
                .chars()
                .map(move |number| format!("{port}{number}"))
        });
        for device in ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
            .into_iter()
            .map(String::from)
            .chain(ports)
        {
            for name in [
                device.clone(),
                device.to_lowercase(),
                format!("{device}.txt"),
                format!("{device}.tar.gz"),
                format!("{device} .txt"),
            ] {
                let message = check(&name).unwrap_err().to_string();
                assert!(message.contains("device"), "{name:?}: {message}");
            }
        }
    }

    #[test]
    fn printable_escapes_only_what_a_terminal_must_not_see() {
        for (name, expected) in [
            ("日本 é e\u{301} 👩\u{200d}💻 'a' \"b\"", None),
            ("a\u{1b}[2J\n", Some("a\\u{1b}[2J\\u{a}")),
            ("\u{85}\u{7f}", Some("\\u{85}\\u{7f}")),
            ("exe.\u{202e}txt", Some("exe.\\u{202e}txt")),
            (
                "\u{2066}\u{200f}\u{2028}",
                Some("\\u{2066}\\u{200f}\\u{2028}"),
            ),
        ] {
            assert_eq!(printable(OsStr::new(name)), expected.unwrap_or(name));
        }
        assert_eq!(escape(b"a\xff\xc3b\xc3\xa9"), "a\\xff\\xc3bé");
    }

    #[cfg(unix)]
    #[test]
    fn printable_escapes_invalid_unix_names() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(printable(OsStr::from_bytes(b"a/\xffb")), "a/\\xffb");
    }

    #[cfg(windows)]
    #[test]
    fn printable_escapes_unpaired_surrogates() {
        use std::os::windows::ffi::OsStringExt;
        let name = std::ffi::OsString::from_wide(&[0x61, 0xd800, 0x62]);
        assert_eq!(printable(&name), "a\\xed\\xa0\\x80b");
    }
}
