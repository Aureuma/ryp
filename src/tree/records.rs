//! Encoding of single records. Each function appends one record to `out`. The caller is responsible
//! for the order of the records and for names that pass `name::check`.

use super::{PREFIX, TAG_END, TAG_ENTER, TAG_FILE, TAG_LEAVE};

/// Starts the stream.
pub fn prefix(out: &mut Vec<u8>) {
    out.extend_from_slice(PREFIX);
}

pub fn enter(out: &mut Vec<u8>, name: &str) {
    out.push(TAG_ENTER);
    push_name(out, name);
}

/// Everything of a file record except the body. Exactly `size` bytes of file data must follow.
pub fn file_header(out: &mut Vec<u8>, name: &str, size: u64) {
    out.push(TAG_FILE);
    push_name(out, name);
    out.extend_from_slice(&size.to_le_bytes());
}

pub fn leave(out: &mut Vec<u8>) {
    out.push(TAG_LEAVE);
}

/// Ends the stream.
pub fn end(out: &mut Vec<u8>) {
    out.push(TAG_END);
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    let length = u16::try_from(name.len()).expect("a checked name is at most 1024 bytes long");
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
}
