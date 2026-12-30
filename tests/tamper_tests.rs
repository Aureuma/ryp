use anyhow::{Result, ensure};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use util::{CommandExt, Prng, assert_clean_failure, assert_success};

mod util;

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

struct Small {
    dir: tempfile::TempDir,
    root: PathBuf,
    sym: PathBuf,
    plaintext: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl Small {
    fn new(seed: u64, len: usize) -> Result<Self> {
        let dir = tempfile::TempDir::new()?;
        let root = dir.path().to_path_buf();
        let sym = util::symmetric_key_file(&root, "sym", seed)?;
        let mut rng = Prng::new(seed ^ 0x77);
        let plaintext = rng.bytes(len);
        let output = util::main_cmd(["--symmetric-key", &s(&sym)])
            .stdin_buf(&plaintext)?
            .output()?;
        assert_success(&output);
        Ok(Small {
            dir,
            root,
            sym,
            plaintext,
            ciphertext: output.stdout,
        })
    }

    fn decrypt_stream(&self, data: &[u8]) -> Result<Output> {
        Ok(util::main_cmd(["-d", "--symmetric-key", &s(&self.sym)])
            .stdin_buf(data)?
            .output()?)
    }

    fn decrypt_file_attempt(&self, data: &[u8]) -> Result<Output> {
        let input = self.root.join("x.ryp");
        let plain = self.root.join("x");
        let _ = fs::remove_file(&plain);
        fs::write(&input, data)?;
        let output =
            util::main_cmd(["-d", "--symmetric-key", &s(&self.sym), "-D", &s(&input)]).output()?;
        Ok(output)
    }
}

fn assert_no_wrong_plaintext(output: &Output, expected: &[u8]) {
    if output.status.success() {
        assert_eq!(
            output.stdout, expected,
            "tampered input decrypted to wrong output"
        );
    } else {
        assert_clean_failure(output);
    }
}

#[test]
fn wrong_password_refused_file_mode() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pw = util::password_file(root, "pw", "correct")?;
    let wrong = util::password_file(root, "pw-wrong", "incorrect")?;
    let pt: &[u8] = b"secret data";
    let ct_output = util::main_cmd(["--password-file", &s(&pw)])
        .stdin_buf(pt)?
        .output()?;
    assert_success(&ct_output);
    let input = util::create_file(root, "x.ryp", &ct_output.stdout)?;
    let output =
        util::main_cmd(["-d", "--password-file", &s(&wrong), "-D", &s(&input)]).output()?;
    assert_clean_failure(&output);
    assert!(util::stderr_text(&output).contains("Invalid or insufficient credentials"));
    assert!(
        input.exists(),
        "input must survive failed decrypt even with -D"
    );
    assert!(!root.join("x").exists(), "no output file may be left");
    Ok(())
}

#[test]
fn wrong_symmetric_key_refused_file_mode() -> Result<()> {
    let small = Small::new(501, 2_048)?;
    let wrong = util::symmetric_key_file(&small.root, "sym-wrong", 502)?;
    let input = util::create_file(&small.root, "x.ryp", &small.ciphertext)?;
    let output =
        util::main_cmd(["-d", "--symmetric-key", &s(&wrong), "-D", &s(&input)]).output()?;
    assert_clean_failure(&output);
    assert!(input.exists());
    assert!(!small.root.join("x").exists());
    let _keep = &small.dir;
    Ok(())
}

#[test]
fn wrong_private_key_refused_file_mode() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let privkey = root.join("key");
    let wrong_priv = root.join("wrong-key");
    for p in [&privkey, &wrong_priv] {
        let output = util::main_cmd(["-g", "-q", &s(p)]).output()?;
        assert_success(&output);
    }
    let pt: &[u8] = b"for the right key only";
    let ct_output = util::main_cmd(["--public-key", &s(&privkey.with_extension("pub"))])
        .stdin_buf(pt)?
        .output()?;
    assert_success(&ct_output);
    let input = util::create_file(root, "x.ryp", &ct_output.stdout)?;
    let output =
        util::main_cmd(["-d", "--private-key", &s(&wrong_priv), "-D", &s(&input)]).output()?;
    assert_clean_failure(&output);
    assert!(input.exists());
    assert!(!root.join("x").exists());
    Ok(())
}

#[test]
fn sample_byte_flips_never_produce_wrong_plaintext() -> Result<()> {
    let small = Small::new(511, 4_096)?;
    let _keep = &small.dir;
    let data = &small.ciphertext;
    let header_end = util::header_end(data)?;
    let header_len = util::header_len(data)?;
    let mut offsets: BTreeSet<usize> = BTreeSet::new();
    for off in [
        0usize,
        1,
        3,
        4,
        5,
        6,
        7,
        8,
        8 + header_len / 2,
        header_end.saturating_sub(1),
        8 + header_len,
        header_end,
        header_end + 10,
        data.len() - 17,
        data.len() - 16,
        data.len() - 1,
    ] {
        if off < data.len() {
            offsets.insert(off);
        }
    }
    for off in offsets {
        let mut tampered = data.clone();
        tampered[off] ^= 0xff;
        let output = small.decrypt_stream(&tampered)?;
        assert_no_wrong_plaintext(&output, &small.plaintext);
    }
    Ok(())
}

#[test]
fn exhaustive_header_byte_flips() -> Result<()> {
    let small = Small::new(521, 2_048)?;
    let _keep = &small.dir;
    let data = &small.ciphertext;
    let header_end = util::header_end(data)?;
    for off in 8..header_end {
        let mut tampered = data.clone();
        tampered[off] ^= 0xff;
        let output = small.decrypt_file_attempt(&tampered)?;
        if output.status.success() {
            let plain = small.root.join("x");
            assert!(plain.exists(), "success at {} left no output", off);
            assert_eq!(
                fs::read(&plain)?,
                small.plaintext,
                "header flip at {} succeeded with wrong output",
                off
            );
        } else {
            assert_clean_failure(&output);
            assert!(
                small.root.join("x.ryp").exists(),
                "input must survive failed decrypt at offset {}",
                off
            );
            assert!(
                !small.root.join("x").exists(),
                "output left behind at offset {}: {}",
                off,
                util::stderr_text(&output)
            );
        }
    }
    Ok(())
}

#[test]
fn truncated_ciphertexts_refused() -> Result<()> {
    let small = Small::new(531, 4_096)?;
    let _keep = &small.dir;
    let data = &small.ciphertext;
    let header_end = util::header_end(data)?;
    let header_len = util::header_len(data)?;
    for cut in [
        0usize,
        1,
        4,
        7,
        8,
        header_end - 1,
        8 + header_len,
        header_end + 100,
        data.len() - 17,
        data.len() - 16,
        data.len() - 8,
        data.len() - 1,
    ] {
        if cut >= data.len() {
            continue;
        }
        let output = small.decrypt_stream(&data[..cut])?;
        assert_clean_failure(&output);
    }
    Ok(())
}

#[test]
fn truncated_last_chunk_shorter_than_mac_is_corrupt_error() -> Result<()> {
    let small = Small::new(541, 4_096)?;
    let _keep = &small.dir;
    let data = &small.ciphertext;
    let header_end = util::header_end(data)?;
    for cut in [header_end, header_end + 1, header_end + 8, header_end + 15] {
        let output = small.decrypt_stream(&data[..cut])?;
        assert_clean_failure(&output);
        assert!(
            util::stderr_text(&output).contains("Encrypted data is corrupt"),
            "cut {} stderr: {}",
            cut,
            util::stderr_text(&output)
        );
    }
    Ok(())
}

#[test]
fn appended_bytes_refused() -> Result<()> {
    let small = Small::new(551, 2_048)?;
    let _keep = &small.dir;
    for extra in [&b"X"[..], &b"XYZ"[..], &vec![7u8; 32][..]] {
        let mut tampered = small.ciphertext.clone();
        tampered.extend_from_slice(extra);
        let output = small.decrypt_stream(&tampered)?;
        assert_clean_failure(&output);
    }
    Ok(())
}

#[test]
fn swapped_chunk_segments_refused() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 561)?;
    let mut rng = Prng::new(562);
    let plaintext = rng.bytes(2 * 1024 * 1024 + 512 * 1024);
    let enc = util::main_cmd(["--symmetric-key", &s(&sym)])
        .stdin_buf(&plaintext)?
        .output()?;
    assert_success(&enc);
    let mut tampered = enc.stdout.clone();
    let start = util::header_end(&tampered)?;
    let block = 8 * 1024;
    let a = start;
    let b = start + 1_500_000;
    ensure!(b + block <= tampered.len(), "second segment out of range");
    for i in 0..block {
        tampered.swap(a + i, b + i);
    }
    let output = util::main_cmd(["-d", "--symmetric-key", &s(&sym)])
        .stdin_buf(&tampered)?
        .output()?;
    assert_clean_failure(&output);
    assert_ne!(output.stdout, plaintext);
    Ok(())
}

#[test]
fn empty_input_refused() -> Result<()> {
    let small = Small::new(571, 512)?;
    let _keep = &small.dir;
    let output = small.decrypt_stream(b"")?;
    assert_clean_failure(&output);

    let input = util::create_file(&small.root, "x.ryp", b"")?;
    let output =
        util::main_cmd(["-d", "--symmetric-key", &s(&small.sym), "-D", &s(&input)]).output()?;
    assert_clean_failure(&output);
    assert!(input.exists());
    assert!(!small.root.join("x").exists());
    Ok(())
}

#[test]
fn random_non_ryp_input_refused() -> Result<()> {
    let small = Small::new(581, 512)?;
    let _keep = &small.dir;
    let mut rng = Prng::new(582);
    let mut junk = rng.bytes(4_096);
    junk[..4].copy_from_slice(b"nope");
    let output = small.decrypt_stream(&junk)?;
    assert_clean_failure(&output);

    let text = b"this is not an encrypted file at all, just plain text.\n";
    let output = small.decrypt_stream(text)?;
    assert_clean_failure(&output);
    Ok(())
}

#[test]
fn header_length_above_limit_refused() -> Result<()> {
    let small = Small::new(591, 512)?;
    let _keep = &small.dir;
    for len in [(16 * 1024 * 1024 + 1u32), u32::MAX] {
        let mut data = Vec::new();
        data.extend_from_slice(b"rypt");
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&[0u8; 64]);
        let output = small.decrypt_stream(&data)?;
        assert_clean_failure(&output);
        assert!(
            util::stderr_text(&output).contains("Header is too large"),
            "len {} stderr: {}",
            len,
            util::stderr_text(&output)
        );
    }
    Ok(())
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        ensure!(*pos < data.len(), "truncated varint");
        let b = data[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        ensure!(shift < 64, "varint too long");
    }
    Ok(result)
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

struct Field {
    num: u64,
    raw: Vec<u8>,
}

fn parse_fields(data: &[u8]) -> Result<Vec<Field>> {
    let mut fields = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let start = pos;
        let tag = read_varint(data, &mut pos)?;
        let num = tag >> 3;
        let wire = tag & 7;
        match wire {
            0 => {
                read_varint(data, &mut pos)?;
            }
            2 => {
                let len = read_varint(data, &mut pos)? as usize;
                ensure!(pos + len <= data.len(), "length-delim overruns field");
                pos += len;
            }
            _ => anyhow::bail!("unsupported wire type {}", wire),
        }
        fields.push(Field {
            num,
            raw: data[start..pos].to_vec(),
        });
    }
    Ok(fields)
}

fn field_value(raw: &[u8], skip_tag: bool) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let _tag = read_varint(raw, &mut pos)?;
    if skip_tag {
        let len = read_varint(raw, &mut pos)? as usize;
        ensure!(pos + len <= raw.len(), "overrun");
        return Ok(raw[pos..pos + len].to_vec());
    }
    Ok(raw[pos..].to_vec())
}

fn make_varint_field(num: u64, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(num << 3, &mut out);
    encode_varint(value, &mut out);
    out
}

fn make_bytes_field(num: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint((num << 3) | 2, &mut out);
    encode_varint(value.len() as u64, &mut out);
    out.extend_from_slice(value);
    out
}

fn set_varint_field(fields: &mut Vec<Field>, num: u64, value: u64) {
    fields.retain(|f| f.num != num);
    fields.insert(
        0,
        Field {
            num,
            raw: make_varint_field(num, value),
        },
    );
}

fn set_bytes_field(fields: &mut Vec<Field>, target: u64, value: &[u8]) {
    for f in fields.iter_mut() {
        if f.num == target {
            f.raw = make_bytes_field(target, value);
            return;
        }
    }
    fields.push(Field {
        num: target,
        raw: make_bytes_field(target, value),
    });
}

fn join_fields(fields: &[Field]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&f.raw);
    }
    out
}

fn rewrite_header(
    ciphertext: &[u8],
    part_index: usize,
    num_key_parts: Option<u64>,
    threshold: Option<u64>,
    empty_key_data: bool,
) -> Result<Vec<u8>> {
    let header_len = util::header_len(ciphertext)?;
    let header_end = util::header_end(ciphertext)?;
    let header = &ciphertext[8..8 + header_len];
    let mut top = parse_fields(header)?;
    let mut payload_idx = None;
    for (i, f) in top.iter().enumerate() {
        if f.num == 7 {
            payload_idx = Some(i);
        }
    }
    let payload_idx = payload_idx.context("no payload key field")?;
    let payload_raw = top[payload_idx].raw.clone();
    let payload_value = field_value(&payload_raw, true)?;
    let mut payload_fields = parse_fields(&payload_value)?;
    if let Some(t) = threshold {
        set_varint_field(&mut payload_fields, 1, t);
    }
    let mut part_seen = 0usize;
    for f in payload_fields.iter_mut() {
        if f.num != 2 {
            continue;
        }
        if part_seen == part_index {
            let value = field_value(&f.raw.clone(), true)?;
            let mut part_fields = parse_fields(&value)?;
            if let Some(n) = num_key_parts {
                set_varint_field(&mut part_fields, 1, n);
            }
            if empty_key_data {
                set_bytes_field(&mut part_fields, 2, b"");
            }
            let new_value = join_fields(&part_fields);
            f.raw = make_bytes_field(2, &new_value);
        }
        part_seen += 1;
    }
    ensure!(part_seen > part_index, "key part index out of range");
    let new_payload = join_fields(&payload_fields);
    top[payload_idx].raw = make_bytes_field(7, &new_payload);
    let new_header = join_fields(&top);
    let mut out = Vec::new();
    out.extend_from_slice(b"rypt");
    out.extend_from_slice(&(new_header.len() as u32).to_le_bytes());
    out.extend_from_slice(&new_header);
    let pad = (8 - new_header.len() % 8) % 8;
    out.extend_from_slice(&vec![0u8; pad]);
    out.extend_from_slice(&ciphertext[header_end..]);
    Ok(out)
}

use anyhow::Context;

#[test]
fn malformed_header_never_panics() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pw = util::password_file(root, "pw", "correct")?;
    let sym = util::symmetric_key_file(root, "sym", 601)?;
    let privkey = root.join("key");
    let gen_output = util::main_cmd(["-g", "-q", &s(&privkey)]).output()?;
    assert_success(&gen_output);
    let pubkey = privkey.with_extension("pub");

    let pt: &[u8] = b"malformed header target";
    let enc = util::main_cmd([
        "--require-all-keys",
        "--password-file",
        &s(&pw),
        "--symmetric-key",
        &s(&sym),
        "--public-key",
        &s(&pubkey),
    ])
    .stdin_buf(pt)?
    .output()?;
    assert_success(&enc);
    let original = enc.stdout;

    let cases: Vec<Vec<u8>> = vec![
        rewrite_header(&original, 0, Some(u64::MAX), None, false)?,
        rewrite_header(&original, 0, Some(2), Some(4), false)?,
        rewrite_header(&original, 0, None, None, true)?,
        rewrite_header(&original, 0, None, Some(u64::MAX), false)?,
    ];
    for (i, tampered) in cases.iter().enumerate() {
        let output = util::main_cmd([
            "-d",
            "--password-file",
            &s(&pw),
            "--symmetric-key",
            &s(&sym),
            "--private-key",
            &s(&privkey),
        ])
        .stdin_buf(tampered)?
        .output()?;
        assert_clean_failure(&output);
        let _ = i;
    }
    Ok(())
}
