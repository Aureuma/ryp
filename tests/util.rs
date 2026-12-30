#![allow(dead_code)]
use anyhow::{Result, ensure};
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub struct Prng(u64);

impl Prng {
    pub fn new(seed: u64) -> Self {
        Prng(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut offset = 0;
        while offset < out.len() {
            let bytes = self.next_u64().to_le_bytes();
            let take = std::cmp::min(8, out.len() - offset);
            out[offset..offset + take].copy_from_slice(&bytes[..take]);
            offset += take;
        }
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }

    pub fn alnum_string(&mut self, len: usize) -> String {
        const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        self.bytes(len)
            .iter()
            .map(|b| CHARS[(*b as usize) % CHARS.len()] as char)
            .collect()
    }
}

pub fn random_bytes(rng: &mut Prng, len: usize) -> Vec<u8> {
    rng.bytes(len)
}

pub fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let cleaned: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    ensure!(cleaned.len() % 2 == 0, "odd number of hex characters");
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let mut i = 0;
    while i < cleaned.len() {
        let hi = (cleaned[i] as char).to_digit(16).context("invalid hex")?;
        let lo = (cleaned[i + 1] as char)
            .to_digit(16)
            .context("invalid hex")?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

use anyhow::Context;

pub fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ryp"))
}

pub fn cmd_for<I>(bin: &Path, args: I) -> Command
where
    I: IntoIterator,
    I::Item: AsRef<std::ffi::OsStr>,
{
    let mut cmd = Command::new(bin);
    cmd.args(args);
    cmd.env_remove("RYP_STDIN_TTY_OVERRIDE");
    cmd.env_remove("RYP_STDOUT_TTY_OVERRIDE");
    cmd.env_remove("RYP_STDERR_TTY_OVERRIDE");
    cmd
}

pub fn main_cmd<I>(args: I) -> Command
where
    I: IntoIterator,
    I::Item: AsRef<std::ffi::OsStr>,
{
    cmd_for(&bin_path(), args)
}

pub fn file_from_buf(val: impl AsRef<[u8]>) -> Result<File> {
    let mut file = tempfile::tempfile()?;
    file.write_all(val.as_ref())?;
    file.sync_all()?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

pub trait CommandExt {
    fn stdin_buf(&mut self, val: impl AsRef<[u8]>) -> Result<&mut Self>;

    fn tty_override(
        &mut self,
        stdin_is_tty: bool,
        stdout_is_tty: bool,
        stderr_is_tty: bool,
    ) -> &mut Self;
}

impl CommandExt for Command {
    fn stdin_buf(&mut self, val: impl AsRef<[u8]>) -> Result<&mut Self> {
        Ok(self.stdin(file_from_buf(val)?))
    }

    fn tty_override(
        &mut self,
        stdin_is_tty: bool,
        stdout_is_tty: bool,
        stderr_is_tty: bool,
    ) -> &mut Self {
        let cmd = self;
        if stdin_is_tty {
            cmd.env("RYP_STDIN_TTY_OVERRIDE", "1");
        }
        if stdout_is_tty {
            cmd.env("RYP_STDOUT_TTY_OVERRIDE", "1");
        }
        if stderr_is_tty {
            cmd.env("RYP_STDERR_TTY_OVERRIDE", "1");
        }
        cmd
    }
}

pub fn write_file(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    std::fs::write(path, contents.as_ref())?;
    Ok(())
}

pub fn create_file(dir: &Path, name: &str, contents: impl AsRef<[u8]>) -> Result<PathBuf> {
    let path = dir.join(name);
    write_file(&path, contents)?;
    Ok(path)
}

pub fn symmetric_key_file(dir: &Path, name: &str, seed: u64) -> Result<PathBuf> {
    let mut rng = Prng::new(seed);
    let key = rng.bytes(32);
    create_file(dir, name, format!("{}\n", hex_encode(key)))
}

pub fn symmetric_key_path_with_bytes(dir: &Path, name: &str, key: &[u8]) -> Result<PathBuf> {
    create_file(dir, name, format!("{}\n", hex_encode(key)))
}

pub fn password_file(dir: &Path, name: &str, password: &str) -> Result<PathBuf> {
    create_file(dir, name, format!("{}\n", password))
}

pub fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "expected success, got {:?}\nstderr: {}\nstdout: {}",
        output.status,
        stderr_text(output),
        stdout_text(output)
    );
}

pub fn assert_clean_failure(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1, got {:?}\nstderr: {}\nstdout: {}",
        output.status,
        stderr_text(output),
        stdout_text(output)
    );
    let stderr = stderr_text(output);
    assert!(
        !stderr.contains("panicked") && !stderr.contains("thread panic"),
        "panic text in stderr: {}",
        stderr
    );
}

pub fn assert_failure(output: &Output) {
    assert_clean_failure(output);
}

pub fn aes_supported(bin: &Path) -> bool {
    let output = cmd_for(bin, ["-V"]).output();
    match output {
        Ok(output) => {
            let text = format!("{}{}", stdout_text(&output), stderr_text(&output));
            text.contains("AES256-GCM is supported") && !text.contains("NOT supported")
        }
        Err(_) => false,
    }
}

pub fn aes_supported_ryp() -> bool {
    aes_supported(&bin_path())
}

pub fn fixture_plaintext() -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..80 {
        out.extend_from_slice(format!("RYP compatibility fixture line {:03}\n", i).as_bytes());
    }
    out
}

pub fn fixture_bytes(name: &str) -> Result<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading fixture {}", path.display()))?;
    hex_decode(&text)
}

pub fn header_len(data: &[u8]) -> Result<usize> {
    ensure!(data.len() >= 8, "ciphertext too short");
    ensure!(&data[..4] == b"rypt", "bad signature");
    Ok(u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize)
}

pub fn header_end(data: &[u8]) -> Result<usize> {
    let len = header_len(data)?;
    Ok(8 + len + (8 - len % 8) % 8)
}

#[cfg(unix)]
pub fn symlink(src: impl AsRef<Path>, dest: impl AsRef<Path>) -> Result<()> {
    std::os::unix::fs::symlink(src, dest)?;
    Ok(())
}

#[cfg(windows)]
pub fn symlink(src: impl AsRef<Path>, dest: impl AsRef<Path>) -> Result<()> {
    std::os::windows::fs::symlink_file(src, dest)?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn symlink(_src: impl AsRef<Path>, _dest: impl AsRef<Path>) -> Result<()> {
    Ok(())
}
