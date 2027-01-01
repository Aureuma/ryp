#![allow(dead_code)]
use anyhow::{Result, ensure};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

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

/// The bytes of a file in `directory_vectors`.
pub fn directory_vector(name: &str) -> Result<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("directory_vectors")
        .join(format!("{name}.hex"));
    let text =
        fs::read_to_string(&path).with_context(|| format!("reading vector {}", path.display()))?;
    let bytes: String = text.lines().filter(|line| !line.starts_with('#')).collect();
    hex_decode(&bytes)
}

/// Creates a directory with the entries. Paths are relative and have '/' as separator. An entry
/// without content is a directory. Missing parents are created.
pub fn build_tree<N: AsRef<str>, C: AsRef<[u8]>>(
    root: &Path,
    entries: &[(N, Option<C>)],
) -> Result<()> {
    fs::create_dir_all(root)?;
    for (path, content) in entries {
        let path = root.join(path.as_ref());
        match content {
            None => fs::create_dir_all(&path)?,
            Some(content) => {
                fs::create_dir_all(path.parent().unwrap())?;
                write_file(&path, content)?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq)]
pub enum Node {
    Directory,
    File(Vec<u8>),
    /// A link or a special file.
    Other,
}

impl std::fmt::Display for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Node::Directory => write!(f, "a directory"),
            Node::File(content) => write!(f, "a file of {} bytes", content.len()),
            Node::Other => write!(f, "neither a file nor a directory"),
        }
    }
}

/// Everything below a directory. The keys are relative paths with '/' as separator.
pub type Tree = BTreeMap<String, Node>;

pub fn read_tree(root: &Path) -> Result<Tree> {
    fn add(dir: &Path, prefix: &str, tree: &mut Tree) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = format!("{prefix}{}", entry.file_name().to_string_lossy());
            let kind = entry.file_type()?;
            let node = if kind.is_dir() {
                add(&entry.path(), &format!("{path}/"), tree)?;
                Node::Directory
            } else if kind.is_file() {
                Node::File(fs::read(entry.path())?)
            } else {
                Node::Other
            };
            tree.insert(path, node);
        }
        Ok(())
    }
    let kind = fs::symlink_metadata(root)
        .with_context(|| format!("reading {}", root.display()))?
        .file_type();
    ensure!(kind.is_dir(), "{} is not a directory", root.display());
    let mut tree = Tree::new();
    add(root, "", &mut tree)?;
    Ok(tree)
}

/// One line for every path that is missing, unexpected or different.
pub fn tree_differences(actual: &Tree, expected: &Tree) -> Vec<String> {
    let mut lines = vec![];
    for (path, node) in expected {
        match (actual.get(path), node) {
            (None, node) => lines.push(format!("{path:?} is missing, expected {node}")),
            (Some(found), node) if found == node => {}
            (Some(Node::File(found)), Node::File(content)) => {
                let same = found.iter().zip(content).take_while(|(a, b)| a == b);
                lines.push(format!(
                    "{path:?} differs at byte {}: {} bytes, expected {}",
                    same.count(),
                    found.len(),
                    content.len()
                ));
            }
            (Some(found), node) => lines.push(format!("{path:?} is {found}, expected {node}")),
        }
    }
    for (path, node) in actual {
        if !expected.contains_key(path) {
            lines.push(format!("{path:?} is unexpected: {node}"));
        }
    }
    lines
}

#[track_caller]
pub fn assert_same_tree(actual: &Tree, expected: &Tree) {
    let differences = tree_differences(actual, expected);
    assert!(differences.is_empty(), "\n{}", differences.join("\n"));
}

/// The files and directories below a tree, as ryp counts them.
pub fn count_tree(tree: &Tree) -> String {
    let files = tree.values().filter(|node| matches!(node, Node::File(_)));
    let directories = tree.values().filter(|node| **node == Node::Directory);
    let (files, directories) = (files.count(), directories.count());
    assert_eq!(files + directories, tree.len());
    let plural = |count| if count == 1 { "" } else { "s" };
    format!(
        "{files} file{} and {directories} subfolder{}",
        plural(files),
        plural(directories)
    )
}

/// `Command::output` with a time limit, so that a hang is a failure. Set stdin before.
pub fn output_in_time(cmd: &mut Command) -> Result<Output> {
    fn collect(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut bytes = vec![];
            pipe.read_to_end(&mut bytes).ok();
            bytes
        })
    }
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let stdout = collect(child.stdout.take().unwrap());
    let stderr = collect(child.stderr.take().unwrap());
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() > deadline {
            child.kill()?;
            child.wait()?;
            panic!("{cmd:?} hangs");
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    Ok(Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    })
}

/// An empty directory in which ryp runs. Keys are outside of it, so that a test can compare all of it.
pub struct Sandbox {
    dir: tempfile::TempDir,
    pub work: PathBuf,
    key: PathBuf,
}

impl Sandbox {
    pub fn new(seed: u64) -> Result<Sandbox> {
        let dir = tempfile::TempDir::new()?;
        let work = dir.path().join("work");
        fs::create_dir(&work)?;
        let key = symmetric_key_file(dir.path(), "key", seed)?;
        Ok(Sandbox { dir, work, key })
    }

    /// The directory of the keys.
    pub fn keys(&self) -> &Path {
        self.dir.path()
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.work.join(name)
    }

    /// ryp without credentials, input and terminal.
    pub fn command<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> Command {
        let mut cmd = main_cmd(args);
        cmd.current_dir(&self.work).stdin(Stdio::null());
        cmd
    }

    /// `command` with a symmetric key.
    pub fn command_with_key<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> Command {
        let mut cmd = self.command(args);
        cmd.arg("--symmetric-key").arg(&self.key);
        cmd
    }

    /// Runs like in a script, with a symmetric key.
    pub fn run<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> Result<Output> {
        output_in_time(&mut self.command_with_key(args))
    }

    /// Runs like at a terminal, with a symmetric key. Every question that `typed` does not answer is an
    /// error.
    pub fn run_at_terminal<S: AsRef<std::ffi::OsStr>>(
        &self,
        args: &[S],
        typed: &str,
    ) -> Result<Output> {
        let mut cmd = self.command_with_key(args);
        output_in_time(cmd.stdin_buf(typed)?.tty_override(true, true, true))
    }

    /// Sorted names in the work directory.
    pub fn names(&self) -> Result<Vec<String>> {
        let mut names = fs::read_dir(&self.work)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    pub fn tree(&self, name: &str) -> Result<Tree> {
        read_tree(&self.path(name))
    }

    /// Runs `action` and checks that it changes nothing in the work directory.
    #[track_caller]
    pub fn unchanged<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        let before = read_tree(&self.work)?;
        let result = action()?;
        assert_same_tree(&read_tree(&self.work)?, &before);
        Ok(result)
    }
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
