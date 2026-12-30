//! Times `ryp` and, when they are installed, age, GnuPG and OpenSSL on one incompressible file,
//! checks every decrypted file, and prints a Markdown table.
//!
//! Options after `--`: `--size-mib N` (default 256), `--smoke` (4 MiB, one run), `--ryp PATH` to time
//! another build of ryp, and `--table` to print only the table.

use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MIB: usize = 1024 * 1024;

struct Bench<'a> {
    dir: &'a Path,
    size_mib: usize,
    runs: usize,
}

fn command(program: &str, args: &str, dir: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .args(args.split_whitespace())
        .current_dir(dir)
        .env("GNUPGHOME", dir.join("gnupg"));
    command
}

fn stdout_of(program: &str, args: &str, dir: &Path) -> Option<String> {
    let output = command(program, args, dir).output().ok()?;
    String::from_utf8(output.stdout).ok()
}

/// Runs the program with its standard output in the file `out`.
fn timed(program: &str, args: &str, dir: &Path, out: &str) -> Duration {
    let mut command = command(program, args, dir);
    command
        .stdin(Stdio::null())
        .stdout(File::create(dir.join(out)).unwrap());
    let start = Instant::now();
    let output = command.output().unwrap();
    let elapsed = start.elapsed();
    assert!(
        output.status.success(),
        "{program} {args}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    elapsed
}

impl Bench<'_> {
    /// Best times of both commands. They read the files `input` and `sealed`.
    fn best(&self, program: &str, encrypt: &str, decrypt: &str) -> (Duration, Duration) {
        let mut best = (Duration::MAX, Duration::MAX);
        for _ in 0..self.runs {
            best.0 = best.0.min(timed(program, encrypt, self.dir, "sealed"));
            best.1 = best.1.min(timed(program, decrypt, self.dir, "output"));
            let read = |name: &str| fs::read(self.dir.join(name)).unwrap();
            assert!(
                read("input") == read("output"),
                "{program} changed the data"
            );
        }
        best
    }

    fn row(&self, tool: &str, version: &str, checked: &str, program: &str, args: [&str; 2]) {
        let (encrypt, decrypt) = self.best(program, args[0], args[1]);
        let speed = |time: Duration| self.size_mib as f64 / time.as_secs_f64();
        println!(
            "| {tool} | {version} | {checked} | {:.0} | {:.0} |",
            speed(encrypt),
            speed(decrypt)
        );
    }
}

fn write_random(path: &Path, len: usize) {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut data = Vec::with_capacity(len + 8);
    while data.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        data.extend_from_slice(&state.to_le_bytes());
    }
    data.truncate(len);
    fs::write(path, data).unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let smoke = args.iter().any(|arg| arg == "--smoke");
    let table_only = args.iter().any(|arg| arg == "--table");
    let value = |name: &str| {
        let at = args.iter().position(|arg| arg == name)?;
        Some(args[at + 1].as_str())
    };
    let size_mib = value("--size-mib")
        .map(|size| size.parse().unwrap())
        .unwrap_or(if smoke { 4 } else { 256 });
    let ryp = value("--ryp").unwrap_or(env!("CARGO_BIN_EXE_ryp"));
    let ryp = fs::canonicalize(ryp).unwrap();
    let ryp = ryp.to_str().unwrap();

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let bench = Bench {
        dir,
        size_mib,
        runs: if smoke { 1 } else { 3 },
    };
    write_random(&dir.join("input"), size_mib * MIB);
    fs::write(dir.join("key"), "0123456789abcdef".repeat(4)).unwrap();
    fs::write(dir.join("password"), "benchmark passphrase\n").unwrap();

    if !table_only {
        println!("{size_mib} MiB, best of {}\n", bench.runs);
    }
    println!("| Tool | Version | Data authenticated | Encrypt, MiB/s | Decrypt, MiB/s |");
    println!("|---|---|---|--:|--:|");

    let about = stdout_of(ryp, "-V", dir).unwrap();
    let version = about.lines().next().unwrap().trim_start_matches("ryp ");
    let encrypt = "-s --symmetric-key key input";
    let decrypt = "-d -s --symmetric-key key sealed";
    bench.row("`ryp`", version, "yes", ryp, [encrypt, decrypt]);
    if about.contains("AES256-GCM is supported") {
        let encrypt = "-s --fast --symmetric-key key input";
        bench.row("`ryp --fast`", version, "yes", ryp, [encrypt, decrypt]);
    }

    if let Some(version) = stdout_of("age", "--version", dir) {
        let identity = stdout_of("age-keygen", "", dir).unwrap();
        fs::write(dir.join("identity"), &identity).unwrap();
        let recipient = identity
            .lines()
            .find_map(|line| line.strip_prefix("# public key: "))
            .unwrap();
        let encrypt = format!("-r {recipient} input");
        let args = [encrypt.as_str(), "-d -i identity sealed"];
        bench.row("`age`", version.trim(), "yes", "age", args);
    }

    if let Some(text) = stdout_of("gpg", "--version", dir) {
        let version = text.lines().next().unwrap().rsplit(' ').next().unwrap();
        fs::create_dir(dir.join("gnupg")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.join("gnupg"), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let common = "--batch --quiet --pinentry-mode loopback --passphrase-file password -o -";
        let encrypt = format!("{common} --cipher-algo AES256 --compress-algo none -c input");
        let decrypt = format!("{common} -d sealed");
        bench.row(
            "`gpg -c`",
            version,
            "at the end",
            "gpg",
            [&encrypt, &decrypt],
        );
        command("gpgconf", "--kill all", dir).status().ok();
    }

    if let Some(text) = stdout_of("openssl", "version", dir) {
        let version = text.split(' ').nth(1).unwrap();
        let encrypt = "enc -aes-256-ctr -pbkdf2 -pass file:password -in input";
        let decrypt = "enc -d -aes-256-ctr -pbkdf2 -pass file:password -in sealed";
        bench.row(
            "`openssl enc`",
            version,
            "no",
            "openssl",
            [encrypt, decrypt],
        );
    }

    if table_only {
        return;
    }
    write_random(&dir.join("input"), 1);
    let (encrypt, decrypt) = bench.best(
        ryp,
        "-s --password-file password input",
        "-d -s --password-file password sealed",
    );
    println!(
        "\nOne password adds about {} ms to encrypt and {} ms to decrypt.",
        encrypt.as_millis(),
        decrypt.as_millis()
    );
}
