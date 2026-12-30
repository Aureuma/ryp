//! `tools`: times ryp, rypt, age, GnuPG and OpenSSL on this machine, all in the same way, and writes
//! the result into the README.
//!
//! Every program reads enwik9 from standard input and writes to a file through standard output. The
//! time runs from start to exit. The programs take turns. The first round warms up the caches and is
//! dropped. Every decrypted file is compared with the input after its time is taken.

use super::{machine, median, stdout_of};
use ryp_bench::enwik9;
use std::fmt::Write;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const ROUNDS: usize = 5;
const PASSWORD: &str = "benchmark passphrase";
const README_START: &str = "<!-- tools:start -->\n";
const README_END: &str = "<!-- tools:end -->";

/// The last release of the original program: address and SHA-256 of the archive, and its folder.
const RYPT_URL: &str = "https://github.com/ashtuchkin/rypt/releases/download/v0.8.0";
#[cfg(target_os = "macos")]
const RYPT: (&str, &str) = (
    "rypt-v0.8.0-osx-x86_64",
    "fe40bd294bacc636cd2f7a18ac732052c347dc1e351e17525e0d4ebfe3155626",
);
#[cfg(not(target_os = "macos"))]
const RYPT: (&str, &str) = (
    "rypt-v0.8.0-linux-x86_64",
    "f40d4f214f9a1f566b08d256fbfbd3c05fdaa7f1495a35a440a17fdc3dcd5255",
);

struct Tool {
    name: &'static str,
    version: String,
    program: PathBuf,
    encrypt: String,
    decrypt: String,
}

struct Speed {
    encrypt: Vec<f64>,
    decrypt: Vec<f64>,
}

/// The programs with this name in `PATH`, then in the places of Homebrew that are not in `PATH`.
fn candidates(name: &str) -> impl Iterator<Item = PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut folders: Vec<PathBuf> = std::env::split_paths(&path).collect();
    for prefix in ["/opt/homebrew/opt", "/usr/local/opt"] {
        folders.push(Path::new(prefix).join(name).join("bin"));
    }
    let name = name.to_string();
    folders
        .into_iter()
        .map(move |folder| folder.join(&name))
        .filter(|program| program.is_file())
}

/// Downloads the original program once and checks it every time.
fn rypt() -> PathBuf {
    let (folder, sha256) = RYPT;
    let cache = Path::new("target/benchmark");
    let archive = cache.join(format!("{folder}.tar.gz"));
    if !archive.exists() {
        enwik9::download(&format!("{RYPT_URL}/{folder}.tar.gz"), &archive);
    }
    let found = enwik9::file_sha256(&archive);
    assert!(
        found == sha256,
        "{} is damaged. Delete it",
        archive.display()
    );
    let archive = archive.to_str().unwrap();
    stdout_of(
        "tar",
        &["-xzf", archive, "-C", "target/benchmark"],
        Path::new("."),
    );
    fs::canonicalize(cache.join(folder).join("rypt")).unwrap()
}

/// All programs with their exact commands, or what is missing.
fn tools(work: &Path) -> Result<Vec<Tool>, String> {
    let here = Path::new(".");
    let mut missing = String::new();
    let mut tools = Vec::new();

    // ryp and rypt: the default cipher, ChaCha20-Poly1305, and a password (Argon2id).
    //   ryp -q -s --password-file password < enwik9 > sealed
    //   ryp -q -d -s --password-file password < sealed > opened
    stdout_of(
        "cargo",
        &["build", "--locked", "--release", "-p", "ryp"],
        here,
    );
    let ryp = fs::canonicalize("target/release/ryp").unwrap();
    for (name, program) in [("ryp", ryp), ("rypt", rypt())] {
        let about = stdout_of(&program, &["-V"], here);
        tools.push(Tool {
            name,
            version: about
                .lines()
                .next()
                .unwrap()
                .replace(&format!("{name} "), ""),
            program,
            encrypt: "-q -s --password-file password".into(),
            decrypt: "-q -d -s --password-file password".into(),
        });
    }

    // age: ChaCha20-Poly1305 and a key pair, its recommended use. Its password mode needs a terminal.
    //   age -R recipient < enwik9 > sealed
    //   age -d -i identity < sealed > opened
    if let Some(program) = candidates("age").next() {
        let identity = stdout_of(program.with_file_name("age-keygen"), &[], here);
        let recipient = identity
            .lines()
            .find_map(|line| line.strip_prefix("# public key: "))
            .expect("age-keygen printed no public key");
        fs::write(work.join("identity"), &identity).unwrap();
        fs::write(work.join("recipient"), recipient).unwrap();
        tools.push(Tool {
            name: "age",
            version: stdout_of(&program, &["--version"], here).replace('v', ""),
            encrypt: "-R recipient".into(),
            decrypt: "-d -i identity".into(),
            program,
        });
    } else {
        missing += "age is missing. Install it: brew install age\n";
    }

    // GnuPG: a password and its default cipher, AES-256 in CFB mode with an integrity check at the end.
    // Compression is off, because the others do not compress and zlib would take most of the time.
    //   gpg --batch --quiet --pinentry-mode loopback --passphrase-file password
    //       --compress-algo none --symmetric < enwik9 > sealed
    //   gpg --batch --quiet --pinentry-mode loopback --passphrase-file password
    //       --decrypt < sealed > opened
    if let Some(program) = candidates("gpg").next() {
        let common = "--batch --quiet --pinentry-mode loopback --passphrase-file password";
        let about = stdout_of(&program, &["--version"], here);
        let first = about.lines().next().unwrap();
        tools.push(Tool {
            name: "GnuPG",
            version: first.rsplit(' ').next().unwrap().into(),
            program,
            encrypt: format!("{common} --compress-algo none --symmetric"),
            decrypt: format!("{common} --decrypt"),
        });
    } else {
        missing += "GnuPG is missing. Install it: brew install gnupg\n";
    }

    // OpenSSL: a password through PBKDF2 and AES-256-CTR. `openssl enc` has no authenticated mode, as
    // its manual says. LibreSSL, which macOS installs under the same name, does not count.
    //   openssl enc -aes-256-ctr -pbkdf2 -pass file:password < enwik9 > sealed
    //   openssl enc -d -aes-256-ctr -pbkdf2 -pass file:password < sealed > opened
    let openssl = candidates("openssl")
        .map(|program| (stdout_of(&program, &["version"], here), program))
        .find(|(version, _)| version.starts_with("OpenSSL "));
    if let Some((version, program)) = openssl {
        tools.push(Tool {
            name: "OpenSSL",
            version: version.split(' ').nth(1).unwrap().into(),
            program,
            encrypt: "enc -aes-256-ctr -pbkdf2 -pass file:password".into(),
            decrypt: "enc -d -aes-256-ctr -pbkdf2 -pass file:password".into(),
        });
    } else {
        missing +=
            "OpenSSL is missing (LibreSSL does not count). Install it: brew install openssl\n";
    }

    if missing.is_empty() {
        Ok(tools)
    } else {
        Err(missing)
    }
}

fn command(program: &Path, args: &str, work: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .args(args.split(' '))
        .current_dir(work)
        .env("GNUPGHOME", work.join("gnupg"));
    command
}

/// Seconds from start to exit.
fn timed(tool: &Tool, args: &str, work: &Path, input: &Path, output: &Path) -> f64 {
    let mut command = command(&tool.program, args, work);
    command
        .stdin(File::open(input).unwrap())
        .stdout(File::create(output).unwrap())
        .stderr(Stdio::piped());
    let start = Instant::now();
    let result = command.output().unwrap();
    let seconds = start.elapsed().as_secs_f64();
    let errors = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{} {args}: {errors}", tool.name);
    seconds
}

fn report(tools: &[Tool], speeds: &[Speed]) -> String {
    let here = Path::new(".");
    let date = stdout_of("date", &["-u", "+%Y-%m-%d"], here);
    let system = if cfg!(target_os = "macos") {
        format!("macOS {}", stdout_of("sw_vers", &["-productVersion"], here))
    } else {
        stdout_of("uname", &["-sr"], here)
    };
    let rosetta = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        " rypt has no build for Apple silicon, so it ran through Rosetta 2."
    } else {
        ""
    };
    let mut out = format!(
        "Measured on {date} on one machine:\n{}, {system}.\n\
         Every tool ran on it with the same input,\n\
         [enwik9](https://mattmahoney.net/dc/textdata.html), the 1,000,000,000 byte file of the Large Text\n\
         Compression Benchmark, already cached in memory. Each number is the median of {ROUNDS} runs after a\n\
         warm-up, from the start of the program to its end. The tools used their default ciphers with a\n\
         password, and age a key pair. GnuPG ran without compression. OpenSSL ran `enc -aes-256-ctr`, which\n\
         does not detect changed data.{rosetta}\n\
         `cargo bench -p ryp-bench -- tools` repeats the measurement.\n\n\
         | Tool | Version | Encrypt throughput | Decrypt throughput |\n|---|---|--:|--:|\n",
        machine()
    );
    for (tool, speed) in tools.iter().zip(speeds) {
        writeln!(
            out,
            "| {} | {} | {:.0} MiB/s | {:.0} MiB/s |",
            tool.name,
            tool.version,
            median(&speed.encrypt),
            median(&speed.decrypt)
        )
        .unwrap();
    }
    out
}

/// Measures everything and prints it. With `update_readme` it also replaces the text between the two
/// markers of the README. Nothing is measured or written if a tool is missing.
pub fn run(update_readme: bool) {
    let temp = tempfile::tempdir_in("target/benchmark").unwrap();
    let work = fs::canonicalize(temp.path()).unwrap();
    fs::write(work.join("password"), format!("{PASSWORD}\n")).unwrap();
    fs::create_dir(work.join("gnupg")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(work.join("gnupg"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let data = enwik9::load();
    let input = fs::canonicalize(enwik9::PATH).unwrap();
    let tools = tools(&work).unwrap_or_else(|missing| {
        eprint!("{missing}");
        std::process::exit(1);
    });
    for tool in &tools {
        println!("{} {}: {}", tool.name, tool.version, tool.program.display());
        println!("  encrypt: {}", tool.encrypt);
        println!("  decrypt: {}", tool.decrypt);
    }

    let [sealed, opened] = ["sealed", "opened"].map(|name| work.join(name));
    let mebibytes = enwik9::SIZE as f64 / (1u64 << 20) as f64;
    let mut speeds: Vec<Speed> = tools
        .iter()
        .map(|_| Speed {
            encrypt: vec![],
            decrypt: vec![],
        })
        .collect();
    for round in 0..=ROUNDS {
        for (tool, speed) in tools.iter().zip(&mut speeds) {
            let encrypt = timed(tool, &tool.encrypt, &work, &input, &sealed);
            let decrypt = timed(tool, &tool.decrypt, &work, &sealed, &opened);
            let same = fs::read(&opened).unwrap() == data;
            assert!(same, "{} changed the data", tool.name);
            fs::remove_file(&sealed).unwrap();
            fs::remove_file(&opened).unwrap();
            if round > 0 {
                speed.encrypt.push(mebibytes / encrypt);
                speed.decrypt.push(mebibytes / decrypt);
            }
        }
    }
    if let Some(gpg) = tools.iter().find(|tool| tool.name == "GnuPG") {
        let gpgconf = gpg.program.with_file_name("gpgconf");
        command(&gpgconf, "--kill all", &work).status().unwrap();
    }

    for (tool, speed) in tools.iter().zip(&speeds) {
        println!(
            "{}: encrypt {:.0?}, decrypt {:.0?}",
            tool.name, speed.encrypt, speed.decrypt
        );
    }
    let report = report(&tools, &speeds);
    println!("\n{report}");
    if update_readme {
        let readme = fs::read_to_string("README.md").unwrap();
        let start = readme.find(README_START).expect("no start marker") + README_START.len();
        let end = start + readme[start..].find(README_END).expect("no end marker");
        fs::write(
            "README.md",
            format!("{}{report}{}", &readme[..start], &readme[end..]),
        )
        .unwrap();
    }
}
