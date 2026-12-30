//! Benchmarks the `ryp` program, keeps `benchmarks/HISTORY.md`, and checks releases for slowdowns.
//! `.github/workflows/benchmark.yml` runs it. Options after `--`:
//!
//! - `measure [--subject DIR] [--baseline DIR --baseline-ref REF] [--out FILE] [--quick]`, with
//!   `--runner LABEL`, `--url URL` and `--other-tools FILE` for the record. The directories are
//!   checkouts with a release build. Both programs take turns in every round.
//! - `record --results FILE --history FILE --readme FILE [--override REASON]`
//! - `gate --results FILE [--override REASON] [--warn]` fails after a slowdown.

mod record;

use record::{Metric, Run};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, exit};
use std::time::Instant;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

struct Args(Vec<String>);

impl Args {
    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|arg| arg == name)
    }

    fn get(&self, name: &str) -> Option<&str> {
        let at = self.0.iter().position(|arg| arg == name)?;
        Some(
            self.0
                .get(at + 1)
                .unwrap_or_else(|| panic!("{name} needs a value")),
        )
    }

    fn need(&self, name: &str) -> &str {
        self.get(name)
            .unwrap_or_else(|| panic!("{name} is missing"))
    }
}

#[derive(Clone, Copy)]
enum Shape {
    /// One process handles many files.
    Files(usize, usize),
    /// One process handles standard input.
    Stream(usize),
}

struct Case {
    name: &'static str,
    shape: Shape,
    encrypt: &'static str,
    decrypt: &'static str,
}

const CASES: [Case; 7] = [
    Case {
        name: "1 KiB files",
        shape: Shape::Files(200, KIB),
        encrypt: "--symmetric-key ../key",
        decrypt: "--symmetric-key ../key",
    },
    Case {
        name: "1 MiB files",
        shape: Shape::Files(64, MIB),
        encrypt: "--symmetric-key ../key",
        decrypt: "--symmetric-key ../key",
    },
    Case {
        name: "256 MiB stream",
        shape: Shape::Stream(256 * MIB),
        encrypt: "--symmetric-key ../key",
        decrypt: "--symmetric-key ../key",
    },
    Case {
        name: "256 MiB stream, `--fast`",
        shape: Shape::Stream(256 * MIB),
        encrypt: "--fast --symmetric-key ../key",
        decrypt: "--symmetric-key ../key",
    },
    Case {
        name: "1 KiB stream, password",
        shape: Shape::Stream(KIB),
        encrypt: "--password-file ../password",
        decrypt: "--password-file ../password",
    },
    Case {
        name: "1 KiB files, public key",
        shape: Shape::Files(200, KIB),
        encrypt: "--public-key ../id.pub",
        decrypt: "--private-key ../id",
    },
    Case {
        name: "1 KiB files, 2 of 3 keys",
        shape: Shape::Files(200, KIB),
        encrypt: "-t 2 --symmetric-key ../three-keys",
        decrypt: "--symmetric-key ../two-keys",
    },
];

fn stdout_of(program: impl AsRef<Path>, args: &[&str], dir: &Path) -> String {
    let program = program.as_ref();
    let output = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap_or_else(|error| panic!("{}: {error}", program.display()));
    assert!(output.status.success(), "{} {args:?}", program.display());
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut data = Vec::with_capacity(len + 8);
    while data.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        data.extend_from_slice(&state.to_le_bytes());
    }
    data.truncate(len);
    data
}

/// Runs the program in `dir`. Returns the seconds from start to exit.
fn timed(ryp: &Path, args: &str, files: &[String], dir: &Path, pipe: Option<[&str; 2]>) -> f64 {
    let mut command = Command::new(ryp);
    command
        .args(args.split(' '))
        .args(files)
        .current_dir(dir)
        .stdin(Stdio::null());
    if let Some([input, output]) = pipe {
        command
            .stdin(File::open(dir.join(input)).unwrap())
            .stdout(File::create(dir.join(output)).unwrap());
    }
    let start = Instant::now();
    let output = command.output().unwrap();
    let seconds = start.elapsed().as_secs_f64();
    assert!(
        output.status.success(),
        "{} {args}: {}",
        ryp.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    seconds
}

/// Encrypts and decrypts once, checks the result, and returns both times in seconds.
fn round_trip(ryp: &Path, case: &Case, shape: Shape, dir: &Path, data: &[u8]) -> [f64; 2] {
    let Case {
        encrypt, decrypt, ..
    } = case;
    let work = dir.join("work");
    fs::create_dir(&work).unwrap();
    let check = |path: PathBuf, expected: &[u8]| {
        assert!(
            fs::read(path).unwrap() == expected,
            "{} changed the data",
            ryp.display()
        );
    };
    let times = match shape {
        Shape::Stream(size) => {
            fs::write(work.join("plain"), &data[..size]).unwrap();
            let args = format!("-q -s {encrypt}");
            let sealed = timed(ryp, &args, &[], &work, Some(["plain", "sealed"]));
            let args = format!("-q -d -s {decrypt}");
            let opened = timed(ryp, &args, &[], &work, Some(["sealed", "opened"]));
            check(work.join("opened"), &data[..size]);
            [sealed, opened]
        }
        Shape::Files(count, size) => {
            let part = |i: usize| &data[i * size..][..size];
            let plain: Vec<String> = (0..count).map(|i| i.to_string()).collect();
            let sealed: Vec<String> = plain.iter().map(|name| format!("{name}.ryp")).collect();
            for (i, name) in plain.iter().enumerate() {
                fs::write(work.join(name), part(i)).unwrap();
            }
            let encrypted = timed(ryp, &format!("-q -K {encrypt}"), &plain, &work, None);
            for name in &plain {
                fs::remove_file(work.join(name)).unwrap();
            }
            let decrypted = timed(ryp, &format!("-q -d -K {decrypt}"), &sealed, &work, None);
            for (i, name) in plain.iter().enumerate() {
                check(work.join(name), part(i));
            }
            [encrypted, decrypted]
        }
    };
    fs::remove_dir_all(work).unwrap();
    times
}

fn cpu_model() -> String {
    if cfg!(target_os = "macos") {
        return stdout_of(
            "sysctl",
            &["-n", "machdep.cpu.brand_string"],
            Path::new("."),
        );
    }
    stdout_of("lscpu", &[], Path::new("."))
        .lines()
        .find_map(|line| line.strip_prefix("Model name:"))
        .expect("lscpu names no CPU model")
        .trim()
        .to_string()
}

fn locked_version(lock: &str, package: &str) -> String {
    let (_, rest) = lock
        .split_once(&format!("name = \"{package}\"\nversion = \""))
        .unwrap_or_else(|| panic!("{package} is not in Cargo.lock"));
    format!("{package} {}", rest.split('"').next().unwrap())
}

fn measure(args: &Args) {
    let quick = args.has("--quick");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let subject = args
        .get("--subject")
        .map_or(root.into(), |dir| root.join(dir));
    let program = |checkout: &Path| checkout.join("target/release/ryp");
    let mut programs = vec![match args.get("--subject") {
        Some(_) => program(&subject),
        None => env!("CARGO_BIN_EXE_ryp").into(),
    }];
    if let Some(dir) = args.get("--baseline") {
        programs.push(program(&root.join(dir)));
    }

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let key = |digit: &str| digit.repeat(64);
    fs::write(dir.join("key"), key("1")).unwrap();
    fs::write(dir.join("two-keys"), [key("1"), key("2")].join("\n")).unwrap();
    fs::write(
        dir.join("three-keys"),
        [key("1"), key("2"), key("3")].join("\n"),
    )
    .unwrap();
    fs::write(dir.join("password"), "benchmark passphrase\n").unwrap();
    stdout_of(&programs[0], &["-q", "-g", "id"], dir);
    let data = random_bytes(256 * MIB);

    // The first round warms up and is dropped.
    let rounds = if quick { 1 } else { 15 };
    let skipped = usize::from(!quick);
    let mut metrics = Vec::new();
    for case in &CASES {
        let (shape, work, unit) = match case.shape {
            Shape::Files(count, size) => {
                let count = if quick { 4 } else { count };
                let shape = Shape::Files(count, size);
                if size == MIB {
                    (shape, count as f64, "MiB/s")
                } else {
                    (shape, count as f64, "files/s")
                }
            }
            Shape::Stream(size) if size >= MIB => {
                let size = if quick { 4 * MIB } else { size };
                (Shape::Stream(size), (size / MIB) as f64, "MiB/s")
            }
            shape => (shape, 1.0, "runs/s"),
        };
        // Rates by direction, then by program.
        let mut rates = [[vec![], vec![]], [vec![], vec![]]];
        for round in 0..rounds + skipped {
            for turn in 0..programs.len() {
                let who = (round + turn) % programs.len();
                let times = round_trip(&programs[who], case, shape, dir, &data);
                if round >= skipped {
                    for (direction, seconds) in times.into_iter().enumerate() {
                        rates[direction][who].push(work / seconds);
                    }
                }
            }
        }
        for (verb, [samples, baseline_samples]) in ["Encrypt", "Decrypt"].into_iter().zip(rates) {
            metrics.push(Metric {
                name: format!("{verb}, {}", case.name),
                unit: unit.into(),
                samples,
                baseline_samples,
            });
        }
    }

    let about = stdout_of(&programs[0], &["-V"], dir);
    let mut about = about.lines();
    let version = about.next().unwrap().strip_prefix("ryp ").unwrap();
    let libsodium = about.next().unwrap().split(" [").next().unwrap();
    let lock = fs::read_to_string(subject.join("Cargo.lock"))
        .unwrap()
        .replace("\r\n", "\n");
    let cores = std::thread::available_parallelism().unwrap();
    let run = Run {
        date: stdout_of("date", &["-u", "+%Y-%m-%d %H:%M"], dir),
        version: version.into(),
        commit: stdout_of("git", &["rev-parse", "HEAD"], &subject),
        rustc: stdout_of("rustc", &["-V"], &subject),
        libraries: vec![
            libsodium.into(),
            locked_version(&lock, "libsodium-sys-stable"),
            locked_version(&lock, "prost"),
        ],
        runner: format!(
            "{}, {}, {cores} cores",
            args.get("--runner").unwrap_or("local"),
            cpu_model()
        ),
        url: args.get("--url").unwrap_or("local").into(),
        rounds,
        baseline_ref: args.get("--baseline-ref").unwrap_or("none").into(),
        metrics,
        other_tools: args
            .get("--other-tools")
            .map(|path| fs::read_to_string(path).unwrap())
            .unwrap_or_default(),
    };
    println!("{}", run.record("", ""));
    if let Some(path) = args.get("--out") {
        fs::write(path, serde_json::to_string_pretty(&run).unwrap()).unwrap();
    }
}

fn load(args: &Args) -> Run {
    serde_json::from_str(&fs::read_to_string(args.need("--results")).unwrap()).unwrap()
}

/// Only ever adds to the end of the history.
fn record(args: &Args) {
    let run = load(args);
    let path = args.need("--history");
    let section = run.record(
        &fs::read_to_string(path).unwrap(),
        args.get("--override").unwrap_or_default(),
    );
    let readme = args.need("--readme");
    let updated = run.update_readme(&fs::read_to_string(readme).unwrap());
    let mut history = OpenOptions::new().append(true).open(path).unwrap();
    history.write_all(section.as_bytes()).unwrap();
    fs::write(readme, updated).unwrap();
}

fn gate(args: &Args) {
    let regressions = load(args).regressions();
    if regressions.is_empty() {
        println!("No regression.");
        return;
    }
    let list = regressions.join(", ");
    let reason = args.get("--override").unwrap_or_default();
    if args.has("--warn") {
        println!("::warning::Slower than the baseline code: {list}");
    } else if !reason.is_empty() {
        println!("::warning::Slower than the baseline code, overridden ({reason}): {list}");
    } else {
        println!("::error::Slower than the baseline code: {list}");
        exit(1);
    }
}

fn main() {
    let args = Args(
        std::env::args()
            .skip(1)
            .filter(|arg| arg != "--bench")
            .collect(),
    );
    match args.0.first().map(String::as_str) {
        Some("record") => record(&args),
        Some("gate") => gate(&args),
        _ => measure(&args),
    }
}
