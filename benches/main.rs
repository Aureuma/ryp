//! Benchmarks the `ryp` program, keeps `benchmarks/HISTORY.md`, and checks releases for slowdowns.
//! Run as `cargo bench -p ryp-bench -- COMMAND`. Paths are relative to the repository.
//!
//! - `fetch` downloads the input, see `enwik9.rs`.
//! - `measure --subject DIR [--baseline DIR --baseline-ref REF] [--runner LABEL] [--url URL]
//!   [--out FILE]` times one or two checkouts that have a release build. Two programs take turns.
//! - `record --results FILE --history FILE [--override REASON]` adds a record.
//! - `gate --results FILE [--override REASON] [--warn]` fails after a slowdown.
//! - `tools [--readme]` compares ryp with other tools on this machine, see `tools.rs`.

mod tools;

use ryp_bench::enwik9;
use ryp_bench::record::{Metric, Run, median};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, exit};
use std::time::Instant;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
/// One more round warms up and is dropped.
const ROUNDS: usize = 11;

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
        name: "enwik9 stream",
        shape: Shape::Stream(enwik9::SIZE),
        encrypt: "--symmetric-key ../key",
        decrypt: "--symmetric-key ../key",
    },
    Case {
        name: "enwik9 stream `--fast`",
        shape: Shape::Stream(enwik9::SIZE),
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

/// Runs the program in `dir`. Returns the seconds from start to exit.
fn timed(ryp: &Path, args: &str, files: &[String], dir: &Path, pipe: Option<[&Path; 2]>) -> f64 {
    let mut command = Command::new(ryp);
    command
        .args(args.split(' '))
        .args(files)
        .current_dir(dir)
        .stdin(Stdio::null());
    if let Some([input, output]) = pipe {
        command
            .stdin(File::open(input).unwrap())
            .stdout(File::create(output).unwrap());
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
fn round_trip(ryp: &Path, case: &Case, dir: &Path, data: &[u8]) -> [f64; 2] {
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
    let times = match case.shape {
        Shape::Stream(size) => {
            let [plain, sealed, opened] = ["plain", "sealed", "opened"].map(|name| work.join(name));
            let plain = if size == data.len() {
                fs::canonicalize(enwik9::PATH).unwrap()
            } else {
                fs::write(&plain, &data[..size]).unwrap();
                plain
            };
            let args = format!("-q -s {encrypt}");
            let encrypted = timed(ryp, &args, &[], &work, Some([&plain, &sealed]));
            let args = format!("-q -d -s {decrypt}");
            let decrypted = timed(ryp, &args, &[], &work, Some([&sealed, &opened]));
            check(opened, &data[..size]);
            [encrypted, decrypted]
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

/// The hardware as the system reports it.
fn machine() -> String {
    let here = Path::new(".");
    let cores = std::thread::available_parallelism().unwrap();
    if cfg!(target_os = "macos") {
        let sysctl = |name: &str| stdout_of("sysctl", &["-n", name], here);
        let hardware = stdout_of("system_profiler", &["SPHardwareDataType"], here);
        let field = |name: &str| {
            let line = hardware
                .lines()
                .find_map(|line| line.trim().strip_prefix(name));
            line.unwrap_or_else(|| panic!("no {name}"))
                .trim()
                .to_string()
        };
        let model = field("Model Name:");
        let cpu = sysctl("machdep.cpu.brand_string");
        let gib = sysctl("hw.memsize").parse::<u64>().unwrap() >> 30;
        let levels: u32 = sysctl("hw.nperflevels").parse().unwrap();
        let kinds: Vec<String> = (0..levels)
            .map(|level| {
                let level = |key: &str| sysctl(&format!("hw.perflevel{level}.{key}"));
                format!("{} {}", level("physicalcpu"), level("name"))
            })
            .collect();
        let kinds = kinds.join(" and ");
        return format!("{model}, {cpu}, {cores} cores ({kinds}), {gib} GB of memory");
    }
    let lscpu = stdout_of("lscpu", &[], here);
    let cpu = lscpu
        .lines()
        .find_map(|line| line.strip_prefix("Model name:"))
        .expect("lscpu names no CPU model");
    format!("{}, {cores} cores", cpu.trim())
}

fn locked_version(lock: &str, package: &str) -> String {
    let (_, rest) = lock
        .split_once(&format!("name = \"{package}\"\nversion = \""))
        .unwrap_or_else(|| panic!("{package} is not in Cargo.lock"));
    format!("{package} {}", rest.split('"').next().unwrap())
}

fn measure(args: &Args) {
    let checkout = |name: &str| fs::canonicalize(args.need(name)).unwrap();
    let subject = checkout("--subject");
    let mut programs = vec![subject.join("target/release/ryp")];
    if args.has("--baseline") {
        programs.push(checkout("--baseline").join("target/release/ryp"));
    }
    let data = enwik9::load();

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

    let mut metrics = Vec::new();
    for case in &CASES {
        let megabytes = |bytes: usize| bytes as f64 / 1e6;
        let (work, unit) = match case.shape {
            Shape::Files(count, MIB) => (megabytes(count * MIB), "MB/s"),
            Shape::Files(count, _) => (count as f64, "files/s"),
            Shape::Stream(enwik9::SIZE) => (megabytes(enwik9::SIZE), "MB/s"),
            Shape::Stream(_) => (1.0, "runs/s"),
        };
        // Rates by direction, then by program.
        let mut rates = [[vec![], vec![]], [vec![], vec![]]];
        for round in 0..=ROUNDS {
            for turn in 0..programs.len() {
                let who = (round + turn) % programs.len();
                let times = round_trip(&programs[who], case, dir, &data);
                if round > 0 {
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
    let machine = machine();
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
        runner: args
            .get("--runner")
            .map_or(machine.clone(), |label| format!("{label}, {machine}")),
        url: args.get("--url").unwrap_or("local").into(),
        rounds: ROUNDS,
        baseline_ref: args.get("--baseline-ref").unwrap_or("none").into(),
        metrics,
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
    let path = args.need("--history");
    let section = load(args).record(
        &fs::read_to_string(path).unwrap(),
        args.get("--override").unwrap_or_default(),
    );
    let mut history = OpenOptions::new().append(true).open(path).unwrap();
    history.write_all(section.as_bytes()).unwrap();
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
    std::env::set_current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("..")).unwrap();
    let args = Args(
        std::env::args()
            .skip(1)
            .filter(|arg| arg != "--bench")
            .collect(),
    );
    match args.0.first().map(String::as_str) {
        Some("fetch") => enwik9::fetch(),
        Some("measure") => measure(&args),
        Some("record") => record(&args),
        Some("gate") => gate(&args),
        Some("tools") => tools::run(args.has("--readme")),
        _ => {
            eprintln!("Commands: fetch, measure, record, gate, tools. See benches/main.rs.");
            exit(2);
        }
    }
}
