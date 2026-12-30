//! Times the `ryp` program on whole folders: encryption, restore and verification, each from start to
//! exit. Run as `cargo bench --bench directory -- [OPTION]..`:
//!
//! - `--smoke` runs every dataset once at a tiny size, to check that all of it works.
//! - `--runs N` sets the number of measured rounds, 7 by default. One more round warms up.
//! - `--dataset NAME` measures only one dataset. The names are in `DATASETS`.
//! - `--large-mib N` sets the size of the large file, 1024 by default.
//! - `--compare PATH` measures a second `ryp` program in turns with this one. A version without folder
//!   support takes part only in the encryption and restore of the single file.
//! - `--dir PATH` puts the data on the disk of this folder. The default is the system's temporary folder.
//!   Every dataset needs about three times its size.
//!
//! The files are in the disk cache, so the numbers do not include reads from a cold disk.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Instant;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
/// Also keeps this process small. On Linux, a child's peak memory starts at that of its parent.
const BUFFER: u64 = MIB;
const STEPS: [&str; 3] = ["encrypt", "restore", "verify"];

struct Scale {
    small_files: u64,
    empty_files: u64,
    large_bytes: u64,
    /// Folders per level of the mixed tree.
    mixed_width: u64,
    deep_chains: u64,
    deep_levels: u64,
}

/// Creates the dataset at the path, as a folder or as a single file.
type Build = fn(&mut Maker, &Path, &Scale);

struct Dataset {
    name: &'static str,
    build: Build,
}

const DATASETS: [Dataset; 6] = [
    Dataset {
        name: "small-files",
        build: |maker, root, scale| {
            maker.folder(root);
            for i in 0..scale.small_files {
                maker.file(&root.join(format!("{i:06}")), 4 * KIB);
            }
        },
    },
    Dataset {
        name: "empty-files",
        build: |maker, root, scale| {
            maker.folder(root);
            for i in 0..scale.empty_files {
                maker.file(&root.join(format!("{i:06}")), 0);
            }
        },
    },
    Dataset {
        name: "large-in-folder",
        build: |maker, root, scale| {
            maker.folder(root);
            maker.file(&root.join("large"), scale.large_bytes);
        },
    },
    Dataset {
        name: "large-file",
        build: |maker, root, scale| maker.file(root, scale.large_bytes),
    },
    Dataset {
        name: "mixed",
        build: mixed,
    },
    Dataset {
        name: "deep",
        build: |maker, root, scale| {
            maker.folder(root);
            for chain in 0..scale.deep_chains {
                let mut folder = root.join(chain.to_string());
                maker.folder(&folder);
                for _ in 1..scale.deep_levels {
                    maker.file(&folder.join("a"), 100);
                    folder.push("d");
                    maker.folder(&folder);
                }
                maker.file(&folder.join("a"), 100);
            }
        },
    },
];

/// Files of many sizes, many empty folders, and a first file that takes longer than those after it.
fn mixed(maker: &mut Maker, root: &Path, scale: &Scale) {
    const SIZES: [u64; 8] = [
        0,
        100,
        KIB,
        4 * KIB,
        20 * KIB,
        100 * KIB,
        300 * KIB,
        MIB + 1,
    ];
    maker.folder(root);
    maker.file(&root.join("0-first"), 8 * MIB);
    for outer in 0..scale.mixed_width {
        let outer = root.join(format!("folder {outer}"));
        maker.folder(&outer);
        for inner in 0..scale.mixed_width {
            let inner = outer.join(format!("folder {inner}"));
            maker.folder(&inner);
            for (i, size) in SIZES.into_iter().enumerate() {
                maker.file(&inner.join(format!("file {i}.dat")), size);
            }
            for i in 0..5 {
                maker.folder(&inner.join(format!("empty {i}")));
            }
        }
    }
}

/// Creates files and folders, and counts them.
struct Maker {
    state: u64,
    buffer: Vec<u8>,
    files: u64,
    folders: u64,
    bytes: u64,
}

impl Maker {
    fn new() -> Maker {
        Maker {
            state: 0x9e37_79b9_7f4a_7c15,
            buffer: vec![0; BUFFER as usize],
            files: 0,
            folders: 0,
            bytes: 0,
        }
    }

    fn folder(&mut self, path: &Path) {
        fs::create_dir(path).unwrap();
        self.folders += 1;
    }

    /// The content is pseudorandom, so a disk that compresses gains nothing.
    fn file(&mut self, path: &Path, size: u64) {
        let mut file = File::create_new(path).unwrap();
        let mut left = size;
        while left > 0 {
            let part = &mut self.buffer[..left.min(BUFFER) as usize];
            for word in part.chunks_mut(8) {
                self.state ^= self.state << 13;
                self.state ^= self.state >> 7;
                self.state ^= self.state << 17;
                word.copy_from_slice(&self.state.to_le_bytes()[..word.len()]);
            }
            file.write_all(part).unwrap();
            left -= part.len() as u64;
        }
        self.files += 1;
        self.bytes += size;
    }
}

struct Program {
    path: PathBuf,
    label: String,
    folders: bool,
}

impl Program {
    fn new(path: PathBuf, role: &str) -> Program {
        let output = |arg: &str| {
            let output = Command::new(&path)
                .arg(arg)
                .stdin(Stdio::null())
                .output()
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert!(output.status.success(), "{} {arg}", path.display());
            String::from_utf8(output.stdout).unwrap()
        };
        let version = output("--version");
        Program {
            label: format!("{} ({role})", version.lines().next().unwrap()),
            folders: output("--help").contains("--verify"),
            path,
        }
    }
}

struct Sample {
    seconds: f64,
    usage: Option<Usage>,
}

struct Usage {
    cpu_seconds: f64,
    peak_bytes: u64,
}

#[cfg(unix)]
fn wait(child: Child) -> (ExitStatus, Option<Usage>) {
    use std::os::unix::process::ExitStatusExt;

    let pid = child.id() as libc::pid_t;
    let mut status = 0;
    // SAFETY: `rusage` holds only integers, so zero bytes are a valid value.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the call. Nothing else waits for this child.
    let waited = unsafe { libc::wait4(pid, &mut status, 0, &mut usage) };
    assert_eq!(waited, pid, "wait4: {}", std::io::Error::last_os_error());

    let seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1e6;
    let unit = if cfg!(target_vendor = "apple") {
        1
    } else {
        KIB
    };
    let usage = Usage {
        cpu_seconds: seconds(usage.ru_utime) + seconds(usage.ru_stime),
        peak_bytes: usage.ru_maxrss as u64 * unit,
    };
    (ExitStatus::from_raw(status), Some(usage))
}

#[cfg(not(unix))]
fn wait(mut child: Child) -> (ExitStatus, Option<Usage>) {
    (child.wait().unwrap(), None)
}

fn timed(program: &Program, args: &[&str], key: &Path, name: &str, dir: &Path) -> Sample {
    let mut command = Command::new(&program.path);
    command
        .args(["-q", "-K"])
        .args(args)
        .arg("--symmetric-key")
        .arg(key)
        .arg(name)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = command.spawn().unwrap();
    let mut errors = String::new();
    let mut stderr = child.stderr.take().unwrap();
    stderr.read_to_string(&mut errors).unwrap();
    let (status, usage) = wait(child);
    let seconds = start.elapsed().as_secs_f64();
    assert!(
        status.success(),
        "{} {args:?} {name}: {status}\n{errors}",
        program.label
    );
    Sample { seconds, usage }
}

/// Encrypts, verifies and restores once, checks the result, and returns the samples in the order of
/// `STEPS`.
fn round_trip(
    program: &Program,
    name: &str,
    key: &Path,
    source: &Path,
    work: &Path,
) -> [Option<Sample>; 3] {
    let sealed = format!("{name}.ryp");
    fs::create_dir(work).unwrap();
    let encrypted = timed(program, &[], key, name, source);
    fs::rename(source.join(&sealed), work.join(&sealed)).unwrap();
    let verified = program
        .folders
        .then(|| timed(program, &["--verify"], key, &sealed, work));
    let restored = timed(program, &["-d"], key, &sealed, work);
    check_same(&source.join(name), &work.join(name));
    fs::remove_dir_all(work).unwrap();
    [Some(encrypted), Some(restored), verified]
}

/// Compares names, types and contents. Lists one folder at a time, without keeping the names of its
/// files, to stay within the limit of open files and to keep this process small.
fn check_same(source: &Path, copy: &Path) {
    let mut pending = vec![(source.to_path_buf(), copy.to_path_buf())];
    while let Some((source, copy)) = pending.pop() {
        let kind = fs::symlink_metadata(&source).unwrap().file_type();
        let copy_kind = fs::symlink_metadata(&copy).unwrap().file_type();
        assert!(kind == copy_kind, "{} changed its type", copy.display());
        if !kind.is_dir() {
            check_same_file(&source, &copy);
            continue;
        }
        let mut entries = 0;
        for entry in fs::read_dir(&source).unwrap() {
            let entry = entry.unwrap();
            let copy = copy.join(entry.file_name());
            entries += 1;
            if entry.file_type().unwrap().is_dir() {
                pending.push((entry.path(), copy));
            } else {
                check_same_file(&entry.path(), &copy);
            }
        }
        let copied = fs::read_dir(&copy).unwrap().count();
        assert_eq!(copied, entries, "entries in {}", copy.display());
    }
}

fn check_same_file(source: &Path, copy: &Path) {
    let metadata = fs::symlink_metadata(copy)
        .unwrap_or_else(|error| panic!("{} is missing: {error}", copy.display()));
    assert!(metadata.is_file(), "{} is not a file", copy.display());
    let mut left = fs::metadata(source).unwrap().len();
    assert_eq!(metadata.len(), left, "size of {}", copy.display());
    if left == 0 {
        return;
    }
    let mut files = [source, copy].map(|path| File::open(path).unwrap());
    let mut buffers = [(); 2].map(|()| vec![0; left.min(BUFFER) as usize]);
    while left > 0 {
        let part = left.min(BUFFER) as usize;
        for (file, buffer) in files.iter_mut().zip(&mut buffers) {
            file.read_exact(&mut buffer[..part]).unwrap();
        }
        assert!(
            buffers[0][..part] == buffers[1][..part],
            "the content of {} changed",
            copy.display()
        );
        left -= part as u64;
    }
}

/// The median, the lowest and the highest value.
fn spread(values: impl Iterator<Item = f64>) -> [f64; 3] {
    let mut values: Vec<f64> = values.collect();
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    let median = if values.len().is_multiple_of(2) {
        (values[middle - 1] + values[middle]) / 2.0
    } else {
        values[middle]
    };
    [median, values[0], values[values.len() - 1]]
}

fn row(dataset: &str, made: &Maker, step: &str, program: &Program, samples: &[Sample]) -> String {
    let [median, low, high] = spread(samples.iter().map(|sample| sample.seconds));
    let usages: Vec<&Usage> = samples.iter().filter_map(|s| s.usage.as_ref()).collect();
    let (cpu, memory) = if usages.is_empty() {
        ("-".to_string(), "-".to_string())
    } else {
        let [cpu, ..] = spread(usages.iter().map(|usage| usage.cpu_seconds));
        let peak = usages.iter().map(|usage| usage.peak_bytes).max().unwrap();
        (
            format!("{cpu:.3}"),
            format!("{:.1}", peak as f64 / MIB as f64),
        )
    };
    format!(
        "| {dataset} | {step} | {} | {median:.3} | {low:.3} to {high:.3} | {:.0} | {:.0} | {cpu} | {memory} |",
        program.label,
        (made.files + made.folders) as f64 / median,
        made.bytes as f64 / 1e6 / median,
    )
}

fn main() {
    let mut runs = 7;
    let mut smoke = false;
    let mut only = None;
    let mut compare = None;
    let mut large_mib = 1024;
    let mut dir = std::env::temp_dir();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| panic!("{arg} needs a value"));
        match arg.as_str() {
            // Cargo passes this to every benchmark.
            "--bench" => {}
            "--smoke" => smoke = true,
            "--runs" => runs = value().parse().expect("--runs needs a number"),
            "--dataset" => only = Some(value()),
            "--compare" => compare = Some(value()),
            "--large-mib" => large_mib = value().parse().expect("--large-mib needs a number"),
            "--dir" => dir = value().into(),
            _ => panic!("unknown option {arg}"),
        }
    }
    let scale = if smoke {
        runs = 1;
        Scale {
            small_files: 20,
            empty_files: 50,
            large_bytes: 3 * MIB + 1,
            mixed_width: 2,
            deep_chains: 1,
            deep_levels: 20,
        }
    } else {
        Scale {
            small_files: 10_000,
            empty_files: 100_000,
            large_bytes: large_mib * MIB,
            mixed_width: 10,
            deep_chains: 5,
            deep_levels: 200,
        }
    };
    assert!(runs > 0, "--runs must be at least 1");
    let datasets: Vec<&Dataset> = DATASETS
        .iter()
        .filter(|dataset| only.as_deref().is_none_or(|only| only == dataset.name))
        .collect();
    assert!(
        !datasets.is_empty(),
        "--dataset is one of {}",
        DATASETS.map(|dataset| dataset.name).join(", ")
    );
    let mut programs = vec![Program::new(env!("CARGO_BIN_EXE_ryp").into(), "this")];
    if let Some(path) = compare {
        // The programs run in other folders.
        let path = fs::canonicalize(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
        programs.push(Program::new(path, "compared"));
    }

    let temp = tempfile::Builder::new()
        .prefix("ryp-bench-")
        .tempdir_in(std::path::absolute(dir).unwrap())
        .unwrap();
    let key = temp.path().join("key");
    fs::write(&key, "1".repeat(64)).unwrap();
    let source = temp.path().join("source");
    fs::create_dir(&source).unwrap();
    let work = temp.path().join("work");
    let made: Vec<Maker> = datasets
        .iter()
        .map(|dataset| {
            let mut maker = Maker::new();
            (dataset.build)(&mut maker, &source.join(dataset.name), &scale);
            maker
        })
        .collect();

    // By dataset, then by program, then by step.
    let mut samples: Vec<Vec<[Vec<Sample>; 3]>> = datasets
        .iter()
        .map(|_| programs.iter().map(|_| Default::default()).collect())
        .collect();
    let warm_up = usize::from(!smoke);
    for round in 0..runs + warm_up {
        for ((dataset, made), samples) in datasets.iter().zip(&made).zip(&mut samples) {
            for turn in 0..programs.len() {
                let who = (round + turn) % programs.len();
                let program = &programs[who];
                if who > 0 && made.folders > 0 && !program.folders {
                    continue;
                }
                let steps = round_trip(program, dataset.name, &key, &source, &work);
                if round >= warm_up {
                    for (samples, sample) in samples[who].iter_mut().zip(steps) {
                        samples.extend(sample);
                    }
                }
            }
        }
    }

    println!(
        "{} {}, {} cores, measured rounds: {runs}\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism().unwrap()
    );
    println!("| Dataset | Files | Folders | Size, MB |\n|---|--:|--:|--:|");
    for (dataset, made) in datasets.iter().zip(&made) {
        println!(
            "| {} | {} | {} | {:.1} |",
            dataset.name,
            made.files,
            made.folders,
            made.bytes as f64 / 1e6
        );
    }
    println!(
        "\n| Dataset | Step | Program | Median, s | Range, s | Entries/s | MB/s | CPU, s | Peak memory, MiB |"
    );
    println!("|---|---|---|--:|--:|--:|--:|--:|--:|");
    for ((dataset, made), samples) in datasets.iter().zip(&made).zip(&samples) {
        for (index, step) in STEPS.iter().enumerate() {
            for (program, samples) in programs.iter().zip(samples) {
                if !samples[index].is_empty() {
                    println!(
                        "{}",
                        row(dataset.name, made, step, program, &samples[index])
                    );
                }
            }
        }
    }
}
