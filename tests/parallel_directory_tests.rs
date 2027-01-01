//! The number of worker threads changes nothing that a user can see.

use anyhow::Result;
use std::ffi::OsStr;
use std::fs;
use std::process::Output;
use util::{CommandExt, Prng, Sandbox, assert_clean_failure, assert_same_tree, assert_success};

mod util;

const WORKERS: [&str; 4] = ["0", "1", "2", "4"];

/// Files up to this size are handled by workers, larger ones by the stream itself.
const SMALL_FILE: usize = 256 * 1024;

type Entries = Vec<(String, Option<Vec<u8>>)>;

/// Runs like at a terminal, which prints the counts.
fn run<S: AsRef<OsStr>>(sandbox: &Sandbox, workers: &str, args: &[S]) -> Result<Output> {
    let mut cmd = sandbox.command_with_key(args);
    cmd.env("RYP_TREE_WORKERS", workers);
    cmd.stdin_buf("")?.tty_override(true, true, true);
    util::output_in_time(&mut cmd)
}

#[track_caller]
fn assert_done(output: &Output, summary: &str) {
    assert_success(output);
    let stderr = util::stderr_text(output);
    assert!(
        stderr.lines().any(|line| line == summary),
        "no {summary:?} in: {stderr}"
    );
}

/// Encrypts with every number of workers. Verifies and restores every result with every number.
fn check_every_number_of_workers(sandbox: &Sandbox, entries: &Entries) -> Result<()> {
    util::build_tree(&sandbox.path("tree"), entries)?;
    let tree = sandbox.tree("tree")?;
    let counts = util::count_tree(&tree);
    let mut archives: Vec<Vec<u8>> = vec![];
    for workers in WORKERS {
        let archive = format!("{workers}.ryp");
        let output = run(sandbox, workers, &["-o", &archive, "tree"])?;
        assert_done(
            &output,
            &format!("Encrypted {counts}. Original folder kept."),
        );
        archives.push(fs::read(sandbox.path(&archive))?);

        for workers in WORKERS {
            let output = run(sandbox, workers, &["--verify", &archive])?;
            assert_done(&output, &format!("Verified {counts}."));
            let output = run(sandbox, workers, &["-d", "-o", "restored", &archive])?;
            assert_done(&output, &format!("Restored {counts}."));
            assert_same_tree(&sandbox.tree("restored")?, &tree);
            fs::remove_dir_all(sandbox.path("restored"))?;
        }
    }
    assert_same_tree(&sandbox.tree("tree")?, &tree);
    assert_eq!(
        sandbox.names()?,
        ["0.ryp", "1.ryp", "2.ryp", "4.ryp", "tree"]
    );
    // Every encryption has its own keys.
    for (i, archive) in archives.iter().enumerate() {
        assert!(!archives[..i].contains(archive));
    }
    Ok(())
}

#[test]
fn a_mixed_tree() -> Result<()> {
    let mut rng = Prng::new(501);
    let mut entries: Entries = vec![
        // The first entry takes longer than those after it.
        ("0 first".into(), Some(rng.bytes(2_500_000))),
        ("empty".into(), None),
        ("nested/empty".into(), None),
        ("nested/large".into(), Some(rng.bytes(SMALL_FILE * 2))),
        ("nested/deeper/empty".into(), Some(vec![])),
        ("z last".into(), Some(rng.bytes(10))),
    ];
    for i in 0..60 {
        let len = rng.next_u64() as usize % 20_000;
        let dir = ["", "nested/", "nested/deeper/", "small/"][i % 4];
        entries.push((format!("{dir}{i}"), Some(rng.bytes(len))));
    }
    check_every_number_of_workers(&Sandbox::new(502)?, &entries)
}

/// The window has 32 places.
#[test]
fn more_entries_than_places_in_the_window() -> Result<()> {
    let mut entries: Entries = vec![];
    for i in 0..300 {
        entries.push((format!("files/{i:03}"), Some(i.to_string().into())));
        entries.push((format!("empty files/{i:03}"), Some(vec![])));
    }
    for i in 0..70 {
        entries.push((format!("directories/{i}"), None));
        entries.push((format!("one each/{i}/file"), Some(vec![7; i])));
    }
    entries.push((format!("deep{}", "/d".repeat(70)), None));
    check_every_number_of_workers(&Sandbox::new(503)?, &entries)
}

/// Together they are larger than the 8 MiB that workers may hold.
#[test]
fn files_around_the_limit_for_small_files() -> Result<()> {
    let mut rng = Prng::new(504);
    let mut entries: Entries = vec![];
    for i in 0..12 {
        for (name, len) in [
            ("less", SMALL_FILE - 1),
            ("exact", SMALL_FILE),
            ("more", SMALL_FILE + 1),
        ] {
            entries.push((format!("{i} {name}"), Some(rng.bytes(len))));
        }
    }
    check_every_number_of_workers(&Sandbox::new(505)?, &entries)
}

#[test]
fn a_mixed_batch() -> Result<()> {
    let mut rng = Prng::new(506);
    let sandbox = Sandbox::new(507)?;
    let small: Entries = (0..50)
        .map(|i| (i.to_string(), Some(rng.bytes(i * 10))))
        .collect();
    let inputs = sandbox.path("inputs");
    util::build_tree(&inputs.join("Music"), &small)?;
    util::build_tree(
        &inputs.join("Photos"),
        &[("large", Some(rng.bytes(700_000))), ("empty", None)],
    )?;
    util::create_file(&inputs, "a.bin", rng.bytes(1_500_000))?;
    // A file stays a file, even if it looks like the content of an encrypted directory.
    let records = util::directory_vector("project-files")?;
    util::create_file(&inputs, "records", records)?;
    let expected = util::read_tree(&inputs)?;

    let names = ["Music", "a.bin", "missing", "Photos", "records"];
    for workers in WORKERS {
        let run_batch = |mode: &str, paths: [String; 5], lines: [&str; 2]| -> Result<()> {
            let options = [mode, "-K"].map(String::from);
            let output = run(&sandbox, workers, &[&options[..], &paths].concat())?;
            assert_clean_failure(&output);
            let stderr = util::stderr_text(&output);
            assert_eq!(stderr.matches("Error opening").count(), 1, "{stderr}");
            for line in lines {
                assert_eq!(stderr.matches(line).count(), 1, "{stderr}");
            }
            Ok(())
        };

        run_batch(
            "-e",
            names.map(|name| format!("inputs/{name}")),
            [
                "Encrypted 50 files and 0 subfolders. Original folder kept.\n",
                "Encrypted 1 file and 1 subfolder. Original folder kept.\n",
            ],
        )?;
        let results = sandbox.path("results");
        fs::create_dir(&results)?;
        for name in names.into_iter().filter(|name| *name != "missing") {
            let archive = format!("{name}.ryp");
            fs::rename(inputs.join(&archive), results.join(&archive))?;
        }
        assert_same_tree(&util::read_tree(&inputs)?, &expected);

        run_batch(
            "-d",
            names.map(|name| format!("results/{name}.ryp")),
            [
                "Restored 50 files and 0 subfolders.\n",
                "Restored 1 file and 1 subfolder.\n",
            ],
        )?;
        let mut restored = util::read_tree(&results)?;
        restored.retain(|path, _| !path.ends_with(".ryp"));
        assert_same_tree(&restored, &expected);
        fs::remove_dir_all(&results)?;
    }
    Ok(())
}

/// The damage is at the end, when workers have written most files already.
#[test]
fn a_damaged_archive_ends_every_worker_and_leaves_nothing() -> Result<()> {
    let mut rng = Prng::new(508);
    let sandbox = Sandbox::new(509)?;
    let entries: Entries = (0..100)
        .map(|i| (format!("{}/{i}", i % 7), Some(rng.bytes(30_000))))
        .collect();
    util::build_tree(&sandbox.path("tree"), &entries)?;
    assert_success(&sandbox.run(&["tree"])?);
    fs::remove_dir_all(sandbox.path("tree"))?;

    let archive = fs::read(sandbox.path("tree.ryp"))?;
    let mut changed = archive.clone();
    *changed.last_mut().unwrap() ^= 1;
    for damaged in [&changed[..], &archive[..archive.len() - 1]] {
        fs::write(sandbox.path("tree.ryp"), damaged)?;
        for workers in WORKERS {
            for mode in ["-d", "--verify"] {
                let output = sandbox.unchanged(|| run(&sandbox, workers, &[mode, "tree.ryp"]))?;
                assert_clean_failure(&output);
                let stderr = util::stderr_text(&output);
                assert!(!stderr.contains("Restored"), "{stderr}");
                assert!(!stderr.contains("Verified"), "{stderr}");
            }
        }
    }
    Ok(())
}
