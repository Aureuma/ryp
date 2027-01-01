use anyhow::Result;
use ryp::cli::DEFAULT_FILE_SUFFIX;
use std::process::Output;
use std::str::from_utf8;
use util::{CommandExt, Node, Prng, Sandbox, assert_success};

mod util;

const PASSWORD_PROMPT_MARKER: &str = "Enter password";
const FILE_HEADER_MARKER: &str = " -> ";
const PROGRESS_MARKER: &str = "100.0 %";
const PROMPT_MARKER: &str = "Remove original file";

#[test]
fn basic_tty_usage_with_file() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(201);
    let contents = rng.bytes(2_048);
    let temp_file_path = util::create_file(root, "data", &contents)?;

    let output = util::main_cmd([temp_file_path.as_os_str()])
        .stdin_buf("password\npassword\ny\n")?
        .tty_override(true, true, true)
        .output()?;
    assert_success(&output);
    assert_eq!(from_utf8(&output.stdout)?, "");
    let stderr = from_utf8(&output.stderr)?;
    assert!(stderr.starts_with(PASSWORD_PROMPT_MARKER));
    assert!(stderr.contains(FILE_HEADER_MARKER));
    assert!(stderr.contains(PROGRESS_MARKER));
    assert!(stderr.contains(PROMPT_MARKER));

    let enc = temp_file_path.with_extension(DEFAULT_FILE_SUFFIX);
    let output = util::main_cmd(["-d", &enc.to_string_lossy()])
        .stdin_buf("password\ny\n")?
        .tty_override(true, true, true)
        .output()?;
    assert_success(&output);
    assert_eq!(from_utf8(&output.stdout)?, "");
    let stderr = from_utf8(&output.stderr)?;
    assert!(stderr.starts_with(PASSWORD_PROMPT_MARKER));
    assert!(stderr.contains(FILE_HEADER_MARKER));
    assert!(stderr.contains(PROGRESS_MARKER));
    assert!(stderr.contains(PROMPT_MARKER));
    assert_eq!(std::fs::read(&temp_file_path)?, contents);
    Ok(())
}

#[test]
fn verify_asks_for_one_password_without_confirmation() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let encrypted = util::create_file(dir.path(), "data.ryp", b"not encrypted")?;
    for modes in [&["--verify"][..], &["-e", "-d", "--verify"]] {
        let output = util::main_cmd(modes)
            .arg(&encrypted)
            .stdin_buf("password\n")?
            .tty_override(true, true, true)
            .output()?;
        util::assert_clean_failure(&output);
        let stderr = from_utf8(&output.stderr)?;
        assert!(stderr.starts_with(PASSWORD_PROMPT_MARKER), "{stderr}");
        assert!(!stderr.contains("Confirm password"), "{stderr}");
        assert!(!stderr.contains(PROMPT_MARKER), "{stderr}");
        assert!(encrypted.exists());
    }
    Ok(())
}

#[test]
fn names_in_messages_are_escaped() -> Result<()> {
    let output = util::main_cmd(["missing\x1b[2J"])
        .stdin_buf("")?
        .tty_override(true, true, true)
        .output()?;
    util::assert_clean_failure(&output);
    let stderr = from_utf8(&output.stderr)?;
    assert!(stderr.contains("missing\\u{1b}[2J"), "{stderr}");
    assert!(!stderr.contains('\x1b'), "{stderr}");
    Ok(())
}

#[test]
fn a_taken_name_is_an_early_error_only_if_no_other_name_is_possible() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let encrypted = util::create_file(root, "Photos.ryp", b"not encrypted")?;
    std::fs::create_dir(root.join("Photos"))?;

    let run = |args: &[&str], tty: bool| -> Result<String> {
        let output = util::main_cmd(args)
            .arg(&encrypted)
            .stdin_buf("password\n")?
            .tty_override(tty, tty, true)
            .output()?;
        util::assert_clean_failure(&output);
        Ok(util::stderr_text(&output))
    };
    // The content can be a folder, which gets the name "Photos (restored)".
    assert!(run(&["-d"], true)?.starts_with(PASSWORD_PROMPT_MARKER));
    for (args, tty) in [(&["-d"][..], false), (&["-d", "-q"], true)] {
        let stderr = run(args, tty)?;
        assert!(stderr.contains("Error creating"), "{stderr}");
        assert!(!stderr.contains(PASSWORD_PROMPT_MARKER), "{stderr}");
    }
    Ok(())
}

#[test]
fn quiet_operation() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(211);
    let temp_file_path = util::create_file(root, "data", rng.bytes(2_048))?;

    let output = util::main_cmd(["-q", &temp_file_path.to_string_lossy()])
        .stdin_buf("password\npassword\ny\n")?
        .tty_override(true, true, true)
        .output()?;
    assert_success(&output);
    assert_eq!(from_utf8(&output.stdout)?, "");
    let stderr = from_utf8(&output.stderr)?;
    assert!(stderr.starts_with(PASSWORD_PROMPT_MARKER));
    assert!(!stderr.contains(FILE_HEADER_MARKER));
    assert!(!stderr.contains(PROGRESS_MARKER));
    assert!(!stderr.contains(PROMPT_MARKER));
    Ok(())
}

#[test]
fn very_quiet_operation() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(221);
    let temp_file_path = util::create_file(root, "data", rng.bytes(2_048))?;

    let output = util::main_cmd(["-qq", &temp_file_path.to_string_lossy()])
        .stdin_buf("")?
        .tty_override(true, true, true)
        .output()?;
    util::assert_clean_failure(&output);
    assert_eq!(from_utf8(&output.stdout)?, "");
    assert_eq!(from_utf8(&output.stderr)?, "");

    let password_file_path = util::password_file(root, "pw", "abc")?;
    let output = util::main_cmd([
        "-qq",
        "--password-file",
        &password_file_path.to_string_lossy(),
        "-K",
        &temp_file_path.to_string_lossy(),
    ])
    .stdin_buf("")?
    .tty_override(true, true, true)
    .output()?;
    assert_success(&output);
    assert_eq!(from_utf8(&output.stdout)?, "");
    assert_eq!(from_utf8(&output.stderr)?, "");
    Ok(())
}

#[test]
fn pipe_encoding_decoding() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let password_file_path = util::password_file(root, "pw", "abc")?;
    let plaintext = b"abc123";

    let output = util::main_cmd(["--password-file", &password_file_path.to_string_lossy()])
        .stdin_buf(plaintext)?
        .tty_override(false, false, true)
        .output()?;
    assert_success(&output);
    assert_eq!(from_utf8(&output.stderr)?, "");
    let ciphertext = output.stdout;
    assert!(!ciphertext.is_empty());

    let output = util::main_cmd([
        "-d",
        "--password-file",
        &password_file_path.to_string_lossy(),
    ])
    .stdin_buf(ciphertext)?
    .tty_override(false, false, true)
    .output()?;
    assert_success(&output);
    assert_eq!(&output.stdout, &plaintext);
    assert_eq!(from_utf8(&output.stderr)?, "");
    Ok(())
}

#[test]
fn pipe_tty_encoding_decoding() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let password = "password";
    let plaintext = "abc123";

    let output = util::main_cmd([] as [&str; 0])
        .stdin_buf(format!("{}\n{}\n{}", password, password, plaintext))?
        .tty_override(true, false, true)
        .output()?;
    assert_success(&output);
    let stderr = from_utf8(&output.stderr)?;
    assert!(stderr.starts_with(PASSWORD_PROMPT_MARKER));
    assert!(stderr.contains(FILE_HEADER_MARKER));
    assert!(!stderr.contains(PROGRESS_MARKER));
    assert!(!stderr.contains(PROMPT_MARKER));
    let ciphertext = output.stdout;
    assert!(!ciphertext.is_empty());

    let password_file_path = util::password_file(root, "pw", password)?;
    let output = util::main_cmd([
        "-d",
        "--password-file",
        &password_file_path.to_string_lossy(),
    ])
    .stdin_buf(ciphertext)?
    .tty_override(false, true, true)
    .output()?;
    assert_success(&output);
    assert_eq!(from_utf8(&output.stdout)?, plaintext);
    let stderr = from_utf8(&output.stderr)?;
    assert!(!stderr.starts_with(PASSWORD_PROMPT_MARKER));
    assert!(stderr.contains(FILE_HEADER_MARKER));
    assert!(!stderr.contains(PROGRESS_MARKER));
    assert!(!stderr.contains(PROMPT_MARKER));
    Ok(())
}

#[test]
fn empty_input_with_password_file_tty_progress_no_panic() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let empty_path = util::create_file(root, "empty", b"")?;
    let password_file_path = util::password_file(root, "pw", "abc")?;

    let output = util::main_cmd([
        "--password-file",
        &password_file_path.to_string_lossy(),
        "-K",
        &empty_path.to_string_lossy(),
    ])
    .stdin_buf("")?
    .tty_override(true, true, true)
    .output()?;
    assert_success(&output);
    assert!(empty_path.with_extension("ryp").exists());
    std::fs::remove_file(&empty_path)?;

    let enc_path = empty_path.with_extension("ryp");
    let output = util::main_cmd([
        "-d",
        "--password-file",
        &password_file_path.to_string_lossy(),
        "-D",
        &enc_path.to_string_lossy(),
    ])
    .stdin_buf("")?
    .tty_override(true, true, true)
    .output()?;
    assert_success(&output);
    assert_eq!(std::fs::read(&empty_path)?, b"");
    Ok(())
}

/// What stays visible on a terminal: every line without the text that a later one has overwritten, and
/// without empty lines. Progress lines are cut to percent and size, because the rest depends on time.
fn visible_lines(output: &Output) -> Vec<String> {
    util::stderr_text(output)
        .lines()
        .map(|line| {
            let line = line.rsplit('\r').next().unwrap();
            match line.strip_prefix(ryp::terminal::TERMINAL_CLEAR_LINE) {
                Some(progress) => {
                    let columns: Vec<&str> = progress.split_whitespace().take(4).collect();
                    columns.join(" ")
                }
                None => line.trim_end().to_string(),
            }
        })
        .filter(|line| !line.is_empty())
        .collect()
}

/// `ProjectFiles` with 3 files and 2 subfolders, and the length of its records.
fn project(seed: u64) -> Result<(Sandbox, usize)> {
    let sandbox = Sandbox::new(seed)?;
    let mut rng = Prng::new(seed ^ 1);
    util::build_tree(
        &sandbox.path("ProjectFiles"),
        &[
            (".note", Some(b"abc".to_vec())),
            ("Empty", None),
            ("People/A", Some(vec![])),
            ("large", Some(rng.bytes(3_300_000))),
        ],
    )?;
    let entries: usize = sandbox
        .tree("ProjectFiles")?
        .iter()
        .map(|(path, node)| {
            let name = path.rsplit('/').next().unwrap().len();
            match node {
                Node::File(content) => 1 + 2 + name + 8 + content.len(),
                _ => 1 + 2 + name + 1,
            }
        })
        .sum();
    Ok((sandbox, 5 + entries + 1))
}

/// The last progress line. The total is not known while a directory is encrypted.
fn progress(percent: &str, bytes: usize) -> String {
    format!("{percent} % {}", ryp::util::human_file_size(bytes))
}

#[test]
fn directory_dialog_at_a_terminal() -> Result<()> {
    let (sandbox, records) = project(901)?;
    let run = |args: &[&str], typed: &str| -> Result<Vec<String>> {
        let mut cmd = sandbox.command(args);
        cmd.stdin_buf(typed)?.tty_override(true, true, true);
        let output = util::output_in_time(&mut cmd)?;
        assert_success(&output);
        assert_eq!(util::stdout_text(&output), "");
        Ok(visible_lines(&output))
    };

    assert_eq!(
        run(&["ProjectFiles"], "secret\nsecret\n")?,
        [
            "Enter password:",
            "Confirm password:",
            "ProjectFiles/ -> ProjectFiles.ryp",
            &progress("---", records),
            "Encrypted 3 files and 2 subfolders. Original folder kept.",
        ]
    );
    let archive = std::fs::metadata(sandbox.path("ProjectFiles.ryp"))?.len() as usize;
    assert_eq!(
        run(&["--verify", "ProjectFiles.ryp"], "secret\n")?,
        [
            "Enter password:",
            &progress("100.0", archive),
            "Verified 3 files and 2 subfolders.",
        ]
    );
    assert_eq!(
        run(&["-d", "ProjectFiles.ryp"], "secret\n")?,
        [
            "Enter password:",
            "ProjectFiles.ryp -> ProjectFiles (restored)/",
            &progress("100.0", archive),
            "Restored 3 files and 2 subfolders. Existing folder left untouched.",
        ]
    );
    std::fs::remove_dir_all(sandbox.path("ProjectFiles"))?;
    assert_eq!(
        run(&["-d", "ProjectFiles.ryp"], "secret\n")?,
        [
            "Enter password:",
            "ProjectFiles.ryp -> ProjectFiles/",
            &progress("100.0", archive),
            "Restored 3 files and 2 subfolders.",
        ]
    );
    Ok(())
}

#[test]
fn one_password_for_a_batch() -> Result<()> {
    let sandbox = Sandbox::new(909)?;
    util::build_tree(&sandbox.path("Photos"), &[("a", Some("1"))])?;
    util::create_file(&sandbox.work, "a.txt", b"plain")?;
    for (args, typed, prompts) in [
        (
            &["-K", "Photos", "a.txt"][..],
            "secret\nsecret\n",
            &["Enter password:", "Confirm password:"][..],
        ),
        (
            &["--verify", "Photos.ryp", "a.txt.ryp"],
            "secret\n",
            &["Enter password:"],
        ),
    ] {
        let mut cmd = sandbox.command(args);
        cmd.stdin_buf(typed)?.tty_override(true, true, true);
        let output = util::output_in_time(&mut cmd)?;
        assert_success(&output);
        let lines = visible_lines(&output);
        assert_eq!(lines[..prompts.len()], *prompts);
        let count = lines
            .iter()
            .filter(|line| line.contains("password"))
            .count();
        assert_eq!(count, prompts.len(), "{lines:?}");
    }
    Ok(())
}

/// Workers print nothing, and what they do ahead of the stream does not count as progress.
#[test]
fn the_lines_of_a_batch_do_not_depend_on_the_workers() -> Result<()> {
    let (sandbox, records) = project(902)?;
    util::create_file(&sandbox.work, "a.txt", b"plain")?;
    let many: Vec<_> = (0..100).map(|i| (i.to_string(), Some("1"))).collect();
    util::build_tree(&sandbox.path("Music"), &many)?;
    // Each one has a tag, two lengths, a name and one byte.
    let names: usize = many.iter().map(|(name, _)| name.len()).sum();
    let music = 5 + 100 * (1 + 2 + 8 + 1) + names + 1;

    for workers in ["0", "1", "2", "4"] {
        let run = |args: &[&str]| -> Result<Vec<String>> {
            let mut cmd = sandbox.command_with_key(args);
            cmd.env("RYP_TREE_WORKERS", workers);
            cmd.stdin_buf("n\n")?.tty_override(true, true, true);
            let output = util::output_in_time(&mut cmd)?;
            util::assert_clean_failure(&output);
            let mut lines = visible_lines(&output);
            // The text of the system differs, and the program has a long path.
            for line in &mut lines {
                if let Some((_, error)) = line.split_once(": Error opening ") {
                    *line = format!("Error opening {}", error.split(':').next().unwrap());
                }
            }
            Ok(lines)
        };
        assert_eq!(
            run(&["Music", "a.txt", "missing", "ProjectFiles"])?,
            [
                "Music/ -> Music.ryp (1/4)",
                &progress("---", music),
                "Encrypted 100 files and 0 subfolders. Original folder kept.",
                "a.txt -> a.txt.ryp (2/4)",
                &progress("100.0", 5),
                "missing -> (error) (3/4)",
                "Error opening 'missing'",
                "ProjectFiles/ -> ProjectFiles.ryp (4/4)",
                &progress("---", records),
                "Encrypted 3 files and 2 subfolders. Original folder kept.",
                "Only these files can be removed. Folders, their archives and failed inputs are kept.",
                "   a.txt",
                "Remove original file(s)? [y/N]:",
            ],
            "{workers}"
        );
        let size = |name: &str| -> Result<String> {
            let len = std::fs::metadata(sandbox.path(name))?.len();
            Ok(progress("100.0", len as usize))
        };
        assert_eq!(
            run(&["-d", "Music.ryp", "missing.ryp", "ProjectFiles.ryp"])?,
            [
                "Music.ryp -> Music (restored)/ (1/3)",
                &size("Music.ryp")?,
                "Restored 100 files and 0 subfolders. Existing folder left untouched.",
                "missing.ryp -> (error) (2/3)",
                "Error opening 'missing.ryp'",
                "ProjectFiles.ryp -> ProjectFiles (restored)/ (3/3)",
                &size("ProjectFiles.ryp")?,
                "Restored 3 files and 2 subfolders. Existing folder left untouched.",
            ],
            "{workers}"
        );
        for name in ["Music", "ProjectFiles"] {
            std::fs::remove_file(sandbox.path(&format!("{name}.ryp")))?;
            std::fs::remove_dir_all(sandbox.path(&format!("{name} (restored)")))?;
        }
        std::fs::remove_file(sandbox.path("a.txt.ryp"))?;
    }
    Ok(())
}

/// Many workers fail at the same time, but only the first error is the cause.
#[cfg(unix)]
#[test]
fn one_error_line_for_a_directory_with_many_unreadable_files() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new(903)?;
    let files: Vec<_> = (0..40)
        .map(|i| (format!("secret {i}"), Some("1")))
        .collect();
    util::build_tree(&sandbox.path("Photos"), &files)?;
    for (name, _) in &files {
        let path = sandbox.path("Photos").join(name);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000))?;
    }
    if std::fs::read(sandbox.path("Photos/secret 1")).is_ok() {
        eprintln!("skipped: this user can read every file");
        return Ok(());
    }
    for workers in ["0", "1", "2", "4"] {
        let mut cmd = sandbox.command_with_key(&["Photos"]);
        cmd.env("RYP_TREE_WORKERS", workers);
        cmd.stdin_buf("")?.tty_override(true, true, true);
        let output = util::output_in_time(&mut cmd)?;
        util::assert_clean_failure(&output);
        let lines = visible_lines(&output);
        assert_eq!(lines[0], "Photos/ -> Photos.ryp", "{lines:?}");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].contains("Photos/secret "), "{lines:?}");
        assert_eq!(sandbox.names()?, ["Photos"]);
    }
    Ok(())
}

#[test]
fn quiet_directories() -> Result<()> {
    let (sandbox, _) = project(904)?;
    let run = |args: &[&str], typed: &str| -> Result<Output> {
        let mut cmd = sandbox.command(args);
        cmd.stdin_buf(typed)?.tty_override(true, true, true);
        util::output_in_time(&mut cmd)
    };
    // Only the questions that need an answer
    for (args, typed, prompts) in [
        (
            &["-q", "ProjectFiles"][..],
            "secret\nsecret\n",
            &["Enter password:", "Confirm password:"][..],
        ),
        (
            &["-q", "--verify", "ProjectFiles.ryp"],
            "secret\n",
            &["Enter password:"],
        ),
        (
            &["-q", "-d", "-o", "restored", "ProjectFiles.ryp"],
            "secret\n",
            &["Enter password:"],
        ),
    ] {
        let output = run(args, typed)?;
        assert_success(&output);
        assert_eq!(visible_lines(&output), prompts, "{args:?}");
        assert_eq!(util::stdout_text(&output), "");
    }
    assert_eq!(
        sandbox.names()?,
        ["ProjectFiles", "ProjectFiles.ryp", "restored"]
    );

    // An error is still shown.
    let output = run(&["-q", "ProjectFiles"], "")?;
    util::assert_clean_failure(&output);
    let lines = visible_lines(&output);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("Error creating 'ProjectFiles.ryp'"));
    Ok(())
}

#[test]
fn very_quiet_directories() -> Result<()> {
    let (sandbox, _) = project(905)?;
    let encrypt = ["-qq", "ProjectFiles"];
    let verify = ["-qq", "--verify", "ProjectFiles.ryp"];
    let restore = ["-qq", "-d", "-o", "restored", "ProjectFiles.ryp"];
    for (args, succeeds) in [
        (&encrypt[..], true),
        (&verify, true),
        (&restore, true),
        // The names are taken now.
        (&encrypt, false),
        (&restore, false),
    ] {
        let output = sandbox.run_at_terminal(args, "")?;
        assert_eq!(output.status.code(), Some(i32::from(!succeeds)), "{args:?}");
        assert_eq!(util::stdout_text(&output), "", "{args:?}");
        assert_eq!(util::stderr_text(&output), "", "{args:?}");
    }
    Ok(())
}

/// Checks that the terminal gets no control character except those of ryp itself.
#[track_caller]
fn assert_escaped(output: &Output, escaped: &str) {
    let stderr = util::stderr_text(output);
    let text = stderr.replace(ryp::terminal::TERMINAL_CLEAR_LINE, "");
    let unsafe_char = |c: char| (c.is_control() && !"\r\n".contains(c)) || c == '\u{202e}';
    assert!(!text.contains(unsafe_char), "{text:?}");
    assert!(text.contains(escaped), "no {escaped:?} in: {text:?}");
}

#[test]
fn directory_names_are_escaped() -> Result<()> {
    // Windows allows no control characters in names, but this one that reverses the text after it.
    let mut names = vec![("a\u{202e}b", "a\\u{202e}b")];
    if cfg!(unix) {
        names.push(("a\x1b[2J\nb", "a\\u{1b}[2J\\u{a}b"));
    }
    for (name, escaped) in names {
        let sandbox = Sandbox::new(906)?;
        util::build_tree(&sandbox.path(name), &[("file", Some("1"))])?;
        let archive = format!("{name}.ryp");
        let output = sandbox.run_at_terminal(&[name], "")?;
        assert_success(&output);
        assert_escaped(&output, &format!("{escaped}/ -> {escaped}.ryp\n"));
        let output = sandbox.run_at_terminal(&["-d", &archive], "")?;
        assert_success(&output);
        assert_escaped(
            &output,
            &format!("{escaped}.ryp -> {escaped} (restored)/\n"),
        );

        // In errors too: before the password, in the hint, for a directory, and for a damaged file
        for (args, expected) in [
            (&[name][..], format!("'{escaped}.ryp'")),
            (
                &["-d", &archive],
                format!("-o \"{escaped} 2\" \"{escaped}.ryp\""),
            ),
            (&["-d", name], format!("'{escaped}.ryp'")),
            (&["-D", "-S", "x", name], format!("'{escaped}' is a folder")),
        ] {
            let output = sandbox.run_at_terminal(args, "")?;
            util::assert_clean_failure(&output);
            assert_escaped(&output, &expected);
        }
        std::fs::write(sandbox.path(&archive), "not encrypted")?;
        let output = sandbox.run_at_terminal(&["--verify", &archive, &archive], "")?;
        util::assert_clean_failure(&output);
        assert_escaped(&output, &format!("{escaped}.ryp (1/2)\n"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn names_inside_a_directory_are_escaped() -> Result<()> {
    let sandbox = Sandbox::new(907)?;
    util::build_tree(&sandbox.path("Photos"), &[("sub/a\x1b[2Jb", Some("1"))])?;
    let output = sandbox.unchanged(|| sandbox.run_at_terminal(&["Photos"], ""))?;
    util::assert_clean_failure(&output);
    assert_escaped(&output, "'a\\u{1b}[2Jb'");
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn a_resource_fork_causes_a_warning() -> Result<()> {
    let sandbox = Sandbox::new(908)?;
    let files = [("a", Some("1")), ("b", Some("2"))];
    util::build_tree(&sandbox.path("Photos"), &files)?;
    // A write to `a/..namedfork/rsrc` can show a little later.
    let status = std::process::Command::new("/usr/bin/xattr")
        .args(["-w", "com.apple.ResourceFork", "fork"])
        .arg(sandbox.path("Photos/a"))
        .status()?;
    assert!(status.success());
    let warning = "Warning: ryp keeps only the normal content of files. Files that also have a resource fork or alternate data streams: 1";
    let output = sandbox.run_at_terminal(&["Photos"], "")?;
    assert_success(&output);
    let lines = visible_lines(&output);
    assert_eq!(
        lines[2..],
        [
            "Encrypted 2 files and 0 subfolders. Original folder kept.",
            warning
        ]
    );

    // In a script it is the only line, because it is about lost data.
    let output = sandbox.run(&["-o", "script.ryp", "Photos"])?;
    assert_success(&output);
    assert_eq!(visible_lines(&output), [warning]);
    let output = sandbox.run(&["-qq", "-o", "quiet.ryp", "Photos"])?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");

    std::fs::remove_file(sandbox.path("Photos/a"))?;
    let output = sandbox.run(&["-o", "without.ryp", "Photos"])?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");
    Ok(())
}
