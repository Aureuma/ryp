use anyhow::Result;
use std::fs;
use std::path::Path;
use util::{CommandExt, Prng, assert_clean_failure, assert_success};

mod util;

fn stream_encrypt(args: &[String], plaintext: &[u8]) -> Result<Vec<u8>> {
    let output = util::main_cmd(args).stdin_buf(plaintext)?.output()?;
    assert_success(&output);
    assert!(!output.stdout.is_empty());
    Ok(output.stdout)
}

fn stream_decrypt(args: &[String], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut full: Vec<String> = vec!["-d".into()];
    full.extend(args.iter().cloned());
    let output = util::main_cmd(&full).stdin_buf(ciphertext)?.output()?;
    assert_success(&output);
    Ok(output.stdout)
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn help_and_version_flags() -> Result<()> {
    for flag in ["-h", "--help"] {
        let output = util::main_cmd([flag]).output()?;
        assert_success(&output);
        let text = util::stdout_text(&output);
        assert!(text.starts_with("Usage: "), "{} output: {}", flag, text);
        assert!(text.contains("Commands"));
        for option in ["--output PATH", "--verify", "Photos (restored)"] {
            assert!(text.contains(option), "{option}: {text}");
        }
    }
    for flag in ["-V", "--version"] {
        let output = util::main_cmd([flag]).output()?;
        assert_success(&output);
        let text = util::stdout_text(&output);
        assert!(text.starts_with("ryp "), "{} output: {}", flag, text);
        assert!(text.contains("libsodium"));
    }
    Ok(())
}

#[test]
fn unknown_flag_refused() -> Result<()> {
    let output = util::main_cmd(["--no-such-flag"])
        .stdin_buf(b"")?
        .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    Ok(())
}

#[test]
fn verbose_quiet_and_too_many_verbosity_flags() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 301)?;
    let pt: &[u8] = b"verbosity data";

    let output = util::main_cmd(["--verbose", "--symmetric-key", &s(&sym)])
        .stdin_buf(pt)?
        .output()?;
    assert_success(&output);
    assert!(util::stderr_text(&output).contains("->"));

    let output = util::main_cmd(["--quiet", "--symmetric-key", &s(&sym)])
        .stdin_buf(pt)?
        .output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");

    let output = util::main_cmd([
        "-qq",
        "--symmetric-key",
        &s(&sym),
        &s(&root.join("missing")),
    ])
    .stdin_buf(b"")?
    .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert_eq!(util::stderr_text(&output), "");

    let output = util::main_cmd(["-vvv", "--symmetric-key", &s(&sym)])
        .stdin_buf(pt)?
        .output()?;
    assert_clean_failure(&output);
    Ok(())
}

#[test]
fn explicit_modes_stdin_stdout_and_dash() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 311)?;
    let pt: &[u8] = b"dash stream data";

    let ct = stream_encrypt(&["-e".into(), "--symmetric-key".into(), s(&sym)], pt)?;
    assert_eq!(
        stream_decrypt(&["--symmetric-key".into(), s(&sym)], &ct)?,
        pt
    );

    let ct = stream_encrypt(
        &[
            "--encrypt".into(),
            "--symmetric-key".into(),
            s(&sym),
            "-".into(),
        ],
        pt,
    )?;
    let output = util::main_cmd(["--decrypt", "--symmetric-key", &s(&sym), "-"])
        .stdin_buf(&ct)?
        .output()?;
    assert_success(&output);
    assert_eq!(output.stdout, pt);
    Ok(())
}

#[test]
fn dash_mixed_with_files_refused() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 321)?;
    let file = util::create_file(root, "data.txt", b"data")?;
    for args in [vec![s(&file), "-".into()], vec!["-".into(), s(&file)]] {
        let mut full: Vec<String> = vec!["--symmetric-key".into(), s(&sym)];
        full.extend(args);
        let output = util::main_cmd(&full).stdin_buf(b"")?.output()?;
        assert_clean_failure(&output);
        assert!(
            util::stderr_text(&output).contains("only be specified once"),
            "{}",
            util::stderr_text(&output)
        );
    }
    Ok(())
}

#[test]
fn streaming_named_file_with_s() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 331)?;
    let pt: &[u8] = b"named stream contents";
    let input = util::create_file(root, "named.txt", pt)?;

    let output = util::main_cmd(["-s", "--symmetric-key", &s(&sym), &s(&input)])
        .stdin_buf(b"")?
        .output()?;
    assert_success(&output);
    assert!(input.exists());
    assert!(!root.join("named.txt.ryp").exists());

    let enc_file = util::create_file(root, "named.enc", &output.stdout)?;
    let output = util::main_cmd(["--stream", "-d", "--symmetric-key", &s(&sym), &s(&enc_file)])
        .stdin_buf(b"")?
        .output()?;
    assert_success(&output);
    assert_eq!(output.stdout, pt);
    assert!(enc_file.exists());
    Ok(())
}

#[test]
fn keep_and_discard_inputs_flags() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 341)?;
    let pt: &[u8] = b"keep me";
    let input = util::create_file(root, "data.txt", pt)?;
    let enc = root.join("data.txt.ryp");

    let output = util::main_cmd([
        "-e",
        "--keep-inputs",
        "--symmetric-key",
        &s(&sym),
        &s(&input),
    ])
    .output()?;
    assert_success(&output);
    assert!(input.exists());
    assert!(enc.exists());
    fs::remove_file(&input)?;

    let output = util::main_cmd([
        "-d",
        "--discard-inputs",
        "--symmetric-key",
        &s(&sym),
        &s(&enc),
    ])
    .output()?;
    assert_success(&output);
    assert!(!enc.exists());
    assert_eq!(fs::read(&input)?, pt);

    let output = util::main_cmd(["-K", "-D", "--symmetric-key", &s(&sym), &s(&input)])
        .stdin_buf(b"")?
        .output()?;
    assert_clean_failure(&output);
    Ok(())
}

#[test]
fn fast_flag_roundtrip_or_skip() -> Result<()> {
    if !util::aes_supported_ryp() {
        eprintln!("skipping --fast test: AES256-GCM is NOT supported by this binary");
        return Ok(());
    }
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 351)?;
    let pt: &[u8] = b"fast data";
    let ct = stream_encrypt(&["--fast".into(), "--symmetric-key".into(), s(&sym)], pt)?;
    assert_eq!(
        stream_decrypt(&["--symmetric-key".into(), s(&sym)], &ct)?,
        pt
    );
    Ok(())
}

#[test]
fn custom_suffix_roundtrip() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 361)?;
    let pt: &[u8] = b"suffix data";
    let input = util::create_file(root, "doc.txt", pt)?;
    let enc = root.join("doc.txt.enc");

    let output = util::main_cmd([
        "--suffix",
        ".enc",
        "--symmetric-key",
        &s(&sym),
        "-D",
        &s(&input),
    ])
    .output()?;
    assert_success(&output);
    assert!(enc.exists());
    assert!(!input.exists());

    let output = util::main_cmd(["-d", "--symmetric-key", &s(&sym), "-D", &s(&enc)]).output()?;
    assert_clean_failure(&output);
    assert!(util::stderr_text(&output).contains("encrypted extension"));
    assert!(enc.exists());
    assert!(!input.exists());

    let output = util::main_cmd([
        "-d",
        "-S",
        "enc",
        "--symmetric-key",
        &s(&sym),
        "-D",
        &s(&enc),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(fs::read(&input)?, pt);
    Ok(())
}

#[test]
fn empty_suffix_refused() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 371)?;
    let input = util::create_file(root, "doc.txt", b"data")?;
    for suffix in ["", "."] {
        let output = util::main_cmd(["-S", suffix, "--symmetric-key", &s(&sym), "-D", &s(&input)])
            .stdin_buf(b"")?
            .output()?;
        assert_clean_failure(&output);
        assert!(
            util::stderr_text(&output).contains("suffix can't be empty"),
            "suffix {:?}: {}",
            suffix,
            util::stderr_text(&output)
        );
        assert!(input.exists());
        let names: Vec<String> = fs::read_dir(root)?
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<std::result::Result<_, _>>()?;
        assert_eq!(
            names.len(),
            2,
            "unexpected files {:?} for suffix {:?}",
            names,
            suffix
        );
    }
    Ok(())
}

#[test]
fn legacy_rypt_extension_refused_on_encrypt() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 381)?;
    let input = util::create_file(root, "doc.txt.rypt", b"already named")?;
    let output = util::main_cmd(["--symmetric-key", &s(&sym), &s(&input)])
        .stdin_buf(b"")?
        .output()?;
    assert_clean_failure(&output);
    assert!(util::stderr_text(&output).contains("File already has encrypted extension"));
    assert!(input.exists());
    Ok(())
}

#[test]
fn interactive_password_flag_file_mode() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pt: &[u8] = b"interactive file data";
    let input = util::create_file(root, "data.txt", pt)?;
    let enc = root.join("data.txt.ryp");

    let output = util::main_cmd(["--password", "-K", &s(&input)])
        .stdin_buf("pw123\npw123\n")?
        .tty_override(true, true, true)
        .output()?;
    assert_success(&output);
    assert!(util::stderr_text(&output).starts_with("Enter password"));
    assert!(enc.exists());
    fs::remove_file(&input)?;

    let output = util::main_cmd(["-d", "-p", "-K", &s(&enc)])
        .stdin_buf("pw123\n")?
        .tty_override(true, true, true)
        .output()?;
    assert_success(&output);
    assert_eq!(fs::read(&input)?, pt);
    Ok(())
}

#[test]
fn interactive_password_empty_and_mismatch_retry() -> Result<()> {
    let output = util::main_cmd(["-p"])
        .stdin_buf("\nabc\nxyz\nsecret\nsecret\nhello-data")?
        .tty_override(true, false, true)
        .output()?;
    assert_success(&output);
    let stderr = util::stderr_text(&output);
    assert!(stderr.contains("Password can not be empty"), "{}", stderr);
    assert!(stderr.contains("Passwords don't match"), "{}", stderr);

    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "secret")?;
    assert_eq!(
        stream_decrypt(&["--password-file".into(), s(&pw)], &output.stdout)?,
        b"hello-data"
    );
    Ok(())
}

#[test]
fn password_named_flag() -> Result<()> {
    let output = util::main_cmd(["--password-named", "Master password"])
        .stdin_buf("pw9\npw9\nDATA2")?
        .tty_override(true, false, true)
        .output()?;
    assert_success(&output);
    assert!(
        util::stderr_text(&output).contains("Enter password (Master password)"),
        "{}",
        util::stderr_text(&output)
    );
    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "pw9")?;
    assert_eq!(
        stream_decrypt(&["--password-file".into(), s(&pw)], &output.stdout)?,
        b"DATA2"
    );
    Ok(())
}

#[test]
fn password_file_with_multiple_passwords() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pw = util::create_file(root, "pws", b"one\ntwo\n")?;
    let pt: &[u8] = b"either password";
    let ct = stream_encrypt(&["--password-file".into(), s(&pw)], pt)?;
    for password in ["one", "two"] {
        let single = util::password_file(root, &format!("pw-{}", password), password)?;
        assert_eq!(
            stream_decrypt(&["--password-file".into(), s(&single)], &ct)?,
            pt
        );
    }
    Ok(())
}

#[test]
fn public_key_text_flag() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let privkey = root.join("key");
    let output = util::main_cmd(["-g", "-q", &s(&privkey)]).output()?;
    assert_success(&output);
    let pubtext = fs::read_to_string(privkey.with_extension("pub"))?;
    let pubtext = pubtext.trim().to_string();
    let pt: &[u8] = b"public text data";
    let ct = stream_encrypt(&["--public-key-text".into(), pubtext], pt)?;
    assert_eq!(
        stream_decrypt(&["--private-key".into(), s(&privkey)], &ct)?,
        pt
    );
    Ok(())
}

#[test]
fn several_files_one_failing_others_succeed() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 391)?;
    let a = util::create_file(root, "a.txt", b"AAA")?;
    let b = util::create_file(root, "b.txt", b"BBB")?;
    let missing = root.join("missing.txt");

    let output =
        util::main_cmd(["--symmetric-key", &s(&sym), &s(&a), &s(&missing), &s(&b)]).output()?;
    assert_clean_failure(&output);
    assert!(util::stderr_text(&output).contains("missing.txt"));
    assert!(root.join("a.txt.ryp").exists());
    assert!(root.join("b.txt.ryp").exists());
    assert!(a.exists());
    assert!(b.exists());
    Ok(())
}

/// Runs ryp like at a terminal with nothing typed, and expects an error before the password prompt.
fn assert_refused(dir: &Path, args: &[&str], message: &str) -> Result<()> {
    let output = util::main_cmd(args)
        .current_dir(dir)
        .stdin_buf(b"")?
        .tty_override(true, true, true)
        .output()?;
    assert_clean_failure(&output);
    let stderr = util::stderr_text(&output);
    assert!(stderr.contains(message), "{args:?}: {stderr}");
    assert!(!stderr.contains("Enter password"), "{args:?}: {stderr}");
    assert_eq!(util::stdout_text(&output), "", "{args:?}");
    Ok(())
}

/// Every path below a directory with the content of its files.
fn snapshot(dir: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let mut entries = vec![];
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let metadata = fs::symlink_metadata(&path)?;
            let content = if metadata.is_file() {
                fs::read(&path)?
            } else {
                vec![]
            };
            entries.push((s(&path), content));
            if metadata.is_dir() {
                pending.push(path);
            }
        }
    }
    entries.sort();
    Ok(entries)
}

#[test]
fn impossible_jobs_are_refused_before_the_password() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    fs::create_dir_all(root.join("Photos/Sub"))?;
    fs::create_dir(root.join("Other"))?;
    fs::create_dir(root.join("Old.ryp"))?;
    fs::create_dir(root.join("Taken"))?;
    util::create_file(root, "Taken.ryp", b"existing archive")?;
    util::create_file(root, "Photos/a.txt", b"inside")?;
    util::create_file(root, "a.txt", b"plain")?;
    util::create_file(root, "b.txt", b"plain")?;
    util::create_file(root, "c.txt", b"plain")?;
    util::create_file(root, "c.txt.ryp", b"encrypted")?;
    util::create_file(root, "d.ryp", b"encrypted")?;
    util::create_file(root, "d.rypt", b"encrypted")?;
    util::create_file(root, "e.ryp", b"encrypted")?;
    util::create_file(root, "e", b"in the way")?;
    util::create_file(root, "e (restored)", b"in the way")?;
    util::create_file(root, "..ryp", b"encrypted")?;
    util::create_file(root, "...ryp", b"encrypted")?;
    let before = snapshot(root)?;

    let cases: &[(&[&str], &str)] = &[
        // Options that do not fit together
        (&["-o", "x.ryp", "a.txt", "b.txt"], "exactly one input"),
        (&["-o", "x.ryp"], "needs a named input"),
        (&["-o", "x.ryp", "-"], "needs a named input"),
        (&["-o", "x.ryp", "-s", "a.txt"], "needs a named input"),
        (&["--verify", "-o", "x", "d.ryp"], "with --verify"),
        (&["-g", "-o", "x", "key"], "with --gen-keypair"),
        (&["--verify", "-D", "d.ryp"], "with --verify"),
        (&["-K", "-D", "a.txt"], "Can't have both"),
        // Values of -o and -S
        (&["-o", "x", "a.txt"], "must end with '.ryp'"),
        (&["-o", "x.rypt", "Photos"], "must end with '.ryp'"),
        (
            &["-S", "lock", "-o", "x.ryp", "Photos"],
            "must end with '.lock'",
        ),
        (
            &["-o", "missing/x.ryp", "a.txt"],
            "'missing' does not exist",
        ),
        (
            &["-d", "-o", "missing/x", "d.ryp"],
            "'missing' does not exist",
        ),
        (&["-d", "-o", "..", "d.ryp"], "not a name"),
        (&["-d", "-o", "-", "d.ryp"], "needs a name"),
        (&["-S", "a/b", "a.txt"], "can't be used in a file name"),
        (&["-S", "a:b", "Photos"], "can't be used in a file name"),
        // Folders
        (&["/"], "root of a filesystem"),
        (&["-f", "/"], "root of a filesystem"),
        (
            &["-d", "Photos/"],
            "Select the encrypted file instead, for example 'Photos.ryp'",
        ),
        (&["--verify", "Photos"], "Select the encrypted file instead"),
        (&["-s", "Photos"], "named archive"),
        (&["-d", "-s", "Photos"], "Select the encrypted file instead"),
        (&["Old.ryp/"], "Folder already has encrypted extension"),
        (&["-D", "Photos"], "never deletes folders"),
        (&["-D", "-f", "a.txt", "Photos"], "never deletes folders"),
        // Inputs
        (&["missing"], "Error opening 'missing'"),
        (&["-s", "missing"], "Error opening 'missing'"),
        (&["--verify", "missing.ryp"], "Error opening 'missing.ryp'"),
        (&["-d", "a.txt"], "doesn't have an encrypted extension"),
        (&["-d", "-f", "..ryp"], "not a file name"),
        (&["-d", "-f", "...ryp"], "not a file name"),
        (&["missing", "c.txt.ryp"], "already has encrypted extension"),
        (&["-D", "a.txt", "missing"], "Nothing was done"),
        (&["-d", "-D", "d.ryp", "a.txt"], "Nothing was done"),
        // Outputs
        (&["c.txt"], "Error creating 'c.txt.ryp'"),
        (&["Taken"], "Error creating 'Taken.ryp'"),
        (&["-f", "Taken/"], "Error creating 'Taken.ryp'"),
        (
            &["-f", "-o", "Old.ryp", "a.txt"],
            "Error creating 'Old.ryp'",
        ),
        (&["-d", "-o", "a.txt", "d.ryp"], "Error creating 'a.txt'"),
        (
            &["-d", "-f", "-o", "Photos", "d.ryp"],
            "Error creating 'Photos'",
        ),
        (&["-d", "-q", "e.ryp"], "Error creating 'e'"),
        (&["-d", "e.ryp"], "ryp -d -o \"e 2\" \"e.ryp\""),
        // Inputs and outputs that touch each other
        (
            &["-o", "Photos/x.ryp", "Photos"],
            "inside the folder 'Photos'",
        ),
        (
            &["-o", "Photos/Sub/x.ryp", "Photos/"],
            "inside the folder 'Photos'",
        ),
        (&["Photos", "Photos/Sub"], "is also an input"),
        (&["Photos/a.txt", "Photos"], "is also an input"),
        (&["a.txt", "./a.txt"], "have the same output"),
        (
            &["Photos", "Photos/", "Photos/Sub/.."],
            "have the same output",
        ),
        (&["-d", "d.ryp", "d.rypt"], "have the same output"),
        (&["-f", "c.txt", "c.txt.ryp"], "also an input"),
        (&["-d", "-f", "-o", "d.ryp", "d.ryp"], "the input itself"),
    ];
    for (args, message) in cases {
        assert_refused(root, args, message)?;
    }
    assert_eq!(snapshot(root)?, before);
    Ok(())
}

#[test]
fn current_directory_uses_its_real_name() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    fs::create_dir_all(root.join("my.project/Sub"))?;
    util::create_file(root, "my.project.ryp", b"in the way")?;
    let expected = "my.project.ryp': This name is already in use";
    assert_refused(&root.join("my.project"), &["."], expected)?;
    assert_refused(&root.join("my.project"), &["./"], expected)?;
    assert_refused(&root.join("my.project/Sub"), &[".."], expected)?;
    assert_refused(root, &["my.project/"], expected)?;
    assert_refused(root, &["my.project/Sub/../."], expected)?;
    Ok(())
}

#[test]
fn discard_with_an_unusable_input_changes_nothing() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 392)?;
    let a = util::create_file(root, "a.txt", b"AAA")?;
    fs::create_dir(root.join("Photos"))?;
    let before = snapshot(root)?;

    for bad in ["missing.txt", "old.ryp", "Photos"] {
        for force in [&[][..], &["-f"]] {
            let output = util::main_cmd(["--symmetric-key", &s(&sym), "-D", &s(&a)])
                .arg(root.join(bad))
                .args(force)
                .output()?;
            assert_clean_failure(&output);
            assert!(util::stderr_text(&output).contains(bad));
            assert_eq!(snapshot(root)?, before);
        }
    }
    Ok(())
}

#[test]
fn a_bad_folder_does_not_stop_the_other_inputs() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 393)?;
    let a = util::create_file(root, "a.txt", b"AAA")?;
    let taken = root.join("Photos");
    fs::create_dir(&taken)?;
    util::create_file(root, "Photos.ryp", b"in the way")?;

    let output = util::main_cmd(["--symmetric-key", &s(&sym), &s(&taken), &s(&a)]).output()?;
    assert_clean_failure(&output);
    assert!(util::stderr_text(&output).contains("Photos.ryp': This name is already in use"));
    assert!(root.join("a.txt.ryp").exists());
    assert_eq!(fs::read(root.join("Photos.ryp"))?, b"in the way");
    Ok(())
}

#[test]
fn explicit_output_for_files() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let sym = util::symmetric_key_file(root, "sym", 394)?;
    let input = util::create_file(root, "data.txt", b"explicit")?;
    let enc = root.join("Private.ryp");
    let output =
        util::main_cmd(["--symmetric-key", &s(&sym), "-o", &s(&enc), &s(&input)]).output()?;
    assert_success(&output);
    assert!(!root.join("data.txt.ryp").exists());

    // The input of a decryption can have any name if the output is given.
    let renamed = root.join("Private.backup");
    fs::rename(&enc, &renamed)?;
    let result = root.join("result");
    let output = util::main_cmd([
        "-d",
        "--symmetric-key",
        &s(&sym),
        "--output",
        &s(&result),
        &s(&renamed),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(fs::read(&result)?, b"explicit");
    Ok(())
}

#[test]
fn gen_keypair_to_stdout_with_dash() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();

    let output = util::main_cmd(["-g"]).stdin_buf(b"")?.output()?;
    assert_clean_failure(&output);

    let output = util::main_cmd(["--gen-keypair", "-"])
        .stdin_buf(b"")?
        .output()?;
    assert_success(&output);
    assert!(util::stderr_text(&output).contains("Public key"));
    let private_text = util::stdout_text(&output);
    let private_line = private_text.trim();
    assert_eq!(private_line.len(), 128, "{}", private_line);
    assert_eq!(
        fs::read_dir(root)?.count(),
        0,
        "stdout key generation must not create files"
    );

    let priv_path = util::create_file(root, "priv", format!("{}\n", private_line))?;
    let pubtext = &private_line[64..];
    let pt: &[u8] = b"stdout generated pair";
    let ct = stream_encrypt(&["--public-key-text".into(), pubtext.to_string()], pt)?;
    assert_eq!(
        stream_decrypt(&["--private-key".into(), s(&priv_path)], &ct)?,
        pt
    );
    Ok(())
}

#[test]
fn multiple_key_pairs_in_one_run() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let k1 = root.join("k1");
    let k2 = root.join("k2");
    let output = util::main_cmd(["-g", &s(&k1), &s(&k2)]).output()?;
    assert_success(&output);
    for base in [&k1, &k2] {
        assert!(base.exists());
        assert!(base.with_extension("pub").exists());
    }
    assert_ne!(fs::read(&k1)?, fs::read(&k2)?);

    let pt: &[u8] = b"second pair works";
    let ct = stream_encrypt(&["--public-key".into(), s(&k2.with_extension("pub"))], pt)?;
    assert_eq!(stream_decrypt(&["--private-key".into(), s(&k2)], &ct)?, pt);
    Ok(())
}

#[cfg(unix)]
#[test]
fn gen_private_key_file_mode_0600_even_with_force_overwrite() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let privkey = root.join("key");

    let output = util::main_cmd(["-g", "-q", &s(&privkey)]).output()?;
    assert_success(&output);
    let mode = fs::metadata(&privkey)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "private key mode {:o}", mode);

    fs::set_permissions(&privkey, fs::Permissions::from_mode(0o644))?;
    let output = util::main_cmd(["-g", "-q", "-f", &s(&privkey)]).output()?;
    assert_success(&output);
    let mode = fs::metadata(&privkey)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "private key mode after -f {:o}", mode);
    Ok(())
}

#[test]
fn gen_same_private_and_public_path_refused() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let path = util::create_file(root, "x.pub", b"SENTINEL\n")?;
    for extra in [vec![], vec!["-f"]] {
        let mut args: Vec<String> = vec!["-g".into()];
        args.extend(extra.iter().map(|x| x.to_string()));
        args.push(s(&path));
        let output = util::main_cmd(&args).stdin_buf(b"")?.output()?;
        assert_clean_failure(&output);
        assert!(
            util::stderr_text(&output).contains("same file"),
            "{}",
            util::stderr_text(&output)
        );
        assert_eq!(fs::read(&path)?, b"SENTINEL\n");
    }
    Ok(())
}

#[test]
fn group_require_all_threshold_and_key_shares_flags() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pw_a = util::password_file(root, "pw-a", "group-a")?;
    let pw_b = util::password_file(root, "pw-b", "group-b")?;
    let sym = util::symmetric_key_file(root, "sym", 401)?;
    let privkey = root.join("key");
    let output = util::main_cmd(["-g", "-q", &s(&privkey)]).output()?;
    assert_success(&output);
    let pubkey = privkey.with_extension("pub");

    let pt: &[u8] = b"group data";
    let enc_args: Vec<String> = vec![
        "-t".into(),
        "2".into(),
        "--key-shares".into(),
        "2".into(),
        "--password-file".into(),
        s(&pw_a),
        "-(".into(),
        "-a".into(),
        "--password-file".into(),
        s(&pw_b),
        "--symmetric-key".into(),
        s(&sym),
        "-)".into(),
        "--public-key".into(),
        s(&pubkey),
    ];
    let ct = stream_encrypt(&enc_args, pt)?;

    let a_only = vec!["--password-file".into(), s(&pw_a)];
    assert_eq!(stream_decrypt(&a_only, &ct)?, pt);

    let b_sym_priv = vec![
        "--password-file".into(),
        s(&pw_b),
        "--symmetric-key".into(),
        s(&sym),
        "--private-key".into(),
        s(&privkey),
    ];
    assert_eq!(stream_decrypt(&b_sym_priv, &ct)?, pt);

    let b_only = ["--password-file".into(), s(&pw_b)];
    let output = util::main_cmd(
        vec!["-d".to_string()]
            .into_iter()
            .chain(b_only.iter().cloned())
            .collect::<Vec<_>>(),
    )
    .stdin_buf(&ct)?
    .output()?;
    assert_clean_failure(&output);

    let b_sym = vec![
        "--password-file".into(),
        s(&pw_b),
        "--symmetric-key".into(),
        s(&sym),
    ];
    let mut full: Vec<String> = vec!["-d".into()];
    full.extend(b_sym);
    let output = util::main_cmd(&full).stdin_buf(&ct)?.output()?;
    assert_clean_failure(&output);
    Ok(())
}

#[test]
fn seeded_random_helper_is_deterministic() -> Result<()> {
    let mut a = Prng::new(999);
    let mut b = Prng::new(999);
    assert_eq!(a.bytes(128), b.bytes(128));
    assert_eq!(a.alnum_string(64).len(), 64);
    Ok(())
}
