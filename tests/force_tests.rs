use anyhow::Result;
use ryp::cli::DEFAULT_FILE_SUFFIX;
use std::fs;
use util::{CommandExt, Prng, assert_clean_failure, assert_success};

mod util;

#[cfg(unix)]
#[test]
fn symlinks_not_allowed() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(51);
    let contents = rng.bytes(1_024);
    let temp_file_path = util::create_file(root, "data", &contents)?;
    let symlink_file_path = root.join("link");
    util::symlink(&temp_file_path, &symlink_file_path)?;
    let secret_key_file_path = util::symmetric_key_file(root, "secret", 52)?;

    let output = util::main_cmd([
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        &symlink_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert!(util::stderr_text(&output).contains("Can't encrypt/decrypt a symlink"));

    let output = util::main_cmd([
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        "--force",
        &symlink_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert_eq!(util::stderr_text(&output), "");
    Ok(())
}

#[cfg(unix)]
#[test]
fn hardlinks_not_allowed() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(61);
    let contents = rng.bytes(1_024);
    let temp_file_path = util::create_file(root, "data", &contents)?;
    let hardlink_file_path = root.join("link");
    fs::hard_link(&temp_file_path, &hardlink_file_path)?;
    let secret_key_file_path = util::symmetric_key_file(root, "secret", 62)?;

    let output = util::main_cmd([
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        &hardlink_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert!(util::stderr_text(&output).contains("Can't encrypt/decrypt a file with hard links"));

    let output = util::main_cmd([
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        "--force",
        &hardlink_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert_eq!(util::stderr_text(&output), "");
    Ok(())
}

#[test]
fn overwrite_existing_files_not_allowed() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(71);
    let contents = rng.bytes(8_192);
    let temp_file_path = util::create_file(root, "data", &contents)?;
    let temp_file_path_enc = temp_file_path.with_extension(DEFAULT_FILE_SUFFIX);
    fs::write(&temp_file_path_enc, vec![1u8; contents.len() + 1_000])?;
    let secret_key_file_path = util::symmetric_key_file(root, "secret", 72)?;

    let output = util::main_cmd([
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        &temp_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert!(util::stderr_text(&output).contains("Error creating"));

    let output = util::main_cmd([
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        "--force",
        &temp_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");

    let output = util::main_cmd([
        "-d",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        "--force",
        &temp_file_path_enc.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");
    assert_eq!(fs::read(&temp_file_path)?, contents);
    Ok(())
}

#[cfg(unix)]
#[test]
fn links_are_not_followed_to_folders_or_outputs() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let secret_key_file_path = util::symmetric_key_file(root, "secret", 73)?;
    fs::create_dir(root.join("Photos"))?;
    util::symlink("Photos", root.join("link"))?;
    util::create_file(root, "data", b"data")?;
    util::symlink("nowhere", root.join("data.ryp"))?;

    for (input, message) in [
        ("link", "link to a folder"),
        ("link/", "link to a folder"),
        ("link/.", "link to a folder"),
        ("data", "Error creating 'data.ryp'"),
    ] {
        for force in [&[][..], &["--force"]] {
            let output = util::main_cmd([
                "--symmetric-key",
                &secret_key_file_path.to_string_lossy(),
                input,
            ])
            .args(force)
            .current_dir(root)
            .output()?;
            assert_clean_failure(&output);
            let stderr = util::stderr_text(&output);
            assert!(stderr.contains(message), "{input}: {stderr}");
        }
    }
    assert!(!root.join("nowhere").exists());
    assert!(!root.join("link.ryp").exists());
    assert!(!root.join("Photos.ryp").exists());
    Ok(())
}

#[test]
fn extension_checks_encryption() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(81);
    let contents = rng.bytes(1_024);
    let temp_file_path =
        util::create_file(root, &format!("data.{}", DEFAULT_FILE_SUFFIX), &contents)?;
    let temp_file_path_enc = temp_file_path.with_extension(format!("{0}.{0}", DEFAULT_FILE_SUFFIX));
    let secret_key_file_path = util::symmetric_key_file(root, "secret", 82)?;

    let output = util::main_cmd([
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        &temp_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert!(util::stderr_text(&output).contains("File already has encrypted extension"));

    let output = util::main_cmd([
        "--force",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        &temp_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");
    assert!(temp_file_path_enc.exists());
    Ok(())
}

#[test]
fn extension_checks_decryption() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(91);
    let contents = rng.bytes(1_024);
    let temp_file_path = util::create_file(root, "data", &contents)?;
    let temp_file_path_enc = temp_file_path.with_extension(DEFAULT_FILE_SUFFIX);
    let secret_key_file_path = util::symmetric_key_file(root, "secret", 92)?;

    let output = util::main_cmd([
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        "-K",
        &temp_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");

    let temp_file_path2 = temp_file_path.with_extension("other");
    fs::rename(&temp_file_path_enc, &temp_file_path2)?;

    let output = util::main_cmd([
        "-d",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        &temp_file_path2.to_string_lossy(),
    ])
    .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert!(util::stderr_text(&output).contains("File doesn't have an encrypted extension"));

    let output = util::main_cmd([
        "-d",
        "--force",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        &temp_file_path2.to_string_lossy(),
    ])
    .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert!(util::stderr_text(&output).contains("File doesn't have an encrypted extension"));
    Ok(())
}

#[test]
fn write_binary_data_to_terminal_not_allowed() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let secret_key_file_path = util::symmetric_key_file(root, "secret", 101)?;
    let mut rng = Prng::new(102);
    let plaintext = rng.bytes(64_000);

    let output = util::main_cmd(["--symmetric-key", &secret_key_file_path.to_string_lossy()])
        .tty_override(true, true, true)
        .stdin_buf(&plaintext)?
        .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert!(util::stderr_text(&output).contains("Encrypted data cannot be written to a terminal"));

    let output = util::main_cmd([
        "-f",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
    ])
    .tty_override(true, true, true)
    .stdin_buf(&plaintext)?
    .output()?;
    assert_success(&output);
    assert!(!output.stdout.is_empty());
    assert!(util::stderr_text(&output).contains("(stdin) -> (stdout)"));

    let ciphertext = output.stdout;
    let output = util::main_cmd([
        "-d",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
    ])
    .stdin_buf(&ciphertext)?
    .output()?;
    assert_success(&output);
    assert_eq!(output.stdout, plaintext);
    assert_eq!(util::stderr_text(&output), "");
    Ok(())
}

#[test]
fn read_binary_data_from_terminal_not_allowed() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let secret_key_file_path = util::symmetric_key_file(root, "secret", 111)?;
    let mut rng = Prng::new(112);
    let plaintext = rng.bytes(64_000);

    let output = util::main_cmd(["--symmetric-key", &secret_key_file_path.to_string_lossy()])
        .stdin_buf(&plaintext)?
        .output()?;
    assert_success(&output);
    assert!(!output.stdout.is_empty());
    assert_eq!(util::stderr_text(&output), "");
    let ciphertext = output.stdout;

    let output = util::main_cmd([
        "-d",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
    ])
    .tty_override(true, true, true)
    .stdin_buf(&ciphertext)?
    .output()?;
    assert_clean_failure(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert!(util::stderr_text(&output).contains("Encrypted data cannot be read from a terminal"));

    let output = util::main_cmd([
        "-f",
        "-d",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
    ])
    .tty_override(true, true, true)
    .stdin_buf(&ciphertext)?
    .output()?;
    assert_success(&output);
    assert_eq!(output.stdout, plaintext);
    assert!(util::stderr_text(&output).contains("(stdin) -> (stdout)"));
    Ok(())
}
