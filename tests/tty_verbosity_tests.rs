use anyhow::Result;
use ryp::cli::DEFAULT_FILE_SUFFIX;
use std::str::from_utf8;
use util::{CommandExt, Prng, assert_success};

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
