use anyhow::Result;
use ryp::cli::DEFAULT_FILE_SUFFIX;
use std::fs;
use util::{CommandExt, Prng, assert_success};

mod util;

fn simple_file_encrypt_decrypt(extension: &str, algorithm_args: &[&str], seed: u64) -> Result<()> {
    if algorithm_args.contains(&"--fast") && !util::aes_supported_ryp() {
        eprintln!("skipping AES256-GCM test: AES256-GCM is NOT supported by this binary");
        return Ok(());
    }
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(seed);
    let contents = rng.bytes(12_345);
    let name = if extension.is_empty() {
        "data".to_string()
    } else {
        format!("data.{}", extension)
    };
    let temp_file_path = util::create_file(root, &name, &contents)?;
    let ext = if extension.is_empty() {
        DEFAULT_FILE_SUFFIX.to_string()
    } else {
        format!("{}.{}", extension, DEFAULT_FILE_SUFFIX)
    };
    let temp_file_path_enc = temp_file_path.with_extension(ext);
    let secret_key_file_path = util::symmetric_key_file(root, "secret", seed ^ 0x5eed)?;

    let mut args: Vec<String> = algorithm_args.iter().map(|s| s.to_string()).collect();
    args.push("--symmetric-key".into());
    args.push(secret_key_file_path.to_string_lossy().into_owned());
    args.push("--discard-inputs".into());
    args.push(temp_file_path.to_string_lossy().into_owned());
    let output = util::main_cmd(args).output()?;
    assert_success(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert_eq!(util::stderr_text(&output), "");
    assert!(temp_file_path_enc.exists());
    assert!(!temp_file_path.exists());

    let output = util::main_cmd([
        "-d",
        "--symmetric-key",
        &secret_key_file_path.to_string_lossy(),
        "--discard-inputs",
        &temp_file_path_enc.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert_eq!(util::stderr_text(&output), "");
    assert_eq!(fs::read(&temp_file_path)?, contents);
    assert!(!temp_file_path_enc.exists());
    Ok(())
}

#[test]
fn simple_file_encrypt_decrypt_with_extension_aes256gcm() -> Result<()> {
    simple_file_encrypt_decrypt("bin", &["--fast"], 11)
}

#[test]
fn simple_file_encrypt_decrypt_without_extension_aes256gcm() -> Result<()> {
    simple_file_encrypt_decrypt("", &["--fast"], 12)
}

#[test]
fn simple_file_encrypt_decrypt_with_extension_xchacha20() -> Result<()> {
    simple_file_encrypt_decrypt("bin", &[], 13)
}

#[test]
fn simple_file_encrypt_decrypt_without_extension_xchacha20() -> Result<()> {
    simple_file_encrypt_decrypt("", &[], 14)
}

#[test]
fn multi_chunk_file_encrypt_decrypt() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let mut rng = Prng::new(15);
    let contents = rng.bytes(2 * 1024 * 1024 + 512 * 1024);
    let path = util::create_file(root, "big.bin", &contents)?;
    let enc_path = path.with_extension(format!("bin.{}", DEFAULT_FILE_SUFFIX));
    let secret = util::symmetric_key_file(root, "secret", 16)?;

    let output = util::main_cmd([
        "--symmetric-key",
        &secret.to_string_lossy(),
        "--discard-inputs",
        &path.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert!(enc_path.exists());
    assert!(fs::metadata(&enc_path)?.len() > contents.len() as u64);

    let output = util::main_cmd([
        "-d",
        "--symmetric-key",
        &secret.to_string_lossy(),
        "--discard-inputs",
        &enc_path.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(fs::read(&path)?, contents);
    Ok(())
}

#[test]
fn encrypt_decrypt_stdio() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let plaintext = b"abc123";
    let password_path = util::password_file(root, "pw", "abc")?;

    let output = util::main_cmd(["--password-file", &password_path.to_string_lossy()])
        .stdin_buf(plaintext)?
        .output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");
    let ciphertext = output.stdout;
    assert!(!ciphertext.is_empty());

    let output = util::main_cmd(["-d", "--password-file", &password_path.to_string_lossy()])
        .stdin_buf(ciphertext)?
        .output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");
    assert_eq!(output.stdout, plaintext);
    Ok(())
}

#[test]
fn public_key_file_encrypt_decrypt() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let private_key_path = root.join("key");
    let public_key_path = private_key_path.with_extension("pub");
    let output = util::main_cmd(["-g", &private_key_path.to_string_lossy(), "-q"]).output()?;
    assert_success(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert_eq!(util::stderr_text(&output), "");
    assert!(private_key_path.exists());
    assert!(public_key_path.exists());

    let mut rng = Prng::new(21);
    let contents = rng.bytes(9_001);
    let temp_file_path = util::create_file(root, "data", &contents)?;
    let temp_file_path_enc = temp_file_path.with_extension(DEFAULT_FILE_SUFFIX);

    let output = util::main_cmd([
        "--public-key",
        &public_key_path.to_string_lossy(),
        "--discard-inputs",
        &temp_file_path.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert_eq!(util::stderr_text(&output), "");
    assert!(temp_file_path_enc.exists());
    assert!(!temp_file_path.exists());

    let output = util::main_cmd([
        "-d",
        "--private-key",
        &private_key_path.to_string_lossy(),
        "--discard-inputs",
        &temp_file_path_enc.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stdout_text(&output), "");
    assert_eq!(util::stderr_text(&output), "");
    assert_eq!(fs::read(&temp_file_path)?, contents);
    assert!(!temp_file_path_enc.exists());
    Ok(())
}

fn threshold_setup(
    root: &std::path::Path,
    seed: u64,
) -> Result<(Vec<std::path::PathBuf>, Vec<u8>)> {
    let mut rng = Prng::new(seed);
    let mut paths = vec![];
    for i in 0..5 {
        let password = format!("threshold-pw-{}-{}", seed, i);
        let _ = &mut rng;
        paths.push(util::password_file(root, &format!("pw{}", i), &password)?);
    }
    Ok((paths, rng.bytes(8_192)))
}

#[test]
fn threshold_encrypt_decrypt() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let (password_paths, contents) = threshold_setup(root, 31)?;
    let temp_file_path = util::create_file(root, "data", &contents)?;
    let temp_file_path_enc = temp_file_path.with_extension(DEFAULT_FILE_SUFFIX);

    let mut args = vec![
        "--key-threshold".to_string(),
        "3".to_string(),
        "--discard-inputs".to_string(),
        temp_file_path.to_string_lossy().into_owned(),
    ];
    for p in &password_paths {
        args.push("--password-file".into());
        args.push(p.to_string_lossy().into_owned());
    }
    let output = util::main_cmd(args).output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");
    assert!(temp_file_path_enc.exists());
    assert!(!temp_file_path.exists());

    let output = util::main_cmd([
        "-d",
        "--password-file",
        &password_paths[2].to_string_lossy(),
        "--password-file",
        &password_paths[4].to_string_lossy(),
        "--discard-inputs",
        &temp_file_path_enc.to_string_lossy(),
    ])
    .output()?;
    util::assert_clean_failure(&output);
    assert!(util::stderr_text(&output).contains("Invalid or insufficient credentials"));
    assert!(temp_file_path_enc.exists());
    assert!(!temp_file_path.exists());

    let output = util::main_cmd([
        "-d",
        "--password-file",
        &password_paths[2].to_string_lossy(),
        "--password-file",
        &password_paths[4].to_string_lossy(),
        "--password-file",
        &password_paths[0].to_string_lossy(),
        "--discard-inputs",
        &temp_file_path_enc.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert_eq!(util::stderr_text(&output), "");
    assert_eq!(fs::read(&temp_file_path)?, contents);
    assert!(!temp_file_path_enc.exists());
    Ok(())
}

#[test]
fn max_threshold_encrypt_decrypt() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let (password_paths, contents) = threshold_setup(root, 41)?;
    let temp_file_path = util::create_file(root, "data", &contents)?;
    let temp_file_path_enc = temp_file_path.with_extension(DEFAULT_FILE_SUFFIX);

    let mut args = vec![
        "--key-threshold".to_string(),
        "5".to_string(),
        "--discard-inputs".to_string(),
        temp_file_path.to_string_lossy().into_owned(),
    ];
    for p in &password_paths {
        args.push("--password-file".into());
        args.push(p.to_string_lossy().into_owned());
    }
    let output = util::main_cmd(args).output()?;
    assert_success(&output);
    assert!(temp_file_path_enc.exists());
    assert!(!temp_file_path.exists());

    let output = util::main_cmd([
        "-d",
        "--password-file",
        &password_paths[2].to_string_lossy(),
        "--password-file",
        &password_paths[4].to_string_lossy(),
        "--discard-inputs",
        &temp_file_path_enc.to_string_lossy(),
    ])
    .output()?;
    util::assert_clean_failure(&output);
    assert!(util::stderr_text(&output).contains("Invalid or insufficient credentials"));

    let mut args = vec![
        "-d".to_string(),
        "--discard-inputs".to_string(),
        temp_file_path_enc.to_string_lossy().into_owned(),
    ];
    for p in &password_paths {
        args.push("--password-file".into());
        args.push(p.to_string_lossy().into_owned());
    }
    let output = util::main_cmd(args).output()?;
    assert_success(&output);
    assert_eq!(fs::read(&temp_file_path)?, contents);
    Ok(())
}
