use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use util::{CommandExt, Prng, assert_success};

mod util;

fn old_bin() -> PathBuf {
    let path = std::env::var("RYPT_ORIGINAL")
        .context("RYPT_ORIGINAL must point to the original rypt binary")
        .expect("RYPT_ORIGINAL not set");
    PathBuf::from(path)
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn encrypt(bin: &Path, args: &[String], plaintext: &[u8]) -> Result<Vec<u8>> {
    let output = util::cmd_for(bin, args).stdin_buf(plaintext)?.output()?;
    assert_success(&output);
    Ok(output.stdout)
}

fn decrypt(bin: &Path, args: &[String], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut full: Vec<String> = vec!["-d".into()];
    full.extend(args.iter().cloned());
    let output = util::cmd_for(bin, &full).stdin_buf(ciphertext)?.output()?;
    assert_success(&output);
    Ok(output.stdout)
}

fn cross_both_ways(enc_args: &[String], dec_args: &[String], plaintext: &[u8]) -> Result<()> {
    let new_bin = util::bin_path();
    let old = old_bin();

    let ct = encrypt(&old, enc_args, plaintext)?;
    assert_eq!(
        decrypt(&new_bin, dec_args, &ct)?,
        plaintext,
        "old encrypt, new decrypt"
    );

    let ct = encrypt(&new_bin, enc_args, plaintext)?;
    assert_eq!(
        decrypt(&old, dec_args, &ct)?,
        plaintext,
        "new encrypt, old decrypt"
    );
    Ok(())
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    Prng::new(seed).bytes(len)
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_password_sizes_0_and_1() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "cross password")?;
    let args = vec!["--password-file".into(), s(&pw)];
    for len in [0usize, 1] {
        cross_both_ways(&args, &args, &pattern(701, len))?;
    }
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_password_size_1mib() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "cross password")?;
    let args = vec!["--password-file".into(), s(&pw)];
    cross_both_ways(&args, &args, &pattern(702, 1024 * 1024 + 123))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_password_size_2p5mib() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "cross password")?;
    let args = vec!["--password-file".into(), s(&pw)];
    let size = 2 * 1024 * 1024 + 512 * 1024;
    cross_both_ways(&args, &args, &pattern(703, size))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_symmetric_key() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let sym = util::symmetric_key_file(dir.path(), "sym", 711)?;
    let args = vec!["--symmetric-key".into(), s(&sym)];
    cross_both_ways(&args, &args, &pattern(712, 4_097))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_keypair_generated_by_each_tool() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let new_bin = util::bin_path();
    let old = old_bin();
    let pt = pattern(721, 4_097);

    for (gen_bin, other_bin, label) in [(&old, &new_bin, "old"), (&new_bin, &old, "new")] {
        let privkey = root.join(format!("key-{}", label));
        let output = util::cmd_for(gen_bin, ["-g", "-q", &s(&privkey)]).output()?;
        assert_success(&output);
        let pubkey = privkey.with_extension("pub");
        assert!(pubkey.exists());

        let ct = encrypt(other_bin, &["--public-key".into(), s(&pubkey)], &pt)?;
        assert_eq!(
            decrypt(gen_bin, &["--private-key".into(), s(&privkey)], &ct)?,
            pt,
            "{}-generated pair, other tool encrypts",
            label
        );

        let ct = encrypt(gen_bin, &["--public-key".into(), s(&pubkey)], &pt)?;
        assert_eq!(
            decrypt(other_bin, &["--private-key".into(), s(&privkey)], &ct)?,
            pt,
            "{}-generated pair, generator encrypts",
            label
        );
    }
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_threshold_2_of_3() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pw_a = util::password_file(root, "pw-a", "cross a")?;
    let pw_b = util::password_file(root, "pw-b", "cross b")?;
    let pw_c = util::password_file(root, "pw-c", "cross c")?;
    let enc_args = vec![
        "-t".into(),
        "2".into(),
        "--password-file".into(),
        s(&pw_a),
        "--password-file".into(),
        s(&pw_b),
        "--password-file".into(),
        s(&pw_c),
    ];
    let dec_args = vec![
        "--password-file".into(),
        s(&pw_c),
        "--password-file".into(),
        s(&pw_a),
    ];
    cross_both_ways(&enc_args, &dec_args, &pattern(731, 4_097))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_require_all() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pw = util::password_file(root, "pw", "cross all")?;
    let sym = util::symmetric_key_file(root, "sym", 741)?;
    let privkey = root.join("key");
    let output = util::cmd_for(&util::bin_path(), ["-g", "-q", &s(&privkey)]).output()?;
    assert_success(&output);
    let pubkey = privkey.with_extension("pub");

    let enc_args = vec![
        "-a".into(),
        "--password-file".into(),
        s(&pw),
        "--symmetric-key".into(),
        s(&sym),
        "--public-key".into(),
        s(&pubkey),
    ];
    let dec_args = vec![
        "--password-file".into(),
        s(&pw),
        "--symmetric-key".into(),
        s(&sym),
        "--private-key".into(),
        s(&privkey),
    ];
    cross_both_ways(&enc_args, &dec_args, &pattern(742, 4_097))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_group() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pw_a = util::password_file(root, "pw-a", "group a")?;
    let pw_b = util::password_file(root, "pw-b", "group b")?;
    let sym = util::symmetric_key_file(root, "sym", 751)?;
    let enc_args = vec![
        "--password-file".into(),
        s(&pw_a),
        "--start-group".into(),
        "-a".into(),
        "--password-file".into(),
        s(&pw_b),
        "--symmetric-key".into(),
        s(&sym),
        "--end-group".into(),
    ];
    let pt = pattern(752, 4_097);
    cross_both_ways(&enc_args, &["--password-file".into(), s(&pw_a)], &pt)?;
    cross_both_ways(
        &enc_args,
        &[
            "--password-file".into(),
            s(&pw_b),
            "--symmetric-key".into(),
            s(&sym),
        ],
        &pt,
    )?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_fast_when_both_support_aes() -> Result<()> {
    let old = old_bin();
    if !util::aes_supported(&old) || !util::aes_supported_ryp() {
        eprintln!("skipping --fast differential test: AES256-GCM not supported by both binaries");
        return Ok(());
    }
    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "fast cross")?;
    let enc_args = vec!["--fast".into(), "--password-file".into(), s(&pw)];
    let dec_args = vec!["--password-file".into(), s(&pw)];
    cross_both_ways(&enc_args, &dec_args, &pattern(761, 8_192))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL"]
fn cross_file_mode_suffixes() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let pw = util::password_file(root, "pw", "file cross")?;
    let new_bin = util::bin_path();
    let old = old_bin();
    let pt: &[u8] = b"file mode cross data";

    let input = util::create_file(root, "doc.txt", pt)?;
    let enc = root.join("doc.txt.rypt");
    let output = util::cmd_for(&old, ["--password-file", &s(&pw), "-D", &s(&input)]).output()?;
    assert_success(&output);
    assert!(enc.exists());
    let output =
        util::cmd_for(&new_bin, ["-d", "--password-file", &s(&pw), "-D", &s(&enc)]).output()?;
    assert_success(&output);
    assert_eq!(fs::read(&input)?, pt);

    let enc2 = root.join("doc.txt.ryp");
    let output =
        util::cmd_for(&new_bin, ["--password-file", &s(&pw), "-D", &s(&input)]).output()?;
    assert_success(&output);
    assert!(enc2.exists());
    let output = util::cmd_for(
        &old,
        [
            "-d",
            "-S",
            "ryp",
            "--password-file",
            &s(&pw),
            "-D",
            &s(&enc2),
        ],
    )
    .output()?;
    assert_success(&output);
    assert_eq!(fs::read(&input)?, pt);
    Ok(())
}
