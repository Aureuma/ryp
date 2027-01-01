use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use util::{CommandExt, Sandbox, assert_clean_failure, assert_success};

mod util;

struct Creds {
    dir: tempfile::TempDir,
    root: PathBuf,
    pw_a: PathBuf,
    pw_b: PathBuf,
    pw_c: PathBuf,
    pw_wrong: PathBuf,
    sym: PathBuf,
    sym_wrong: PathBuf,
    privkey: PathBuf,
    privkey_wrong: PathBuf,
}

impl Creds {
    fn new() -> Result<Self> {
        let dir = tempfile::TempDir::new()?;
        let root = dir.path().to_path_buf();
        let pw_a = util::password_file(&root, "pw-a", "ryp fixture passphrase a")?;
        let pw_b = util::password_file(&root, "pw-b", "ryp fixture passphrase b")?;
        let pw_c = util::password_file(&root, "pw-c", "ryp fixture passphrase c")?;
        let pw_wrong = util::password_file(&root, "pw-wrong", "ryp fixture passphrase wrong")?;

        let sym_bytes: Vec<u8> = (32u8..64).collect();
        let sym = util::symmetric_key_path_with_bytes(&root, "sym", &sym_bytes)?;
        let mut wrong = sym_bytes.clone();
        wrong[0] ^= 0xff;
        let sym_wrong = util::symmetric_key_path_with_bytes(&root, "sym-wrong", &wrong)?;

        let seed: Vec<u8> = (0u8..32).collect();
        let pubkey =
            util::hex_decode("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")?;
        let privkey = root.join("priv");
        fs::write(
            &privkey,
            format!(
                "{}{}\n",
                ryp::util::to_hex_string_checksummed(&seed),
                ryp::util::to_hex_string_checksummed(&pubkey)
            ),
        )?;
        let mut wrong_seed = seed.clone();
        wrong_seed[0] ^= 1;
        let privkey_wrong = root.join("priv-wrong");
        fs::write(
            &privkey_wrong,
            format!(
                "{}{}\n",
                ryp::util::to_hex_string_checksummed(&wrong_seed),
                ryp::util::to_hex_string_checksummed(&pubkey)
            ),
        )?;

        Ok(Creds {
            dir,
            root,
            pw_a,
            pw_b,
            pw_c,
            pw_wrong,
            sym,
            sym_wrong,
            privkey,
            privkey_wrong,
        })
    }

    fn pw(&self, p: &Path) -> Vec<String> {
        vec!["--password-file".into(), p.to_string_lossy().into_owned()]
    }
    fn sym_arg(&self, p: &Path) -> Vec<String> {
        vec!["--symmetric-key".into(), p.to_string_lossy().into_owned()]
    }
    fn priv_arg(&self, p: &Path) -> Vec<String> {
        vec!["--private-key".into(), p.to_string_lossy().into_owned()]
    }
    fn join(&self, parts: &[Vec<String>]) -> Vec<String> {
        parts.iter().flatten().cloned().collect()
    }
}

fn decrypt_stream(fixture: &str, cred_args: &[String]) -> Result<Output> {
    let data = util::fixture_bytes(fixture)?;
    let mut args: Vec<String> = vec!["-d".into()];
    args.extend(cred_args.iter().cloned());
    let output = util::main_cmd(&args).stdin_buf(data)?.output()?;
    Ok(output)
}

fn decrypt_ok(fixture: &str, cred_args: &[String], expected: &[u8]) -> Result<()> {
    let output = decrypt_stream(fixture, cred_args)?;
    assert_success(&output);
    assert_eq!(
        output.stdout, expected,
        "fixture {} plaintext mismatch",
        fixture
    );
    Ok(())
}

fn decrypt_refused(fixture: &str, cred_args: &[String]) -> Result<()> {
    let output = decrypt_stream(fixture, cred_args)?;
    assert_clean_failure(&output);
    Ok(())
}

#[test]
fn password_fixture() -> Result<()> {
    let creds = Creds::new()?;
    let pt = util::fixture_plaintext();
    let _keep = &creds.dir;
    decrypt_ok("password.rypt.hex", &creds.pw(&creds.pw_a), &pt)?;
    decrypt_refused("password.rypt.hex", &creds.pw(&creds.pw_b))?;
    decrypt_refused("password.rypt.hex", &creds.pw(&creds.pw_wrong))?;
    decrypt_refused("password.rypt.hex", &creds.sym_arg(&creds.sym))?;
    Ok(())
}

#[test]
fn password_empty_input_fixture() -> Result<()> {
    let creds = Creds::new()?;
    let _keep = &creds.dir;
    decrypt_ok("password-empty-input.rypt.hex", &creds.pw(&creds.pw_a), b"")?;
    decrypt_refused("password-empty-input.rypt.hex", &creds.pw(&creds.pw_b))?;
    Ok(())
}

#[test]
fn password_aes256gcm_fixture() -> Result<()> {
    if !util::aes_supported_ryp() {
        eprintln!("skipping AES256-GCM fixture: ryp -V says AES256-GCM is NOT supported");
        return Ok(());
    }
    let creds = Creds::new()?;
    let _keep = &creds.dir;
    let pt = util::fixture_plaintext();
    decrypt_ok("password-aes256gcm.rypt.hex", &creds.pw(&creds.pw_a), &pt)?;
    decrypt_refused("password-aes256gcm.rypt.hex", &creds.pw(&creds.pw_b))?;
    Ok(())
}

#[test]
fn symmetric_key_fixture() -> Result<()> {
    let creds = Creds::new()?;
    let _keep = &creds.dir;
    let pt = util::fixture_plaintext();
    decrypt_ok("symmetric-key.rypt.hex", &creds.sym_arg(&creds.sym), &pt)?;
    decrypt_refused("symmetric-key.rypt.hex", &creds.sym_arg(&creds.sym_wrong))?;
    decrypt_refused("symmetric-key.rypt.hex", &creds.pw(&creds.pw_a))?;
    Ok(())
}

#[test]
fn public_key_fixture() -> Result<()> {
    let creds = Creds::new()?;
    let _keep = &creds.dir;
    let pt = util::fixture_plaintext();
    decrypt_ok("public-key.rypt.hex", &creds.priv_arg(&creds.privkey), &pt)?;
    decrypt_refused("public-key.rypt.hex", &creds.priv_arg(&creds.privkey_wrong))?;
    decrypt_refused("public-key.rypt.hex", &creds.pw(&creds.pw_a))?;
    decrypt_refused("public-key.rypt.hex", &creds.sym_arg(&creds.sym))?;
    Ok(())
}

#[test]
fn threshold_2_of_3_fixture() -> Result<()> {
    let creds = Creds::new()?;
    let _keep = &creds.dir;
    let pt = util::fixture_plaintext();
    let a = creds.pw(&creds.pw_a);
    let b = creds.pw(&creds.pw_b);
    let c = creds.pw(&creds.pw_c);
    decrypt_ok(
        "threshold-2-of-3.rypt.hex",
        &creds.join(&[a.clone(), b.clone()]),
        &pt,
    )?;
    decrypt_ok("threshold-2-of-3.rypt.hex", &creds.join(&[b, c]), &pt)?;
    decrypt_refused("threshold-2-of-3.rypt.hex", &a)?;
    decrypt_refused(
        "threshold-2-of-3.rypt.hex",
        &creds.join(&[a, creds.pw(&creds.pw_wrong)]),
    )?;
    Ok(())
}

#[test]
fn require_all_fixture() -> Result<()> {
    let creds = Creds::new()?;
    let _keep = &creds.dir;
    let pt = util::fixture_plaintext();
    let a = creds.pw(&creds.pw_a);
    let s = creds.sym_arg(&creds.sym);
    let p = creds.priv_arg(&creds.privkey);
    decrypt_ok(
        "require-all.rypt.hex",
        &creds.join(&[a.clone(), s.clone(), p.clone()]),
        &pt,
    )?;
    decrypt_refused("require-all.rypt.hex", &creds.join(&[a.clone(), s.clone()]))?;
    decrypt_refused("require-all.rypt.hex", &creds.join(&[a.clone(), p.clone()]))?;
    decrypt_refused("require-all.rypt.hex", &creds.join(&[s, p]))?;
    Ok(())
}

#[test]
fn nested_group_fixture() -> Result<()> {
    let creds = Creds::new()?;
    let _keep = &creds.dir;
    let pt = util::fixture_plaintext();
    let a = creds.pw(&creds.pw_a);
    let b = creds.pw(&creds.pw_b);
    let s = creds.sym_arg(&creds.sym);
    let p = creds.priv_arg(&creds.privkey);
    decrypt_ok("nested-group.rypt.hex", &a, &pt)?;
    decrypt_ok(
        "nested-group.rypt.hex",
        &creds.join(&[b.clone(), s.clone(), p.clone()]),
        &pt,
    )?;
    decrypt_refused("nested-group.rypt.hex", &b)?;
    decrypt_refused("nested-group.rypt.hex", &creds.join(&[b.clone(), s]))?;
    decrypt_refused("nested-group.rypt.hex", &p)?;
    Ok(())
}

#[test]
fn legacy_rypt_suffix_file_mode_decrypts_without_suffix_flag() -> Result<()> {
    let creds = Creds::new()?;
    let _keep_root = &creds.root;
    let pt = util::fixture_plaintext();
    let input = creds.root.join("x.txt.rypt");
    fs::write(&input, util::fixture_bytes("password.rypt.hex")?)?;

    let output = util::main_cmd([
        "-d",
        "--password-file",
        &creds.pw_a.to_string_lossy(),
        "--discard-inputs",
        &input.to_string_lossy(),
    ])
    .output()?;
    assert_success(&output);
    assert!(!input.exists());
    assert_eq!(fs::read(creds.root.join("x.txt"))?, pt);
    Ok(())
}

/// Runs like at a terminal, where a directory would get another name if the first one is taken.
fn stderr_at_terminal(sandbox: &Sandbox, args: &[&str]) -> Result<String> {
    let output = sandbox.run_at_terminal(args, "n\n")?;
    assert_success(&output);
    Ok(util::stderr_text(&output))
}

#[test]
fn a_file_with_directory_records_stays_a_file() -> Result<()> {
    let sandbox = Sandbox::new(801)?;
    for vector in ["empty-root", "one-empty-file", "project-files"] {
        let records = util::directory_vector(vector)?;
        for name in ["Photos", "Photos.d", "records.txt"] {
            let encrypted = format!("{name}.ryp");
            let input = util::create_file(&sandbox.work, name, &records)?;
            assert_success(&sandbox.run(&["-D", name])?);
            assert!(!input.exists());

            let stderr = stderr_at_terminal(&sandbox, &["--verify", &encrypted])?;
            assert!(!stderr.contains("subfolder"), "{stderr}");
            let stderr = stderr_at_terminal(&sandbox, &["-d", &encrypted])?;
            assert!(!stderr.contains("Restored"), "{stderr}");
            assert_eq!(fs::read(&input)?, records);

            // Only a directory is refused as a stream and with -D.
            let output = sandbox.run(&["-d", "-s", &encrypted])?;
            assert_success(&output);
            assert_eq!(output.stdout, records);
            fs::remove_file(&input)?;
            assert_success(&sandbox.run(&["-d", "-D", &encrypted])?);
            assert_eq!(sandbox.names()?, [name]);
            assert_eq!(fs::read(&input)?, records);
            fs::remove_file(&input)?;
        }
    }
    Ok(())
}

#[test]
fn a_directory_stays_a_directory_under_the_name_of_a_file() -> Result<()> {
    let sandbox = Sandbox::new(802)?;
    util::build_tree(&sandbox.path("Photos"), &[("a.txt", Some("abc"))])?;
    let tree = sandbox.tree("Photos")?;
    assert_success(&sandbox.run(&["-o", "notes.txt.ryp", "Photos"])?);
    assert_success(&sandbox.run(&["-d", "notes.txt.ryp"])?);
    util::assert_same_tree(&sandbox.tree("notes.txt")?, &tree);
    Ok(())
}

#[test]
fn an_old_file_stays_a_file_under_the_name_of_a_directory() -> Result<()> {
    let creds = Creds::new()?;
    let sandbox = Sandbox::new(803)?;
    for encrypted in ["Photos.ryp", "Photos.rypt"] {
        let content = util::fixture_bytes("symmetric-key.rypt.hex")?;
        util::create_file(&sandbox.work, encrypted, content)?;
        let args = creds.join(&[
            vec!["-d".into(), encrypted.into()],
            creds.sym_arg(&creds.sym),
        ]);
        assert_success(&sandbox.command(&args).output()?);
        assert_eq!(fs::read(sandbox.path("Photos"))?, util::fixture_plaintext());
        fs::remove_file(sandbox.path("Photos"))?;
    }
    Ok(())
}
