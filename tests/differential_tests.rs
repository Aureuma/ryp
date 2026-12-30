use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use util::{CommandExt, Node, Prng, Sandbox, Tree, assert_success};

mod util;

/// The programs from before directory support: rypt 0.8.0 and ryp 0.10.0.
fn old_bins() -> [PathBuf; 2] {
    ["RYPT_ORIGINAL", "RYP_PREVIOUS"].map(|variable| {
        std::env::var_os(variable)
            .unwrap_or_else(|| panic!("{variable} must point to an old program"))
            .into()
    })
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
    for old in old_bins() {
        cross_with(&old, enc_args, dec_args, plaintext)?;
    }
    Ok(())
}

fn cross_with(
    old: &Path,
    enc_args: &[String],
    dec_args: &[String],
    plaintext: &[u8],
) -> Result<()> {
    let new_bin = util::bin_path();
    let ct = encrypt(old, enc_args, plaintext)?;
    assert!(
        decrypt(&new_bin, dec_args, &ct)? == plaintext,
        "{} encrypts, new decrypts",
        old.display()
    );

    let ct = encrypt(&new_bin, enc_args, plaintext)?;
    assert!(
        decrypt(old, dec_args, &ct)? == plaintext,
        "new encrypts, {} decrypts",
        old.display()
    );
    Ok(())
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    Prng::new(seed).bytes(len)
}

#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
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
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn cross_password_size_1mib() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "cross password")?;
    let args = vec!["--password-file".into(), s(&pw)];
    cross_both_ways(&args, &args, &pattern(702, 1024 * 1024 + 123))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn cross_password_size_2p5mib() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "cross password")?;
    let args = vec!["--password-file".into(), s(&pw)];
    let size = 2 * 1024 * 1024 + 512 * 1024;
    cross_both_ways(&args, &args, &pattern(703, size))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn cross_symmetric_key() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let sym = util::symmetric_key_file(dir.path(), "sym", 711)?;
    let args = vec!["--symmetric-key".into(), s(&sym)];
    cross_both_ways(&args, &args, &pattern(712, 4_097))?;
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn cross_keypair_generated_by_each_tool() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let root = dir.path();
    let new_bin = util::bin_path();
    let [original, previous] = old_bins();
    let pt = pattern(721, 4_097);

    for (gen_bin, other_bin, label) in [
        (&original, &new_bin, "original"),
        (&new_bin, &original, "new"),
        (&previous, &new_bin, "previous"),
        (&new_bin, &previous, "new-again"),
    ] {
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
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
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
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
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
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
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
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn cross_fast_when_both_support_aes() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let pw = util::password_file(dir.path(), "pw", "fast cross")?;
    let enc_args = vec!["--fast".into(), "--password-file".into(), s(&pw)];
    let dec_args = vec!["--password-file".into(), s(&pw)];
    for old in old_bins() {
        if !util::aes_supported(&old) || !util::aes_supported_ryp() {
            eprintln!("skipped {}: no AES256-GCM", old.display());
            continue;
        }
        cross_with(&old, &enc_args, &dec_args, &pattern(761, 8_192))?;
    }
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn cross_file_mode_suffixes() -> Result<()> {
    let sandbox = Sandbox::new(771)?;
    let key = s(&sandbox.keys().join("key"));
    // The second content looks like an encrypted directory. It is a file for every version.
    let records = util::directory_vector("project-files")?;
    for pt in [b"file mode cross data", &records[..]] {
        for (old, suffix) in old_bins().iter().zip(["rypt", "ryp"]) {
            let run = |bin: &Path, args: &[&str]| -> Result<()> {
                let mut cmd = util::cmd_for(bin, ["--symmetric-key", &key, "-D"]);
                assert_success(&cmd.args(args).current_dir(&sandbox.work).output()?);
                Ok(())
            };
            let new = util::bin_path();
            util::create_file(&sandbox.work, "Photos", pt)?;
            let encrypted = format!("Photos.{suffix}");
            run(old, &["Photos"])?;
            assert_eq!(sandbox.names()?, [&*encrypted]);
            run(&new, &["-d", &encrypted])?;
            assert_eq!(sandbox.names()?, ["Photos"]);
            assert_eq!(fs::read(sandbox.path("Photos"))?, pt);

            run(&new, &["Photos"])?;
            assert_eq!(sandbox.names()?, ["Photos.ryp"]);
            run(old, &["-d", "-S", "ryp", "Photos.ryp"])?;
            assert_eq!(sandbox.names()?, ["Photos"]);
            assert_eq!(fs::read(sandbox.path("Photos"))?, pt);
        }
    }
    Ok(())
}

/// A second reader of directory records, written from the description of the format. It accepts only
/// one encoding of a tree, so an equal tree means equal bytes.
fn parse_records(bytes: &[u8]) -> Tree {
    fn take<'a>(rest: &mut &'a [u8], len: usize) -> &'a [u8] {
        let (taken, left) = rest.split_at(len);
        *rest = left;
        taken
    }
    let mut rest = bytes;
    assert_eq!(take(&mut rest, 5), b"RYPD\x01");
    let mut tree = Tree::new();
    // The open directories, and the last name in each of them and in the root.
    let mut path: Vec<String> = vec![];
    let mut last = vec![String::new()];
    loop {
        match take(&mut rest, 1)[0] {
            0 => {
                assert!(path.is_empty(), "the end inside {path:?}");
                assert!(rest.is_empty(), "{} bytes after the end", rest.len());
                return tree;
            }
            3 => {
                path.pop().expect("the root is never left");
                last.pop();
            }
            tag @ (1 | 2) => {
                let len = u16::from_le_bytes(take(&mut rest, 2).try_into().unwrap());
                let name = std::str::from_utf8(take(&mut rest, len.into())).unwrap();
                let previous = last.last_mut().unwrap();
                assert!(previous.as_str() < name, "{name:?} after {previous:?}");
                *previous = name.into();
                path.push(name.into());
                let key = path.join("/");
                if tag == 1 {
                    last.push(String::new());
                    tree.insert(key, Node::Directory);
                } else {
                    let len = u64::from_le_bytes(take(&mut rest, 8).try_into().unwrap());
                    let content = take(&mut rest, len.try_into().unwrap());
                    tree.insert(key, Node::File(content.into()));
                    path.pop();
                }
            }
            tag => panic!("unknown tag {tag}"),
        }
    }
}

/// Encrypts `tree` with the current program and returns what the old programs decrypt. It must be the
/// same for both of them and for every number of workers.
fn records_from_old_programs(sandbox: &Sandbox, options: &[&str]) -> Result<Vec<u8>> {
    let key = s(&sandbox.keys().join("key"));
    let mut results = vec![];
    for workers in ["0", "4"] {
        let mut encrypt = sandbox.command_with_key(&[options, &["tree"]].concat());
        encrypt.env("RYP_TREE_WORKERS", workers);
        assert_success(&util::output_in_time(&mut encrypt)?);
        let archive = fs::read(sandbox.path("tree.ryp"))?;
        fs::remove_file(sandbox.path("tree.ryp"))?;
        for old in old_bins() {
            results.push(decrypt(
                &old,
                &["--symmetric-key".into(), key.clone()],
                &archive,
            )?);
        }
    }
    let first = results.pop().unwrap();
    assert!(results.iter().all(|other| *other == first));
    Ok(first)
}

#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn old_programs_return_the_vectors_of_real_directories() -> Result<()> {
    type Entries = &'static [(&'static str, Option<&'static str>)];
    let directories: [(&str, Entries); 4] = [
        ("empty-root", &[]),
        (
            "project-files",
            &[
                (".note", Some("abc")),
                ("Empty", None),
                ("People/A", Some("")),
            ],
        ),
        (
            "nested-folders",
            &[
                ("a/b/c/deep.txt", Some("hi\n")),
                ("a/b/z", Some("1")),
                ("a/z", Some("2")),
                ("z", Some("3")),
            ],
        ),
        (
            "file-bodies",
            &[
                ("a", Some("\0\x03\0")),
                ("b", Some("RYPD\x01\0")),
                ("c", Some("\n")),
            ],
        ),
    ];
    for (name, entries) in directories {
        let sandbox = Sandbox::new(781)?;
        util::build_tree(&sandbox.path("tree"), entries)?;
        let records = records_from_old_programs(&sandbox, &[])?;
        assert_eq!(records, util::directory_vector(name)?, "{name}");
        util::assert_same_tree(&parse_records(&records), &sandbox.tree("tree")?);
    }
    Ok(())
}

#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn old_programs_return_the_records_of_a_large_directory() -> Result<()> {
    let mut rng = Prng::new(782);
    let mut entries = vec![
        ("0 first".to_string(), Some(rng.bytes(2_500_000))),
        ("empty".into(), None),
        ("日本語/é 😀".into(), Some(rng.bytes(300))),
        ("z/limit".into(), Some(rng.bytes(256 * 1024))),
        ("z/more".into(), Some(rng.bytes(256 * 1024 + 1))),
    ];
    for i in 0..100 {
        let len = rng.next_u64() as usize % 10_000;
        let dir = ["", "a/", "a/b/", "z/"][i % 4];
        entries.push((format!("{dir}{i}"), Some(rng.bytes(len))));
    }
    let sandbox = Sandbox::new(783)?;
    util::build_tree(&sandbox.path("tree"), &entries)?;
    let records = records_from_old_programs(&sandbox, &[])?;
    util::assert_same_tree(&parse_records(&records), &sandbox.tree("tree")?);

    let supported = |bin: &PathBuf| util::aes_supported(bin);
    if util::aes_supported_ryp() && old_bins().iter().all(supported) {
        assert!(records_from_old_programs(&sandbox, &["--fast"])? == records);
    } else {
        eprintln!("skipped --fast: no AES256-GCM");
    }
    Ok(())
}

/// What a user of an old version gets: one file with the records, under the name of the directory.
#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn old_programs_write_the_records_to_a_file() -> Result<()> {
    let sandbox = Sandbox::new(784)?;
    util::build_tree(&sandbox.path("tree"), &[("a", Some(""))])?;
    assert_success(&sandbox.run(&["tree"])?);
    fs::remove_dir_all(sandbox.path("tree"))?;
    let key = s(&sandbox.keys().join("key"));
    for old in old_bins() {
        let args = ["-d", "-K", "-S", "ryp", "--symmetric-key", &key, "tree.ryp"];
        let output = util::cmd_for(&old, args)
            .current_dir(&sandbox.work)
            .output()?;
        assert_success(&output);
        assert_eq!(
            fs::read(sandbox.path("tree"))?,
            util::directory_vector("one-empty-file")?
        );
        fs::remove_file(sandbox.path("tree"))?;
    }
    Ok(())
}
