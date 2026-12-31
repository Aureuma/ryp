//! Directories through the program: what goes in comes out, under the name that the user expects.

use anyhow::Result;
use std::fs;
use std::path::Path;
use std::process::Output;
use util::{CommandExt, Sandbox, Tree, assert_clean_failure, assert_same_tree, assert_success};

mod util;

/// Files with content, and directories without.
const PHOTOS: &[(&str, Option<&str>)] = &[
    ("README", Some("a name without extension")),
    (".hidden", Some("a dotfile")),
    (".git/config", Some("[core]")),
    (".git/refs", None),
    (".DS_Store", Some("not ignored")),
    ("empty.txt", Some("")),
    ("Empty", None),
    ("Empty parents/a/b", None),
    ("two words/ leading space.txt", Some("spaces")),
    ("backup.2024.tar.gz", Some("several dots")),
    ("...a", Some("more dots")),
    ("v1.2/v1.2.3", None),
    ("Résumé.txt", Some("ü")),
    ("日本語/写真 😀.jpg", Some("\u{ff5e}")),
    ("deep/er/and/deep/er/still/file", Some("deep\r\n")),
    ("deep/er/empty", Some("")),
    ("inner.ryp", Some("not encrypted")),
    ("Photos/Photos", Some("the name of the root")),
];

const NOTE: &str = "just a file";

fn s(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// A sandbox with the directory `Photos`.
fn photos(seed: u64) -> Result<(Sandbox, Tree)> {
    let sandbox = Sandbox::new(seed)?;
    util::build_tree(&sandbox.path("Photos"), PHOTOS)?;
    let tree = sandbox.tree("Photos")?;
    Ok((sandbox, tree))
}

/// A sandbox with only `Photos.ryp`, and the tree that is in it.
fn photos_archive(seed: u64) -> Result<(Sandbox, Tree)> {
    let (sandbox, tree) = photos(seed)?;
    assert_silent_success(&sandbox.run(&["Photos"])?);
    fs::remove_dir_all(sandbox.path("Photos"))?;
    Ok((sandbox, tree))
}

/// In a script ryp prints nothing unless something fails.
#[track_caller]
fn assert_silent_success(output: &Output) {
    assert_success(output);
    assert_eq!(util::stdout_text(output), "");
    assert_eq!(util::stderr_text(output), "");
}

#[track_caller]
fn assert_failure_with(output: &Output, message: &str) {
    assert_clean_failure(output);
    assert_eq!(util::stdout_text(output), "");
    let stderr = util::stderr_text(output);
    assert!(stderr.contains(message), "no {message:?} in: {stderr}");
}

#[test]
fn the_comparison_of_trees_finds_every_difference() -> Result<()> {
    let sandbox = Sandbox::new(1)?;
    let expected = [
        ("same", Some("same")),
        ("content", Some("abc")),
        ("length", Some("abc")),
        ("kind", Some("")),
        ("missing", None),
        ("d/moved", Some("")),
    ];
    let actual = [
        ("same", Some("same")),
        ("content", Some("abd")),
        ("length", Some("abcd")),
        ("kind", None),
        ("extra", None),
        ("moved", Some("")),
        ("d", None),
    ];
    util::build_tree(&sandbox.path("expected"), &expected)?;
    util::build_tree(&sandbox.path("actual"), &actual)?;
    let expected = sandbox.tree("expected")?;
    assert_eq!(
        util::tree_differences(&sandbox.tree("actual")?, &expected),
        [
            "\"content\" differs at byte 2: 3 bytes, expected 3",
            "\"d/moved\" is missing, expected a file of 0 bytes",
            "\"kind\" is a directory, expected a file of 0 bytes",
            "\"length\" differs at byte 3: 4 bytes, expected 3",
            "\"missing\" is missing, expected a directory",
            "\"extra\" is unexpected: a directory",
            "\"moved\" is unexpected: a file of 0 bytes",
        ]
    );
    assert!(util::tree_differences(&expected, &expected).is_empty());
    Ok(())
}

#[test]
fn a_directory_comes_back_complete() -> Result<()> {
    let (sandbox, tree) = photos(2)?;
    assert_silent_success(&sandbox.run(&["Photos"])?);
    assert_eq!(sandbox.names()?, ["Photos", "Photos.ryp"]);
    assert_same_tree(&sandbox.tree("Photos")?, &tree);

    let archive = fs::read(sandbox.path("Photos.ryp"))?;
    fs::remove_dir_all(sandbox.path("Photos"))?;
    assert_silent_success(&sandbox.run(&["-d", "Photos.ryp"])?);
    assert_eq!(sandbox.names()?, ["Photos", "Photos.ryp"]);
    assert_same_tree(&sandbox.tree("Photos")?, &tree);
    assert!(fs::read(sandbox.path("Photos.ryp"))? == archive);
    Ok(())
}

#[test]
fn an_empty_directory_comes_back() -> Result<()> {
    let sandbox = Sandbox::new(3)?;
    fs::create_dir(sandbox.path("Nothing"))?;
    assert_silent_success(&sandbox.run(&["Nothing"])?);
    fs::remove_dir(sandbox.path("Nothing"))?;
    assert_silent_success(&sandbox.run(&["--verify", "Nothing.ryp"])?);
    assert_silent_success(&sandbox.run(&["-d", "Nothing.ryp"])?);
    assert_eq!(sandbox.names()?, ["Nothing", "Nothing.ryp"]);
    assert!(sandbox.tree("Nothing")?.is_empty());
    Ok(())
}

#[test]
fn every_way_to_name_a_directory_gives_the_same_archive_name() -> Result<()> {
    let sandbox = Sandbox::new(4)?;
    util::build_tree(&sandbox.path("my.project/Sub"), &[("a.txt", Some("abc"))])?;
    let tree = sandbox.tree("my.project")?;
    let absolute = s(&sandbox.path("my.project"));
    let absolute_slash = format!("{absolute}/");
    let native_separator = format!("my.project{}", std::path::MAIN_SEPARATOR);
    for (directory, input) in [
        ("", "my.project"),
        ("", "my.project/"),
        ("", "my.project//"),
        ("", "./my.project/."),
        ("", "my.project/Sub/.."),
        ("", &*native_separator),
        ("", &*absolute),
        ("", &*absolute_slash),
        ("my.project", "."),
        ("my.project", "./"),
        ("my.project", "../my.project"),
        ("my.project/Sub", ".."),
        ("my.project/Sub", "../"),
        ("my.project/Sub", "../../my.project/Sub/.."),
    ] {
        let mut encrypt = sandbox.command_with_key(&[input]);
        encrypt.current_dir(sandbox.path(directory));
        assert_silent_success(&util::output_in_time(&mut encrypt)?);
        assert_eq!(
            sandbox.names()?,
            ["my.project", "my.project.ryp"],
            "{input} in {directory:?}"
        );
        assert_same_tree(&sandbox.tree("my.project")?, &tree);

        assert_silent_success(&sandbox.run(&["-d", "-o", "restored", "my.project.ryp"])?);
        assert_same_tree(&sandbox.tree("restored")?, &tree);
        fs::remove_dir_all(sandbox.path("restored"))?;
        fs::remove_file(sandbox.path("my.project.ryp"))?;
    }
    Ok(())
}

/// The name of the archive of `.` is not visible in the command, so it must be in the output.
#[test]
fn the_archive_of_the_current_directory_is_shown() -> Result<()> {
    let (sandbox, _) = photos(5)?;
    let mut encrypt = sandbox.command_with_key(&["."]);
    encrypt.current_dir(sandbox.path("Photos"));
    let output = util::output_in_time(encrypt.stdin_buf("")?.tty_override(true, true, true))?;
    assert_success(&output);
    let stderr = util::stderr_text(&output);
    let archive = fs::canonicalize(&sandbox.work)?.join("Photos.ryp");
    // Windows adds a prefix to canonical paths.
    let archive = s(&archive).replace(r"\\?\", "");
    assert!(stderr.contains("Photos/ -> "), "{stderr}");
    if cfg!(unix) {
        assert!(stderr.contains(&format!(" -> {archive}\n")), "{stderr}");
    } else {
        assert!(stderr.contains("Photos.ryp\n"), "{stderr}");
    }
    Ok(())
}

#[test]
fn the_name_of_the_encrypted_file_decides_the_name_of_the_directory() -> Result<()> {
    let (sandbox, tree) = photos_archive(6)?;
    fs::create_dir(sandbox.path("elsewhere"))?;
    for (archive, directory) in [
        ("Holiday 2024.ryp", "Holiday 2024"),
        ("notes.txt.ryp", "notes.txt"),
        ("old name.rypt", "old name"),
        // The directory appears beside the encrypted file.
        ("elsewhere/Photos.ryp", "elsewhere/Photos"),
    ] {
        fs::copy(sandbox.path("Photos.ryp"), sandbox.path(archive))?;
        assert_silent_success(&sandbox.run(&["-d", archive])?);
        assert_same_tree(&sandbox.tree(directory)?, &tree);
        fs::remove_dir_all(sandbox.path(directory))?;
        fs::remove_file(sandbox.path(archive))?;
        assert_eq!(sandbox.names()?, ["Photos.ryp", "elsewhere"]);
    }
    Ok(())
}

#[test]
fn custom_suffixes() -> Result<()> {
    let (sandbox, tree) = photos(7)?;
    for (suffix, archive) in [
        ("lock", "Photos.lock"),
        (".lock", "Photos.lock"),
        ("tar.enc", "Photos.tar.enc"),
    ] {
        assert_silent_success(&sandbox.run(&["-S", suffix, "Photos/"])?);
        assert_eq!(sandbox.names()?, ["Photos", archive]);
        fs::remove_dir_all(sandbox.path("Photos"))?;

        let output = sandbox.unchanged(|| sandbox.run(&["-d", archive]))?;
        assert_failure_with(&output, "doesn't have an encrypted extension");
        assert_silent_success(&sandbox.run(&["-d", "-S", suffix, archive])?);
        assert_same_tree(&sandbox.tree("Photos")?, &tree);
        fs::remove_file(sandbox.path(archive))?;
    }
    Ok(())
}

#[test]
fn a_directory_with_an_encrypted_name_needs_force() -> Result<()> {
    let sandbox = Sandbox::new(8)?;
    util::build_tree(&sandbox.path("Old.ryp"), PHOTOS)?;
    let tree = sandbox.tree("Old.ryp")?;
    let output = sandbox.unchanged(|| sandbox.run(&["Old.ryp"]))?;
    assert_failure_with(&output, "already has encrypted extension");

    assert_silent_success(&sandbox.run(&["-f", "Old.ryp"])?);
    assert_eq!(sandbox.names()?, ["Old.ryp", "Old.ryp.ryp"]);
    fs::remove_dir_all(sandbox.path("Old.ryp"))?;
    assert_silent_success(&sandbox.run(&["-d", "Old.ryp.ryp"])?);
    assert_same_tree(&sandbox.tree("Old.ryp")?, &tree);
    Ok(())
}

#[test]
fn every_kind_of_credential() -> Result<()> {
    let (sandbox, tree) = photos(9)?;
    let keys = sandbox.keys();
    let password = s(&util::password_file(
        keys,
        "password",
        "directory password",
    )?);
    let symmetric = s(&util::symmetric_key_file(keys, "symmetric", 91)?);
    let private = s(&keys.join("private"));
    let public = format!("{private}.pub");
    assert_success(&sandbox.command(&["-g", "-q", &private]).output()?);
    let password = ["--password-file", &password];
    let symmetric = ["--symmetric-key", &symmetric];
    let private = ["--private-key", &private];
    let public = ["--public-key", &public];

    /// Credentials for encryption, some that open the result, and some that do not.
    struct Case<'a> {
        encrypt: Vec<&'a str>,
        open: Vec<Vec<&'a str>>,
        refused: Vec<Vec<&'a str>>,
    }
    let cases = [
        Case {
            encrypt: password.to_vec(),
            open: vec![password.to_vec()],
            refused: vec![symmetric.to_vec()],
        },
        Case {
            encrypt: symmetric.to_vec(),
            open: vec![symmetric.to_vec()],
            refused: vec![private.to_vec()],
        },
        Case {
            encrypt: public.to_vec(),
            open: vec![private.to_vec()],
            refused: vec![symmetric.to_vec()],
        },
        Case {
            encrypt: [&["-a"][..], &symmetric, &public].concat(),
            open: vec![[private, symmetric].concat()],
            refused: vec![symmetric.to_vec(), private.to_vec()],
        },
        // Two of three
        Case {
            encrypt: [&["-t", "2"][..], &password, &symmetric, &public].concat(),
            open: vec![
                [symmetric, private].concat(),
                [private, password].concat(),
                [password, symmetric].concat(),
            ],
            refused: vec![symmetric.to_vec(), private.to_vec()],
        },
        // The symmetric key alone, or both others
        Case {
            encrypt: [
                &symmetric[..],
                &["--start-group", "-a"],
                &password,
                &public,
                &["--end-group"],
            ]
            .concat(),
            open: vec![symmetric.to_vec(), [password, private].concat()],
            refused: vec![private.to_vec()],
        },
    ];
    for Case {
        encrypt,
        open,
        refused,
    } in cases
    {
        let run = |args: &[&str], credentials: &[&str]| {
            util::output_in_time(&mut sandbox.command(&[args, credentials].concat()))
        };
        assert_silent_success(&run(&["Photos"], &encrypt)?);
        for credentials in open {
            assert_silent_success(&run(&["-d", "-o", "restored", "Photos.ryp"], &credentials)?);
            assert_same_tree(&sandbox.tree("restored")?, &tree);
            fs::remove_dir_all(sandbox.path("restored"))?;
        }
        for credentials in refused {
            for mode in [&["-d", "-o", "restored"][..], &["--verify"]] {
                let args = [mode, &["Photos.ryp"]].concat();
                let output = sandbox.unchanged(|| run(&args, &credentials))?;
                assert_failure_with(&output, "");
            }
        }
        fs::remove_file(sandbox.path("Photos.ryp"))?;
        assert_eq!(sandbox.names()?, ["Photos"]);
    }
    Ok(())
}

#[test]
fn the_fast_algorithm() -> Result<()> {
    if !util::aes_supported_ryp() {
        eprintln!("skipped: this processor does not support AES256-GCM");
        return Ok(());
    }
    let (sandbox, tree) = photos(10)?;
    assert_silent_success(&sandbox.run(&["--fast", "Photos"])?);
    fs::remove_dir_all(sandbox.path("Photos"))?;
    assert_silent_success(&sandbox.run(&["--verify", "Photos.ryp"])?);
    assert_silent_success(&sandbox.run(&["-d", "Photos.ryp"])?);
    assert_same_tree(&sandbox.tree("Photos")?, &tree);
    Ok(())
}

#[test]
fn a_bad_input_does_not_stop_a_mixed_batch() -> Result<()> {
    let (sandbox, photos) = photos(11)?;
    util::create_file(&sandbox.work, "report.pdf", NOTE)?;
    util::build_tree(&sandbox.path("Music"), &[("song", Some("la la"))])?;
    let music = sandbox.tree("Music")?;

    let output = sandbox.run(&["report.pdf", "Photos", "missing", "Music"])?;
    assert_failure_with(&output, "Error opening 'missing'");
    assert_eq!(util::stderr_text(&output).lines().count(), 1);
    let archives = ["Music.ryp", "Photos.ryp", "report.pdf.ryp"];
    assert_eq!(
        sandbox.names()?,
        [
            "Music",
            "Music.ryp",
            "Photos",
            "Photos.ryp",
            "report.pdf",
            "report.pdf.ryp"
        ]
    );
    assert_same_tree(&sandbox.tree("Photos")?, &photos);

    // Decryption finds this one only when it opens the file.
    util::create_file(&sandbox.work, "broken.ryp", "not encrypted at all")?;
    fs::remove_file(sandbox.path("report.pdf"))?;
    fs::remove_dir_all(sandbox.path("Photos"))?;
    fs::remove_dir_all(sandbox.path("Music"))?;
    for mode in ["--verify", "-d"] {
        let output = sandbox.run(&[
            mode,
            "Photos.ryp",
            "broken.ryp",
            "report.pdf.ryp",
            "Music.ryp",
        ])?;
        assert_failure_with(&output, "");
        assert_eq!(util::stderr_text(&output).lines().count(), 1);
        if mode == "--verify" {
            assert_eq!(
                sandbox.names()?,
                [&archives[..2], &["broken.ryp", archives[2]]].concat()
            );
        }
    }
    assert_same_tree(&sandbox.tree("Photos")?, &photos);
    assert_same_tree(&sandbox.tree("Music")?, &music);
    assert_eq!(fs::read_to_string(sandbox.path("report.pdf"))?, NOTE);
    assert_eq!(sandbox.names()?.len(), 7);
    Ok(())
}

#[test]
fn a_person_gets_another_name_if_the_first_one_is_taken() -> Result<()> {
    let (sandbox, tree) = photos_archive(12)?;
    util::build_tree(&sandbox.path("Photos"), &[("mine", Some("other content"))])?;
    let mine = sandbox.tree("Photos")?;

    let output = sandbox.run_at_terminal(&["-d", "Photos.ryp"], "")?;
    assert_success(&output);
    assert_eq!(
        sandbox.names()?,
        ["Photos", "Photos (restored)", "Photos.ryp"]
    );
    assert_same_tree(&sandbox.tree("Photos")?, &mine);
    assert_same_tree(&sandbox.tree("Photos (restored)")?, &tree);

    // There is no third name. The error has a command that works.
    for force in [&[][..], &["-f"]] {
        let args = [&["-d", "Photos.ryp"][..], force].concat();
        let output = sandbox.unchanged(|| sandbox.run_at_terminal(&args, ""))?;
        assert_failure_with(&output, "ryp -d -o \"Photos 2\" \"Photos.ryp\"");
    }
    let output = sandbox.run_at_terminal(&["-d", "-o", "Photos 2", "Photos.ryp"], "")?;
    assert_success(&output);
    assert_same_tree(&sandbox.tree("Photos 2")?, &tree);
    Ok(())
}

#[test]
fn a_script_fails_at_the_first_taken_name() -> Result<()> {
    let (sandbox, _) = photos_archive(13)?;
    util::build_tree(&sandbox.path("Photos"), &[("mine", Some("other content"))])?;
    let message = "Error creating 'Photos'";
    // Without any of the three terminals, and with all of them but quiet
    for (terminals, option) in [
        ([false, false, false], None),
        ([false, true, true], None),
        ([true, false, true], None),
        ([true, true, false], None),
        ([false, false, false], Some("-f")),
        ([true, true, true], Some("-q")),
        ([true, true, true], Some("-qf")),
    ] {
        let mut decrypt = sandbox.command_with_key(&["-d", "Photos.ryp"]);
        decrypt.args(option);
        let [stdin, stdout, stderr] = terminals;
        decrypt.stdin_buf("")?.tty_override(stdin, stdout, stderr);
        let output = sandbox.unchanged(|| util::output_in_time(&mut decrypt))?;
        assert_failure_with(&output, message);
    }
    Ok(())
}

/// The directory in the way can be empty, and the thing in the way does not have to be a directory.
#[test]
fn anything_with_the_same_name_is_in_the_way() -> Result<()> {
    let (sandbox, tree) = photos_archive(14)?;
    type Create = fn(&Path) -> Result<()>;
    let create: [(&str, Create); 3] = [
        ("an empty directory", |path| Ok(fs::create_dir(path)?)),
        ("a file", |path| util::write_file(path, "mine")),
        ("a link to nothing", |path| {
            util::symlink("does not exist", path)
        }),
    ];
    for (what, create) in create {
        if let Err(error) = create(&sandbox.path("Photos")) {
            eprintln!("skipped {what}: {error}");
            continue;
        }
        for args in [
            &["-d", "Photos.ryp"][..],
            &["-d", "-f", "Photos.ryp"],
            &["-d", "-f", "-o", "Photos", "Photos.ryp"],
        ] {
            let output = sandbox.unchanged(|| sandbox.run(args))?;
            assert_failure_with(&output, "Error creating 'Photos'");
        }
        // A person can also not get another name than the one after -o.
        let args = ["-d", "-o", "Photos", "Photos.ryp"];
        let output = sandbox.unchanged(|| sandbox.run_at_terminal(&args, ""))?;
        assert_failure_with(&output, "Error creating 'Photos'");
        assert_success(&sandbox.run_at_terminal(&["-d", "Photos.ryp"], "")?);
        assert_same_tree(&sandbox.tree("Photos (restored)")?, &tree);
        fs::remove_dir_all(sandbox.path("Photos (restored)"))?;
        // Only one of them fits.
        fs::remove_dir(sandbox.path("Photos"))
            .or_else(|_| fs::remove_file(sandbox.path("Photos")))?;
    }
    Ok(())
}

/// The other name is only for directories. The program knows what it is after the password.
#[test]
fn a_file_never_gets_another_name() -> Result<()> {
    let sandbox = Sandbox::new(15)?;
    util::create_file(&sandbox.work, "note", NOTE)?;
    assert_silent_success(&sandbox.run(&["note"])?);
    util::create_file(&sandbox.work, "note", "newer")?;
    let output = sandbox.unchanged(|| sandbox.run_at_terminal(&["-d", "note.ryp"], ""))?;
    assert_failure_with(&output, "Error creating 'note'");
    Ok(())
}

#[test]
fn an_archive_never_replaces_anything() -> Result<()> {
    let (sandbox, _) = photos(16)?;
    util::create_file(&sandbox.work, "Photos.ryp", "in the way")?;
    for args in [
        &["Photos"][..],
        &["-f", "Photos"],
        &["-f", "-o", "Photos.ryp", "Photos/"],
    ] {
        for terminal in [false, true] {
            let output = sandbox.unchanged(|| {
                if terminal {
                    sandbox.run_at_terminal(args, "")
                } else {
                    sandbox.run(args)
                }
            })?;
            assert_failure_with(&output, "Error creating 'Photos.ryp'");
        }
    }
    Ok(())
}

#[test]
fn an_explicit_output_is_the_name_of_the_new_directory() -> Result<()> {
    let (sandbox, tree) = photos_archive(17)?;
    fs::create_dir(sandbox.path("out"))?;
    let absolute = s(&sandbox.path("out/absolute"));
    for (output, directory) in [
        ("Vacation", "Vacation"),
        ("Vacation/", "Vacation"),
        ("./out/Vacation", "out/Vacation"),
        ("Photos", "Photos"),
        ("looks.ryp", "looks.ryp"),
        (&*absolute, "out/absolute"),
    ] {
        assert_silent_success(&sandbox.run(&["-d", "-o", output, "Photos.ryp"])?);
        assert_same_tree(&sandbox.tree(directory)?, &tree);
        fs::remove_dir_all(sandbox.path(directory))?;
        assert_eq!(sandbox.names()?, ["Photos.ryp", "out"], "{output}");
    }

    // The path is never the parent of the result, and never changes.
    let args = ["-d", "-o", "out", "Photos.ryp"];
    let output = sandbox.unchanged(|| sandbox.run(&args))?;
    assert_failure_with(&output, "Error creating 'out'");
    let output = sandbox.unchanged(|| sandbox.run_at_terminal(&args, ""))?;
    assert_failure_with(&output, "Error creating 'out'");
    Ok(())
}

#[test]
fn an_explicit_output_is_the_name_of_the_new_archive() -> Result<()> {
    let (sandbox, tree) = photos(18)?;
    fs::create_dir(sandbox.path("out"))?;
    for (options, archive, directory) in [
        (&[][..], "Private.ryp", "Private"),
        (&[], "out/a.b.ryp", "out/a.b"),
        (&["-S", "lock"], "Private.lock", "Private"),
    ] {
        let args = [options, &["-o", archive, "Photos"]].concat();
        assert_silent_success(&sandbox.run(&args)?);
        assert!(!sandbox.path("Photos.ryp").exists());
        // The reason for the rule that the name must have the suffix
        let args = [options, &["-d", archive]].concat();
        assert_silent_success(&sandbox.run(&args)?);
        assert_same_tree(&sandbox.tree(directory)?, &tree);
        fs::remove_dir_all(sandbox.path(directory))?;
        fs::remove_file(sandbox.path(archive))?;
        assert_eq!(sandbox.names()?, ["Photos", "out"]);
    }
    let output = sandbox.unchanged(|| sandbox.run(&["-o", "Private", "Photos"]))?;
    assert_failure_with(&output, "must end with '.ryp'");
    Ok(())
}

#[test]
fn verification_reads_everything_and_changes_nothing() -> Result<()> {
    let (sandbox, _) = photos_archive(19)?;
    util::create_file(&sandbox.work, "note", NOTE)?;
    assert_silent_success(&sandbox.run(&["note"])?);
    fs::copy(sandbox.path("Photos.ryp"), sandbox.path("any name"))?;
    // Nothing is in the way of a verification.
    util::build_tree(&sandbox.path("Photos"), &[("mine", Some("other content"))])?;
    for args in [
        &["--verify", "Photos.ryp"][..],
        &["--verify", "any name"],
        &["--verify", "-f", "-K", "Photos.ryp"],
        &["--verify", "note.ryp", "Photos.ryp", "any name"],
    ] {
        assert_silent_success(&sandbox.unchanged(|| sandbox.run(args))?);
        let output = sandbox.unchanged(|| sandbox.run_at_terminal(args, ""))?;
        assert_success(&output);
        assert!(!util::stderr_text(&output).contains("Remove"));
    }

    // The damage is at the very end, after all entries.
    let mut archive = fs::read(sandbox.path("Photos.ryp"))?;
    *archive.last_mut().unwrap() ^= 1;
    util::create_file(&sandbox.work, "damaged.ryp", &archive)?;
    archive.pop();
    util::create_file(&sandbox.work, "short.ryp", &archive)?;
    for (args, others) in [
        (&["--verify", "damaged.ryp"][..], 0),
        (&["--verify", "short.ryp"], 0),
        (&["--verify", "note.ryp", "short.ryp", "Photos.ryp"], 2),
    ] {
        assert_failure_with(&sandbox.unchanged(|| sandbox.run(args))?, "");
        let output = sandbox.unchanged(|| sandbox.run_at_terminal(args, ""))?;
        assert_clean_failure(&output);
        let verified = util::stderr_text(&output).matches("Verified").count();
        assert_eq!(verified, others, "{args:?}");
    }
    Ok(())
}

#[test]
fn directories_cause_no_question() -> Result<()> {
    let (sandbox, tree) = photos(20)?;
    util::create_file(&sandbox.work, "note", NOTE)?;
    for args in [
        &["Photos"][..],
        &["-d", "-o", "a", "Photos.ryp"],
        &["-K", "-o", "K.ryp", "Photos"],
        &["-d", "-K", "-o", "b", "Photos.ryp"],
        &["--verify", "Photos.ryp"],
        // With a file, there would be a question without -K.
        &["-K", "-S", "x", "note", "Photos"],
    ] {
        let output = sandbox.run_at_terminal(args, "")?;
        assert_success(&output);
        assert!(!util::stderr_text(&output).contains("Remove"), "{args:?}");
    }
    assert_same_tree(&sandbox.tree("Photos")?, &tree);
    assert_same_tree(&sandbox.tree("a")?, &tree);
    assert_same_tree(&sandbox.tree("b")?, &tree);
    Ok(())
}

/// The lines between the end of the last job and the question.
fn offered_for_removal(output: &Output) -> Vec<String> {
    let stderr = util::stderr_text(output);
    let (before, _) = stderr
        .split_once("Remove original file(s)?")
        .unwrap_or_else(|| panic!("no question in: {stderr}"));
    let (_, list) = before
        .split_once("Only these files can be removed.")
        .unwrap_or_else(|| panic!("no list in: {stderr}"));
    list.lines()
        .skip(1)
        .map(|line| line.trim().into())
        .collect()
}

#[test]
fn only_files_of_a_mixed_batch_can_be_removed() -> Result<()> {
    let (sandbox, tree) = photos(21)?;
    util::create_file(&sandbox.work, "a.txt", NOTE)?;
    util::create_file(&sandbox.work, "b.txt", NOTE)?;

    let output = sandbox.run_at_terminal(&["a.txt", "Photos", "b.txt"], "y\n")?;
    assert_success(&output);
    assert_eq!(offered_for_removal(&output), ["a.txt", "b.txt"]);
    assert_eq!(
        sandbox.names()?,
        ["Photos", "Photos.ryp", "a.txt.ryp", "b.txt.ryp"]
    );
    assert_same_tree(&sandbox.tree("Photos")?, &tree);

    fs::remove_dir_all(sandbox.path("Photos"))?;
    let args = ["-d", "Photos.ryp", "a.txt.ryp", "b.txt.ryp"];
    let output = sandbox.run_at_terminal(&args, "y\n")?;
    assert_success(&output);
    assert_eq!(offered_for_removal(&output), ["a.txt.ryp", "b.txt.ryp"]);
    assert_eq!(sandbox.names()?, ["Photos", "Photos.ryp", "a.txt", "b.txt"]);

    // The answer without a letter is no.
    let output = sandbox.run_at_terminal(&["-S", "x", "a.txt", "Photos"], "\n")?;
    assert_success(&output);
    assert_eq!(offered_for_removal(&output), ["a.txt"]);
    assert!(sandbox.path("a.txt").exists());
    Ok(())
}

#[test]
fn the_question_names_the_files_if_the_directory_of_the_batch_failed() -> Result<()> {
    let (sandbox, _) = photos(22)?;
    util::create_file(&sandbox.work, "a.txt", NOTE)?;
    util::create_file(&sandbox.work, "Photos.ryp", "in the way")?;
    let output = sandbox.run_at_terminal(&["a.txt", "Photos"], "n\n")?;
    assert_clean_failure(&output);
    assert_eq!(offered_for_removal(&output), ["a.txt"]);
    Ok(())
}

#[test]
fn discarding_is_refused_before_a_directory_is_encrypted() -> Result<()> {
    let (sandbox, _) = photos(23)?;
    util::create_file(&sandbox.work, "a.txt", NOTE)?;
    util::create_file(&sandbox.work, "b.txt", NOTE)?;
    for inputs in [
        &["Photos"][..],
        &["Photos/"],
        &["a.txt", "Photos"],
        &["Photos", "a.txt"],
        &["a.txt", "Photos", "b.txt"],
    ] {
        for options in [&["-D"][..], &["-D", "-f"]] {
            let args = [options, inputs].concat();
            let output = sandbox.unchanged(|| sandbox.run(&args))?;
            assert_failure_with(&output, "never deletes folders");
            let output = sandbox.unchanged(|| sandbox.run_at_terminal(&args, "y\ny\n"))?;
            assert_failure_with(&output, "never deletes folders");
        }
    }
    Ok(())
}

#[test]
fn discarding_is_refused_before_a_directory_is_restored() -> Result<()> {
    let (sandbox, _) = photos_archive(24)?;
    util::create_file(&sandbox.work, "a.txt", NOTE)?;
    util::create_file(&sandbox.work, "b.txt", NOTE)?;
    assert_silent_success(&sandbox.run(&["-D", "a.txt", "b.txt"])?);
    // Nothing in this name tells that it is a directory.
    fs::copy(sandbox.path("Photos.ryp"), sandbox.path("c.txt.ryp"))?;
    util::create_file(&sandbox.work, "broken.ryp", "not encrypted at all")?;

    for (inputs, message) in [
        (&["Photos.ryp"][..], "contains a folder"),
        (&["c.txt.ryp"], "contains a folder"),
        (&["a.txt.ryp", "Photos.ryp"], "contains a folder"),
        (&["Photos.ryp", "a.txt.ryp"], "contains a folder"),
        (
            &["a.txt.ryp", "c.txt.ryp", "b.txt.ryp"],
            "contains a folder",
        ),
        // An unknown kind can be a directory.
        (&["a.txt.ryp", "broken.ryp"], "Nothing was decrypted"),
        (&["a.txt.ryp", "missing.ryp"], "Nothing was done"),
    ] {
        for options in [&["-d", "-D"][..], &["-d", "-D", "-f"]] {
            let args = [options, inputs].concat();
            let output = sandbox.unchanged(|| sandbox.run(&args))?;
            assert_failure_with(&output, message);
            let output = sandbox.unchanged(|| sandbox.run_at_terminal(&args, "y\ny\n"))?;
            assert_failure_with(&output, message);
        }
    }

    // The control: files alone can be discarded.
    assert_silent_success(&sandbox.run(&["-d", "-D", "a.txt.ryp", "b.txt.ryp"])?);
    assert_eq!(
        sandbox.names()?,
        ["Photos.ryp", "a.txt", "b.txt", "broken.ryp", "c.txt.ryp"]
    );
    Ok(())
}

#[test]
fn discarding_is_refused_when_the_typed_password_reveals_a_directory() -> Result<()> {
    let sandbox = Sandbox::new(25)?;
    util::build_tree(&sandbox.path("Photos"), PHOTOS)?;
    let password = s(&util::password_file(sandbox.keys(), "password", "typed")?);
    let mut encrypt = sandbox.command(&["--password-file", &password, "Photos"]);
    assert_silent_success(&util::output_in_time(&mut encrypt)?);
    fs::remove_dir_all(sandbox.path("Photos"))?;
    util::create_file(&sandbox.work, "a.txt", NOTE)?;
    assert_silent_success(&sandbox.run(&["-D", "a.txt"])?);

    for inputs in [&["Photos.ryp"][..], &["a.txt.ryp", "Photos.ryp"]] {
        // The symmetric key opens the file, the password the directory.
        let args = [&["-d", "-D", "-p"][..], inputs].concat();
        let output = sandbox.unchanged(|| sandbox.run_at_terminal(&args, "typed\n"))?;
        assert_failure_with(&output, "contains a folder");
        assert!(util::stderr_text(&output).starts_with("Enter password"));
    }
    Ok(())
}

#[test]
fn a_directory_is_not_an_encrypted_file() -> Result<()> {
    let (sandbox, _) = photos_archive(26)?;
    util::build_tree(&sandbox.path("Photos"), &[("a.ryp", Some("loose file"))])?;
    for args in [
        &["-d", "Photos/"][..],
        &["-d", "-f", "Photos"],
        &["--verify", "Photos"],
        &["-d", "-s", "Photos"],
    ] {
        let output = sandbox.unchanged(|| sandbox.run(args))?;
        assert_failure_with(
            &output,
            "Select the encrypted file instead, for example 'Photos.ryp'",
        );
    }
    Ok(())
}

#[test]
fn directories_are_never_streamed() -> Result<()> {
    let (sandbox, _) = photos_archive(27)?;
    util::build_tree(&sandbox.path("Music"), &[("song", Some("la la"))])?;
    let output = sandbox.unchanged(|| sandbox.run(&["-s", "Music"]))?;
    assert_failure_with(&output, "named archive");

    let archive = fs::read(sandbox.path("Photos.ryp"))?;
    let named = sandbox.unchanged(|| sandbox.run(&["-d", "-s", "Photos.ryp"]))?;
    let piped = sandbox.unchanged(|| {
        let mut decrypt = sandbox.command_with_key(&["-d"]);
        util::output_in_time(decrypt.stdin_buf(&archive)?)
    })?;
    for output in [named, piped] {
        assert_failure_with(&output, "ryp -d Folder.ryp");
    }
    Ok(())
}
