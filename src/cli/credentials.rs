use std::convert::TryInto;
use std::fs;

use anyhow::{Context, bail, ensure};
use getopts::Matches;

use crate::cli::CryptDirection;
use crate::credentials::{ComplexCredential, Credential};
use crate::crypto::{PRIVATE_KEY_LEN, PUBLIC_KEY_LEN};
use crate::ui::UI;
use crate::util::{try_parse_hex_string, try_parse_hex_string_checksummed};

// In this file we parse a sequence of credential-related command line arguments to create a
// potentially recursive ComplexCredential struct. Command line arguments are first converted to
// a sequence of CredentialToken, then parsed, making all required IO like asking user for a
// password, or reading a public key file.

pub(super) fn get_encrypt_credential(
    matches: &Matches,
    force: bool,
    ui: &dyn UI,
) -> anyhow::Result<ComplexCredential> {
    let mut tokens = extract_tokens(matches)?;
    if tokens.is_empty() {
        tokens.push(CredentialToken::InteractivePassword);
    }

    parse_complex_credential(
        &mut tokens.into_iter(),
        CryptDirection::Encrypt,
        ui,
        force,
        0,
    )
}

pub(super) fn get_decrypt_credentials(
    matches: &Matches,
    force: bool,
    ui: &dyn UI,
) -> anyhow::Result<Vec<Credential>> {
    let mut tokens = extract_tokens(matches)?;
    if tokens.is_empty() {
        tokens.push(CredentialToken::InteractivePassword);
    }

    let complex_cred = parse_complex_credential(
        &mut tokens.into_iter(),
        CryptDirection::Decrypt,
        ui,
        force,
        0,
    )?;
    assert_ne!(complex_cred.num_shares, 0);
    assert_eq!(complex_cred.threshold, 1);

    Ok(complex_cred
        .sub_creds
        .into_iter()
        .map(|(num_parts, cred)| {
            assert_eq!(num_parts, 1);
            cred
        })
        .collect())
}

// CredentialToken-s is a more convenient representation of corresponding command line arguments.
#[derive(Clone)]
enum CredentialToken {
    // Combinators
    KeyThreshold(usize),
    RequireAllKeys,
    KeyShares(usize),
    StartGroup,
    EndGroup,

    // Key-providing arguments
    InteractivePassword,
    NamedInteractivePassword(String),
    PasswordFile(String),
    SymmetricKeyFile(String),
    PublicKeyFile(String),
    PublicKeyText(String),
    PrivateKeyFile(String),
}

// getopts crate has a rather limited API for getting information about command line arguments,
// especially the positions. This function converts getopts Matches struct to a sequence of command
// line arguments/tokens as they were provided by the user.
fn extract_tokens(matches: &Matches) -> anyhow::Result<Vec<CredentialToken>> {
    let mut tokens: Vec<(usize, CredentialToken)> = vec![];

    // Options without value
    let opt_types_without_value = &[
        ("password", CredentialToken::InteractivePassword),
        ("(", CredentialToken::StartGroup),
        (")", CredentialToken::EndGroup),
        ("require-all-keys", CredentialToken::RequireAllKeys),
    ];
    for (opt, cred) in opt_types_without_value {
        for pos in matches.opt_positions(opt) {
            tokens.push((pos, cred.clone()));
        }
    }

    // Options with integer value
    let opt_types_with_int_value: &[(&str, fn(usize) -> CredentialToken)] = &[
        ("key-threshold", CredentialToken::KeyThreshold),
        ("key-shares", CredentialToken::KeyShares),
    ];
    for (opt, cred) in opt_types_with_int_value {
        for (pos, val) in matches.opt_strs_pos(opt) {
            tokens.push((pos, cred(val.parse()?)));
        }
    }

    // Options with string value
    let opt_types_with_str_value: &[(&str, fn(String) -> CredentialToken)] = &[
        ("password-named", CredentialToken::NamedInteractivePassword),
        ("password-file", CredentialToken::PasswordFile),
        ("symmetric-key", CredentialToken::SymmetricKeyFile),
        ("public-key", CredentialToken::PublicKeyFile),
        ("public-key-text", CredentialToken::PublicKeyText),
        ("private-key", CredentialToken::PrivateKeyFile),
    ];
    for (opt, cred) in opt_types_with_str_value {
        for (pos, val) in matches.opt_strs_pos(opt) {
            tokens.push((pos, cred(val)));
        }
    }

    // Sort by argument position
    tokens.sort_by_key(|(pos, _)| *pos);

    // Disallow arguments sharing the same position (this can happen when we have several short-form
    // arguments given together like "-a("), because we can't get their ordering from getopts.
    // Note, if it's the same argument repeated several times (like "-ppp"), then it's fine because
    // the ordering doesn't matter in that case.
    let mut deduped_tokens = tokens.clone();
    deduped_tokens.dedup_by_key(|(pos, _)| *pos);
    if deduped_tokens.len() < tokens.len() && deduped_tokens.len() > 1 {
        bail!(
            "Merged short arguments (e.g. '-a(') are not supported. Pass them separately instead (e.g. '-a -(')"
        );
    }

    // Lose the positions and return just the values.
    Ok(tokens.into_iter().map(|(_, val)| val).collect())
}

// This function processes a sequence of CredentialToken-s (basically command line arguments) to
// create a ComplexCredential. On the way, it will ask for passwords, read the files and recurse
// into groups.
fn parse_complex_credential(
    tokens: &mut impl Iterator<Item = CredentialToken>,
    crypt_direction: CryptDirection,
    ui: &dyn UI,
    skip_checksum: bool,
    level: usize,
) -> anyhow::Result<ComplexCredential> {
    let mut sub_creds = vec![];
    let mut num_shares = 0;
    let mut next_key_shares = 1;

    enum KeyThresholdType {
        AllKeys,
        Threshold(usize),
    }
    let mut threshold: Option<KeyThresholdType> = None;
    let mut end_group = false;

    while let Some(token) = tokens.next() {
        // 1. Check invariants
        let (decrypt_allowed, key_shares_allowed) = match &token {
            CredentialToken::StartGroup => (false, true),
            CredentialToken::EndGroup => (false, false),
            CredentialToken::RequireAllKeys => (false, false),
            CredentialToken::KeyThreshold(_) => (false, false),
            CredentialToken::KeyShares(_) => (false, false),
            CredentialToken::InteractivePassword => (true, true),
            CredentialToken::NamedInteractivePassword(_) => (true, true),
            CredentialToken::PasswordFile(_) => (true, true),
            CredentialToken::SymmetricKeyFile(_) => (true, true),
            CredentialToken::PublicKeyFile(_) => (true, true),
            CredentialToken::PublicKeyText(_) => (true, true),
            CredentialToken::PrivateKeyFile(_) => (true, true),
        };
        if crypt_direction == CryptDirection::Decrypt && !decrypt_allowed {
            bail!(
                "Key combinators are not needed and not allowed on decryption. Just pass a list of credentials you have."
            );
        }
        if next_key_shares != 1 && !key_shares_allowed {
            bail!("--key-shares argument needs to be followed by a key-providing argument");
        }

        // 2. Process the token, recursing if needed.
        let creds = match token {
            CredentialToken::StartGroup => {
                let subkeys = parse_complex_credential(
                    tokens,
                    crypt_direction,
                    ui,
                    skip_checksum,
                    level + 1,
                )?;
                Some(vec![Credential::Complex(subkeys)])
            }
            CredentialToken::EndGroup => {
                end_group = true;
                break;
            }
            CredentialToken::KeyShares(key_shares) => {
                ensure!(key_shares > 0, "--key-shares can't be zero");
                next_key_shares = key_shares;
                None
            }
            CredentialToken::RequireAllKeys => {
                ensure!(
                    threshold.is_none(),
                    "Multiple key threshold arguments are not allowed"
                );
                threshold = Some(KeyThresholdType::AllKeys);
                None
            }
            CredentialToken::KeyThreshold(num_keys) => {
                ensure!(
                    threshold.is_none(),
                    "Multiple key threshold arguments are not allowed"
                );
                threshold = Some(KeyThresholdType::Threshold(num_keys));
                None
            }
            CredentialToken::InteractivePassword => {
                let cred = read_password_interactively(crypt_direction, ui, None)?;
                Some(vec![cred])
            }
            CredentialToken::NamedInteractivePassword(pwd_name) => {
                let cred = read_password_interactively(crypt_direction, ui, Some(pwd_name))?;
                Some(vec![cred])
            }
            CredentialToken::PasswordFile(filename) => Some(
                read_file_lines(&filename, &|line| {
                    Ok(Credential::Password(line.to_string()))
                })
                .with_context(|| format!("Error reading password file {}", filename))?,
            ),
            CredentialToken::SymmetricKeyFile(filename) => Some(
                read_file_lines(&filename, &|line| {
                    Ok(Credential::SymmetricKey(*from_hex32(line, true)?))
                })
                .with_context(|| format!("Error reading symmetric key file {}", filename))?,
            ),
            CredentialToken::PublicKeyFile(filename) => {
                ensure!(
                    crypt_direction != CryptDirection::Decrypt,
                    "Public keys should not be passed in when decrypting"
                );
                let creds = read_file_lines(&filename, &|line| {
                    Ok(Credential::PublicKey(*from_hex32(line, skip_checksum)?))
                })
                .with_context(|| format!("Error reading public key file {}", filename))?;
                Some(creds)
            }
            CredentialToken::PublicKeyText(public_key) => {
                ensure!(
                    crypt_direction != CryptDirection::Decrypt,
                    "Public keys should not be passed in when decrypting"
                );
                let public_key = from_hex32(&public_key, skip_checksum)
                    .with_context(|| format!("Invalid public key {}", public_key))?;

                Some(vec![Credential::PublicKey(*public_key)])
            }
            CredentialToken::PrivateKeyFile(filename) => {
                ensure!(
                    crypt_direction != CryptDirection::Encrypt,
                    "Private keys should not be passed in when encrypting"
                );
                let creds = read_file_lines(&filename, &|line| {
                    Ok(Credential::PrivateKey(*from_hex64_private_key(
                        line,
                        skip_checksum,
                    )?))
                })
                .with_context(|| format!("Error reading private key file {}", filename))?;
                Some(creds)
            }
        };

        // Common logic to add creds to the sub_creds vector.
        if let Some(creds) = creds {
            ensure!(
                !creds.is_empty(),
                "No credentials provided in one of the files"
            );
            num_shares += next_key_shares * creds.len();
            sub_creds.extend(creds.into_iter().map(|c| (next_key_shares, c)));
            next_key_shares = 1;
        }
    }

    if next_key_shares != 1 {
        bail!("--key-shares argument needs to be followed by a key-providing argument");
    }
    if level == 0 && end_group {
        bail!("Unexpected extraneous end-group argument");
    }
    if level > 0 && !end_group {
        bail!("Credential group is not closed (did you forget an --end-group argument?)");
    }

    ensure!(num_shares > 0, "Credential group cannot be empty");
    let threshold = match threshold {
        None => 1,
        Some(KeyThresholdType::Threshold(min_keys)) => min_keys,
        Some(KeyThresholdType::AllKeys) => num_shares,
    };
    ensure!(threshold > 0, "Key threshold can't be zero");
    ensure!(
        threshold <= num_shares,
        "Key threshold {} can't be larger than the number of keys {}",
        threshold,
        num_shares
    );

    Ok(ComplexCredential {
        sub_creds,
        num_shares,
        threshold,
    })
}

fn try_parse_hex(input: &str, skip_checksum: bool) -> anyhow::Result<Vec<u8>> {
    Ok(if skip_checksum {
        try_parse_hex_string(input)?
    } else {
        try_parse_hex_string_checksummed(input)?
    })
}

fn from_hex32(line: &str, skip_checksum: bool) -> anyhow::Result<Box<[u8; 32]>> {
    let bytes = try_parse_hex(line, skip_checksum)?;

    Ok(Box::new(bytes.as_slice().try_into().map_err(|_| {
        anyhow::anyhow!("Invalid key length (we expect 32 bytes, or 64 hex characters)")
    })?))
}

fn from_hex64_private_key(line: &str, skip_checksum: bool) -> anyhow::Result<Box<[u8; 64]>> {
    let line = line.replace(char::is_whitespace, "");
    ensure!(
        line.len() == PRIVATE_KEY_LEN * 2,
        "Invalid private key length (we expect 64 bytes, or 128 hex characters)"
    );

    // Private key includes public key at the end. They are checksummed separately, so we have to
    // check these checksums separately as well.
    const PRIVATE_KEY_PART_LEN: usize = PRIVATE_KEY_LEN - PUBLIC_KEY_LEN;
    let (private_key_part, public_key_part) = line.split_at(PRIVATE_KEY_PART_LEN * 2);

    let private_key_part = try_parse_hex(private_key_part, skip_checksum)?;
    let public_key_part = try_parse_hex(public_key_part, skip_checksum)?;

    // Convert to Box<[u8; 64]> manually.
    let mut res = Box::new([0u8; 64]);
    res[..PRIVATE_KEY_PART_LEN].copy_from_slice(&private_key_part);
    res[PRIVATE_KEY_PART_LEN..].copy_from_slice(&public_key_part);
    Ok(res)
}

fn read_file_lines(
    filename: &str,
    line_to_cred_fn: &dyn Fn(&str) -> anyhow::Result<Credential>,
) -> anyhow::Result<Vec<Credential>> {
    let credentials = fs::read_to_string(filename)?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(line_to_cred_fn)
        .collect::<anyhow::Result<Vec<Credential>>>()?;

    ensure!(!credentials.is_empty(), "File does not contain any keys.");
    Ok(credentials)
}

fn read_password_interactively(
    crypt_direction: CryptDirection,
    ui: &dyn UI,
    password_name: Option<String>,
) -> anyhow::Result<Credential> {
    ensure!(
        ui.can_read(),
        "Can't read password from a non-TTY stdin. \
         Use '--password-file' if you'd like to provide a password non-interactively."
    );

    let suffix = if let Some(password_name) = password_name {
        format!(" ({})", password_name)
    } else {
        "".into()
    };
    loop {
        let message = format!("Enter password{}: ", suffix);
        let password = ui.read_password(&message)?;

        if password.is_empty() {
            ui.println_interactive("Password can not be empty, try again.")?;
            continue;
        }

        // When encrypting, we request the same password twice to ensure it's entered correctly.
        if crypt_direction == CryptDirection::Encrypt {
            let password_again = ui.read_password("Confirm password: ")?;
            if password_again != password {
                ui.println_interactive("Passwords don't match, try again.")?;
                continue;
            }
        }

        ui.println_interactive("")?;

        return Ok(Credential::Password(password));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::options::{define_credential_combinator_options, define_credential_options};
    use crate::ui::test_helpers::TestUI;
    use crate::util;
    use getopts::Options;
    use std::io::Write;

    fn define_opts() -> Options {
        let mut options = Options::new();
        define_credential_options(&mut options);
        define_credential_combinator_options(&mut options);
        options
    }

    #[test]
    fn test_empty_args() -> anyhow::Result<()> {
        let options = define_opts();
        let matches = options.parse(&[] as &[&str])?;

        // 1. Test encryption mode
        let ui = TestUI::new()
            .expect_prompt("Enter password", Ok("abc"))
            .expect_prompt("Confirm password", Ok("abc"));
        let cred = get_encrypt_credential(&matches, false, &ui)?;

        let expected_cred = ComplexCredential {
            sub_creds: vec![(1, Credential::Password("abc".into()))],
            num_shares: 1,
            threshold: 1,
        };
        assert_eq!(cred, expected_cred);
        ui.expect_all_prompts_asked();

        // 2. Test decryption mode
        let ui = TestUI::new().expect_prompt("Enter password", Ok("abc"));
        let creds = get_decrypt_credentials(&matches, false, &ui)?;

        assert_eq!(creds, vec![Credential::Password("abc".into())]);
        ui.expect_all_prompts_asked();

        Ok(())
    }

    #[test]
    fn test_complex_encryption_happy_path() -> anyhow::Result<()> {
        let options = define_opts();
        let mut args = vec![];
        let mut args_end = vec![];
        let mut ui = TestUI::new();
        let mut expected_cred = ComplexCredential {
            sub_creds: vec![],
            num_shares: 0,
            threshold: 1,
        };

        // 1. Pass all kinds of credentials
        // 1a. Regular password
        args.push("-p");
        ui = ui.expect_prompt("Enter password", Ok("abc"));
        ui = ui.expect_prompt("Confirm password", Ok("abc"));
        expected_cred
            .sub_creds
            .push((1, Credential::Password("abc".into())));
        expected_cred.num_shares += 1;

        // 1b. Named password with key-shares
        args.extend_from_slice(&["--key-shares", "3", "--password-named", "Master"]);
        ui = ui.expect_prompt("Enter password (Master)", Ok("abc1"));
        ui = ui.expect_prompt("Confirm password", Ok("abc1"));
        expected_cred
            .sub_creds
            .push((3, Credential::Password("abc1".into())));
        expected_cred.num_shares += 3;

        // 1c. Password file with multiple passwords
        let mut pwd_file = tempfile::NamedTempFile::new()?;
        let pwd_file_path = pwd_file.path().to_str().unwrap().to_string();
        write!(pwd_file, "pass1\npass2")?;
        pwd_file.flush()?;
        args.extend_from_slice(&["--password-file", &pwd_file_path]);
        expected_cred.sub_creds.extend_from_slice(&[
            (1, Credential::Password("pass1".into())),
            (1, Credential::Password("pass2".into())),
        ]);
        expected_cred.num_shares += 2;

        // 1d. Threshold + key-shares + group + 'all keys required' flag
        args.extend_from_slice(&["-t", "5", "--key-shares", "2", "-(", "-a"]);
        args_end.extend_from_slice(&["-)"]);
        expected_cred.threshold = 5;
        let mut expected_group_cred = ComplexCredential {
            sub_creds: vec![],
            num_shares: 0,
            threshold: 0,
        };

        // 1f. Symmetric key file
        let sym_key = b"781F2372532d6B9Df2ea939339b55e8E";
        let mut sym_key_file = tempfile::NamedTempFile::new()?;
        let sym_key_file_path = sym_key_file.path().to_str().unwrap().to_string();
        write!(sym_key_file, "{}", util::to_hex_string(sym_key))?;
        sym_key_file.flush()?;
        args.extend_from_slice(&["--symmetric-key", &sym_key_file_path]);
        expected_group_cred
            .sub_creds
            .push((1, Credential::SymmetricKey(*sym_key)));
        expected_group_cred.num_shares += 1;

        // 1f. Public key file and text
        let public_key1 = b"3196bcbeb4fE883c995c3279ac0d63c3";
        let public_key2 = b"9503ae1E81E0e20Fce2c3F28d5939837";
        let mut public_key_file = tempfile::NamedTempFile::new()?;
        let public_key_file_path = public_key_file.path().to_str().unwrap().to_string();
        write!(
            public_key_file,
            "{}",
            util::to_hex_string_checksummed(public_key1)
        )?;
        public_key_file.flush()?;
        let public_key2_str = util::to_hex_string_checksummed(public_key2);
        args.extend_from_slice(&[
            "--public-key",
            &public_key_file_path,
            "--public-key-text",
            &public_key2_str,
        ]);
        expected_group_cred.sub_creds.extend_from_slice(&[
            (1, Credential::PublicKey(*public_key1)),
            (1, Credential::PublicKey(*public_key2)),
        ]);
        expected_group_cred.num_shares += 2;

        // (finalize 1d)
        expected_group_cred.threshold = expected_group_cred.num_shares;
        expected_cred
            .sub_creds
            .push((2, Credential::Complex(expected_group_cred)));
        expected_cred.num_shares += 2;

        // 2. Check credentials are parsed correctly.
        args_end.reverse();
        args.append(&mut args_end);
        let matches = options.parse(args)?;
        let cred = get_encrypt_credential(&matches, false, &ui)?;
        assert_eq!(cred, expected_cred);
        ui.expect_all_prompts_asked();
        Ok(())
    }

    fn temp_file(contents: &str) -> anyhow::Result<(tempfile::NamedTempFile, String)> {
        let mut file = tempfile::NamedTempFile::new()?;
        write!(file, "{}", contents)?;
        file.flush()?;
        let path = file.path().to_str().unwrap().to_string();
        Ok((file, path))
    }

    fn err_text(err: &anyhow::Error) -> String {
        format!("{err:#}")
    }

    #[test]
    fn encryption_parsing_failures() -> anyhow::Result<()> {
        let options = define_opts();
        let ui = TestUI::new();
        let (_pwd_file, pwd_path) = temp_file("pw\n")?;

        let (_empty_file, empty_path) = temp_file("")?;
        let matches = options.parse(["--password-file", &empty_path])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(
            err_text(&err).contains("File does not contain any keys"),
            "{err:#}"
        );

        let (_bad_hex_file, bad_hex_path) = temp_file("zzzz\n")?;
        let matches = options.parse(["--symmetric-key", &bad_hex_path])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(err_text(&err).contains("Invalid character"), "{err:#}");

        let short_hex = util::to_hex_string([0u8; 16]);
        let (_short_file, short_path) = temp_file(&format!("{}\n", short_hex))?;
        let matches = options.parse(["--symmetric-key", &short_path])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(err_text(&err).contains("Invalid key length"), "{err:#}");

        let matches = options.parse(["-t", "0", "--password-file", &pwd_path])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(
            err_text(&err).contains("Key threshold can't be zero"),
            "{err:#}"
        );

        let matches = options.parse(["-t", "5", "--password-file", &pwd_path])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(
            err_text(&err).contains("can't be larger than the number of keys"),
            "{err:#}"
        );

        let matches = options.parse(["-(", "--password-file", &pwd_path])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(err_text(&err).contains("not closed"), "{err:#}");

        let matches = options.parse(["--password-file", &pwd_path, "-)"])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(err_text(&err).contains("extraneous end-group"), "{err:#}");

        let matches = options.parse(["-(", "-)"])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(err_text(&err).contains("cannot be empty"), "{err:#}");

        for args in [
            vec!["--password-file", &pwd_path, "--key-shares", "2"],
            vec!["--key-shares", "2", "-t", "1", "--password-file", &pwd_path],
        ] {
            let matches = options.parse(args)?;
            let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
            assert!(
                err_text(&err).contains("--key-shares argument needs to be followed"),
                "{err:#}"
            );
        }

        let matches = options.parse(["--private-key", "whatever"])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(
            err_text(&err).contains("Private keys should not be passed in when encrypting"),
            "{err:#}"
        );

        Ok(())
    }

    #[test]
    fn decryption_parsing_failures() -> anyhow::Result<()> {
        let options = define_opts();
        let ui = TestUI::new();
        let (_pwd_file, pwd_path) = temp_file("pw\n")?;

        let matches = options.parse(["--public-key", "whatever"])?;
        let err = get_decrypt_credentials(&matches, false, &ui).unwrap_err();
        assert!(
            err_text(&err).contains("Public keys should not be passed in when decrypting"),
            "{err:#}"
        );

        for args in [
            vec!["-t", "1", "--password-file", &pwd_path],
            vec!["-a", "--password-file", &pwd_path],
            vec!["--key-shares", "2", "--password-file", &pwd_path],
            vec!["-(", "--password-file", &pwd_path, "-)"],
        ] {
            let matches = options.parse(args)?;
            let err = get_decrypt_credentials(&matches, false, &ui).unwrap_err();
            assert!(
                err_text(&err).contains("Key combinators are not needed"),
                "{err:#}"
            );
        }

        Ok(())
    }

    struct NonTtyUI;

    impl UI for NonTtyUI {
        fn set_verbosity(&mut self, _verbosity: i32) {}
        fn set_progress_enabled(&mut self, _enabled: bool) {}
        fn program_name(&self) -> &str {
            "ryp"
        }
        fn will_print(&self, _verbosity: i32) -> bool {
            true
        }
        fn print(&self, _verbosity: i32, _message: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn print_error(&self, _err: &anyhow::Error) -> anyhow::Result<()> {
            Ok(())
        }
        fn println_interactive(&self, _message: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn println_progress(
            &self,
            _verbosity: i32,
            _message: &str,
            _finish: bool,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        fn can_read(&self) -> bool {
            false
        }
        fn read_prompt(&self, _prompt: &str) -> anyhow::Result<String> {
            unreachable!()
        }
        fn set_stdin_echo(&self, _enable: bool) {}
    }

    #[test]
    fn read_password_retries() -> anyhow::Result<()> {
        let ui = TestUI::new()
            .expect_prompt("Enter password", Ok("abc"))
            .expect_prompt("Confirm password", Ok("xyz"))
            .expect_prompt("Enter password", Ok("abc"))
            .expect_prompt("Confirm password", Ok("abc"));
        let cred = read_password_interactively(CryptDirection::Encrypt, &ui, None)?;
        assert_eq!(cred, Credential::Password("abc".into()));
        ui.expect_all_prompts_asked();

        let ui = TestUI::new()
            .expect_prompt("Enter password", Ok(""))
            .expect_prompt("Enter password", Ok("abc"))
            .expect_prompt("Confirm password", Ok("abc"));
        let cred = read_password_interactively(CryptDirection::Encrypt, &ui, None)?;
        assert_eq!(cred, Credential::Password("abc".into()));
        ui.expect_all_prompts_asked();

        let err =
            read_password_interactively(CryptDirection::Encrypt, &NonTtyUI, None).unwrap_err();
        assert!(
            err_text(&err).contains("Can't read password from a non-TTY stdin"),
            "{err:#}"
        );

        Ok(())
    }

    #[test]
    fn checksumming() -> anyhow::Result<()> {
        let options = define_opts();
        let ui = TestUI::new();
        let public_key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let bad_checksum_text = util::to_hex_string(public_key);
        assert_ne!(
            bad_checksum_text,
            util::to_hex_string_checksummed(public_key)
        );

        let matches = options.parse(["--public-key-text", &bad_checksum_text])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(
            err_text(&err).contains("Invalid public key checksum"),
            "{err:#}"
        );

        let cred = get_encrypt_credential(&matches, true, &ui)?;
        assert_eq!(cred.sub_creds, vec![(1, Credential::PublicKey(public_key))]);

        let (_key_file, key_path) = temp_file(&format!("{}\n", bad_checksum_text))?;
        let matches = options.parse(["--public-key", &key_path])?;
        let err = get_encrypt_credential(&matches, false, &ui).unwrap_err();
        assert!(
            err_text(&err).contains("Invalid public key checksum"),
            "{err:#}"
        );

        let cred = get_encrypt_credential(&matches, true, &ui)?;
        assert_eq!(cred.sub_creds, vec![(1, Credential::PublicKey(public_key))]);

        Ok(())
    }
}
