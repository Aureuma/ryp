use crate::cli::options::{
    define_common_options, define_credential_combinator_options, define_credential_options,
    define_crypt_options, define_mode_options,
};
use crate::crypto::LibSodiumCryptoSystem;
use crate::io_streams::OutputStream;
use crate::{PKG_NAME, PKG_VERSION};

use getopts::Options;

fn opt_usage(define_options: impl Fn(&mut Options)) -> String {
    let mut opts = Options::new();
    define_options(&mut opts);
    opts.usage_with_format(|opts| opts.collect::<Vec<_>>().join("\n"))
}

pub fn print_help(output: OutputStream, program_name: &str) -> anyhow::Result<()> {
    let mut stdout = output.open(false)?;
    writeln!(
        stdout,
        "\
Usage: {program_name} [OPTION].. [PATH]..
Encrypt/decrypt files and folders using passwords and/or public keys.

Examples for a file and for a folder:
  {program_name} notes.txt                  write notes.txt.ryp
  {program_name} Photos                     write Photos.ryp with everything in the folder
  {program_name} -d notes.txt.ryp           restore the file notes.txt
  {program_name} -d Photos.ryp              restore the folder Photos
  {program_name} --verify notes.txt.ryp     check an encrypted file
  {program_name} --verify Photos.ryp        check an encrypted folder
  {program_name} -o Private.ryp Photos      choose the name of the encrypted file
  {program_name} -d -o Vacation Photos.ryp  choose the name of the restored folder

Commands (use one):
{command_opts}

Common flags:
{common_opts}

Encryption/decryption options:
{crypt_opts}

Credentials:
{credential_opts}

Credential combinators (encryption only, advanced):
{credential_combinator_opts}

Existing names:
  ryp stops with an error if the output exists. Use -f to replace a file, or -o to choose another
  name. Folders are never replaced or merged. If you restore Photos in a terminal and that name is
  taken, ryp uses 'Photos (restored)'. In scripts, with -q and with -o it stops with an error.

Folders:
  Each folder becomes one encrypted file beside it. ryp never deletes a folder or its encrypted
  file. It keeps names and contents only, and no times, access rights, links or extended
  attributes. A folder with links in it is rejected.

With no PATH, or when PATH is '-', read standard input. Use '-s' to write to standard output.

Home page and documentation: <https://github.com/Aureuma/ryp>",
        program_name = program_name,
        command_opts = opt_usage(define_mode_options),
        common_opts = opt_usage(define_common_options),
        crypt_opts = opt_usage(define_crypt_options),
        credential_opts = opt_usage(define_credential_options),
        credential_combinator_opts = opt_usage(define_credential_combinator_options)
    )?;
    Ok(())
}

pub fn print_version(output: OutputStream) -> anyhow::Result<()> {
    let mut stdout = output.open(false)?;
    writeln!(stdout, "{} {}", PKG_NAME, PKG_VERSION)?;
    writeln!(stdout, "libsodium {}", LibSodiumCryptoSystem::version())?;
    Ok(())
}
