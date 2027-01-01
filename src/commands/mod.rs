use crate::commands::crypt::crypt_streams;
use crate::commands::gen_keys::generate_key_pair_files;
use crate::commands::help::{print_help, print_version};
use crate::credentials::{ComplexCredential, Credential};
use crate::io_streams::{InputStream, OutputStream};
use crate::ui::UI;
use std::path::PathBuf;

mod crypt;
mod gen_keys;
mod help;
pub(crate) mod plan;

#[derive(Debug)]
pub enum Command {
    CryptStreams(Vec<Job>, CryptOptions, CryptDirectionOpts),
    GenerateKeyPair(GenerateKeyPairOptions),
    Help(OutputStream),
    Version(OutputStream),
}

/// One input and what to do with it. An error in `destination` was found while planning. The job then
/// only reports it.
#[derive(Debug)]
pub struct Job {
    pub source: Source,
    pub destination: anyhow::Result<Destination>,
}

#[derive(Debug)]
pub enum Source {
    /// Bytes from a file or a stream. When decrypting, they can turn out to be a directory.
    Bytes(InputStream),
    /// Encryption of a directory. The path is not a link and has no trailing separator.
    Tree { path: PathBuf },
}

#[derive(Debug)]
pub enum Destination {
    /// The output of a stream.
    Stdout(OutputStream),
    /// Encryption to this file.
    Encrypted { path: PathBuf },
    /// Decryption to this file, or to this directory if the input contains one. `explicit` is set for
    /// `--output`: the name never changes then.
    Decrypted { path: PathBuf, explicit: bool },
    /// `--verify`.
    Nothing,
}

#[derive(Debug)]
pub struct EncryptOptions {
    pub credential: ComplexCredential,
    pub fast_aead_algorithm: bool,
}

#[derive(Debug)]
pub struct DecryptOptions {
    pub credentials: Vec<Credential>,
}

#[derive(Debug)]
pub enum CryptDirectionOpts {
    Encrypt(EncryptOptions),
    Decrypt(DecryptOptions),
    Verify(DecryptOptions),
}

#[derive(Debug)]
pub enum InputCleanupPolicy {
    KeepFiles,
    DeleteFiles,
    PromptUser,
}

#[derive(Debug)]
pub struct CryptOptions {
    // Whether we keep or delete input files after successful encryption/decryption.
    pub input_cleanup_policy: InputCleanupPolicy,

    // '-f' flag is given, so we should relax our checks.
    pub force: bool,

    // A person at a terminal sees the messages. Allows another name if a restored directory exists.
    pub interactive: bool,
}

#[derive(Debug)]
pub struct KeyPairOutputStreams {
    pub public_key_stream: Option<OutputStream>,
    pub private_key_stream: OutputStream,
}

#[derive(Debug)]
pub struct GenerateKeyPairOptions {
    pub streams: Vec<KeyPairOutputStreams>,
    pub force: bool,
}

pub fn run_command(command: Command, ui: &dyn UI) -> anyhow::Result<()> {
    match command {
        Command::CryptStreams(streams, opts, direction) => {
            crypt_streams(streams, &opts, &direction, ui)
        }
        Command::GenerateKeyPair(opts) => generate_key_pair_files(opts, ui),
        Command::Help(output) => print_help(output, ui.program_name()),
        Command::Version(output) => print_version(output),
    }
}
