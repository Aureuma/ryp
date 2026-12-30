use anyhow::ensure;
use getopts::Matches;
use std::path::PathBuf;

use crate::WriterFactory;
use crate::commands::KeyPairOutputStreams;
use crate::io_streams::OutputStream;

pub fn get_keypair_streams(
    matches: &Matches,
    open_stdout: WriterFactory,
) -> anyhow::Result<Vec<KeyPairOutputStreams>> {
    ensure!(
        !matches.free.is_empty(),
        "Please provide private key filename(s), or '-' to use stdout"
    );
    let mut open_stdout_opt = Some(open_stdout);
    let mut result = vec![];
    for path in &matches.free {
        let private_key_path = PathBuf::from(path);
        if private_key_path.to_str() == Some("-") {
            let open_stdout = open_stdout_opt.take().ok_or_else(|| {
                anyhow::anyhow!("Can't output two or more private keys to stdout.")
            })?;

            result.push(KeyPairOutputStreams {
                public_key_stream: None,
                private_key_stream: OutputStream::Stdout { open_stdout },
            });
        } else {
            let public_key_path = private_key_path.with_extension("pub");
            ensure!(
                private_key_path != public_key_path,
                "Private key file '{}' and public key file '{}' are the same file",
                private_key_path.to_string_lossy(),
                public_key_path.to_string_lossy()
            );
            result.push(KeyPairOutputStreams {
                private_key_stream: OutputStream::File {
                    path: private_key_path,
                    private: true,
                },
                public_key_stream: Some(OutputStream::File {
                    path: public_key_path,
                    private: false,
                }),
            });
        }
    }
    Ok(result)
}
