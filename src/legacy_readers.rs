//! What readers from before the payload kind existed make of a directory payload: they must return the
//! exact record bytes. `RYPT_ORIGINAL` is the rypt 0.8.0 program, `RYP_PREVIOUS` the ryp 0.10.0 program.

use std::io::Write;
use std::process::{Command, Stdio};

use crate::commands::{DecryptOptions, EncryptOptions};
use crate::credentials::{ComplexCredential, Credential};
use crate::header_crypto::{decrypt_header, encrypt_header};
use crate::header_io::{read_header, write_header};
use crate::proto::ryp::PayloadKind;
use crate::stream_pipeline::convert_stream;

pub(crate) const KEY: [u8; 32] = [7; 32];

pub(crate) fn vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/directory_vectors/{name}.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).unwrap();
    let digits: String = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
        .collect();
    crate::util::try_parse_hex_string(&digits).unwrap()
}

pub(crate) fn seal(kind: PayloadKind, fast: bool, payload: &[u8]) -> Vec<u8> {
    let opts = EncryptOptions {
        credential: ComplexCredential {
            num_shares: 1,
            threshold: 1,
            sub_creds: vec![(1, Credential::SymmetricKey(KEY))],
        },
        fast_aead_algorithm: fast,
    };
    let (header, codec, chunk_size) = encrypt_header(&opts, kind).unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut output = file.reopen().unwrap();
    write_header(&mut output, &header).unwrap();
    let input = Box::new(std::io::Cursor::new(payload.to_vec()));
    let output: crate::Writer = Box::new(output);
    convert_stream(codec, input, output, chunk_size, &mut |_| ()).unwrap();
    std::fs::read(file.path()).unwrap()
}

fn open_with(reader: &str, sealed: &[u8]) -> Vec<u8> {
    let program = std::env::var(reader).unwrap_or_else(|_| panic!("{reader} is not set"));
    let key = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(key.path(), crate::util::to_hex_string(KEY)).unwrap();
    let mut child = Command::new(program)
        .args(["-d", "-s", "-q", "--symmetric-key"])
        .arg(key.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let sealed = sealed.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&sealed));
    let output = child.wait_with_output().unwrap();
    feeder.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{reader}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// A record stream longer than two chunks, so the last chunk rules are covered too.
fn long_records() -> Vec<u8> {
    let body: Vec<u8> = (0..2_500_000u32).map(|i| (i % 251) as u8).collect();
    let mut records = b"RYPD\x01\x02\x01\x00a".to_vec();
    records.extend((body.len() as u64).to_le_bytes());
    records.extend(body);
    records.push(0);
    records
}

#[test]
#[ignore = "needs RYPT_ORIGINAL and RYP_PREVIOUS"]
fn older_readers_return_the_exact_directory_records() {
    let payloads = [
        vector("empty-root"),
        vector("one-empty-file"),
        vector("project-files"),
        long_records(),
    ];
    for payload in &payloads {
        for fast in [false, true] {
            for kind in [PayloadKind::DirectoryV1, PayloadKind::RawBytes] {
                let sealed = seal(kind, fast, payload);
                for reader in ["RYPT_ORIGINAL", "RYP_PREVIOUS"] {
                    let opened = open_with(reader, &sealed);
                    assert!(opened == *payload, "{reader}, {kind:?}, fast: {fast}");
                    println!(
                        "{reader} {kind:?} fast={fast}: {} exact bytes",
                        opened.len()
                    );
                }
            }
        }
    }
}

fn kind_after_opening(sealed: &[u8]) -> anyhow::Result<PayloadKind> {
    let (header, _) = read_header(&mut &sealed[..])?;
    let opts = DecryptOptions {
        credentials: vec![Credential::SymmetricKey(KEY)],
    };
    Ok(decrypt_header(&header, &opts)?.payload_kind)
}

#[test]
fn payload_kind_survives_the_header_and_raw_bytes_stay_implicit() {
    let raw = seal(PayloadKind::RawBytes, false, b"");
    let tree = seal(PayloadKind::DirectoryV1, false, &vector("empty-root"));
    assert_eq!(kind_after_opening(&raw).unwrap(), PayloadKind::RawBytes);
    assert_eq!(kind_after_opening(&tree).unwrap(), PayloadKind::DirectoryV1);
    let protected_len = |sealed: &[u8]| {
        use prost::Message;
        let (header, _) = read_header(&mut &sealed[..]).unwrap();
        crate::proto::ryp::RypFileHeader::decode(&*header)
            .unwrap()
            .protected_header
            .len()
    };
    // The protected header of 0.10.0: tag and value of three fields, and the authentication code.
    assert_eq!(protected_len(&raw), (1 + 8) + (1 + 1) + (2 + 32) + 16);
    assert_eq!(protected_len(&tree), protected_len(&raw) + 2);
}
