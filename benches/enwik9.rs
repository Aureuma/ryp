//! The benchmark input: enwik9, the first 10^9 bytes of an English Wikipedia dump of March 3, 2006,
//! from the Large Text Compression Benchmark by Matt Mahoney.
//!
//! <https://mattmahoney.net/dc/textdata.html> publishes the size, the MD5
//! e206c3450ac99950df65bf70ef61a12d and the SHA-1 2996e86fb978f93cca8f566cc56998923e7fe581. The
//! SHA-256 below was computed from a file that matched all three.

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

pub const URL: &str = "https://mattmahoney.net/dc/enwik9.zip";
pub const SIZE: usize = 1_000_000_000;
pub const SHA256: &str = "159b85351e5f76e60cbe32e04c677847a9ecba3adc79addab6f4c6c7aa3744bc";
/// Relative to the repository.
pub const PATH: &str = "target/benchmark/enwik9";
pub const FETCH: &str = "cargo bench -p ryp-bench -- fetch";

fn sha256(mut input: impl Read, mut copy: impl Write) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let len = input.read(&mut buffer)?;
        if len == 0 {
            break;
        }
        hash.update(&buffer[..len]);
        copy.write_all(&buffer[..len])?;
    }
    Ok(hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

pub fn file_sha256(path: &Path) -> String {
    sha256(File::open(path).unwrap(), io::sink()).unwrap()
}

/// Stores the body of the response. The caller checks it.
pub fn download(url: &str, path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    println!("Downloading {url}");
    let part = path.with_added_extension("part");
    let mut response = ureq::get(url).call().unwrap();
    let mut file = File::create(&part).unwrap();
    io::copy(&mut response.body_mut().as_reader(), &mut file).unwrap();
    fs::rename(&part, path).unwrap();
}

/// Downloads and unpacks the file unless a good copy exists. Nothing unverified gets the final name.
pub fn fetch() {
    let path = Path::new(PATH);
    if path.exists() && file_sha256(path) == SHA256 {
        println!("{PATH} is complete.");
        return;
    }
    let archive = path.with_extension("zip");
    download(URL, &archive);

    let part = path.with_extension("part");
    let mut archive_reader = zip::ZipArchive::new(File::open(&archive).unwrap()).unwrap();
    let entry = archive_reader.by_name("enwik9").unwrap();
    let found = sha256(entry, File::create(&part).unwrap()).unwrap();
    assert_eq!(
        found, SHA256,
        "the SHA-256 of the downloaded enwik9 is wrong"
    );
    fs::rename(&part, path).unwrap();
    fs::remove_file(&archive).unwrap();
    println!("{PATH}: {SIZE} bytes, SHA-256 {SHA256}");
}

/// The whole file. There is no substitute if it is missing or damaged.
pub fn load() -> Vec<u8> {
    let data = fs::read(PATH).unwrap_or_else(|error| panic!("{PATH}: {error}. Run `{FETCH}`"));
    let found = sha256(data.as_slice(), io::sink()).unwrap();
    assert!(found == SHA256, "{PATH} is damaged. Run `{FETCH}`");
    data
}
