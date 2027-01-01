//! Files that decrypt without an error, but whose directory records are wrong. Anyone who has a public key
//! can make them. They go through the real jobs, which must create nothing.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, UNIX_EPOCH};

use prost::Message;

use crate::commands::{
    Command, CryptDirectionOpts, CryptOptions, DecryptOptions, Destination, InputCleanupPolicy,
    Job, Source, run_command,
};
use crate::credentials::Credential;
use crate::crypto::{AEADKey, instantiate_crypto_system};
use crate::errors::CompositeError;
use crate::header_io::{read_header, write_header};
use crate::io_streams::{InputStream, OutputStream};
use crate::legacy_readers::{KEY, seal, vector};
use crate::proto::ryp::encrypted_key_parts::KeyData;
use crate::proto::ryp::{PayloadKind, ProtectedHeader, RypFileHeader};
use crate::stream_crypto::CryptoSystemAEADCodec;
use crate::stream_pipeline::{Chunk, StreamConverter};
use crate::tree::records;
use crate::ui::test_helpers::TestUI;
use crate::util::serialize_proto;

const DIRECTORY: i32 = PayloadKind::DirectoryV1 as i32;

/// An encrypted file in parts, so that a test can leave out or move whole chunks.
struct Sealed {
    header: Vec<u8>,
    chunks: Vec<Vec<u8>>,
}

impl Sealed {
    /// ryp only writes chunks of about 1 MiB and kinds that it knows. This opens a header made by ryp,
    /// changes both, and closes it again with the same keys.
    fn new(kind: i32, chunk_size: usize, payload: &[u8]) -> Sealed {
        // An unoptimized build takes milliseconds to fill the buffers of the pipeline.
        static TEMPLATE: LazyLock<Vec<u8>> =
            LazyLock::new(|| seal(PayloadKind::DirectoryV1, false, b""));
        let (header, _) = read_header(&mut &TEMPLATE[..]).unwrap();
        let mut header = RypFileHeader::decode(&*header).unwrap();
        let system = instantiate_crypto_system(Default::default()).unwrap();

        let secret = system.hmac(
            &[&header.ephemeral_pk[..], &KEY].concat(),
            b"rypt symmetric secret\0\0\0\0\0\0\0\0\0\0\0",
        );
        let part = &header.payload_key.as_ref().unwrap().key_parts[0];
        let Some(KeyData::EncryptedKeyData(key)) = &part.key_data else {
            panic!("the only credential is a key");
        };
        let key = system
            .aead_decrypt_easy(key, &secret, b"ryptrecp\0\0\0\0")
            .unwrap();
        let key: AEADKey = key.try_into().unwrap();

        let nonce = b"rypt enc hdr";
        let protected = system
            .aead_decrypt_easy(&header.protected_header, &key, nonce)
            .unwrap();
        let mut protected = ProtectedHeader::decode(&*protected).unwrap();
        protected.payload_kind = kind;
        protected.plaintext_chunk_size = chunk_size as u64;
        let protected = serialize_proto(&protected).unwrap();
        header.protected_header = system.aead_encrypt_easy(&protected, &key, nonce);

        let header = serialize_proto(&header).unwrap();
        let hash = system.hash(&header);
        let mut codec = CryptoSystemAEADCodec::new(system, &key, &hash, true);
        let mut parts: Vec<&[u8]> = payload.chunks(chunk_size).collect();
        if parts.is_empty() {
            parts.push(b"");
        }
        let count = parts.len();
        let chunks = parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                let chunk = Chunk {
                    buffer: part.to_vec(),
                    is_last_chunk: index + 1 == count,
                    chunk_idx: index as u64,
                };
                codec.convert_chunk(chunk).unwrap().buffer
            })
            .collect();
        let mut start = vec![];
        write_header(&mut start, &header).unwrap();
        Sealed {
            header: start,
            chunks,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        [&self.header[..], &self.chunks.concat()].concat()
    }
}

/// Paths relative to a root with `/` between the names. A directory has no content.
type Tree = BTreeMap<String, Option<Vec<u8>>>;

fn snapshot(root: &Path) -> Tree {
    fn visit(dir: &Path, prefix: &str, tree: &mut Tree) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = format!("{prefix}{}", entry.file_name().to_str().unwrap());
            if entry.file_type().unwrap().is_dir() {
                visit(&entry.path(), &format!("{path}/"), tree);
                tree.insert(path, None);
            } else {
                tree.insert(path, Some(fs::read(entry.path()).unwrap()));
            }
        }
    }
    let mut tree = Tree::new();
    visit(root, "", &mut tree);
    tree
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Restore,
    Verify,
    /// To standard output, which must not even be opened.
    Stream,
}

/// The archive, the target and a file that nothing may touch are in different directories.
struct Place(tempfile::TempDir);

impl Place {
    fn new() -> Place {
        let temp = tempfile::tempdir().unwrap();
        for dir in ["in", "out", "outside"] {
            fs::create_dir(temp.path().join(dir)).unwrap();
        }
        fs::write(temp.path().join("outside/sentinel"), "untouched").unwrap();
        Place(temp)
    }

    fn out(&self) -> PathBuf {
        self.0.path().join("out")
    }

    fn target(&self) -> PathBuf {
        self.out().join("tree")
    }

    fn run(&self, sealed: &[u8], mode: Mode) -> Result<(), String> {
        let archive = self.0.path().join("in/tree.ryp");
        fs::write(&archive, sealed).unwrap();
        let credentials = DecryptOptions {
            credentials: vec![Credential::SymmetricKey(KEY)],
        };
        let (destination, direction) = match mode {
            Mode::Restore => (
                Destination::Decrypted {
                    path: self.target(),
                    explicit: true,
                },
                CryptDirectionOpts::Decrypt(credentials),
            ),
            Mode::Verify => (
                Destination::Nothing,
                CryptDirectionOpts::Verify(credentials),
            ),
            Mode::Stream => (
                Destination::Stdout(OutputStream::Stdout {
                    open_stdout: Box::new(|| panic!("the output was opened")),
                }),
                CryptDirectionOpts::Decrypt(credentials),
            ),
        };
        let job = Job {
            source: Source::Bytes(InputStream::File { path: archive }),
            destination: Ok(destination),
        };
        let options = CryptOptions {
            input_cleanup_policy: InputCleanupPolicy::KeepFiles,
            force: false,
            interactive: false,
        };
        let command = Command::CryptStreams(vec![job], options, direction);
        run_command(command, &TestUI::new()).map_err(|error| {
            let error: CompositeError = error.downcast().unwrap();
            assert_eq!(error.errors.len(), 1);
            format!("{:#}", error.errors[0])
        })
    }

    /// Runs a job that must fail and leave everything as it was. Returns the error.
    fn refuse(&self, sealed: &[u8], mode: Mode, case: &str) -> String {
        fs::write(self.0.path().join("in/tree.ryp"), sealed).unwrap();
        let before = snapshot(self.0.path());
        let error = self
            .run(sealed, mode)
            .expect_err(&format!("{case}: {mode:?} accepted it"));
        assert_eq!(snapshot(self.0.path()), before, "{case}: {mode:?}");
        error
    }

    /// A malformed tree fails in both ways, because of its records and not of its encryption.
    fn refuse_tree(&self, payload: &[u8], case: &str) {
        for mode in [Mode::Restore, Mode::Verify] {
            let sealed = Sealed::new(DIRECTORY, 64, payload).bytes();
            let error = self.refuse(&sealed, mode, case);
            assert!(!error.contains("corrupt"), "{case}: {mode:?}: {error}");
        }
    }

    /// Calls `run` and checks that not even a stage was in the target directory for a moment. The time
    /// of the directory would show that.
    fn without_stage<T>(&self, run: impl FnOnce() -> T) -> T {
        if cfg!(unix) {
            // An old time is safe from clocks with coarse steps.
            let old = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
            let dir = fs::File::open(self.out()).unwrap();
            dir.set_modified(old).unwrap();
        }
        let time = || fs::metadata(self.out()).unwrap().modified().unwrap();
        let before = time();
        let result = run();
        assert_eq!(time(), before, "something was created");
        result
    }
}

fn files(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut payload = vec![];
    records::prefix(&mut payload);
    for (name, content) in entries {
        records::file_header(&mut payload, name, content.len() as u64);
        payload.extend_from_slice(content);
    }
    payload
}

fn vector_names() -> (Vec<String>, Vec<String>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/directory_vectors");
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".hex").map(String::from)
        })
        .collect();
    names.sort();
    names.into_iter().partition(|name| name.starts_with("bad-"))
}

#[test]
fn bad_vectors_create_nothing() {
    let (bad, _) = vector_names();
    assert!(bad.len() >= 37, "vectors are missing: {bad:?}");
    let place = Place::new();
    for name in &bad {
        place.refuse_tree(&vector(name), name);
    }
}

/// What each valid vector contains, written by hand from the comments in the vectors. A name that ends
/// with `/` is a directory.
fn expected(name: &str) -> Vec<(&'static str, &'static [u8])> {
    match name {
        "empty-folders" => vec![("a/", b""), ("b/", b""), ("b/c/", b""), ("b/d/", b"")],
        "empty-root" => vec![],
        "file-bodies" => vec![("a", b"\0\x03\0"), ("b", b"RYPD\x01\0"), ("c", b"\n")],
        "nested-folders" => vec![
            ("a/", b""),
            ("a/b/", b""),
            ("a/b/c/", b""),
            ("a/b/c/deep.txt", b"hi\n"),
            ("a/b/z", b"1"),
            ("a/z", b"2"),
            ("z", b"3"),
        ],
        "one-empty-file" => vec![("a", b"")],
        "order-across-kinds" => vec![
            ("B/", b""),
            ("a/", b""),
            ("a b", b""),
            ("a-b/", b""),
            ("a.txt", b""),
            ("ab/", b""),
            ("b", b""),
        ],
        "project-files" => vec![
            (".note", b"abc"),
            ("Empty/", b""),
            ("People/", b""),
            ("People/A", b""),
        ],
        "unicode-names" => vec![
            ("cafe\u{301}", b""),
            ("caf\u{e9}", b""),
            ("日本語/", b""),
            ("日本語/\u{ff5e}.txt", b""),
            ("日本語/\u{1f600}", b""),
        ],
        "unusual-names" => vec![
            (" a", b""),
            ("...a", b""),
            (".con", b""),
            ("COM10", b""),
            ("CON-1", b""),
            ("NULL", b""),
            ("a.nul", b""),
            ("com", b""),
        ],
        _ => panic!("the content of the vector '{name}' is missing here"),
    }
}

/// Creates the entries with the standard library, to find out what this filesystem can hold.
fn create(root: &Path, entries: &[(&str, &[u8])]) -> io::Result<()> {
    for (name, content) in entries {
        match name.strip_suffix('/') {
            Some(dir) => fs::create_dir(root.join(dir))?,
            None => {
                io::Write::write_all(&mut fs::File::create_new(root.join(name))?, content)?;
            }
        }
    }
    Ok(())
}

#[test]
fn valid_vectors_are_restored_exactly() {
    for name in vector_names().1 {
        let entries = expected(&name);
        let tree: Tree = entries
            .iter()
            .map(|(path, content)| match path.strip_suffix('/') {
                Some(dir) => (dir.into(), None),
                None => (path.to_string(), Some(content.to_vec())),
            })
            .collect();
        let probe = tempfile::tempdir().unwrap();
        let has_aliases = match create(probe.path(), &entries) {
            Ok(()) => false,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => true,
            // A folder and a file with the same name.
            Err(error) if cfg!(windows) && error.kind() == io::ErrorKind::PermissionDenied => true,
            Err(error) => panic!("{name}: {error}"),
        };
        for chunk_size in [8, 16, 1 << 20] {
            let place = Place::new();
            let sealed = Sealed::new(DIRECTORY, chunk_size, &vector(&name)).bytes();
            place.without_stage(|| place.run(&sealed, Mode::Verify).unwrap());
            if has_aliases {
                let error = place.refuse(&sealed, Mode::Restore, &name);
                assert!(error.contains("same name as another entry"), "{error}");
                assert!(error.contains("Restore to a filesystem"), "{error}");
                continue;
            }
            place.run(&sealed, Mode::Restore).unwrap();
            assert_eq!(snapshot(&place.target()), tree, "{name}, {chunk_size}");
            fs::remove_dir_all(place.target()).unwrap();
            assert_eq!(snapshot(&place.out()), Tree::new(), "{name}");
        }
    }
}

#[test]
fn no_name_leads_out_of_the_target() {
    let place = Place::new();
    let absolute = place.0.path().join("escaped");
    for name in [
        ".",
        "..",
        "../escaped",
        "../../escaped",
        "a/../../escaped",
        "./escaped",
        "../outside/sentinel",
        absolute.to_str().unwrap(),
        "/",
        "//escaped",
        "..\\escaped",
        "..\\..\\outside\\sentinel",
        "\\escaped",
        "\\\\?\\C:\\escaped",
        "\\\\localhost\\C$\\escaped",
        "C:",
        "C:escaped",
        "C:\\escaped",
        "escaped:stream",
        "escaped::$DATA",
        "..\0",
        ".. ",
        "...",
        "CON",
        "nul.txt",
    ] {
        for depth in [0, 1, 3] {
            let mut start = files(&[]);
            for _ in 0..depth {
                records::enter(&mut start, "d");
            }
            let mut file = start.clone();
            records::file_header(&mut file, name, 4);
            file.extend(b"evil");
            let mut folder = start;
            records::enter(&mut folder, name);
            // What follows would land outside if the name was accepted.
            records::file_header(&mut folder, "escaped", 4);
            folder.extend(b"evil");
            records::leave(&mut folder);
            for mut payload in [file, folder] {
                for _ in 0..depth {
                    records::leave(&mut payload);
                }
                records::end(&mut payload);
                place.refuse_tree(&payload, &format!("{name:?} at depth {depth}"));
            }
        }
    }
}

#[test]
fn an_unknown_kind_is_refused_before_anything_is_created() {
    let place = Place::new();
    for kind in [2, 3, 127, 128, i32::MAX, -1, i32::MIN] {
        for payload in [vector("project-files"), b"just text".to_vec()] {
            let sealed = Sealed::new(kind, 64, &payload).bytes();
            for mode in [Mode::Restore, Mode::Verify, Mode::Stream] {
                let error = place.without_stage(|| place.refuse(&sealed, mode, "unknown kind"));
                assert!(error.contains("Unknown payload type"), "{kind}: {error}");
            }
        }
    }
}

#[test]
fn a_tree_never_goes_to_a_stream() {
    let place = Place::new();
    let sealed = Sealed::new(DIRECTORY, 64, &vector("project-files")).bytes();
    let error = place.without_stage(|| place.refuse(&sealed, Mode::Stream, "stream"));
    assert!(error.contains("contains a folder"), "{error}");
}

#[test]
fn a_tree_cut_at_any_chunk_is_refused() {
    let payload = vector("nested-folders");
    let whole = Sealed::new(DIRECTORY, 8, &payload);
    assert!(whole.chunks.len() > 8);
    let place = Place::new();
    for kept in 0..whole.chunks.len() {
        let case = format!("{kept} chunks");
        // Someone with the key made a file that ends early.
        place.refuse_tree(&payload[..kept * 8], &case);
        // Someone without the key cut the file.
        let cut = Sealed {
            header: whole.header.clone(),
            chunks: whole.chunks[..kept].to_vec(),
        };
        for mode in [Mode::Restore, Mode::Verify] {
            let error = place.refuse(&cut.bytes(), mode, &case);
            assert!(error.contains("corrupt"), "{case}: {error}");
        }
    }
}

#[test]
fn moved_missing_and_repeated_chunks_are_refused() {
    let payload = vector("nested-folders");
    let place = Place::new();
    let change = |case: &str, change: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let mut sealed = Sealed::new(DIRECTORY, 8, &payload);
        change(&mut sealed.chunks);
        for mode in [Mode::Restore, Mode::Verify] {
            let error = place.refuse(&sealed.bytes(), mode, case);
            assert!(error.contains("corrupt"), "{case}: {error}");
        }
    };
    change("the first two swapped", &|chunks| chunks.swap(0, 1));
    change("first and last full swapped", &|chunks| {
        let last = chunks.len() - 2;
        chunks.swap(0, last);
    });
    change("one missing", &|chunks| drop(chunks.remove(3)));
    change("one twice", &|chunks| {
        chunks.insert(3, chunks[3].clone());
    });
    change("the last twice", &|chunks| {
        chunks.push(chunks.last().unwrap().clone());
    });
}

#[test]
fn data_after_the_end_is_refused() {
    let place = Place::new();
    // The end record is the last byte of the third chunk of 8 bytes.
    let mut payload = files(&[("1234567", b"")]);
    records::end(&mut payload);
    assert_eq!(payload.len(), 24);
    for extra in [
        &b"\0"[..],
        b"x",
        b"\x03",
        b"12345678",
        b"123456789",
        &payload.clone(),
        &[0; 1000],
    ] {
        let more = [&payload[..], extra].concat();
        for chunk_size in [8, 16, 1 << 20] {
            let sealed = Sealed::new(DIRECTORY, chunk_size, &more).bytes();
            for mode in [Mode::Restore, Mode::Verify] {
                let case = format!("{} more bytes", extra.len());
                let error = place.refuse(&sealed, mode, &case);
                assert!(error.contains("after the end record"), "{case}: {error}");
            }
        }
    }
}

/// The workers have written many files when the parser finds the error.
#[test]
fn a_late_error_removes_all_files() {
    let names: Vec<String> = (0..300).map(|i| format!("{i:03}")).collect();
    let mut entries: Vec<(&str, &[u8])> =
        names.iter().map(|name| (&**name, &[7; 999][..])).collect();
    let place = Place::new();
    let missing_end = files(&entries);
    entries.push(("000", b"again"));
    let mut wrong_order = files(&entries);
    records::end(&mut wrong_order);
    for (payload, message) in [
        (missing_end, "without an end record"),
        (wrong_order, "out of order"),
    ] {
        let sealed = Sealed::new(DIRECTORY, 4096, &payload).bytes();
        for mode in [Mode::Restore, Mode::Verify] {
            let error = place.refuse(&sealed, mode, message);
            assert!(error.contains(message), "{error}");
        }
    }
}
