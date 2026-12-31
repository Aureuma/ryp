# Tests

`cargo test` runs everything except the exchange with two old programs, which needs their binaries:

```sh
export RYPT_ORIGINAL=/path/to/rypt RYP_PREVIOUS=/path/to/ryp-0.10.0
cargo test --release --test differential_tests -- --ignored
cargo test --release --lib legacy_readers -- --ignored
```

| Variable | Program | Download |
|---|---|---|
| `RYPT_ORIGINAL` | rypt 0.8.0, the last release of the original author | [rypt v0.8.0](https://github.com/ashtuchkin/rypt/releases/tag/v0.8.0) |
| `RYP_PREVIOUS` | ryp 0.10.0, from before directory support | [ryp v0.10.0](https://github.com/Aureuma/ryp/releases/tag/v0.10.0) |

Unpack the archive for your system and set the variable to the full path of the program in it. rypt 0.8.0 has only
x86-64 builds, so a Mac with Apple silicon needs Rosetta for it. The `compatibility` job in
[`ci.yml`](../.github/workflows/ci.yml) does the same on Linux and has the checksums of both archives.

| File | What it checks |
|---|---|
| unit tests in `src` | published vectors for the ciphers, hash and key derivation, secret sharing, option parsing, password prompts, key checksums |
| unit tests in `src/tree` | directory records: the vectors, every split and every cut, random valid and broken trees, names, order and limits. The parallel parts: order, limits, errors and shutdown |
| `src/legacy_readers.rs` | rypt 0.8.0 and ryp 0.10.0 return the exact records of a directory |
| `basic_tests.rs` | round trips with every kind of credential, small and multi-chunk |
| `cli_tests.rs` | every command-line option |
| `compat_tests.rs` | files made by rypt 0.8.0 (`fixtures`) decrypt |
| `differential_tests.rs` | ryp and the old programs decrypt each other's files |
| `directory_tests.rs` | directories through the program: round trips, names, credentials, suffixes, `--output`, `--verify`, existing targets, several inputs |
| `directory_safety_tests.rs` | links, special files, unsafe names, changed sources, failed writes. Nothing outside the target is touched, and no partial directory appears. An ignored test fills a small disk image on macOS |
| `parallel_directory_tests.rs` | the same records and the same restored directory for every number of workers |
| `directory_vectors` | directory records in hexadecimal, written by hand. They never change |
| `force_tests.rs` | safety checks, and `--force` |
| `tamper_tests.rs` | wrong keys, changed bytes, cut, extended and reordered files, broken headers, and authenticated directories with broken records |
| `tty_verbosity_tests.rs` | what is printed on a terminal and in a pipe |

`cargo bench --bench directory -- --smoke` encrypts, verifies and restores small generated directories and
compares them. Without `--smoke` it measures large ones. [`benches/directory.rs`](../benches/directory.rs) lists
the options.

Links, access rights and rename rules differ between systems, so `ci` runs all tests on Linux, macOS and
Windows. Check these by hand before a release that changes directory support, with data made for the test:

- a file of more than 4 GiB in a directory
- a directory in iCloud Drive, with files that are local, files that are not downloaded, and no network
- an external disk, and a disk that is full

## Open notes of the original author

The original README, `TODO.md`, `NOTES.md` and source had open notes on tests and comparisons. All are
settled here:

| Note | Outcome |
|---|---|
| README: "TODO: build badges" | `ci` workflow and its badge |
| README: PGP "slow (TODO: numbers)" | `benches/tools.rs`, numbers in the README |
| README: "OpenSSL: too low-level; TODO", Keybase "TODO", archivers "TODO" | comparison in the README. `benches/tools.rs` also measures GnuPG, OpenSSL and age. 7-Zip is not measured because it is an archiver, and Keybase because it needs an account |
| `TODO.md`: "Unit Tests!" | unit tests in `src` |
| `TODO.md`: "Add benchmarking" | `benches`, run by the `benchmark` workflow |
| `TODO.md`: "Make BasicUI more testable" | tested through the terminal overrides in `util.rs` and `TestUI` |
| `TODO.md`: "Investigate why build-time deps like 'tar' are getting into release build" | the libsodium binding was replaced. Its build tools stay out of the binary |
| `TODO.md`: "Use MUSL for wider linux support" | release binaries for Linux are static musl builds |
| `NOTES.md`: "Test using more common methods - actually running the executable" | all files in this folder run the real `ryp` binary |
| `credentials.rs`: "Encryption parsing failure modes. Empty files; invalid formats", "Decryption parsing failure modes" | unit tests in `src/cli/credentials.rs` |
| `credentials.rs`: `test_read_password` "retries, empty password, non-tty input" | unit tests in `src/cli/credentials.rs`, and `cli_tests.rs` |
| `credentials.rs`: `test_checksumming` "invalid checksum, --skip-checksum-check" | unit tests in `src/cli/credentials.rs`. The flag is `--force` |

Folder encryption, another idea in `TODO.md`, is part of ryp since 0.11.0. The rest were features such as
signatures, a password strength warning, padding to hide the file size and locked memory. They are out of scope
because ryp keeps the behavior of the original. The old notes remain in the [original repository](https://github.com/ashtuchkin/rypt/tree/6cfe9ad1908f3563d2af954fd952c2f906cae8e8).
