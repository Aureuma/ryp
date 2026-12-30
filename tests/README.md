# Tests

`cargo test` runs everything except the exchange with the original program, which needs its binary:

```sh
RYPT_ORIGINAL=/path/to/rypt cargo test --release --test differential_tests -- --ignored
```

| File | What it checks |
|---|---|
| unit tests in `src` | published vectors for the ciphers, hash and key derivation, secret sharing, option parsing, password prompts, key checksums |
| `basic_tests.rs` | round trips with every kind of credential, small and multi-chunk |
| `benchmark_record_tests.rs` | the benchmark history, and the check for slowdowns before a release |
| `cli_tests.rs` | every command-line option |
| `compat_tests.rs` | files made by rypt 0.8.0 (`fixtures`) decrypt |
| `differential_tests.rs` | ryp and the rypt 0.8.0 binary decrypt each other's files |
| `force_tests.rs` | safety checks, and `--force` |
| `tamper_tests.rs` | wrong keys, changed bytes, cut, extended and reordered files, broken headers |
| `tty_verbosity_tests.rs` | what is printed on a terminal and in a pipe |

## Open notes of the original author

The original README, `TODO.md`, `NOTES.md` and source had open notes on tests and comparisons. All are
settled here:

| Note | Outcome |
|---|---|
| README: "TODO: build badges" | `ci` workflow and its badge |
| README: PGP "slow (TODO: numbers)" | `benches/throughput.rs`, latest numbers in the README |
| README: "OpenSSL: too low-level; TODO", Keybase "TODO", archivers "TODO" | comparison in the README. GnuPG, OpenSSL and age are also measured. 7-Zip is not measured because it is an archiver, and Keybase because it needs an account |
| `TODO.md`: "Unit Tests!" | unit tests in `src` |
| `TODO.md`: "Add benchmarking" | `benches`, run by the `benchmark` workflow, with a short run in `ci` |
| `TODO.md`: "Make BasicUI more testable" | tested through the terminal overrides in `util.rs` and `TestUI` |
| `TODO.md`: "Investigate why build-time deps like 'tar' are getting into release build" | the libsodium binding was replaced. Its build tools stay out of the binary |
| `TODO.md`: "Use MUSL for wider linux support" | release binaries for Linux are static musl builds |
| `NOTES.md`: "Test using more common methods - actually running the executable" | all files in this folder run the real `ryp` binary |
| `credentials.rs`: "Encryption parsing failure modes. Empty files; invalid formats", "Decryption parsing failure modes" | unit tests in `src/cli/credentials.rs` |
| `credentials.rs`: `test_read_password` "retries, empty password, non-tty input" | unit tests in `src/cli/credentials.rs`, and `cli_tests.rs` |
| `credentials.rs`: `test_checksumming` "invalid checksum, --skip-checksum-check" | unit tests in `src/cli/credentials.rs`. The flag is `--force` |

The other ideas in `TODO.md` were features, for example signatures, a password strength warning, padding
to hide the file size, locked memory and folder encryption. They are out of scope because ryp keeps the
behavior and the format of the original. The README lists the resulting limits under Security. The old
notes remain in the [original repository](https://github.com/ashtuchkin/rypt/tree/6cfe9ad1908f3563d2af954fd952c2f906cae8e8).
