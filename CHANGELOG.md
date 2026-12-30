# Changelog

## [v0.10.1] - 2026-12-30

The program, its options and the file format are the same as in v0.10.0.

### Added

- Added a benchmark on the standard file enwik9. GitHub Actions runs it for every change, keeps every
  result in `benchmarks/HISTORY.md`, and stops a release that is much slower than v0.10.0.

### Changed

- Changed the benchmark table in the README. The numbers of ryp are measured on one named Mac, and those of
  other tools are the figures that their projects published, with sources.
- Each release now updates the Homebrew formula by itself.

### Removed

- Removed the sections on security and on files from rypt from the README.

## [v0.10.0] - 2026-12-30

The commands, options and file format are the same as in v0.9.0.

### Changed

- Changed the display name to ryp, in lowercase, in the documentation, the help text and the package.
- Moved the project to [Aureuma/ryp](https://github.com/Aureuma/ryp).
- Moved the Homebrew tap to [Aureuma/homebrew-ryp](https://github.com/Aureuma/homebrew-ryp). Install
  with `brew install aureuma/ryp/ryp`.
- Rewrote the credits to the original author, and added Aureuma to the copyright lines of the license.

### Fixed

- Corrected the required Rust version and the security contact in the README.

## [v0.9.0] - 2026-12-30

First release as ryp. It continues [rypt](https://github.com/ashtuchkin/rypt) 0.8.0 by
Alexander Shtuchkin with the same options and the same file format.

### Added

- Added `--fast` (AES-256-GCM) on ARM processors, for example Apple silicon.
- Added release binaries for macOS and Linux on ARM and x86-64, and for Windows on x86-64.
- Added a Homebrew formula.

### Changed

- Renamed the command, package and library from `rypt` to `ryp`. New files end in `.ryp`. Files that
  end in `.rypt` still decrypt without extra options.
- Updated libsodium from 1.0.18 to 1.0.23, replaced the libraries that were no longer maintained, and
  removed the need for `protoc` when building from source.
- Made a `--key-shares` option without a key after it an error. It was ignored before.

### Fixed

- Fixed crashes on encrypted files that were cut inside the last few bytes, and on damaged headers.
  Both now end with a normal error.
- Fixed the build on Linux for ARM.
- Fixed a crash in the progress display when an empty file was encrypted with many passwords.

### Security

- Made private key files readable only by their owner on macOS and Linux. They followed the default
  permissions before, which often let other users of the computer read them. For existing key files, run
  `chmod 600`.
- Refused `-g` with a name that ends in `.pub`, and an empty `--suffix`. With `--force` they could
  overwrite the public key or the original file.
