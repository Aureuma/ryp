# Changelog

## [v0.12.0] - Unreleased

### Changed

- The Homebrew formula now updates itself. If nobody starts the update after a release, it can take some hours.

### Fixed

- ryp now also warns if it cannot tell whether a file has a resource fork or alternate data streams, which an
  encrypted folder does not keep. It said nothing before.

## [v0.11.0] - 2027-01-01

ryp encrypts folders without another archiver. Restoring a folder needs ryp 0.11.0 or later. Files and
streams still decrypt in both directions with rypt 0.8.0 and older versions of ryp.

### Added

- Added folders as input. `ryp Photos` makes `Photos.ryp`, and `ryp -d Photos.ryp` restores `Photos`.
  Hidden files and empty folders are included. The original folder and its encrypted file are always kept.
- Added `--verify`, which checks encrypted files and folders completely and writes nothing.
- Added `-o` (`--output`), which sets the path of the result for one input.
- Added a [recovery guide](https://github.com/Aureuma/ryp/blob/main/docs/directory-recovery.md) for people
  who have only an older version. rypt 0.8.0 and older versions of ryp decrypt an encrypted folder to a
  file of records, not to a folder.

### Changed

- An output file now appears under its name only when it is complete, except on disks such as exFAT that
  have no safe rename. With `-f`, a failed run leaves the existing file as it was.
- With `-f`, the existing file is replaced and not overwritten in place. Its access rights and extended
  attributes stay. Its other hard links keep the old content. Its folder must be writable, its own rights
  must allow to read and delete it, and the disk needs space for both.
- With `-f`, an existing output that is a device, a named pipe or a link to nothing is refused.
- Every output is written to the disk before it appears. This takes some milliseconds for each file on many
  disks, so a batch of many small files takes longer.
- Ctrl-C removes unfinished output before the program ends.
- `--discard-inputs` with several files does nothing if one of them is missing, if an output exists, or if one
  cannot be decrypted. For decryption this check derives every key a second time.
- `--discard-inputs` with `-f` keeps a named pipe.
- If several inputs have the same output name, all of them are refused. Before, the first one was encrypted.
- A file name that ends with a dot keeps the dot: `notes.` becomes `notes..ryp`. A suffix set with `-S` can
  contain a dot.

### Fixed

- `--discard-inputs` and the question at the end no longer delete an original that another program replaced
  or changed after ryp started to read it, or whose new output another program replaced. All earlier versions
  delete it. ryp still cannot notice a program that writes through a memory map.

### Limits

- Only names and contents of a folder are kept. Dates, permissions, owners, tags, extended attributes and
  resource forks are not.
- A folder with a symbolic link, a junction, a device or a name that is not portable is refused.
- Folders cannot be used with `-s` or `-D`.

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
