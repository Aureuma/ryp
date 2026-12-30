# ryp

[![ci](https://github.com/Aureuma/ryp/actions/workflows/ci.yml/badge.svg)](https://github.com/Aureuma/ryp/actions/workflows/ci.yml)

**ryp** is a command-line tool that encrypts files and streams with passwords,
key pairs, or combinations of them such as any two of three passwords.

- Works offline, as a single binary, on macOS, Linux and Windows.
- Uses [libsodium](https://doc.libsodium.org/) for all cryptography: ChaCha20-Poly1305 or
  AES-256-GCM for the data, Argon2id for passwords, X25519 for key pairs.
- Authenticates everything. A changed, reordered or cut file fails to decrypt.
- Reads and writes the file format of rypt 0.8.0, the tool it is based on.

ryp has had no independent security audit. Read [Security](#security) before you rely on it.

## Installation

With [Homebrew](https://brew.sh), on macOS or Linux:

```sh
brew install aureuma/ryp/ryp
```

Other ways:

- **Binary**: download the archive for your system from the
  [releases](https://github.com/Aureuma/ryp/releases), check it against `checksums.txt`, and put
  `ryp` in your `PATH`.
- **Cargo**, with [Rust](https://rustup.rs) 1.101.0 or later and a C compiler:

  ```sh
  cargo install --locked --git https://github.com/Aureuma/ryp
  ```

- **Source**:

  ```sh
  git clone https://github.com/Aureuma/ryp
  cd ryp
  cargo install --locked --path .
  ```

## Usage

Encrypt a file with a password, then decrypt it:

```console
$ ryp interview.mp4
Enter password:
Confirm password:

interview.mp4 -> interview.mp4.ryp (1/1)
   100.0 %       1.46 GiB     310.18 MiB/s   ETA  0:00s

Remove original file(s)? [y/N]: n

$ ryp -d interview.mp4.ryp
```

Use a key pair. Anyone with the `.pub` file can encrypt, only the private key decrypts:

```console
$ ryp -g recipient-key
Keypair 1/1:
    Public key: 8bF9648A4C7705E3276795901819Dfe734fa62Df587CF7dB27a17D6FD0d5012c
    Public key file: recipient-key.pub
    Private key file: recipient-key

$ tar c . | xz | ryp --public-key recipient-key.pub > archive.tar.xz.ryp
$ ryp -d --private-key recipient-key < archive.tar.xz.ryp | xz -d | tar x
```

Require any two of three passwords:

```console
$ ryp -p -p -p --key-threshold 2 plan.txt
$ ryp -d -p -p plan.txt.ryp
```

Group keys. This file opens with the master password alone, or with both of the others:

```console
$ ryp --password-named master -\( -a --password-named alice --password-named bob -\) plan.txt
```

Scripts can pass passwords with `--password-file`, one per line, and should choose `--keep-inputs`
or `--discard-inputs` instead of answering the question at the end.

| Option | Meaning |
|---|---|
| `-e`, `-d`, `-g` | encrypt (default), decrypt, make key pairs |
| `-s` | stream one input to standard output. This is the default without a file name |
| `-S SUFFIX` | use another file suffix than `.ryp` |
| `-K`, `-D` | keep or delete the original files on success |
| `-f` | turn safety checks into warnings, and overwrite existing files |
| `--fast` | use AES-256-GCM. Needs a CPU with AES instructions, for encryption and decryption |
| `-v`, `-q` | print more or less |

`ryp --help` lists all options. The exit code is 0 on success and 1 if anything failed.

## Files from rypt

ryp continues [rypt](https://github.com/ashtuchkin/rypt) 0.8.0 under a new name. The commands and
options are the same, and so is the file format:

- `ryp -d file.rypt` decrypts files made by rypt, without extra options. Existing key files work too.
- rypt 0.8.0 decrypts files made by ryp with `rypt -d -S ryp file.ryp`.
- New files end in `.ryp`. Use `-S rypt` to keep the old suffix.

Every change is tested against the original program in both directions. [INTERNALS.md](INTERNALS.md)
describes the format.

## Security

ryp is adapted from a third-party tool that had been unmaintained since 2019. Neither the original nor
ryp has been audited. Its limits:

- **The sender is not proven.** Anyone with your public key can make a file you can decrypt. A
  file encrypted for a key pair carries no signature.
- **Private key files are not encrypted.** ryp makes them readable only by you on macOS and Linux.
  Protect them, or encrypt them with a password.
- **A stream is checked chunk by chunk** (about 1 MiB each). With `ryp -d | program`, the program
  receives verified data before ryp has seen the end of the file. Check the exit code of `ryp` before
  you trust that nothing is missing. In file mode a failed output is deleted.
- **The size of the file is visible**, and so is how many keys it has and how they are combined.
- **Password strength is up to you.** Argon2id slows guessing down, with 64 MiB of memory per
  guess, but does not save a weak password. ryp does not warn about one.
- **Deleting originals is ordinary deletion.** The data may still be recoverable from the disk.
- **Secrets are not locked in memory** and could reach the swap file.
- **Key pairs are not safe against a future quantum computer.** Passwords and symmetric keys do not
  have this problem.

To report a vulnerability, open an [issue](https://github.com/Aureuma/ryp/issues) that asks for a private
contact, without the details.

## Other tools

For one password or a few recipients, we recommend [age](https://github.com/FiloSottile/age). It is
simpler, has an [open specification](https://c2sp.org/age) with several implementations, and is widely
used. ryp is for what age does not offer: thresholds, required combinations and groups of keys.

| Tool | Difference |
|---|---|
| [GnuPG](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Options.html) | `gpg --symmetric` uses CFB mode with an integrity check at the very end by default. Authenticated chunks (OCB) are optional. |
| [`openssl enc`](https://docs.openssl.org/master/man1/openssl-enc) | Does not support authenticated encryption, as its manual states. A changed file can decrypt to wrong data without an error. |
| [7-Zip](https://7-zip.org/7z.html) | Uses AES-256-CBC without authentication, and is an archiver, not a stream tool. |
| [saltpack](https://saltpack.org) (Keybase) | A similar authenticated chunk format, made for messages between Keybase users. |

The [benchmarks](#benchmarks) time some of these tools next to ryp.

## Benchmarks

GitHub Actions times every change on `main`, every release and, once a week, the current code. Each
number is the median of repeated runs of the `ryp` program with files in memory. Runners differ, so
compare numbers only when the runner and its CPU are the same. [All runs](benchmarks/HISTORY.md) are
kept, with more on how to read them.

<!-- benchmarks:start -->
As of 2026-12-30: ryp 0.10.0 on ubuntu-24.04-arm, Neoverse-N2, 4 cores.

| Metric | Median | Against the v0.10.0 code, same run |
|---|--:|--:|
| Encrypt, 1 KiB files | 1308 files/s | baseline |
| Decrypt, 1 KiB files | 1345 files/s | baseline |
| Encrypt, 1 MiB files | 289 MiB/s | baseline |
| Decrypt, 1 MiB files | 293 MiB/s | baseline |
| Encrypt, 256 MiB stream | 442 MiB/s | baseline |
| Decrypt, 256 MiB stream | 443 MiB/s | baseline |
| Encrypt, 256 MiB stream, `--fast` | 2977 MiB/s | baseline |
| Decrypt, 256 MiB stream, `--fast` | 3045 MiB/s | baseline |
| Encrypt, 1 KiB stream, password | 6.8 runs/s | baseline |
| Decrypt, 1 KiB stream, password | 6.9 runs/s | baseline |
| Encrypt, 1 KiB files, public key | 1172 files/s | baseline |
| Decrypt, 1 KiB files, public key | 1204 files/s | baseline |
| Encrypt, 1 KiB files, 2 of 3 keys | 1268 files/s | baseline |
| Decrypt, 1 KiB files, 2 of 3 keys | 1309 files/s | baseline |

Other tools on the same machine, one 256 MiB file, best of three:

| Tool | Version | Data authenticated | Encrypt, MiB/s | Decrypt, MiB/s |
|---|---|---|--:|--:|
| `ryp` | 0.10.0 | yes | 442 | 443 |
| `ryp --fast` | 0.10.0 | yes | 2971 | 3046 |
| `age` | 1.1.1 | yes | 561 | 510 |
| `gpg -c` | 2.4.4 | at the end | 476 | 577 |
| `openssl enc` | 3.0.13 | no | 1232 | 1120 |
<!-- benchmarks:end -->

`gpg` and `openssl` run with a password, whose derivation is part of their time.

## Development

```sh
cargo test
cargo bench
```

The pinned Rust version installs itself through [rustup](https://rustup.rs).
[tests/README.md](tests/README.md) says what is tested, [RELEASE.md](RELEASE.md) how a release is made,
and [CHANGELOG.md](CHANGELOG.md) what changed.

The code starts from rypt commit
[`6cfe9ad1908f3563d2af954fd952c2f906cae8e8`](https://github.com/ashtuchkin/rypt/tree/6cfe9ad1908f3563d2af954fd952c2f906cae8e8)
of November 25, 2019, without its old CI configuration and two files of notes. The
[history before it](https://github.com/ashtuchkin/rypt/commits/6cfe9ad1908f3563d2af954fd952c2f906cae8e8)
is in the original repository. The binaries include [third-party libraries](THIRD-PARTY-NOTICES.md).

## Credits and license

**ryp** is based on [**rypt**](https://github.com/ashtuchkin/rypt), originally developed by Alexander Shtuchkin (Ashtuchkin). The original author is not affiliated with ryp; please report all issues in this repository.

MIT License

Copyright (c) 2019 Alexander Shtuchkin  
Copyright (c) 2026 Aureuma
