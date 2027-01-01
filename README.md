# ryp

[![ci](https://github.com/Aureuma/ryp/actions/workflows/ci.yml/badge.svg)](https://github.com/Aureuma/ryp/actions/workflows/ci.yml)

**ryp** is a command-line tool that encrypts files, folders and streams with passwords,
key pairs, or combinations of them such as any two of three passwords.

- Works offline, as a single binary, on macOS, Linux and Windows.
- Uses [libsodium](https://doc.libsodium.org/) for all cryptography: ChaCha20-Poly1305 or
  AES-256-GCM for the data, Argon2id for passwords, X25519 for key pairs.
- Authenticates everything. A changed, reordered or cut file fails to decrypt.
- Reads and writes the file format of rypt 0.8.0, the tool it is based on.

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
$ ryp enwik9
Enter password:
Confirm password:

enwik9 -> enwik9.ryp (1/1)
   100.0 %     953.67 MiB     743.90 MiB/s   ETA  0:00s

Remove original file(s)? [y/N]: n

$ ryp -d enwik9.ryp
```

Use a key pair. Anyone with the `.pub` file can encrypt, only the private key decrypts:

```console
$ ryp -g recipient-key
Keypair 1/1:
    Public key: 8bF9648A4C7705E3276795901819Dfe734fa62Df587CF7dB27a17D6FD0d5012c
    Public key file: recipient-key.pub
    Private key file: recipient-key

$ ryp --public-key recipient-key.pub plan.txt
$ ryp -d --private-key recipient-key plan.txt.ryp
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

### Folders

A folder works like a file and becomes one encrypted file. Check it, then restore it:

```console
$ ryp Photos
$ ryp --verify Photos.ryp
$ ryp -d Photos.ryp
```

Key pairs and all other credentials work too. `-o` chooses the name of the result:

```console
$ ryp --public-key recipient-key.pub -o Private.ryp Photos
$ ryp -d --private-key recipient-key -o Vacation Private.ryp
```

- ryp never deletes the original folder, or the encrypted file of a folder.
- A restore never merges with an existing folder and never replaces one, even with `-f`. If `Photos`
  exists, ryp at a terminal restores to `Photos (restored)`. It stops with an error if that exists too, in
  a script, and with `-q`. A name given with `-o` is never changed.
- Only names and contents are kept, including hidden files and empty folders. Dates, permissions, owners,
  tags and other attributes are not. A folder with a link in it is refused.
- Close programs that write to the folder first. ryp stops if it notices a change, but it cannot freeze the
  folder.
- Restoring a folder needs ryp 0.11.0 or later. [Recovery](docs/directory-recovery.md) says what to do with
  an older version.

### Scripts and options

Scripts can pass passwords with `--password-file`, one per line, and should choose `--keep-inputs`
or `--discard-inputs` instead of answering the question at the end.

| Option | Meaning |
|---|---|
| `-e`, `-d`, `-g` | encrypt (default), decrypt, make key pairs |
| `-s` | stream one input to standard output. This is the default without a file name |
| `--verify` | check encrypted files completely, and write nothing |
| `-o PATH` | write the result of one input to this path |
| `-S SUFFIX` | use another file suffix than `.ryp` |
| `-K`, `-D` | keep or delete the original files on success. `-D` is refused for folders |
| `-f` | skip safety checks, and overwrite existing files, but never folders |
| `--fast` | use AES-256-GCM. Needs a CPU with AES instructions, for encryption and decryption |
| `-v`, `-q` | print more or less |

`ryp --help` lists all options. The exit code is 0 on success and 1 if anything failed.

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

## Benchmarks

<!-- tools:start -->
Measured on 2027-01-01 on one machine:
Mac Studio, Apple M5 Ultra, 30 cores (10 Super and 20 Performance), 96 GB of memory, macOS 27.3.
Every tool ran on it with the same input,
[enwik9](https://mattmahoney.net/dc/textdata.html), the 1,000,000,000 byte file of the Large Text
Compression Benchmark, already cached in memory. Each number is the median of 5 runs after a
warm-up, from the start of the program to its end. The tools used their default ciphers with a
password, and age a key pair. GnuPG ran without compression. OpenSSL ran `enc -aes-256-ctr`, which
does not detect changed data. rypt has no build for Apple silicon, so it ran through Rosetta 2.
`cargo bench -p ryp-bench -- tools` repeats the measurement.

| Tool | Version | Encrypt throughput | Decrypt throughput |
|---|---|--:|--:|
| ryp | 0.11.0 | 747 MiB/s | 747 MiB/s |
| rypt | 0.8.0 | 865 MiB/s | 862 MiB/s |
| age | 1.4.0 | 1022 MiB/s | 971 MiB/s |
| GnuPG | 2.5.24 | 185 MiB/s | 238 MiB/s |
| OpenSSL | 4.1.1 | 929 MiB/s | 1520 MiB/s |
<!-- tools:end -->

ryp moves data through a pipeline of three threads: one reads, one encrypts or decrypts, and one writes.
They work on different chunks of about 1 MiB at the same time, so input and output do not hold up the
cryptography. The chunks are encrypted in order by a single thread, so throughput depends on the speed of
one core and does not grow with the number of cores. Six chunk buffers circulate, so memory does not grow
with the file: encrypting 1 GB took 9 MB of memory.

GitHub Actions times every change on a large file in memory, and stops a release that is much slower there
than before. Those numbers are in the [benchmark history](benchmarks/HISTORY.md).

## Development

```sh
cargo test --workspace
```

The pinned Rust version installs itself through [rustup](https://rustup.rs).
[tests/README.md](tests/README.md) says what is tested, [RELEASE.md](RELEASE.md) how a release is made,
and [CHANGELOG.md](CHANGELOG.md) what changed. The benchmark is in [benches](benches/main.rs). Its input is
too large for this repository, and `cargo bench -p ryp-bench -- fetch` downloads it to `target`.
`cargo bench --bench directory` times [folders](benches/directory.rs).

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
