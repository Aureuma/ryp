# ryp

[![ci](https://github.com/Aureuma/ryp/actions/workflows/ci.yml/badge.svg)](https://github.com/Aureuma/ryp/actions/workflows/ci.yml)

**ryp** is a command-line tool that encrypts files and streams with passwords,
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

ryp moves data through a pipeline of three threads: one reads, one encrypts or decrypts, and one writes.
They work on different chunks of about 1 MiB at the same time, so input and output do not hold up the
cryptography. The chunks are encrypted in order by a single thread, so throughput depends on the speed of
one core and does not grow with the number of cores. Six chunk buffers circulate, so memory does not grow
with the file: encrypting 1 GB took 9 MB of memory.

| Tool | Encrypt, MB/s | Decrypt, MB/s | What was timed | Hardware |
|---|--:|--:|---|---|
| ryp 0.10.1 | 796 | 802 | the program, enwik9 | Mac Studio, Apple M5 Ultra, 30 cores, 96 GB memory, measured locally on 2026-12-30 |
| ryp 0.10.1 `--fast` | 8451 | 7862 | the program, enwik9 | Mac Studio, Apple M5 Ultra, 30 cores, 96 GB memory, measured locally on 2026-12-30 |
| ryp 0.9.0 | 805 | 797 | the program, enwik9 | Mac Studio, Apple M5 Ultra, 30 cores, 96 GB memory, measured locally on 2026-12-30 |
| ryp 0.9.0 `--fast` | 8500 | 7877 | the program, enwik9 | Mac Studio, Apple M5 Ultra, 30 cores, 96 GB memory, measured locally on 2026-12-30 |
| age 1.4.0 [^age] | 2724 | 2817 | published: only its stream code, 16 MiB in memory | AMD Ryzen AI 9 HX 370 |
| GnuPG 2.3.5, CFB (default of `gpg -c`) [^cfb] | 783 | 1300 | published: the program, 4 GiB from memory | AMD Ryzen 5800X |
| GnuPG 2.3.5, OCB [^ocb] | 4200 | 3000 | published: the program, 4 GiB from memory | AMD Ryzen 5800X |
| OpenSSL, AES-256-CTR without authentication [^openssl] | 9742 | | published: only the cipher, `openssl speed`, 16 KiB blocks | AMD EPYC 9655 |

Only the ryp numbers were measured for this table. The others are figures that each project published,
from its own tests on its own hardware, so the rows show the order of magnitude and are not a ranking.

- The ryp numbers are medians of 11 runs with a symmetric key, files in memory. The input is
  [enwik9](https://mattmahoney.net/dc/textdata.html), the 1,000,000,000 byte file of the Large Text
  Compression Benchmark. A password adds its key derivation once per file.
- GitHub Actions times every change and stops a release that is much slower than before. Those numbers are
  in the [benchmark history](benchmarks/HISTORY.md).

[^age]: Benchmark in [pull request 753](https://github.com/FiloSottile/age/pull/753), released in 1.4.0.
[^cfb]: Message of [commit ab177eed](https://github.com/gpg/gnupg/commit/ab177eed514f7f3432d78e7e6521ad24cc0f4762).
[^ocb]: Messages of [commit 99e2c178](https://github.com/gpg/gnupg/commit/99e2c178c73cb6b82836b056ac658d8964fa7bc9)
    for encryption and [commit ab177eed](https://github.com/gpg/gnupg/commit/ab177eed514f7f3432d78e7e6521ad24cc0f4762) for decryption.
[^openssl]: Baseline in [pull request 30755](https://github.com/openssl/openssl/pull/30755), which adds a faster
    path for processors with AVX-512.

## Development

```sh
cargo test --workspace
```

The pinned Rust version installs itself through [rustup](https://rustup.rs).
[tests/README.md](tests/README.md) says what is tested, [RELEASE.md](RELEASE.md) how a release is made,
and [CHANGELOG.md](CHANGELOG.md) what changed. The benchmark is in [benches](benches/main.rs). Its input is
too large for this repository, and `cargo bench -p ryp-bench -- fetch` downloads it to `target`.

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
