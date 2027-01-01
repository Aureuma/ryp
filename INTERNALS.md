# File format

ryp writes and reads the format that rypt 0.8.0 introduced. Nothing on disk changed with the
rename: the `rypt` and `rych` byte strings below are part of the format and must stay as they are.
`tests/compat_tests.rs` decrypts files made by the original program, and
`tests/differential_tests.rs` exchanges files with its binary in both directions. ryp 0.11.0 added
[directories](#directories) as a second kind of content. Files and streams did not change.

Two assumptions carry the design:

- The data is always encrypted with a random 256-bit payload key made for that one file. The key
  is unique, so nonces can be fixed prefixes with counters.
- All chunks have the same size except the last one, which may be smaller.

Only the header can be told apart from random bytes without the right credentials.

## Layout

| Item | Size |
|---|---|
| File signature: ASCII `rypt` | 4 bytes |
| Header length, little-endian uint32 | 4 bytes, value up to 16 MiB |
| Header, serialized protobuf | header length |
| Zero padding to an 8-byte boundary | 0 to 7 bytes |
| Ciphertext chunks | chunk size + 16-byte tag each, the last one may be smaller |

The header messages are defined in [`src/proto/header.proto`](src/proto/header.proto).

## Primitives

All of them come from libsodium.

| Name | Function |
|---|---|
| HASH | SHA-512, first 32 bytes |
| HMAC | HMAC-SHA-512-256 (`crypto_auth`), 32-byte key |
| AEAD | ChaCha20-Poly1305 IETF, or AES-256-GCM with `--fast`. 32-byte key, 12-byte nonce, 16-byte tag |
| BOX | X25519, XSalsa20-Poly1305 (`crypto_box`), 24-byte nonce, 16-byte tag |
| KDF | Argon2id 1.3 with the libsodium interactive limits (2 passes, 64 MiB), 16-byte salt |

Key pairs are Ed25519 pairs, converted to X25519 for BOX.

## Header

    PayloadKey = random 32 bytes
    EphemeralPK, EphemeralSK = new key pair

The header holds the AEAD algorithm, `EphemeralPK`, the encrypted payload key and the protected
header.

### Payload key

The payload key is stored as a `CompositeKey`: a threshold and a list of key parts. Each part is
encrypted with one credential, or is another `CompositeKey` (a group). With N parts:

| Threshold | Meaning | Scheme |
|---|---|---|
| 1 | any part is enough | every part is the key itself |
| N | all parts are needed | XOR |
| between 1 and N | that many parts are needed | Shamir's secret sharing over GF(256), at most 255 parts |

One credential can hold several parts (`--key-shares`). They are concatenated before encryption.

`Idx` counts the credentials of the whole tree, depth first, as a little-endian uint32. `PAD`
fills with zero bytes.

| Credential | Secret key | Encryption |
|---|---|---|
| Password | KDF(password, salt = first 16 bytes of HMAC(EphemeralPK, key = PAD(32, `rypt kdf salt`))) | AEAD, nonce `ryptrecp` + Idx |
| Symmetric key | HMAC(EphemeralPK + symmetric key, key = PAD(32, `rypt symmetric secret`)) | AEAD, nonce `ryptrecp` + Idx |
| Public key | EphemeralSK with the recipient's public key | BOX, nonce PAD(20, `rypt recipient`) + Idx |

### Protected header

Encrypted by AEAD with the payload key and the nonce `rypt enc hdr`. It holds the chunk size, the
sender authentication type (always anonymous) and `EphemeralPK` again. The chunk size is picked at
random for each file, within 4 KiB of 1 MiB and divisible by 8.

Field 5, `payload_kind`, says what the decrypted chunks contain:

| Value | Name | Content |
|---|---|---|
| 0 | `RAW_BYTES` | a file or a stream |
| 1 | `DIRECTORY_V1` | [directory records](#directories) |

- Zero is implicit. The field is missing for files and streams, as in files made before it existed.
- A reader rejects any other value before it creates output.
- Only this field decides. A reader never guesses from a file name or from the content, so a file that
  happens to contain directory records stays a file.
- There is no fallback. If the records of a directory are not valid, the reader fails and does not write
  them as a file.

## Chunks

    HeaderHash = HASH(serialized header)
    Nonce      = "rych" + chunk index, little-endian uint64, from 0
    AAD        = HeaderHash + (0x01 for the last chunk, 0x00 for the others)
    Chunk      = AEAD(PayloadKey, Nonce, AAD, plaintext)

The index and the last-chunk flag make reordered, dropped, repeated or appended chunks fail. An
empty input still has one empty last chunk, so a missing end is always noticed.

## Directories

An encrypted directory uses the same header, chunks and credentials as a file. Its plaintext is one sequence
of records, depth first, that continues across chunk boundaries. Files get no padding and no keys of their own.

### Records

| Bytes | Meaning |
|---|---|
| `52 59 50 44 01` | ASCII `RYPD` and version 1. Once, at the start |
| `01` NAME | enter a child directory. The next records are inside it |
| `02` NAME SIZE DATA | a file with exactly SIZE bytes of DATA. SIZE can be 0 |
| `03` | leave the current directory. Not allowed at the root |
| `00` | end of the tree. Once, at the root, and the last byte of the plaintext |

    Tree  = "RYPD" 0x01 Entry* 0x00
    Entry = 0x01 Name Entry* 0x03
          | 0x02 Name Size Data
    Name  = length, little-endian uint16, then that many bytes of UTF-8
    Size  = little-endian uint64

The name of the root is not stored. It comes from the name of the encrypted file or from `--output`. A record
holds one name and never a path, so its place follows only from the records before it.

### Names

A name is one component of a path. Writers and readers apply the same rules on every system, so a directory
that can be encrypted has names that every supported system accepts. A name must not:

- be empty, `.` or `..`
- contain `/`, `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|` or a control character (U+0000 to U+001F, U+007F to U+009F)
- end with a space or a dot
- be a device name of Windows in any letter case, alone or before a dot, also with spaces before the dot: `CON`,
  `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, and `COM` or `LPT` with a digit from 1 to 9 or one of `¹`, `²`, `³`

Names keep their exact spelling. Nothing is normalized or replaced. A name that is not valid UTF-8 cannot be
encrypted. Two names can differ and still be the same for a filesystem, for example `a` and `A`. Such a
directory is valid, and restoring it fails on a filesystem that does not tell them apart.

### Order

The entries of a directory, files and directories together, are sorted by the bytes of their names, unsigned and
strictly ascending. So a duplicate name is an error that a reader finds by comparing with the previous name
only, and the same directory always gives the same records.

### Limits

| Limit | Value |
|---|---|
| Name | 1,024 bytes |
| Levels of directories beneath the root | 256 |
| Path relative to the root, with one byte per separator | 32 KiB |
| Files and directories together | 10,000,000 |
| Memory for names and bookkeeping of all open directories | 128 MiB |

Writers and readers check all of them. A filesystem can have lower limits.

### What a reader must check

- The five bytes at the start are exact. Every tag is known.
- Every name follows the rules, the order and the limits.
- Every file has exactly SIZE bytes. A reader must not reserve memory for SIZE, because no data may follow.
- Every directory that was entered is left, and the end record is at the root.
- Nothing follows the end record. The reader continues to the authenticated last chunk to know this.

Records can be split anywhere between chunks. Authentication does not make names safe: anyone with the public
key can encrypt a directory to its owner. ryp writes to a private directory with a random name that starts
with `.ryp-`, and renames it to the final name after all checks passed and all writes succeeded. The rename
never replaces anything.

### How ryp processes a directory

One thread lists directories and up to four workers open and read the files up to 256 KiB, while a larger
file is read by the thread that assembles the records. Records are assembled in archive order, so the number
of workers never changes them. In a restore, one parser creates the directories and files in order. On macOS,
four workers write the small files. At most 32 files and 8 MiB of small files wait at a time. With one core
or a low limit of open files, there are no workers.

The numbers of workers come from measurements with 10,000 files of 4 KiB, compared with no workers:

| System | Encrypt with 4 | Restore with 4 |
|---|---|---|
| macOS, M5 Ultra | equal | takes half the time |
| Linux, GitHub runner | 10% to 16% faster | 12% to 15% faster |
| Linux, container on that Mac | equal, and 28% faster if the files are not in memory | 25% to 35% slower |
| Windows, GitHub runner | 12% to 16% faster | no clear difference |

With one file in each of many nested directories, workers have nothing to do ahead, and encryption on macOS
takes longer: 0.28 instead of 0.15 seconds for 1,000 files. For large files the cipher is the limit, which
runs on one core. `RYP_TREE_WORKERS` sets the number, up to 4, for tests and
`cargo bench --bench directory`.

A file must look the same before and after it is read. macOS changes the times of a file only when a write
ends, so a large write that is still running does not show at once. Outside of Linux, ryp therefore checks
files over 4 MiB again up to 0.1 seconds later. A program that writes slower than that, or through a memory
map, can still go unnoticed.

Before the final rename, a restore syncs every file on macOS and the whole filesystem on Linux. On Windows it
does not, so a power failure right after the end can damage a restored directory. The encrypted file is
always synced and always kept.

On macOS, a sync gives the data to the drive but does not empty the cache of the drive, which takes many
milliseconds for each file. So a power failure right after the end can still lose or damage a new result there.
Before ryp deletes an original file, it also empties this cache. An unfinished `.ryp-` file or folder can stay
behind, see [directory-recovery.md](docs/directory-recovery.md#leftover-ryp--files-and-folders).

### Content that is not kept

The records have only names and contents. There is no field for owners, dates, permissions, extended
attributes, resource forks, alternate data streams, holes or hard links. A hard-linked file is stored once for
each name. Links, junctions, sockets, FIFOs, devices and mount points inside the directory are errors.

### Old and new readers

| Encrypted by | Read by | Result |
|---|---|---|
| rypt 0.8.0 or ryp 0.10.0 | ryp 0.11.0 or later | the original bytes, even if they look like records |
| ryp 0.11.0 or later, a file | rypt 0.8.0 or ryp 0.10.0 | the original bytes |
| ryp 0.11.0 or later, a directory | ryp 0.11.0 or later | the directory |
| ryp 0.11.0 or later, a directory | rypt 0.8.0 or ryp 0.10.0 | the exact records, as one file |

Old readers ignore field 5, as protobuf requires. They authenticate every byte and do not know that the bytes
are records. [Recovery](docs/directory-recovery.md) says how to go on from there. `src/legacy_readers.rs`
checks both old programs.

### What an observer sees

Names, contents, and the number and sizes of the entries are encrypted. Visible without the credentials are:

- the name of the encrypted file, and its size, which gives the total size of the records
- that it is a directory: its protected header is two bytes longer than that of a file, and the length of the
  protected header is not hidden

### Golden vectors

`tests/directory_vectors` has record sequences in hexadecimal, written by hand from this description. They never
change.

| File | Content |
|---|---|
| `empty-root.hex` | an empty directory |
| `one-empty-file.hex` | a directory with the empty file `a` |
| `project-files.hex` | files, an empty directory and a nested file. The recovery document explains it byte by byte |

## Key files

A public key is 64 hex characters. Their letter case is a checksum in the manner of
[EIP-55](https://eips.ethereum.org/EIPS/eip-55), with SHA-512. A private key is 128 hex characters:
the seed, then the public key, each with its own checksum. The second half of a private key can be
used as the public key.
