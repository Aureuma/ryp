# File format

ryp writes and reads the format that rypt 0.8.0 introduced. Nothing on disk changed with the
rename: the `rypt` and `rych` byte strings below are part of the format and must stay as they are.
`tests/compat_tests.rs` decrypts files made by the original program, and
`tests/differential_tests.rs` exchanges files with its binary in both directions.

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

## Chunks

    HeaderHash = HASH(serialized header)
    Nonce      = "rych" + chunk index, little-endian uint64, from 0
    AAD        = HeaderHash + (0x01 for the last chunk, 0x00 for the others)
    Chunk      = AEAD(PayloadKey, Nonce, AAD, plaintext)

The index and the last-chunk flag make reordered, dropped, repeated or appended chunks fail. An
empty input still has one empty last chunk, so a missing end is always noticed.

## Key files

A public key is 64 hex characters. Their letter case is a checksum in the manner of
[EIP-55](https://eips.ethereum.org/EIPS/eip-55), with SHA-512. A private key is 128 hex characters:
the seed, then the public key, each with its own checksum. The second half of a private key can be
used as the public key.
