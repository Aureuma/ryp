# Compatibility fixtures

These `.rypt.hex` files hold ciphertexts produced by the original `rypt`
0.8.0, hex-encoded so they can live in a text repository. Decode the hex
(whitespace is ignored) to get the encrypted file bytes. The tests in
`compat_tests.rs` decrypt every fixture and check the plaintext, so ryp must
stay able to read files made by rypt 0.8.0.

All keys and passwords used to create these fixtures are public test values.
They appear in `compat_tests.rs` and below. Never reuse them for real data.

## Origin

- All fixtures except the AES one were made with a local build of upstream
  commit `6cfe9ad1908f3563d2af954fd952c2f906cae8e8` ("Switch to single-binary
  releases"), the last upstream commit before this fork took custody.
- `password-aes256gcm.rypt.hex` was made with the official rypt v0.8.0
  release binary, because AES256-GCM support depends on the CPU of the
  machine running the build and the local build machine had no AES support.

## Plaintext

Every fixture except `password-empty-input.rypt.hex` encrypts the same
2800-byte plaintext: 80 lines of `RYP compatibility fixture line {i:03}` plus
a newline, for `i` from 0 to 79. `password-empty-input.rypt.hex` encrypts
empty input.

## Credentials

- Passwords: `ryp fixture passphrase a`, `ryp fixture passphrase b` and
  `ryp fixture passphrase c` (called a, b and c below).
- Symmetric key: the 32 bytes 32, 33, ..., 63.
- Key pair: private key seed is the 32 bytes 0, 1, ..., 31 and the public key
  is `03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8`.
  The private key file is the checksummed hex of the seed followed by the
  checksummed hex of the public key, plus a newline (the format `ryp -g`
  writes, produced in the tests with
  `ryp::util::to_hex_string_checksummed`).

## How each fixture was made

Encryption was done in streaming mode, writing the ciphertext to a file that
was then hex-encoded in 96-character lines. Passwords came from password
files holding one passphrase per line, the symmetric key from a file holding
its hex encoding, and public keys from files holding their checksummed hex.

- `password.rypt.hex`: password a.
- `password-empty-input.rypt.hex`: password a, empty input.
- `password-aes256gcm.rypt.hex`: `--fast` with password a.
- `symmetric-key.rypt.hex`: the symmetric key above.
- `public-key.rypt.hex`: the public key above.
- `threshold-2-of-3.rypt.hex`: `-t 2` with passwords a, b and c.
- `require-all.rypt.hex`: `-a` with password a, the symmetric key and the
  public key.
- `nested-group.rypt.hex`: `-t 2 --key-shares 2` with password a, then a
  group `-( -a PASSWORD_B SYMMETRIC_KEY -)`, then the public key. Password a
  alone provides 2 of the 2 required shares, and password b plus the
  symmetric key (which together satisfy the inner group) plus the private
  key also reach 2 shares.

Representative command for the nested group, with `PW_A`, `PW_B`, `SYMM`,
`PUB` and `PLAIN` standing for the files described above:

```
rypt -t 2 --key-shares 2 --password-file PW_A \
  "-(" -a --password-file PW_B --symmetric-key SYMM "-)" \
  --public-key PUB < PLAIN > nested-group.rypt
```

## SHA-256 of each decoded file

| File | Bytes | SHA-256 |
| --- | --- | --- |
| `nested-group.rypt.hex` | 3184 | `171d4028e9bb143af0268f27057691678084d2a9318939693db25ba17310f353` |
| `password-aes256gcm.rypt.hex` | 2984 | `22bc6e195b85556d0484ce1bb554efa461bb5fb8cd377bac9b80a66dd038a8aa` |
| `password-empty-input.rypt.hex` | 184 | `219150adb4cd913924aba75e16bf0502dd7f09049129d6cf0c53e26402212610` |
| `password.rypt.hex` | 2984 | `09f65309e7e3f7583836ef64e4e3967457529eb4b947644c6f5d3b3231e70c8d` |
| `public-key.rypt.hex` | 2984 | `a8264b915fe0190ba0b130389702e79baf81bf2dccbedb2944edceeef0fa5a91` |
| `require-all.rypt.hex` | 3088 | `4f1f597152d8be65768ab99fc417f127697a1ab987a64e5b7799a69569a9a44e` |
| `symmetric-key.rypt.hex` | 2984 | `971e31e7e93c48035734290844938688c08d67303a60508b17897e54a745160a` |
| `threshold-2-of-3.rypt.hex` | 3088 | `840386ae3dddd0dea3b4b7437cd9cd93cbf0056fa11952fe34660c1dd840f9f6` |
