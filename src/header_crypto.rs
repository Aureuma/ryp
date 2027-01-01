use std::cmp::max;
use std::convert::TryInto;
use std::mem::size_of;

use anyhow::{Context, bail, ensure};
use prost::Message;

use crate::commands::{DecryptOptions, EncryptOptions};
use crate::credentials::{ComplexCredential, Credential};
use crate::crypto::{
    AEAD_MAC_LEN, AEAD_NONCE_LEN, AEADAlgorithm, AEADKey, AEADNonce, BOX_MAC_LEN, BOX_NONCE_LEN,
    BoxNonce, CryptoError, CryptoSystem, HMacKey, KDF_SALT_LEN, KdfSalt, PrivateKey, PublicKey,
    instantiate_crypto_system,
};
use crate::header_io::{FILE_ALIGNMENT, MAX_HEADER_LEN};
use crate::proto::ryp::{
    CompositeKey, EncryptedKeyParts, LibsodiumCryptoFamily, PayloadKind, ProtectedHeader,
    RypFileHeader, SenderAuthType, encrypted_key_parts::KeyData,
    libsodium_crypto_family::AeadAlgorithm, ryp_file_header::CryptoFamily,
};
use crate::shamir::{self, SecretShareError};
use crate::stream_crypto::CryptoSystemAEADCodec;
use crate::stream_pipeline::StreamConverter;
use crate::util::{serialize_proto, xor_vec};

const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;
const DEFAULT_CHUNK_SIZE_UNCERTAINTY: usize = 4096;
const MAX_CHUNK_SIZE: usize = 1024 * 1024 * 1024; // 1 Gb max chunk size should be enough for all practical use cases.

// NOTE: We ensure that nonces are all different by making sure constant prefixes are all different.
const ENCRYPTED_HEADER_NONCE: &AEADNonce = b"rypt enc hdr";
const KDF_SALT_NONCE: &HMacKey = b"rypt kdf salt\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const SYMMETRIC_SECRET_NONCE: &HMacKey = b"rypt symmetric secret\0\0\0\0\0\0\0\0\0\0\0";
const RECIPIENT_NONCE: &AEADNonce = b"ryptrecp####"; // #### will be replaced with recip_idx
const RECIP_IDX_POS: usize = AEAD_NONCE_LEN - size_of::<u32>(); // Put recipient index in the last 4 bytes.
const RECIPIENT_BOX_NONCE: &BoxNonce = b"rypt recipient\0\0\0\0\0\0####"; // #### will be replaced with recip_idx
const RECIP_BOX_IDX_POS: usize = BOX_NONCE_LEN - size_of::<u32>(); // Put recipient index in the last 4 bytes.

/// Create CryptoFamily enum (protobuf) based on command line options.
fn cryptofamily_from_opts(opts: &EncryptOptions) -> Option<CryptoFamily> {
    Some(CryptoFamily::Libsodium(LibsodiumCryptoFamily {
        aead_algorithm: if opts.fast_aead_algorithm {
            AeadAlgorithm::Aes256gcm.into()
        } else {
            AeadAlgorithm::Chacha20poly1305.into()
        },
    }))
}

/// Instantiate a CryptoSystem based on protobuf definition (CryptoFamily enum)
fn cryptosys_from_proto(
    crypto_family: &Option<CryptoFamily>,
) -> anyhow::Result<Box<dyn CryptoSystem>> {
    match crypto_family {
        Some(CryptoFamily::Libsodium(LibsodiumCryptoFamily { aead_algorithm })) => {
            let aead_algorithm = match AeadAlgorithm::try_from(*aead_algorithm) {
                Ok(AeadAlgorithm::Chacha20poly1305) => AEADAlgorithm::ChaCha20Poly1305Ietf,
                Ok(AeadAlgorithm::Aes256gcm) => AEADAlgorithm::AES256GCM,
                _ => bail!("Unknown AEAD algorithm in Libsodium cryptofamily. Upgrade ryp?"),
            };
            Ok(instantiate_crypto_system(aead_algorithm)?)
        }
        _ => bail!("Unknown cryptofamily. Upgrade ryp?"),
    }
}

fn recipient_secret_key(
    cryptosys: &dyn CryptoSystem,
    ephemeral_pk: &PublicKey,
    credential: &Credential,
) -> Box<AEADKey> {
    match credential {
        Credential::Password(password) => {
            // Kdf salt is derived from ephemeral public key, to require different key derivation
            // for every file.
            let mut salt: KdfSalt = Default::default();
            salt.copy_from_slice(&cryptosys.hmac(ephemeral_pk, KDF_SALT_NONCE)[..KDF_SALT_LEN]);
            cryptosys.key_derivation(password, &salt)
        }
        Credential::SymmetricKey(secret_key) => {
            // Actual key that we use to encrypt/decrypt is derived from secret_key, not uses it
            // directly, as we want different keys for different files. Luckily, HMAC is pretty fast.
            let mut composed_key = ephemeral_pk.to_vec();
            composed_key.extend(secret_key);
            cryptosys.hmac(&composed_key, SYMMETRIC_SECRET_NONCE)
        }
        _ => panic!("Unexpected credential type"),
    }
}

fn recipient_secret_nonce(recipient_idx: u32) -> Box<AEADNonce> {
    let mut nonce = Box::new(*RECIPIENT_NONCE);
    nonce[RECIP_IDX_POS..].copy_from_slice(&recipient_idx.to_le_bytes());
    nonce
}

fn recipient_box_nonce(recipient_idx: u32) -> Box<BoxNonce> {
    let mut nonce = Box::new(*RECIPIENT_BOX_NONCE);
    nonce[RECIP_BOX_IDX_POS..].copy_from_slice(&recipient_idx.to_le_bytes());
    nonce
}

fn split_key_into_key_parts(
    cryptosys: &dyn CryptoSystem,
    key: &[u8],
    num_parts: usize,
    threshold: usize,
) -> anyhow::Result<Vec<Vec<u8>>> {
    ensure!(threshold != 0, "Threshold can't be zero");
    ensure!(
        threshold <= num_parts,
        "Threshold can't be more than the number of credentials"
    );
    ensure!(
        key.len()
            .checked_mul(num_parts)
            .is_some_and(|n| n < MAX_HEADER_LEN),
        "Key requirement scheme requires too much space"
    );
    Ok(if threshold == 1 {
        // "OR" condition: all key parts are the same and equal to the key itself.
        vec![key.to_vec(); num_parts]
    } else if threshold == num_parts {
        // "AND" condition: all key parts are required; we use XOR operation to split them.
        let mut key_parts = vec![];
        let mut xor_part = key.to_vec();
        for _ in 0..num_parts - 1 {
            let mut v = vec![0u8; key.len()];
            cryptosys.fill_random_bytes(&mut v);
            xor_vec(&mut xor_part, &v);
            key_parts.push(v);
        }
        key_parts.push(xor_part);
        key_parts
    } else {
        // M-out-of-N threshold: use Shamir's Secret Sharing.
        shamir::create_secret_shares(key, num_parts, threshold, &mut |b| {
            cryptosys.fill_random_bytes(b)
        })?
    })
}

// Use 0 instead of 1 for `num_key_parts` and `threshold` fields in protobufs because it has the
// same semantics, but saves space when serialized.
fn one_to_zero(val: usize) -> u64 {
    (if val == 1 { 0 } else { val } as u64)
}

fn encrypt_composite_key(
    cryptosys: &dyn CryptoSystem,
    ephemeral_pk: &PublicKey,
    ephemeral_sk: &PrivateKey,
    key: &[u8],
    cred: &ComplexCredential,
    key_idx: &mut u32,
) -> anyhow::Result<CompositeKey> {
    let mut key_parts: &[Vec<u8>] =
        &split_key_into_key_parts(cryptosys, key, cred.num_shares, cred.threshold)?;

    let encrypted_key_parts = cred
        .sub_creds
        .iter()
        .map(
            |(num_shares, credential)| -> anyhow::Result<EncryptedKeyParts> {
                let (key_part, new_key_parts) = key_parts.split_at(*num_shares);
                key_parts = new_key_parts;
                let key_part = key_part.concat();

                let key_data = match credential {
                    Credential::Password(_) | Credential::SymmetricKey(_) => {
                        let secret_key = recipient_secret_key(cryptosys, ephemeral_pk, credential);
                        let nonce = recipient_secret_nonce(*key_idx);
                        *key_idx += 1;

                        KeyData::EncryptedKeyData(cryptosys.aead_encrypt_easy(
                            &key_part,
                            &secret_key,
                            &nonce,
                        ))
                    }
                    Credential::PublicKey(public_key) => {
                        // To avoid exposing the type of key (public/private vs symmetric/password),
                        // we require that the corresponding sizes would be the same.
                        const _: () = assert!(AEAD_MAC_LEN == BOX_MAC_LEN);

                        let nonce = recipient_box_nonce(*key_idx);
                        *key_idx += 1;
                        KeyData::EncryptedKeyData(cryptosys.box_encrypt_easy(
                            &key_part,
                            public_key,
                            ephemeral_sk,
                            &nonce,
                        )?)
                    }
                    Credential::PrivateKey(_) => {
                        panic!("Unexpected private key when encoding");
                    }
                    Credential::Complex(cred) => {
                        let composite_key = encrypt_composite_key(
                            cryptosys,
                            ephemeral_pk,
                            ephemeral_sk,
                            &key_part,
                            cred,
                            key_idx,
                        )?;
                        KeyData::CompositeKey(composite_key)
                    }
                };

                Ok(EncryptedKeyParts {
                    num_key_parts: one_to_zero(*num_shares),
                    key_data: Some(key_data),
                })
            },
        )
        .collect::<Result<Vec<_>, _>>()?;

    Ok(CompositeKey {
        threshold: one_to_zero(cred.threshold),
        key_parts: encrypted_key_parts,
    })
}

fn check_chunk_size(chunk_size: usize) -> anyhow::Result<()> {
    ensure!(chunk_size > 0, "Invalid chunk size: zero");
    ensure!(
        chunk_size <= MAX_CHUNK_SIZE,
        "Invalid chunk size: too large"
    );
    ensure!(
        chunk_size.is_multiple_of(FILE_ALIGNMENT),
        "Invalid chunk size: not divisible by file alignment"
    );
    Ok(())
}

pub struct DecryptedHeader {
    pub codec: Box<dyn StreamConverter>,
    pub chunk_size: usize,
    pub payload_kind: PayloadKind,
}

pub fn encrypt_header(
    opts: &EncryptOptions,
    payload_kind: PayloadKind,
) -> anyhow::Result<(Vec<u8>, Box<dyn StreamConverter>, usize)> {
    let crypto_family = cryptofamily_from_opts(opts);
    let cryptosys = cryptosys_from_proto(&crypto_family)?;

    // Add some uncertainty to the chunk size, while keeping 8-byte alignment. The range size
    // (2 * uncertainty / alignment) is a power of two, so the remainder below is unbiased.
    let mut random_bytes = [0u8; 2];
    cryptosys.fill_random_bytes(&mut random_bytes);
    let chunk_size = DEFAULT_CHUNK_SIZE - DEFAULT_CHUNK_SIZE_UNCERTAINTY
        + (u16::from_le_bytes(random_bytes) as usize
            % (2 * DEFAULT_CHUNK_SIZE_UNCERTAINTY / FILE_ALIGNMENT))
            * FILE_ALIGNMENT;
    check_chunk_size(chunk_size)?;

    let payload_key = cryptosys.aead_keygen();
    let (ephemeral_pk, ephemeral_sk) = cryptosys.generate_keypair();

    // Protected header data. Only Anonymous authentication is supported for now.
    let protected_header = ProtectedHeader {
        plaintext_chunk_size: chunk_size as u64,
        sender_auth_type: SenderAuthType::Anonymous.into(),
        sender_pk: ephemeral_pk.to_vec(),
        payload_kind: payload_kind.into(),
    };

    let protected_header = cryptosys.aead_encrypt_easy(
        &serialize_proto(&protected_header)?,
        &payload_key,
        ENCRYPTED_HEADER_NONCE,
    );

    // Encrypt payload key
    let encrypted_payload_key = encrypt_composite_key(
        &*cryptosys,
        &ephemeral_pk,
        &ephemeral_sk,
        &*payload_key,
        &opts.credential,
        &mut 0,
    )?;

    // Gather all the data and create RypFileHeader protobuf
    let header = RypFileHeader {
        crypto_family,
        ephemeral_pk: ephemeral_pk.to_vec(),
        payload_key: Some(encrypted_payload_key),
        protected_header,
    };
    let serialized_header = serialize_proto(&header)?;
    let header_hash = cryptosys.hash(&serialized_header);

    let codec = Box::new(CryptoSystemAEADCodec::new(
        cryptosys,
        &payload_key,
        &header_hash,
        true,
    ));

    Ok((serialized_header, codec, chunk_size))
}

/// Initially we convert credentials to DecryptorFn-s: functions that try to decrypt the encrypted
/// payload and return either Ok(Some(decrypted_key)) if successful, or Ok(None) if can't decrypt.
/// This additional level of indirection is needed so that we can do an expensive precomputation
/// like password KDF once per file, not for every credential. To ensure nonce uniqueness,
/// DecryptorFn also takes a `key_idx` parameter, which is the sequential index of encrypted key in
/// the composite key tree.
type DecryptorFn<'a> = Box<dyn Fn(&[u8], u32) -> anyhow::Result<Option<Vec<u8>>> + 'a>;

/// Convert credentials to decryptor functions.
fn decryptor_from_credential<'a>(
    cryptosys: &'a dyn CryptoSystem,
    ephemeral_pk: &'a PublicKey,
    credential: &'a Credential,
) -> DecryptorFn<'a> {
    match credential {
        Credential::Password(_) | Credential::SymmetricKey(_) => {
            // Compute secret key for each credential only once, as it can be slow to derive it from password.
            let secret_key = recipient_secret_key(cryptosys, ephemeral_pk, credential);

            Box::new(
                move |encrypted_key: &[u8], key_idx: u32| -> anyhow::Result<Option<Vec<u8>>> {
                    let nonce = recipient_secret_nonce(key_idx);
                    match cryptosys.aead_decrypt_easy(encrypted_key, &secret_key, &nonce) {
                        Ok(res) => Ok(Some(res)),
                        Err(CryptoError::InvalidCiphertext) => Ok(None),
                        Err(err) => Err(err.into()),
                    }
                },
            )
        }
        Credential::PublicKey(_) => {
            panic!("Unexpected public key when decoding");
        }
        Credential::PrivateKey(private_key) => Box::new(
            move |encrypted_key: &[u8], key_idx: u32| -> anyhow::Result<Option<Vec<u8>>> {
                let nonce = recipient_box_nonce(key_idx);
                match cryptosys.box_decrypt_easy(encrypted_key, ephemeral_pk, private_key, &nonce) {
                    Ok(res) => Ok(Some(res)),
                    Err(CryptoError::InvalidCiphertext) => Ok(None),
                    Err(err) => Err(err.into()),
                }
            },
        ),
        Credential::Complex(_) => {
            panic!("Unexpected complex key when decoding");
        }
    }
}

/// Recursively decrypt key parts.
fn decrypt_key_parts<'a>(
    key_parts: &EncryptedKeyParts,
    decryptors: &[DecryptorFn<'a>],
    key_start_idx: &mut u32,
    key_part_start_idx: &mut usize,
) -> anyhow::Result<Vec<(usize, Vec<u8>)>> {
    // 1. Try to decrypt key data blob using credentials (wrapped in decryptors)
    let keydata_opt = match &key_parts.key_data {
        Some(KeyData::EncryptedKeyData(encrypted_key)) => {
            let key_idx = *key_start_idx;
            *key_start_idx += 1;
            decryptors
                .iter()
                .find_map(|decryptor| decryptor(encrypted_key, key_idx).transpose())
                .transpose()?
        }
        Some(KeyData::CompositeKey(composite_key)) => {
            decrypt_composite_key(composite_key, decryptors, key_start_idx)?
        }
        None => bail!("Invalid composite key: no payload"),
    };

    // 2. Split the key data into key parts, if num_key_parts > 1. All parts are of the same size,
    // so we just split the decoded data into `num_key_parts` equal parts.
    // Be sure to keep correct key_part_idx calculations so that Shamir threshold scheme can use it.
    let num_key_parts = usize::try_from(max(key_parts.num_key_parts, 1))
        .map_err(|_| anyhow::anyhow!("Invalid key data length: too many key parts"))?;
    let key_part_idx = *key_part_start_idx;
    *key_part_start_idx = key_part_start_idx
        .checked_add(num_key_parts)
        .ok_or_else(|| anyhow::anyhow!("Invalid key data length: too many key parts"))?;
    Ok(if let Some(key_data) = keydata_opt {
        if num_key_parts == 1 {
            vec![(key_part_idx, key_data)]
        } else {
            ensure!(
                !key_data.is_empty() && key_data.len() % num_key_parts == 0,
                "Invalid key data length: can't be divided evenly into key parts"
            );
            let key_len = key_data.len() / num_key_parts;
            ensure!(key_len > 0, "Invalid key data length: empty key part");
            key_data
                .chunks_exact(key_len)
                .enumerate()
                .map(|(idx, key)| (idx + key_part_idx, key.to_vec()))
                .collect()
        }
    } else {
        vec![]
    })
}

/// Recursively try to decrypt a composite key using provided decryptor functions.
fn decrypt_composite_key<'a>(
    composite_key: &CompositeKey,
    decryptors: &[DecryptorFn<'a>],
    start_key_idx: &mut u32,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut num_key_parts = 0;

    // 1. Try to decrypt as many key parts as possible using our credentials (wrapped by decryptors)
    let mut decrypted_key_parts: Vec<(usize, Vec<u8>)> = vec![];
    for key_parts in &composite_key.key_parts {
        decrypted_key_parts.append(
            decrypt_key_parts(key_parts, decryptors, start_key_idx, &mut num_key_parts)?.as_mut(),
        );
    }

    // 2. Try to reconstruct resulting key using threshold logic.
    let threshold = usize::try_from(composite_key.threshold).unwrap_or(usize::MAX);
    if threshold <= 1 {
        // "OR" operator - any of the key parts can be used directly as the key. We choose the last
        // one, if it exists, for convenience.
        Ok(decrypted_key_parts.pop().map(|(_, key)| key))
    } else if threshold == num_key_parts {
        // "AND" operator - all key parts must be present. To reconstruct the key we use XOR.
        if decrypted_key_parts.len() == threshold {
            ensure!(
                decrypted_key_parts
                    .iter()
                    .all(|(_, part)| part.len() == decrypted_key_parts[0].1.len()),
                "Invalid key data length: key parts have different lengths"
            );
            let mut key = vec![0u8; decrypted_key_parts[0].1.len()];
            for (_, key_part) in decrypted_key_parts {
                xor_vec(&mut key, &key_part);
            }
            Ok(Some(key))
        } else {
            Ok(None)
        }
    } else {
        // N-out-of-M secret sharing case: Use Shamir's Secret sharing
        match shamir::recover_secret(&decrypted_key_parts, threshold) {
            Ok(key) => Ok(Some(key)),
            Err(SecretShareError::NotEnoughShares { .. }) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

pub fn decrypt_header(
    serialized_header: &[u8],
    opts: &DecryptOptions,
) -> anyhow::Result<DecryptedHeader> {
    // Deserialize header protobuf. We trust `prost` library to do it in a secure fashion.
    let header =
        RypFileHeader::decode(serialized_header).context("Error deserializing header protobuf")?;

    let cryptosys = cryptosys_from_proto(&header.crypto_family)?;

    let ephemeral_pk: PublicKey = header
        .ephemeral_pk
        .as_slice()
        .try_into()
        .context("Invalid ephemeral public key")?;

    let payload_key = {
        // Precompute decryptor functions from credentials - some of these are slow (e.g. password
        // derivation) and we don't want to do it multiple times.
        let decryptors: Vec<DecryptorFn> = opts
            .credentials
            .iter()
            .map(|cred| decryptor_from_credential(&*cryptosys, &ephemeral_pk, cred))
            .collect();

        let encrypted_payload_key = &header
            .payload_key
            .ok_or_else(|| anyhow::anyhow!("Invalid header: no payload key"))?;

        // Recursively try to decrypt the payload key using all decryptors in turn.
        decrypt_composite_key(encrypted_payload_key, &decryptors, &mut 0)?
            .ok_or_else(|| anyhow::anyhow!("Invalid or insufficient credentials"))?
    };

    // Main payload key is decrypted, from now on things should be straightforward.
    let payload_key: AEADKey = payload_key
        .as_slice()
        .try_into()
        .context("Invalid payload key")?;

    // Some header data we keep encoded with payload key. Decrypt and deserialize it.
    let protected_header = cryptosys.aead_decrypt_easy(
        &header.protected_header,
        &payload_key,
        ENCRYPTED_HEADER_NONCE,
    )?;
    let protected_header: ProtectedHeader = ProtectedHeader::decode(&*protected_header)
        .context("Error deserializing encrypted header protobuf")?;

    let chunk_size = usize::try_from(protected_header.plaintext_chunk_size)
        .map_err(|_| anyhow::anyhow!("Invalid chunk size: too large"))?;
    check_chunk_size(chunk_size)?;

    // Check sender_auth_type, even though we currently only support anonymous.
    match SenderAuthType::try_from(protected_header.sender_auth_type) {
        Ok(SenderAuthType::Anonymous) => {
            ensure!(
                protected_header.sender_pk == header.ephemeral_pk,
                "Invalid encrypted header protobuf: wrong sender_pk"
            );
        }
        _ => {
            bail!("Unknown sender authentication type. Upgrade ryp?");
        }
    }

    // The generated accessor would turn an unknown value into RAW_BYTES, so check the number itself.
    let payload_kind = PayloadKind::try_from(protected_header.payload_kind)
        .map_err(|_| anyhow::anyhow!("Unknown payload type. Upgrade ryp?"))?;

    // Finally, precompute header hash and create streaming decoder using payload key.
    let header_hash = cryptosys.hash(serialized_header);
    let codec = Box::new(CryptoSystemAEADCodec::new(
        cryptosys,
        &payload_key,
        &header_hash,
        false,
    ));

    Ok(DecryptedHeader {
        codec,
        chunk_size,
        payload_kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decryptor_returning(data: Vec<u8>) -> anyhow::Result<Vec<DecryptorFn<'static>>> {
        Ok(vec![Box::new(move |_, _| Ok(Some(data.clone())))])
    }

    fn encrypted_parts(num_key_parts: u64, data: Vec<u8>) -> EncryptedKeyParts {
        EncryptedKeyParts {
            num_key_parts,
            key_data: Some(KeyData::EncryptedKeyData(data)),
        }
    }

    #[test]
    fn overflowing_num_key_parts_is_error_not_panic() {
        let parts = encrypted_parts(u64::MAX, vec![0u8; 16]);
        let decryptors = decryptor_returning(vec![1u8, 2, 3]).unwrap();
        let err = decrypt_key_parts(&parts, &decryptors, &mut 0, &mut 0).unwrap_err();
        assert!(
            format!("{err:#}").contains("Invalid key data length"),
            "{err:#}"
        );

        let parts = encrypted_parts(u64::MAX, vec![0u8; 16]);
        let decryptors = decryptor_returning(vec![0u8; 32]).unwrap();
        let err = decrypt_key_parts(&parts, &decryptors, &mut 0, &mut 0).unwrap_err();
        assert!(
            format!("{err:#}").contains("Invalid key data length"),
            "{err:#}"
        );
    }

    #[test]
    fn empty_key_data_is_error_not_panic() {
        let parts = encrypted_parts(2, vec![0u8; 16]);
        let decryptors = decryptor_returning(vec![]).unwrap();
        let err = decrypt_key_parts(&parts, &decryptors, &mut 0, &mut 0).unwrap_err();
        assert!(
            format!("{err:#}").contains("Invalid key data length"),
            "{err:#}"
        );
    }

    #[test]
    fn different_length_and_parts_is_error_not_panic() {
        let composite = CompositeKey {
            threshold: 2,
            key_parts: vec![
                encrypted_parts(0, vec![0u8; 16]),
                encrypted_parts(0, vec![1u8; 16]),
            ],
        };
        let decryptors: Vec<DecryptorFn<'static>> = vec![Box::new(|data, _| {
            Ok(Some(vec![7u8; data[0] as usize + 1]))
        })];
        let err = decrypt_composite_key(&composite, &decryptors, &mut 0).unwrap_err();
        assert!(format!("{err:#}").contains("different lengths"), "{err:#}");
    }

    #[test]
    fn overflowing_threshold_is_not_panic() {
        let composite = CompositeKey {
            threshold: u64::MAX,
            key_parts: vec![encrypted_parts(0, vec![0u8; 16])],
        };
        let decryptors = decryptor_returning(vec![0u8; 32]).unwrap();
        assert_eq!(
            decrypt_composite_key(&composite, &decryptors, &mut 0).unwrap(),
            None
        );
    }

    #[test]
    fn zero_chunk_size_is_error() {
        let err = check_chunk_size(0).unwrap_err();
        assert!(format!("{err:#}").contains("Invalid chunk size"), "{err:#}");
    }
}
