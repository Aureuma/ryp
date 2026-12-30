use std::convert::TryInto;

use anyhow::bail;

use crate::crypto::{
    AEAD_MAC_LEN, AEAD_NONCE_LEN, AEADKey, AEADMac, AEADNonce, CryptoSystem, HASH_OUTPUT_LEN,
    HashOutput,
};
use crate::stream_pipeline::{Chunk, ChunkConfig, StreamConverter};

const CHUNK_NONCE: &AEADNonce = b"rych########"; // ######## will be replaced with 64-bit chunk_idx
const CHUNK_IDX_POS: usize = AEAD_NONCE_LEN - std::mem::size_of::<u64>(); // Put chunk index in the last 8 bytes.

pub struct CryptoSystemAEADCodec {
    cryptosys: Box<dyn CryptoSystem>,
    payload_key: AEADKey,
    header_hash: HashOutput,
    is_encrypting: bool,
}

impl CryptoSystemAEADCodec {
    pub fn new(
        cryptosys: Box<dyn CryptoSystem>,
        payload_key: &AEADKey,
        header_hash: &HashOutput,
        is_encrypting: bool,
    ) -> Self {
        CryptoSystemAEADCodec {
            cryptosys,
            payload_key: *payload_key,
            header_hash: *header_hash,
            is_encrypting,
        }
    }
}

impl StreamConverter for CryptoSystemAEADCodec {
    fn get_chunk_config(&self) -> ChunkConfig {
        ChunkConfig {
            input_chunk_asize: if self.is_encrypting { 0 } else { AEAD_MAC_LEN },
            output_chunk_asize: if self.is_encrypting { AEAD_MAC_LEN } else { 0 },
        }
    }

    fn convert_chunk(&mut self, mut chunk: Chunk) -> anyhow::Result<Chunk> {
        let mut authed_data = [0u8; HASH_OUTPUT_LEN + 1];
        authed_data[..HASH_OUTPUT_LEN].copy_from_slice(&self.header_hash);
        authed_data[HASH_OUTPUT_LEN] = chunk.is_last_chunk as u8;

        let mut nonce: AEADNonce = *CHUNK_NONCE;
        nonce[CHUNK_IDX_POS..].copy_from_slice(&chunk.chunk_idx.to_le_bytes());

        if self.is_encrypting {
            chunk.buffer.resize(chunk.buffer.len() + AEAD_MAC_LEN, 0);
        }
        if !self.is_encrypting && chunk.buffer.len() < AEAD_MAC_LEN {
            bail!("Encrypted data is corrupt");
        }
        let message_len = chunk.buffer.len() - AEAD_MAC_LEN;
        let (message, mac) = chunk.buffer.split_at_mut(message_len);
        let mac: &mut AEADMac = mac.try_into().unwrap();

        if self.is_encrypting {
            self.cryptosys
                .aead_encrypt(message, &authed_data, &self.payload_key, &nonce, mac);
        } else {
            self.cryptosys
                .aead_decrypt(message, &authed_data, &self.payload_key, &nonce, mac)
                .map_err(|_| anyhow::anyhow!("Encrypted data is corrupt"))?;
        }
        if !self.is_encrypting {
            chunk.buffer.truncate(message_len);
        }
        Ok(chunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::instantiate_crypto_system;

    #[test]
    fn truncated_last_chunk_is_error_not_panic() {
        let cryptosys = instantiate_crypto_system(Default::default()).unwrap();
        let mut codec = CryptoSystemAEADCodec::new(
            cryptosys,
            &AEADKey::default(),
            &HashOutput::default(),
            false,
        );
        for len in [0usize, 1, AEAD_MAC_LEN - 1] {
            let chunk = Chunk {
                buffer: vec![0u8; len],
                is_last_chunk: true,
                chunk_idx: 0,
            };
            let err = codec.convert_chunk(chunk).unwrap_err();
            assert!(
                format!("{err:#}").contains("Encrypted data is corrupt"),
                "{err:#}"
            );
        }
    }
}
