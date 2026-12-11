use crate::error::{TraceVaultError, VaultResult};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

/// Magic header for TraceVault XChaCha20-Poly1305 encrypted files.
/// Format:
///   [0..8]   Magic: b"TVENC001"
///   [8..32]  24-byte base random nonce
///   [32..36] Chunk plaintext size (u32 LE, default 65536)
///   [36..]   Sequence of chunks: [u32 LE ciphertext_len][ciphertext + 16-byte Poly1305 tag]
/// Each chunk uses nonce = base_nonce XOR (chunk_index || final_flag) and AAD = file_aad || chunk_index || final_flag,
/// preventing truncation, reordering, or cross-context transplantation attacks.
const MAGIC: &[u8; 8] = b"TVENC001";
const CHUNK_SIZE: usize = 64 * 1024;

pub fn encrypt_bytes(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> VaultResult<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| TraceVaultError::Crypto("Authenticated encryption failed".into()))?;

    let mut out = Vec::with_capacity(24 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_bytes(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> VaultResult<Vec<u8>> {
    if blob.len() < 24 + 16 {
        return Err(TraceVaultError::Crypto(
            "Ciphertext truncated or malformed".into(),
        ));
    }
    let (nonce_bytes, ciphertext) = blob.split_at(24);
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(nonce_bytes);

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| TraceVaultError::Crypto("Authenticated decryption failed".into()))
}

fn derive_chunk_nonce(base_nonce: &[u8; 24], chunk_index: u64, is_final: bool) -> XNonce {
    let mut n = *base_nonce;
    let idx_bytes = chunk_index.to_le_bytes();
    for i in 0..8 {
        n[i] ^= idx_bytes[i];
    }
    if is_final {
        n[23] ^= 0xFF;
    }
    *XNonce::from_slice(&n)
}

fn build_chunk_aad(file_aad: &[u8], chunk_index: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(file_aad.len() + 9);
    aad.extend_from_slice(file_aad);
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(if is_final { 1 } else { 0 });
    aad
}

/// Encrypt a file to an output path using chunked XChaCha20-Poly1305.
/// Returns `(plaintext_sha256_hex, plaintext_size_bytes, encrypted_size_bytes)`.
pub fn encrypt_file(
    key: &[u8; 32],
    src_path: &Path,
    dst_path: &Path,
    file_aad: &[u8],
) -> VaultResult<(String, u64, u64)> {
    let mut src = File::open(src_path)?;
    let mut dst = File::create(dst_path)?;

    let mut base_nonce = [0u8; 24];
    OsRng.fill_bytes(&mut base_nonce);

    dst.write_all(MAGIC)?;
    dst.write_all(&base_nonce)?;
    dst.write_all(&(CHUNK_SIZE as u32).to_le_bytes())?;

    let cipher = XChaCha20Poly1305::new(key.into());
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut next_buf = vec![0u8; CHUNK_SIZE];
    let mut chunk_index: u64 = 0;
    let mut total_plain: u64 = 0;
    let mut total_enc: u64 = 8 + 24 + 4;

    let mut cur_len = read_full(&mut src, &mut buf)?;
    if cur_len == 0 {
        // Empty file still produces one authenticated final chunk
        let nonce = derive_chunk_nonce(&base_nonce, 0, true);
        let aad = build_chunk_aad(file_aad, 0, true);
        let ct = cipher
            .encrypt(&nonce, Payload { msg: &[], aad: &aad })
            .map_err(|_| TraceVaultError::Crypto("File chunk encryption failed".into()))?;
        dst.write_all(&(ct.len() as u32).to_le_bytes())?;
        dst.write_all(&ct)?;
        total_enc += 4 + ct.len() as u64;
    } else {
        loop {
            let next_len = read_full(&mut src, &mut next_buf)?;
            let is_final = next_len == 0;

            let plain_slice = &buf[..cur_len];
            hasher.update(plain_slice);
            total_plain += cur_len as u64;

            let nonce = derive_chunk_nonce(&base_nonce, chunk_index, is_final);
            let aad = build_chunk_aad(file_aad, chunk_index, is_final);
            let ct = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plain_slice,
                        aad: &aad,
                    },
                )
                .map_err(|_| TraceVaultError::Crypto("File chunk encryption failed".into()))?;

            dst.write_all(&(ct.len() as u32).to_le_bytes())?;
            dst.write_all(&ct)?;
            total_enc += 4 + ct.len() as u64;

            if is_final {
                break;
            }
            std::mem::swap(&mut buf, &mut next_buf);
            cur_len = next_len;
            chunk_index += 1;
        }
    }

    dst.sync_all()?;
    let sha256_hex = hex::encode(hasher.finalize());
    Ok((sha256_hex, total_plain, total_enc))
}

/// Decrypt an encrypted file into memory (for small-to-medium media preview or verification).
pub fn decrypt_file_to_vec(
    key: &[u8; 32],
    enc_path: &Path,
    file_aad: &[u8],
) -> VaultResult<Vec<u8>> {
    let mut out = Vec::new();
    decrypt_file_to_writer(key, enc_path, &mut out, file_aad)?;
    Ok(out)
}

/// Decrypt an encrypted file to a destination path.
pub fn decrypt_file_to_path(
    key: &[u8; 32],
    enc_path: &Path,
    dst_path: &Path,
    file_aad: &[u8],
) -> VaultResult<String> {
    let mut dst = File::create(dst_path)?;
    let sha = decrypt_file_to_writer(key, enc_path, &mut dst, file_aad)?;
    dst.sync_all()?;
    Ok(sha)
}

/// Stream-decrypt an encrypted file and compute the plaintext SHA-256 without loading the whole file in memory.
pub fn decrypt_file_to_writer<W: Write>(
    key: &[u8; 32],
    enc_path: &Path,
    writer: &mut W,
    file_aad: &[u8],
) -> VaultResult<String> {
    let mut src = File::open(enc_path)?;
    let mut magic = [0u8; 8];
    src.read_exact(&mut magic)
        .map_err(|_| TraceVaultError::Crypto("Invalid encrypted file header".into()))?;
    if &magic != MAGIC {
        return Err(TraceVaultError::Crypto(
            "Unrecognized encrypted file magic".into(),
        ));
    }

    let mut base_nonce = [0u8; 24];
    src.read_exact(&mut base_nonce)?;
    let mut chunk_size_bytes = [0u8; 4];
    src.read_exact(&mut chunk_size_bytes)?;
    let max_chunk = u32::from_le_bytes(chunk_size_bytes) as usize;
    if max_chunk == 0 || max_chunk > 16 * 1024 * 1024 {
        return Err(TraceVaultError::Crypto("Invalid chunk size in header".into()));
    }

    let cipher = XChaCha20Poly1305::new(key.into());
    let mut hasher = Sha256::new();
    let mut chunk_index: u64 = 0;
    let mut saw_final = false;

    loop {
        let mut len_buf = [0u8; 4];
        match src.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                if saw_final {
                    break;
                } else {
                    return Err(TraceVaultError::Crypto(
                        "Encrypted file truncated before final chunk".into(),
                    ));
                }
            }
            Err(e) => return Err(e.into()),
        }

        if saw_final {
            return Err(TraceVaultError::Crypto(
                "Trailing data after final authenticated chunk".into(),
            ));
        }

        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len < 16 || ct_len > max_chunk + 16 {
            return Err(TraceVaultError::Crypto("Invalid chunk ciphertext length".into()));
        }

        let mut ct = vec![0u8; ct_len];
        src.read_exact(&mut ct)?;

        // Try non-final first; if that fails, try final chunk authentication.
        let nonce_mid = derive_chunk_nonce(&base_nonce, chunk_index, false);
        let aad_mid = build_chunk_aad(file_aad, chunk_index, false);
        if let Ok(pt) = cipher.decrypt(&nonce_mid, Payload { msg: &ct, aad: &aad_mid }) {
            hasher.update(&pt);
            writer.write_all(&pt)?;
            chunk_index += 1;
            continue;
        }

        let nonce_fin = derive_chunk_nonce(&base_nonce, chunk_index, true);
        let aad_fin = build_chunk_aad(file_aad, chunk_index, true);
        let pt = cipher
            .decrypt(&nonce_fin, Payload { msg: &ct, aad: &aad_fin })
            .map_err(|_| {
                TraceVaultError::Crypto("File chunk decryption/authentication failed".into())
            })?;

        hasher.update(&pt);
        writer.write_all(&pt)?;
        saw_final = true;
    }

    Ok(hex::encode(hasher.finalize()))
}

pub fn sha256_file(path: &Path) -> VaultResult<(String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), size))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = reader.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}
