//! Streamed `NIST SP 800-185` `KMAC256` content-integrity digests, metadata key hashing, hex encoding, and zeroizing scrub helpers for [`super`].

use std::io::Read;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, MAX_DIGEST_CONTEXT_BYTE_LENGTH,
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use zeroize::Zeroizing;

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase, OsIoFailureParams};

use super::interface::{
    OS_FILESYSTEM_INTEGRITY_CUSTOMIZATION, OS_FILESYSTEM_INTEGRITY_FINAL_CUSTOMIZATION,
};

const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

const OS_FILESYSTEM_INTEGRITY_ANCHOR: [u8; 32] = [
    0x43, 0x54, 0x2D, 0x4F, 0x53, 0x46, 0x53, 0x2D, 0x49, 0x4E, 0x54, 0x45, 0x47, 0x52, 0x49, 0x54,
    0x59, 0x2D, 0x41, 0x4E, 0x43, 0x48, 0x4F, 0x52, 0x2D, 0x56, 0x31, 0x2D, 0x30, 0x30, 0x30, 0x31,
];

fn integrity_anchor() -> Result<SecretWrapper, OsFilesystemFailureDetail> {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: OS_FILESYSTEM_INTEGRITY_ANCHOR.len(),
        },
        secret_bytes: OS_FILESYSTEM_INTEGRITY_ANCHOR.to_vec(),
    })
    .map_err(OsFilesystemFailureDetail::SecretWrapper)
}

/// Computes the deterministic `64`-byte streamed `KMAC256` content-integrity digest over `bytes` using [`SecretWrapper::keyed_digest`].
pub(super) fn compute_slice_integrity_digest(
    bytes: &[u8],
) -> Result<[u8; KEYED_DIGEST_BYTE_LENGTH], OsFilesystemFailureDetail> {
    let anchor = integrity_anchor()?;
    let mut acc = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for chunk in bytes.chunks(MAX_DIGEST_CONTEXT_BYTE_LENGTH) {
        let digest = anchor
            .keyed_digest(KeyedDigestParams {
                digest_key: &acc,
                customization: OS_FILESYSTEM_INTEGRITY_CUSTOMIZATION,
                context: chunk,
            })
            .map_err(OsFilesystemFailureDetail::SecretWrapper)?;
        acc = digest.bytes;
    }
    let total_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let final_digest = anchor
        .keyed_digest(KeyedDigestParams {
            digest_key: &acc,
            customization: OS_FILESYSTEM_INTEGRITY_FINAL_CUSTOMIZATION,
            context: &total_bytes.to_le_bytes(),
        })
        .map_err(OsFilesystemFailureDetail::SecretWrapper)?;
    Ok(final_digest.bytes)
}

/// Parameters controlling bounded streaming integrity digest calculation from a [`Read`] source.
pub(super) struct StreamDigestParams {
    pub(super) phase: OsFilesystemPhase,
    pub(super) max_bytes: u64,
}

/// Streams bytes from `reader` through a zeroizing `64 KiB` chunk buffer, enforcing `params.max_bytes` and computing the `64`-byte `KMAC256` content-integrity digest.
pub(super) fn compute_reader_integrity_digest<R: Read>(
    reader: &mut R,
    params: StreamDigestParams,
    mut optional_collector: Option<&mut Zeroizing<Vec<u8>>>,
) -> Result<(u64, [u8; KEYED_DIGEST_BYTE_LENGTH]), OsFilesystemFailureDetail> {
    let anchor = integrity_anchor()?;
    let mut acc = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    let mut chunk_buf = Zeroizing::new(vec![0_u8; MAX_DIGEST_CONTEXT_BYTE_LENGTH]);
    let mut total_bytes = 0_u64;

    loop {
        let read_count = match reader.read(chunk_buf.as_mut_slice()) {
            Ok(count) => count,
            Err(io_err) if io_err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(io_err) => {
                return Err(OsFilesystemFailureDetail::from_io_error(
                    OsIoFailureParams {
                        phase: params.phase,
                        io_error: &io_err,
                    },
                ));
            }
        };
        if read_count == 0 {
            break;
        }
        let read_u64 = u64::try_from(read_count).unwrap_or(u64::MAX);
        total_bytes = total_bytes.saturating_add(read_u64);
        if total_bytes > params.max_bytes {
            return Err(OsFilesystemFailureDetail::ReadEntryExceedsMaxIo {
                actual_bytes: total_bytes,
                max_io_bytes: params.max_bytes,
            });
        }
        let slice = &chunk_buf[..read_count];
        let digest = anchor
            .keyed_digest(KeyedDigestParams {
                digest_key: &acc,
                customization: OS_FILESYSTEM_INTEGRITY_CUSTOMIZATION,
                context: slice,
            })
            .map_err(OsFilesystemFailureDetail::SecretWrapper)?;
        acc = digest.bytes;
        if let Some(collector) = optional_collector.as_deref_mut() {
            collector.extend_from_slice(slice);
        }
    }

    let final_digest = anchor
        .keyed_digest(KeyedDigestParams {
            digest_key: &acc,
            customization: OS_FILESYSTEM_INTEGRITY_FINAL_CUSTOMIZATION,
            context: &total_bytes.to_le_bytes(),
        })
        .map_err(OsFilesystemFailureDetail::SecretWrapper)?;
    Ok((total_bytes, final_digest.bytes))
}

/// Computes a deterministic `64`-character lowercase hex filename key for a `.adapter-meta/` logical key.
pub(super) fn compute_metadata_key_hex(
    logical_key: &str,
) -> Result<String, OsFilesystemFailureDetail> {
    let digest = compute_slice_integrity_digest(logical_key.as_bytes())?;
    Ok(encode_hex_lower(&digest[..32]))
}

/// Encodes `bytes` as lowercase ASCII hexadecimal without bare integer casts.
#[must_use]
pub(super) fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4_u8);
        let lo = usize::from(byte & 0x0F_u8);
        if let Some(&ch) = HEX_LOWER.get(hi) {
            out.push(char::from(ch));
        }
        if let Some(&ch) = HEX_LOWER.get(lo) {
            out.push(char::from(ch));
        }
    }
    out
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10_u8)),
        _ => None,
    }
}

/// Decodes a lowercase ASCII hexadecimal string of exact length `2 * N` into `[u8; N]`.
#[must_use]
pub(super) fn decode_hex_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let raw = hex.as_bytes();
    if raw.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0_u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pos = idx.checked_mul(2)?;
        let hi = decode_hex_nibble(*raw.get(pos)?)?;
        let lo = decode_hex_nibble(*raw.get(pos.checked_add(1)?)?)?;
        *slot = (hi << 4_u8) | lo;
    }
    Some(out)
}
