//! Pure-Rust `<= 65`-char chunked BIP-350 Bech32m (`0x2bc830a3`, HRP `"ctrk1"`) encoder and fail-closed decoder for [`super`].

use std::collections::BTreeMap;

use crate::error::OfflineKitRefusal;

use super::interface::{
    BECH32M_CHECKSUM_CHARS, BECH32M_CHUNK_DATA_BYTES, BECH32M_CHUNK_HEADER_BYTES, BECH32M_CONST,
    MAX_BECH32M_CHUNKS, MAX_BECH32M_LINE_CHARS, MAX_QR_V16_EC_M_BYTES, OFFLINE_KIT_BECH32M_HRP,
    OfflineKitBech32mDecodeReturn, OfflineKitBech32mEncodeReturn,
};

const BECH32_CHARSET: [u8; 32] = *b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATORS: [u32; 5] = [
    0x3b6a_57b2_u32,
    0x2650_8e6d_u32,
    0x1ea1_19fa_u32,
    0x3d42_33dd_u32,
    0x2a14_62b3_u32,
];

fn polymod(values: &[u8]) -> u32 {
    let mut chk = 1_u32;
    for &value in values {
        let top = chk >> 25_u32;
        chk = ((chk & 0x01ff_ffff_u32) << 5_u32) ^ u32::from(value);
        for (bit_index, &generator) in BECH32_GENERATORS.iter().enumerate() {
            if let Ok(shift) = u32::try_from(bit_index)
                && ((top >> shift) & 1_u32) != 0_u32
            {
                chk ^= generator;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let bytes = hrp.as_bytes();
    let capacity = bytes.len().saturating_mul(2_usize).saturating_add(1_usize);
    let mut out = Vec::with_capacity(capacity);
    for &b in bytes {
        out.push(b >> 5_u8);
    }
    out.push(0_u8);
    for &b in bytes {
        out.push(b & 0x1f_u8);
    }
    out
}

fn create_bech32m_checksum(hrp: &str, data_5bit: &[u8]) -> [u8; BECH32M_CHECKSUM_CHARS] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data_5bit);
    values.extend_from_slice(&[0_u8; BECH32M_CHECKSUM_CHARS]);
    let pmod = polymod(&values) ^ BECH32M_CONST;
    let mut checksum = [0_u8; BECH32M_CHECKSUM_CHARS];
    for (idx, slot) in checksum.iter_mut().enumerate() {
        let rev = BECH32M_CHECKSUM_CHARS
            .saturating_sub(1_usize)
            .saturating_sub(idx);
        let shift = u32::try_from(rev.saturating_mul(5_usize)).unwrap_or(0_u32);
        *slot = u8::try_from((pmod >> shift) & 0x1f_u32).unwrap_or(0_u8);
    }
    checksum
}

fn verify_bech32m_checksum(hrp: &str, data_with_checksum: &[u8]) -> bool {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data_with_checksum);
    polymod(&values) == BECH32M_CONST
}

fn convert_8_to_5(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(8_usize).div_ceil(5_usize));
    let mut acc = 0_u32;
    let mut bits = 0_u32;
    for &byte in bytes {
        acc = (acc << 8_u32) | u32::from(byte);
        bits = bits.saturating_add(8_u32);
        while bits >= 5_u32 {
            bits = bits.saturating_sub(5_u32);
            let group = u8::try_from((acc >> bits) & 0x1f_u32).unwrap_or(0_u8);
            out.push(group);
        }
    }
    if bits > 0_u32 {
        let shift = 5_u32.saturating_sub(bits);
        let group = u8::try_from((acc << shift) & 0x1f_u32).unwrap_or(0_u8);
        out.push(group);
    }
    out
}

fn convert_5_to_8_strict(data_5bit: &[u8]) -> Result<Vec<u8>, OfflineKitRefusal> {
    let mut out = Vec::with_capacity(
        data_5bit
            .len()
            .saturating_mul(5_usize)
            .checked_div(8_usize)
            .unwrap_or(0_usize),
    );
    let mut acc = 0_u32;
    let mut bits = 0_u32;
    for &value in data_5bit {
        if value >= 32_u8 {
            return Err(OfflineKitRefusal::InvalidBech32mEncoding);
        }
        acc = (acc << 5_u32) | u32::from(value);
        bits = bits.saturating_add(5_u32);
        while bits >= 8_u32 {
            bits = bits.saturating_sub(8_u32);
            let byte = u8::try_from((acc >> bits) & 0xff_u32).unwrap_or(0_u8);
            out.push(byte);
        }
    }
    if bits >= 5_u32 {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    if bits > 0_u32 {
        let shift = 8_u32.saturating_sub(bits);
        if ((acc << shift) & 0xff_u32) != 0_u32 {
            return Err(OfflineKitRefusal::InvalidBech32mEncoding);
        }
    }
    Ok(out)
}

fn compute_record_tag(record_bytes: &[u8]) -> [u8; 4] {
    let mut values = hrp_expand(OFFLINE_KIT_BECH32M_HRP);
    values.extend_from_slice(&convert_8_to_5(record_bytes));
    let digest = polymod(&values) ^ BECH32M_CONST;
    digest.to_be_bytes()
}

fn encode_single_bech32m_line(raw_chunk: &[u8]) -> Result<String, OfflineKitRefusal> {
    let data_5bit = convert_8_to_5(raw_chunk);
    let checksum = create_bech32m_checksum(OFFLINE_KIT_BECH32M_HRP, &data_5bit);
    let total_chars = OFFLINE_KIT_BECH32M_HRP
        .len()
        .checked_add(1_usize)
        .and_then(|n| n.checked_add(data_5bit.len()))
        .and_then(|n| n.checked_add(BECH32M_CHECKSUM_CHARS))
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    if total_chars > MAX_BECH32M_LINE_CHARS {
        return Err(OfflineKitRefusal::Bech32mLineLengthExceeded {
            actual_chars: total_chars,
            max_chars: MAX_BECH32M_LINE_CHARS,
        });
    }
    let mut line = String::with_capacity(total_chars);
    line.push_str(OFFLINE_KIT_BECH32M_HRP);
    line.push('1');
    for &val in data_5bit.iter().chain(checksum.iter()) {
        let ch = BECH32_CHARSET
            .get(usize::from(val))
            .copied()
            .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
        line.push(char::from(ch));
    }
    Ok(line)
}

fn decode_bech32_char(byte: u8) -> Option<u8> {
    BECH32_CHARSET
        .iter()
        .position(|&c| c == byte)
        .and_then(|pos| u8::try_from(pos).ok())
}

fn decode_single_bech32m_line(line: &str) -> Result<Vec<u8>, OfflineKitRefusal> {
    if !line.is_ascii() {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    let has_lower = line.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = line.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    let normalized = line.to_ascii_lowercase();
    let sep_pos = normalized
        .rfind('1')
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    let hrp = normalized
        .get(..sep_pos)
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    if hrp != OFFLINE_KIT_BECH32M_HRP {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    let data_start = sep_pos
        .checked_add(1_usize)
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    let data_part = normalized
        .get(data_start..)
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    if data_part.len() < BECH32M_CHECKSUM_CHARS {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    let mut values = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let decoded = decode_bech32_char(b).ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
        values.push(decoded);
    }
    if !verify_bech32m_checksum(OFFLINE_KIT_BECH32M_HRP, &values) {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    let payload_len = values
        .len()
        .checked_sub(BECH32M_CHECKSUM_CHARS)
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    let payload_5bit = values
        .get(..payload_len)
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    convert_5_to_8_strict(payload_5bit)
}

fn encode_chunked_bech32m_internal(record_bytes: &[u8]) -> OfflineKitBech32mEncodeReturn {
    let total_chunks_usize = record_bytes.len().div_ceil(BECH32M_CHUNK_DATA_BYTES);
    let total_chunks_u16 =
        u16::try_from(total_chunks_usize).map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    if total_chunks_u16 == 0_u16 || total_chunks_u16 > MAX_BECH32M_CHUNKS {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    let total_chunks_u8 =
        u8::try_from(total_chunks_u16).map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    let record_tag = compute_record_tag(record_bytes);

    let mut lines = Vec::with_capacity(total_chunks_usize);
    for (idx, chunk) in record_bytes.chunks(BECH32M_CHUNK_DATA_BYTES).enumerate() {
        let chunk_index =
            u8::try_from(idx).map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
        let raw_len = BECH32M_CHUNK_HEADER_BYTES
            .checked_add(chunk.len())
            .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
        let mut raw_chunk = Vec::with_capacity(raw_len);
        raw_chunk.push(chunk_index);
        raw_chunk.push(total_chunks_u8);
        raw_chunk.extend_from_slice(&record_tag);
        raw_chunk.extend_from_slice(chunk);
        lines.push(encode_single_bech32m_line(&raw_chunk)?);
    }
    Ok(lines)
}

/// Encodes `1..=MAX_QR_V16_EC_M_BYTES` bytes into `<= 65`-char lowercase BIP-350 Bech32m chunks bound by a full-record `record_tag` (`IW-05`, `XA-01`, `CR-07`).
pub fn encode_chunked_bech32m_lines(record_bytes: &[u8]) -> OfflineKitBech32mEncodeReturn {
    if record_bytes.is_empty() {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    if record_bytes.len() > MAX_QR_V16_EC_M_BYTES {
        return Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: record_bytes.len(),
            max_bytes: MAX_QR_V16_EC_M_BYTES,
        });
    }
    encode_chunked_bech32m_internal(record_bytes)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn encode_chunked_bech32m_lines_for_test_payload(
    record_bytes: &[u8],
) -> OfflineKitBech32mEncodeReturn {
    encode_chunked_bech32m_internal(record_bytes)
}

/// Decodes and reassembles untrusted chunked BIP-350 Bech32m lines fail-closed, enforcing line length (`<= 65`), chunk count (`<= 32`), BIP-350 checksums, single-case HRP, header consistency, completeness, QR v16 EC M capacity (`<= 450`), and full-record `record_tag` (`IW-05`, `XA-01`).
pub fn decode_chunked_bech32m_lines(lines: &[&str]) -> OfflineKitBech32mDecodeReturn {
    if lines.is_empty() {
        return Err(OfflineKitRefusal::IncompleteBech32mSequence {
            expected_chunks: 1_u16,
            observed_chunks: 0_u16,
        });
    }
    for &line in lines {
        if line.len() > MAX_BECH32M_LINE_CHARS {
            return Err(OfflineKitRefusal::Bech32mLineLengthExceeded {
                actual_chars: line.len(),
                max_chars: MAX_BECH32M_LINE_CHARS,
            });
        }
    }
    if lines.len() > usize::from(MAX_BECH32M_CHUNKS) {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }

    let mut expected_total_chunks: Option<u8> = None;
    let mut expected_record_tag: Option<[u8; 4]> = None;
    let mut chunks: BTreeMap<u8, Vec<u8>> = BTreeMap::new();

    for &line in lines {
        let raw_chunk = decode_single_bech32m_line(line)?;
        if raw_chunk.len() <= BECH32M_CHUNK_HEADER_BYTES {
            return Err(OfflineKitRefusal::InvalidBech32mEncoding);
        }
        let chunk_index = *raw_chunk
            .first()
            .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
        let total_chunks = *raw_chunk
            .get(1)
            .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
        let tag_slice = raw_chunk
            .get(2..BECH32M_CHUNK_HEADER_BYTES)
            .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
        let record_tag: [u8; 4] = tag_slice
            .try_into()
            .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
        let payload = raw_chunk
            .get(BECH32M_CHUNK_HEADER_BYTES..)
            .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;

        if total_chunks == 0_u8
            || u16::from(total_chunks) > MAX_BECH32M_CHUNKS
            || chunk_index >= total_chunks
            || payload.is_empty()
        {
            return Err(OfflineKitRefusal::InvalidBech32mEncoding);
        }
        match expected_total_chunks {
            Some(prev_total) if prev_total != total_chunks => {
                return Err(OfflineKitRefusal::InvalidBech32mEncoding);
            }
            None => expected_total_chunks = Some(total_chunks),
            Some(_) => {}
        }
        match expected_record_tag {
            Some(prev_tag) if prev_tag != record_tag => {
                return Err(OfflineKitRefusal::InvalidBech32mEncoding);
            }
            None => expected_record_tag = Some(record_tag),
            Some(_) => {}
        }
        if chunks.insert(chunk_index, payload.to_vec()).is_some() {
            return Err(OfflineKitRefusal::InvalidBech32mEncoding);
        }
    }

    let total_chunks = expected_total_chunks.ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    let record_tag = expected_record_tag.ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    let observed_chunks =
        u16::try_from(chunks.len()).map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    let expected_chunks = u16::from(total_chunks);
    if observed_chunks < expected_chunks {
        return Err(OfflineKitRefusal::IncompleteBech32mSequence {
            expected_chunks,
            observed_chunks,
        });
    }

    let mut reassembled = Vec::new();
    for index in 0_u8..total_chunks {
        let piece = chunks
            .get(&index)
            .ok_or(OfflineKitRefusal::IncompleteBech32mSequence {
                expected_chunks,
                observed_chunks,
            })?;
        reassembled.extend_from_slice(piece);
    }

    if reassembled.len() > MAX_QR_V16_EC_M_BYTES {
        return Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: reassembled.len(),
            max_bytes: MAX_QR_V16_EC_M_BYTES,
        });
    }
    if compute_record_tag(&reassembled) != record_tag {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    Ok(reassembled)
}
