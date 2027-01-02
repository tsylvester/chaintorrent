//! Test-support owned-object `Overrides` and `build_*` builders for `Canonical512WordCodec` and `BS33`
//! endian-boundary value types.

#![allow(clippy::expect_used)]

use super::interface_bs33::{
    Canonical512WordCodec, Canonical512WordCodecConstructorParams, LittleEndianU64Coeffs,
    LittleEndianU64CoeffsConstructorParams, MerkleU64LeLength, MerkleU64LeLengthConstructorParams,
    QRVM_WORD_BYTES, QrvmUint512U64SuccessReturn, QrvmUint512Word,
    QrvmUint512WordConstructorParams,
};

/// Override fields for `build_canonical_512_word_codec_constructor_params` and `build_canonical_512_word_codec`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Canonical512WordCodecConstructorParamsOverrides;

/// Builds `Canonical512WordCodecConstructorParams`.
pub fn build_canonical_512_word_codec_constructor_params(
    _overrides: Canonical512WordCodecConstructorParamsOverrides,
) -> Canonical512WordCodecConstructorParams {
    Canonical512WordCodecConstructorParams
}

/// Builds a real `Canonical512WordCodec` instance via `Canonical512WordCodec::new`.
pub fn build_canonical_512_word_codec(
    overrides: Canonical512WordCodecConstructorParamsOverrides,
) -> Canonical512WordCodec {
    Canonical512WordCodec::new(build_canonical_512_word_codec_constructor_params(overrides))
}

/// Override fields for `build_qrvm_uint512_word_constructor_params` and `build_qrvm_uint512_word`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QrvmUint512WordConstructorParamsOverrides {
    /// Optional replacement for `big_endian_bytes`.
    pub big_endian_bytes: Option<Vec<u8>>,
    /// Optional replacement for `require_u64_range`.
    pub require_u64_range: Option<bool>,
}

/// Builds valid `QrvmUint512WordConstructorParams` (`64`-byte zero-high-padded big-endian `42_u64` by default).
pub fn build_qrvm_uint512_word_constructor_params(
    overrides: QrvmUint512WordConstructorParamsOverrides,
) -> QrvmUint512WordConstructorParams {
    let big_endian_bytes = overrides.big_endian_bytes.unwrap_or_else(|| {
        let mut raw = vec![0_u8; QRVM_WORD_BYTES];
        raw[56..64].copy_from_slice(&42_u64.to_be_bytes());
        raw
    });
    QrvmUint512WordConstructorParams {
        big_endian_bytes,
        require_u64_range: overrides.require_u64_range.unwrap_or(true),
    }
}

/// Builds a real validated `QrvmUint512Word` instance via `QrvmUint512Word::try_new`.
pub fn build_qrvm_uint512_word(
    overrides: QrvmUint512WordConstructorParamsOverrides,
) -> QrvmUint512Word {
    QrvmUint512Word::try_new(build_qrvm_uint512_word_constructor_params(overrides))
        .expect("built QrvmUint512WordConstructorParams satisfy QrvmUint512Word invariants")
}

/// Override fields for `build_qrvm_uint512_u64_success_return`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QrvmUint512U64SuccessReturnOverrides {
    /// Optional replacement for `value`.
    pub value: Option<u64>,
}

/// Builds `QrvmUint512U64SuccessReturn`.
pub fn build_qrvm_uint512_u64_success_return(
    overrides: QrvmUint512U64SuccessReturnOverrides,
) -> QrvmUint512U64SuccessReturn {
    QrvmUint512U64SuccessReturn {
        value: overrides.value.unwrap_or(42),
    }
}

/// Override fields for `build_merkle_u64_le_length_constructor_params` and `build_merkle_u64_le_length`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleU64LeLengthConstructorParamsOverrides {
    /// Optional replacement for `little_endian_bytes`.
    pub little_endian_bytes: Option<Vec<u8>>,
}

/// Builds valid `MerkleU64LeLengthConstructorParams` (`8`-byte `u64le` `1024_u64` by default).
pub fn build_merkle_u64_le_length_constructor_params(
    overrides: MerkleU64LeLengthConstructorParamsOverrides,
) -> MerkleU64LeLengthConstructorParams {
    MerkleU64LeLengthConstructorParams {
        little_endian_bytes: overrides
            .little_endian_bytes
            .unwrap_or_else(|| 1024_u64.to_le_bytes().to_vec()),
    }
}

/// Builds a real validated `MerkleU64LeLength` instance via `MerkleU64LeLength::try_new`.
pub fn build_merkle_u64_le_length(
    overrides: MerkleU64LeLengthConstructorParamsOverrides,
) -> MerkleU64LeLength {
    MerkleU64LeLength::try_new(build_merkle_u64_le_length_constructor_params(overrides))
        .expect("built MerkleU64LeLengthConstructorParams satisfy MerkleU64LeLength invariants")
}

/// Override fields for `build_little_endian_u64_coeffs_constructor_params` and `build_little_endian_u64_coeffs`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LittleEndianU64CoeffsConstructorParamsOverrides {
    /// Optional replacement for `modulus`.
    pub modulus: Option<u64>,
    /// Optional replacement for `little_endian_bytes`.
    pub little_endian_bytes: Option<Vec<u8>>,
}

/// Builds valid `LittleEndianU64CoeffsConstructorParams` (`modulus = 8_380_417` with two canonical `u64le` coefficients).
pub fn build_little_endian_u64_coeffs_constructor_params(
    overrides: LittleEndianU64CoeffsConstructorParamsOverrides,
) -> LittleEndianU64CoeffsConstructorParams {
    let modulus = overrides.modulus.unwrap_or(8_380_417);
    let little_endian_bytes = overrides.little_endian_bytes.unwrap_or_else(|| {
        let mut buf = Vec::with_capacity(16);
        buf.extend_from_slice(&0_u64.to_le_bytes());
        buf.extend_from_slice(&1_u64.min(modulus.saturating_sub(1)).to_le_bytes());
        buf
    });
    LittleEndianU64CoeffsConstructorParams {
        modulus,
        little_endian_bytes,
    }
}

/// Builds a real validated `LittleEndianU64Coeffs` instance via `LittleEndianU64Coeffs::try_new`.
pub fn build_little_endian_u64_coeffs(
    overrides: LittleEndianU64CoeffsConstructorParamsOverrides,
) -> LittleEndianU64Coeffs {
    LittleEndianU64Coeffs::try_new(build_little_endian_u64_coeffs_constructor_params(overrides))
        .expect(
            "built LittleEndianU64CoeffsConstructorParams satisfy LittleEndianU64Coeffs invariants",
        )
}
