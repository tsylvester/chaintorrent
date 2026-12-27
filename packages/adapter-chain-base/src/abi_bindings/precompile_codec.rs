//! Four-slot `EIP-2537` (`BLS12-381`), `EIP-196`/`197` (`BN254`), and `RIP-7212` (`P-256`) precompile wire codecs for [`super`].

use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::bn254_arkworks::{
    Bn254ArkworksPairingCapability, Bn254ArkworksPairingCapabilityConstructorParams,
};
use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES, DecodePointParams,
    DecodeScalarParams, EncodePointParams, EncodeScalarParams, EncodedPointPayload,
    GroupInspectPayload, IPairingCapability, IdentityPointPolicy, MAX_PAIRING_PRODUCT_PAIRS,
    SCALAR_CANONICAL_BYTES, ScalarInspectPayload, ScalarZeroPolicy, SourceGroupEncodingFormat,
};

use super::interface::{BaseAbiBindingError, BasePairingPrecompileKind, RIP7212_P256_INPUT_BYTES};
use super::interface_codecs::{
    BasePrecompileCodecDeps, BasePrecompileDecodeParams, BasePrecompileDecodePayload,
    BasePrecompileDecodeReturn, BasePrecompileEncodeParams, BasePrecompileEncodePayload,
    BasePrecompileEncodeReturn, DecodedBasePrecompileReturn, EncodedBasePrecompileCall,
    Rip7212P256AttestationInput,
};

/// Canonical big-endian `P-256` base-field prime `p`.
const P256_FIELD_P_BE: [u8; SCALAR_CANONICAL_BYTES] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Canonical big-endian `P-256` prime subgroup order `n`.
const P256_ORDER_N_BE: [u8; SCALAR_CANONICAL_BYTES] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

fn bls12_capability(
    kind: BasePairingPrecompileKind,
    payload_byte_length: usize,
) -> Result<Bls12_381ArkworksCapability, BaseAbiBindingError> {
    Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams).map_err(|source| {
        BaseAbiBindingError::PairingPrecompile {
            kind,
            payload_byte_length,
            source,
        }
    })
}

fn bn254_capability(
    kind: BasePairingPrecompileKind,
    payload_byte_length: usize,
) -> Result<Bn254ArkworksPairingCapability, BaseAbiBindingError> {
    Bn254ArkworksPairingCapability::try_new(Bn254ArkworksPairingCapabilityConstructorParams)
        .map_err(|source| BaseAbiBindingError::PairingPrecompile {
            kind,
            payload_byte_length,
            source,
        })
}

fn validate_batch_len(actual: usize) -> Result<(), BaseAbiBindingError> {
    if actual == 0 || actual > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
            actual_value: u64::try_from(actual).unwrap_or(u64::MAX),
            max_allowed: u64::try_from(MAX_PAIRING_PRODUCT_PAIRS).unwrap_or(32),
            payload_byte_length: 0,
        });
    }
    Ok(())
}

fn is_all_zero_32(bytes: &[u8; SCALAR_CANONICAL_BYTES]) -> bool {
    bytes.iter().all(|&b| b == 0_u8)
}

fn is_strictly_less_be(
    value: &[u8; SCALAR_CANONICAL_BYTES],
    modulus: &[u8; SCALAR_CANONICAL_BYTES],
) -> bool {
    value < modulus
}

fn validate_rip7212_input(input: &Rip7212P256AttestationInput) -> Result<(), BaseAbiBindingError> {
    let invalid = is_all_zero_32(&input.message_hash)
        || is_all_zero_32(&input.r)
        || is_all_zero_32(&input.s)
        || is_all_zero_32(&input.public_key_x)
        || is_all_zero_32(&input.public_key_y)
        || !is_strictly_less_be(&input.r, &P256_ORDER_N_BE)
        || !is_strictly_less_be(&input.s, &P256_ORDER_N_BE)
        || !is_strictly_less_be(&input.public_key_x, &P256_FIELD_P_BE)
        || !is_strictly_less_be(&input.public_key_y, &P256_FIELD_P_BE);
    if invalid {
        return Err(BaseAbiBindingError::Rip7212AttestationInputInvalid {
            payload_byte_length: RIP7212_P256_INPUT_BYTES,
        });
    }
    Ok(())
}

fn encode_bls12_g1(
    cap: &Bls12_381ArkworksCapability,
    kind: BasePairingPrecompileKind,
    raw: &[u8],
) -> Result<Vec<u8>, BaseAbiBindingError> {
    let point = cap
        .decode_g1(
            DecodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
                identity_policy: IdentityPointPolicy::Allow,
            },
            EncodedPointPayload { bytes: raw },
        )
        .map_err(|source| BaseAbiBindingError::PairingPrecompile {
            kind,
            payload_byte_length: raw.len(),
            source,
        })?;
    Ok(cap
        .encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload { element: &point },
        )
        .bytes)
}

fn encode_bls12_g2(
    cap: &Bls12_381ArkworksCapability,
    kind: BasePairingPrecompileKind,
    raw: &[u8],
) -> Result<Vec<u8>, BaseAbiBindingError> {
    let point = cap
        .decode_g2(
            DecodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
                identity_policy: IdentityPointPolicy::Allow,
            },
            EncodedPointPayload { bytes: raw },
        )
        .map_err(|source| BaseAbiBindingError::PairingPrecompile {
            kind,
            payload_byte_length: raw.len(),
            source,
        })?;
    Ok(cap
        .encode_g2(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload { element: &point },
        )
        .bytes)
}

fn encode_bls12_scalar(
    cap: &Bls12_381ArkworksCapability,
    kind: BasePairingPrecompileKind,
    raw: &[u8],
) -> Result<[u8; SCALAR_CANONICAL_BYTES], BaseAbiBindingError> {
    let scalar = cap
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Allow,
            },
            pairing_capability::pairing_trait::DecodeScalarPayload { bytes: raw },
        )
        .map_err(|source| BaseAbiBindingError::PairingPrecompile {
            kind,
            payload_byte_length: raw.len(),
            source,
        })?;
    Ok(cap
        .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &scalar })
        .bytes)
}

fn encode_bn254_g1(
    cap: &Bn254ArkworksPairingCapability,
    kind: BasePairingPrecompileKind,
    raw: &[u8],
) -> Result<Vec<u8>, BaseAbiBindingError> {
    let point = cap
        .decode_g1(
            DecodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
                identity_policy: IdentityPointPolicy::Allow,
            },
            EncodedPointPayload { bytes: raw },
        )
        .map_err(|source| BaseAbiBindingError::PairingPrecompile {
            kind,
            payload_byte_length: raw.len(),
            source,
        })?;
    Ok(cap
        .encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload { element: &point },
        )
        .bytes)
}

fn encode_bn254_g2(
    cap: &Bn254ArkworksPairingCapability,
    kind: BasePairingPrecompileKind,
    raw: &[u8],
) -> Result<Vec<u8>, BaseAbiBindingError> {
    let point = cap
        .decode_g2(
            DecodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
                identity_policy: IdentityPointPolicy::Allow,
            },
            EncodedPointPayload { bytes: raw },
        )
        .map_err(|source| BaseAbiBindingError::PairingPrecompile {
            kind,
            payload_byte_length: raw.len(),
            source,
        })?;
    Ok(cap
        .encode_g2(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload { element: &point },
        )
        .bytes)
}

fn encode_bn254_scalar(
    cap: &Bn254ArkworksPairingCapability,
    kind: BasePairingPrecompileKind,
    raw: &[u8],
) -> Result<[u8; SCALAR_CANONICAL_BYTES], BaseAbiBindingError> {
    let scalar = cap
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Allow,
            },
            pairing_capability::pairing_trait::DecodeScalarPayload { bytes: raw },
        )
        .map_err(|source| BaseAbiBindingError::PairingPrecompile {
            kind,
            payload_byte_length: raw.len(),
            source,
        })?;
    Ok(cap
        .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &scalar })
        .bytes)
}

/// Validates and encodes a Stage-1 `Base` pairing or `RIP-7212` precompile wire call (`CR-09@v4`, `LC08`).
pub fn encode_base_precompile_call(
    _deps: &BasePrecompileCodecDeps,
    params: BasePrecompileEncodeParams,
    payload: BasePrecompileEncodePayload,
) -> BasePrecompileEncodeReturn {
    let kind = params.kind;
    let input_bytes = match (kind, payload) {
        (
            BasePairingPrecompileKind::Eip2537Bls12G1Add,
            BasePrecompileEncodePayload::Bls12G1Add { lhs, rhs },
        ) => {
            let cap = bls12_capability(kind, BLS12_381_G1_EVM_BYTES)?;
            let mut out = encode_bls12_g1(&cap, kind, &lhs)?;
            out.extend_from_slice(&encode_bls12_g1(&cap, kind, &rhs)?);
            out
        }
        (
            BasePairingPrecompileKind::Eip2537Bls12G1Msm,
            BasePrecompileEncodePayload::Bls12G1Msm { terms },
        ) => {
            validate_batch_len(terms.len())?;
            let cap = bls12_capability(kind, BLS12_381_G1_EVM_BYTES)?;
            let mut out = Vec::new();
            for term in terms {
                out.extend_from_slice(&encode_bls12_g1(&cap, kind, &term.point)?);
                out.extend_from_slice(&encode_bls12_scalar(&cap, kind, &term.scalar)?);
            }
            out
        }
        (
            BasePairingPrecompileKind::Eip2537Bls12G2Add,
            BasePrecompileEncodePayload::Bls12G2Add { lhs, rhs },
        ) => {
            let cap = bls12_capability(kind, BLS12_381_G2_EVM_BYTES)?;
            let mut out = encode_bls12_g2(&cap, kind, lhs.as_slice())?;
            out.extend_from_slice(&encode_bls12_g2(&cap, kind, rhs.as_slice())?);
            out
        }
        (
            BasePairingPrecompileKind::Eip2537Bls12G2Msm,
            BasePrecompileEncodePayload::Bls12G2Msm { terms },
        ) => {
            validate_batch_len(terms.len())?;
            let cap = bls12_capability(kind, BLS12_381_G2_EVM_BYTES)?;
            let mut out = Vec::new();
            for term in terms {
                out.extend_from_slice(&encode_bls12_g2(&cap, kind, &term.point)?);
                out.extend_from_slice(&encode_bls12_scalar(&cap, kind, &term.scalar)?);
            }
            out
        }
        (
            BasePairingPrecompileKind::Eip2537Bls12PairingCheck,
            BasePrecompileEncodePayload::Bls12PairingCheck { pairs },
        ) => {
            validate_batch_len(pairs.len())?;
            let cap = bls12_capability(kind, BLS12_381_G1_EVM_BYTES)?;
            let mut out = Vec::new();
            for pair in pairs {
                out.extend_from_slice(&encode_bls12_g1(&cap, kind, &pair.g1)?);
                out.extend_from_slice(&encode_bls12_g2(&cap, kind, &pair.g2)?);
            }
            out
        }
        (
            BasePairingPrecompileKind::Eip196Bn254G1Add,
            BasePrecompileEncodePayload::Bn254G1Add { lhs, rhs },
        ) => {
            let cap = bn254_capability(kind, BN254_G1_EVM_BYTES)?;
            let mut out = encode_bn254_g1(&cap, kind, &lhs)?;
            out.extend_from_slice(&encode_bn254_g1(&cap, kind, &rhs)?);
            out
        }
        (
            BasePairingPrecompileKind::Eip196Bn254G1Mul,
            BasePrecompileEncodePayload::Bn254G1Mul { point, scalar },
        ) => {
            let cap = bn254_capability(kind, BN254_G1_EVM_BYTES)?;
            let mut out = encode_bn254_g1(&cap, kind, &point)?;
            out.extend_from_slice(&encode_bn254_scalar(&cap, kind, &scalar)?);
            out
        }
        (
            BasePairingPrecompileKind::Eip197Bn254PairingCheck,
            BasePrecompileEncodePayload::Bn254PairingCheck { pairs },
        ) => {
            validate_batch_len(pairs.len())?;
            let cap = bn254_capability(kind, BN254_G1_EVM_BYTES)?;
            let mut out = Vec::new();
            for pair in pairs {
                out.extend_from_slice(&encode_bn254_g1(&cap, kind, &pair.g1)?);
                out.extend_from_slice(&encode_bn254_g2(&cap, kind, &pair.g2)?);
            }
            out
        }
        (
            BasePairingPrecompileKind::Rip7212P256Verify,
            BasePrecompileEncodePayload::Rip7212P256Verify(input),
        ) => {
            validate_rip7212_input(&input)?;
            let mut out = Vec::with_capacity(RIP7212_P256_INPUT_BYTES);
            out.extend_from_slice(&input.message_hash);
            out.extend_from_slice(&input.r);
            out.extend_from_slice(&input.s);
            out.extend_from_slice(&input.public_key_x);
            out.extend_from_slice(&input.public_key_y);
            out
        }
        _ => {
            return Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
                actual_value: u64::from(kind.wire_code()),
                max_allowed: u64::from(BasePairingPrecompileKind::Rip7212P256Verify.wire_code()),
                payload_byte_length: 0,
            });
        }
    };
    Ok(EncodedBasePrecompileCall {
        kind,
        precompile_address: kind.precompile_address(),
        input_bytes,
    })
}

fn decode_canonical_bool_word(
    kind: BasePairingPrecompileKind,
    raw: &[u8],
) -> Result<bool, BaseAbiBindingError> {
    if raw.len() != kind.expected_output_bytes() {
        return Err(BaseAbiBindingError::PairingPrecompileOutputInvalid {
            kind,
            actual_bytes: raw.len(),
        });
    }
    let Some((&last, prefix)) = raw.split_last() else {
        return Err(BaseAbiBindingError::PairingPrecompileOutputInvalid {
            kind,
            actual_bytes: raw.len(),
        });
    };
    if prefix.iter().any(|&b| b != 0_u8) || last > 1_u8 {
        return Err(BaseAbiBindingError::PairingPrecompileOutputInvalid {
            kind,
            actual_bytes: raw.len(),
        });
    }
    Ok(last == 1_u8)
}

/// Validates and decodes untrusted EVM precompile output bytes enforcing exact width, canonical booleans, and prime-subgroup membership (`CR-09@v4`, `LC08`, `XA-01@v2`).
pub fn decode_base_precompile_return(
    _deps: &BasePrecompileCodecDeps,
    params: BasePrecompileDecodeParams,
    payload: BasePrecompileDecodePayload,
) -> BasePrecompileDecodeReturn {
    let kind = params.kind;
    let raw = &payload.raw_output_bytes;
    match kind {
        BasePairingPrecompileKind::Rip7212P256Verify => {
            if raw.is_empty() {
                return Ok(DecodedBasePrecompileReturn::Rip7212AttestationValid(false));
            }
            let valid = decode_canonical_bool_word(kind, raw)?;
            Ok(DecodedBasePrecompileReturn::Rip7212AttestationValid(valid))
        }
        BasePairingPrecompileKind::Eip2537Bls12PairingCheck
        | BasePairingPrecompileKind::Eip197Bn254PairingCheck => {
            let valid = decode_canonical_bool_word(kind, raw)?;
            Ok(DecodedBasePrecompileReturn::PairingCheckValid(valid))
        }
        BasePairingPrecompileKind::Eip2537Bls12G1Add
        | BasePairingPrecompileKind::Eip2537Bls12G1Msm => {
            if raw.len() != kind.expected_output_bytes() {
                return Err(BaseAbiBindingError::PairingPrecompileOutputInvalid {
                    kind,
                    actual_bytes: raw.len(),
                });
            }
            let cap = bls12_capability(kind, raw.len())?;
            let canonical = encode_bls12_g1(&cap, kind, raw)?;
            let mut out = [0_u8; BLS12_381_G1_EVM_BYTES];
            out.copy_from_slice(&canonical);
            Ok(DecodedBasePrecompileReturn::Bls12G1Point(out))
        }
        BasePairingPrecompileKind::Eip2537Bls12G2Add
        | BasePairingPrecompileKind::Eip2537Bls12G2Msm => {
            if raw.len() != kind.expected_output_bytes() {
                return Err(BaseAbiBindingError::PairingPrecompileOutputInvalid {
                    kind,
                    actual_bytes: raw.len(),
                });
            }
            let cap = bls12_capability(kind, raw.len())?;
            let canonical = encode_bls12_g2(&cap, kind, raw)?;
            let mut out = [0_u8; BLS12_381_G2_EVM_BYTES];
            out.copy_from_slice(&canonical);
            Ok(DecodedBasePrecompileReturn::Bls12G2Point(out))
        }
        BasePairingPrecompileKind::Eip196Bn254G1Add
        | BasePairingPrecompileKind::Eip196Bn254G1Mul => {
            if raw.len() != kind.expected_output_bytes() {
                return Err(BaseAbiBindingError::PairingPrecompileOutputInvalid {
                    kind,
                    actual_bytes: raw.len(),
                });
            }
            let cap = bn254_capability(kind, raw.len())?;
            let canonical = encode_bn254_g1(&cap, kind, raw)?;
            let mut out = [0_u8; BN254_G1_EVM_BYTES];
            out.copy_from_slice(&canonical);
            Ok(DecodedBasePrecompileReturn::Bn254G1Point(out))
        }
    }
}
