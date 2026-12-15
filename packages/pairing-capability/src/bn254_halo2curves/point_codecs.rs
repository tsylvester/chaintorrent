//! `EIP-196` / `EIP-197` `EvmPrecompile` and `Compressed` wire point codecs and prime-subgroup verification for [super].

use std::ops::{Add, Mul, Neg, Sub};

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use halo2curves::CurveAffine;
use halo2curves::bn256::{Fq, Fq2, G1, G1Affine, G2, G2Affine};
use halo2curves::ff::Field;
use halo2curves::group::{Curve, Group};

use crate::pairing_trait::{
    BN254_G1_EVM_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES, BN254_SCALAR_MODULUS_BE,
    CheckSubgroupParams, CheckSubgroupReturn, CheckSubgroupSuccessReturn, DecodePointParams,
    EncodePointParams, EncodedPoint, EncodedPointPayload, GroupValueReturn, IdentityPointPolicy,
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    SourceGroupEncodingFormat,
};

use super::interface::{Bn254Halo2CurvesG1Element, Bn254Halo2CurvesG2Element};
use super::points_and_pairing::{
    BIT_SHIFTS_MSB_FIRST, encode_g1_compressed_array, encode_g2_compressed_array,
    fq_is_lexicographically_positive, fq_to_be_bytes, fq2_is_lexicographically_positive,
};

fn fq_from_be_word(word: &[u8]) -> Option<Fq> {
    if word.len() != EVM_ABI_WORD_BYTES {
        return None;
    }
    let mut le = [0_u8; EVM_ABI_WORD_BYTES];
    le.copy_from_slice(word);
    le.reverse();
    Option::<Fq>::from(Fq::from_bytes(&le))
}

fn admit_g1_identity(
    identity_policy: IdentityPointPolicy,
) -> GroupValueReturn<Bn254Halo2CurvesG1Element> {
    match identity_policy {
        IdentityPointPolicy::Allow => Ok(Bn254Halo2CurvesG1Element {
            point: G1::identity(),
        }),
        IdentityPointPolicy::Reject => Err(PairingCapabilityError::IdentityPointDisallowed {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
        }),
    }
}

fn admit_g2_identity(
    identity_policy: IdentityPointPolicy,
) -> GroupValueReturn<Bn254Halo2CurvesG2Element> {
    match identity_policy {
        IdentityPointPolicy::Allow => Ok(Bn254Halo2CurvesG2Element {
            point: G2::identity(),
        }),
        IdentityPointPolicy::Reject => Err(PairingCapabilityError::IdentityPointDisallowed {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        }),
    }
}

pub(super) fn decode_g1_wire(
    params: DecodePointParams,
    payload: EncodedPointPayload<'_>,
) -> GroupValueReturn<Bn254Halo2CurvesG1Element> {
    let expected_bytes = PairingCurveIdentifier::Bn254.g1_encoded_byte_length(params.format);
    if payload.bytes.len() != expected_bytes {
        return Err(PairingCapabilityError::InvalidPointByteLength {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
            format: params.format,
            expected_bytes,
            actual_bytes: payload.bytes.len(),
        });
    }

    match params.format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if payload.bytes.iter().all(|&b| b == 0_u8) {
                return admit_g1_identity(params.identity_policy);
            }
            let Some(x) = fq_from_be_word(&payload.bytes[..EVM_ABI_WORD_BYTES]) else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G1,
                });
            };
            let Some(y) = fq_from_be_word(&payload.bytes[EVM_ABI_WORD_BYTES..BN254_G1_EVM_BYTES])
            else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G1,
                });
            };
            let rhs = Add::add(Mul::mul(x.square(), x), Fq::from(3_u64));
            if y.square() != rhs {
                return Err(PairingCapabilityError::PointNotOnCurve {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G1,
                });
            }
            let Some(affine) = Option::<G1Affine>::from(G1Affine::from_xy(x, y)) else {
                return Err(PairingCapabilityError::PointNotOnCurve {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G1,
                });
            };
            Ok(Bn254Halo2CurvesG1Element {
                point: G1::from(affine),
            })
        }
        SourceGroupEncodingFormat::Compressed => {
            let first = payload.bytes[0];
            if (first & 0x80) != 0 {
                if (first & 0x7f) != 0 || payload.bytes[1..].iter().any(|&b| b != 0_u8) {
                    return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                        curve: PairingCurveIdentifier::Bn254,
                        group: PairingGroupIdentifier::G1,
                        format: SourceGroupEncodingFormat::Compressed,
                    });
                }
                return admit_g1_identity(params.identity_policy);
            }
            let y_sign_positive = (first & 0x40) != 0;
            let mut x_be = [0_u8; EVM_ABI_WORD_BYTES];
            x_be.copy_from_slice(payload.bytes);
            x_be[0] &= 0x3f;
            let Some(x) = fq_from_be_word(&x_be) else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G1,
                });
            };
            let rhs = Add::add(Mul::mul(x.square(), x), Fq::from(3_u64));
            let Some(mut y) = Option::<Fq>::from(rhs.sqrt()) else {
                return Err(PairingCapabilityError::PointNotOnCurve {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G1,
                });
            };
            if fq_is_lexicographically_positive(&y) != y_sign_positive {
                y = Neg::neg(y);
            }
            let Some(affine) = Option::<G1Affine>::from(G1Affine::from_xy(x, y)) else {
                return Err(PairingCapabilityError::PointNotOnCurve {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G1,
                });
            };
            Ok(Bn254Halo2CurvesG1Element {
                point: G1::from(affine),
            })
        }
    }
}

fn mul_g2_by_modulus_r(point: &G2) -> G2 {
    let mut acc = G2::identity();
    for &byte in &BN254_SCALAR_MODULUS_BE {
        for shift in BIT_SHIFTS_MSB_FIRST {
            acc = acc.double();
            if (byte.wrapping_shr(shift) & 1_u8) == 1_u8 {
                acc = Add::add(acc, *point);
            }
        }
    }
    acc
}

fn verify_g2_on_twist_and_subgroup(x: Fq2, y: Fq2) -> GroupValueReturn<Bn254Halo2CurvesG2Element> {
    let u_plus_nine = Fq2::new(Fq::from(9_u64), Fq::ONE);
    let three = Fq2::new(Fq::from(3_u64), Fq::ZERO);
    let lhs_scaled = Mul::mul(Sub::sub(y.square(), Mul::mul(x.square(), x)), u_plus_nine);
    if lhs_scaled != three {
        return Err(PairingCapabilityError::PointNotOnCurve {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        });
    }
    let Some(affine) = Option::<G2Affine>::from(G2Affine::from_xy(x, y)) else {
        return Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        });
    };
    let point = G2::from(affine);
    if !bool::from(mul_g2_by_modulus_r(&point).is_identity()) {
        return Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        });
    }
    Ok(Bn254Halo2CurvesG2Element { point })
}

pub(super) fn decode_g2_wire(
    params: DecodePointParams,
    payload: EncodedPointPayload<'_>,
) -> GroupValueReturn<Bn254Halo2CurvesG2Element> {
    let expected_bytes = PairingCurveIdentifier::Bn254.g2_encoded_byte_length(params.format);
    if payload.bytes.len() != expected_bytes {
        return Err(PairingCapabilityError::InvalidPointByteLength {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
            format: params.format,
            expected_bytes,
            actual_bytes: payload.bytes.len(),
        });
    }

    let two_words = EVM_ABI_WORD_BYTES.saturating_mul(2);
    let three_words = EVM_ABI_WORD_BYTES.saturating_mul(3);

    match params.format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if payload.bytes.iter().all(|&b| b == 0_u8) {
                return admit_g2_identity(params.identity_policy);
            }
            let Some(x_c1) = fq_from_be_word(&payload.bytes[..EVM_ABI_WORD_BYTES]) else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G2,
                });
            };
            let Some(x_c0) = fq_from_be_word(&payload.bytes[EVM_ABI_WORD_BYTES..two_words]) else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G2,
                });
            };
            let Some(y_c1) = fq_from_be_word(&payload.bytes[two_words..three_words]) else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G2,
                });
            };
            let Some(y_c0) = fq_from_be_word(&payload.bytes[three_words..BN254_G2_EVM_BYTES])
            else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G2,
                });
            };
            verify_g2_on_twist_and_subgroup(Fq2::new(x_c0, x_c1), Fq2::new(y_c0, y_c1))
        }
        SourceGroupEncodingFormat::Compressed => {
            let first = payload.bytes[0];
            if (first & 0x80) != 0 {
                if (first & 0x7f) != 0 || payload.bytes[1..].iter().any(|&b| b != 0_u8) {
                    return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                        curve: PairingCurveIdentifier::Bn254,
                        group: PairingGroupIdentifier::G2,
                        format: SourceGroupEncodingFormat::Compressed,
                    });
                }
                return admit_g2_identity(params.identity_policy);
            }
            let y_sign_positive = (first & 0x40) != 0;
            let mut x_c1_be = [0_u8; EVM_ABI_WORD_BYTES];
            x_c1_be.copy_from_slice(&payload.bytes[..EVM_ABI_WORD_BYTES]);
            x_c1_be[0] &= 0x3f;
            let Some(x_c1) = fq_from_be_word(&x_c1_be) else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G2,
                });
            };
            let Some(x_c0) =
                fq_from_be_word(&payload.bytes[EVM_ABI_WORD_BYTES..BN254_G2_COMPRESSED_BYTES])
            else {
                return Err(PairingCapabilityError::CoordinateOutOfField {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G2,
                });
            };
            let x = Fq2::new(x_c0, x_c1);
            let u_plus_nine = Fq2::new(Fq::from(9_u64), Fq::ONE);
            let Some(inv_u_plus_nine) = Option::<Fq2>::from(u_plus_nine.invert()) else {
                return Err(PairingCapabilityError::PointNotOnCurve {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G2,
                });
            };
            let b_twist = Mul::mul(Fq2::new(Fq::from(3_u64), Fq::ZERO), inv_u_plus_nine);
            let rhs = Add::add(Mul::mul(x.square(), x), b_twist);
            let Some(mut y) = Option::<Fq2>::from(rhs.sqrt()) else {
                return Err(PairingCapabilityError::PointNotOnCurve {
                    curve: PairingCurveIdentifier::Bn254,
                    group: PairingGroupIdentifier::G2,
                });
            };
            if fq2_is_lexicographically_positive(&y) != y_sign_positive {
                y = Neg::neg(y);
            }
            verify_g2_on_twist_and_subgroup(x, y)
        }
    }
}

fn decode_outcome_to_subgroup_check<G>(outcome: GroupValueReturn<G>) -> CheckSubgroupReturn {
    match outcome {
        Ok(_) => Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: true,
        }),
        Err(PairingCapabilityError::PointOutsidePrimeSubgroup { .. }) => {
            Ok(CheckSubgroupSuccessReturn {
                in_prime_subgroup: false,
            })
        }
        Err(
            error @ (PairingCapabilityError::UnrecognizedIdentifier { .. }
            | PairingCapabilityError::VerifierFormIncompatibleWithCurve { .. }
            | PairingCapabilityError::TargetEncodingIncompatibleWithCurve { .. }
            | PairingCapabilityError::ScalarModulusIncompatibleWithCurve { .. }
            | PairingCapabilityError::CollaboratorCurveMismatch { .. }
            | PairingCapabilityError::CollaboratorVerifierFormMismatch { .. }
            | PairingCapabilityError::CollaboratorTargetEncodingMismatch { .. }
            | PairingCapabilityError::CollaboratorScalarModulusMismatch { .. }
            | PairingCapabilityError::InvalidScalarByteLength { .. }
            | PairingCapabilityError::NonCanonicalScalar { .. }
            | PairingCapabilityError::ZeroScalarDisallowed { .. }
            | PairingCapabilityError::InvalidPointByteLength { .. }
            | PairingCapabilityError::MalformedPointEncodingFlags { .. }
            | PairingCapabilityError::CoordinateOutOfField { .. }
            | PairingCapabilityError::PointNotOnCurve { .. }
            | PairingCapabilityError::IdentityPointDisallowed { .. }
            | PairingCapabilityError::EmptyMsmTerms { .. }
            | PairingCapabilityError::MsmTermsExceedMaximum { .. }
            | PairingCapabilityError::EmptyPairingTerms
            | PairingCapabilityError::PairingTermsExceedMaximum { .. }
            | PairingCapabilityError::SecretWrapper { .. }),
        ) => Err(error),
    }
}

pub(super) fn check_g1_subgroup_wire(
    params: CheckSubgroupParams,
    payload: EncodedPointPayload<'_>,
) -> CheckSubgroupReturn {
    decode_outcome_to_subgroup_check(decode_g1_wire(
        DecodePointParams {
            format: params.format,
            identity_policy: IdentityPointPolicy::Allow,
        },
        payload,
    ))
}

pub(super) fn check_g2_subgroup_wire(
    params: CheckSubgroupParams,
    payload: EncodedPointPayload<'_>,
) -> CheckSubgroupReturn {
    decode_outcome_to_subgroup_check(decode_g2_wire(
        DecodePointParams {
            format: params.format,
            identity_policy: IdentityPointPolicy::Allow,
        },
        payload,
    ))
}

pub(super) fn encode_g1_wire(
    params: EncodePointParams,
    element: &Bn254Halo2CurvesG1Element,
) -> EncodedPoint {
    match params.format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            let mut bytes = vec![0_u8; BN254_G1_EVM_BYTES];
            if !bool::from(element.point.is_identity()) {
                let affine = element.point.to_affine();
                let x_be = fq_to_be_bytes(&affine.x);
                let y_be = fq_to_be_bytes(&affine.y);
                bytes[..EVM_ABI_WORD_BYTES].copy_from_slice(&x_be);
                bytes[EVM_ABI_WORD_BYTES..BN254_G1_EVM_BYTES].copy_from_slice(&y_be);
            }
            EncodedPoint { bytes }
        }
        SourceGroupEncodingFormat::Compressed => EncodedPoint {
            bytes: encode_g1_compressed_array(&element.point).to_vec(),
        },
    }
}

pub(super) fn encode_g2_wire(
    params: EncodePointParams,
    element: &Bn254Halo2CurvesG2Element,
) -> EncodedPoint {
    match params.format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            let mut bytes = vec![0_u8; BN254_G2_EVM_BYTES];
            if !bool::from(element.point.is_identity()) {
                let affine = element.point.to_affine();
                let two_words = EVM_ABI_WORD_BYTES.saturating_mul(2);
                let three_words = EVM_ABI_WORD_BYTES.saturating_mul(3);
                bytes[..EVM_ABI_WORD_BYTES].copy_from_slice(&fq_to_be_bytes(affine.x.c1()));
                bytes[EVM_ABI_WORD_BYTES..two_words]
                    .copy_from_slice(&fq_to_be_bytes(affine.x.c0()));
                bytes[two_words..three_words].copy_from_slice(&fq_to_be_bytes(affine.y.c1()));
                bytes[three_words..BN254_G2_EVM_BYTES]
                    .copy_from_slice(&fq_to_be_bytes(affine.y.c0()));
            }
            EncodedPoint { bytes }
        }
        SourceGroupEncodingFormat::Compressed => EncodedPoint {
            bytes: encode_g2_compressed_array(&element.point).to_vec(),
        },
    }
}
