//! Private `halo2curves::bls12381` `G1`/`G2` trait contracts, prime-subgroup arithmetic, bounded MSM, `EIP-2537` and CFRG wire codecs, and subgroup verification for [`super`].

use std::fmt::{Debug, Formatter};
use std::ops::{Add as _, Mul as _, Neg as _};

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use halo2curves::CurveAffine as _;
use halo2curves::bls12381::{Fq, Fq2, Fr, G1, G1Affine, G2, G2Affine};
use halo2curves::ff::Field as _;
use halo2curves::group::{
    Curve as _, Group as _, cofactor::CofactorGroup as _, prime::PrimeCurveAffine as _,
};
use zeroize::Zeroize as _;

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_EVM_PADDED_FIELD_BYTES, BLS12_381_G1_COMPRESSED_BYTES,
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_COMPRESSED_BYTES, BLS12_381_G2_EVM_BYTES,
    CheckSubgroupParams, CheckSubgroupReturn, CheckSubgroupSuccessReturn, DecodePointParams,
    EncodePointParams, EncodedPoint, EncodedPointPayload, GroupBinaryPayload, GroupInspectPayload,
    GroupMsmPayload, GroupScalarMulPayload, GroupUnaryPayload, GroupValueReturn,
    IdentityPointPolicy, MAX_MSM_TERMS, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, SourceGroupEncodingFormat,
};

use super::interface::{
    Bls12_381Halo2CurvesG1Element, Bls12_381Halo2CurvesG2Element, Bls12_381Halo2CurvesScalar,
};

const EVM_PAD_BYTES: usize =
    BLS12_381_EVM_PADDED_FIELD_BYTES.saturating_sub(BLS12_381_BASE_FIELD_BYTES);
const G1_EVM_WORD_ALIGNED_BYTES: usize = EVM_ABI_WORD_BYTES.saturating_mul(4);
const G2_EVM_WORD_ALIGNED_BYTES: usize = EVM_ABI_WORD_BYTES.saturating_mul(8);
const SLOT_0_COORD: usize = EVM_PAD_BYTES;
const SLOT_0_END: usize = BLS12_381_EVM_PADDED_FIELD_BYTES;
const SLOT_1_COORD: usize = SLOT_0_END.saturating_add(EVM_PAD_BYTES);
const SLOT_1_END: usize = BLS12_381_G1_EVM_BYTES;
const SLOT_2_COORD: usize = SLOT_1_END.saturating_add(EVM_PAD_BYTES);
const SLOT_2_END: usize = SLOT_1_END.saturating_add(BLS12_381_EVM_PADDED_FIELD_BYTES);
const SLOT_3_COORD: usize = SLOT_2_END.saturating_add(EVM_PAD_BYTES);
const SLOT_3_END: usize = BLS12_381_G2_EVM_BYTES;

impl Debug for Bls12_381Halo2CurvesG1Element {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bls12_381Halo2CurvesG1Element")
            .field("is_identity", &bool::from(self.inner.is_identity()))
            .finish()
    }
}

impl Debug for Bls12_381Halo2CurvesG2Element {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bls12_381Halo2CurvesG2Element")
            .field("is_identity", &bool::from(self.inner.is_identity()))
            .finish()
    }
}

pub(super) fn g1_identity() -> Bls12_381Halo2CurvesG1Element {
    Bls12_381Halo2CurvesG1Element {
        inner: G1::identity(),
    }
}

pub(super) fn g2_identity() -> Bls12_381Halo2CurvesG2Element {
    Bls12_381Halo2CurvesG2Element {
        inner: G2::identity(),
    }
}

pub(super) fn g1_generator() -> Bls12_381Halo2CurvesG1Element {
    Bls12_381Halo2CurvesG1Element {
        inner: G1Affine::generator().to_curve(),
    }
}

pub(super) fn g2_generator() -> Bls12_381Halo2CurvesG2Element {
    Bls12_381Halo2CurvesG2Element {
        inner: G2Affine::generator().to_curve(),
    }
}

pub(super) fn g1_is_identity(
    payload: GroupInspectPayload<'_, Bls12_381Halo2CurvesG1Element>,
) -> bool {
    bool::from(payload.element.inner.is_identity())
}

pub(super) fn g2_is_identity(
    payload: GroupInspectPayload<'_, Bls12_381Halo2CurvesG2Element>,
) -> bool {
    bool::from(payload.element.inner.is_identity())
}

pub(super) fn g1_neg(
    payload: GroupUnaryPayload<'_, Bls12_381Halo2CurvesG1Element>,
) -> Bls12_381Halo2CurvesG1Element {
    Bls12_381Halo2CurvesG1Element {
        inner: payload.element.inner.neg(),
    }
}

pub(super) fn g2_neg(
    payload: GroupUnaryPayload<'_, Bls12_381Halo2CurvesG2Element>,
) -> Bls12_381Halo2CurvesG2Element {
    Bls12_381Halo2CurvesG2Element {
        inner: payload.element.inner.neg(),
    }
}

pub(super) fn g1_add(
    payload: GroupBinaryPayload<'_, Bls12_381Halo2CurvesG1Element>,
) -> Bls12_381Halo2CurvesG1Element {
    Bls12_381Halo2CurvesG1Element {
        inner: payload.lhs.inner.add(payload.rhs.inner),
    }
}

pub(super) fn g2_add(
    payload: GroupBinaryPayload<'_, Bls12_381Halo2CurvesG2Element>,
) -> Bls12_381Halo2CurvesG2Element {
    Bls12_381Halo2CurvesG2Element {
        inner: payload.lhs.inner.add(payload.rhs.inner),
    }
}

pub(super) fn g1_mul(
    payload: GroupScalarMulPayload<'_, Bls12_381Halo2CurvesG1Element, Bls12_381Halo2CurvesScalar>,
) -> Bls12_381Halo2CurvesG1Element {
    let mut scalar_buf = payload.scalar.inner;
    let product = payload.element.inner.mul(scalar_buf);
    scalar_buf.0.zeroize();
    Bls12_381Halo2CurvesG1Element { inner: product }
}

pub(super) fn g2_mul(
    payload: GroupScalarMulPayload<'_, Bls12_381Halo2CurvesG2Element, Bls12_381Halo2CurvesScalar>,
) -> Bls12_381Halo2CurvesG2Element {
    let mut scalar_buf = payload.scalar.inner;
    let product = payload.element.inner.mul(scalar_buf);
    scalar_buf.0.zeroize();
    Bls12_381Halo2CurvesG2Element { inner: product }
}

pub(super) fn g1_msm(
    payload: GroupMsmPayload<'_, Bls12_381Halo2CurvesG1Element, Bls12_381Halo2CurvesScalar>,
) -> GroupValueReturn<Bls12_381Halo2CurvesG1Element> {
    if payload.terms.is_empty() {
        return Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G1,
        });
    }
    if payload.terms.len() > MAX_MSM_TERMS {
        return Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G1,
            actual_terms: payload.terms.len(),
            max_terms: MAX_MSM_TERMS,
        });
    }
    let mut acc = G1::identity();
    let mut scalar_buf = Fr::zero();
    for term in payload.terms {
        scalar_buf = term.scalar.inner;
        acc = acc.add(term.base.inner.mul(scalar_buf));
    }
    scalar_buf.0.zeroize();
    Ok(Bls12_381Halo2CurvesG1Element { inner: acc })
}

pub(super) fn g2_msm(
    payload: GroupMsmPayload<'_, Bls12_381Halo2CurvesG2Element, Bls12_381Halo2CurvesScalar>,
) -> GroupValueReturn<Bls12_381Halo2CurvesG2Element> {
    if payload.terms.is_empty() {
        return Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G2,
        });
    }
    if payload.terms.len() > MAX_MSM_TERMS {
        return Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G2,
            actual_terms: payload.terms.len(),
            max_terms: MAX_MSM_TERMS,
        });
    }
    let mut acc = G2::identity();
    let mut scalar_buf = Fr::zero();
    for term in payload.terms {
        scalar_buf = term.scalar.inner;
        acc = acc.add(term.base.inner.mul(scalar_buf));
    }
    scalar_buf.0.zeroize();
    Ok(Bls12_381Halo2CurvesG2Element { inner: acc })
}

enum ParsedG1Point {
    Identity,
    Finite(G1Affine),
}

enum ParsedG2Point {
    Identity,
    Finite(G2Affine),
}

fn fq_is_lexicographically_largest(value: &Fq) -> bool {
    let neg = value.neg();
    value.to_bytes() > neg.to_bytes()
}

fn fq2_is_lexicographically_largest(value: &Fq2) -> bool {
    let neg = value.neg();
    let value_c1 = value.c1().to_bytes();
    let neg_c1 = neg.c1().to_bytes();
    if value_c1 != neg_c1 {
        value_c1 > neg_c1
    } else {
        value.c0().to_bytes() > neg.c0().to_bytes()
    }
}

fn decode_fq_be(slice: &[u8], group: PairingGroupIdentifier) -> Result<Fq, PairingCapabilityError> {
    let mut fixed = [0_u8; BLS12_381_BASE_FIELD_BYTES];
    fixed.copy_from_slice(slice);
    Option::<Fq>::from(Fq::from_bytes(&fixed)).ok_or(PairingCapabilityError::CoordinateOutOfField {
        curve: PairingCurveIdentifier::Bls12_381,
        group,
    })
}

fn parse_g1_on_curve(
    format: SourceGroupEncodingFormat,
    bytes: &[u8],
) -> Result<ParsedG1Point, PairingCapabilityError> {
    let curve = PairingCurveIdentifier::Bls12_381;
    let group = PairingGroupIdentifier::G1;
    let expected_bytes = curve.g1_encoded_byte_length(format);
    if bytes.len() != expected_bytes {
        return Err(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group,
            format,
            expected_bytes,
            actual_bytes: bytes.len(),
        });
    }

    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if bytes[..SLOT_0_COORD].iter().any(|&b| b != 0)
                || bytes[SLOT_0_END..SLOT_1_COORD].iter().any(|&b| b != 0)
            {
                return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                    curve,
                    group,
                    format,
                });
            }
            if bytes.iter().all(|&b| b == 0) {
                return Ok(ParsedG1Point::Identity);
            }
            let x = decode_fq_be(&bytes[SLOT_0_COORD..SLOT_0_END], group)?;
            let y = decode_fq_be(&bytes[SLOT_1_COORD..SLOT_1_END], group)?;
            let affine = Option::<G1Affine>::from(G1Affine::from_xy(x, y))
                .ok_or(PairingCapabilityError::PointNotOnCurve { curve, group })?;
            Ok(ParsedG1Point::Finite(affine))
        }
        SourceGroupEncodingFormat::Compressed => {
            let header = bytes[0];
            if (header & 0x80) == 0 {
                return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                    curve,
                    group,
                    format,
                });
            }
            if (header & 0x40) != 0 {
                if header != 0xc0 || bytes[1..].iter().any(|&b| b != 0) {
                    return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    });
                }
                return Ok(ParsedG1Point::Identity);
            }
            let sign_bit = (header & 0x20) != 0;
            let mut x_be = [0_u8; BLS12_381_BASE_FIELD_BYTES];
            x_be.copy_from_slice(bytes);
            x_be[0] &= 0x1f;
            let x = Option::<Fq>::from(Fq::from_bytes(&x_be))
                .ok_or(PairingCapabilityError::CoordinateOutOfField { curve, group })?;
            let rhs = x.square().mul(&x).add(&G1Affine::b());
            let mut y = Option::<Fq>::from(rhs.sqrt())
                .ok_or(PairingCapabilityError::PointNotOnCurve { curve, group })?;
            if fq_is_lexicographically_largest(&y) != sign_bit {
                y = y.neg();
            }
            let affine = Option::<G1Affine>::from(G1Affine::from_xy(x, y))
                .ok_or(PairingCapabilityError::PointNotOnCurve { curve, group })?;
            Ok(ParsedG1Point::Finite(affine))
        }
    }
}

fn parse_g2_on_twist(
    format: SourceGroupEncodingFormat,
    bytes: &[u8],
) -> Result<ParsedG2Point, PairingCapabilityError> {
    let curve = PairingCurveIdentifier::Bls12_381;
    let group = PairingGroupIdentifier::G2;
    let expected_bytes = curve.g2_encoded_byte_length(format);
    if bytes.len() != expected_bytes {
        return Err(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group,
            format,
            expected_bytes,
            actual_bytes: bytes.len(),
        });
    }

    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if bytes[..SLOT_0_COORD].iter().any(|&b| b != 0)
                || bytes[SLOT_0_END..SLOT_1_COORD].iter().any(|&b| b != 0)
                || bytes[SLOT_1_END..SLOT_2_COORD].iter().any(|&b| b != 0)
                || bytes[SLOT_2_END..SLOT_3_COORD].iter().any(|&b| b != 0)
            {
                return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                    curve,
                    group,
                    format,
                });
            }
            if bytes.iter().all(|&b| b == 0) {
                return Ok(ParsedG2Point::Identity);
            }
            let x_c0 = decode_fq_be(&bytes[SLOT_0_COORD..SLOT_0_END], group)?;
            let x_c1 = decode_fq_be(&bytes[SLOT_1_COORD..SLOT_1_END], group)?;
            let y_c0 = decode_fq_be(&bytes[SLOT_2_COORD..SLOT_2_END], group)?;
            let y_c1 = decode_fq_be(&bytes[SLOT_3_COORD..SLOT_3_END], group)?;
            let x = Fq2::new(x_c0, x_c1);
            let y = Fq2::new(y_c0, y_c1);
            let affine = Option::<G2Affine>::from(G2Affine::from_xy(x, y))
                .ok_or(PairingCapabilityError::PointNotOnCurve { curve, group })?;
            Ok(ParsedG2Point::Finite(affine))
        }
        SourceGroupEncodingFormat::Compressed => {
            let header = bytes[0];
            let second_header = bytes[BLS12_381_BASE_FIELD_BYTES];
            if (header & 0x80) == 0 || (second_header & 0xe0) != 0 {
                return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                    curve,
                    group,
                    format,
                });
            }
            if (header & 0x40) != 0 {
                if header != 0xc0 || bytes[1..].iter().any(|&b| b != 0) {
                    return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    });
                }
                return Ok(ParsedG2Point::Identity);
            }
            let sign_bit = (header & 0x20) != 0;
            let mut x_c1_be = [0_u8; BLS12_381_BASE_FIELD_BYTES];
            x_c1_be.copy_from_slice(&bytes[..BLS12_381_BASE_FIELD_BYTES]);
            x_c1_be[0] &= 0x1f;
            let x_c1 = Option::<Fq>::from(Fq::from_bytes(&x_c1_be))
                .ok_or(PairingCapabilityError::CoordinateOutOfField { curve, group })?;
            let x_c0 = decode_fq_be(
                &bytes[BLS12_381_BASE_FIELD_BYTES..BLS12_381_G2_COMPRESSED_BYTES],
                group,
            )?;
            let x = Fq2::new(x_c0, x_c1);
            let rhs = x.square().mul(&x).add(&G2Affine::b());
            let mut y = Option::<Fq2>::from(rhs.sqrt())
                .ok_or(PairingCapabilityError::PointNotOnCurve { curve, group })?;
            if fq2_is_lexicographically_largest(&y) != sign_bit {
                y = y.neg();
            }
            let affine = Option::<G2Affine>::from(G2Affine::from_xy(x, y))
                .ok_or(PairingCapabilityError::PointNotOnCurve { curve, group })?;
            Ok(ParsedG2Point::Finite(affine))
        }
    }
}

pub(super) fn check_g1_subgroup(
    params: CheckSubgroupParams,
    payload: EncodedPointPayload<'_>,
) -> CheckSubgroupReturn {
    let in_prime_subgroup = match parse_g1_on_curve(params.format, payload.bytes)? {
        ParsedG1Point::Identity => true,
        ParsedG1Point::Finite(affine) => bool::from(affine.to_curve().is_torsion_free()),
    };
    Ok(CheckSubgroupSuccessReturn { in_prime_subgroup })
}

pub(super) fn check_g2_subgroup(
    params: CheckSubgroupParams,
    payload: EncodedPointPayload<'_>,
) -> CheckSubgroupReturn {
    let in_prime_subgroup = match parse_g2_on_twist(params.format, payload.bytes)? {
        ParsedG2Point::Identity => true,
        ParsedG2Point::Finite(affine) => bool::from(affine.to_curve().is_torsion_free()),
    };
    Ok(CheckSubgroupSuccessReturn { in_prime_subgroup })
}

pub(super) fn decode_g1(
    params: DecodePointParams,
    payload: EncodedPointPayload<'_>,
) -> GroupValueReturn<Bls12_381Halo2CurvesG1Element> {
    let curve = PairingCurveIdentifier::Bls12_381;
    let group = PairingGroupIdentifier::G1;
    match parse_g1_on_curve(params.format, payload.bytes)? {
        ParsedG1Point::Identity => match params.identity_policy {
            IdentityPointPolicy::Allow => Ok(g1_identity()),
            IdentityPointPolicy::Reject => {
                Err(PairingCapabilityError::IdentityPointDisallowed { curve, group })
            }
        },
        ParsedG1Point::Finite(affine) => {
            let projective = affine.to_curve();
            if !bool::from(projective.is_torsion_free()) {
                return Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve, group });
            }
            Ok(Bls12_381Halo2CurvesG1Element { inner: projective })
        }
    }
}

pub(super) fn decode_g2(
    params: DecodePointParams,
    payload: EncodedPointPayload<'_>,
) -> GroupValueReturn<Bls12_381Halo2CurvesG2Element> {
    let curve = PairingCurveIdentifier::Bls12_381;
    let group = PairingGroupIdentifier::G2;
    match parse_g2_on_twist(params.format, payload.bytes)? {
        ParsedG2Point::Identity => match params.identity_policy {
            IdentityPointPolicy::Allow => Ok(g2_identity()),
            IdentityPointPolicy::Reject => {
                Err(PairingCapabilityError::IdentityPointDisallowed { curve, group })
            }
        },
        ParsedG2Point::Finite(affine) => {
            let projective = affine.to_curve();
            if !bool::from(projective.is_torsion_free()) {
                return Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve, group });
            }
            Ok(Bls12_381Halo2CurvesG2Element { inner: projective })
        }
    }
}

pub(super) fn encode_g1(
    params: EncodePointParams,
    payload: GroupInspectPayload<'_, Bls12_381Halo2CurvesG1Element>,
) -> EncodedPoint {
    let affine = payload.element.inner.to_affine();
    match params.format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            let mut out = vec![0_u8; G1_EVM_WORD_ALIGNED_BYTES];
            debug_assert_eq!(out.len(), BLS12_381_G1_EVM_BYTES);
            if !bool::from(affine.is_identity()) {
                out[SLOT_0_COORD..SLOT_0_END].copy_from_slice(&affine.x.to_bytes());
                out[SLOT_1_COORD..SLOT_1_END].copy_from_slice(&affine.y.to_bytes());
            }
            EncodedPoint { bytes: out }
        }
        SourceGroupEncodingFormat::Compressed => {
            let mut out = vec![0_u8; BLS12_381_G1_COMPRESSED_BYTES];
            if bool::from(affine.is_identity()) {
                out[0] = 0xc0;
            } else {
                out.copy_from_slice(&affine.x.to_bytes());
                out[0] |= 0x80;
                if fq_is_lexicographically_largest(&affine.y) {
                    out[0] |= 0x20;
                }
            }
            EncodedPoint { bytes: out }
        }
    }
}

pub(super) fn encode_g2(
    params: EncodePointParams,
    payload: GroupInspectPayload<'_, Bls12_381Halo2CurvesG2Element>,
) -> EncodedPoint {
    let affine = payload.element.inner.to_affine();
    match params.format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            let mut out = vec![0_u8; G2_EVM_WORD_ALIGNED_BYTES];
            debug_assert_eq!(out.len(), BLS12_381_G2_EVM_BYTES);
            if !bool::from(affine.is_identity()) {
                out[SLOT_0_COORD..SLOT_0_END].copy_from_slice(&affine.x.c0().to_bytes());
                out[SLOT_1_COORD..SLOT_1_END].copy_from_slice(&affine.x.c1().to_bytes());
                out[SLOT_2_COORD..SLOT_2_END].copy_from_slice(&affine.y.c0().to_bytes());
                out[SLOT_3_COORD..SLOT_3_END].copy_from_slice(&affine.y.c1().to_bytes());
            }
            EncodedPoint { bytes: out }
        }
        SourceGroupEncodingFormat::Compressed => {
            let mut out = vec![0_u8; BLS12_381_G2_COMPRESSED_BYTES];
            if bool::from(affine.is_identity()) {
                out[0] = 0xc0;
            } else {
                out[..BLS12_381_BASE_FIELD_BYTES].copy_from_slice(&affine.x.c1().to_bytes());
                out[BLS12_381_BASE_FIELD_BYTES..BLS12_381_G2_COMPRESSED_BYTES]
                    .copy_from_slice(&affine.x.c0().to_bytes());
                out[0] |= 0x80;
                if fq2_is_lexicographically_largest(&affine.y) {
                    out[0] |= 0x20;
                }
            }
            EncodedPoint { bytes: out }
        }
    }
}
