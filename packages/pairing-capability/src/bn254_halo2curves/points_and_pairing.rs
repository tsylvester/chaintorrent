//! G1/G2 traits, constant-time scalar multiplication, bounded MSM, and exact (p^12 - 1) / r pairing products for [super].

use std::ops::{Add, Neg};

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use halo2curves::bn256::{Fq, Fq2, Fq12, G1, G1Affine, G2, G2Affine, Gt, multi_miller_loop};
use halo2curves::ff::Field;
use halo2curves::group::{Curve, Group};
use halo2curves::pairing::MillerLoopResult;
use subtle::ConditionallySelectable;
use zeroize::Zeroize;

use crate::pairing_trait::{
    BN254_G1_COMPRESSED_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_TARGET_GROUP_BYTES,
    EncodePairingProductParams, GroupMsmPayload, GroupValueReturn, IPairingCapability,
    MAX_MSM_TERMS, MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError, PairingGroupIdentifier,
    PairingProductCheckReturn, PairingProductPayload, PairingTerm,
};

use super::interface::{
    Bn254Halo2CurvesG1Element, Bn254Halo2CurvesG2Element, Bn254Halo2CurvesPairing,
    Bn254Halo2CurvesScalar,
};
use super::scalars::fr_to_canonical_be_bytes;

pub(super) const BIT_SHIFTS_MSB_FIRST: [u32; 8] = [7, 6, 5, 4, 3, 2, 1, 0];

pub(super) fn fq_to_be_bytes(coord: &Fq) -> [u8; EVM_ABI_WORD_BYTES] {
    let mut le = coord.to_bytes();
    let mut be = le;
    be.reverse();
    le.zeroize();
    be
}

pub(super) fn fq_is_lexicographically_positive(coord: &Fq) -> bool {
    let neg_coord = Neg::neg(*coord);
    fq_to_be_bytes(coord) > fq_to_be_bytes(&neg_coord)
}

pub(super) fn fq2_is_lexicographically_positive(coord: &Fq2) -> bool {
    if *coord.c1() == Fq::ZERO {
        fq_is_lexicographically_positive(coord.c0())
    } else {
        fq_is_lexicographically_positive(coord.c1())
    }
}

pub(super) fn encode_g1_compressed_array(point: &G1) -> [u8; BN254_G1_COMPRESSED_BYTES] {
    let mut out = [0_u8; BN254_G1_COMPRESSED_BYTES];
    if bool::from(point.is_identity()) {
        out[0] = 0x80;
        return out;
    }
    let affine = point.to_affine();
    out = fq_to_be_bytes(&affine.x);
    if fq_is_lexicographically_positive(&affine.y) {
        out[0] |= 0x40;
    }
    out
}

pub(super) fn encode_g2_compressed_array(point: &G2) -> [u8; BN254_G2_COMPRESSED_BYTES] {
    let mut out = [0_u8; BN254_G2_COMPRESSED_BYTES];
    if bool::from(point.is_identity()) {
        out[0] = 0x80;
        return out;
    }
    let affine = point.to_affine();
    let x_c1_be = fq_to_be_bytes(affine.x.c1());
    let x_c0_be = fq_to_be_bytes(affine.x.c0());
    out[..EVM_ABI_WORD_BYTES].copy_from_slice(&x_c1_be);
    out[EVM_ABI_WORD_BYTES..BN254_G2_COMPRESSED_BYTES].copy_from_slice(&x_c0_be);
    if fq2_is_lexicographically_positive(&affine.y) {
        out[0] |= 0x40;
    }
    out
}

impl PartialEq for Bn254Halo2CurvesG1Element {
    fn eq(&self, other: &Self) -> bool {
        self.point == other.point
    }
}

impl Eq for Bn254Halo2CurvesG1Element {}

impl std::fmt::Debug for Bn254Halo2CurvesG1Element {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let is_identity = bool::from(self.point.is_identity());
        let compressed = encode_g1_compressed_array(&self.point);
        f.debug_struct("Bn254Halo2CurvesG1Element")
            .field("is_identity", &is_identity)
            .field("compressed_be", &compressed)
            .finish()
    }
}

impl PartialEq for Bn254Halo2CurvesG2Element {
    fn eq(&self, other: &Self) -> bool {
        self.point == other.point
    }
}

impl Eq for Bn254Halo2CurvesG2Element {}

impl std::fmt::Debug for Bn254Halo2CurvesG2Element {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let is_identity = bool::from(self.point.is_identity());
        let compressed = encode_g2_compressed_array(&self.point);
        f.debug_struct("Bn254Halo2CurvesG2Element")
            .field("is_identity", &is_identity)
            .field("compressed_be", &compressed)
            .finish()
    }
}

pub(super) fn constant_time_scalar_mul_group<G>(base: &G, scalar: &Bn254Halo2CurvesScalar) -> G
where
    G: Group + ConditionallySelectable + Copy + Add<Output = G>,
{
    let mut scalar_be = fr_to_canonical_be_bytes(&scalar.value);
    let mut acc = G::identity();
    for &byte in &scalar_be {
        for shift in BIT_SHIFTS_MSB_FIRST {
            let doubled = acc.double();
            let added = Add::add(doubled, *base);
            let bit = byte.wrapping_shr(shift) & 1_u8;
            acc = G::conditional_select(&doubled, &added, subtle::Choice::from(bit));
        }
    }
    scalar_be.zeroize();
    acc
}

pub(super) fn evaluate_g1_msm(
    capability: &Bn254Halo2CurvesPairing,
    payload: GroupMsmPayload<'_, Bn254Halo2CurvesG1Element, Bn254Halo2CurvesScalar>,
) -> GroupValueReturn<Bn254Halo2CurvesG1Element> {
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
    let mut acc = capability.g1_identity(
        crate::pairing_trait::GroupConstantParams,
        crate::pairing_trait::GroupConstantPayload,
    );
    for term in payload.terms {
        let scaled = capability.g1_mul(
            crate::pairing_trait::GroupScalarMulParams,
            crate::pairing_trait::GroupScalarMulPayload {
                element: &term.base,
                scalar: &term.scalar,
            },
        );
        acc = capability.g1_add(
            crate::pairing_trait::GroupBinaryParams,
            crate::pairing_trait::GroupBinaryPayload {
                lhs: &acc,
                rhs: &scaled,
            },
        );
    }
    Ok(acc)
}

pub(super) fn evaluate_g2_msm(
    capability: &Bn254Halo2CurvesPairing,
    payload: GroupMsmPayload<'_, Bn254Halo2CurvesG2Element, Bn254Halo2CurvesScalar>,
) -> GroupValueReturn<Bn254Halo2CurvesG2Element> {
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
    let mut acc = capability.g2_identity(
        crate::pairing_trait::GroupConstantParams,
        crate::pairing_trait::GroupConstantPayload,
    );
    for term in payload.terms {
        let scaled = capability.g2_mul(
            crate::pairing_trait::GroupScalarMulParams,
            crate::pairing_trait::GroupScalarMulPayload {
                element: &term.base,
                scalar: &term.scalar,
            },
        );
        acc = capability.g2_add(
            crate::pairing_trait::GroupBinaryParams,
            crate::pairing_trait::GroupBinaryPayload {
                lhs: &acc,
                rhs: &scaled,
            },
        );
    }
    Ok(acc)
}

fn serialize_fq12_eip197_secret_vec(fq12: &Fq12) -> Vec<u8> {
    let mut coeffs = [
        *fq12.c0().c0().c0(),
        *fq12.c0().c0().c1(),
        *fq12.c0().c1().c0(),
        *fq12.c0().c1().c1(),
        *fq12.c0().c2().c0(),
        *fq12.c0().c2().c1(),
        *fq12.c1().c0().c0(),
        *fq12.c1().c0().c1(),
        *fq12.c1().c1().c0(),
        *fq12.c1().c1().c1(),
        *fq12.c1().c2().c0(),
        *fq12.c1().c2().c1(),
    ];
    let mut out = Vec::with_capacity(BN254_TARGET_GROUP_BYTES);
    for coeff in &mut coeffs {
        let mut le = coeff.to_bytes();
        let mut be = le;
        be.reverse();
        out.extend_from_slice(&be);
        le.zeroize();
        be.zeroize();
        *coeff = Fq::ZERO;
    }
    std::hint::black_box(&coeffs);
    out
}

fn evaluate_reduced_pairing_gt(
    terms: &[PairingTerm<Bn254Halo2CurvesG1Element, Bn254Halo2CurvesG2Element>],
) -> Gt {
    let mut g1_affines = Vec::with_capacity(terms.len());
    let mut g2_affines = Vec::with_capacity(terms.len());
    for term in terms {
        if !bool::from(term.g1.point.is_identity()) && !bool::from(term.g2.point.is_identity()) {
            g1_affines.push(term.g1.point.to_affine());
            g2_affines.push(term.g2.point.to_affine());
        }
    }
    if g1_affines.is_empty() {
        return Gt::identity();
    }
    let miller_pairs: Vec<(&G1Affine, &G2Affine)> =
        g1_affines.iter().zip(g2_affines.iter()).collect();
    multi_miller_loop(&miller_pairs).final_exponentiation()
}

pub(super) fn evaluate_pairing_product_is_one(
    payload: PairingProductPayload<'_, Bn254Halo2CurvesG1Element, Bn254Halo2CurvesG2Element>,
) -> PairingProductCheckReturn {
    if payload.terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: payload.terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }
    let mut gt = evaluate_reduced_pairing_gt(payload.terms);
    let is_one = gt == Gt::identity();
    gt = Gt::identity();
    std::hint::black_box(&gt);
    Ok(is_one)
}

pub(super) fn encode_pairing_product_exact(
    params: EncodePairingProductParams,
    payload: PairingProductPayload<'_, Bn254Halo2CurvesG1Element, Bn254Halo2CurvesG2Element>,
) -> crate::pairing_trait::SecretMaterialReturn {
    if payload.terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: payload.terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }
    let mut gt = evaluate_reduced_pairing_gt(payload.terms);
    let mut fq12 = *gt.inner();
    let secret_bytes = serialize_fq12_eip197_secret_vec(&fq12);
    fq12 = Fq12::ZERO;
    gt = Gt::identity();
    std::hint::black_box(&fq12);
    std::hint::black_box(&gt);
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: params.form_descriptor,
        secret_bytes,
    })
    .map_err(|source| PairingCapabilityError::SecretWrapper { source })
}
