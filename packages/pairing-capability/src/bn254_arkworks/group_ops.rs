//! `Bn254ArkworksG1Element` and `Bn254ArkworksG2Element` trait contracts, constant-time scalar multiplication, and bounded MSM.

use core::ops::Add;
use std::fmt::{Debug, Formatter};

use ark_bn254::{Fq, Fq2, G1Projective, G2Projective};
use ark_ec::AdditiveGroup;
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use crate::pairing_trait::{
    GroupValueReturn, MAX_MSM_TERMS, MsmTerm, PairingCapabilityError, PairingGroupIdentifier,
};

use super::interface::{Bn254ArkworksG1Element, Bn254ArkworksG2Element, Bn254ArkworksScalar};
use super::point_codecs::{encode_g1_compressed_array, encode_g2_compressed_array};
use super::scalar_ops::fr_to_be_bytes;

impl PartialEq for Bn254ArkworksG1Element {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for Bn254ArkworksG1Element {}

impl Debug for Bn254ArkworksG1Element {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let compressed = encode_g1_compressed_array(&self.inner);
        f.debug_struct("Bn254ArkworksG1Element")
            .field("is_identity", &(self.inner == G1Projective::ZERO))
            .field("compressed", &compressed)
            .finish()
    }
}

impl PartialEq for Bn254ArkworksG2Element {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for Bn254ArkworksG2Element {}

impl Debug for Bn254ArkworksG2Element {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let compressed = encode_g2_compressed_array(&self.inner);
        f.debug_struct("Bn254ArkworksG2Element")
            .field("is_identity", &(self.inner == G2Projective::ZERO))
            .field("compressed", &compressed)
            .finish()
    }
}

fn ct_select_fq(when_zero: &Fq, when_one: &Fq, choice: Choice) -> Fq {
    let mut selected = *when_zero;
    for (dst, src) in selected.0.0.iter_mut().zip(when_one.0.0.iter()) {
        *dst = u64::conditional_select(dst, src, choice);
    }
    selected
}

fn ct_select_fq2(when_zero: &Fq2, when_one: &Fq2, choice: Choice) -> Fq2 {
    Fq2::new(
        ct_select_fq(&when_zero.c0, &when_one.c0, choice),
        ct_select_fq(&when_zero.c1, &when_one.c1, choice),
    )
}

fn ct_select_g1(when_zero: &G1Projective, when_one: &G1Projective, choice: Choice) -> G1Projective {
    let mut selected = *when_zero;
    selected.x = ct_select_fq(&when_zero.x, &when_one.x, choice);
    selected.y = ct_select_fq(&when_zero.y, &when_one.y, choice);
    selected.z = ct_select_fq(&when_zero.z, &when_one.z, choice);
    selected
}

fn ct_select_g2(when_zero: &G2Projective, when_one: &G2Projective, choice: Choice) -> G2Projective {
    let mut selected = *when_zero;
    selected.x = ct_select_fq2(&when_zero.x, &when_one.x, choice);
    selected.y = ct_select_fq2(&when_zero.y, &when_one.y, choice);
    selected.z = ct_select_fq2(&when_zero.z, &when_one.z, choice);
    selected
}

const BIT_SHIFTS_MSB_TO_LSB: [u8; 8] = [7, 6, 5, 4, 3, 2, 1, 0];

/// Executes a fixed `256`-bit constant-time double-and-always-add scalar multiplication on `G1`.
pub(super) fn ct_mul_g1(
    element: &Bn254ArkworksG1Element,
    scalar: &Bn254ArkworksScalar,
) -> Bn254ArkworksG1Element {
    let mut scalar_bytes = fr_to_be_bytes(&scalar.inner);
    let base = element.inner;
    let mut acc = G1Projective::ZERO;
    for byte in &scalar_bytes {
        for shift in BIT_SHIFTS_MSB_TO_LSB {
            let doubled = acc.double();
            let added = Add::add(doubled, base);
            let bit = (*byte >> shift) & 1_u8;
            acc = ct_select_g1(&doubled, &added, Choice::from(bit));
        }
    }
    scalar_bytes.zeroize();
    Bn254ArkworksG1Element { inner: acc }
}

/// Executes a fixed `256`-bit constant-time double-and-always-add scalar multiplication on `G2`.
pub(super) fn ct_mul_g2(
    element: &Bn254ArkworksG2Element,
    scalar: &Bn254ArkworksScalar,
) -> Bn254ArkworksG2Element {
    let mut scalar_bytes = fr_to_be_bytes(&scalar.inner);
    let base = element.inner;
    let mut acc = G2Projective::ZERO;
    for byte in &scalar_bytes {
        for shift in BIT_SHIFTS_MSB_TO_LSB {
            let doubled = acc.double();
            let added = Add::add(doubled, base);
            let bit = (*byte >> shift) & 1_u8;
            acc = ct_select_g2(&doubled, &added, Choice::from(bit));
        }
    }
    scalar_bytes.zeroize();
    Bn254ArkworksG2Element { inner: acc }
}

/// Evaluates bounded (`1..=MAX_MSM_TERMS`) constant-time multi-scalar multiplication in `G1`.
pub(super) fn msm_g1(
    terms: &[MsmTerm<Bn254ArkworksG1Element, Bn254ArkworksScalar>],
) -> GroupValueReturn<Bn254ArkworksG1Element> {
    if terms.is_empty() {
        return Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G1,
        });
    }
    if terms.len() > MAX_MSM_TERMS {
        return Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G1,
            actual_terms: terms.len(),
            max_terms: MAX_MSM_TERMS,
        });
    }
    let mut acc = G1Projective::ZERO;
    for term in terms {
        let scaled = ct_mul_g1(&term.base, &term.scalar);
        acc = Add::add(acc, scaled.inner);
    }
    Ok(Bn254ArkworksG1Element { inner: acc })
}

/// Evaluates bounded (`1..=MAX_MSM_TERMS`) constant-time multi-scalar multiplication in `G2`.
pub(super) fn msm_g2(
    terms: &[MsmTerm<Bn254ArkworksG2Element, Bn254ArkworksScalar>],
) -> GroupValueReturn<Bn254ArkworksG2Element> {
    if terms.is_empty() {
        return Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G2,
        });
    }
    if terms.len() > MAX_MSM_TERMS {
        return Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G2,
            actual_terms: terms.len(),
            max_terms: MAX_MSM_TERMS,
        });
    }
    let mut acc = G2Projective::ZERO;
    for term in terms {
        let scaled = ct_mul_g2(&term.base, &term.scalar);
        acc = Add::add(acc, scaled.inner);
    }
    Ok(Bn254ArkworksG2Element { inner: acc })
}
