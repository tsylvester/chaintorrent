//! Point-codec, subgroup-check, and pairing-product evaluation helpers for [`super::test_support_models::SyntheticPairingBackend`].

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use pairing_capability::pairing_trait::{
    BLS12_381_TARGET_GROUP_BYTES, BN254_TARGET_GROUP_BYTES, CheckSubgroupParams,
    CheckSubgroupReturn, CheckSubgroupSuccessReturn, EncodePairingProductParams, EncodedPoint,
    EncodedPointPayload, IdentityPointPolicy, MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier, PairingProductCheckReturn,
    PairingProductPayload, SCALAR_CANONICAL_BYTES, SecretMaterialReturn, SourceGroupEncodingFormat,
};

use super::test_field_math::{
    SyntheticG1, SyntheticG2, decode_cyclic_point, encode_cyclic_point, mod_add, mod_mul,
    modulus_for_curve,
};
use super::test_support_models::{SyntheticPairingBackend, SyntheticPairingFault};

pub(super) fn eval_check_subgroup(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    params: CheckSubgroupParams,
    payload: EncodedPointPayload<'_>,
) -> CheckSubgroupReturn {
    match decode_cyclic_point(
        curve,
        group,
        params.format,
        IdentityPointPolicy::Allow,
        payload.bytes,
    ) {
        Ok(_) => Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: true,
        }),
        Err(PairingCapabilityError::PointOutsidePrimeSubgroup { .. }) => {
            Ok(CheckSubgroupSuccessReturn {
                in_prime_subgroup: false,
            })
        }
        Err(err) => Err(err),
    }
}

pub(super) fn eval_encode_g1(
    backend: &SyntheticPairingBackend,
    format: SourceGroupEncodingFormat,
    element: &SyntheticG1,
) -> EncodedPoint {
    let mut bytes = encode_cyclic_point(
        backend.curve,
        PairingGroupIdentifier::G1,
        format,
        &element.dlog_be,
    );
    if backend.fault == SyntheticPairingFault::DivergeEncodeG1 && !bytes.is_empty() {
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
    }
    EncodedPoint { bytes }
}

pub(super) fn eval_pairing_product_is_one(
    backend: &SyntheticPairingBackend,
    payload: PairingProductPayload<'_, SyntheticG1, SyntheticG2>,
) -> PairingProductCheckReturn {
    if backend.fault == SyntheticPairingFault::FailPairingProduct {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if payload.terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: payload.terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }
    if backend.fault == SyntheticPairingFault::FalsePairingProduct {
        return Ok(false);
    }
    let m = modulus_for_curve(backend.curve);
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    for pair in payload.terms {
        let prod = mod_mul(&pair.g1.dlog_be, &pair.g2.dlog_be, &m);
        acc = mod_add(&acc, &prod, &m);
    }
    Ok(acc == [0_u8; SCALAR_CANONICAL_BYTES])
}

pub(super) fn eval_encode_pairing_product(
    backend: &SyntheticPairingBackend,
    params: EncodePairingProductParams,
    payload: PairingProductPayload<'_, SyntheticG1, SyntheticG2>,
) -> SecretMaterialReturn {
    if payload.terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: payload.terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }
    let m = modulus_for_curve(backend.curve);
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    for pair in payload.terms {
        let prod = mod_mul(&pair.g1.dlog_be, &pair.g2.dlog_be, &m);
        acc = mod_add(&acc, &prod, &m);
    }
    let gt_len = match backend.curve {
        PairingCurveIdentifier::Bn254 => BN254_TARGET_GROUP_BYTES,
        PairingCurveIdentifier::Bls12_381 => BLS12_381_TARGET_GROUP_BYTES,
    };
    let mut secret_bytes = vec![0_u8; gt_len];
    secret_bytes[..SCALAR_CANONICAL_BYTES].copy_from_slice(&acc);
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: params.form_descriptor,
        secret_bytes,
    })
    .map_err(|source| PairingCapabilityError::SecretWrapper { source })
}
