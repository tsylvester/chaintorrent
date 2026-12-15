//! Unit tests and independent `num-bigint` `(p^12 - 1) / r` `EIP-197` optimal ate Miller-loop reference helpers for `Bn254Halo2CurvesPairing` target-group `GT` pairing products.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::ops::{Add, Div, Mul, Neg, Rem, Sub};

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperError,
};
use halo2curves::bn256::{Fq, Fq2, Fq6, Fq12};
use halo2curves::ff::Field;
use num_bigint::BigUint;

use crate::pairing_trait::{
    BN254_BASE_FIELD_BYTES, BN254_SCALAR_MODULUS_BE, BN254_TARGET_GROUP_BYTES,
    EncodePairingProductParamsOverrides, IPairingCapability, MAX_PAIRING_PRODUCT_PAIRS,
    PairingCapabilityError, PairingProductParamsOverrides, PairingProductPayloadOverrides,
    PairingTerm, PairingTermOverrides, build_encode_pairing_product_params,
    build_group_constant_params, build_group_constant_payload, build_group_unary_params,
    build_group_unary_payload, build_pairing_product_params, build_pairing_product_payload,
    build_pairing_term,
};

use super::{
    Bn254Halo2CurvesG1ElementOverrides, Bn254Halo2CurvesG2ElementOverrides,
    Bn254Halo2CurvesPairingConstructorParamsOverrides, build_bn254_halo2curves_g1_element,
    build_bn254_halo2curves_g2_element, build_bn254_halo2curves_pairing,
};

const BN254_BASE_PRIME_P_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
];

const EIP197_G2_X_C1_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x19, 0x8e, 0x93, 0x93, 0x92, 0x0d, 0x48, 0x3a, 0x72, 0x60, 0xbf, 0xb7, 0x31, 0xfb, 0x5d, 0x25,
    0xf1, 0xaa, 0x49, 0x33, 0x35, 0xa9, 0xe7, 0x12, 0x97, 0xe4, 0x85, 0xb7, 0xae, 0xf3, 0x12, 0xc2,
];

const EIP197_G2_X_C0_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x18, 0x00, 0xde, 0xef, 0x12, 0x1f, 0x1e, 0x76, 0x42, 0x6a, 0x00, 0x66, 0x5e, 0x5c, 0x44, 0x79,
    0x67, 0x43, 0x22, 0xd4, 0xf7, 0x5e, 0xda, 0xdd, 0x46, 0xde, 0xbd, 0x5c, 0xd9, 0x92, 0xf6, 0xed,
];

const EIP197_G2_Y_C1_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x09, 0x06, 0x89, 0xd0, 0x58, 0x5f, 0xf0, 0x75, 0xec, 0x9e, 0x99, 0xad, 0x69, 0x0c, 0x33, 0x95,
    0xbc, 0x4b, 0x31, 0x33, 0x70, 0xb3, 0x8e, 0xf3, 0x55, 0xac, 0xda, 0xdc, 0xd1, 0x22, 0x97, 0x5b,
];

const EIP197_G2_Y_C0_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x12, 0xc8, 0x5e, 0xa5, 0xdb, 0x8c, 0x6d, 0xeb, 0x4a, 0xab, 0x71, 0x80, 0x8d, 0xcb, 0x40, 0x8f,
    0xe3, 0xd1, 0xe7, 0x69, 0x0c, 0x43, 0xd3, 0x7b, 0x4c, 0xe6, 0xcc, 0x01, 0x66, 0xfa, 0x7d, 0xaa,
];

const BN254_ATE_LOOP_COUNT: u128 = 6_u128 * 4_965_661_367_192_848_881_u128 + 2_u128;

#[derive(Clone, Copy)]
struct AffineFp12Point {
    x: Fq12,
    y: Fq12,
}

fn fq_from_be_literal(be: &[u8; BN254_BASE_FIELD_BYTES]) -> Fq {
    let mut le = *be;
    le.reverse();
    Option::<Fq>::from(Fq::from_bytes(&le)).expect("EIP-197 constant < p")
}

fn fq12_from_u64(val: u64) -> Fq12 {
    Fq12::new(
        Fq6::new(Fq2::new(Fq::from(val), Fq::ZERO), Fq2::ZERO, Fq2::ZERO),
        Fq6::ZERO,
    )
}

pub(super) fn fq12_pow_biguint(base: Fq12, exponent: &BigUint) -> Fq12 {
    let mut acc = Fq12::ONE;
    for bit_index in (0..exponent.bits()).rev() {
        acc = acc.square();
        if exponent.bit(bit_index) {
            acc = Mul::mul(acc, base);
        }
    }
    acc
}

pub(super) fn serialize_fq12_eip197_be(element: &Fq12) -> [u8; BN254_TARGET_GROUP_BYTES] {
    let coeffs = [
        *element.c0().c0().c0(),
        *element.c0().c0().c1(),
        *element.c0().c1().c0(),
        *element.c0().c1().c1(),
        *element.c0().c2().c0(),
        *element.c0().c2().c1(),
        *element.c1().c0().c0(),
        *element.c1().c0().c1(),
        *element.c1().c1().c0(),
        *element.c1().c1().c1(),
        *element.c1().c2().c0(),
        *element.c1().c2().c1(),
    ];
    let mut out = [0_u8; BN254_TARGET_GROUP_BYTES];
    for (idx, coeff) in coeffs.iter().enumerate() {
        let mut be = coeff.to_bytes();
        be.reverse();
        let start = idx
            .checked_mul(BN254_BASE_FIELD_BYTES)
            .expect("coefficient byte offset fits in usize");
        let end = start
            .checked_add(BN254_BASE_FIELD_BYTES)
            .expect("coefficient byte end offset fits in usize");
        out[start..end].copy_from_slice(&be);
    }
    out
}

struct AffineStepOutcome {
    point: AffineFp12Point,
    line: Fq12,
}

fn affine_double_and_line(t: AffineFp12Point, p: AffineFp12Point) -> AffineStepOutcome {
    let three_x_sq = Mul::mul(fq12_from_u64(3), t.x.square());
    let two_y_inv = Option::<Fq12>::from(Add::add(t.y, t.y).invert())
        .expect("non-2-torsion BN254 point has invertible 2*Y in Fp12");
    let slope = Mul::mul(three_x_sq, two_y_inv);
    let line = Sub::sub(Sub::sub(p.y, t.y), Mul::mul(slope, Sub::sub(p.x, t.x)));
    let next_x = Sub::sub(Sub::sub(slope.square(), t.x), t.x);
    let next_y = Sub::sub(Mul::mul(slope, Sub::sub(t.x, next_x)), t.y);
    AffineStepOutcome {
        point: AffineFp12Point {
            x: next_x,
            y: next_y,
        },
        line,
    }
}

fn affine_add_and_line(
    t: AffineFp12Point,
    r: AffineFp12Point,
    p: AffineFp12Point,
) -> AffineStepOutcome {
    let dx_inv = Option::<Fq12>::from(Sub::sub(r.x, t.x).invert())
        .expect("distinct Miller-loop operands have invertible X_R - X_T in Fp12");
    let slope = Mul::mul(Sub::sub(r.y, t.y), dx_inv);
    let line = Sub::sub(Sub::sub(p.y, t.y), Mul::mul(slope, Sub::sub(p.x, t.x)));
    let next_x = Sub::sub(Sub::sub(slope.square(), t.x), r.x);
    let next_y = Sub::sub(Mul::mul(slope, Sub::sub(t.x, next_x)), t.y);
    AffineStepOutcome {
        point: AffineFp12Point {
            x: next_x,
            y: next_y,
        },
        line,
    }
}

/// Evaluates the `EIP-197` optimal ate Miller loop directly on `E(Fp12): Y^2 = X^3 + 3` for the `EIP-196`/`EIP-197` generators and raises the unreduced Miller-loop output to exact `(p^12 - 1) / r` via `num-bigint`.
pub(super) fn reference_eip197_generator_pairing_exact_gt() -> Fq12 {
    let p_big = BigUint::from_bytes_be(&BN254_BASE_PRIME_P_BE);
    let r_big = BigUint::from_bytes_be(&BN254_SCALAR_MODULUS_BE);
    let p_pow_12_minus_1 = Sub::sub(p_big.pow(12_u32), BigUint::from(1_u8));
    assert_eq!(
        Rem::rem(&p_pow_12_minus_1, &r_big),
        BigUint::from(0_u8),
        "BN254 prime subgroup order r must divide p^12 - 1"
    );
    let exact_exponent = Div::div(&p_pow_12_minus_1, &r_big);

    let p_point = AffineFp12Point {
        x: fq12_from_u64(1),
        y: fq12_from_u64(2),
    };
    let g2_x = Fq2::new(
        fq_from_be_literal(&EIP197_G2_X_C0_BE),
        fq_from_be_literal(&EIP197_G2_X_C1_BE),
    );
    let g2_y = Fq2::new(
        fq_from_be_literal(&EIP197_G2_Y_C0_BE),
        fq_from_be_literal(&EIP197_G2_Y_C1_BE),
    );
    let psi_q = AffineFp12Point {
        x: Fq12::new(Fq6::new(Fq2::ZERO, g2_x, Fq2::ZERO), Fq6::ZERO),
        y: Fq12::new(Fq6::ZERO, Fq6::new(Fq2::ZERO, g2_y, Fq2::ZERO)),
    };
    assert_eq!(
        psi_q.y.square(),
        Add::add(Mul::mul(psi_q.x.square(), psi_q.x), fq12_from_u64(3)),
        "untwisted EIP-197 G2 generator must lie on E(Fp12): Y^2 = X^3 + 3"
    );

    let mut t = psi_q;
    let mut f = Fq12::ONE;
    for bit_idx in (0..64_u32).rev() {
        let double_step = affine_double_and_line(t, p_point);
        f = Mul::mul(f.square(), double_step.line);
        t = double_step.point;
        if ((BN254_ATE_LOOP_COUNT >> bit_idx) & 1_u128) == 1_u128 {
            let add_step = affine_add_and_line(t, psi_q, p_point);
            f = Mul::mul(f, add_step.line);
            t = add_step.point;
        }
    }

    let q1 = AffineFp12Point {
        x: fq12_pow_biguint(psi_q.x, &p_big),
        y: fq12_pow_biguint(psi_q.y, &p_big),
    };
    let neg_q2 = AffineFp12Point {
        x: fq12_pow_biguint(q1.x, &p_big),
        y: Neg::neg(fq12_pow_biguint(q1.y, &p_big)),
    };
    let q1_step = affine_add_and_line(t, q1, p_point);
    f = Mul::mul(f, q1_step.line);
    let neg_q2_step = affine_add_and_line(q1_step.point, neg_q2, p_point);
    f = Mul::mul(f, neg_q2_step.line);

    fq12_pow_biguint(f, &exact_exponent)
}

/// Covers: CR-10, E93, BRANCH-PAIRING-EMPTY-TERMS-REFUSED, BRANCH-PAIRING-TERMS-EXCEED-MAXIMUM, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-PAIRING-PRODUCT-IS-ONE-FALSE, BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-REFUSED, BRANCH-ENCODE-PAIRING-PRODUCT-EXACT-VALID
/// Contract: pairing_product_is_one and encode_pairing_product enforce 1..=32 arity bounds, propagate SecretWrapperError on custody refusal, return true/Fq12::ONE on cancelling and identity pairs, and match direct num-bigint (p^12 - 1) / r EIP-197 Miller-loop exponentiation.
/// Arrange: empty terms, 33-pair slice, 32-pair cancelling slice, identity pair, ([3]G1, [5]G2) pair, zero/oversized/mismatched SecretFormDescriptor values, and independent num-bigint EIP-197 reference GT bytes.
/// Act: invoke pairing_product_is_one and encode_pairing_product across each arity, custody, and algebraic case.
/// Assert: 0 pairs returns EmptyPairingTerms, 33 pairs returns PairingTermsExceedMaximum, custody refusals surface exact SecretWrapperError via Error::source, cancelling/identity verdicts are true, non-cancelling verdict is false, and encoded 384B GT bytes equal exact reference (p^12 - 1)/r powers.
#[test]
fn pairing_products_enforce_bounds_custody_and_match_direct_num_bigint_eip197_exact_exponentiation()
{
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let g1_id = capability.g1_identity(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g1_neg = capability.g1_neg(
        build_group_unary_params(Default::default()),
        build_group_unary_payload(&g1_gen, Default::default()),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let over_pairs = MAX_PAIRING_PRODUCT_PAIRS
        .checked_add(1)
        .expect("MAX_PAIRING_PRODUCT_PAIRS + 1 fits in usize");
    let over_terms: Vec<PairingTerm<_, _>> = (0..over_pairs)
        .map(|_| {
            build_pairing_term(
                &capability,
                PairingTermOverrides {
                    g1: Some(g1_gen.clone()),
                    g2: Some(g2_gen.clone()),
                },
            )
        })
        .collect();
    let max_cancelling_terms: Vec<PairingTerm<_, _>> = (0..MAX_PAIRING_PRODUCT_PAIRS)
        .map(|idx| {
            let g1_elem = if idx % 2 == 0 {
                g1_gen.clone()
            } else {
                g1_neg.clone()
            };
            build_pairing_term(
                &capability,
                PairingTermOverrides {
                    g1: Some(g1_elem),
                    g2: Some(g2_gen.clone()),
                },
            )
        })
        .collect();
    let identity_pair = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_id),
            g2: Some(g2_gen.clone()),
        },
    )];
    let generator_pair = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_gen),
            g2: Some(g2_gen),
        },
    )];
    let scaled_pair = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(build_bn254_halo2curves_g1_element(
                Bn254Halo2CurvesG1ElementOverrides { seed: Some(3) },
            )),
            g2: Some(build_bn254_halo2curves_g2_element(
                Bn254Halo2CurvesG2ElementOverrides { seed: Some(5) },
            )),
        },
    )];
    let zero_gt_descriptor = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: 0,
    };
    let over_max_len = MAX_SECRET_BYTE_LENGTH
        .checked_add(1)
        .expect("MAX_SECRET_BYTE_LENGTH + 1 fits in usize");
    let over_gt_descriptor = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: over_max_len,
    };
    let mismatch_gt_descriptor = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: 32,
    };
    let reference_gen_gt = reference_eip197_generator_pairing_exact_gt();
    let reference_gen_bytes = serialize_fq12_eip197_be(&reference_gen_gt);
    let reference_fifteen_gt = fq12_pow_biguint(reference_gen_gt, &BigUint::from(15_u8));
    let reference_fifteen_bytes = serialize_fq12_eip197_be(&reference_fifteen_gt);
    let reference_one_bytes = serialize_fq12_eip197_be(&Fq12::ONE);

    // Act
    let empty_check_err = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&[], PairingProductPayloadOverrides),
    );
    let empty_encode_err = capability.encode_pairing_product(
        build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
        build_pairing_product_payload(&[], PairingProductPayloadOverrides),
    );
    let over_check_err = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&over_terms, PairingProductPayloadOverrides),
    );
    let over_encode_err = capability.encode_pairing_product(
        build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
        build_pairing_product_payload(&over_terms, PairingProductPayloadOverrides),
    );
    let cancelling_verdict = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&max_cancelling_terms, PairingProductPayloadOverrides),
    );
    let generator_verdict = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
    );
    let custody_zero_err = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                form_descriptor: Some(zero_gt_descriptor),
            }),
            build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
        )
        .expect_err("0-byte GT descriptor must be refused");
    let custody_over_err = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                form_descriptor: Some(over_gt_descriptor),
            }),
            build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
        )
        .expect_err("oversized GT descriptor must be refused");
    let custody_mismatch_err = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                form_descriptor: Some(mismatch_gt_descriptor),
            }),
            build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
        )
        .expect_err("32-byte GT descriptor must refuse 384-byte BN254 GT output");
    let encoded_identity_gt = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
            build_pairing_product_payload(&identity_pair, PairingProductPayloadOverrides),
        )
        .expect("all-identity pair encodes to Fq12::ONE cleanly");
    let encoded_generator_gt = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
            build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
        )
        .expect("generator pairing encodes cleanly");
    let encoded_scaled_gt = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
            build_pairing_product_payload(&scaled_pair, PairingProductPayloadOverrides),
        )
        .expect("scaled ([3]G1, [5]G2) pairing encodes cleanly");

    // Assert
    assert_eq!(
        empty_check_err,
        Err(PairingCapabilityError::EmptyPairingTerms)
    );
    assert_eq!(
        empty_encode_err,
        Err(PairingCapabilityError::EmptyPairingTerms)
    );
    assert_eq!(
        over_check_err,
        Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: over_pairs,
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        })
    );
    assert_eq!(
        over_encode_err,
        Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: over_pairs,
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        })
    );
    assert_eq!(cancelling_verdict, Ok(true));
    assert_eq!(generator_verdict, Ok(false));
    assert_eq!(
        custody_zero_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::ZeroDeclaredByteLength,
        }
    );
    assert_eq!(
        custody_over_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: over_max_len,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
        }
    );
    assert_eq!(
        custody_mismatch_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 32,
                actual_byte_length: BN254_TARGET_GROUP_BYTES,
            },
        }
    );
    assert_eq!(
        custody_mismatch_err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied(),
        Some(SecretWrapperError::ByteLengthMismatch {
            declared_byte_length: 32,
            actual_byte_length: BN254_TARGET_GROUP_BYTES,
        })
    );
    assert_eq!(
        encoded_identity_gt.expose_secret_bytes(),
        reference_one_bytes.as_slice()
    );
    assert_eq!(
        encoded_generator_gt.expose_secret_bytes(),
        reference_gen_bytes.as_slice()
    );
    assert_eq!(
        encoded_scaled_gt.expose_secret_bytes(),
        reference_fifteen_bytes.as_slice()
    );
} // pairing_products_enforce_bounds_custody_and_match_direct_num_bigint_eip197_exact_exponentiation
