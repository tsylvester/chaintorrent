//! Unit tests proving `Bls12_381Halo2CurvesPairing::try_new`, `declaration`, `test-support` builders, `Bls12_381Halo2CurvesScalar` trait contracts, and `Fr` ring arithmetic and inversion for [`super`].

#![allow(clippy::expect_used)]

use std::cell::RefCell;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, DeclarationParamsOverrides, DeclarationPayloadOverrides,
    DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides, EncodeScalarParamsOverrides,
    GroupConstantParamsOverrides, GroupConstantPayloadOverrides, GroupScalarMulParamsOverrides,
    GroupScalarMulPayloadOverrides, IPairingCapability, PairingCapabilityError,
    PairingCurveIdentifier, PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES,
    ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides, ScalarConstantParamsOverrides,
    ScalarConstantPayloadOverrides, ScalarInspectParamsOverrides, ScalarInspectPayloadOverrides,
    ScalarInvertParamsOverrides, ScalarUnaryParamsOverrides, ScalarUnaryPayloadOverrides,
    ScalarZeroPolicy, TargetGroupEncodingIdentifier, build_declaration_params,
    build_declaration_payload, build_decode_scalar_params, build_decode_scalar_payload,
    build_encode_scalar_params, build_group_constant_params, build_group_constant_payload,
    build_group_scalar_mul_params, build_group_scalar_mul_payload, build_scalar_binary_params,
    build_scalar_binary_payload, build_scalar_constant_params, build_scalar_constant_payload,
    build_scalar_inspect_params, build_scalar_inspect_payload, build_scalar_invert_params,
    build_scalar_unary_params, build_scalar_unary_payload,
};

use super::{
    Bls12_381Halo2CurvesG1ElementOverrides, Bls12_381Halo2CurvesG2ElementOverrides,
    Bls12_381Halo2CurvesPairing, Bls12_381Halo2CurvesPairingConstructorParamsOverrides,
    Bls12_381Halo2CurvesScalarOverrides, build_bls12_381_halo2curves_g1_element,
    build_bls12_381_halo2curves_g2_element, build_bls12_381_halo2curves_pairing,
    build_bls12_381_halo2curves_pairing_constructor_params, build_bls12_381_halo2curves_scalar,
};

thread_local! {
    static DROPPED_SCALAR_LIMBS: RefCell<Vec<[u64; 4]>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn observe_dropped_scalar_limbs(limbs: [u64; 4]) {
    DROPPED_SCALAR_LIMBS.with(|recorded| {
        recorded.borrow_mut().push(limbs);
    });
}

fn clear_dropped_scalar_limbs() {
    DROPPED_SCALAR_LIMBS.with(|recorded| {
        recorded.borrow_mut().clear();
    });
}

fn take_dropped_scalar_limbs() -> Vec<[u64; 4]> {
    DROPPED_SCALAR_LIMBS.with(|recorded| std::mem::take(&mut *recorded.borrow_mut()))
}

pub(super) fn modulus_minus_one_be() -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut out = BLS12_381_SCALAR_MODULUS_BE;
    out[31] = 0x00;
    out
}

/// Covers: CR-10, BRANCH-PAIRING-TRY-NEW-VALID, BRANCH-DECLARATION
/// Contract: Bls12_381Halo2CurvesPairing::try_new constructs a Copy/Eq BLS12-381 capability whose declaration reports BothSourceGroupsMsm, Bls12_381Cfrg, and BLS12_381_SCALAR_MODULUS_BE.
/// Arrange: Bls12_381Halo2CurvesPairingConstructorParams built via build_bls12_381_halo2curves_pairing_constructor_params.
/// Act: construct Bls12_381Halo2CurvesPairing via try_new and query declaration.
/// Assert: try_new returns Ok, copied instances compare equal, and declaration fields match BLS12-381 constants.
#[test]
fn try_new_constructs_validated_bls12_381_declaration_and_copy_eq_capability() {
    // Arrange
    let params = build_bls12_381_halo2curves_pairing_constructor_params(
        Bls12_381Halo2CurvesPairingConstructorParamsOverrides,
    );

    // Act
    let capability =
        Bls12_381Halo2CurvesPairing::try_new(params).expect("valid BLS12-381 constructor params");
    let copied = capability;
    let declaration = capability.declaration(
        build_declaration_params(DeclarationParamsOverrides),
        build_declaration_payload(DeclarationPayloadOverrides),
    );

    // Assert
    assert_eq!(capability, copied);
    assert_eq!(declaration.curve(), PairingCurveIdentifier::Bls12_381);
    assert_eq!(
        declaration.verifier_form(),
        PairingVerifierFormIdentifier::BothSourceGroupsMsm
    );
    assert_eq!(
        declaration.target_group_encoding(),
        TargetGroupEncodingIdentifier::Bls12_381Cfrg
    );
    assert_eq!(declaration.scalar_modulus_be(), BLS12_381_SCALAR_MODULUS_BE);
} // try_new_constructs_validated_bls12_381_declaration_and_copy_eq_capability

/// Covers: CR-10, E93, BRANCH-TEST-BUILDERS
/// Contract: build_bls12_381_halo2curves_* builders construct deterministic valid capability, scalar, G1, and G2 values and honor seed overrides.
/// Arrange: default Overrides and overridden seed 42 Overrides for scalar, G1, and G2 builders.
/// Act: invoke all five build_bls12_381_halo2curves_* builders with default and overridden seeds.
/// Assert: default scalar encodes to 7, seed-42 scalar encodes to 42, and seed-42 G1/G2 equal [42]G1 and [42]G2 while differing from default seed-11 elements.
#[test]
fn test_support_builders_construct_deterministic_overridable_bls12_381_objects() {
    // Arrange
    let params = build_bls12_381_halo2curves_pairing_constructor_params(
        Bls12_381Halo2CurvesPairingConstructorParamsOverrides,
    );
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let mut expected_seven = [0_u8; SCALAR_CANONICAL_BYTES];
    expected_seven[31] = 7;
    let mut expected_forty_two = [0_u8; SCALAR_CANONICAL_BYTES];
    expected_forty_two[31] = 42;

    // Act
    let direct = Bls12_381Halo2CurvesPairing::try_new(params).expect("valid params");
    let default_scalar =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides::default());
    let custom_scalar =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(42) });
    let default_g1 =
        build_bls12_381_halo2curves_g1_element(Bls12_381Halo2CurvesG1ElementOverrides::default());
    let custom_g1 =
        build_bls12_381_halo2curves_g1_element(Bls12_381Halo2CurvesG1ElementOverrides {
            seed: Some(42),
        });
    let default_g2 =
        build_bls12_381_halo2curves_g2_element(Bls12_381Halo2CurvesG2ElementOverrides::default());
    let custom_g2 =
        build_bls12_381_halo2curves_g2_element(Bls12_381Halo2CurvesG2ElementOverrides {
            seed: Some(42),
        });

    // Assert
    assert_eq!(capability, direct);
    assert_eq!(
        capability
            .encode_scalar(
                build_encode_scalar_params(EncodeScalarParamsOverrides),
                build_scalar_inspect_payload(&default_scalar, ScalarInspectPayloadOverrides),
            )
            .bytes,
        expected_seven
    );
    assert_eq!(
        capability
            .encode_scalar(
                build_encode_scalar_params(EncodeScalarParamsOverrides),
                build_scalar_inspect_payload(&custom_scalar, ScalarInspectPayloadOverrides),
            )
            .bytes,
        expected_forty_two
    );
    assert_ne!(default_g1, custom_g1);
    assert_ne!(default_g2, custom_g2);
    assert_eq!(
        custom_g1,
        capability.g1_mul(
            build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
            build_group_scalar_mul_payload(&g1_gen, &custom_scalar, GroupScalarMulPayloadOverrides),
        )
    );
    assert_eq!(
        custom_g2,
        capability.g2_mul(
            build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
            build_group_scalar_mul_payload(&g2_gen, &custom_scalar, GroupScalarMulPayloadOverrides),
        )
    );
} // test_support_builders_construct_deterministic_overridable_bls12_381_objects

/// Covers: CR-10, BRANCH-SCALAR-DEBUG-REDACTED, BRANCH-SCALAR-CT-EQ-MATCH, BRANCH-SCALAR-CT-EQ-MISMATCH, BRANCH-SCALAR-ZEROIZE-AND-DROP
/// Contract: Bls12_381Halo2CurvesScalar emits redacted Debug text, compares canonical residues via subtle::ConstantTimeEq, and scrubs Fr limbs to zero on Zeroize and Drop.
/// Arrange: two matching scalars carrying canary bytes 0xdeadbeefcafebabe, a cloned transient scalar, and one distinct seed-19 scalar.
/// Act: format Debug, evaluate ct_eq and PartialEq on matching and distinct pairs, check transient nonzero predicate, drop transient while recording dropped limbs, and zeroize first in place.
/// Assert: Debug equals "Bls12_381Halo2CurvesScalar([REDACTED])", ct_eq returns 1 on match and 0 on mismatch, PartialEq matches ct_eq, pre-zeroize limbs and transient are nonzero, dropping transient records vec![[0_u64; 4]], and zeroized first has all-zero raw limbs and scalar_is_zero == true.
#[test]
fn scalar_trait_contracts_redact_debug_compare_constant_time_and_zeroize_limbs() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let mut canary_be = [0_u8; SCALAR_CANONICAL_BYTES];
    canary_be[24..32].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe]);
    let mut first = capability
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&canary_be),
            }),
        )
        .expect("canonical canary scalar");
    let second = first.clone();
    let transient = second.clone();
    let distinct =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(19) });

    // Act
    let debug_text = format!("{first:?}");
    let match_choice = first.ct_eq(&second);
    let mismatch_choice = first.ct_eq(&distinct);
    let eq_match = first == second;
    let eq_mismatch = first == distinct;
    let nonzero_limbs_before = first.inner.0;
    let transient_is_zero = capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&transient, ScalarInspectPayloadOverrides),
    );
    clear_dropped_scalar_limbs();
    drop(transient);
    let dropped_limbs = take_dropped_scalar_limbs();
    first.zeroize();

    // Assert
    assert_eq!(debug_text, "Bls12_381Halo2CurvesScalar([REDACTED])");
    assert_eq!(match_choice.unwrap_u8(), 1_u8);
    assert_eq!(mismatch_choice.unwrap_u8(), 0_u8);
    assert!(eq_match);
    assert!(!eq_mismatch);
    assert_ne!(nonzero_limbs_before, [0_u64; 4]);
    assert!(!transient_is_zero);
    assert_eq!(dropped_limbs, vec![[0_u64; 4]]);
    assert_eq!(first.inner.0, [0_u64; 4]);
    assert!(capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&first, ScalarInspectPayloadOverrides),
    ));
} // scalar_trait_contracts_redact_debug_compare_constant_time_and_zeroize_limbs

/// Covers: CR-10, BRANCH-SCALAR-CONSTANTS, BRANCH-SCALAR-IS-ZERO-TRUE, BRANCH-SCALAR-IS-ZERO-FALSE, BRANCH-SCALAR-RING-ARITHMETIC, BRANCH-SCALAR-INVERT-ZERO, BRANCH-SCALAR-INVERT-NONZERO
/// Contract: Fr constants, constant-time zero detection, ring operations, and multiplicative inversion uphold exact modulo-r prime-field laws and refuse zero inversion.
/// Arrange: Bls12_381Halo2CurvesPairing, scalar_zero, scalar_one, r - 1, and scalar 3.
/// Act: evaluate scalar_is_zero, scalar_neg, scalar_add, scalar_sub, scalar_mul, and scalar_invert on zero and nonzero operands.
/// Assert: zero/one predicates hold, (r - 1) + 1 == 0, (r - 1) * (r - 1) == 1, scalar_invert(0) returns ZeroScalarDisallowed, and 3 * scalar_invert(3) == 1.
#[test]
fn scalar_field_constants_ring_arithmetic_and_inversion_satisfy_bls12_381_fr_laws() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let r_minus_one_be = modulus_minus_one_be();
    let r_minus_one = capability
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&r_minus_one_be),
            }),
        )
        .expect("r - 1 is canonical");
    let three =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(3) });

    // Act
    let zero_is_zero = capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&zero, ScalarInspectPayloadOverrides),
    );
    let one_is_zero = capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&one, ScalarInspectPayloadOverrides),
    );
    let neg_one = capability.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&one, ScalarUnaryPayloadOverrides),
    );
    let wrapped_zero = capability.scalar_add(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&r_minus_one, &one, ScalarBinaryPayloadOverrides),
    );
    let diff = capability.scalar_sub(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&zero, &one, ScalarBinaryPayloadOverrides),
    );
    let neg_one_sq = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&r_minus_one, &r_minus_one, ScalarBinaryPayloadOverrides),
    );
    let invert_zero = capability.scalar_invert(
        build_scalar_invert_params(ScalarInvertParamsOverrides),
        build_scalar_unary_payload(&zero, ScalarUnaryPayloadOverrides),
    );
    let three_inv = capability
        .scalar_invert(
            build_scalar_invert_params(ScalarInvertParamsOverrides),
            build_scalar_unary_payload(&three, ScalarUnaryPayloadOverrides),
        )
        .expect("nonzero scalar 3 is invertible");
    let three_times_inv = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&three, &three_inv, ScalarBinaryPayloadOverrides),
    );

    // Assert
    assert!(zero_is_zero);
    assert!(!one_is_zero);
    assert_eq!(neg_one, r_minus_one);
    assert_eq!(wrapped_zero, zero);
    assert_eq!(diff, r_minus_one);
    assert_eq!(neg_one_sq, one);
    assert_eq!(
        invert_zero,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bls12_381,
        })
    );
    assert_eq!(three_times_inv, one);
} // scalar_field_constants_ring_arithmetic_and_inversion_satisfy_bls12_381_fr_laws
