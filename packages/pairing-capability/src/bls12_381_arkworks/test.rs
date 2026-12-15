//! Unit tests proving `Bls12_381ArkworksCapability::try_new`, `declaration`, element trait contracts, and `test-support` builders for [`super`].

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, DeclarationParamsOverrides, DeclarationPayloadOverrides,
    DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides, EncodeScalarParamsOverrides,
    GroupBinaryParamsOverrides, GroupBinaryPayloadOverrides, GroupConstantParamsOverrides,
    GroupConstantPayloadOverrides, GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides,
    IPairingCapability, PairingCapabilityDeclarationConstructorParamsOverrides,
    PairingCurveIdentifier, PairingVerifierFormIdentifier, ScalarConstantParamsOverrides,
    ScalarConstantPayloadOverrides, ScalarInspectPayloadOverrides, ScalarZeroPolicy,
    TargetGroupEncodingIdentifier, build_declaration_params, build_declaration_payload,
    build_decode_scalar_params, build_decode_scalar_payload, build_encode_scalar_params,
    build_group_binary_params, build_group_binary_payload, build_group_constant_params,
    build_group_constant_payload, build_group_scalar_mul_params, build_group_scalar_mul_payload,
    build_pairing_capability_declaration, build_scalar_constant_params,
    build_scalar_constant_payload, build_scalar_inspect_payload,
};

use super::interface::Bls12_381ArkworksCapability;
use super::mock::{
    Bls12_381ArkworksConstructorParamsOverrides, Bls12_381ArkworksG1ElementOverrides,
    Bls12_381ArkworksG2ElementOverrides, Bls12_381ArkworksScalarOverrides,
    build_bls12_381_arkworks_capability, build_bls12_381_arkworks_constructor_params,
    build_bls12_381_arkworks_g1_element, build_bls12_381_arkworks_g2_element,
    build_bls12_381_arkworks_scalar,
};

/// Covers: CR-10, BRANCH-CAPABILITY-TRY-NEW-VALID, BRANCH-DECLARATION
/// Contract: Bls12_381ArkworksCapability::try_new constructs an equal copyable capability whose declaration matches BLS12-381 curve, BothSourceGroupsMsm, Bls12_381Cfrg, and BLS12_381_SCALAR_MODULUS_BE.
/// Arrange: built Bls12_381ArkworksConstructorParams, expected BLS12-381 PairingCapabilityDeclaration, DeclarationParams, and DeclarationPayload.
/// Act: construct two capabilities via Bls12_381ArkworksCapability::try_new, read declaration(), and render Debug text.
/// Assert: try_new returns Ok, both capabilities compare equal, declaration equals expected_declaration with BLS12-381 accessors, and capability Debug text omits arkworks vendor names.
#[test]
fn try_new_and_declaration_report_validated_bls12_381_capability_properties() {
    // Arrange
    let constructor_params =
        build_bls12_381_arkworks_constructor_params(Bls12_381ArkworksConstructorParamsOverrides);
    let expected_declaration = build_pairing_capability_declaration(
        PairingCapabilityDeclarationConstructorParamsOverrides {
            curve: Some(PairingCurveIdentifier::Bls12_381),
            ..Default::default()
        },
    );
    let decl_params = build_declaration_params(DeclarationParamsOverrides);
    let decl_payload = build_declaration_payload(DeclarationPayloadOverrides);

    // Act
    let first = Bls12_381ArkworksCapability::try_new(constructor_params)
        .expect("valid constructor params construct Bls12_381ArkworksCapability");
    let second = Bls12_381ArkworksCapability::try_new(constructor_params)
        .expect("valid constructor params construct identical Bls12_381ArkworksCapability");
    let declaration = first.declaration(decl_params, decl_payload);
    let debug_text = format!("{first:?}");

    // Assert
    assert_eq!(first, second);
    assert_eq!(declaration, expected_declaration);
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
    assert!(!debug_text.contains("MontBackend"));
    assert!(!debug_text.contains("ark_bls12_381"));
} // try_new_and_declaration_report_validated_bls12_381_capability_properties

/// Covers: CR-10, BRANCH-SCALAR-DEBUG-REDACTED
/// Contract: Debug on Bls12_381ArkworksScalar emits exact redacted diagnostic text without exposing private field limbs.
/// Arrange: Bls12_381ArkworksCapability and a canonical 32-byte scalar containing canary bytes 0xdeadbeefcafebabe.
/// Act: decode the canary scalar and format it via std::fmt::Debug.
/// Assert: rendered Debug string equals "Bls12_381ArkworksScalar([REDACTED])" and contains neither "deadbeef" nor "cafebabe".
#[test]
fn scalar_debug_redacts_private_field_limbs() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let canary_bytes = [
        0x00, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80, 0x91,
    ];
    let decode_params = build_decode_scalar_params(DecodeScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });
    let decode_payload = build_decode_scalar_payload(DecodeScalarPayloadOverrides {
        bytes: Some(&canary_bytes),
    });

    // Act
    let scalar = capability
        .decode_scalar(decode_params, decode_payload)
        .expect("canary bytes < r decode cleanly");
    let rendered = format!("{scalar:?}");

    // Assert
    assert_eq!(rendered, "Bls12_381ArkworksScalar([REDACTED])");
    assert!(!rendered.to_ascii_lowercase().contains("deadbeef"));
    assert!(!rendered.to_ascii_lowercase().contains("cafebabe"));
} // scalar_debug_redacts_private_field_limbs

/// Covers: CR-10, BRANCH-SCALAR-CT-EQ-MATCH
/// Contract: ConstantTimeEq::ct_eq returns Choice(1_u8) and PartialEq::eq returns true when two Bls12_381ArkworksScalar values represent the same residue modulo r.
/// Arrange: two independently constructed Bls12_381ArkworksScalar fixtures with identical seed 19.
/// Act: evaluate ConstantTimeEq::ct_eq and PartialEq::eq across both scalars.
/// Assert: ct_eq.unwrap_u8() equals 1_u8 and PartialEq::eq returns true.
#[test]
fn scalar_constant_time_equality_matches_equal_residues() {
    // Arrange
    let first =
        build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(19) });
    let second =
        build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(19) });

    // Act
    let choice = first.ct_eq(&second).unwrap_u8();
    let is_equal = first == second;

    // Assert
    assert_eq!(choice, 1_u8);
    assert!(is_equal);
} // scalar_constant_time_equality_matches_equal_residues

/// Covers: CR-10, BRANCH-SCALAR-CT-EQ-MISMATCH
/// Contract: ConstantTimeEq::ct_eq returns Choice(0_u8) and PartialEq::eq returns false when two Bls12_381ArkworksScalar values represent distinct residues modulo r.
/// Arrange: two Bls12_381ArkworksScalar fixtures with distinct seeds 19 and 23.
/// Act: evaluate ConstantTimeEq::ct_eq and PartialEq::eq across the distinct scalars.
/// Assert: ct_eq.unwrap_u8() equals 0_u8 and PartialEq::eq returns false.
#[test]
fn scalar_constant_time_equality_rejects_distinct_residues() {
    // Arrange
    let first =
        build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(19) });
    let second =
        build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(23) });

    // Act
    let choice = first.ct_eq(&second).unwrap_u8();
    let is_equal = first == second;

    // Assert
    assert_eq!(choice, 0_u8);
    assert!(!is_equal);
} // scalar_constant_time_equality_rejects_distinct_residues

/// Covers: CR-10, BRANCH-SCALAR-ZEROIZE-AND-DROP
/// Contract: Zeroize::zeroize and Drop overwrite nonzero Bls12_381ArkworksScalar limb state in place with the additive identity 0 mod r.
/// Arrange: Bls12_381ArkworksCapability, scalar_zero, a mutable nonzero built scalar (seed 37), a second nonzero built scalar for scope-drop execution, and EncodeScalarParams.
/// Act: invoke zeroize() on the mutable scalar, encode its canonical bytes, and drop the scoped nonzero scalar cleanly.
/// Assert: the zeroized scalar equals scalar_zero, its canonical 32-byte encoding equals [0_u8; 32], and its raw Montgomery limbs equal [0_u64; 4].
#[test]
fn scalar_zeroize_and_drop_scrub_nonzero_field_state_to_additive_identity() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let mut target =
        build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(37) });
    let scoped_drop_target =
        build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(53) });
    let encode_params = build_encode_scalar_params(EncodeScalarParamsOverrides);

    // Act
    target.zeroize();
    let encoded_after_zeroize = capability.encode_scalar(
        encode_params,
        build_scalar_inspect_payload(&target, ScalarInspectPayloadOverrides),
    );
    drop(scoped_drop_target);

    // Assert
    assert_eq!(target, zero);
    assert_eq!(encoded_after_zeroize.bytes, [0_u8; 32]);
    assert_eq!((target.inner.0).0, [0_u64; 4]);
} // scalar_zeroize_and_drop_scrub_nonzero_field_state_to_additive_identity

/// Covers: CR-10, BRANCH-GROUP-ELEMENT-EQUIVALENCE-AND-DEBUG
/// Contract: Bls12_381ArkworksG1Element and Bls12_381ArkworksG2Element compare equal across distinct projective paths to the same mathematical point and emit vendor-free Debug struct text.
/// Arrange: Bls12_381ArkworksCapability, G1/G2 generators, [2]G1 and [2]G2 via scalar multiplication, G1 + G1 and G2 + G2 via projective point addition, and distinct [3]G1 and [3]G2 elements.
/// Act: compare scalar-multiplied and added projective G1/G2 elements for equality and format both via std::fmt::Debug.
/// Assert: [2]G1 == G1 + G1, [2]G2 == G2 + G2, [2]G1 != [3]G1, [2]G2 != [3]G2, and Debug text names Bls12_381ArkworksG1Element / Bls12_381ArkworksG2Element while omitting arkworks vendor names.
#[test]
fn source_group_elements_compare_by_curve_equivalence_and_render_vendor_free_debug() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let two = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(2) });
    let g1_three =
        build_bls12_381_arkworks_g1_element(Bls12_381ArkworksG1ElementOverrides { seed: Some(3) });
    let g2_three =
        build_bls12_381_arkworks_g2_element(Bls12_381ArkworksG2ElementOverrides { seed: Some(3) });

    // Act
    let g1_via_mul = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &two, GroupScalarMulPayloadOverrides),
    );
    let g1_via_add = capability.g1_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g1_gen, &g1_gen, GroupBinaryPayloadOverrides),
    );
    let g2_via_mul = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &two, GroupScalarMulPayloadOverrides),
    );
    let g2_via_add = capability.g2_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g2_gen, &g2_gen, GroupBinaryPayloadOverrides),
    );
    let g1_debug = format!("{g1_via_mul:?}");
    let g2_debug = format!("{g2_via_mul:?}");

    // Assert
    assert_eq!(g1_via_mul, g1_via_add);
    assert_eq!(g2_via_mul, g2_via_add);
    assert_ne!(g1_via_mul, g1_three);
    assert_ne!(g2_via_mul, g2_three);
    assert!(g1_debug.starts_with("Bls12_381ArkworksG1Element"));
    assert!(g2_debug.starts_with("Bls12_381ArkworksG2Element"));
    assert!(!g1_debug.contains("MontBackend"));
    assert!(!g1_debug.contains("Projective"));
    assert!(!g2_debug.contains("MontBackend"));
    assert!(!g2_debug.contains("Projective"));
} // source_group_elements_compare_by_curve_equivalence_and_render_vendor_free_debug

/// Covers: CR-10, E93, BRANCH-TEST-BUILDERS
/// Contract: build_bls12_381_arkworks_constructor_params, build_bls12_381_arkworks_capability, build_bls12_381_arkworks_scalar, build_bls12_381_arkworks_g1_element, and build_bls12_381_arkworks_g2_element produce deterministic valid defaults and honor seed overrides.
/// Arrange: default Overrides and overridden seed 41 Overrides for scalar, G1, and G2 builders alongside G1/G2 generators.
/// Act: invoke all five test-support builders with default and overridden Overrides, and construct Bls12_381ArkworksCapability::try_new over built constructor params.
/// Assert: built capability equals Bls12_381ArkworksCapability::try_new over built constructor params, default scalar encodes to [0,..,7], seed-41 scalar encodes to [0,..,41], default G1/G2 differ from seed-41 G1/G2, and seed-41 G1/G2 equal [41]G1 and [41]G2.
#[test]
fn test_support_builders_construct_deterministic_overridable_bls12_381_objects() {
    // Arrange
    let params_overrides = Bls12_381ArkworksConstructorParamsOverrides;
    let default_scalar_overrides = Bls12_381ArkworksScalarOverrides::default();
    let custom_scalar_overrides = Bls12_381ArkworksScalarOverrides { seed: Some(41) };
    let default_g1_overrides = Bls12_381ArkworksG1ElementOverrides::default();
    let custom_g1_overrides = Bls12_381ArkworksG1ElementOverrides { seed: Some(41) };
    let default_g2_overrides = Bls12_381ArkworksG2ElementOverrides::default();
    let custom_g2_overrides = Bls12_381ArkworksG2ElementOverrides { seed: Some(41) };
    let mut expected_default_bytes = [0_u8; 32];
    expected_default_bytes[31] = 7;
    let mut expected_custom_bytes = [0_u8; 32];
    expected_custom_bytes[31] = 41;

    // Act
    let params = build_bls12_381_arkworks_constructor_params(params_overrides);
    let capability = build_bls12_381_arkworks_capability(params_overrides);
    let via_try_new = Bls12_381ArkworksCapability::try_new(params)
        .expect("built constructor params pass Bls12_381ArkworksCapability::try_new");
    let default_scalar = build_bls12_381_arkworks_scalar(default_scalar_overrides);
    let custom_scalar = build_bls12_381_arkworks_scalar(custom_scalar_overrides);
    let default_g1 = build_bls12_381_arkworks_g1_element(default_g1_overrides);
    let custom_g1 = build_bls12_381_arkworks_g1_element(custom_g1_overrides);
    let default_g2 = build_bls12_381_arkworks_g2_element(default_g2_overrides);
    let custom_g2 = build_bls12_381_arkworks_g2_element(custom_g2_overrides);
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );

    // Assert
    assert_eq!(capability, via_try_new);
    assert_eq!(
        capability
            .encode_scalar(
                build_encode_scalar_params(EncodeScalarParamsOverrides),
                build_scalar_inspect_payload(&default_scalar, ScalarInspectPayloadOverrides),
            )
            .bytes,
        expected_default_bytes
    );
    assert_eq!(
        capability
            .encode_scalar(
                build_encode_scalar_params(EncodeScalarParamsOverrides),
                build_scalar_inspect_payload(&custom_scalar, ScalarInspectPayloadOverrides),
            )
            .bytes,
        expected_custom_bytes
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
