//! Unit tests proving `SignatureByteWidthBounds`, scheme collaborator-set classifications, `S40` key-usage isolation, and discrete signing-key and public-key width predicates (`CR-03`, `LC08`, `S40`, `X33`).

#![allow(clippy::expect_used)]

use protocol_products::key_commitment::SignatureSchemeId;

use super::{
    COMPOSITE_MLDSA65_P384_EXPANDED_SIGNING_KEY_BYTES,
    COMPOSITE_MLDSA87_P384_EXPANDED_SIGNING_KEY_BYTES, COMPOSITE_P384_SEED_SIGNING_KEY_BYTES,
    ECDSA_P256_SIGNING_KEY_BYTES, ECDSA_P384_SIGNING_KEY_BYTES, ED25519_SIGNING_KEY_BYTES,
    ML_DSA_65_EXPANDED_SIGNING_KEY_BYTES, ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES,
    ML_DSA_SEED_SIGNING_KEY_BYTES, SECP256K1_SIGNING_KEY_BYTES, SignatureByteWidthBounds,
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureCollaboratorSet,
    SignatureDeclarationError, SignatureExactByteWidthParamsOverrides, SignatureKeyUsageIsolation,
    SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
    build_signature_byte_width_bounds_constructor_params, build_signature_exact_byte_width_params,
};

/// Covers: CR-03@v4, BRANCH-BYTE-WIDTH-BOUNDS-EXACT, BRANCH-BYTE-WIDTH-BOUNDS-INVALID, BRANCH-BYTE-WIDTH-BOUNDS-VALID-AND-CONTAINS
/// Contract: SignatureByteWidthBounds::exact seals equal endpoints infallibly, while try_new refuses min_bytes > max_bytes with InvalidByteWidthBounds and admits min_bytes <= max_bytes with exact min_bytes, max_bytes, and inclusive contains checks.
/// Arrange: exact bounds (0 and 48), inverted bounds (65, 64), and valid bounds (33, 65).
/// Act: invoke SignatureByteWidthBounds::exact and try_new and evaluate min_bytes, max_bytes, and contains across boundary and interior lengths.
/// Assert: exact bounds report equal min_bytes and max_bytes with singleton membership, inverted bounds return Err(InvalidByteWidthBounds { min_bytes: 65, max_bytes: 64 }), and valid bounds admit 33..=65 while rejecting 32 and 66.
#[test]
fn byte_width_bounds_validate_intervals_and_membership() {
    // Arrange
    let exact_zero_params =
        build_signature_exact_byte_width_params(SignatureExactByteWidthParamsOverrides {
            exact_bytes: Some(0),
        });
    let exact_p384_params =
        build_signature_exact_byte_width_params(SignatureExactByteWidthParamsOverrides {
            exact_bytes: Some(ECDSA_P384_SIGNING_KEY_BYTES),
        });
    let inverted_params = build_signature_byte_width_bounds_constructor_params(
        SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(65),
            max_bytes: Some(64),
        },
    );
    let valid_params = build_signature_byte_width_bounds_constructor_params(
        SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(33),
            max_bytes: Some(65),
        },
    );

    // Act
    let exact_zero = SignatureByteWidthBounds::exact(exact_zero_params);
    let exact_p384 = SignatureByteWidthBounds::exact(exact_p384_params);
    let inverted_outcome = SignatureByteWidthBounds::try_new(inverted_params);
    let valid_bounds =
        SignatureByteWidthBounds::try_new(valid_params).expect("33..=65 is a valid interval");

    // Assert
    assert_eq!(exact_zero.min_bytes(), 0);
    assert_eq!(exact_zero.max_bytes(), 0);
    assert!(exact_zero.contains(0));
    assert!(!exact_zero.contains(1));
    assert_eq!(exact_p384.min_bytes(), ECDSA_P384_SIGNING_KEY_BYTES);
    assert_eq!(exact_p384.max_bytes(), ECDSA_P384_SIGNING_KEY_BYTES);
    assert!(!exact_p384.contains(47));
    assert!(exact_p384.contains(48));
    assert!(!exact_p384.contains(49));
    assert_eq!(
        inverted_outcome,
        Err(SignatureDeclarationError::InvalidByteWidthBounds {
            min_bytes: 65,
            max_bytes: 64,
        })
    );
    assert_eq!(valid_bounds.min_bytes(), 33);
    assert_eq!(valid_bounds.max_bytes(), 65);
    assert!(!valid_bounds.contains(32));
    assert!(valid_bounds.contains(33));
    assert!(valid_bounds.contains(64));
    assert!(valid_bounds.contains(65));
    assert!(!valid_bounds.contains(66));
} // byte_width_bounds_validate_intervals_and_membership

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-SCHEME-COLLABORATOR-HEDGED, BRANCH-SCHEME-COLLABORATOR-DETERMINISTIC, BRANCH-SCHEME-COMPOSITE-ISOLATION-AND-KEY-BOUNDS, BRANCH-SCHEME-DISCRETE-KEY-WIDTH-ADMITTED, BRANCH-SCHEME-DISCRETE-KEY-WIDTH-REFUSED
/// Contract: collaborator_set, key_usage_isolation, signing_key_byte_bounds_for_scheme, admits_signing_key_byte_length_for_scheme, and admits_public_key_byte_length classify all eight schemes and refuse interior non-canonical widths.
/// Arrange: table of all eight SignatureSchemeId variants with their expected collaborator set, usage isolation, signing-key bounds, discrete signing-key widths, and discrete verifying-key widths.
/// Act: evaluate each scheme predicate over canonical widths, 0, and interior non-canonical widths (e.g. 64 signing, 40/50/60 EC verifying).
/// Assert: hedged PQ/hybrid schemes require RandomSource, classical schemes require None, only .49/.46 P-384 composites require CompositeExclusiveNoComponentReuse, signing_key_byte_bounds_for_scheme projects exact [min_bytes, max_bytes] bounds, and only discrete canonical widths return true.
#[test]
fn scheme_collaborator_isolation_and_discrete_key_widths_hold_across_all_eight_schemes() {
    // Arrange
    struct SchemeCase {
        scheme: SignatureSchemeId,
        vk_form: VerifyingKeyFormDescriptor,
        collab: SignatureCollaboratorSet,
        isolation: SignatureKeyUsageIsolation,
        sk_min: usize,
        sk_max: usize,
        sk_valid: &'static [usize],
        sk_invalid: &'static [usize],
        vk_valid: &'static [usize],
        vk_invalid: &'static [usize],
    }

    let cases: &[SchemeCase] = &[
        SchemeCase {
            scheme: SignatureSchemeId::MlDsa87,
            vk_form: VerifyingKeyFormDescriptor::MlDsa87,
            collab: SignatureCollaboratorSet::RandomSource,
            isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            sk_min: ML_DSA_SEED_SIGNING_KEY_BYTES,
            sk_max: ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES,
            sk_valid: &[32, 4_896],
            sk_invalid: &[0, 31, 64, 4_895, 4_897],
            vk_valid: &[2_592],
            vk_invalid: &[0, 1_952, 2_591, 2_593],
        },
        SchemeCase {
            scheme: SignatureSchemeId::MlDsa65,
            vk_form: VerifyingKeyFormDescriptor::MlDsa65,
            collab: SignatureCollaboratorSet::RandomSource,
            isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            sk_min: ML_DSA_SEED_SIGNING_KEY_BYTES,
            sk_max: ML_DSA_65_EXPANDED_SIGNING_KEY_BYTES,
            sk_valid: &[32, 4_032],
            sk_invalid: &[0, 48, 4_031, 4_896],
            vk_valid: &[1_952],
            vk_invalid: &[0, 1_951, 2_592],
        },
        SchemeCase {
            scheme: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            vk_form: VerifyingKeyFormDescriptor::CompositeMlDsa87P384,
            collab: SignatureCollaboratorSet::RandomSource,
            isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
            sk_min: COMPOSITE_P384_SEED_SIGNING_KEY_BYTES,
            sk_max: COMPOSITE_MLDSA87_P384_EXPANDED_SIGNING_KEY_BYTES,
            sk_valid: &[80, 4_944],
            sk_invalid: &[0, 32, 81, 4_943],
            vk_valid: &[2_689],
            vk_invalid: &[0, 2_592, 2_688, 2_690],
        },
        SchemeCase {
            scheme: SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            vk_form: VerifyingKeyFormDescriptor::CompositeMlDsa65P384,
            collab: SignatureCollaboratorSet::RandomSource,
            isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
            sk_min: COMPOSITE_P384_SEED_SIGNING_KEY_BYTES,
            sk_max: COMPOSITE_MLDSA65_P384_EXPANDED_SIGNING_KEY_BYTES,
            sk_valid: &[80, 4_080],
            sk_invalid: &[0, 32, 100, 4_081],
            vk_valid: &[2_049],
            vk_invalid: &[0, 1_952, 2_048, 2_050],
        },
        SchemeCase {
            scheme: SignatureSchemeId::Ed25519,
            vk_form: VerifyingKeyFormDescriptor::Ed25519,
            collab: SignatureCollaboratorSet::None,
            isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            sk_min: ED25519_SIGNING_KEY_BYTES,
            sk_max: ED25519_SIGNING_KEY_BYTES,
            sk_valid: &[32],
            sk_invalid: &[0, 31, 64],
            vk_valid: &[32],
            vk_invalid: &[0, 31, 33],
        },
        SchemeCase {
            scheme: SignatureSchemeId::Secp256k1,
            vk_form: VerifyingKeyFormDescriptor::Secp256k1,
            collab: SignatureCollaboratorSet::None,
            isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            sk_min: SECP256K1_SIGNING_KEY_BYTES,
            sk_max: SECP256K1_SIGNING_KEY_BYTES,
            sk_valid: &[32],
            sk_invalid: &[0, 33, 48],
            vk_valid: &[33, 64, 65],
            vk_invalid: &[0, 32, 50, 66],
        },
        SchemeCase {
            scheme: SignatureSchemeId::EcdsaP256,
            vk_form: VerifyingKeyFormDescriptor::EcdsaP256,
            collab: SignatureCollaboratorSet::None,
            isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            sk_min: ECDSA_P256_SIGNING_KEY_BYTES,
            sk_max: ECDSA_P256_SIGNING_KEY_BYTES,
            sk_valid: &[32],
            sk_invalid: &[0, 31, 48],
            vk_valid: &[33, 65],
            vk_invalid: &[0, 32, 40, 64, 66],
        },
        SchemeCase {
            scheme: SignatureSchemeId::EcdsaP384,
            vk_form: VerifyingKeyFormDescriptor::EcdsaP384,
            collab: SignatureCollaboratorSet::None,
            isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            sk_min: ECDSA_P384_SIGNING_KEY_BYTES,
            sk_max: ECDSA_P384_SIGNING_KEY_BYTES,
            sk_valid: &[48],
            sk_invalid: &[0, 32, 49],
            vk_valid: &[49, 97],
            vk_invalid: &[0, 48, 60, 96, 98],
        },
    ];

    for case in cases {
        // Act
        let sk_bounds = SigningKeyFormDescriptor::signing_key_byte_bounds_for_scheme(case.scheme);
        let actual_collab = SignatureCollaboratorSet::for_scheme(case.scheme);
        let actual_isolation = SignatureKeyUsageIsolation::for_scheme(case.scheme);

        // Assert
        assert_eq!(actual_collab, case.collab);
        assert_eq!(actual_isolation, case.isolation);
        assert_eq!(sk_bounds.min_bytes(), case.sk_min);
        assert_eq!(sk_bounds.max_bytes(), case.sk_max);
        for &valid_sk in case.sk_valid {
            assert!(
                SigningKeyFormDescriptor::admits_signing_key_byte_length_for_scheme(
                    case.scheme,
                    valid_sk
                )
            );
        }
        for &invalid_sk in case.sk_invalid {
            assert!(
                !SigningKeyFormDescriptor::admits_signing_key_byte_length_for_scheme(
                    case.scheme,
                    invalid_sk
                )
            );
        }
        for &valid_vk in case.vk_valid {
            assert!(case.vk_form.admits_public_key_byte_length(valid_vk));
        }
        for &invalid_vk in case.vk_invalid {
            assert!(!case.vk_form.admits_public_key_byte_length(invalid_vk));
        }
    }
} // scheme_collaborator_isolation_and_discrete_key_widths_hold_across_all_eight_schemes
