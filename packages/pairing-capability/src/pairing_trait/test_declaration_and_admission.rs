//! Unit tests proving secret-free error formatting, `Error::source` delegation, `PairingCapabilityDeclaration` validation, and `admit_pairing_collaborator` refusals/acceptance for [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};

use super::admit_pairing_collaborator;
use super::interface::{
    AdmitPairingCollaboratorFn, AdmitPairingCollaboratorReturn, BLS12_381_SCALAR_MODULUS_BE,
    BN254_SCALAR_MODULUS_BE, MAX_MSM_TERMS, MAX_PAIRING_PRODUCT_PAIRS,
    PairingCapabilityDeclaration, PairingCapabilityDeclarationConstructorParams,
    PairingCapabilityDeclarationReturn, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, PairingIdentifierDomain, PairingVerifierFormIdentifier,
    SourceGroupEncodingFormat, TargetGroupEncodingIdentifier,
};
use super::mock::{
    AdmitPairingCollaboratorDepsOverrides, AdmitPairingCollaboratorParamsOverrides,
    AdmitPairingCollaboratorPayloadOverrides, AdmitPairingCollaboratorSuccessReturnOverrides,
    PairingCapabilityDeclarationConstructorParamsOverrides, build_admit_pairing_collaborator_deps,
    build_admit_pairing_collaborator_params, build_admit_pairing_collaborator_payload,
    build_admit_pairing_collaborator_success_return, build_pairing_capability_declaration,
    build_pairing_capability_declaration_constructor_params, mock_admit_pairing_collaborator,
};

struct ErrorDisplayAndSourceCase {
    case_name: &'static str,
    branch_tag: &'static str,
    error: PairingCapabilityError,
    expected_substring: &'static str,
}

/// Covers: CR-10, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-LEAF, BRANCH-ERROR-SOURCE-CUSTODY-DELEGATION
/// Contract: every PairingCapabilityError variant formats secret-free canonical identifier/bound diagnostics, leaf variants return None from Error::source, and SecretWrapper exposes its inner SecretWrapperError.
/// Arrange: table spanning all 21 leaf PairingCapabilityError variants plus a SecretWrapper custody variant.
/// Act: format Display text and evaluate Error::source across every row, and downcast source() on SecretWrapper.
/// Assert: every row's Display contains its canonical identifier spelling or bound, all 21 leaf variants yield source().is_none(), and SecretWrapper downcasts to the exact inner SecretWrapperError.
#[test]
fn pairing_capability_error_formats_secret_free_diagnostics_and_delegates_custody_source() {
    // Arrange
    let leaf_cases = [
        ErrorDisplayAndSourceCase {
            case_name: "unrecognized_identifier",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::Curve,
            },
            expected_substring: "curve",
        },
        ErrorDisplayAndSourceCase {
            case_name: "verifier_form_incompatible",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::VerifierFormIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
                verifier_form: PairingVerifierFormIdentifier::BothSourceGroupsMsm,
            },
            expected_substring: "g1_and_g2_msm_with_pairing_product",
        },
        ErrorDisplayAndSourceCase {
            case_name: "target_encoding_incompatible",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::TargetEncodingIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
                target_group_encoding: TargetGroupEncodingIdentifier::Bls12_381Cfrg,
            },
            expected_substring: "bls12_381_cfrg_optimal_ate_exact",
        },
        ErrorDisplayAndSourceCase {
            case_name: "scalar_modulus_incompatible",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::ScalarModulusIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
            },
            expected_substring: "bn254",
        },
        ErrorDisplayAndSourceCase {
            case_name: "collaborator_curve_mismatch",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::CollaboratorCurveMismatch {
                expected: PairingCurveIdentifier::Bn254,
                actual: PairingCurveIdentifier::Bls12_381,
            },
            expected_substring: "bls12_381",
        },
        ErrorDisplayAndSourceCase {
            case_name: "collaborator_verifier_form_mismatch",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::CollaboratorVerifierFormMismatch {
                expected: PairingVerifierFormIdentifier::G1ArithmeticOnly,
                actual: PairingVerifierFormIdentifier::BothSourceGroupsMsm,
            },
            expected_substring: "g1_arithmetic_and_pairing_product",
        },
        ErrorDisplayAndSourceCase {
            case_name: "collaborator_target_encoding_mismatch",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::CollaboratorTargetEncodingMismatch {
                expected: TargetGroupEncodingIdentifier::Bn254Eip197,
                actual: TargetGroupEncodingIdentifier::Bls12_381Cfrg,
            },
            expected_substring: "bn254_eip197_optimal_ate_exact",
        },
        ErrorDisplayAndSourceCase {
            case_name: "collaborator_scalar_modulus_mismatch",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::CollaboratorScalarModulusMismatch {
                curve: PairingCurveIdentifier::Bls12_381,
            },
            expected_substring: "bls12_381",
        },
        ErrorDisplayAndSourceCase {
            case_name: "invalid_scalar_byte_length",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: 32,
                actual_bytes: 19,
            },
            expected_substring: "19",
        },
        ErrorDisplayAndSourceCase {
            case_name: "non_canonical_scalar",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bn254,
            },
            expected_substring: "bn254",
        },
        ErrorDisplayAndSourceCase {
            case_name: "zero_scalar_disallowed",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bls12_381,
            },
            expected_substring: "bls12_381",
        },
        ErrorDisplayAndSourceCase {
            case_name: "invalid_point_byte_length",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::InvalidPointByteLength {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G2,
                format: SourceGroupEncodingFormat::EvmPrecompile,
                expected_bytes: 128,
                actual_bytes: 96,
            },
            expected_substring: "evm_precompile",
        },
        ErrorDisplayAndSourceCase {
            case_name: "malformed_point_encoding_flags",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve: PairingCurveIdentifier::Bls12_381,
                group: PairingGroupIdentifier::G1,
                format: SourceGroupEncodingFormat::Compressed,
            },
            expected_substring: "compressed",
        },
        ErrorDisplayAndSourceCase {
            case_name: "coordinate_out_of_field",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::CoordinateOutOfField {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            },
            expected_substring: "g1",
        },
        ErrorDisplayAndSourceCase {
            case_name: "point_not_on_curve",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::PointNotOnCurve {
                curve: PairingCurveIdentifier::Bls12_381,
                group: PairingGroupIdentifier::G2,
            },
            expected_substring: "g2",
        },
        ErrorDisplayAndSourceCase {
            case_name: "point_outside_prime_subgroup",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G2,
            },
            expected_substring: "g2",
        },
        ErrorDisplayAndSourceCase {
            case_name: "identity_point_disallowed",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::IdentityPointDisallowed {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            },
            expected_substring: "g1",
        },
        ErrorDisplayAndSourceCase {
            case_name: "empty_msm_terms",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::EmptyMsmTerms {
                group: PairingGroupIdentifier::G2,
            },
            expected_substring: "g2",
        },
        ErrorDisplayAndSourceCase {
            case_name: "msm_terms_exceed_maximum",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::MsmTermsExceedMaximum {
                group: PairingGroupIdentifier::G1,
                actual_terms: 65,
                max_terms: MAX_MSM_TERMS,
            },
            expected_substring: "65",
        },
        ErrorDisplayAndSourceCase {
            case_name: "empty_pairing_terms",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::EmptyPairingTerms,
            expected_substring: "empty",
        },
        ErrorDisplayAndSourceCase {
            case_name: "pairing_terms_exceed_maximum",
            branch_tag: "BRANCH-ERROR-SOURCE-LEAF",
            error: PairingCapabilityError::PairingTermsExceedMaximum {
                actual_pairs: 33,
                max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
            },
            expected_substring: "33",
        },
    ];
    let expected_inner = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::EphemeralPairingSecret,
    };
    let custody_error = PairingCapabilityError::SecretWrapper {
        source: expected_inner,
    };

    // Act
    let custody_display = custody_error.to_string();
    let recovered_inner = custody_error
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>())
        .copied();

    // Assert
    for case in leaf_cases {
        let case_name = case.case_name;
        let rendered = case.error.to_string();
        assert!(
            rendered.contains(case.expected_substring),
            "{case_name} (BRANCH-ERROR-DISPLAY-SECRET-FREE): {rendered}"
        );
        assert!(
            case.error.source().is_none(),
            "{case_name} ({})",
            case.branch_tag
        );
    }
    assert!(
        custody_display.contains("ephemeral_pairing_secret"),
        "custody_display (BRANCH-ERROR-DISPLAY-SECRET-FREE): {custody_display}"
    );
    assert_eq!(
        recovered_inner,
        Some(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::EphemeralPairingSecret,
        }),
        "custody_source (BRANCH-ERROR-SOURCE-CUSTODY-DELEGATION)"
    );
} // pairing_capability_error_formats_secret_free_diagnostics_and_delegates_custody_source

struct DeclarationRefusalCase {
    case_name: &'static str,
    branch_tag: &'static str,
    params: PairingCapabilityDeclarationConstructorParams,
    expected_error: PairingCapabilityError,
}

/// Covers: CR-10, BRANCH-DECLARATION-VERIFIER-FORM-INCOMPATIBLE, BRANCH-DECLARATION-TARGET-ENCODING-INCOMPATIBLE, BRANCH-DECLARATION-SCALAR-MODULUS-INCOMPATIBLE
/// Contract: PairingCapabilityDeclaration::try_new refuses curve-incompatible verifier_form, target_group_encoding, or scalar_modulus_be in precedence order.
/// Arrange: table of built PairingCapabilityDeclarationConstructorParams overriding verifier_form, target_group_encoding, or scalar_modulus_be.
/// Act: invoke PairingCapabilityDeclaration::try_new on each row.
/// Assert: every row returns Err equal to the exact whole expected PairingCapabilityError variant.
#[test]
fn pairing_capability_declaration_try_new_refuses_incompatible_identifiers_and_modulus() {
    // Arrange
    let cases = [
        DeclarationRefusalCase {
            case_name: "bn254_with_both_source_groups_msm",
            branch_tag: "BRANCH-DECLARATION-VERIFIER-FORM-INCOMPATIBLE",
            params: build_pairing_capability_declaration_constructor_params(
                PairingCapabilityDeclarationConstructorParamsOverrides {
                    verifier_form: Some(PairingVerifierFormIdentifier::BothSourceGroupsMsm),
                    ..Default::default()
                },
            ),
            expected_error: PairingCapabilityError::VerifierFormIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
                verifier_form: PairingVerifierFormIdentifier::BothSourceGroupsMsm,
            },
        },
        DeclarationRefusalCase {
            case_name: "bls12_381_with_g1_arithmetic_only",
            branch_tag: "BRANCH-DECLARATION-VERIFIER-FORM-INCOMPATIBLE",
            params: build_pairing_capability_declaration_constructor_params(
                PairingCapabilityDeclarationConstructorParamsOverrides {
                    curve: Some(PairingCurveIdentifier::Bls12_381),
                    verifier_form: Some(PairingVerifierFormIdentifier::G1ArithmeticOnly),
                    ..Default::default()
                },
            ),
            expected_error: PairingCapabilityError::VerifierFormIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bls12_381,
                verifier_form: PairingVerifierFormIdentifier::G1ArithmeticOnly,
            },
        },
        DeclarationRefusalCase {
            case_name: "bn254_with_bls12_381_cfrg_target_encoding",
            branch_tag: "BRANCH-DECLARATION-TARGET-ENCODING-INCOMPATIBLE",
            params: build_pairing_capability_declaration_constructor_params(
                PairingCapabilityDeclarationConstructorParamsOverrides {
                    target_group_encoding: Some(TargetGroupEncodingIdentifier::Bls12_381Cfrg),
                    ..Default::default()
                },
            ),
            expected_error: PairingCapabilityError::TargetEncodingIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
                target_group_encoding: TargetGroupEncodingIdentifier::Bls12_381Cfrg,
            },
        },
        DeclarationRefusalCase {
            case_name: "bls12_381_with_bn254_scalar_modulus",
            branch_tag: "BRANCH-DECLARATION-SCALAR-MODULUS-INCOMPATIBLE",
            params: build_pairing_capability_declaration_constructor_params(
                PairingCapabilityDeclarationConstructorParamsOverrides {
                    curve: Some(PairingCurveIdentifier::Bls12_381),
                    scalar_modulus_be: Some(BN254_SCALAR_MODULUS_BE),
                    ..Default::default()
                },
            ),
            expected_error: PairingCapabilityError::ScalarModulusIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
    ];

    // Act & Assert
    for case in cases {
        // Act
        let outcome: PairingCapabilityDeclarationReturn =
            PairingCapabilityDeclaration::try_new(case.params);

        // Assert
        let case_name = case.case_name;
        assert_eq!(
            outcome,
            Err(case.expected_error),
            "{case_name} ({})",
            case.branch_tag
        );
    }
} // pairing_capability_declaration_try_new_refuses_incompatible_identifiers_and_modulus

/// Covers: CR-10, BRANCH-DECLARATION-VALID, BRANCH-DECLARATION-INSPECT-PROPERTIES
/// Contract: PairingCapabilityDeclaration::try_new admits curve-consistent BN254 and BLS12-381 parameters and exposes validated properties via accessors.
/// Arrange: curve-consistent BN254 and BLS12-381 PairingCapabilityDeclarationConstructorParams built via build_pairing_capability_declaration_constructor_params.
/// Act: construct both declarations via PairingCapabilityDeclaration::try_new and read curve(), verifier_form(), target_group_encoding(), and scalar_modulus_be().
/// Assert: both try_new calls return Ok and every accessor equals its independent curve literal while the two declarations differ.
#[test]
fn pairing_capability_declaration_try_new_admits_valid_curves_and_exposes_properties() {
    // Arrange
    let bn254_params = build_pairing_capability_declaration_constructor_params(
        PairingCapabilityDeclarationConstructorParamsOverrides::default(),
    );
    let bls_params = build_pairing_capability_declaration_constructor_params(
        PairingCapabilityDeclarationConstructorParamsOverrides {
            curve: Some(PairingCurveIdentifier::Bls12_381),
            ..Default::default()
        },
    );

    // Act
    let bn254_decl = PairingCapabilityDeclaration::try_new(bn254_params).expect("valid BN254");
    let bls_decl = PairingCapabilityDeclaration::try_new(bls_params).expect("valid BLS12-381");

    // Assert
    assert_eq!(bn254_decl.curve(), PairingCurveIdentifier::Bn254);
    assert_eq!(
        bn254_decl.verifier_form(),
        PairingVerifierFormIdentifier::G1ArithmeticOnly
    );
    assert_eq!(
        bn254_decl.target_group_encoding(),
        TargetGroupEncodingIdentifier::Bn254Eip197
    );
    assert_eq!(bn254_decl.scalar_modulus_be(), BN254_SCALAR_MODULUS_BE);

    assert_eq!(bls_decl.curve(), PairingCurveIdentifier::Bls12_381);
    assert_eq!(
        bls_decl.verifier_form(),
        PairingVerifierFormIdentifier::BothSourceGroupsMsm
    );
    assert_eq!(
        bls_decl.target_group_encoding(),
        TargetGroupEncodingIdentifier::Bls12_381Cfrg
    );
    assert_eq!(bls_decl.scalar_modulus_be(), BLS12_381_SCALAR_MODULUS_BE);
    assert_ne!(bn254_decl, bls_decl);
} // pairing_capability_declaration_try_new_admits_valid_curves_and_exposes_properties

struct AdmitCollaboratorCase {
    case_name: &'static str,
    branch_tag: &'static str,
    expected_params: super::interface::AdmitPairingCollaboratorParams,
    payload: super::interface::AdmitPairingCollaboratorPayload,
    expected_outcome: AdmitPairingCollaboratorReturn,
}

/// Covers: CR-10, BRANCH-ADMIT-COLLABORATOR-CURVE-MISMATCH, BRANCH-ADMIT-COLLABORATOR-VERIFIER-FORM-MISMATCH, BRANCH-ADMIT-COLLABORATOR-TARGET-ENCODING-MISMATCH, BRANCH-ADMIT-COLLABORATOR-SCALAR-MODULUS-MISMATCH, BRANCH-ADMIT-COLLABORATOR-ACCEPTED
/// Contract: admit_pairing_collaborator refuses curve, verifier_form, target_group_encoding, or scalar_modulus_be mismatches in order and admits matching suite parameters.
/// Arrange: table covering all four collaborator mismatch cases and both BN254 and BLS12-381 accepted collaborator cases built through builders, plus mock_admit_pairing_collaborator typed as AdmitPairingCollaboratorFn.
/// Act: invoke admit_pairing_collaborator on every row and invoke mock_admit_pairing_collaborator.
/// Assert: every row matches its exact whole Ok or Err outcome and mock_admit_pairing_collaborator satisfies AdmitPairingCollaboratorFn.
#[test]
fn admit_pairing_collaborator_enforces_suite_parameter_matching_and_refusal_precedence() {
    // Arrange
    let deps = build_admit_pairing_collaborator_deps(AdmitPairingCollaboratorDepsOverrides);
    let mock_fn: AdmitPairingCollaboratorFn = mock_admit_pairing_collaborator;
    let cases = [
        AdmitCollaboratorCase {
            case_name: "refuse_curve_mismatch",
            branch_tag: "BRANCH-ADMIT-COLLABORATOR-CURVE-MISMATCH",
            expected_params: build_admit_pairing_collaborator_params(
                AdmitPairingCollaboratorParamsOverrides {
                    expected_curve: Some(PairingCurveIdentifier::Bls12_381),
                    ..Default::default()
                },
            ),
            payload: build_admit_pairing_collaborator_payload(
                AdmitPairingCollaboratorPayloadOverrides::default(),
            ),
            expected_outcome: Err(PairingCapabilityError::CollaboratorCurveMismatch {
                expected: PairingCurveIdentifier::Bls12_381,
                actual: PairingCurveIdentifier::Bn254,
            }),
        },
        AdmitCollaboratorCase {
            case_name: "refuse_verifier_form_mismatch",
            branch_tag: "BRANCH-ADMIT-COLLABORATOR-VERIFIER-FORM-MISMATCH",
            expected_params: build_admit_pairing_collaborator_params(
                AdmitPairingCollaboratorParamsOverrides {
                    expected_verifier_form: Some(
                        PairingVerifierFormIdentifier::BothSourceGroupsMsm,
                    ),
                    ..Default::default()
                },
            ),
            payload: build_admit_pairing_collaborator_payload(
                AdmitPairingCollaboratorPayloadOverrides::default(),
            ),
            expected_outcome: Err(PairingCapabilityError::CollaboratorVerifierFormMismatch {
                expected: PairingVerifierFormIdentifier::BothSourceGroupsMsm,
                actual: PairingVerifierFormIdentifier::G1ArithmeticOnly,
            }),
        },
        AdmitCollaboratorCase {
            case_name: "refuse_target_encoding_mismatch",
            branch_tag: "BRANCH-ADMIT-COLLABORATOR-TARGET-ENCODING-MISMATCH",
            expected_params: build_admit_pairing_collaborator_params(
                AdmitPairingCollaboratorParamsOverrides {
                    expected_target_group_encoding: Some(
                        TargetGroupEncodingIdentifier::Bls12_381Cfrg,
                    ),
                    ..Default::default()
                },
            ),
            payload: build_admit_pairing_collaborator_payload(
                AdmitPairingCollaboratorPayloadOverrides::default(),
            ),
            expected_outcome: Err(PairingCapabilityError::CollaboratorTargetEncodingMismatch {
                expected: TargetGroupEncodingIdentifier::Bls12_381Cfrg,
                actual: TargetGroupEncodingIdentifier::Bn254Eip197,
            }),
        },
        AdmitCollaboratorCase {
            case_name: "refuse_scalar_modulus_mismatch",
            branch_tag: "BRANCH-ADMIT-COLLABORATOR-SCALAR-MODULUS-MISMATCH",
            expected_params: build_admit_pairing_collaborator_params(
                AdmitPairingCollaboratorParamsOverrides {
                    expected_scalar_modulus_be: Some(BLS12_381_SCALAR_MODULUS_BE),
                    ..Default::default()
                },
            ),
            payload: build_admit_pairing_collaborator_payload(
                AdmitPairingCollaboratorPayloadOverrides::default(),
            ),
            expected_outcome: Err(PairingCapabilityError::CollaboratorScalarModulusMismatch {
                curve: PairingCurveIdentifier::Bn254,
            }),
        },
        AdmitCollaboratorCase {
            case_name: "accept_matching_bn254_collaborator",
            branch_tag: "BRANCH-ADMIT-COLLABORATOR-ACCEPTED",
            expected_params: build_admit_pairing_collaborator_params(
                AdmitPairingCollaboratorParamsOverrides::default(),
            ),
            payload: build_admit_pairing_collaborator_payload(
                AdmitPairingCollaboratorPayloadOverrides::default(),
            ),
            expected_outcome: Ok(build_admit_pairing_collaborator_success_return(
                AdmitPairingCollaboratorSuccessReturnOverrides::default(),
            )),
        },
        AdmitCollaboratorCase {
            case_name: "accept_matching_bls12_381_collaborator",
            branch_tag: "BRANCH-ADMIT-COLLABORATOR-ACCEPTED",
            expected_params: build_admit_pairing_collaborator_params(
                AdmitPairingCollaboratorParamsOverrides {
                    expected_curve: Some(PairingCurveIdentifier::Bls12_381),
                    ..Default::default()
                },
            ),
            payload: build_admit_pairing_collaborator_payload(
                AdmitPairingCollaboratorPayloadOverrides {
                    declaration: Some(build_pairing_capability_declaration(
                        PairingCapabilityDeclarationConstructorParamsOverrides {
                            curve: Some(PairingCurveIdentifier::Bls12_381),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_outcome: Ok(build_admit_pairing_collaborator_success_return(
                AdmitPairingCollaboratorSuccessReturnOverrides {
                    declaration: Some(build_pairing_capability_declaration(
                        PairingCapabilityDeclarationConstructorParamsOverrides {
                            curve: Some(PairingCurveIdentifier::Bls12_381),
                            ..Default::default()
                        },
                    )),
                },
            )),
        },
    ];

    // Act
    let mock_outcome = mock_fn(
        &deps,
        build_admit_pairing_collaborator_params(AdmitPairingCollaboratorParamsOverrides::default()),
        build_admit_pairing_collaborator_payload(
            AdmitPairingCollaboratorPayloadOverrides::default(),
        ),
    );

    // Assert
    for case in cases {
        let case_name = case.case_name;
        let actual = admit_pairing_collaborator(&deps, case.expected_params, case.payload);
        assert_eq!(
            actual, case.expected_outcome,
            "{case_name} ({})",
            case.branch_tag
        );
    }
    assert_eq!(
        mock_outcome,
        Ok(build_admit_pairing_collaborator_success_return(
            AdmitPairingCollaboratorSuccessReturnOverrides::default(),
        ))
    );
} // admit_pairing_collaborator_enforces_suite_parameter_matching_and_refusal_precedence
