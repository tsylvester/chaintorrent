//! Unit tests for static Category 5 `FIPS 204` `ML-DSA-87` declaration construction, metadata, inner-entropy requirements, and handle scoping (`CR-03`).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError,
    EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptor, EntropyIdentifier,
    EntropyInputForms, EntropyOutputForms, EntropyPlanParams, EntropyRequestFormDescriptor,
    build_entropy_declaration, build_entropy_draw_bounds,
};
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureCollaboratorSet, SignatureEffectProfile,
    SignatureIdentifier, SignatureKeyUsageIsolation, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureSlotRelation, SignatureVerificationFormDescriptor,
    SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};

use crate::declaration::{
    ML_DSA_87_CLAIM_VOUCHER_SIGNING_CONTEXT, ML_DSA_87_COLLABORATOR_SET, ML_DSA_87_EFFECT_PROFILE,
    ML_DSA_87_EMPTY_DOMAIN_CONTEXT_BYTES, ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES,
    ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES, ML_DSA_87_INNER_ENTROPY_DRAW_FORM,
    ML_DSA_87_INNER_ENTROPY_IDENTIFIER, ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
    ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS, ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
    ML_DSA_87_INNER_ENTROPY_REQUEST_FORM, ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
    ML_DSA_87_KEY_COMMITMENT_BYTES, ML_DSA_87_KEY_USAGE_ISOLATION,
    ML_DSA_87_MAX_DOMAIN_CONTEXT_BYTES, ML_DSA_87_MAX_MESSAGE_BYTES, ML_DSA_87_MIN_MESSAGE_BYTES,
    ML_DSA_87_MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, ML_DSA_87_SCHEME_ID, ML_DSA_87_SCHEME_WIRE_CODE,
    ML_DSA_87_SEED_SIGNING_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTE_LENGTH,
    ML_DSA_87_SINGLE_USE_COMMIT_MODE, ML_DSA_87_VERIFYING_KEY_BYTES, MlDsa87Declaration,
    MlDsa87DeclarationFromSettingsParamsOverrides, MlDsa87DeclarationParamsOverrides,
    MlDsa87OperationEntropyRequirement, build_ml_dsa_87_declaration,
    build_ml_dsa_87_declaration_from_settings_params, build_ml_dsa_87_declaration_params,
};
use crate::settings::{MlDsa87SettingsParamsOverrides, build_ml_dsa_87_settings};

/// Covers: CR-03@v2, BRANCH-DECLARATION-CONSTRUCT-AND-FAMILY-PROJECTION@v2
/// Contract: MlDsa87Declaration::new and MlDsa87Declaration::from_settings construct identical static declarations over all four ML-DSA-87 signing-key forms and all seven ML-DSA-87 accepted message forms, and settings, family_declaration, and into_family_declaration project or move the stored values.
/// Arrange: built MlDsa87DeclarationParams, built MlDsa87Settings, and built MlDsa87DeclarationFromSettingsParams.
/// Act: construct declarations via new, from_settings, and build_ml_dsa_87_declaration, then inspect settings(), family_declaration(), and into_family_declaration().
/// Assert: all three declarations compare equal, settings() projects SignatureIdentifier::MlDsa87, family_declaration() holds SignatureSlotRelation::ALL, the 4 ML-DSA-87 signing-key forms, VerifyingKeyFormDescriptor::MlDsa87, the 7 ML-DSA-87 message forms, and DigitalSignatureFormDescriptor::MlDsa87, and into_family_declaration() moves the identical SignatureMemberDeclaration.
#[test]
fn declaration_constructors_and_family_projections_expose_complete_ml_dsa_87_forms() {
    // Arrange
    let pre_fold_params = build_ml_dsa_87_declaration_params(MlDsa87DeclarationParamsOverrides);
    let settings = build_ml_dsa_87_settings(MlDsa87SettingsParamsOverrides);
    let from_settings_params = build_ml_dsa_87_declaration_from_settings_params(
        MlDsa87DeclarationFromSettingsParamsOverrides {
            settings: Some(settings),
        },
    );

    // Act
    let from_new = MlDsa87Declaration::new(pre_fold_params);
    let from_admitted_settings = MlDsa87Declaration::from_settings(from_settings_params);
    let from_builder =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let projected_settings = from_new.settings();
    let borrowed_family = from_new.family_declaration().clone();
    let moved_family = from_admitted_settings.clone().into_family_declaration();

    // Assert
    assert_eq!(from_new, from_admitted_settings);
    assert_eq!(from_new, from_builder);
    assert_eq!(projected_settings, settings);
    assert_eq!(
        projected_settings.member_identifier(),
        SignatureIdentifier::MlDsa87,
    );
    assert_eq!(borrowed_family, moved_family);
    assert_eq!(
        borrowed_family.slot_relations(),
        &BTreeSet::from(SignatureSlotRelation::ALL),
    );
    assert_eq!(
        borrowed_family.accepted_signing_key_forms(),
        &BTreeSet::from([
            SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            SigningKeyFormDescriptor::MlDsa87IdentityExpanded,
            SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
            SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded,
        ]),
    );
    assert_eq!(
        borrowed_family.accepted_verifying_key_forms(),
        &BTreeSet::from([VerifyingKeyFormDescriptor::MlDsa87]),
    );
    assert_eq!(
        borrowed_family.accepted_message_forms(),
        &BTreeSet::from([
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            SignatureMessageFormDescriptor::DidRfc9964EmptyContext,
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext,
            SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext,
            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
        ]),
    );
    assert_eq!(
        borrowed_family.accepted_signature_forms(),
        &BTreeSet::from([DigitalSignatureFormDescriptor::MlDsa87]),
    );
} // declaration_constructors_and_family_projections_expose_complete_ml_dsa_87_forms

/// Covers: CR-03@v2, BRANCH-DECLARATION-STATIC-METADATA-AND-FORMS
/// Contract: MlDsa87Declaration projects Category 5 FIPS 204 ML-DSA-87 scheme identity, 0x0001 wire code, RandomSource collaborator set, SingleSchemeIsolated isolation, PureInProcessTransform effect profile, PQ rotation authority, disabled address derivation and public-key recovery, emitted product forms, exact 4,627-byte signature bounds, and canonical width constants.
/// Arrange: built MlDsa87Declaration.
/// Act: query all static identity, capability, emitted-form, and signature-bound accessors alongside exported width constants.
/// Assert: accessors return SignatureIdentifier::MlDsa87, SignatureSchemeId::MlDsa87, 0x0001_u16, RandomSource, SingleSchemeIsolated, PureInProcessTransform, true for PQ authority, false for address derivation and public-key recovery, MlDsa87 verifying-key/signature/verification forms, 4_627..=4_627 signature bounds, and exact FIPS 204 / protocol width literals.
#[test]
fn declaration_static_metadata_emitted_forms_and_width_constants_match_fips_204_category_5() {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());

    // Act
    let member_id = declaration.member_identifier();
    let scheme_id = declaration.scheme_id();
    let wire_code = declaration.scheme_wire_code();
    let collaborators = declaration.collaborator_set();
    let isolation = declaration.key_usage_isolation();
    let effect_profile = declaration.effect_profile();
    let pq_authority = declaration.has_pq_rotation_and_migration_authority();
    let address_derivation = declaration.exposes_address_derivation();
    let key_recovery = declaration.exposes_public_key_recovery();
    let verifying_key_form = declaration.emitted_verifying_key_form();
    let signature_form = declaration.emitted_signature_form();
    let verification_form = declaration.emitted_verification_form();
    let signature_bounds = declaration.signature_byte_bounds();

    // Assert
    assert_eq!(member_id, SignatureIdentifier::MlDsa87);
    assert_eq!(scheme_id, SignatureSchemeId::MlDsa87);
    assert_eq!(ML_DSA_87_SCHEME_ID, SignatureSchemeId::MlDsa87);
    assert_eq!(wire_code, 0x0001_u16);
    assert_eq!(ML_DSA_87_SCHEME_WIRE_CODE, 0x0001_u16);
    assert_eq!(collaborators, SignatureCollaboratorSet::RandomSource);
    assert_eq!(
        ML_DSA_87_COLLABORATOR_SET,
        SignatureCollaboratorSet::RandomSource,
    );
    assert_eq!(isolation, SignatureKeyUsageIsolation::SingleSchemeIsolated,);
    assert_eq!(
        ML_DSA_87_KEY_USAGE_ISOLATION,
        SignatureKeyUsageIsolation::SingleSchemeIsolated,
    );
    assert_eq!(
        effect_profile,
        SignatureEffectProfile::PureInProcessTransform,
    );
    assert_eq!(
        ML_DSA_87_EFFECT_PROFILE,
        SignatureEffectProfile::PureInProcessTransform,
    );
    assert_eq!(
        ML_DSA_87_SINGLE_USE_COMMIT_MODE,
        SingleUseCommitMode::OutputEmission,
    );
    assert!(pq_authority);
    assert!(!address_derivation);
    assert!(!key_recovery);
    assert_eq!(verifying_key_form, VerifyingKeyFormDescriptor::MlDsa87);
    assert_eq!(signature_form, DigitalSignatureFormDescriptor::MlDsa87);
    assert_eq!(
        verification_form,
        SignatureVerificationFormDescriptor::MlDsa87,
    );
    assert_eq!(signature_bounds.min_bytes(), 4_627);
    assert_eq!(signature_bounds.max_bytes(), 4_627);
    assert_eq!(ML_DSA_87_SEED_SIGNING_KEY_BYTES, 32);
    assert_eq!(ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES, 4_896);
    assert_eq!(ML_DSA_87_VERIFYING_KEY_BYTES, 2_592);
    assert_eq!(ML_DSA_87_SIGNATURE_BYTE_LENGTH, 4_627);
    assert_eq!(ML_DSA_87_KEY_COMMITMENT_BYTES, 64);
    assert_eq!(ML_DSA_87_EMPTY_DOMAIN_CONTEXT_BYTES, 0);
    assert_eq!(ML_DSA_87_MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, 1);
    assert_eq!(ML_DSA_87_MAX_DOMAIN_CONTEXT_BYTES, 255);
    assert_eq!(
        ML_DSA_87_CLAIM_VOUCHER_SIGNING_CONTEXT,
        b"chaintorrent.claim-voucher.v1",
    );
    assert_eq!(ML_DSA_87_MIN_MESSAGE_BYTES, 1);
    assert_eq!(ML_DSA_87_MAX_MESSAGE_BYTES, 2_097_152);
} // declaration_static_metadata_emitted_forms_and_width_constants_match_fips_204_category_5

/// Covers: CR-03@v2, BRANCH-OPERATION-ENTROPY-SIGN-HEDGED, BRANCH-OPERATION-ENTROPY-VERIFY-DETERMINISTIC
/// Contract: inner-entropy accessors project fixed EntropyIdentifier::Os and 32-byte MemoryOnly EntropyDraw forms, operation_entropy_requirement(Sign) selects HedgedRandomnessDraw over those exact 32-byte forms, and operation_entropy_requirement(Verify) selects DeterministicVerification.
/// Arrange: built MlDsa87Declaration alongside SignatureOperationKind::Sign and SignatureOperationKind::Verify.
/// Act: query inner_entropy_identifier, inner_entropy_plan_params, inner_entropy_input_forms, inner_entropy_output_forms, inner_entropy_secret_form, and operation_entropy_requirement for Sign and Verify.
/// Assert: accessors match EntropyIdentifier::Os and 32-byte FreshDraw / SecretRandomBytes / MemoryOnly EntropyDraw descriptors, Sign returns HedgedRandomnessDraw carrying those 32-byte descriptors, and Verify returns DeterministicVerification.
#[test]
fn operation_entropy_requirement_selects_32_byte_os_hedged_draw_for_sign_and_deterministic_for_verify()
 {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());

    // Act
    let inner_id = declaration.inner_entropy_identifier();
    let plan_params = declaration.inner_entropy_plan_params();
    let input_forms = declaration.inner_entropy_input_forms();
    let output_forms = declaration.inner_entropy_output_forms();
    let secret_form = declaration.inner_entropy_secret_form();
    let sign_requirement = declaration.operation_entropy_requirement(SignatureOperationKind::Sign);
    let verify_requirement =
        declaration.operation_entropy_requirement(SignatureOperationKind::Verify);

    // Assert
    assert_eq!(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES, 32);
    assert_eq!(inner_id, EntropyIdentifier::Os);
    assert_eq!(ML_DSA_87_INNER_ENTROPY_IDENTIFIER, EntropyIdentifier::Os);
    assert_eq!(
        plan_params,
        EntropyPlanParams {
            draw_byte_length: 32
        }
    );
    assert_eq!(ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS, plan_params);
    assert_eq!(
        ML_DSA_87_INNER_ENTROPY_REQUEST_FORM,
        EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: 32,
        },
    );
    assert_eq!(
        input_forms,
        EntropyInputForms {
            request: EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 32,
            },
        },
    );
    assert_eq!(ML_DSA_87_INNER_ENTROPY_INPUT_FORMS, input_forms);
    assert_eq!(
        ML_DSA_87_INNER_ENTROPY_DRAW_FORM,
        EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: 32,
        },
    );
    assert_eq!(
        output_forms,
        EntropyOutputForms {
            random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: 32,
            },
        },
    );
    assert_eq!(ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS, output_forms);
    assert_eq!(
        secret_form,
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        },
    );
    assert_eq!(ML_DSA_87_INNER_ENTROPY_SECRET_FORM, secret_form);
    assert_eq!(
        SecretMaterialKind::EntropyDraw.custody_class(),
        SecretCustodyClass::MemoryOnly,
    );
    assert_eq!(
        sign_requirement,
        MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
            inner_identifier: EntropyIdentifier::Os,
            plan_params: EntropyPlanParams {
                draw_byte_length: 32,
            },
            expected_input_forms: EntropyInputForms {
                request: EntropyRequestFormDescriptor::FreshDraw {
                    draw_byte_length: 32,
                },
            },
            expected_output_forms: EntropyOutputForms {
                random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes {
                    draw_byte_length: 32,
                },
            },
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            },
        },
    );
    assert_eq!(
        verify_requirement,
        MlDsa87OperationEntropyRequirement::DeterministicVerification,
    );
} // operation_entropy_requirement_selects_32_byte_os_hedged_draw_for_sign_and_deterministic_for_verify

/// Covers: CR-03@v2, BRANCH-HOLDER-ENTROPY-DRAW-BOUNDS, BRANCH-SCOPE-INNER-ENTROPY-ADMITTED
/// Contract: holder_entropy_draw_bounds returns exact 32..=32 EntropyDrawBounds, and scope_inner_entropy_declaration narrows any inner EntropyDeclaration enclosing 32..=32 strictly to 32..=32 while preserving all declaration metadata.
/// Arrange: built MlDsa87Declaration, built 32..=32 EntropyDrawBounds, and three built inner EntropyDeclaration cases spanning 1..=4_096, 16..=64, and 32..=32.
/// Act: evaluate holder_entropy_draw_bounds and evaluate scope_inner_entropy_declaration over each enclosing inner declaration.
/// Assert: holder_entropy_draw_bounds equals Ok(32..=32) admitting 32 and rejecting 31 and 33, and each scoped declaration equals Ok(expected_32_scoped_declaration) with draw_bounds() == 32..=32 and preserved metadata.
#[test]
fn holder_entropy_draw_bounds_and_scope_inner_entropy_declaration_narrow_admitted_bounds_to_32_bytes()
 {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let expected_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(32),
    });
    let expected_scoped = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(32),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let enclosing_cases = [
        (
            "full_family_bounds_1_to_4096_BRANCH-SCOPE-INNER-ENTROPY-ADMITTED",
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
        ),
        (
            "interior_bounds_16_to_64_BRANCH-SCOPE-INNER-ENTROPY-ADMITTED",
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
                min_draw_byte_length: Some(16),
                max_draw_byte_length: Some(64),
                ..EntropyDeclarationConstructorParamsOverrides::default()
            }),
        ),
        (
            "exact_singleton_bounds_32_to_32_BRANCH-SCOPE-INNER-ENTROPY-ADMITTED",
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(32),
                ..EntropyDeclarationConstructorParamsOverrides::default()
            }),
        ),
    ];

    // Act
    let holder_bounds_outcome = declaration.holder_entropy_draw_bounds();

    // Assert
    assert_eq!(holder_bounds_outcome, Ok(expected_bounds));
    assert_eq!(expected_bounds.min_draw_byte_length(), 32);
    assert_eq!(expected_bounds.max_draw_byte_length(), 32);
    assert!(!expected_bounds.admits_draw_byte_length(31));
    assert!(expected_bounds.admits_draw_byte_length(32));
    assert!(!expected_bounds.admits_draw_byte_length(33));

    for (case_name, inner_declaration) in enclosing_cases {
        // Act
        let scoped_outcome = declaration.scope_inner_entropy_declaration(&inner_declaration);

        // Assert
        assert_eq!(scoped_outcome, Ok(expected_scoped), "{case_name}");
    }
} // holder_entropy_draw_bounds_and_scope_inner_entropy_declaration_narrow_admitted_bounds_to_32_bytes

/// Covers: CR-03@v2, BRANCH-SCOPE-INNER-ENTROPY-EXCEEDS-BOUNDS@v2
/// Contract: when inner_declaration.draw_bounds() has min_draw_byte_length() > 32 or max_draw_byte_length() < 32, scope_inner_entropy_declaration refuses widening with HandleScopeExceedsBounds intact.
/// Arrange: built MlDsa87Declaration, built 32..=32 holder bounds, and two built inner EntropyDeclaration fixtures over 33..=4_096 (min > 32) and 1..=31 (max < 32).
/// Act: evaluate scope_inner_entropy_declaration for both non-enclosing inner declarations.
/// Assert: both calls return Err(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds, requested_bounds: 32..=32 }).
#[test]
fn scope_inner_entropy_declaration_refuses_inner_declarations_not_enclosing_32_bytes() {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let requested_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(32),
    });
    let refusal_cases = [
        (
            "min_above_32_bounds_33_to_4096_BRANCH-SCOPE-INNER-ENTROPY-EXCEEDS-BOUNDS",
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
                min_draw_byte_length: Some(33),
                max_draw_byte_length: Some(4_096),
                ..EntropyDeclarationConstructorParamsOverrides::default()
            }),
        ),
        (
            "max_below_32_bounds_1_to_31_BRANCH-SCOPE-INNER-ENTROPY-EXCEEDS-BOUNDS",
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
                min_draw_byte_length: Some(1),
                max_draw_byte_length: Some(31),
                ..EntropyDeclarationConstructorParamsOverrides::default()
            }),
        ),
    ];

    for (case_name, inner_declaration) in refusal_cases {
        // Act
        let outcome = declaration.scope_inner_entropy_declaration(&inner_declaration);

        // Assert
        let expected_error = EntropyDeclarationError::HandleScopeExceedsBounds {
            allowed_bounds: inner_declaration.draw_bounds(),
            requested_bounds,
        };
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // scope_inner_entropy_declaration_refuses_inner_declarations_not_enclosing_32_bytes
