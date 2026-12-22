//! Unit tests for registration and seeding input slot form constructor in [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorScope};

use super::interface::{FirstFinderStageDeclarationError, RegistrationAndSeedingInputForm};
use super::mock::{
    RegistrationAndSeedingInputFormConstructorParamsOverrides,
    build_registration_and_seeding_input_form_constructor_params,
};

/// Covers: FF-01, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, BRANCH-REGISTRATION-NON-ESCROW-POSTURE-OR-CARD, BRANCH-REGISTRATION-ANCHOR-OR-INTENT-MISMATCH, BRANCH-REGISTRATION-LOCATOR-OR-IDEMPOTENCY-MISMATCH, BRANCH-REGISTRATION-VALID
/// Contract: RegistrationAndSeedingInputForm::try_new enforces escrow posture/card/terms, InitialMlDsa87Anchor, principal/CAIP-2 intent alignment, ciphertext/sidecar locator scopes and shared scheme, and StageExecution idempotency scope.
/// Arrange: valid ChainPq registration params plus failing params for every error variant of RegistrationAndSeedingInputForm::try_new.
/// Act: invoke RegistrationAndSeedingInputForm::try_new on valid and failing parameter fixtures.
/// Assert: valid params return Ok matching accessors; every invalid case returns its exact FirstFinderStageDeclarationError variant.
#[test]
fn registration_and_seeding_input_form_validates_escrow_intent_locators_and_idempotency() {
    // Arrange
    let valid_params = build_registration_and_seeding_input_form_constructor_params(
        RegistrationAndSeedingInputFormConstructorParamsOverrides::default(),
    );
    let root_only_locator = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let blake3_sidecar_locator = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let error_cases = [
        (
            "non_escrow_authority_posture",
            "BRANCH-REGISTRATION-NON-ESCROW-POSTURE-OR-CARD",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonEscrowAuthorityPosture {
                actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            },
        ),
        (
            "non_escrow_hash_card_form",
            "BRANCH-REGISTRATION-NON-ESCROW-POSTURE-OR-CARD",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    hash_card_form: Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonEscrowHashCardForm {
                actual_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            },
        ),
        (
            "disallowed_escrow_content_terms",
            "BRANCH-REGISTRATION-NON-ESCROW-POSTURE-OR-CARD",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::DisallowedEscrowContentTermsForm {
                actual_form: ContentTermsFormDescriptor::ProjectPackage,
            },
        ),
        (
            "non_initial_pq_anchor_form",
            "BRANCH-REGISTRATION-ANCHOR-OR-INTENT-MISMATCH",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    authority_pq_anchor_form: Some(
                        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonInitialPqAnchorForm {
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
        (
            "signed_intent_principal_form_mismatch",
            "BRANCH-REGISTRATION-ANCHOR-OR-INTENT-MISMATCH",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::SignedIntentPrincipalFormMismatch {
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "caip2_namespace_mismatch",
            "BRANCH-REGISTRATION-ANCHOR-OR-INTENT-MISMATCH",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::Caip2NamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::ChainPq,
                actual_namespace: Caip2ChainNamespace::Eip155,
            },
        ),
        (
            "invalid_ciphertext_locator_scope",
            "BRANCH-REGISTRATION-LOCATOR-OR-IDEMPOTENCY-MISMATCH",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    ciphertext_locator_form: Some(root_only_locator),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidSwarmLocatorScope {
                expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                actual_form: root_only_locator,
            },
        ),
        (
            "invalid_sidecar_locator_scope",
            "BRANCH-REGISTRATION-LOCATOR-OR-IDEMPOTENCY-MISMATCH",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    sidecar_locator_form: Some(root_only_locator),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidSwarmLocatorScope {
                expected_scope: SwarmLocatorScope::DeploymentSidecar,
                actual_form: root_only_locator,
            },
        ),
        (
            "locator_commitment_scheme_disagreement",
            "BRANCH-REGISTRATION-LOCATOR-OR-IDEMPOTENCY-MISMATCH",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    sidecar_locator_form: Some(blake3_sidecar_locator),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::SwarmLocatorSchemeDisagreement {
                ciphertext_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sidecar_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "non_stage_execution_idempotency_scope",
            "BRANCH-REGISTRATION-LOCATOR-OR-IDEMPOTENCY-MISMATCH",
            build_registration_and_seeding_input_form_constructor_params(
                RegistrationAndSeedingInputFormConstructorParamsOverrides {
                    idempotency_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonStageExecutionIdempotencyScope {
                actual_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
            },
        ),
    ];

    // Act
    let built = RegistrationAndSeedingInputForm::try_new(valid_params);
    let error_results: Vec<_> = error_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, expected_err)| {
            (
                case_name,
                branch_tag,
                RegistrationAndSeedingInputForm::try_new(params),
                expected_err,
            )
        })
        .collect();

    // Assert
    let form = built.expect("valid registration form must succeed");
    assert_eq!(
        form.authority_posture(),
        DeploymentAuthorityPosture::FirstFinderEscrow
    );
    assert_eq!(form.hash_card_form(), valid_params.hash_card_form);
    assert_eq!(form.suite_id_form(), valid_params.suite_id_form);
    assert_eq!(
        form.parameter_set_digest_form(),
        valid_params.parameter_set_digest_form
    );
    assert_eq!(form.principal_form(), valid_params.principal_form);
    assert_eq!(form.entitlement_form(), valid_params.entitlement_form);
    assert_eq!(form.min_settlement_tier(), valid_params.min_settlement_tier);
    assert_eq!(form.content_terms_form(), valid_params.content_terms_form);
    assert_eq!(
        form.handshake_key_commitment_form(),
        valid_params.handshake_key_commitment_form
    );
    assert_eq!(
        form.authority_pq_anchor_form(),
        valid_params.authority_pq_anchor_form
    );
    assert_eq!(form.signed_intent_form(), valid_params.signed_intent_form);
    assert_eq!(form.caip2_namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(
        form.ciphertext_locator_form(),
        valid_params.ciphertext_locator_form
    );
    assert_eq!(
        form.sidecar_locator_form(),
        valid_params.sidecar_locator_form
    );
    assert_eq!(
        form.idempotency_scope(),
        ExecutionIdempotencyScopeKind::StageExecution
    );
    assert_eq!(
        form.outcome_record_version(),
        valid_params.outcome_record_version
    );
    assert_eq!(
        form.output_slot_custody_mode(),
        valid_params.output_slot_custody_mode
    );
    for (case_name, branch_tag, actual, expected_err) in error_results {
        assert_eq!(actual, Err(expected_err), "{case_name} ({branch_tag})");
    }
} // registration_and_seeding_input_form_validates_escrow_intent_locators_and_idempotency
