//! Unit tests for [`super::accept_signature_forms`] collaborator-set, operation, layer-authority (`X33`), domain-context (`CR-03`), and `Sign` signing-key form refusals.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureCollaboratorSet,
    SignatureContextPolicy, SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMemberDeclarationParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureStagePlanParamsInputOverrides, SigningKeyFormDescriptor,
    build_signature_byte_width_bounds, build_signature_member_declaration,
    build_signature_stage_plan_params,
};

use super::{
    SignatureAcceptanceDepsOverrides, SignatureAcceptanceParamsOverrides,
    SignatureAcceptancePayloadOverrides, SignatureCompositionRefusal, SignatureInputForms,
    SignatureSignInputFormsOverrides, SignatureVerifyInputFormsOverrides, accept_signature_forms,
    build_signature_acceptance_deps, build_signature_acceptance_params,
    build_signature_acceptance_payload, build_signature_sign_input_forms,
    build_signature_verify_input_forms,
};

/// Covers: CR-03, S40, BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH
/// Contract: accept_signature_forms refuses collaborator-bundle mismatches when None is wired for hedged PQ/composite schemes or RandomSource is wired for deterministic schemes.
/// Arrange: table pairing MlDsa87 wired with SignatureCollaboratorSet::None and Ed25519 wired with SignatureCollaboratorSet::RandomSource.
/// Act: invoke accept_signature_forms on both mismatched parameter bundles.
/// Assert: each case returns Err(SignatureCompositionRefusal::CollaboratorSetMismatch) naming the exact expected and actual sets.
#[test]
fn accept_signature_forms_refuses_collaborator_set_mismatch() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH: hedged_mldsa87_missing_random_source",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                collaborator_set: Some(SignatureCollaboratorSet::None),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::CollaboratorSetMismatch {
                member_identifier: SignatureIdentifier::MlDsa87,
                scheme_id: SignatureSchemeId::MlDsa87,
                expected_set: SignatureCollaboratorSet::RandomSource,
                actual_set: SignatureCollaboratorSet::None,
            },
        ),
        (
            "BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH: deterministic_ed25519_unexpected_random_source",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::Ed25519),
                        scheme_id: Some(SignatureSchemeId::Ed25519),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                collaborator_set: Some(SignatureCollaboratorSet::RandomSource),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::CollaboratorSetMismatch {
                member_identifier: SignatureIdentifier::Ed25519,
                scheme_id: SignatureSchemeId::Ed25519,
                expected_set: SignatureCollaboratorSet::None,
                actual_set: SignatureCollaboratorSet::RandomSource,
            },
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        let payload =
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides::default());

        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_refuses_collaborator_set_mismatch

/// Covers: CR-03, BRANCH-ACCEPT-OPERATION-MISMATCH
/// Contract: accept_signature_forms refuses disagreement between SignatureStagePlanParams::operation and SignatureInputForms::operation ahead of slot checks.
/// Arrange: Sign stage plan parameters paired with Verify SignatureInputForms.
/// Act: invoke accept_signature_forms.
/// Assert: returns Err(SignatureCompositionRefusal::OperationMismatch { planned_operation: Sign, actual_operation: Verify }).
#[test]
fn accept_signature_forms_refuses_operation_mismatch() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let params = build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default());
    let payload = build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
        input_forms: Some(SignatureInputForms::Verify(
            build_signature_verify_input_forms(SignatureVerifyInputFormsOverrides::default()),
        )),
        ..SignatureAcceptancePayloadOverrides::default()
    });

    // Act
    let outcome = accept_signature_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(SignatureCompositionRefusal::OperationMismatch {
            planned_operation: SignatureOperationKind::Sign,
            actual_operation: SignatureOperationKind::Verify,
        })
    );
} // accept_signature_forms_refuses_operation_mismatch

/// Covers: X33, BRANCH-ACCEPT-PQ-ROTATION-AUTHORITY-DENIED
/// Contract: PqAnchorRotationAndMigration refuses every non-MlDsa87 scheme (including Secp256k1 and composite schemes) with PqRotationAndMigrationAuthorityDenied.
/// Arrange: table pairing Secp256k1 and CompositeMlDsa87P384 declarations with PqAnchorRotationAndMigration plan parameters.
/// Act: invoke accept_signature_forms on each candidate.
/// Assert: both return Err(SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied).
#[test]
fn accept_signature_forms_denies_pq_rotation_and_migration_authority_outside_mldsa87() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-PQ-ROTATION-AUTHORITY-DENIED: secp256k1_zero_rotation_authority",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::Secp256k1),
                        scheme_id: Some(SignatureSchemeId::Secp256k1),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                        context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
                member_identifier: SignatureIdentifier::Secp256k1,
                scheme_id: SignatureSchemeId::Secp256k1,
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            },
        ),
        (
            "BRANCH-ACCEPT-PQ-ROTATION-AUTHORITY-DENIED: composite_mldsa87_p384_zero_rotation_authority",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
                        scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                        context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
                member_identifier: SignatureIdentifier::CompositeMlDsa87P384,
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            },
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        let payload =
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides::default());

        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_denies_pq_rotation_and_migration_authority_outside_mldsa87

/// Covers: CR-03, S40, X33, BRANCH-ACCEPT-SCHEME-DISALLOWED-FOR-LAYER
/// Contract: accept_signature_forms refuses schemes disallowed on non-rotation layers (Secp256k1 on HandshakeAndContent, Ed25519 on ChainPqContractSigner, MlDsa87 on UpstreamIngestAttestation, and CompositeMlDsa87P384 on ClaimVoucherAttestation).
/// Arrange: table of layer-inadmissible (member_identifier, scheme_id, layer_role) combinations.
/// Act: invoke accept_signature_forms on each combination.
/// Assert: every row returns Err(SignatureCompositionRefusal::SchemeDisallowedForLayer).
#[test]
fn accept_signature_forms_refuses_scheme_disallowed_for_layer() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-SCHEME-DISALLOWED-FOR-LAYER: secp256k1_on_handshake",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::Secp256k1),
                        scheme_id: Some(SignatureSchemeId::Secp256k1),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::HandshakeAndContent),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::SchemeDisallowedForLayer {
                member_identifier: SignatureIdentifier::Secp256k1,
                scheme_id: SignatureSchemeId::Secp256k1,
                layer_role: SignatureLayerRole::HandshakeAndContent,
            },
        ),
        (
            "BRANCH-ACCEPT-SCHEME-DISALLOWED-FOR-LAYER: ed25519_on_chain_pq_contract_signer",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::Ed25519),
                        scheme_id: Some(SignatureSchemeId::Ed25519),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::ChainPqContractSigner),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::SchemeDisallowedForLayer {
                member_identifier: SignatureIdentifier::Ed25519,
                scheme_id: SignatureSchemeId::Ed25519,
                layer_role: SignatureLayerRole::ChainPqContractSigner,
            },
        ),
        (
            "BRANCH-ACCEPT-SCHEME-DISALLOWED-FOR-LAYER: mldsa87_on_upstream_ingest",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::MlDsa87),
                        scheme_id: Some(SignatureSchemeId::MlDsa87),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::UpstreamIngestAttestation),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::SchemeDisallowedForLayer {
                member_identifier: SignatureIdentifier::MlDsa87,
                scheme_id: SignatureSchemeId::MlDsa87,
                layer_role: SignatureLayerRole::UpstreamIngestAttestation,
            },
        ),
        (
            "BRANCH-ACCEPT-SCHEME-DISALLOWED-FOR-LAYER: composite_on_claim_voucher",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
                        scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::SchemeDisallowedForLayer {
                member_identifier: SignatureIdentifier::CompositeMlDsa87P384,
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                layer_role: SignatureLayerRole::ClaimVoucherAttestation,
            },
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        let payload =
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides::default());

        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_refuses_scheme_disallowed_for_layer

/// Covers: CR-03, BRANCH-ACCEPT-CONTEXT-POLICY-DISALLOWED
/// Contract: accept_signature_forms refuses EmptyExternalStandard on mandatory-context (layer_role, scheme_id) pairs and refuses RequiredNonEmpty on DidRfc9964Profile.
/// Arrange: table pairing MlDsa87 EmptyExternalStandard on BaseChainAccountAndIntent and MlDsa87 RequiredNonEmpty on DidRfc9964Profile.
/// Act: invoke accept_signature_forms on both stage configurations.
/// Assert: each row returns Err(SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme).
#[test]
fn accept_signature_forms_refuses_disallowed_context_policy_for_layer_and_scheme() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-CONTEXT-POLICY-DISALLOWED: mldsa87_empty_context_on_base_chain_intent",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                        declared_context_bounds: Some(build_signature_byte_width_bounds(
                            SignatureByteWidthBoundsConstructorParamsOverrides {
                                min_bytes: Some(0),
                                max_bytes: Some(0),
                            },
                        )),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id: SignatureSchemeId::MlDsa87,
                layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                context_policy: SignatureContextPolicy::EmptyExternalStandard,
            },
        ),
        (
            "BRANCH-ACCEPT-CONTEXT-POLICY-DISALLOWED: mldsa87_non_empty_context_on_did_rfc9964",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                        context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                        declared_context_bounds: Some(build_signature_byte_width_bounds(
                            SignatureByteWidthBoundsConstructorParamsOverrides::default(),
                        )),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id: SignatureSchemeId::MlDsa87,
                layer_role: SignatureLayerRole::DidRfc9964Profile,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
            },
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        let payload =
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides::default());

        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_refuses_disallowed_context_policy_for_layer_and_scheme

/// Covers: CR-03, S40, X33, BRANCH-ACCEPT-SIGN-KEY-SCHEME-OR-ISOLATION-MISMATCH, BRANCH-ACCEPT-SIGN-KEY-MATERIAL-KIND-MISMATCH, BRANCH-ACCEPT-SIGN-UNACCEPTED-KEY-FORM
/// Contract: accept_signature_forms refuses Sign inputs whose signing_key_form mismatches scheme or S40 isolation, mismatches layer SecretMaterialKind, or is excluded from accepted_signing_key_forms.
/// Arrange: table of Sign stage and payload pairs isolating scheme/isolation mismatch, PostQuantumAnchorKey vs IdentitySigningKey mismatch, and seed-only declaration excluding expanded key forms.
/// Act: invoke accept_signature_forms on each row.
/// Assert: each row returns the exact whole SignatureCompositionRefusal variant for its branch.
#[test]
fn accept_signature_forms_refuses_mismatched_or_unaccepted_signing_key_forms() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-SIGN-KEY-SCHEME-OR-ISOLATION-MISMATCH: standalone key on composite stage",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
                        scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
                input_forms: Some(SignatureInputForms::Sign(build_signature_sign_input_forms(
                    SignatureSignInputFormsOverrides {
                        signing_key_form: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
                        ..SignatureSignInputFormsOverrides::default()
                    },
                ))),
                ..SignatureAcceptancePayloadOverrides::default()
            }),
            SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch {
                expected_scheme: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                actual_scheme: SignatureSchemeId::MlDsa87,
                expected_isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
                actual_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-KEY-MATERIAL-KIND-MISMATCH: pq anchor key on handshake layer",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
                input_forms: Some(SignatureInputForms::Sign(build_signature_sign_input_forms(
                    SignatureSignInputFormsOverrides {
                        signing_key_form: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                        message_form: Some(
                            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
                        ),
                        ..SignatureSignInputFormsOverrides::default()
                    },
                ))),
                ..SignatureAcceptancePayloadOverrides::default()
            }),
            SignatureCompositionRefusal::SigningKeyMaterialKindMismatch {
                layer_role: SignatureLayerRole::HandshakeAndContent,
                expected_kind: SecretMaterialKind::IdentitySigningKey,
                actual_kind: SecretMaterialKind::PostQuantumAnchorKey,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-KEY-MATERIAL-KIND-MISMATCH: identity key on pq rotation layer",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
                input_forms: Some(SignatureInputForms::Sign(build_signature_sign_input_forms(
                    SignatureSignInputFormsOverrides {
                        signing_key_form: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
                        message_form: Some(
                            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
                        ),
                        ..SignatureSignInputFormsOverrides::default()
                    },
                ))),
                ..SignatureAcceptancePayloadOverrides::default()
            }),
            SignatureCompositionRefusal::SigningKeyMaterialKindMismatch {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                expected_kind: SecretMaterialKind::PostQuantumAnchorKey,
                actual_kind: SecretMaterialKind::IdentitySigningKey,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-UNACCEPTED-KEY-FORM: expanded key excluded by seed-only declaration",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        accepted_signing_key_forms: Some(BTreeSet::from([
                            SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                        ])),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
                input_forms: Some(SignatureInputForms::Sign(build_signature_sign_input_forms(
                    SignatureSignInputFormsOverrides {
                        signing_key_form: Some(SigningKeyFormDescriptor::MlDsa87IdentityExpanded),
                        ..SignatureSignInputFormsOverrides::default()
                    },
                ))),
                ..SignatureAcceptancePayloadOverrides::default()
            }),
            SignatureCompositionRefusal::UnacceptedSigningKeyForm {
                member_identifier: SignatureIdentifier::MlDsa87,
                form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentityExpanded,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_refuses_mismatched_or_unaccepted_signing_key_forms
