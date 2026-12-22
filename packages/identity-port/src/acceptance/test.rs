//! Unit tests for stage-wide preconditions, concrete member-identifier independence, and `test-support` builders/mocks in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityIdentifier,
    IdentityInputSlotForms, IdentityMemberDeclarationConstructorParamsOverrides,
    IdentityOperationKind, IdentityOutputFormInheritance, IdentityOutputProperty,
    IdentityOutputSlotForms, IdentityPlanParamsOverrides, IdentitySlotIdentifier,
    PublisherAuthorityBindingFormDescriptor, build_identity_member_declaration,
    build_identity_plan_params,
};

use super::{
    IdentityAcceptanceDeps, IdentityAcceptanceDepsOverrides, IdentityAcceptanceFn,
    IdentityAcceptanceParams, IdentityAcceptanceParamsOverrides, IdentityAcceptancePayload,
    IdentityAcceptancePayloadOverrides, IdentityCompositionRefusal, admit_identity_composition,
    build_identity_acceptance_deps, build_identity_acceptance_params,
    build_identity_acceptance_payload, mock_admit_identity_composition,
};

/// Covers: IC-05, BRANCH-OPERATION-SLOT-MISMATCH
/// Contract: when payload.input_slot_forms.operation() disagrees with params.plan_params.operation, admit_identity_composition returns OperationSlotMismatch before checking posture or slot forms.
/// Arrange: publisher declaration with BindPublisherAuthority plan parameters paired with DidVerification input slot forms.
/// Act: invoke admit_identity_composition with the mismatched plan and input operations.
/// Assert: returns Err(IdentityCompositionRefusal::OperationSlotMismatch { plan_operation: BindPublisherAuthority, input_operation: VerifyDidAnchor }).
#[test]
fn stage_precondition_refuses_operation_slot_mismatch_first() {
    // Arrange
    let declaration = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let params = build_identity_acceptance_params(
        &declaration,
        IdentityAcceptanceParamsOverrides {
            plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                operation: Some(IdentityOperationKind::BindPublisherAuthority),
                authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                ..Default::default()
            })),
        },
    );
    let payload = build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
        input_slot_forms: Some(IdentityInputSlotForms::DidVerification {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        }),
    });

    // Act
    let result = admit_identity_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IdentityCompositionRefusal::OperationSlotMismatch {
            plan_operation: IdentityOperationKind::BindPublisherAuthority,
            input_operation: IdentityOperationKind::VerifyDidAnchor,
        })
    );
} // stage_precondition_refuses_operation_slot_mismatch_first

/// Covers: IC-05, PC-01, PC-02, BRANCH-AUTHORITY-POSTURE-MISMATCH
/// Contract: when declaration.authority_posture() disagrees with plan_params.authority_posture, admit_identity_composition returns AuthorityPostureMismatch without branching on IdentityIdentifier.
/// Arrange: ExplicitPublisher declaration paired with FirstFinderEscrow plan parameters and matching EscrowCommitment input slot forms, plus the reverse posture mismatch.
/// Act: invoke admit_identity_composition on both cross-posture pairings.
/// Assert: each call returns the exact AuthorityPostureMismatch carrying declaration_posture and plan_posture.
#[test]
fn stage_precondition_refuses_authority_posture_mismatch_both_directions() {
    // Arrange
    let publisher_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        });
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let escrow_params = build_identity_acceptance_params(
        &publisher_decl,
        IdentityAcceptanceParamsOverrides {
            plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
                authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                ..Default::default()
            })),
        },
    );
    let escrow_payload = build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
        input_slot_forms: Some(IdentityInputSlotForms::EscrowCommitment {
            escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            escrow_parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
        }),
    });
    let publisher_params = build_identity_acceptance_params(
        &escrow_decl,
        IdentityAcceptanceParamsOverrides::default(),
    );
    let publisher_payload =
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides::default());

    // Act
    let pub_on_escrow = admit_identity_composition(&deps, escrow_params, escrow_payload);
    let escrow_on_pub = admit_identity_composition(&deps, publisher_params, publisher_payload);

    // Assert
    assert_eq!(
        pub_on_escrow,
        Err(IdentityCompositionRefusal::AuthorityPostureMismatch {
            declaration_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            plan_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        })
    );
    assert_eq!(
        escrow_on_pub,
        Err(IdentityCompositionRefusal::AuthorityPostureMismatch {
            declaration_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            plan_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        })
    );
} // stage_precondition_refuses_authority_posture_mismatch_both_directions

/// Covers: IC-05, BRANCH-UNSUPPORTED-OPERATION
/// Contract: when declaration.supported_operations() excludes plan_params.operation, admit_identity_composition returns UnsupportedOperation.
/// Arrange: ExplicitPublisher declaration supporting only BindPublisherAuthority paired with ConstructDidAnchor plan parameters and DidConstruction input slot forms.
/// Act: invoke admit_identity_composition.
/// Assert: returns Err(IdentityCompositionRefusal::UnsupportedOperation { operation: ConstructDidAnchor }).
#[test]
fn stage_precondition_refuses_unsupported_operation() {
    // Arrange
    let declaration =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                IdentityOperationKind::BindPublisherAuthority,
            ])),
            ..Default::default()
        });
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let params = build_identity_acceptance_params(
        &declaration,
        IdentityAcceptanceParamsOverrides {
            plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                operation: Some(IdentityOperationKind::ConstructDidAnchor),
                ..Default::default()
            })),
        },
    );
    let payload = build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
        input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        }),
    });

    // Act
    let result = admit_identity_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IdentityCompositionRefusal::UnsupportedOperation {
            operation: IdentityOperationKind::ConstructDidAnchor,
        })
    );
} // stage_precondition_refuses_unsupported_operation

/// Covers: IC-05, BRANCH-UNACCEPTED-CHAIN-FORMS
/// Contract: when declaration.accepted_chain_forms() excludes plan_params.chain_forms, admit_identity_composition returns UnacceptedChainForms.
/// Arrange: ExplicitPublisher declaration accepting only Evm chain forms paired with ChainPq plan parameters and default PublisherBinding input slot forms.
/// Act: invoke admit_identity_composition.
/// Assert: returns Err(IdentityCompositionRefusal::UnacceptedChainForms { chain_forms: ChainPq }).
#[test]
fn stage_precondition_refuses_unaccepted_chain_forms() {
    // Arrange
    let declaration =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::Evm])),
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            accepted_publisher_binding_forms: Some(BTreeSet::from([
                PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
            ])),
            ..Default::default()
        });
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let params = build_identity_acceptance_params(
        &declaration,
        IdentityAcceptanceParamsOverrides::default(),
    );
    let payload = build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides::default());

    // Act
    let result = admit_identity_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IdentityCompositionRefusal::UnacceptedChainForms {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
        })
    );
} // stage_precondition_refuses_unaccepted_chain_forms

/// Covers: IC-05, IW-03, S42, BRANCH-LAUNCH-STAGE-HANDSHAKE-DISALLOWED-ON-CHAIN-PQ
/// Contract: when plan_params.chain_forms is ChainPq and allow_launch_stage_ed25519_handshake is true, admit_identity_composition refuses LaunchStageHandshakeDisallowedOnChainPq ahead of operation-specific checks.
/// Arrange: valid Escrow declaration paired with ChainPq plan parameters setting allow_launch_stage_ed25519_handshake = true and EscrowCommitment input slot forms.
/// Act: invoke admit_identity_composition.
/// Assert: returns Err(IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq).
#[test]
fn stage_precondition_refuses_launch_stage_handshake_flag_on_chain_pq_for_any_operation() {
    // Arrange
    let declaration =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        });
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let params = build_identity_acceptance_params(
        &declaration,
        IdentityAcceptanceParamsOverrides {
            plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
                authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                allow_launch_stage_ed25519_handshake: Some(true),
                ..Default::default()
            })),
        },
    );
    let payload = build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
        input_slot_forms: Some(IdentityInputSlotForms::EscrowCommitment {
            escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            escrow_parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
        }),
    });

    // Act
    let result = admit_identity_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq)
    );
} // stage_precondition_refuses_launch_stage_handshake_flag_on_chain_pq_for_any_operation

/// Covers: IC-05, PC-01, BRANCH-PUBLISHER-BINDING-ADMITTED
/// Contract: admit_identity_composition evaluates declarations without branching on declaration.identifier(), yielding identical outputs when only IdentityIdentifier differs.
/// Arrange: two ExplicitPublisher declarations identical in every field except identifier (PublisherAuthority vs Escrow), paired with default ChainPq publisher plan and input slot forms.
/// Act: invoke admit_identity_composition for both declarations.
/// Assert: both invocations succeed with identical IdentityOutputSlotForms::PublisherBound results.
#[test]
fn admission_ignores_member_identifier_and_evaluates_capabilities_only() {
    // Arrange
    let publisher_id_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            identifier: Some(IdentityIdentifier::PublisherAuthority),
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            ..Default::default()
        });
    let escrow_id_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            identifier: Some(IdentityIdentifier::Escrow),
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            ..Default::default()
        });
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let payload = build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides::default());

    // Act
    let out_publisher_id = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &publisher_id_decl,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        payload,
    );
    let out_escrow_id = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &escrow_id_decl,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        payload,
    );

    // Assert
    let expected = Ok(IdentityOutputSlotForms::PublisherBound {
        binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
        inherited_properties: BTreeSet::from([
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::BoundPrincipal,
                inherited_from_slot: IdentitySlotIdentifier::Principal,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::HandshakeBinding,
                inherited_from_slot: IdentitySlotIdentifier::HandshakeCommitment,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::PostQuantumAnchor,
                inherited_from_slot: IdentitySlotIdentifier::PostQuantumAnchor,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::DidProfile,
                inherited_from_slot: IdentitySlotIdentifier::DidDocument,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::EnvelopePublicKey,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::PopStatement,
            },
        ]),
    });
    assert_eq!(out_publisher_id, out_escrow_id);
    assert_eq!(out_publisher_id, expected);
} // admission_ignores_member_identifier_and_evaluates_capabilities_only

/// Covers: IC-05, PC-01, BRANCH-PUBLISHER-BINDING-ADMITTED
/// Contract: test-support builders construct aligned defaults admitted by admit_identity_composition, and mock_admit_identity_composition matches IdentityAcceptanceFn returning the same valid PublisherBound output.
/// Arrange: default declaration, default built deps/params/payload, and IdentityAcceptanceFn function pointers for both real and mock functions.
/// Act: invoke admit_identity_composition and mock_admit_identity_composition through IdentityAcceptanceFn pointers, plus verify builder overrides replace each field.
/// Assert: both functions return identical PublisherBound output with all 6 inheritance pairs, and explicit builder overrides populate custom plan and input values.
#[test]
fn test_support_builders_and_function_mock_align_with_acceptance_contract() {
    // Arrange
    let declaration = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let deps: IdentityAcceptanceDeps =
        build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let params: IdentityAcceptanceParams<'_> = build_identity_acceptance_params(
        &declaration,
        IdentityAcceptanceParamsOverrides::default(),
    );
    let payload: IdentityAcceptancePayload =
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides::default());
    let real_fn: IdentityAcceptanceFn = admit_identity_composition;
    let mock_fn: IdentityAcceptanceFn = mock_admit_identity_composition;
    let custom_plan = build_identity_plan_params(IdentityPlanParamsOverrides {
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        allow_launch_stage_ed25519_handshake: Some(true),
        ..Default::default()
    });
    let custom_input = IdentityInputSlotForms::PublisherBinding {
        binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
        pop_statement_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
        replay_keying_mode: ReplayKeyingModeIdentifier::RotationCounter,
    };

    // Act
    let real_out = real_fn(&deps, params, payload);
    let mock_out = mock_fn(&deps, params, payload);
    let overridden_params = build_identity_acceptance_params(
        &declaration,
        IdentityAcceptanceParamsOverrides {
            plan_params: Some(custom_plan),
        },
    );
    let overridden_payload =
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(custom_input),
        });

    // Assert
    let expected = Ok(IdentityOutputSlotForms::PublisherBound {
        binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
        inherited_properties: BTreeSet::from([
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::BoundPrincipal,
                inherited_from_slot: IdentitySlotIdentifier::Principal,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::HandshakeBinding,
                inherited_from_slot: IdentitySlotIdentifier::HandshakeCommitment,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::PostQuantumAnchor,
                inherited_from_slot: IdentitySlotIdentifier::PostQuantumAnchor,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::DidProfile,
                inherited_from_slot: IdentitySlotIdentifier::DidDocument,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::EnvelopePublicKey,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::PopStatement,
            },
        ]),
    });
    assert_eq!(real_out, expected);
    assert_eq!(mock_out, expected);
    assert_eq!(overridden_params.plan_params, custom_plan);
    assert_eq!(overridden_payload.input_slot_forms, custom_input);
} // test_support_builders_and_function_mock_align_with_acceptance_contract
