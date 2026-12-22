//! Consumer-contract test payload builders for [`super::test_consumer_contract`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, HashCardUpstreamAttestationView,
    SignedUpstreamAttestationViewOverrides, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
    build_signed_upstream_attestation_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_pop_statement_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, build_did_document_anchor, build_handshake_key_commitment,
    build_pq_key_commitment,
};

use crate::declaration::{
    DidAnchorVerificationRequestOverrides, EscrowIdentityCommitmentFormDescriptor,
    IdentityCallPayloadOverrides, IdentityCapabilityLayer, IdentityDeclarationError,
    IdentityMemberDeclaration, IdentityOperationKind, IdentityOutputFormInheritance,
    IdentityOutputProperty, IdentityOutputSlotForms, IdentityPlanParamsOverrides,
    IdentityPortInput, IdentitySlotIdentifier, MAX_SOURCE_PROVENANCE_BYTES,
    PublisherAuthorityBindingFormDescriptor, PublisherAuthorityBindingRequestOverrides,
    ZeroMaintainerEscrowRequestOverrides, build_did_anchor_verification_request,
    build_identity_call_payload, build_identity_plan_params,
    build_publisher_authority_binding_request, build_zero_maintainer_escrow_request,
};
use crate::error::{
    IdentityError, IdentityRecoverableDisposition, IdentityRecoverableMemberSourceErrorParams,
    IdentityRecoverableRefusalDetail, IdentityRecoverableRefusalErrorParams,
    IdentityRecoveryAction, StubIdentityMemberErrorOverrides, build_stub_identity_member_error,
};

use super::test_fixtures::{build_complete_escrow_cases, build_complete_publisher_cases};
use super::{IdentityConsumerContractPayload, IdentityContractCase};

fn publisher_case(
    plan_overrides: IdentityPlanParamsOverrides,
    req_overrides: PublisherAuthorityBindingRequestOverrides,
) -> IdentityContractCase {
    IdentityContractCase {
        plan_params: build_identity_plan_params(plan_overrides),
        call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::BindPublisher(
                build_publisher_authority_binding_request(req_overrides),
            )),
        }),
    }
}

fn escrow_case(
    plan_overrides: IdentityPlanParamsOverrides,
    req_overrides: ZeroMaintainerEscrowRequestOverrides,
) -> IdentityContractCase {
    IdentityContractCase {
        plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(
                plan_overrides
                    .operation
                    .unwrap_or(IdentityOperationKind::CommitZeroMaintainerEscrow),
            ),
            authority_posture: Some(
                plan_overrides
                    .authority_posture
                    .unwrap_or(DeploymentAuthorityPosture::FirstFinderEscrow),
            ),
            chain_forms: Some(
                plan_overrides
                    .chain_forms
                    .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
            ),
            ..plan_overrides
        }),
        call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::CommitEscrow(
                build_zero_maintainer_escrow_request(req_overrides),
            )),
        }),
    }
}

fn build_publisher_unaccepted_cases(
    declaration: &IdentityMemberDeclaration,
) -> Vec<IdentityContractCase> {
    let mut cases = Vec::new();
    let chain = *declaration
        .accepted_chain_forms()
        .iter()
        .next()
        .expect("accepted_chain_forms non-empty");
    let accepted_binding = *declaration
        .accepted_publisher_binding_forms()
        .iter()
        .find(|f| f.chain_forms() == chain)
        .expect("matching binding form");
    let base_plan = IdentityPlanParamsOverrides {
        operation: Some(IdentityOperationKind::BindPublisherAuthority),
        authority_posture: Some(declaration.authority_posture()),
        chain_forms: Some(chain),
        ..IdentityPlanParamsOverrides::default()
    };

    for op in IdentityOperationKind::ALL {
        if !declaration.supported_operations().contains(&op) {
            cases.push(escrow_case(
                IdentityPlanParamsOverrides {
                    operation: Some(op),
                    authority_posture: Some(declaration.authority_posture()),
                    chain_forms: Some(chain),
                    ..IdentityPlanParamsOverrides::default()
                },
                ZeroMaintainerEscrowRequestOverrides::default(),
            ));
        }
    }
    for c in SuiteChainFormsIdentifier::ALL {
        if !declaration.accepted_chain_forms().contains(&c) {
            cases.push(publisher_case(
                IdentityPlanParamsOverrides {
                    chain_forms: Some(c),
                    ..base_plan
                },
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for posture in DeploymentAuthorityPosture::ALL {
        if declaration.authority_posture() != posture {
            cases.push(publisher_case(
                IdentityPlanParamsOverrides {
                    authority_posture: Some(posture),
                    ..base_plan
                },
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for binding_form in PublisherAuthorityBindingFormDescriptor::ALL {
        if !declaration
            .accepted_publisher_binding_forms()
            .contains(&binding_form)
        {
            cases.push(publisher_case(
                base_plan,
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(binding_form),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for principal_form in PrincipalIdFormDescriptor::ALL {
        if !declaration
            .accepted_principal_forms()
            .contains(&principal_form)
        {
            cases.push(publisher_case(
                base_plan,
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    principal_id: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(principal_form),
                        view: None,
                    })),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for handshake_form in HandshakeKeyCommitmentFormDescriptor::ALL {
        if !declaration
            .accepted_handshake_forms()
            .contains(&handshake_form)
        {
            cases.push(publisher_case(
                base_plan,
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    handshake_key_commitment: Some(build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(handshake_form),
                            view: None,
                        },
                    )),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for pq_form in PqKeyCommitmentFormDescriptor::ALL {
        if !declaration.accepted_pq_anchor_forms().contains(&pq_form) {
            cases.push(publisher_case(
                base_plan,
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    pq_key_commitment: Some(build_pq_key_commitment(
                        PqKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(pq_form),
                            view: None,
                        },
                    )),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for did_form in DidDocumentAnchorFormDescriptor::ALL {
        if !declaration.accepted_did_anchor_forms().contains(&did_form) {
            cases.push(publisher_case(
                base_plan,
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    did_document_anchor: Some(build_did_document_anchor(
                        DidDocumentAnchorConstructorParamsOverrides {
                            form_descriptor: Some(did_form),
                            view: None,
                        },
                    )),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for replay_mode in ReplayKeyingModeIdentifier::ALL {
        if !declaration
            .accepted_replay_keying_modes()
            .contains(&replay_mode)
        {
            cases.push(publisher_case(
                base_plan,
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    replay_keying_mode: Some(replay_mode),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for pk_form in EnvelopePublicKeyFormDescriptor::ALL {
        if !declaration
            .accepted_envelope_public_key_forms()
            .contains(&pk_form)
        {
            cases.push(publisher_case(
                base_plan,
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    envelope_public_key: Some(build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(pk_form),
                            view: None,
                        },
                    )),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    for pop_form in PopStatementFormDescriptor::ALL {
        if !declaration
            .accepted_pop_statement_forms()
            .contains(&pop_form)
        {
            cases.push(publisher_case(
                base_plan,
                PublisherAuthorityBindingRequestOverrides {
                    binding_form: Some(accepted_binding),
                    pop_statement: Some(build_pop_statement_product(
                        PopStatementProductConstructorParamsOverrides {
                            form_descriptor: Some(pop_form),
                            view: None,
                        },
                    )),
                    ..PublisherAuthorityBindingRequestOverrides::default()
                },
            ));
        }
    }
    cases
}

pub(super) fn build_publisher_consumer_payload(
    declaration: &IdentityMemberDeclaration,
) -> IdentityConsumerContractPayload {
    let accepted_cases = build_complete_publisher_cases(declaration);
    let bound_admitted_cases = vec![accepted_cases[0].clone()];
    let unaccepted_form_cases = build_publisher_unaccepted_cases(declaration);
    let outside_bound_cases = vec![publisher_case(
        IdentityPlanParamsOverrides::default(),
        PublisherAuthorityBindingRequestOverrides {
            capability_layers: Some(BTreeSet::new()),
            ..PublisherAuthorityBindingRequestOverrides::default()
        },
    )];
    let malformed_encoding_cases = vec![IdentityContractCase {
        plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::VerifyDidAnchor),
            ..IdentityPlanParamsOverrides::default()
        }),
        call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::VerifyDid(
                build_did_anchor_verification_request(DidAnchorVerificationRequestOverrides {
                    expected_on_chain_jcs_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..DidAnchorVerificationRequestOverrides::default()
                }),
            )),
        }),
    }];
    IdentityConsumerContractPayload {
        accepted_cases,
        bound_admitted_cases,
        unaccepted_form_cases,
        outside_bound_cases,
        malformed_encoding_cases,
    }
}

pub(super) fn build_escrow_consumer_payload(
    declaration: &IdentityMemberDeclaration,
) -> IdentityConsumerContractPayload {
    let accepted_cases = build_complete_escrow_cases(declaration);
    let bound_admitted_cases = vec![escrow_case(
        IdentityPlanParamsOverrides::default(),
        ZeroMaintainerEscrowRequestOverrides {
            source_provenance: Some("a".repeat(MAX_SOURCE_PROVENANCE_BYTES)),
            ..ZeroMaintainerEscrowRequestOverrides::default()
        },
    )];
    let mut unaccepted_form_cases = Vec::new();
    for op in IdentityOperationKind::ALL {
        if !declaration.supported_operations().contains(&op) {
            unaccepted_form_cases.push(publisher_case(
                IdentityPlanParamsOverrides {
                    operation: Some(op),
                    authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    ..IdentityPlanParamsOverrides::default()
                },
                PublisherAuthorityBindingRequestOverrides::default(),
            ));
        }
    }
    for chain in SuiteChainFormsIdentifier::ALL {
        if !declaration.accepted_chain_forms().contains(&chain) {
            unaccepted_form_cases.push(escrow_case(
                IdentityPlanParamsOverrides {
                    chain_forms: Some(chain),
                    ..IdentityPlanParamsOverrides::default()
                },
                ZeroMaintainerEscrowRequestOverrides::default(),
            ));
        }
    }
    for posture in DeploymentAuthorityPosture::ALL {
        if declaration.authority_posture() != posture {
            unaccepted_form_cases.push(escrow_case(
                IdentityPlanParamsOverrides {
                    authority_posture: Some(posture),
                    ..IdentityPlanParamsOverrides::default()
                },
                ZeroMaintainerEscrowRequestOverrides::default(),
            ));
        }
    }
    for escrow_form in EscrowIdentityCommitmentFormDescriptor::ALL {
        if !declaration.accepted_escrow_forms().contains(&escrow_form) {
            unaccepted_form_cases.push(escrow_case(
                IdentityPlanParamsOverrides::default(),
                ZeroMaintainerEscrowRequestOverrides {
                    escrow_form: Some(escrow_form),
                    ..ZeroMaintainerEscrowRequestOverrides::default()
                },
            ));
        }
    }
    for presence in UpstreamAttestationPresence::ALL {
        if !declaration
            .accepted_upstream_attestation_presences()
            .contains(&presence)
        {
            let attestation = match presence {
                UpstreamAttestationPresence::RecordedAbsence => {
                    HashCardUpstreamAttestationView::RecordedAbsence
                }
                UpstreamAttestationPresence::SignedSourceStatement => {
                    HashCardUpstreamAttestationView::SignedSourceStatement(
                        build_signed_upstream_attestation_view(
                            SignedUpstreamAttestationViewOverrides::default(),
                        ),
                    )
                }
            };
            unaccepted_form_cases.push(escrow_case(
                IdentityPlanParamsOverrides::default(),
                ZeroMaintainerEscrowRequestOverrides {
                    upstream_attestation: Some(attestation),
                    ..ZeroMaintainerEscrowRequestOverrides::default()
                },
            ));
        }
    }
    let outside_bound_cases = vec![escrow_case(
        IdentityPlanParamsOverrides::default(),
        ZeroMaintainerEscrowRequestOverrides {
            source_provenance: Some("a".repeat(MAX_SOURCE_PROVENANCE_BYTES + 1)),
            ..ZeroMaintainerEscrowRequestOverrides::default()
        },
    )];
    let malformed_encoding_cases = vec![escrow_case(
        IdentityPlanParamsOverrides::default(),
        ZeroMaintainerEscrowRequestOverrides {
            asset_root: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..ZeroMaintainerEscrowRequestOverrides::default()
        },
    )];
    IdentityConsumerContractPayload {
        accepted_cases,
        bound_admitted_cases,
        unaccepted_form_cases,
        outside_bound_cases,
        malformed_encoding_cases,
    }
}

pub(super) fn expected_publisher_bound_output_forms() -> IdentityOutputSlotForms {
    IdentityOutputSlotForms::PublisherBound {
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
    }
}

pub(super) fn expected_unaccepted_declaration_refusal(
    operation: IdentityOperationKind,
) -> IdentityError {
    IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
        disposition: IdentityRecoverableDisposition::ValueRefusal,
        operation,
        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
        recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
        detail: IdentityRecoverableRefusalDetail::Declaration(
            IdentityDeclarationError::ZeroAssetRoot,
        ),
        unconsumed_single_use_inputs: Vec::new(),
    })
}

pub(super) fn expected_unaccepted_opaque_member_error(
    operation: IdentityOperationKind,
) -> IdentityError {
    IdentityError::from_recoverable_member_source(IdentityRecoverableMemberSourceErrorParams {
        disposition: IdentityRecoverableDisposition::ValueRefusal,
        operation,
        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
        recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
        member_source: Box::new(build_stub_identity_member_error(
            StubIdentityMemberErrorOverrides::default(),
        )),
        unconsumed_single_use_inputs: Vec::new(),
    })
}
