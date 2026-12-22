//! Unit tests for `IdentityOperationKind::BindPublisherAuthority` / `IdentityInputSlotForms::PublisherBinding` acceptance and refusal branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    IdentityInputSlotForms, IdentityMemberDeclarationConstructorParamsOverrides,
    IdentityOutputFormInheritance, IdentityOutputProperty, IdentityOutputSlotForms,
    IdentityPlanParamsOverrides, IdentityPortInput, IdentitySlotIdentifier, IdentitySlotRelation,
    PublisherAuthorityBindingFormDescriptor, PublisherAuthorityBindingRequestOverrides,
    build_identity_member_declaration, build_identity_plan_params,
    build_publisher_authority_binding_request,
};

use super::{
    IdentityAcceptanceDepsOverrides, IdentityAcceptanceParamsOverrides,
    IdentityAcceptancePayloadOverrides, IdentityCompositionRefusal, admit_identity_composition,
    build_identity_acceptance_deps, build_identity_acceptance_params,
    build_identity_acceptance_payload,
};

/// Covers: IC-05, IW-01, BRANCH-PUBLISHER-BINDING-RELATIONS-OR-LAYER-POLICY-REFUSAL
/// Contract: PublisherBinding refuses declarations omitting ChainFormsMatchesPrincipalWidth, EnvelopeKeyMatchesPopAlgebra, or DidProfileForbidsPrivateKeyAndMixedMethods, and refuses disagreement between require_distinct_layer_keys and DistinctCapabilityLayersBound.
/// Arrange: publisher declarations each omitting one mandatory relation or toggling DistinctCapabilityLayersBound against require_distinct_layer_keys.
/// Act: invoke admit_identity_composition for each missing relation and both layer-policy disagreement directions.
/// Assert: each invocation returns the exact MissingRequiredSlotRelation or DistinctLayerKeysRequiredByDeclaration error.
#[test]
fn publisher_binding_refuses_missing_relations_and_layer_policy_disagreements() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let payload = build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides::default());
    let all_relations = BTreeSet::from([
        IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
        IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
        IdentitySlotRelation::DistinctCapabilityLayersBound,
        IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
    ]);
    let missing_chain =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            required_slot_relations: Some({
                let mut set = all_relations.clone();
                set.remove(&IdentitySlotRelation::ChainFormsMatchesPrincipalWidth);
                set
            }),
            ..Default::default()
        });
    let missing_env_pop =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            required_slot_relations: Some({
                let mut set = all_relations.clone();
                set.remove(&IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra);
                set
            }),
            ..Default::default()
        });
    let missing_did_profile =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            required_slot_relations: Some({
                let mut set = all_relations.clone();
                set.remove(&IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods);
                set
            }),
            ..Default::default()
        });
    let missing_distinct =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            required_slot_relations: Some({
                let mut set = all_relations;
                set.remove(&IdentitySlotRelation::DistinctCapabilityLayersBound);
                set
            }),
            ..Default::default()
        });
    let full_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let err_chain = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &missing_chain,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        payload,
    );
    let err_env_pop = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &missing_env_pop,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        payload,
    );
    let err_did = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &missing_did_profile,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        payload,
    );
    let err_distinct_missing = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &missing_distinct,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        payload,
    );
    let err_distinct_required = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                    require_distinct_layer_keys: Some(false),
                    ..Default::default()
                })),
            },
        ),
        payload,
    );

    // Assert
    assert_eq!(
        err_chain,
        Err(IdentityCompositionRefusal::MissingRequiredSlotRelation {
            relation: IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
        })
    );
    assert_eq!(
        err_env_pop,
        Err(IdentityCompositionRefusal::MissingRequiredSlotRelation {
            relation: IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
        })
    );
    assert_eq!(
        err_did,
        Err(IdentityCompositionRefusal::MissingRequiredSlotRelation {
            relation: IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
        })
    );
    assert_eq!(
        err_distinct_missing,
        Err(IdentityCompositionRefusal::MissingRequiredSlotRelation {
            relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
        })
    );
    assert_eq!(
        err_distinct_required,
        Err(IdentityCompositionRefusal::DistinctLayerKeysRequiredByDeclaration)
    );
} // publisher_binding_refuses_missing_relations_and_layer_policy_disagreements

/// Covers: IC-05, PC-01, S42, BRANCH-PUBLISHER-BINDING-FORM-OR-PRINCIPAL-REFUSAL
/// Contract: PublisherBinding refuses unaccepted binding forms, binding-form chain mismatches, unaccepted principal forms, and principal-width chain mismatches.
/// Arrange: restricted and full publisher declarations paired with unaccepted or mismatched binding_form and principal_form descriptors.
/// Act: invoke admit_identity_composition on all four refusal sub-branches.
/// Assert: each call returns the exact UnacceptedPublisherBindingForm, BindingFormChainMismatch, UnacceptedPrincipalForm, or PrincipalFormChainMismatch error.
#[test]
fn publisher_binding_refuses_binding_form_and_principal_width_mismatches() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let full_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let restricted_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            accepted_principal_forms: Some(BTreeSet::from([
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ])),
            accepted_publisher_binding_forms: Some(BTreeSet::from([
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ])),
            ..Default::default()
        });

    // Act
    let err_unaccepted_binding = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqIdentityBinding,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_binding_chain = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(&full_decl, IdentityAcceptanceParamsOverrides::default()),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_unaccepted_principal = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_principal_chain = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(&full_decl, IdentityAcceptanceParamsOverrides::default()),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );

    // Assert
    assert_eq!(
        err_unaccepted_binding,
        Err(IdentityCompositionRefusal::UnacceptedPublisherBindingForm {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqIdentityBinding,
        })
    );
    assert_eq!(
        err_binding_chain,
        Err(IdentityCompositionRefusal::BindingFormChainMismatch {
            expected_chain: SuiteChainFormsIdentifier::ChainPq,
            binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
        })
    );
    assert_eq!(
        err_unaccepted_principal,
        Err(IdentityCompositionRefusal::UnacceptedPrincipalForm {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        err_principal_chain,
        Err(IdentityCompositionRefusal::PrincipalFormChainMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
} // publisher_binding_refuses_binding_form_and_principal_width_mismatches

/// Covers: IC-05, IW-01, IW-03, PC-01, S42, BRANCH-PUBLISHER-BINDING-ADMITTED
/// Contract: PublisherBinding admits valid Base EVM launch-stage and Chain_PQ post-quantum requests (including receipt-time IdentityPortInput::input_slot_forms() and agreed require_distinct_layer_keys = false), emitting PublisherBound with the 6 deterministic inheritance pairs.
/// Arrange: full publisher declaration for EVM launch-stage and receipt-projected Chain_PQ requests, plus a relaxed-layer declaration paired with require_distinct_layer_keys = false.
/// Act: invoke admit_identity_composition for all three admitted configurations.
/// Assert: all three return Ok(PublisherBound) preserving binding_form and exact 6-entry inherited_properties.
#[test]
fn publisher_binding_admits_evm_launch_stage_chain_pq_receipt_and_agreed_relaxed_layers() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let full_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let relaxed_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            required_slot_relations: Some(BTreeSet::from([
                IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
                IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
                IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
            ])),
            ..Default::default()
        });
    let receipt_input =
        IdentityPortInput::BindPublisher(build_publisher_authority_binding_request(
            PublisherAuthorityBindingRequestOverrides::default(),
        ));
    let expected_inheritance = BTreeSet::from([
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
    ]);

    // Act
    let evm_launch_out = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    allow_launch_stage_ed25519_handshake: Some(true),
                    ..Default::default()
                })),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                envelope_public_key_form:
                    EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                pop_statement_form: PopStatementFormDescriptor::AlternativeDDualPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::RotationCounter,
            }),
        }),
    );
    let receipt_out = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(&full_decl, IdentityAcceptanceParamsOverrides::default()),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(receipt_input.input_slot_forms()),
        }),
    );
    let relaxed_out = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &relaxed_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                    require_distinct_layer_keys: Some(false),
                    ..Default::default()
                })),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides::default()),
    );

    // Assert
    assert_eq!(
        evm_launch_out,
        Ok(IdentityOutputSlotForms::PublisherBound {
            binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
            inherited_properties: expected_inheritance.clone(),
        })
    );
    assert_eq!(
        receipt_out,
        Ok(IdentityOutputSlotForms::PublisherBound {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            inherited_properties: expected_inheritance.clone(),
        })
    );
    assert_eq!(
        relaxed_out,
        Ok(IdentityOutputSlotForms::PublisherBound {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            inherited_properties: expected_inheritance,
        })
    );
} // publisher_binding_admits_evm_launch_stage_chain_pq_receipt_and_agreed_relaxed_layers
