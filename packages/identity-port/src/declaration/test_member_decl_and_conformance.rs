//! Unit tests for [`IdentityMemberDeclaration`] validation and getters, plus slot-form and port-envelope projections.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor,
    IdentityDeclarationSetKind, IdentityFinalityMode, IdentityIdentifier, IdentityOperationKind,
    IdentityOutputProperty, IdentitySlotIdentifier, PublisherAuthorityBindingFormDescriptor,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_plan_and_port::{
    IdentityInputSlotForms, IdentityMemberDeclaration, IdentityOutputSlotForms, IdentityPortInput,
    IdentityPortOutput,
};
use super::mock::{
    DidAnchorRecordConstructorParamsOverrides, EscrowIdentityCommitmentConstructorParamsOverrides,
    PublisherAuthorityBindingConstructorParamsOverrides, build_did_anchor_record_product,
    build_escrow_identity_commitment_product, build_publisher_authority_binding_product,
};
use super::mock_plan_and_port::{
    IdentityMemberDeclarationConstructorParamsOverrides, IdentityOutputFormInheritanceOverrides,
    build_identity_member_declaration, build_identity_member_declaration_constructor_params,
    build_identity_output_form_inheritance,
};
use super::mock_requests::{
    DidAnchorConstructionRequestOverrides, DidAnchorVerificationRequestOverrides,
    PublisherAuthorityBindingRequestOverrides, ZeroMaintainerEscrowRequestOverrides,
    build_did_anchor_construction_request, build_did_anchor_verification_request,
    build_publisher_authority_binding_request, build_zero_maintainer_escrow_request,
};

/// Covers: PC-01, PC-02, BRANCH-MEMBER-DECL-FINALITY-REFUSAL
/// Contract: IdentityMemberDeclaration::try_new refuses non-empty consumed_single_use_forms and refusal_can_follow_own_effect = true on non-irreversible members.
/// Arrange: two IdentityMemberDeclarationConstructorParams carrying non-empty consumed_single_use_forms and refusal_can_follow_own_effect = true respectively.
/// Act: invoke IdentityMemberDeclaration::try_new on both inputs.
/// Assert: returns SingleUseInputUnsupportedOnNonIrreversibleIdentityMember and PostEffectRefusalImpossibleOnNonIrreversibleMember.
#[test]
fn member_declaration_try_new_refuses_single_use_and_post_effect_refusal() {
    // Arrange
    let with_single_use = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            consumed_single_use_forms: Some(BTreeSet::from([SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                },
            }])),
            ..Default::default()
        },
    );
    let with_post_effect = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            refusal_can_follow_own_effect: Some(true),
            ..Default::default()
        },
    );

    // Act
    let r_single_use = IdentityMemberDeclaration::try_new(with_single_use);
    let r_post_effect = IdentityMemberDeclaration::try_new(with_post_effect);

    // Assert
    assert_eq!(
        r_single_use,
        Err(IdentityDeclarationError::SingleUseInputUnsupportedOnNonIrreversibleIdentityMember)
    );
    assert_eq!(
        r_post_effect,
        Err(IdentityDeclarationError::PostEffectRefusalImpossibleOnNonIrreversibleMember)
    );
} // member_declaration_try_new_refuses_single_use_and_post_effect_refusal

/// Covers: IW-01, IW-03, PC-01, PC-02, BRANCH-MEMBER-DECL-EMPTY-SET-OR-CHAIN-PRINCIPAL-REFUSAL
/// Contract: IdentityMemberDeclaration::try_new refuses empty common declaration sets with typed IdentityDeclarationSetKind and refuses missing principal forms for accepted chain forms.
/// Arrange: five invalid IdentityMemberDeclarationConstructorParams covering empty supported_operations, accepted_chain_forms, accepted_principal_forms, required_slot_relations, and ChainPq without ProtocolBytes64.
/// Act: invoke IdentityMemberDeclaration::try_new on each input.
/// Assert: each returns its exact EmptyDeclarationSet or MissingPrincipalFormForChain error.
#[test]
fn member_declaration_try_new_refuses_empty_sets_and_missing_principal_form() {
    // Arrange
    let empty_ops = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_chains = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_principals = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_principal_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_relations = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            required_slot_relations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let missing_pq_principal = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            ..Default::default()
        },
    );

    // Act
    let r_empty_ops = IdentityMemberDeclaration::try_new(empty_ops);
    let r_empty_chains = IdentityMemberDeclaration::try_new(empty_chains);
    let r_empty_principals = IdentityMemberDeclaration::try_new(empty_principals);
    let r_empty_relations = IdentityMemberDeclaration::try_new(empty_relations);
    let r_missing_pq = IdentityMemberDeclaration::try_new(missing_pq_principal);

    // Assert
    assert_eq!(
        r_empty_ops,
        Err(IdentityDeclarationError::EmptyDeclarationSet {
            set_kind: IdentityDeclarationSetKind::SupportedOperations,
        })
    );
    assert_eq!(
        r_empty_chains,
        Err(IdentityDeclarationError::EmptyDeclarationSet {
            set_kind: IdentityDeclarationSetKind::AcceptedChainForms,
        })
    );
    assert_eq!(
        r_empty_principals,
        Err(IdentityDeclarationError::EmptyDeclarationSet {
            set_kind: IdentityDeclarationSetKind::AcceptedPrincipalForms,
        })
    );
    assert_eq!(
        r_empty_relations,
        Err(IdentityDeclarationError::EmptyDeclarationSet {
            set_kind: IdentityDeclarationSetKind::RequiredSlotRelations,
        })
    );
    assert_eq!(
        r_missing_pq,
        Err(IdentityDeclarationError::MissingPrincipalFormForChain {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            required_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
} // member_declaration_try_new_refuses_empty_sets_and_missing_principal_form

/// Covers: IW-01, IW-03, PC-01, PC-02, S42, BRANCH-MEMBER-DECL-POSTURE-CONSTRAINTS-REFUSAL
/// Contract: IdentityMemberDeclaration::try_new enforces strict ExplicitPublisher vs FirstFinderEscrow posture isolation without branching on IdentityIdentifier.
/// Arrange: invalid declarations across both postures covering incompatible operations, cross-posture non-empty sets, empty posture sets, unaccepted binding-form chain, AnySchemeSigner handshake, and Q17g pairwise envelope/PoP forms.
/// Act: invoke IdentityMemberDeclaration::try_new on each invalid declaration.
/// Assert: each returns its exact expected IdentityDeclarationError posture-constraint refusal.
#[test]
fn member_declaration_try_new_enforces_posture_isolation_and_form_bounds() {
    // Arrange
    let pub_with_escrow_op = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                IdentityOperationKind::BindPublisherAuthority,
                IdentityOperationKind::CommitZeroMaintainerEscrow,
            ])),
            ..Default::default()
        },
    );
    let pub_with_escrow_forms = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_escrow_forms: Some(BTreeSet::from([
                EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            ])),
            ..Default::default()
        },
    );
    let pub_empty_binding = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_publisher_binding_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let pub_unaccepted_chain = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::Evm])),
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            accepted_publisher_binding_forms: Some(BTreeSet::from([
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ])),
            ..Default::default()
        },
    );
    let pub_any_scheme = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_handshake_forms: Some(BTreeSet::from([
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            ])),
            ..Default::default()
        },
    );
    let pub_pairwise_env = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_envelope_public_key_forms: Some(BTreeSet::from([
                EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            ])),
            ..Default::default()
        },
    );
    let escrow_with_pub_op = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            supported_operations: Some(BTreeSet::from([IdentityOperationKind::ConstructDidAnchor])),
            ..Default::default()
        },
    );
    let escrow_with_pub_fields = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            accepted_did_anchor_forms: Some(BTreeSet::from([
                DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            ])),
            ..Default::default()
        },
    );
    let escrow_empty_forms = build_identity_member_declaration_constructor_params(
        IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            accepted_escrow_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );

    // Act
    let r_pub_escrow_op = IdentityMemberDeclaration::try_new(pub_with_escrow_op);
    let r_pub_escrow_forms = IdentityMemberDeclaration::try_new(pub_with_escrow_forms);
    let r_pub_empty_binding = IdentityMemberDeclaration::try_new(pub_empty_binding);
    let r_pub_unaccepted = IdentityMemberDeclaration::try_new(pub_unaccepted_chain);
    let r_pub_any_scheme = IdentityMemberDeclaration::try_new(pub_any_scheme);
    let r_pub_pairwise = IdentityMemberDeclaration::try_new(pub_pairwise_env);
    let r_escrow_pub_op = IdentityMemberDeclaration::try_new(escrow_with_pub_op);
    let r_escrow_pub_fields = IdentityMemberDeclaration::try_new(escrow_with_pub_fields);
    let r_escrow_empty = IdentityMemberDeclaration::try_new(escrow_empty_forms);

    // Assert
    assert_eq!(
        r_pub_escrow_op,
        Err(IdentityDeclarationError::UnsupportedOperationForPosture {
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
        })
    );
    assert_eq!(
        r_pub_escrow_forms,
        Err(IdentityDeclarationError::NonEmptyEscrowFieldsOnExplicitPublisherPosture)
    );
    assert_eq!(
        r_pub_empty_binding,
        Err(IdentityDeclarationError::EmptyDeclarationSet {
            set_kind: IdentityDeclarationSetKind::AcceptedPublisherBindingForms,
        })
    );
    assert_eq!(
        r_pub_unaccepted,
        Err(
            IdentityDeclarationError::PublisherBindingFormChainNotAccepted {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            }
        )
    );
    assert_eq!(
        r_pub_any_scheme,
        Err(
            IdentityDeclarationError::DisallowedHandshakeFormInDeclaration {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            }
        )
    );
    assert_eq!(
        r_pub_pairwise,
        Err(
            IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            }
        )
    );
    assert_eq!(
        r_escrow_pub_op,
        Err(IdentityDeclarationError::UnsupportedOperationForPosture {
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            operation: IdentityOperationKind::ConstructDidAnchor,
        })
    );
    assert_eq!(
        r_escrow_pub_fields,
        Err(IdentityDeclarationError::NonEmptyPublisherFieldsOnEscrowPosture)
    );
    assert_eq!(
        r_escrow_empty,
        Err(IdentityDeclarationError::EmptyDeclarationSet {
            set_kind: IdentityDeclarationSetKind::AcceptedEscrowForms,
        })
    );
} // member_declaration_try_new_enforces_posture_isolation_and_form_bounds

/// Covers: IW-01, IW-03, PC-01, PC-02, S42, BRANCH-MEMBER-DECL-VALID
/// Contract: IdentityMemberDeclaration::try_new constructs validated ExplicitPublisher and FirstFinderEscrow declarations and exposes all read-only getters accurately.
/// Arrange: valid ExplicitPublisher and FirstFinderEscrow declarations via build_identity_member_declaration.
/// Act: inspect every read-only getter on both validated declarations.
/// Assert: all getters match their declared sets, finality mode is NonIrreversible, consumed_single_use_forms is empty, and refusal_can_follow_own_effect is false.
#[test]
fn member_declaration_try_new_valid_exposes_all_getters() {
    // Arrange
    let pub_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        });

    // Act
    let pub_id = pub_decl.identifier();
    let pub_posture = pub_decl.authority_posture();
    let escrow_id = escrow_decl.identifier();
    let escrow_posture = escrow_decl.authority_posture();

    // Assert
    assert_eq!(pub_id, IdentityIdentifier::PublisherAuthority);
    assert_eq!(pub_posture, DeploymentAuthorityPosture::ExplicitPublisher);
    assert_eq!(pub_decl.supported_operations().len(), 3);
    assert_eq!(pub_decl.accepted_chain_forms().len(), 2);
    assert_eq!(pub_decl.accepted_principal_forms().len(), 2);
    assert_eq!(pub_decl.accepted_publisher_binding_forms().len(), 4);
    assert_eq!(pub_decl.accepted_handshake_forms().len(), 2);
    assert_eq!(pub_decl.accepted_pq_anchor_forms().len(), 2);
    assert_eq!(pub_decl.accepted_did_anchor_forms().len(), 3);
    assert_eq!(pub_decl.accepted_envelope_public_key_forms().len(), 5);
    assert_eq!(pub_decl.accepted_pop_statement_forms().len(), 5);
    assert!(pub_decl.accepted_escrow_forms().is_empty());
    assert!(
        pub_decl
            .accepted_upstream_attestation_presences()
            .is_empty()
    );
    assert_eq!(pub_decl.accepted_replay_keying_modes().len(), 3);
    assert!(!pub_decl.required_slot_relations().is_empty());
    assert!(pub_decl.consumed_single_use_forms().is_empty());
    assert_eq!(
        pub_decl.finality_mode(),
        IdentityFinalityMode::NonIrreversible
    );
    assert!(pub_decl.can_raise_post_admission_refusal());
    assert!(!pub_decl.refusal_can_follow_own_effect());

    assert_eq!(escrow_id, IdentityIdentifier::Escrow);
    assert_eq!(
        escrow_posture,
        DeploymentAuthorityPosture::FirstFinderEscrow
    );
    assert_eq!(escrow_decl.accepted_escrow_forms().len(), 3);
    assert_eq!(
        escrow_decl.accepted_upstream_attestation_presences().len(),
        2
    );
    assert!(escrow_decl.accepted_publisher_binding_forms().is_empty());
} // member_declaration_try_new_valid_exposes_all_getters

/// Covers: IW-01, IW-03, PC-01, PC-02, BRANCH-SLOT-AND-PORT-PROJECTIONS
/// Contract: IdentityInputSlotForms, IdentityOutputSlotForms, IdentityPortInput, and IdentityPortOutput project exact operation kinds, inherited properties, and pre-decode input slot forms across all four operations.
/// Arrange: all four variants of IdentityPortInput, IdentityPortOutput, and IdentityOutputSlotForms.
/// Act: evaluate operation(), input_slot_forms(), and inherited_properties() on every variant.
/// Assert: every projection matches its exact operation and pre-decode descriptor fields without decoding payload bytes.
#[test]
fn slot_and_port_envelopes_project_operations_and_slot_forms() {
    // Arrange
    let in_bind = IdentityPortInput::BindPublisher(build_publisher_authority_binding_request(
        PublisherAuthorityBindingRequestOverrides::default(),
    ));
    let in_escrow = IdentityPortInput::CommitEscrow(build_zero_maintainer_escrow_request(
        ZeroMaintainerEscrowRequestOverrides::default(),
    ));
    let in_construct = IdentityPortInput::ConstructDid(build_did_anchor_construction_request(
        DidAnchorConstructionRequestOverrides::default(),
    ));
    let in_verify = IdentityPortInput::VerifyDid(build_did_anchor_verification_request(
        DidAnchorVerificationRequestOverrides::default(),
    ));
    let out_bind = IdentityPortOutput::PublisherBound(build_publisher_authority_binding_product(
        PublisherAuthorityBindingConstructorParamsOverrides::default(),
    ));
    let out_escrow = IdentityPortOutput::EscrowCommitted(build_escrow_identity_commitment_product(
        EscrowIdentityCommitmentConstructorParamsOverrides::default(),
    ));
    let out_construct = IdentityPortOutput::DidConstructed(build_did_anchor_record_product(
        DidAnchorRecordConstructorParamsOverrides::default(),
    ));
    let out_verify = IdentityPortOutput::DidVerified(build_did_anchor_record_product(
        DidAnchorRecordConstructorParamsOverrides::default(),
    ));
    let inh = build_identity_output_form_inheritance(IdentityOutputFormInheritanceOverrides {
        output_property: Some(IdentityOutputProperty::DidProfile),
        inherited_from_slot: Some(IdentitySlotIdentifier::DidDocument),
    });
    let out_slots = [
        (
            IdentityOutputSlotForms::PublisherBound {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                inherited_properties: BTreeSet::from([inh]),
            },
            IdentityOperationKind::BindPublisherAuthority,
        ),
        (
            IdentityOutputSlotForms::EscrowCommitted {
                escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
                inherited_properties: BTreeSet::from([inh]),
            },
            IdentityOperationKind::CommitZeroMaintainerEscrow,
        ),
        (
            IdentityOutputSlotForms::DidConstructed {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                inherited_properties: BTreeSet::from([inh]),
            },
            IdentityOperationKind::ConstructDidAnchor,
        ),
        (
            IdentityOutputSlotForms::DidVerified {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                inherited_properties: BTreeSet::from([inh]),
            },
            IdentityOperationKind::VerifyDidAnchor,
        ),
    ];

    // Act
    let slots_bind = in_bind.input_slot_forms();
    let slots_escrow = in_escrow.input_slot_forms();
    let slots_construct = in_construct.input_slot_forms();
    let slots_verify = in_verify.input_slot_forms();

    // Assert
    assert_eq!(
        in_bind.operation(),
        IdentityOperationKind::BindPublisherAuthority
    );
    assert_eq!(
        slots_bind.operation(),
        IdentityOperationKind::BindPublisherAuthority
    );
    assert_eq!(
        slots_bind,
        IdentityInputSlotForms::PublisherBinding {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        }
    );
    assert_eq!(
        in_escrow.operation(),
        IdentityOperationKind::CommitZeroMaintainerEscrow
    );
    assert_eq!(
        slots_escrow.operation(),
        IdentityOperationKind::CommitZeroMaintainerEscrow
    );
    assert_eq!(
        slots_escrow,
        IdentityInputSlotForms::EscrowCommitment {
            escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            escrow_parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
        }
    );
    assert_eq!(
        in_construct.operation(),
        IdentityOperationKind::ConstructDidAnchor
    );
    assert_eq!(
        slots_construct.operation(),
        IdentityOperationKind::ConstructDidAnchor
    );
    assert_eq!(
        slots_construct,
        IdentityInputSlotForms::DidConstruction {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        }
    );
    assert_eq!(
        in_verify.operation(),
        IdentityOperationKind::VerifyDidAnchor
    );
    assert_eq!(
        slots_verify.operation(),
        IdentityOperationKind::VerifyDidAnchor
    );
    assert_eq!(
        slots_verify,
        IdentityInputSlotForms::DidVerification {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    );
    assert_eq!(
        out_bind.operation(),
        IdentityOperationKind::BindPublisherAuthority
    );
    assert_eq!(
        out_escrow.operation(),
        IdentityOperationKind::CommitZeroMaintainerEscrow
    );
    assert_eq!(
        out_construct.operation(),
        IdentityOperationKind::ConstructDidAnchor
    );
    assert_eq!(
        out_verify.operation(),
        IdentityOperationKind::VerifyDidAnchor
    );
    for (slot_form, expected_op) in &out_slots {
        assert_eq!(slot_form.operation(), *expected_op);
        assert!(slot_form.inherited_properties().contains(&inh));
    }
} // slot_and_port_envelopes_project_operations_and_slot_forms
