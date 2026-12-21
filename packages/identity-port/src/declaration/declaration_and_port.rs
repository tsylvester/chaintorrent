//! Validated [`IdentityMemberDeclaration`] constructor and read-only getters plus slot-form and port-envelope projections for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use super::interface::{
    EscrowIdentityCommitmentFormDescriptor, IdentityDeclarationSetKind, IdentityFinalityMode,
    IdentityIdentifier, IdentityOperationKind, IdentitySlotRelation,
    PublisherAuthorityBindingFormDescriptor,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_plan_and_port::{
    IdentityInputSlotForms, IdentityMemberDeclaration, IdentityMemberDeclarationConstructorParams,
    IdentityMemberDeclarationReturn, IdentityOutputFormInheritance, IdentityOutputSlotForms,
    IdentityPortInput, IdentityPortOutput,
};

impl IdentityMemberDeclaration {
    /// Validates and constructs a concrete-independent [`IdentityMemberDeclaration`] without branching on `params.identifier`.
    pub fn try_new(
        params: IdentityMemberDeclarationConstructorParams,
    ) -> IdentityMemberDeclarationReturn {
        if !params.consumed_single_use_forms.is_empty() {
            return Err(
                IdentityDeclarationError::SingleUseInputUnsupportedOnNonIrreversibleIdentityMember,
            );
        }
        if params.refusal_can_follow_own_effect {
            return Err(
                IdentityDeclarationError::PostEffectRefusalImpossibleOnNonIrreversibleMember,
            );
        }
        if params.supported_operations.is_empty() {
            return Err(IdentityDeclarationError::EmptyDeclarationSet {
                set_kind: IdentityDeclarationSetKind::SupportedOperations,
            });
        }
        if params.accepted_chain_forms.is_empty() {
            return Err(IdentityDeclarationError::EmptyDeclarationSet {
                set_kind: IdentityDeclarationSetKind::AcceptedChainForms,
            });
        }
        if params.accepted_principal_forms.is_empty() {
            return Err(IdentityDeclarationError::EmptyDeclarationSet {
                set_kind: IdentityDeclarationSetKind::AcceptedPrincipalForms,
            });
        }
        if params.required_slot_relations.is_empty() {
            return Err(IdentityDeclarationError::EmptyDeclarationSet {
                set_kind: IdentityDeclarationSetKind::RequiredSlotRelations,
            });
        }
        for &chain_forms in &params.accepted_chain_forms {
            let required_principal_form = chain_forms.principal_form();
            if !params
                .accepted_principal_forms
                .contains(&required_principal_form)
            {
                return Err(IdentityDeclarationError::MissingPrincipalFormForChain {
                    chain_forms,
                    required_principal_form,
                });
            }
        }

        match params.authority_posture {
            DeploymentAuthorityPosture::ExplicitPublisher => {
                if params
                    .supported_operations
                    .contains(&IdentityOperationKind::CommitZeroMaintainerEscrow)
                {
                    return Err(IdentityDeclarationError::UnsupportedOperationForPosture {
                        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                        operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
                    });
                }
                if !params.accepted_escrow_forms.is_empty()
                    || !params.accepted_upstream_attestation_presences.is_empty()
                {
                    return Err(
                        IdentityDeclarationError::NonEmptyEscrowFieldsOnExplicitPublisherPosture,
                    );
                }
                if params.accepted_publisher_binding_forms.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedPublisherBindingForms,
                    });
                }
                if params.accepted_handshake_forms.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedHandshakeForms,
                    });
                }
                if params.accepted_pq_anchor_forms.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedPqAnchorForms,
                    });
                }
                if params.accepted_did_anchor_forms.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedDidAnchorForms,
                    });
                }
                if params.accepted_envelope_public_key_forms.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedEnvelopePublicKeyForms,
                    });
                }
                if params.accepted_pop_statement_forms.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedPopStatementForms,
                    });
                }
                if params.accepted_replay_keying_modes.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedReplayKeyingModes,
                    });
                }
                for &binding_form in &params.accepted_publisher_binding_forms {
                    let chain_forms = binding_form.chain_forms();
                    if !params.accepted_chain_forms.contains(&chain_forms) {
                        return Err(
                            IdentityDeclarationError::PublisherBindingFormChainNotAccepted {
                                binding_form,
                                chain_forms,
                            },
                        );
                    }
                }
                for &handshake_form in &params.accepted_handshake_forms {
                    match handshake_form {
                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => {
                            return Err(
                                IdentityDeclarationError::DisallowedHandshakeFormInDeclaration {
                                    handshake_form,
                                },
                            );
                        }
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
                        | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake => {}
                    }
                }
                for &pk_form in &params.accepted_envelope_public_key_forms {
                    let actual_algebra = pk_form.envelope_algebra();
                    if !actual_algebra.is_recipient_delivery_algebra() {
                        return Err(
                            IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                                actual_algebra,
                            },
                        );
                    }
                }
                for &pop_form in &params.accepted_pop_statement_forms {
                    let actual_algebra = pop_form.envelope_algebra();
                    if !actual_algebra.is_recipient_delivery_algebra() {
                        return Err(
                            IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                                actual_algebra,
                            },
                        );
                    }
                }
            }
            DeploymentAuthorityPosture::FirstFinderEscrow => {
                for &operation in &params.supported_operations {
                    match operation {
                        IdentityOperationKind::CommitZeroMaintainerEscrow => {}
                        IdentityOperationKind::BindPublisherAuthority
                        | IdentityOperationKind::ConstructDidAnchor
                        | IdentityOperationKind::VerifyDidAnchor => {
                            return Err(IdentityDeclarationError::UnsupportedOperationForPosture {
                                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                                operation,
                            });
                        }
                    }
                }
                if !params.accepted_publisher_binding_forms.is_empty()
                    || !params.accepted_handshake_forms.is_empty()
                    || !params.accepted_pq_anchor_forms.is_empty()
                    || !params.accepted_did_anchor_forms.is_empty()
                    || !params.accepted_envelope_public_key_forms.is_empty()
                    || !params.accepted_pop_statement_forms.is_empty()
                    || !params.accepted_replay_keying_modes.is_empty()
                {
                    return Err(IdentityDeclarationError::NonEmptyPublisherFieldsOnEscrowPosture);
                }
                if params.accepted_escrow_forms.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedEscrowForms,
                    });
                }
                if params.accepted_upstream_attestation_presences.is_empty() {
                    return Err(IdentityDeclarationError::EmptyDeclarationSet {
                        set_kind: IdentityDeclarationSetKind::AcceptedUpstreamAttestationPresences,
                    });
                }
            }
        }

        Ok(Self {
            identifier: params.identifier,
            authority_posture: params.authority_posture,
            supported_operations: params.supported_operations,
            accepted_chain_forms: params.accepted_chain_forms,
            accepted_principal_forms: params.accepted_principal_forms,
            accepted_publisher_binding_forms: params.accepted_publisher_binding_forms,
            accepted_handshake_forms: params.accepted_handshake_forms,
            accepted_pq_anchor_forms: params.accepted_pq_anchor_forms,
            accepted_did_anchor_forms: params.accepted_did_anchor_forms,
            accepted_envelope_public_key_forms: params.accepted_envelope_public_key_forms,
            accepted_pop_statement_forms: params.accepted_pop_statement_forms,
            accepted_escrow_forms: params.accepted_escrow_forms,
            accepted_upstream_attestation_presences: params.accepted_upstream_attestation_presences,
            accepted_replay_keying_modes: params.accepted_replay_keying_modes,
            required_slot_relations: params.required_slot_relations,
            consumed_single_use_forms: params.consumed_single_use_forms,
            finality_mode: params.finality_mode,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Concrete family member identifier.
    #[must_use]
    pub const fn identifier(&self) -> IdentityIdentifier {
        self.identifier
    }

    /// Authority posture enforced by this member.
    #[must_use]
    pub const fn authority_posture(&self) -> DeploymentAuthorityPosture {
        self.authority_posture
    }

    /// Supported operations set.
    #[must_use]
    pub fn supported_operations(&self) -> &BTreeSet<IdentityOperationKind> {
        &self.supported_operations
    }

    /// Accepted chain-forms profiles set.
    #[must_use]
    pub fn accepted_chain_forms(&self) -> &BTreeSet<SuiteChainFormsIdentifier> {
        &self.accepted_chain_forms
    }

    /// Accepted principal form descriptors set.
    #[must_use]
    pub fn accepted_principal_forms(&self) -> &BTreeSet<PrincipalIdFormDescriptor> {
        &self.accepted_principal_forms
    }

    /// Accepted publisher authority binding form descriptors set.
    #[must_use]
    pub fn accepted_publisher_binding_forms(
        &self,
    ) -> &BTreeSet<PublisherAuthorityBindingFormDescriptor> {
        &self.accepted_publisher_binding_forms
    }

    /// Accepted handshake key-commitment form descriptors set.
    #[must_use]
    pub fn accepted_handshake_forms(&self) -> &BTreeSet<HandshakeKeyCommitmentFormDescriptor> {
        &self.accepted_handshake_forms
    }

    /// Accepted post-quantum anchor form descriptors set.
    #[must_use]
    pub fn accepted_pq_anchor_forms(&self) -> &BTreeSet<PqKeyCommitmentFormDescriptor> {
        &self.accepted_pq_anchor_forms
    }

    /// Accepted DID document anchor form descriptors set.
    #[must_use]
    pub fn accepted_did_anchor_forms(&self) -> &BTreeSet<DidDocumentAnchorFormDescriptor> {
        &self.accepted_did_anchor_forms
    }

    /// Accepted recipient envelope public-key form descriptors set.
    #[must_use]
    pub fn accepted_envelope_public_key_forms(&self) -> &BTreeSet<EnvelopePublicKeyFormDescriptor> {
        &self.accepted_envelope_public_key_forms
    }

    /// Accepted registration PoP statement form descriptors set.
    #[must_use]
    pub fn accepted_pop_statement_forms(&self) -> &BTreeSet<PopStatementFormDescriptor> {
        &self.accepted_pop_statement_forms
    }

    /// Accepted escrow identity commitment form descriptors set.
    #[must_use]
    pub fn accepted_escrow_forms(&self) -> &BTreeSet<EscrowIdentityCommitmentFormDescriptor> {
        &self.accepted_escrow_forms
    }

    /// Accepted upstream source-attestation presence tags set.
    #[must_use]
    pub fn accepted_upstream_attestation_presences(
        &self,
    ) -> &BTreeSet<UpstreamAttestationPresence> {
        &self.accepted_upstream_attestation_presences
    }

    /// Accepted explicit replay-keying modes set.
    #[must_use]
    pub fn accepted_replay_keying_modes(&self) -> &BTreeSet<ReplayKeyingModeIdentifier> {
        &self.accepted_replay_keying_modes
    }

    /// Required cross-slot relations set.
    #[must_use]
    pub fn required_slot_relations(&self) -> &BTreeSet<IdentitySlotRelation> {
        &self.required_slot_relations
    }

    /// Consumed single-use forms set (always empty on non-irreversible `identity-port`).
    #[must_use]
    pub fn consumed_single_use_forms(&self) -> &BTreeSet<SingleUseFormDescriptor> {
        &self.consumed_single_use_forms
    }

    /// Closed finality mode (`IdentityFinalityMode::NonIrreversible`).
    #[must_use]
    pub const fn finality_mode(&self) -> IdentityFinalityMode {
        self.finality_mode
    }

    /// Whether this member may raise post-admission runtime value refusals.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Always `false` on non-irreversible `identity-port` members.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}

impl IdentityInputSlotForms {
    /// Projects the [`IdentityOperationKind`] owned by this input slot-form bundle.
    #[must_use]
    pub const fn operation(self) -> IdentityOperationKind {
        match self {
            Self::PublisherBinding { .. } => IdentityOperationKind::BindPublisherAuthority,
            Self::EscrowCommitment { .. } => IdentityOperationKind::CommitZeroMaintainerEscrow,
            Self::DidConstruction { .. } => IdentityOperationKind::ConstructDidAnchor,
            Self::DidVerification { .. } => IdentityOperationKind::VerifyDidAnchor,
        }
    }
}

impl IdentityOutputSlotForms {
    /// Projects the [`IdentityOperationKind`] owned by this output slot-form bundle.
    #[must_use]
    pub const fn operation(&self) -> IdentityOperationKind {
        match self {
            Self::PublisherBound { .. } => IdentityOperationKind::BindPublisherAuthority,
            Self::EscrowCommitted { .. } => IdentityOperationKind::CommitZeroMaintainerEscrow,
            Self::DidConstructed { .. } => IdentityOperationKind::ConstructDidAnchor,
            Self::DidVerified { .. } => IdentityOperationKind::VerifyDidAnchor,
        }
    }

    /// Borrows the inherited output-property provenance set carried by this output slot-form bundle.
    #[must_use]
    pub fn inherited_properties(&self) -> &BTreeSet<IdentityOutputFormInheritance> {
        match self {
            Self::PublisherBound {
                inherited_properties,
                ..
            }
            | Self::EscrowCommitted {
                inherited_properties,
                ..
            }
            | Self::DidConstructed {
                inherited_properties,
                ..
            }
            | Self::DidVerified {
                inherited_properties,
                ..
            } => inherited_properties,
        }
    }
}

impl IdentityPortInput {
    /// Projects the [`IdentityOperationKind`] requested by this port input envelope.
    #[must_use]
    pub const fn operation(&self) -> IdentityOperationKind {
        match self {
            Self::BindPublisher(_) => IdentityOperationKind::BindPublisherAuthority,
            Self::CommitEscrow(_) => IdentityOperationKind::CommitZeroMaintainerEscrow,
            Self::ConstructDid(_) => IdentityOperationKind::ConstructDidAnchor,
            Self::VerifyDid(_) => IdentityOperationKind::VerifyDidAnchor,
        }
    }

    /// Projects the pre-decode [`IdentityInputSlotForms`] bundle without decoding payload bytes.
    #[must_use]
    pub fn input_slot_forms(&self) -> IdentityInputSlotForms {
        match self {
            Self::BindPublisher(req) => IdentityInputSlotForms::PublisherBinding {
                binding_form: req.binding_form,
                principal_form: req.principal_id.form_descriptor(),
                handshake_form: req.handshake_key_commitment.form_descriptor(),
                pq_anchor_form: req.pq_key_commitment.form_descriptor(),
                did_anchor_form: req.did_document_anchor.form_descriptor(),
                envelope_public_key_form: req.envelope_public_key.form_descriptor(),
                pop_statement_form: req.pop_statement.form_descriptor(),
                replay_keying_mode: req.replay_keying_mode,
            },
            Self::CommitEscrow(req) => IdentityInputSlotForms::EscrowCommitment {
                escrow_form: req.escrow_form,
                deployment_id_form: req.deployment_id.form_descriptor(),
                escrow_parameter_set_form: req.escrow_parameter_set.form_descriptor(),
                upstream_attestation_presence: req.upstream_attestation.presence(),
            },
            Self::ConstructDid(req) => IdentityInputSlotForms::DidConstruction {
                did_record_form: req.did_record_form,
                principal_form: req.principal_id.form_descriptor(),
                did_anchor_form: req.did_document_anchor.form_descriptor(),
                pq_anchor_form: req.pq_anchor_commitment.form_descriptor(),
                envelope_public_key_form: req.envelope_public_key.form_descriptor(),
            },
            Self::VerifyDid(req) => IdentityInputSlotForms::DidVerification {
                did_record_form: req.did_record.form_descriptor(),
                expected_principal_form: req.expected_principal_id.form_descriptor(),
            },
        }
    }
}

impl IdentityPortOutput {
    /// Projects the [`IdentityOperationKind`] produced by this port output envelope.
    #[must_use]
    pub const fn operation(&self) -> IdentityOperationKind {
        match self {
            Self::PublisherBound(_) => IdentityOperationKind::BindPublisherAuthority,
            Self::EscrowCommitted(_) => IdentityOperationKind::CommitZeroMaintainerEscrow,
            Self::DidConstructed(_) => IdentityOperationKind::ConstructDidAnchor,
            Self::DidVerified(_) => IdentityOperationKind::VerifyDidAnchor,
        }
    }
}
