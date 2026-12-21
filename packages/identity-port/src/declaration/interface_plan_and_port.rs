//! Static member declaration, plan parameters, input/output slot-form bundles, and port/call request-response shapes for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
    UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor, ParameterSetDigest,
    ParameterSetDigestFormDescriptor, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct, PopStatementFormDescriptor,
    PopStatementProduct,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorFormDescriptor, HandshakeKeyCommitment,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityCapabilityLayer,
    IdentityFinalityMode, IdentityIdentifier, IdentityOperationKind, IdentityOutputProperty,
    IdentitySlotIdentifier, IdentitySlotRelation, PublisherAuthorityBindingFormDescriptor,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::{
    DidAnchorRecordProduct, EscrowIdentityCommitmentProduct, PublisherAuthorityBindingProduct,
};

/// Constructor parameters for [`IdentityMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityMemberDeclarationConstructorParams {
    /// Concrete family member identifier.
    pub identifier: IdentityIdentifier,
    /// Authority posture enforced by this member (`ExplicitPublisher` vs `FirstFinderEscrow`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Non-empty set of operations supported by this member.
    pub supported_operations: BTreeSet<IdentityOperationKind>,
    /// Non-empty set of chain-forms profiles accepted by this member.
    pub accepted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    /// Non-empty set of principal form descriptors covering every accepted chain form.
    pub accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Publisher authority binding form descriptors (non-empty on `ExplicitPublisher`, empty on `FirstFinderEscrow`).
    pub accepted_publisher_binding_forms: BTreeSet<PublisherAuthorityBindingFormDescriptor>,
    /// Handshake key-commitment form descriptors (non-empty on `ExplicitPublisher`, never `AnySchemeSigner`).
    pub accepted_handshake_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    /// Post-quantum anchor form descriptors (non-empty on `ExplicitPublisher`).
    pub accepted_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    /// DID document anchor form descriptors (non-empty on `ExplicitPublisher`).
    pub accepted_did_anchor_forms: BTreeSet<DidDocumentAnchorFormDescriptor>,
    /// Recipient-delivery-only envelope public-key form descriptors (non-empty on `ExplicitPublisher`).
    pub accepted_envelope_public_key_forms: BTreeSet<EnvelopePublicKeyFormDescriptor>,
    /// Recipient-delivery-only PoP statement form descriptors (non-empty on `ExplicitPublisher`).
    pub accepted_pop_statement_forms: BTreeSet<PopStatementFormDescriptor>,
    /// Escrow identity commitment form descriptors (non-empty on `FirstFinderEscrow`, empty on `ExplicitPublisher`).
    pub accepted_escrow_forms: BTreeSet<EscrowIdentityCommitmentFormDescriptor>,
    /// Upstream attestation presences (non-empty on `FirstFinderEscrow`, empty on `ExplicitPublisher`).
    pub accepted_upstream_attestation_presences: BTreeSet<UpstreamAttestationPresence>,
    /// Explicit replay-keying modes (non-empty on `ExplicitPublisher`, empty on `FirstFinderEscrow`).
    pub accepted_replay_keying_modes: BTreeSet<ReplayKeyingModeIdentifier>,
    /// Non-empty set of cross-slot invariants required by this member.
    pub required_slot_relations: BTreeSet<IdentitySlotRelation>,
    /// Strictly empty set of consumed single-use forms (`identity-port` is non-irreversible).
    pub consumed_single_use_forms: BTreeSet<SingleUseFormDescriptor>,
    /// Closed finality mode (`IdentityFinalityMode::NonIrreversible`).
    pub finality_mode: IdentityFinalityMode,
    /// Whether this member may raise post-admission runtime value refusals.
    pub can_raise_post_admission_refusal: bool,
    /// Enforced `false` because non-irreversible members emit zero external side effects.
    pub refusal_can_follow_own_effect: bool,
}

/// Two-arm return type for [`IdentityMemberDeclaration::try_new`].
pub type IdentityMemberDeclarationReturn =
    Result<IdentityMemberDeclaration, IdentityDeclarationError>;

/// Validated concrete-independent static member declaration for `identity-port` members (`IW-01`, `IW-03`, `PC-01`, `PC-02`, `S42`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityMemberDeclaration {
    pub(super) identifier: IdentityIdentifier,
    pub(super) authority_posture: DeploymentAuthorityPosture,
    pub(super) supported_operations: BTreeSet<IdentityOperationKind>,
    pub(super) accepted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    pub(super) accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    pub(super) accepted_publisher_binding_forms: BTreeSet<PublisherAuthorityBindingFormDescriptor>,
    pub(super) accepted_handshake_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    pub(super) accepted_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    pub(super) accepted_did_anchor_forms: BTreeSet<DidDocumentAnchorFormDescriptor>,
    pub(super) accepted_envelope_public_key_forms: BTreeSet<EnvelopePublicKeyFormDescriptor>,
    pub(super) accepted_pop_statement_forms: BTreeSet<PopStatementFormDescriptor>,
    pub(super) accepted_escrow_forms: BTreeSet<EscrowIdentityCommitmentFormDescriptor>,
    pub(super) accepted_upstream_attestation_presences: BTreeSet<UpstreamAttestationPresence>,
    pub(super) accepted_replay_keying_modes: BTreeSet<ReplayKeyingModeIdentifier>,
    pub(super) required_slot_relations: BTreeSet<IdentitySlotRelation>,
    pub(super) consumed_single_use_forms: BTreeSet<SingleUseFormDescriptor>,
    pub(super) finality_mode: IdentityFinalityMode,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}

/// Plan-time parameters governing an `identity-port` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityPlanParams {
    /// Target `identity-port` operation.
    pub operation: IdentityOperationKind,
    /// Target authority posture (`ExplicitPublisher` vs `FirstFinderEscrow`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Target settlement chain-forms profile (`Evm` vs `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Whether distinct `IW-01` capability-layer keys are mandatory.
    pub require_distinct_layer_keys: bool,
    /// Whether launch-stage `Ed25519` handshake commitments are admitted on `Evm`.
    pub allow_launch_stage_ed25519_handshake: bool,
}

/// Pre-decode input-slot form bundle projected from [`IdentityPortInput`] or plan declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityInputSlotForms {
    /// Input slot forms for [`IdentityOperationKind::BindPublisherAuthority`].
    PublisherBinding {
        /// Target publisher binding form descriptor.
        binding_form: PublisherAuthorityBindingFormDescriptor,
        /// Principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
        /// Handshake key-commitment form descriptor.
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
        /// Post-quantum anchor form descriptor.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
        /// DID document anchor form descriptor.
        did_anchor_form: DidDocumentAnchorFormDescriptor,
        /// Recipient envelope public-key form descriptor.
        envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
        /// PoP statement form descriptor.
        pop_statement_form: PopStatementFormDescriptor,
        /// Explicit replay-keying mode.
        replay_keying_mode: ReplayKeyingModeIdentifier,
    },
    /// Input slot forms for [`IdentityOperationKind::CommitZeroMaintainerEscrow`].
    EscrowCommitment {
        /// Target escrow commitment form descriptor.
        escrow_form: EscrowIdentityCommitmentFormDescriptor,
        /// Deployment identifier form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Escrow parameter-set digest form descriptor.
        escrow_parameter_set_form: ParameterSetDigestFormDescriptor,
        /// Upstream source-attestation presence tag.
        upstream_attestation_presence: UpstreamAttestationPresence,
    },
    /// Input slot forms for [`IdentityOperationKind::ConstructDidAnchor`].
    DidConstruction {
        /// Target DID anchor record form descriptor.
        did_record_form: DidAnchorRecordFormDescriptor,
        /// Principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
        /// DID document anchor form descriptor.
        did_anchor_form: DidDocumentAnchorFormDescriptor,
        /// Post-quantum anchor form descriptor.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
        /// Recipient envelope public-key form descriptor.
        envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Input slot forms for [`IdentityOperationKind::VerifyDidAnchor`].
    DidVerification {
        /// Presented DID anchor record form descriptor.
        did_record_form: DidAnchorRecordFormDescriptor,
        /// Expected principal form descriptor.
        expected_principal_form: PrincipalIdFormDescriptor,
    },
}

/// Output form-inheritance record linking an [`IdentityOutputProperty`] to its source [`IdentitySlotIdentifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityOutputFormInheritance {
    /// Inherited output property.
    pub output_property: IdentityOutputProperty,
    /// Input slot supplying the inherited property.
    pub inherited_from_slot: IdentitySlotIdentifier,
}

/// Output-slot form bundle with inherited property provenance across all four `identity-port` operations.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityOutputSlotForms {
    /// Output slot forms for [`IdentityOperationKind::BindPublisherAuthority`].
    PublisherBound {
        /// Produced publisher authority binding form descriptor.
        binding_form: PublisherAuthorityBindingFormDescriptor,
        /// Inherited property provenance set.
        inherited_properties: BTreeSet<IdentityOutputFormInheritance>,
    },
    /// Output slot forms for [`IdentityOperationKind::CommitZeroMaintainerEscrow`].
    EscrowCommitted {
        /// Produced zero-maintainer escrow commitment form descriptor.
        escrow_form: EscrowIdentityCommitmentFormDescriptor,
        /// Inherited property provenance set.
        inherited_properties: BTreeSet<IdentityOutputFormInheritance>,
    },
    /// Output slot forms for [`IdentityOperationKind::ConstructDidAnchor`].
    DidConstructed {
        /// Produced DID anchor record form descriptor.
        did_record_form: DidAnchorRecordFormDescriptor,
        /// Inherited property provenance set.
        inherited_properties: BTreeSet<IdentityOutputFormInheritance>,
    },
    /// Output slot forms for [`IdentityOperationKind::VerifyDidAnchor`].
    DidVerified {
        /// Verified DID anchor record form descriptor.
        did_record_form: DidAnchorRecordFormDescriptor,
        /// Inherited property provenance set.
        inherited_properties: BTreeSet<IdentityOutputFormInheritance>,
    },
}

/// Port-level parameters passed to `IIdentityPort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityPortParams {
    /// Plan-time parameters governing the port invocation.
    pub plan_params: IdentityPlanParams,
}

/// Family-call parameters selecting an `identity-port` member and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityCallParams {
    /// Selected concrete `identity-port` member identifier.
    pub identifier: IdentityIdentifier,
    /// Plan-time parameters governing the family call.
    pub plan_params: IdentityPlanParams,
}

/// Request payload for [`IdentityOperationKind::BindPublisherAuthority`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingRequest {
    /// Target publisher authority binding form descriptor.
    pub binding_form: PublisherAuthorityBindingFormDescriptor,
    /// Bound publisher principal identifier.
    pub principal_id: PrincipalId,
    /// Scheme-tagged handshake key commitment.
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Pure `ML-DSA-87` post-quantum anchor commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// Validated DID document anchor.
    pub did_document_anchor: DidDocumentAnchor,
    /// Recipient-delivery envelope public-key product.
    pub envelope_public_key: EnvelopePublicKeyProduct,
    /// Registration proof-of-possession statement product.
    pub pop_statement: PopStatementProduct,
    /// Non-empty set of bound `IW-01` capability layers.
    pub capability_layers: BTreeSet<IdentityCapabilityLayer>,
    /// Explicit signed replay-keying mode.
    pub replay_keying_mode: ReplayKeyingModeIdentifier,
}

/// Request payload for [`IdentityOperationKind::CommitZeroMaintainerEscrow`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ZeroMaintainerEscrowRequest {
    /// Target escrow commitment form descriptor.
    pub escrow_form: EscrowIdentityCommitmentFormDescriptor,
    /// Non-zero `64`-byte deployment identifier.
    pub deployment_id: DeploymentId,
    /// Non-zero `64`-byte escrow asset root.
    pub asset_root: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte escrow parameter-set digest.
    pub escrow_parameter_set: ParameterSetDigest,
    /// Trimmed printable UTF-8 source provenance descriptor.
    pub source_provenance: String,
    /// Recorded absence or signed upstream source attestation.
    pub upstream_attestation: HashCardUpstreamAttestationView,
    /// Optional distinct superseded dead root (`Some` solely on `AppendOnlyDeadRootReplacement`).
    pub superseded_dead_root: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Request payload for [`IdentityOperationKind::ConstructDidAnchor`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DidAnchorConstructionRequest {
    /// Target DID anchor record form descriptor.
    pub did_record_form: DidAnchorRecordFormDescriptor,
    /// Bound principal identifier.
    pub principal_id: PrincipalId,
    /// Validated DID document anchor.
    pub did_document_anchor: DidDocumentAnchor,
    /// Pure `ML-DSA-87` post-quantum anchor commitment.
    pub pq_anchor_commitment: PqKeyCommitment,
    /// Recipient-delivery envelope public-key product.
    pub envelope_public_key: EnvelopePublicKeyProduct,
}

/// Request payload for [`IdentityOperationKind::VerifyDidAnchor`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DidAnchorVerificationRequest {
    /// Presented DID anchor record product to verify.
    pub did_record: DidAnchorRecordProduct,
    /// Expected bound principal identifier.
    pub expected_principal_id: PrincipalId,
    /// Expected non-zero `64`-byte on-chain JCS anchor digest.
    pub expected_on_chain_jcs_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Closed port input envelope covering all four `identity-port` operations.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IdentityPortInput {
    /// Bind an explicit publisher authority record.
    BindPublisher(PublisherAuthorityBindingRequest),
    /// Commit a zero-maintainer First Finder escrow deployment identity.
    CommitEscrow(ZeroMaintainerEscrowRequest),
    /// Construct a `W3C CID v1.0` `bytes64` DID anchor record.
    ConstructDid(DidAnchorConstructionRequest),
    /// Verify a `W3C CID v1.0` `bytes64` DID anchor record.
    VerifyDid(DidAnchorVerificationRequest),
}

/// Family-call payload carrying a stage idempotency key and fresh [`IdentityPortInput`] (zero `ResumeByKey` arm on non-irreversible `identity-port`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdentityCallPayload {
    /// Correlation and stage idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh port input request.
    pub input: IdentityPortInput,
}

/// Closed port output envelope covering all four `identity-port` operations.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IdentityPortOutput {
    /// Produced publisher authority binding product.
    PublisherBound(PublisherAuthorityBindingProduct),
    /// Produced zero-maintainer escrow identity commitment product.
    EscrowCommitted(EscrowIdentityCommitmentProduct),
    /// Constructed DID anchor record product.
    DidConstructed(DidAnchorRecordProduct),
    /// Verified DID anchor record product.
    DidVerified(DidAnchorRecordProduct),
}
