//! Four-slot family acceptance signature types, direct two-arm return and function-pointer aliases, and pre-run composition refusal error for [`super`].

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityInputSlotForms,
    IdentityMemberDeclaration, IdentityOperationKind, IdentityOutputSlotForms, IdentityPlanParams,
    IdentitySlotRelation, PublisherAuthorityBindingFormDescriptor,
};

/// Internal two-arm return alias shared by private slot-check helpers in [`super`].
pub(super) type InternalAcceptanceCheckReturn = Result<(), IdentityCompositionRefusal>;

/// Fieldless collaborator-dependency slot for [`super::admit_identity_composition`].
///
/// Form acceptance is a pure deterministic check over static member declarations, stage plan
/// parameters, and closed form descriptors with zero injected ports or side effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityAcceptanceDeps {}

/// Trusted pre-run and receipt-time configuration slot for [`super::admit_identity_composition`].
///
/// Borrows [`IdentityMemberDeclaration`] from [`crate::declaration`] so pre-fold DAG admission
/// and on-receipt descriptor checks inspect static member declarations without cloning sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityAcceptanceParams<'a> {
    /// Borrowed static member declaration evaluated without inspecting `declaration.identifier()`.
    pub declaration: &'a IdentityMemberDeclaration,
    /// Stage plan parameters fixing operation, authority posture, chain forms, and policy flags.
    pub plan_params: IdentityPlanParams,
}

/// Trusted descriptor payload slot for [`super::admit_identity_composition`].
///
/// Carries only closed per-operation form descriptors from [`crate::declaration`] with zero
/// runtime payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityAcceptancePayload {
    /// Closed input slot-form bundle projected from plan declarations or [`crate::declaration::IdentityPortInput::input_slot_forms`].
    pub input_slot_forms: IdentityInputSlotForms,
}

/// Direct two-arm return type for [`super::admit_identity_composition`] with zero per-function return wrapper.
pub type IdentityAcceptanceReturn = Result<IdentityOutputSlotForms, IdentityCompositionRefusal>;

/// Standalone four-slot acceptance function pointer implemented by [`super::admit_identity_composition`].
pub type IdentityAcceptanceFn = for<'a> fn(
    &IdentityAcceptanceDeps,
    IdentityAcceptanceParams<'a>,
    IdentityAcceptancePayload,
) -> IdentityAcceptanceReturn;

/// Distinct pre-run and pre-decode composition refusal error returned by [`super::admit_identity_composition`].
///
/// Separate from runtime family errors and declaration-construction errors; carries exclusively
/// closed typed identifiers and boolean plan flags with zero raw strings, zero secrets, and zero
/// `Arc`/`Rc` handles.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-03, BRANCH-LAUNCH-STAGE-HANDSHAKE-DISALLOWED-ON-CHAIN-PQ, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: IdentityCompositionRefusal renders secret-free diagnostics using closed identifier spellings and returns None from std::error::Error::source.
/// // Arrange: validated publisher declaration, Chain_PQ plan parameters enabling launch-stage Ed25519 handshakes, and matching publisher input slot forms.
/// // Act: call admit_identity_composition, format the refusal via Display, and inspect Error::source.
/// // Assert: returns Err(LaunchStageHandshakeDisallowedOnChainPq), Display includes the ChainPq spelling, and source() is None.
/// use std::collections::BTreeSet;
/// use std::error::Error as _;
///
/// use identity_port::acceptance::{
///     IdentityAcceptanceDeps, IdentityAcceptanceParams, IdentityAcceptancePayload,
///     IdentityCompositionRefusal, admit_identity_composition,
/// };
/// use identity_port::declaration::{
///     IdentityDeclarationError, IdentityFinalityMode, IdentityIdentifier, IdentityInputSlotForms,
///     IdentityMemberDeclaration, IdentityMemberDeclarationConstructorParams,
///     IdentityOperationKind, IdentityPlanParams, IdentitySlotRelation,
///     PublisherAuthorityBindingFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
/// };
///
/// // Arrange
/// let declaration = IdentityMemberDeclaration::try_new(IdentityMemberDeclarationConstructorParams {
///     identifier: IdentityIdentifier::PublisherAuthority,
///     authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///     supported_operations: BTreeSet::from([IdentityOperationKind::BindPublisherAuthority]),
///     accepted_chain_forms: BTreeSet::from([SuiteChainFormsIdentifier::ChainPq]),
///     accepted_principal_forms: BTreeSet::from([PrincipalIdFormDescriptor::ProtocolBytes64]),
///     accepted_publisher_binding_forms: BTreeSet::from([
///         PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
///     ]),
///     accepted_handshake_forms: BTreeSet::from([
///         HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     ]),
///     accepted_pq_anchor_forms: BTreeSet::from([PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor]),
///     accepted_did_anchor_forms: BTreeSet::from([
///         DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
///     ]),
///     accepted_envelope_public_key_forms: BTreeSet::from([
///         EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///     ]),
///     accepted_pop_statement_forms: BTreeSet::from([
///         PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///     ]),
///     accepted_escrow_forms: BTreeSet::new(),
///     accepted_upstream_attestation_presences: BTreeSet::new(),
///     accepted_replay_keying_modes: BTreeSet::from([ReplayKeyingModeIdentifier::IntentCounter]),
///     required_slot_relations: BTreeSet::from([
///         IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
///         IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
///         IdentitySlotRelation::DistinctCapabilityLayersBound,
///         IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
///     ]),
///     consumed_single_use_forms: BTreeSet::new(),
///     finality_mode: IdentityFinalityMode::NonIrreversible,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
/// })?;
/// let deps = IdentityAcceptanceDeps {};
/// let params = IdentityAcceptanceParams {
///     declaration: &declaration,
///     plan_params: IdentityPlanParams {
///         operation: IdentityOperationKind::BindPublisherAuthority,
///         authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         require_distinct_layer_keys: true,
///         allow_launch_stage_ed25519_handshake: true,
///     },
/// };
/// let payload = IdentityAcceptancePayload {
///     input_slot_forms: IdentityInputSlotForms::PublisherBinding {
///         binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
///         envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///         pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///         replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     },
/// };
///
/// // Act
/// let err = admit_identity_composition(&deps, params, payload).unwrap_err();
/// let rendered = err.to_string();
///
/// // Assert
/// assert_eq!(
///     err,
///     IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq
/// );
/// assert!(rendered.contains(SuiteChainFormsIdentifier::ChainPq.name()));
/// assert!(err.source().is_none());
/// # Ok::<(), IdentityDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityCompositionRefusal {
    /// Input slot-form bundle operation disagrees with `plan_params.operation`.
    OperationSlotMismatch {
        /// Operation requested by stage plan parameters.
        plan_operation: IdentityOperationKind,
        /// Operation carried by the supplied input slot-form bundle.
        input_operation: IdentityOperationKind,
    },
    /// Member declaration authority posture disagrees with `plan_params.authority_posture`.
    AuthorityPostureMismatch {
        /// Authority posture declared by the member.
        declaration_posture: DeploymentAuthorityPosture,
        /// Authority posture requested by stage plan parameters.
        plan_posture: DeploymentAuthorityPosture,
    },
    /// Member declaration does not support `plan_params.operation`.
    UnsupportedOperation {
        /// Unsupported operation kind requested by stage plan parameters.
        operation: IdentityOperationKind,
    },
    /// Member declaration does not accept `plan_params.chain_forms`.
    UnacceptedChainForms {
        /// Unaccepted settlement chain-forms profile requested by stage plan parameters.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// Stage plan parameters enable classical launch-stage `Ed25519` handshakes on `Chain_PQ`.
    LaunchStageHandshakeDisallowedOnChainPq,
    /// Member declaration omits a mandatory cross-slot relation required for the operation or plan.
    MissingRequiredSlotRelation {
        /// Cross-slot relation absent from `declaration.required_slot_relations()`.
        relation: IdentitySlotRelation,
    },
    /// Member declaration requires `DistinctCapabilityLayersBound` while `plan_params.require_distinct_layer_keys` is `false`.
    DistinctLayerKeysRequiredByDeclaration,
    /// Member declaration does not accept the presented publisher authority binding form descriptor.
    UnacceptedPublisherBindingForm {
        /// Unaccepted publisher authority binding form descriptor.
        binding_form: PublisherAuthorityBindingFormDescriptor,
    },
    /// Publisher authority binding form chain profile disagrees with `plan_params.chain_forms`.
    BindingFormChainMismatch {
        /// Expected settlement chain-forms profile from stage plan parameters.
        expected_chain: SuiteChainFormsIdentifier,
        /// Presented publisher authority binding form descriptor.
        binding_form: PublisherAuthorityBindingFormDescriptor,
    },
    /// Member declaration does not accept the presented principal form descriptor.
    UnacceptedPrincipalForm {
        /// Unaccepted principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Presented principal width disagrees with `plan_params.chain_forms.principal_form()`.
    PrincipalFormChainMismatch {
        /// Settlement chain-forms profile governing expected principal width.
        chain_forms: SuiteChainFormsIdentifier,
        /// Expected principal form descriptor for `chain_forms`.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Presented principal form descriptor.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Member declaration does not accept the presented handshake key-commitment form descriptor.
    UnacceptedHandshakeForm {
        /// Unaccepted handshake key-commitment form descriptor.
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Launch-stage `Ed25519` handshake form is not permitted by the binding form or plan policy.
    LaunchStageHandshakeNotPermitted {
        /// Settlement chain-forms profile governing handshake policy.
        chain_forms: SuiteChainFormsIdentifier,
        /// Stage plan flag indicating whether launch-stage `Ed25519` handshakes were permitted.
        allow_launch_stage_ed25519_handshake: bool,
    },
    /// Member declaration does not accept the presented post-quantum anchor form descriptor.
    UnacceptedPqAnchorForm {
        /// Unaccepted post-quantum anchor form descriptor.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Member declaration does not accept the presented DID document anchor form descriptor.
    UnacceptedDidAnchorForm {
        /// Unaccepted DID document anchor form descriptor.
        did_anchor_form: DidDocumentAnchorFormDescriptor,
    },
    /// Member declaration does not accept the presented envelope public-key form descriptor.
    UnacceptedEnvelopePublicKeyForm {
        /// Unaccepted envelope public-key form descriptor.
        envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Member declaration does not accept the presented PoP statement form descriptor.
    UnacceptedPopStatementForm {
        /// Unaccepted PoP statement form descriptor.
        pop_statement_form: PopStatementFormDescriptor,
    },
    /// Envelope public-key algebra disagrees with PoP statement algebra (`EnvelopeKeyMatchesPopAlgebra`).
    EnvelopeAndPopAlgebraMismatch {
        /// Algebra projected from the envelope public-key form descriptor.
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Algebra projected from the PoP statement form descriptor.
        pop_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Member declaration does not accept the presented explicit replay-keying mode.
    UnacceptedReplayKeyingMode {
        /// Unaccepted replay-keying mode identifier.
        replay_keying_mode: ReplayKeyingModeIdentifier,
    },
    /// Member declaration does not accept the presented zero-maintainer escrow form descriptor.
    UnacceptedEscrowForm {
        /// Unaccepted escrow identity commitment form descriptor.
        escrow_form: EscrowIdentityCommitmentFormDescriptor,
    },
    /// Member declaration does not accept the presented upstream attestation presence tag.
    UnacceptedUpstreamAttestationPresence {
        /// Unaccepted upstream source-attestation presence identifier.
        upstream_attestation_presence: UpstreamAttestationPresence,
    },
    /// DID anchor record form chain profile disagrees with `plan_params.chain_forms`.
    DidRecordFormChainMismatch {
        /// Expected settlement chain-forms profile from stage plan parameters.
        expected_chain: SuiteChainFormsIdentifier,
        /// Presented DID anchor record form descriptor.
        did_record_form: DidAnchorRecordFormDescriptor,
    },
    /// DID anchor record form embedded DID profile disagrees with the presented `did_anchor_form`.
    DidRecordAnchorFormMismatch {
        /// Presented DID anchor record form descriptor.
        did_record_form: DidAnchorRecordFormDescriptor,
        /// Presented DID document anchor form descriptor that disagreed with `did_record_form`.
        actual_did_anchor_form: DidDocumentAnchorFormDescriptor,
    },
}
