//! Public four-slot acceptance signature, DAG producer-lineage records, and composition refusal types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclaration,
    ArtifactVerifierIdentifier, ArtifactVerifierInputForms, ArtifactVerifierOutputForms,
    ArtifactVerifierPlanParams, NativeArtifactRole, RotationAnchorRequirement,
    SignedArtifactBundleFormDescriptor, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor,
};

/// Fieldless dependency slot preserving the four-slot standalone acceptance signature (`IC-05`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierAcceptanceDeps {}

/// Static configuration parameters pairing a member declaration with concrete-independent stage plan parameters (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierAcceptanceParams {
    /// Static member declaration admitted for the selected verifier.
    pub declaration: ArtifactVerifierDeclaration,
    /// Concrete-independent stage plan parameters for pre-execution verification.
    pub plan_params: ArtifactVerifierPlanParams,
}

/// Pair of upstream `64`-byte DAG stage-identity digests comparing linked input-slot provenance without reading runtime payloads (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactCrossSlotLineage {
    /// Upstream `64`-byte stage-identity digest of the primary input slot's producer.
    pub primary_slot_producer_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    /// Expected `64`-byte producer stage-identity digest referenced by the paired input slot.
    pub peer_expected_producer_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
}

/// Optional pre-fold cross-slot producer-lineage bindings covering the three inter-product relations of [`ArtifactVerifierCrossSlotRelation`] (`IC-05`, `SI-04`, `XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierDagProvenance {
    /// Lineage binding `SignedBundle` against `ProvenanceBundle` (`ProvenanceMatchesBundleDigestAndForm`).
    pub bundle_and_provenance_lineage: Option<ArtifactCrossSlotLineage>,
    /// Lineage binding `SignerKeyCommitment` against `SignedBundle` (`BundleSignerMatchesHandshakeCommitment`).
    pub signer_and_bundle_lineage: Option<ArtifactCrossSlotLineage>,
    /// Lineage binding `CompatibilitySuite` against `ProvenanceBundle` (`ProvenanceSuiteMatchesCompatibilitySuite`).
    pub suite_and_provenance_lineage: Option<ArtifactCrossSlotLineage>,
}

/// Pure form-descriptor and stage-scope acceptance payload evaluated ahead of member construction and receipt decoding (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierAcceptancePayload {
    /// Closed bundle of form descriptors across all required and optional input slots.
    pub input_forms: ArtifactVerifierInputForms,
    /// Stage execution scope governing the composition check.
    pub execution_scope: IdempotencyScopeKind,
    /// Optional upstream DAG producer-lineage bindings supplied during the pre-run fold.
    pub declared_provenance: Option<ArtifactVerifierDagProvenance>,
}

/// Direct two-arm return alias for [`super::admit_artifact_verifier_composition`] (`IC-05`).
pub type ArtifactVerifierAcceptanceReturn =
    Result<ArtifactVerifierOutputForms, ArtifactVerifierCompositionRefusal>;

/// Function-pointer signature for [`super::admit_artifact_verifier_composition`] (`IC-05`).
pub type AdmitArtifactVerifierCompositionFn = fn(
    &ArtifactVerifierAcceptanceDeps,
    ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload,
) -> ArtifactVerifierAcceptanceReturn;

/// Closed pre-run and pre-decode composition refusal reason carrying only compact identifiers, form descriptors, and byte bounds (`IC-05`, `SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierCompositionRefusalReason {
    /// Stage execution scope belongs to a saga run, compensation, or finalizer disallowed for non-irreversible pre-execution verification.
    DisallowedExecutionScope {
        /// Refused execution scope kind.
        execution_scope: IdempotencyScopeKind,
    },
    /// Host target operating system is unsupported by the verifier or excluded from its declaration.
    UnsupportedTargetOs {
        /// Refused target host operating system.
        target_os: ArtifactTargetOs,
    },
    /// Host CPU architecture is excluded from the verifier declaration.
    UnsupportedTargetArchitecture {
        /// Refused target host CPU architecture.
        target_arch: ArtifactTargetArchitecture,
    },
    /// Expected native artifact role is excluded from the verifier declaration.
    UnsupportedArtifactRole {
        /// Refused expected native artifact role.
        artifact_role: NativeArtifactRole,
    },
    /// Required update channel is excluded from the verifier declaration.
    UnsupportedUpdateChannel {
        /// Refused update channel.
        update_channel: ArtifactUpdateChannel,
    },
    /// Member declaration omits one of the four mandatory pre-execution cross-slot relations.
    MissingRequiredCrossSlotRelation {
        /// First omitted mandatory cross-slot relation in canonical order.
        missing_relation: ArtifactVerifierCrossSlotRelation,
    },
    /// `SignedBundle` form descriptor is unaccepted by the verifier or incompatible with `target_os`.
    UnacceptedBundleForm {
        /// Refused signed-artifact bundle form descriptor.
        bundle_form: SignedArtifactBundleFormDescriptor,
        /// Stage target operating system evaluated against `bundle_form`.
        target_os: ArtifactTargetOs,
    },
    /// `ProvenanceBundle` form descriptor is unaccepted by the verifier or incompatible with `bundle_form`.
    UnacceptedOrIncompatibleProvenanceForm {
        /// Accepted signed-artifact bundle form descriptor.
        bundle_form: SignedArtifactBundleFormDescriptor,
        /// Refused provenance-bundle form descriptor.
        provenance_form: ArtifactProvenanceFormDescriptor,
    },
    /// `SignerKeyCommitment` form descriptor is excluded from the verifier declaration.
    UnacceptedSignerCommitmentForm {
        /// Refused handshake key-commitment form descriptor.
        signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// No non-revoked trusted signer in the plan uses a signature scheme admitted by `signer_commitment_form`.
    NoAdmittedTrustedSignerForCommitmentForm {
        /// Handshake key-commitment form descriptor lacking an admitted non-revoked trusted signer.
        signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Optional `RotationAnchor` slot violates the stage's `ML-DSA-87` rotation-anchor policy.
    RotationAnchorPolicyMismatch {
        /// Stage rotation-anchor requirement policy.
        policy: RotationAnchorRequirement,
        /// Actual optional post-quantum key-commitment form descriptor.
        actual_form: Option<PqKeyCommitmentFormDescriptor>,
    },
    /// Present `RotationAnchor` form descriptor is excluded from the verifier declaration.
    UnacceptedRotationAnchorForm {
        /// Refused post-quantum key-commitment form descriptor.
        anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Optional `SingleUseTicket` slot violates the stage's single-use ticket policy.
    SingleUseTicketPolicyMismatch {
        /// Stage single-use authorization ticket requirement policy.
        policy: SingleUseTicketRequirement,
        /// Actual optional single-use form descriptor.
        actual_form: Option<SingleUseFormDescriptor>,
    },
    /// Present `SingleUseTicket` form descriptor declares a byte length outside `min_bytes..=max_bytes`.
    OutOfBoundsSingleUseTicketForm {
        /// Refused single-use form descriptor.
        ticket_form: SingleUseFormDescriptor,
        /// Inclusive lower byte-length bound.
        min_bytes: usize,
        /// Inclusive upper byte-length bound.
        max_bytes: usize,
    },
    /// Present `SingleUseTicket` payload confidentiality kind is excluded from the verifier declaration.
    UnacceptedSingleUsePayloadKind {
        /// Refused single-use payload confidentiality kind.
        payload_kind: SingleUsePayloadKind,
    },
    /// Declared pre-fold DAG provenance lineage carries an all-zero `64`-byte producer digest.
    ZeroDagProvenanceDigest {
        /// Cross-slot relation whose lineage carried an all-zero producer digest.
        relation: ArtifactVerifierCrossSlotRelation,
    },
    /// Declared pre-fold DAG provenance lineage reports disagreeing non-zero upstream producer digests.
    DagProvenanceLineageMismatch {
        /// Cross-slot relation whose upstream producer digests disagreed.
        relation: ArtifactVerifierCrossSlotRelation,
    },
    /// Deterministically projected output attestation form is not emitted by the verifier declaration.
    UnemittedOutputAttestationForm {
        /// Expected verified-attestation form descriptor for `artifact_role`.
        expected_attestation_form: VerifiedArtifactAttestationFormDescriptor,
        /// Expected native artifact role determining `expected_attestation_form`.
        artifact_role: NativeArtifactRole,
    },
}

/// Constructor parameters for [`ArtifactVerifierCompositionRefusal::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierCompositionRefusalConstructorParams {
    /// Selected verifier member identifier for which composition was refused.
    pub verifier: ArtifactVerifierIdentifier,
    /// Structured compact refusal reason.
    pub reason: ArtifactVerifierCompositionRefusalReason,
}

/// Owned pre-run and pre-decode composition refusal carrying verifier identity and a secret-free structured reason (`IC-05`, `SI-04`, `IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-REFUSAL-SLOT-PROJECTION-INPUT-SLOT, BRANCH-REFUSAL-SLOT-PROJECTION-STAGE-LEVEL, BRANCH-REFUSAL-RELATION-PROJECTION-SOME, BRANCH-REFUSAL-RELATION-PROJECTION-NONE, BRANCH-REFUSAL-DISPLAY-AND-SOURCE-SECRET-FREE
/// // Contract: ArtifactVerifierCompositionRefusal projects failed_slot and violated_relation deterministically, formats secret-free Display text, and returns None from Error::source.
/// // Arrange: one slot-and-relation refusal (UnacceptedOrIncompatibleProvenanceForm) and one stage-level refusal (DisallowedExecutionScope).
/// // Act: construct both refusals via ArtifactVerifierCompositionRefusal::new and inspect verifier, reason, failed_slot, violated_relation, Display, and Error::source.
/// // Assert: slot/relation projections match the declared mappings, Display renders canonical names, and Error::source returns None.
/// use std::error::Error;
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use artifact_verifier_port::acceptance::{
///     ArtifactVerifierCompositionRefusal, ArtifactVerifierCompositionRefusalConstructorParams,
///     ArtifactVerifierCompositionRefusalReason,
/// };
/// use artifact_verifier_port::declaration::{
///     ArtifactProvenanceFormDescriptor, ArtifactVerifierCrossSlotRelation,
///     ArtifactVerifierIdentifier, ArtifactVerifierInputSlot, SignedArtifactBundleFormDescriptor,
/// };
///
/// // Arrange
/// let slot_reason = ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm {
///     bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
///     provenance_form: ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
/// };
/// let stage_reason = ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
///     execution_scope: IdempotencyScopeKind::SagaFinalizer,
/// };
///
/// // Act
/// let slot_refusal = ArtifactVerifierCompositionRefusal::new(
///     ArtifactVerifierCompositionRefusalConstructorParams {
///         verifier: ArtifactVerifierIdentifier::Sigstore,
///         reason: slot_reason,
///     },
/// );
/// let stage_refusal = ArtifactVerifierCompositionRefusal::new(
///     ArtifactVerifierCompositionRefusalConstructorParams {
///         verifier: ArtifactVerifierIdentifier::Authenticode,
///         reason: stage_reason,
///     },
/// );
/// let slot_display = slot_refusal.to_string();
/// let stage_display = stage_refusal.to_string();
///
/// // Assert
/// assert_eq!(slot_refusal.verifier(), ArtifactVerifierIdentifier::Sigstore);
/// assert_eq!(slot_refusal.reason(), &slot_reason);
/// assert_eq!(
///     slot_refusal.failed_slot(),
///     Some(ArtifactVerifierInputSlot::ProvenanceBundle)
/// );
/// assert_eq!(
///     slot_refusal.violated_relation(),
///     Some(ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm)
/// );
/// assert!(slot_display.contains("sigstore"));
/// assert!(slot_display.contains("signed_bundle_sigstore_cosign"));
/// assert!(slot_display.contains("provenance_stapled_notarization_receipt"));
/// assert!(slot_refusal.source().is_none());
///
/// assert_eq!(
///     stage_refusal.verifier(),
///     ArtifactVerifierIdentifier::Authenticode
/// );
/// assert_eq!(stage_refusal.reason(), &stage_reason);
/// assert_eq!(stage_refusal.failed_slot(), None);
/// assert_eq!(stage_refusal.violated_relation(), None);
/// assert!(stage_display.contains("authenticode"));
/// assert!(stage_display.contains("saga_finalizer"));
/// assert!(stage_refusal.source().is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierCompositionRefusal {
    pub(super) verifier: ArtifactVerifierIdentifier,
    pub(super) reason: ArtifactVerifierCompositionRefusalReason,
}
