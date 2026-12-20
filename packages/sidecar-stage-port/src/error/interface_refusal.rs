//! Closed family-level refusal details (`SidecarStageRefusalDetail`), pre-effect and non-recoverable narrowed refusal subsets, and narrowing sum for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{CompatibilitySuiteError, DeploymentAuthorityPosture};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, DeploymentIdentityError, ParameterSetDigest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, MerkleRoot, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndex, PieceGeometryError};
use protocol_products::swarm_locators::{SwarmLocatorKind, SwarmLocatorScope, SwarmLocatorsError};

use crate::declaration::{SidecarInputSlot, SidecarStageDeclarationError, SidecarStageIdentifier};

/// Closed family-level refusal details for `sidecar-stage-port` holding zero `Arc`/`Rc` handles, zero concrete-specific variants, and zero raw secret bytes (`CR-06`, `EC-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06, EC-01, BRANCH-REFUSAL-PHASE-RELEASE-AND-HASH-CARD, BRANCH-REFUSAL-PHASE-NONE-DISPATCH-OR-IDEMPOTENCY, BRANCH-REFUSAL-NARROWING-RECOVERABLE-PRE-EFFECT, BRANCH-REFUSAL-NARROWING-NON-RECOVERABLE-REPLAY-OR-CLAIM
/// // Contract: SidecarStageRefusalDetail projects pre-decapsulation validation phases, classifies non-recoverable replay/claimed-output refusals, and narrows losslessly into PreEffectSidecarRefusalDetail or NonRecoverableSidecarRefusalDetail.
/// // Arrange: a Declaration refusal in ReleaseAndHashCardAdmission and an AlreadyClaimedSingleUseOutput refusal.
/// // Act: inspect validation_phase(), forbids_unconsumed_single_use_recovery(), and into_narrowing() on both values.
/// // Assert: the declaration refusal maps to ReleaseAndHashCardAdmission, permits recovery, and narrows to PreEffect widening back identically, while AlreadyClaimedSingleUseOutput maps to None, forbids recovery, and narrows to NonRecoverable with AlreadyClaimedSingleUseOutput kind widening back identically.
/// use sidecar_stage_port::declaration::{
///     SidecarStageDeclarationError, SidecarValidationPhase,
/// };
/// use sidecar_stage_port::error::{
///     NonRecoverableSidecarRefusalKind, SidecarStageRefusalDetail,
///     SidecarStageRefusalDetailNarrowing,
/// };
///
/// // Arrange
/// let phase_refusal = SidecarStageRefusalDetail::Declaration(
///     SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
///         phase: SidecarValidationPhase::ReleaseAndHashCardAdmission,
///     },
/// );
/// let claimed = SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput;
///
/// // Act
/// let phase = phase_refusal.validation_phase();
/// let phase_forbids = phase_refusal.forbids_unconsumed_single_use_recovery();
/// let narrowed_phase = phase_refusal.clone().into_narrowing();
/// let claimed_phase = claimed.validation_phase();
/// let claimed_forbids = claimed.forbids_unconsumed_single_use_recovery();
/// let narrowed_claimed = claimed.clone().into_narrowing();
///
/// // Assert
/// assert_eq!(phase, Some(SidecarValidationPhase::ReleaseAndHashCardAdmission));
/// assert!(!phase_forbids);
/// match narrowed_phase {
///     SidecarStageRefusalDetailNarrowing::PreEffect(pre) => {
///         assert_eq!(pre.into_refusal_detail(), phase_refusal);
///     }
///     SidecarStageRefusalDetailNarrowing::NonRecoverable(_) => {
///         panic!("expected PreEffect narrowing");
///     }
/// }
/// assert_eq!(claimed_phase, None);
/// assert!(claimed_forbids);
/// match narrowed_claimed {
///     SidecarStageRefusalDetailNarrowing::NonRecoverable(non_rec) => {
///         assert_eq!(
///             non_rec.kind(),
///             NonRecoverableSidecarRefusalKind::AlreadyClaimedSingleUseOutput
///         );
///         assert_eq!(non_rec.into_refusal_detail(), claimed);
///     }
///     SidecarStageRefusalDetailNarrowing::PreEffect(_) => {
///         panic!("expected NonRecoverable narrowing");
///     }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarStageRefusalDetail {
    /// Boundary receipt form refused on typed [`SidecarInputSlot`].
    ReceiptFormRefusal {
        /// Typed [`SidecarInputSlot`] whose receipt form failed validation.
        expected_slot: SidecarInputSlot,
    },
    /// Requested [`SidecarStageIdentifier`] matched no wired member.
    UnselectedIdentifier {
        /// Closed member identifier not selected by the active plan.
        identifier: SidecarStageIdentifier,
    },
    /// Replayed data-only settled failure outcome record carrying zero stored error or error code.
    ReplayedFailure {
        /// Narrowed data-only [`ObservedSettlementOutcome`] recorded by the durable idempotency store.
        outcome: ObservedSettlementOutcome,
    },
    /// Active lease held by another caller prevented stage entry.
    LiveLeaseConflict,
    /// Idempotency key reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch,
    /// Settled single-use output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput,
    /// Pre-decapsulation hash-card, suite, authority-posture, or disclosure-mode admission refusal (`ReleaseAndHashCardAdmission`).
    PreDecapsulationHashCardRefusal {
        /// Deployment identifier bound to the rejected hash card.
        deployment_id: DeploymentId,
        /// Compatibility suite identifier bound to the rejected hash card.
        suite_id: CompatibilitySuiteId,
        /// Deployment authority posture observed on the rejected hash card.
        authority_posture: DeploymentAuthorityPosture,
        /// Option C1 plaintext-root disclosure mode observed on the rejected hash card.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Pre-decapsulation manifest geometry or group-count bound refusal (`ManifestGeometryAndExtentBounds`).
    ManifestBoundsRefusal {
        /// Manifest counter layout observed during pre-decapsulation validation.
        counter_layout: CounterLayout,
        /// Manifest group count observed during pre-decapsulation validation.
        group_count: u64,
        /// Maximum admitted group count ceiling for this stage call.
        max_admitted_groups: u64,
        /// Optional offending [`GroupIndex`] outside manifest bounds.
        offending_group_index: Option<GroupIndex>,
    },
    /// Pre-decapsulation parameter-set liveness refusal (`LiveParameterSetAndSidecarRoot`).
    ParameterSetNotLive {
        /// Deployment identifier owning the parameter set.
        deployment_id: DeploymentId,
        /// Parameter-set digest missing from the live sidecar set.
        parameter_set_digest: ParameterSetDigest,
        /// Credential form bound to the non-live parameter set.
        credential_form: CredentialForm,
        /// Identity scope bound to the non-live parameter set.
        identity_scope: IdentityScope,
    },
    /// Pre-decapsulation `bytes64` `sidecar_root` mismatch refusal (`LiveParameterSetAndSidecarRoot`).
    SidecarRootMismatch {
        /// Deployment identifier owning the sidecar.
        deployment_id: DeploymentId,
        /// Live parameter-set digest owning the sidecar.
        parameter_set_digest: ParameterSetDigest,
        /// Active verified-streaming commitment scheme authenticating `sidecar_root`.
        commitment_scheme: CommitmentSchemeId,
        /// Expected authenticated `bytes64` `sidecar_root` from the live parameter set.
        expected_sidecar_root: MerkleRoot,
        /// Actual computed or supplied `bytes64` `sidecar_root`.
        actual_sidecar_root: MerkleRoot,
    },
    /// Pre-decapsulation per-live-set sidecar locator binding refusal (`LiveParameterSetAndSidecarRoot`).
    SidecarLocatorBindingMismatch {
        /// Deployment identifier owning the sidecar locator.
        deployment_id: DeploymentId,
        /// Live parameter-set digest owning the sidecar locator.
        parameter_set_digest: ParameterSetDigest,
        /// Swarm locator transport kind observed on the mismatched locator.
        locator_kind: SwarmLocatorKind,
        /// Swarm locator scope observed on the mismatched locator.
        locator_scope: SwarmLocatorScope,
    },
    /// Pre-decapsulation sidecar-entry or capsule well-formedness refusal (`EntryAndCapsuleWellFormedness`).
    PreDecapsulationEntryOrCapsuleRefusal {
        /// Deployment identifier bound to the rejected entry or capsule.
        deployment_id: DeploymentId,
        /// Parameter-set digest bound to the rejected entry or capsule.
        parameter_set_digest: ParameterSetDigest,
        /// Group index whose sidecar entry or capsule failed pre-decapsulation checks.
        group_index: GroupIndex,
        /// Closed per-group sidecar entry form descriptor.
        entry_form: SidecarEntryFormDescriptor,
        /// Closed Option H1 sidecar key-wrapping suite identifier.
        wrap_suite: SidecarWrapSuiteIdentifier,
        /// Governing algebraic capability choice for the rejected entry or capsule.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Underlying [`crate::declaration`] error surfaced intact.
    Declaration(SidecarStageDeclarationError),
    /// Underlying [`boundary_wrappers::secret_wrapper`] error surfaced intact.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper`] error surfaced intact.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`protocol_products::deployment_identity`] error surfaced intact.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`protocol_products::piece_geometry`] error surfaced intact.
    PieceGeometry(PieceGeometryError),
    /// Underlying [`protocol_products::merkle_commitment`] error surfaced intact.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`protocol_products::swarm_locators`] error surfaced intact.
    SwarmLocators(SwarmLocatorsError),
    /// Underlying [`protocol_products::credential_forms`] error surfaced intact.
    CredentialForms(CredentialFormsError),
    /// Underlying [`protocol_products::capsule_and_key_forms`] error surfaced intact.
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying [`protocol_products::compatibility_suite`] error surfaced intact.
    CompatibilitySuite(CompatibilitySuiteError),
}

/// Narrowed pre-effect-recoverable subset of [`SidecarStageRefusalDetail`] omitting `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreEffectSidecarRefusalDetail {
    /// Boundary receipt form refused on typed [`SidecarInputSlot`].
    ReceiptFormRefusal {
        /// Typed [`SidecarInputSlot`] whose receipt form failed validation.
        expected_slot: SidecarInputSlot,
    },
    /// Requested [`SidecarStageIdentifier`] matched no wired member.
    UnselectedIdentifier {
        /// Closed member identifier not selected by the active plan.
        identifier: SidecarStageIdentifier,
    },
    /// Active lease held by another caller prevented stage entry.
    LiveLeaseConflict,
    /// Idempotency key reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch,
    /// Pre-decapsulation hash-card, suite, authority-posture, or disclosure-mode admission refusal (`ReleaseAndHashCardAdmission`).
    PreDecapsulationHashCardRefusal {
        /// Deployment identifier bound to the rejected hash card.
        deployment_id: DeploymentId,
        /// Compatibility suite identifier bound to the rejected hash card.
        suite_id: CompatibilitySuiteId,
        /// Deployment authority posture observed on the rejected hash card.
        authority_posture: DeploymentAuthorityPosture,
        /// Option C1 plaintext-root disclosure mode observed on the rejected hash card.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Pre-decapsulation manifest geometry or group-count bound refusal (`ManifestGeometryAndExtentBounds`).
    ManifestBoundsRefusal {
        /// Manifest counter layout observed during pre-decapsulation validation.
        counter_layout: CounterLayout,
        /// Manifest group count observed during pre-decapsulation validation.
        group_count: u64,
        /// Maximum admitted group count ceiling for this stage call.
        max_admitted_groups: u64,
        /// Optional offending [`GroupIndex`] outside manifest bounds.
        offending_group_index: Option<GroupIndex>,
    },
    /// Pre-decapsulation parameter-set liveness refusal (`LiveParameterSetAndSidecarRoot`).
    ParameterSetNotLive {
        /// Deployment identifier owning the parameter set.
        deployment_id: DeploymentId,
        /// Parameter-set digest missing from the live sidecar set.
        parameter_set_digest: ParameterSetDigest,
        /// Credential form bound to the non-live parameter set.
        credential_form: CredentialForm,
        /// Identity scope bound to the non-live parameter set.
        identity_scope: IdentityScope,
    },
    /// Pre-decapsulation `bytes64` `sidecar_root` mismatch refusal (`LiveParameterSetAndSidecarRoot`).
    SidecarRootMismatch {
        /// Deployment identifier owning the sidecar.
        deployment_id: DeploymentId,
        /// Live parameter-set digest owning the sidecar.
        parameter_set_digest: ParameterSetDigest,
        /// Active verified-streaming commitment scheme authenticating `sidecar_root`.
        commitment_scheme: CommitmentSchemeId,
        /// Expected authenticated `bytes64` `sidecar_root` from the live parameter set.
        expected_sidecar_root: MerkleRoot,
        /// Actual computed or supplied `bytes64` `sidecar_root`.
        actual_sidecar_root: MerkleRoot,
    },
    /// Pre-decapsulation per-live-set sidecar locator binding refusal (`LiveParameterSetAndSidecarRoot`).
    SidecarLocatorBindingMismatch {
        /// Deployment identifier owning the sidecar locator.
        deployment_id: DeploymentId,
        /// Live parameter-set digest owning the sidecar locator.
        parameter_set_digest: ParameterSetDigest,
        /// Swarm locator transport kind observed on the mismatched locator.
        locator_kind: SwarmLocatorKind,
        /// Swarm locator scope observed on the mismatched locator.
        locator_scope: SwarmLocatorScope,
    },
    /// Pre-decapsulation sidecar-entry or capsule well-formedness refusal (`EntryAndCapsuleWellFormedness`).
    PreDecapsulationEntryOrCapsuleRefusal {
        /// Deployment identifier bound to the rejected entry or capsule.
        deployment_id: DeploymentId,
        /// Parameter-set digest bound to the rejected entry or capsule.
        parameter_set_digest: ParameterSetDigest,
        /// Group index whose sidecar entry or capsule failed pre-decapsulation checks.
        group_index: GroupIndex,
        /// Closed per-group sidecar entry form descriptor.
        entry_form: SidecarEntryFormDescriptor,
        /// Closed Option H1 sidecar key-wrapping suite identifier.
        wrap_suite: SidecarWrapSuiteIdentifier,
        /// Governing algebraic capability choice for the rejected entry or capsule.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Underlying [`crate::declaration`] error surfaced intact.
    Declaration(SidecarStageDeclarationError),
    /// Underlying [`boundary_wrappers::secret_wrapper`] error surfaced intact.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper`] error surfaced intact.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`protocol_products::deployment_identity`] error surfaced intact.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`protocol_products::piece_geometry`] error surfaced intact.
    PieceGeometry(PieceGeometryError),
    /// Underlying [`protocol_products::merkle_commitment`] error surfaced intact.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`protocol_products::swarm_locators`] error surfaced intact.
    SwarmLocators(SwarmLocatorsError),
    /// Underlying [`protocol_products::credential_forms`] error surfaced intact.
    CredentialForms(CredentialFormsError),
    /// Underlying [`protocol_products::capsule_and_key_forms`] error surfaced intact.
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying [`protocol_products::compatibility_suite`] error surfaced intact.
    CompatibilitySuite(CompatibilitySuiteError),
}

/// Narrowed non-recoverable subset of [`SidecarStageRefusalDetail`] forbidding unconsumed single-use wrapper recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NonRecoverableSidecarRefusalDetail {
    /// Replayed data-only settled failure outcome record carrying zero stored error or error code.
    ReplayedFailure {
        /// Narrowed data-only [`ObservedSettlementOutcome`] recorded by the durable idempotency store.
        outcome: ObservedSettlementOutcome,
    },
    /// Settled single-use output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Closed consuming narrowing sum returned by [`SidecarStageRefusalDetail::into_narrowing`] via one exhaustive `match`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarStageRefusalDetailNarrowing {
    /// Pre-effect-recoverable refusal detail admitting move-only single-use input recovery under [`super::PreEffectSidecarDisposition`].
    PreEffect(PreEffectSidecarRefusalDetail),
    /// Non-recoverable replay or already-claimed-output refusal detail forbidding unconsumed single-use wrappers.
    NonRecoverable(NonRecoverableSidecarRefusalDetail),
}
