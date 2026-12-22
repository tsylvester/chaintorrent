//! Public four-slot acceptance signature types, computed [`PublisherProofAcceptedForms`], and pre-run [`PublisherProofCompositionRefusal`] surface for [`super`].

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofCrashRepetitionPolicy,
    PublisherProofEvidenceFormDescriptor, PublisherProofFinalityMode, PublisherProofIdentifier,
    PublisherProofInputSlot, PublisherProofMemberDeclaration, PublisherProofPlanParams,
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor,
};

/// Fieldless collaborator bundle supplying the `deps` slot for pure deterministic [`super::admit_publisher_proof_composition`] evaluation (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofAcceptanceDeps {}

/// Validated member declaration and stage plan parameters evaluated by [`super::admit_publisher_proof_composition`] (`IC-05`, `PC-01`, `PC-02`, `PC-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofAcceptanceParams {
    /// Validated `publisher-proof-port` member declaration.
    pub declaration: PublisherProofMemberDeclaration,
    /// Validated stage plan parameters governing purpose, authority posture, principal form, provenance availability, minimum proof class, and validity window.
    pub plan_params: PublisherProofPlanParams,
}

/// Per-slot input form bundle carrying the [`PublisherProofInputSlot::Evidence`] form descriptor evaluated by [`super::admit_publisher_proof_composition`] (`IC-05`, `PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-FORM-BUNDLE-ORDER
/// // Contract: PublisherProofAcceptancePayload orders deterministically by declared field order and matches BTreeSet iteration order.
/// // Arrange: two distinct PublisherProofAcceptancePayload values spanning SigstoreProvenance and NpmMaintainerOauth evidence forms.
/// // Act: compare via Ord and collect in reversed order into a BTreeSet.
/// // Assert: SigstoreProvenance orders strictly before NpmMaintainerOauth and BTreeSet reproduces ascending order.
/// use std::collections::BTreeSet;
///
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use publisher_proof_port::acceptance::PublisherProofAcceptancePayload;
/// use publisher_proof_port::declaration::{
///     PublisherProofEvidenceFormDescriptor, PublisherProofPurpose, SigstoreTransparencyPolicy,
/// };
///
/// // Arrange
/// let provenance = PublisherProofAcceptancePayload {
///     evidence_form: PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
///         purpose: PublisherProofPurpose::ExplicitPublishing,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///     },
/// };
/// let oauth = PublisherProofAcceptancePayload {
///     evidence_form: PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
///         purpose: PublisherProofPurpose::ExplicitPublishing,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///     },
/// };
///
/// // Act
/// let ordered: Vec<_> = [oauth, provenance]
///     .into_iter()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert!(provenance < oauth);
/// assert_eq!(ordered, vec![provenance, oauth]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofAcceptancePayload {
    /// Closed bounded evidence form descriptor for [`PublisherProofInputSlot::Evidence`].
    pub evidence_form: PublisherProofEvidenceFormDescriptor,
}

/// Deterministically computed output form bundle returned on the `Ok` arm of [`super::admit_publisher_proof_composition`] (`IC-05`, `PC-01`, `PC-02`, `PC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofAcceptedForms {
    /// Admitted `publisher-proof-port` member identifier propagated from the member declaration.
    pub identifier: PublisherProofIdentifier,
    /// Admitted [`PublisherProofInputSlot::Evidence`] form descriptor.
    pub evidence_form: PublisherProofEvidenceFormDescriptor,
    /// Emitted verdict form descriptor whose inherited fields bind back to [`PublisherProofInputSlot::Evidence`].
    pub verdict_form: PublisherProofVerdictFormDescriptor,
    /// Declared finality mode (`NonIrreversible`).
    pub finality_mode: PublisherProofFinalityMode,
    /// Declared crash-repetition policy (`SafeIdempotentRetry`).
    pub crash_repetition_policy: PublisherProofCrashRepetitionPolicy,
    /// Admitted maximum verdict validity window in seconds equal to `plan_params.max_proof_validity_window_seconds()`.
    pub effective_max_proof_validity_window_seconds: u64,
}

/// Direct two-arm return alias for [`super::admit_publisher_proof_composition`] with zero per-function return wrappers.
pub type PublisherProofAcceptanceReturn =
    Result<PublisherProofAcceptedForms, PublisherProofCompositionRefusal>;

/// Function-pointer alias for [`super::admit_publisher_proof_composition`].
pub type AdmitPublisherProofCompositionFn = fn(
    &PublisherProofAcceptanceDeps,
    PublisherProofAcceptanceParams,
    PublisherProofAcceptancePayload,
) -> PublisherProofAcceptanceReturn;

/// Distinct pre-run and receipt-form composition refusal for `publisher-proof-port` carrying closed identifiers, form descriptors, and bounded numeric ceilings with zero raw secret bytes (`IC-05`, `PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PC-01, PC-03, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-NONE
/// // Contract: PublisherProofCompositionRefusal formats secret-free diagnostics using canonical identifier spellings and reports None from Error::source.
/// // Arrange: a WeakerFallbackWhileProvenanceAvailable composition refusal.
/// // Act: format via Display and inspect std::error::Error::source.
/// // Assert: Display cites canonical spellings "maintainer_oauth" and "provenance_available" and source() returns None.
/// use std::error::Error;
///
/// use publisher_proof_port::acceptance::PublisherProofCompositionRefusal;
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofIdentifier,
/// };
///
/// // Arrange
/// let refusal = PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable {
///     member: PublisherProofIdentifier::MaintainerOauth,
///     provenance_availability: PackageProvenanceAvailability::Available,
/// };
///
/// // Act
/// let message = refusal.to_string();
/// let source = refusal.source();
///
/// // Assert
/// assert!(message.contains("maintainer_oauth"));
/// assert!(message.contains("provenance_available"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublisherProofCompositionRefusal {
    /// Selected member's proof class falls below the plan's minimum proof-class strength rank (`IC-05`, `PC-01`, `PC-03`).
    MemberBelowMinimumStrength {
        /// Selected member identifier.
        member: PublisherProofIdentifier,
        /// Proof class of the selected member.
        member_proof_class: ClaimProofClassIdentifier,
        /// Minimum proof class required by the stage plan.
        minimum_proof_class: ClaimProofClassIdentifier,
    },
    /// Weaker maintainer OAuth fallback was selected while Sigstore provenance is available (`IC-05`, `PC-01`, `PC-03`).
    WeakerFallbackWhileProvenanceAvailable {
        /// Selected weaker member identifier.
        member: PublisherProofIdentifier,
        /// Per-package provenance availability posture from the stage plan.
        provenance_availability: PackageProvenanceAvailability,
    },
    /// Stage plan requested a longer validity window than the selected member declaration supports (`IC-05`, `PC-03`).
    ValidityWindowExceedsMemberLimit {
        /// Selected member identifier.
        member: PublisherProofIdentifier,
        /// Requested maximum proof validity window in seconds.
        requested_seconds: u64,
        /// Maximum validity window supported by the member declaration in seconds.
        member_max_seconds: u64,
    },
    /// Incoming evidence descriptor's proof class disagrees with the selected member's proof class (`IC-05`, `PC-01`, `PC-03`).
    EvidenceProofClassMismatch {
        /// Input slot that failed admission (`PublisherProofInputSlot::Evidence`).
        slot: PublisherProofInputSlot,
        /// Selected member identifier.
        member: PublisherProofIdentifier,
        /// Expected proof class of the selected member.
        expected_proof_class: ClaimProofClassIdentifier,
        /// Actual proof class carried by the evidence form descriptor.
        actual_proof_class: ClaimProofClassIdentifier,
    },
    /// Incoming evidence descriptor's purpose and required authority posture disagree with the stage plan (`IC-05`, `PC-01`, `PC-02`, `PC-03`).
    EvidencePurposeMismatch {
        /// Input slot that failed admission (`PublisherProofInputSlot::Evidence`).
        slot: PublisherProofInputSlot,
        /// Expected proof purpose from the stage plan.
        expected_purpose: PublisherProofPurpose,
        /// Actual proof purpose carried by the evidence form descriptor.
        actual_purpose: PublisherProofPurpose,
        /// Expected deployment authority posture from the stage plan.
        expected_authority_posture: DeploymentAuthorityPosture,
        /// Actual deployment authority posture required by the evidence form descriptor.
        actual_authority_posture: DeploymentAuthorityPosture,
    },
    /// Incoming evidence descriptor's principal identifier form disagrees with the stage plan (`IC-05`, `PC-01`, `PC-03`).
    EvidencePrincipalFormMismatch {
        /// Input slot that failed admission (`PublisherProofInputSlot::Evidence`).
        slot: PublisherProofInputSlot,
        /// Expected principal identifier form from the stage plan.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual principal identifier form carried by the evidence form descriptor.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Incoming evidence form descriptor is not declared in the member declaration's `accepted_evidence_forms` set (`IC-05`).
    UndeclaredEvidenceForm {
        /// Input slot that failed admission (`PublisherProofInputSlot::Evidence`).
        slot: PublisherProofInputSlot,
        /// Selected member identifier.
        member: PublisherProofIdentifier,
        /// Undeclared evidence form descriptor that was refused.
        evidence_form: PublisherProofEvidenceFormDescriptor,
    },
}
