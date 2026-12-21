//! Public closed identifiers, boundary admission error, and boxed host-settlement observation sums for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedServiceSettlement;

use crate::declaration::{RedirectOutput, RedirectValidatedOutputView};

#[cfg(doc)]
use super::interface_port::IRedirectPort;
use super::interface_port::RedirectPortValidationError;

/// Closed identifier naming every unit identifier domain in [`super`] for typed admission refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectPortDomain {
    /// The [`RedirectPortDomain`] domain itself (`"domain"`, tag `1`).
    Domain,
    /// The [`RedirectSettlementObservationKind`] domain (`"observation_kind"`, tag `2`).
    ObservationKind,
}

/// Two-arm boundary admission outcome for [`RedirectPortDomain`].
pub type RedirectPortDomainReturn = Result<RedirectPortDomain, RedirectPortAdmissionError>;

/// Closed identifier classifying host configuration reconciliation observations for instrumentation events and diagnostics (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG
/// // Contract: RedirectSettlementObservationKind round-trips canonical snake-case names and nonzero tags and fails closed on unknown names or tag 0.
/// // Arrange: CommittedOutput alongside an unknown name "host_drift" and reserved tag 0_u8.
/// // Act: admit via from_name and from_tag for both valid and invalid inputs.
/// // Assert: valid spelling and tag return Ok(CommittedOutput), while invalid inputs return typed RedirectPortAdmissionError values.
/// use redirect_port::port::{
///     RedirectPortAdmissionError, RedirectPortDomain, RedirectSettlementObservationKind,
/// };
///
/// // Arrange
/// let kind = RedirectSettlementObservationKind::CommittedOutput;
///
/// // Act
/// let by_name = RedirectSettlementObservationKind::from_name(kind.name())?;
/// let by_tag = RedirectSettlementObservationKind::from_tag(kind.tag())?;
/// let bad_name = RedirectSettlementObservationKind::from_name("host_drift");
/// let bad_tag = RedirectSettlementObservationKind::from_tag(0_u8);
///
/// // Assert
/// assert_eq!(by_name, RedirectSettlementObservationKind::CommittedOutput);
/// assert_eq!(by_tag, RedirectSettlementObservationKind::CommittedOutput);
/// assert_eq!(
///     bad_name,
///     Err(RedirectPortAdmissionError::UnrecognizedIdentifierName {
///         domain: RedirectPortDomain::ObservationKind,
///         unrecognized_name: "host_drift".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_tag,
///     Err(RedirectPortAdmissionError::OutOfRangeIdentifierTag {
///         domain: RedirectPortDomain::ObservationKind,
///         tag: 0_u8,
///     })
/// );
/// # Ok::<(), RedirectPortAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectSettlementObservationKind {
    /// Target configuration scope holds zero recorded mutation for the queried key (`"unapplied_on_host"`, tag `1`).
    UnappliedOnHost,
    /// Target configuration scope settled as a restorable [`RedirectOutput`] (`"committed_output"`, tag `2`).
    CommittedOutput,
    /// Target configuration scope yielded an objective non-output [`ObservedServiceSettlement`] fact (`"observed_service_state"`, tag `3`).
    ObservedServiceState,
}

/// Two-arm boundary admission outcome for [`RedirectSettlementObservationKind`].
pub type RedirectSettlementObservationKindReturn =
    Result<RedirectSettlementObservationKind, RedirectPortAdmissionError>;

/// Secret-free boundary admission error returned when text or `u8` tag decoding fails for a closed identifier in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectPortAdmissionError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: RedirectPortDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` tag was reserved zero (`0_u8`) or exceeded `domain`'s declared tag ceiling.
    OutOfRangeIdentifierTag {
        /// Closed identifier domain that rejected `tag`.
        domain: RedirectPortDomain,
        /// Rejected `u8` tag value.
        tag: u8,
    },
}

/// Boxed host-settlement observation returned by [`IRedirectPort::observe_settlement`] without mutating host files (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-OBSERVATION-UNAPPLIED-INSPECT-AND-VERIFY, BRANCH-OBSERVATION-OBSERVED-SERVICE-STATE-INSPECT-AND-VERIFY
/// // Contract: RedirectSettlementObservation inspects kind/borrows and verifies UnappliedOnHost and ObservedServiceState observations into RedirectValidatedObservationView.
/// // Arrange: an UnappliedOnHost observation, an ObservedServiceState observation carrying NoEffectObserved, and expected RedirectOutputSlotForms.
/// // Act: inspect kind(), committed_output(), observed_service_state(), and call verify_receipt on both observations.
/// // Assert: both observations project matching kinds, borrows, and validated observation views.
/// use boundary_wrappers::idempotency_primitives::{
///     ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
///     ObservedSettlementFactKind,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::merkle_commitment::MerkleCodecKind;
/// use redirect_port::declaration::{
///     RedirectBackupPolicy, RedirectIdentifier, RedirectOperationKind, RedirectOutputSlotForms,
///     RedirectOutputSlotFormsParams, RedirectPresentRootForm, RedirectScopeForm,
///     RedirectScopedBindingForm,
/// };
/// use redirect_port::port::{
///     RedirectSettlementObservation, RedirectSettlementObservationKind,
///     RedirectValidatedObservationView,
/// };
///
/// // Arrange
/// let scope_form = RedirectScopeForm {
///     member: RedirectIdentifier::Npm,
///     scoped_binding: RedirectScopedBindingForm::User,
///     backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     applied_config_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
/// };
/// let expected_forms = RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
///     operation: RedirectOperationKind::BackupAndApply,
///     scope_form,
/// });
/// let unapplied = RedirectSettlementObservation::UnappliedOnHost;
/// let settlement = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
///     fact_kind: ObservedSettlementFactKind::NoEffectObserved,
///     observed_at_unix_millis: 1_700_000_001_000,
///     observed_fact_bytes: b"no_npmrc_change".to_vec(),
/// })?;
/// let service_state = RedirectSettlementObservation::ObservedServiceState(Box::new(settlement.clone()));
///
/// // Act
/// let unapplied_view = unapplied.verify_receipt(&expected_forms)?;
/// let service_view = service_state.verify_receipt(&expected_forms)?;
///
/// // Assert
/// assert_eq!(unapplied.kind(), RedirectSettlementObservationKind::UnappliedOnHost);
/// assert!(unapplied.committed_output().is_none());
/// assert!(unapplied.observed_service_state().is_none());
/// assert_eq!(unapplied_view, RedirectValidatedObservationView::UnappliedOnHost);
/// assert_eq!(
///     service_state.kind(),
///     RedirectSettlementObservationKind::ObservedServiceState
/// );
/// assert!(service_state.committed_output().is_none());
/// assert_eq!(service_state.observed_service_state(), Some(&settlement));
/// assert_eq!(
///     service_view,
///     RedirectValidatedObservationView::ObservedServiceState(Box::new(settlement))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectSettlementObservation {
    /// Zero recorded host configuration mutation observed for the queried idempotency key.
    UnappliedOnHost,
    /// Host configuration transition settled as a restorable [`RedirectOutput`].
    CommittedOutput(Box<RedirectOutput>),
    /// Host inspection observed an objective non-output [`ObservedServiceSettlement`] fact.
    ObservedServiceState(Box<ObservedServiceSettlement>),
}

/// Conformance-checked host-settlement observation view returned by [`RedirectSettlementObservation::verify_receipt`] (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectValidatedObservationView {
    /// Zero recorded host configuration mutation observed for the queried idempotency key.
    UnappliedOnHost,
    /// Conformance-checked settled [`RedirectValidatedOutputView`].
    CommittedOutput(Box<RedirectValidatedOutputView>),
    /// Objective non-output [`ObservedServiceSettlement`] fact preserved unchanged.
    ObservedServiceState(Box<ObservedServiceSettlement>),
}

/// Two-arm receipt-verification outcome returned by [`RedirectSettlementObservation::verify_receipt`].
pub type RedirectObservationReceiptReturn =
    Result<RedirectValidatedObservationView, RedirectPortValidationError>;
