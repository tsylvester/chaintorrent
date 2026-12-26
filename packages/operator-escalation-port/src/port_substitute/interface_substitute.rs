//! Stateful in-memory [`OperatorEscalationPortSubstitute`], recorded-incident and snapshot records, constructor and control/clock/snapshot parameter types, and internal mutex-guarded storage types for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementOutcome, StageIdempotencyKey,
};
use idempotency_store_port::declaration::RetentionAndLeasePolicy;

use crate::declaration::{
    DegradedDependencyKind, EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProduct, OperatorEscalationAlertView, OperatorEscalationIncidentKind,
    OperatorEscalationMemberDeclaration, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProduct, OperatorEscalationReceiptView, OperatorRecoveryAction,
};
use crate::reconcile::EscalationDigestKeyMaterial;

use super::interface_contract::OperatorEscalationSubstituteSubjectFactory;
use super::interface_identifiers_and_errors::OperatorEscalationSubstituteState;

pub(super) struct StoredInFlightEscalation {
    pub(super) active_fencing_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) alert_form: OperatorEscalationAlertFormDescriptor,
    pub(super) alert_product: OperatorEscalationAlertProduct,
    pub(super) alert_view: OperatorEscalationAlertView,
}

pub(super) struct StoredObservedFailure {
    pub(super) settled_fencing_token: FencingToken,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) alert_form: OperatorEscalationAlertFormDescriptor,
    pub(super) outcome: ObservedSettlementOutcome,
}

pub(super) enum StoredEscalationEntry {
    InFlight(Box<StoredInFlightEscalation>),
    Recorded(Box<RecordedEscalatedIncident>),
    ObservedFailure(Box<StoredObservedFailure>),
}

pub(super) struct SubstituteEscalationState {
    pub(super) active_state: OperatorEscalationSubstituteState,
    pub(super) current_unix_millis: u64,
    pub(super) last_issued_fencing_token: Option<FencingToken>,
    pub(super) entries: BTreeMap<StageIdempotencyKey, StoredEscalationEntry>,
}

pub(super) type BoxedEscalationError = Box<crate::error::OperatorEscalationError>;
pub(super) type InternalEscalateReturn =
    Result<crate::port::OperatorEscalationOutput, BoxedEscalationError>;
pub(super) type InternalReconcileReturn =
    Result<crate::port::ReconcileIncidentOutput, BoxedEscalationError>;
pub(super) type InternalFencingResult = Result<FencingToken, BoxedEscalationError>;
pub(super) type InternalDeadlineResult = Result<u64, BoxedEscalationError>;
pub(super) type InternalObservedOutcomeResult =
    Result<ObservedSettlementOutcome, BoxedEscalationError>;
pub(super) type InternalFingerprintResult = Result<InputFingerprint, BoxedEscalationError>;

/// Key-deduplicated escalated incident record persisted in [`OperatorEscalationPortSubstitute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedEscalatedIncident {
    /// Escalation stage, run, inner-call, finalizer, or compensation [`StageIdempotencyKey`].
    pub idempotency_key: StageIdempotencyKey,
    /// Monotonic [`FencingToken`] under which the incident settled.
    pub settled_fencing_token: FencingToken,
    /// Keyed `64`-byte [`InputFingerprint`] of the recorded incident alert.
    pub alert_fingerprint: InputFingerprint,
    /// Accepted [`OperatorEscalationAlertFormDescriptor`] of the recorded alert.
    pub alert_form: OperatorEscalationAlertFormDescriptor,
    /// Sealed secret-free [`OperatorEscalationAlertProduct`] persisted by the substitute.
    pub alert_product: OperatorEscalationAlertProduct,
    /// Decoded secret-free [`OperatorEscalationAlertView`] persisted by the substitute.
    pub alert_view: OperatorEscalationAlertView,
    /// Emitted [`OperatorEscalationReceiptFormDescriptor`] paired with `alert_form`.
    pub receipt_form: OperatorEscalationReceiptFormDescriptor,
    /// Initial `NewlyRecorded` [`OperatorEscalationReceiptProduct`] sealed when the incident settled.
    pub initial_receipt_product: OperatorEscalationReceiptProduct,
    /// Initial `NewlyRecorded` [`OperatorEscalationReceiptView`] sealed when the incident settled.
    pub initial_receipt_view: OperatorEscalationReceiptView,
    /// Virtual-clock timestamp in Unix milliseconds when the incident settled.
    pub recorded_at_unix_millis: u64,
    /// Saturating count of idempotent deduplicated replay calls served after initial recording.
    pub replay_count: u32,
}

/// Secret-free diagnostic snapshot returned by [`OperatorEscalationPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorEscalationSubstituteSnapshot {
    /// Validated `Resumable` member declaration bound to the substitute.
    pub declaration: OperatorEscalationMemberDeclaration,
    /// Current active [`OperatorEscalationSubstituteState`].
    pub active_state: OperatorEscalationSubstituteState,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Configured in-flight lease duration in Unix milliseconds.
    pub lease_duration_millis: u64,
    /// Highest monotonic [`FencingToken`] issued so far, if any.
    pub last_issued_fencing_token: Option<FencingToken>,
    /// Count of currently unsettled in-flight lease entries.
    pub in_flight_lease_count: usize,
    /// Count of settled data-only [`ObservedSettlementOutcome`] entries.
    pub settled_observed_failure_count: usize,
    /// Deterministic ordered map of settled [`RecordedEscalatedIncident`] records matching optional filters.
    pub recorded_incidents: BTreeMap<StageIdempotencyKey, RecordedEscalatedIncident>,
}

/// Constructor parameters for [`OperatorEscalationPortSubstitute::try_new`] validating initial virtual clock and `KMAC256` digest-witness bounds.
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorEscalationPortSubstituteConstructorParams {
    /// Validated `Resumable` escalation member declaration.
    pub declaration: OperatorEscalationMemberDeclaration,
    /// Initial explicit outer-edge refusal or healthy operational state.
    pub initial_state: OperatorEscalationSubstituteState,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Lease and retention timing policy governing virtual-clock lease expiration.
    pub timing_policy: RetentionAndLeasePolicy,
    /// Deterministic `KMAC256` witness material used to fingerprint incoming alert products.
    pub digest_witness: EscalationDigestKeyMaterial,
    /// Explicit degraded outside dependency for member error attribution (`XA-04`).
    pub degraded_dependency: DegradedDependencyKind,
    /// Explicit non-bypass safe operator recovery action for member error attribution (`XA-04`).
    pub recovery_action: OperatorRecoveryAction,
}

/// Infallible constructor parameters for [`OperatorEscalationPortSubstitute::from_subject_factory`] reusing an already-validated [`OperatorEscalationSubstituteSubjectFactory`].
#[derive(Clone, PartialEq, Eq)]
pub struct EscalationSubstituteFromFactoryParams {
    /// Already-validated [`OperatorEscalationSubstituteSubjectFactory`] supplying validated witness, timing, and diagnostic context.
    pub factory: OperatorEscalationSubstituteSubjectFactory,
    /// Optional replacement [`OperatorEscalationMemberDeclaration`] overriding the factory's declaration.
    pub declaration_override: Option<OperatorEscalationMemberDeclaration>,
    /// Initial explicit outer-edge refusal or healthy operational state.
    pub initial_state: OperatorEscalationSubstituteState,
    /// Validated nonzero initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: NonZeroU64,
}

/// Control parameters for [`OperatorEscalationPortSubstitute::transition_service_state`] and [`super::IOperatorEscalationPortContractController::transition_subject_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionEscalationSubstituteStateParams {
    /// Target [`OperatorEscalationSubstituteState`] active for subsequent calls.
    pub target_state: OperatorEscalationSubstituteState,
}

/// Fieldless invocation payload for [`OperatorEscalationPortSubstitute::transition_service_state`] and [`super::IOperatorEscalationPortContractController::transition_subject_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionEscalationSubstituteStatePayload;

/// State transition outcome returned by [`OperatorEscalationPortSubstitute::transition_service_state`] and [`super::IOperatorEscalationPortContractController::transition_subject_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationSubstituteStateTransitioned {
    /// Previous active [`OperatorEscalationSubstituteState`] before transition.
    pub previous_state: OperatorEscalationSubstituteState,
    /// Newly active [`OperatorEscalationSubstituteState`] after transition.
    pub active_state: OperatorEscalationSubstituteState,
}

/// Control parameters for [`OperatorEscalationPortSubstitute::advance_virtual_clock`] and [`super::IOperatorEscalationPortContractController::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceEscalationSubstituteClockParams {
    /// Deterministic virtual-clock advance delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`OperatorEscalationPortSubstitute::advance_virtual_clock`] and [`super::IOperatorEscalationPortContractController::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceEscalationSubstituteClockPayload;

/// Virtual-clock advance confirmation returned by [`OperatorEscalationPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationSubstituteClockAdvanced {
    /// Virtual-clock Unix timestamp in milliseconds before advancing.
    pub previous_unix_millis: u64,
    /// Virtual-clock Unix timestamp in milliseconds after advancing.
    pub current_unix_millis: u64,
}

/// Control parameters for [`OperatorEscalationPortSubstitute::inspect_snapshot`] projecting optional incident-kind and protocol-profile filtered incidents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectEscalationSubstituteParams {
    /// Optional [`OperatorEscalationIncidentKind`] filter.
    pub incident_kind_filter: Option<OperatorEscalationIncidentKind>,
    /// Optional [`EscalationProtocolProfile`] filter.
    pub protocol_profile_filter: Option<EscalationProtocolProfile>,
}

/// Fieldless invocation payload for [`OperatorEscalationPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectEscalationSubstitutePayload;

/// Stateful in-memory [`crate::port::IOperatorEscalationPort`] substitute synchronizing key-deduplicated incident records, monotonic [`FencingToken`] in-flight leases, and data-only [`ObservedSettlementOutcome`] records under one `std::sync::Mutex`.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, BRANCH-SETUP-VALID, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-INSPECT-SNAPSHOT-FILTERED-OR-ALL, BRANCH-ESCALATE-COMMIT-INCIDENT-AND-POST-COMMIT-OUTCOME@v3, BRANCH-ESCALATE-SETTLED-REPLAY-OR-REPLAYED-FAILURE@v3
/// // Contract: OperatorEscalationPortSubstitute initializes via try_new, commits Fresh alerts as NewlyRecorded, deduplicates ResumeByKey replays, transitions service states, advances virtual time, and reports secret-free snapshots.
/// // Arrange: valid OperatorEscalationPortSubstituteConstructorParams, HostOnly UnresolvableLease plan parameters, and matching Fresh and ResumeByKey escalation payloads.
/// // Act: construct substitute via try_new, escalate Fresh, replay ResumeByKey, advance virtual clock by 500ms, transition to ChannelUnavailableBeforeEffect, and inspect snapshot.
/// // Assert: Fresh returns NewlyRecorded, ResumeByKey returns DeduplicatedReplay, current_unix_millis advanced by 500ms, active_state equals ChannelUnavailableBeforeEffect, and snapshot records 1 incident with replay_count 1.
/// use std::future::Future;
/// use std::pin::pin;
/// use std::task::{Context, Poll, Waker};
/// use operator_escalation_port::declaration::{
///     EscalationRecordDisposition, OperatorEscalationReceiptProductReceiptParamsOverrides,
///     build_operator_escalation_receipt_product_receipt_params,
/// };
/// use operator_escalation_port::port::{
///     EscalateIncidentParamsOverrides, EscalateIncidentPayloadOverrides,
///     IOperatorEscalationPort, OperatorEscalationInvocationEnvelope,
///     build_escalate_incident_params, build_escalate_incident_payload,
/// };
/// use operator_escalation_port::port_substitute::{
///     AdvanceEscalationSubstituteClockParamsOverrides,
///     AdvanceEscalationSubstituteClockPayloadOverrides,
///     InspectEscalationSubstituteParamsOverrides, InspectEscalationSubstitutePayloadOverrides,
///     OperatorEscalationPortSubstitute,
///     OperatorEscalationPortSubstituteConstructorParamsOverrides,
///     OperatorEscalationSubstituteState, TransitionEscalationSubstituteStateParamsOverrides,
///     TransitionEscalationSubstituteStatePayloadOverrides,
///     build_advance_escalation_substitute_clock_params,
///     build_advance_escalation_substitute_clock_payload,
///     build_inspect_escalation_substitute_params, build_inspect_escalation_substitute_payload,
///     build_operator_escalation_port_substitute_constructor_params,
///     build_transition_escalation_substitute_state_params,
///     build_transition_escalation_substitute_state_payload,
/// };
///
/// // Arrange
/// let sub_params = build_operator_escalation_port_substitute_constructor_params(
///     OperatorEscalationPortSubstituteConstructorParamsOverrides {
///         initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
/// let params = build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
/// let fresh_payload = build_escalate_incident_payload(EscalateIncidentPayloadOverrides::default());
/// let key = fresh_payload.idempotency_key;
/// let replay_payload = build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
///     idempotency_key: Some(key),
///     envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
/// });
/// let receipt_params = build_operator_escalation_receipt_product_receipt_params(
///     OperatorEscalationReceiptProductReceiptParamsOverrides::default(),
/// );
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
///
/// // Act
/// let sub = OperatorEscalationPortSubstitute::try_new(sub_params)?;
/// let fresh_out = match pin!(sub.escalate_incident(params, fresh_payload)).as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => unreachable!("substitute returns ready future"),
/// };
/// let replay_out = match pin!(sub.escalate_incident(params, replay_payload))
///     .as_mut()
///     .poll(&mut cx)
/// {
///     Poll::Ready(res) => res?,
///     Poll::Pending => unreachable!("substitute returns ready future"),
/// };
/// let clock_advanced = sub.advance_virtual_clock(
///     build_advance_escalation_substitute_clock_params(
///         AdvanceEscalationSubstituteClockParamsOverrides {
///             delta_millis: Some(500),
///         },
///     ),
///     build_advance_escalation_substitute_clock_payload(
///         AdvanceEscalationSubstituteClockPayloadOverrides,
///     ),
/// )?;
/// let transitioned = sub.transition_service_state(
///     build_transition_escalation_substitute_state_params(
///         TransitionEscalationSubstituteStateParamsOverrides {
///             target_state: Some(OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect),
///         },
///     ),
///     build_transition_escalation_substitute_state_payload(
///         TransitionEscalationSubstituteStatePayloadOverrides,
///     ),
/// );
/// let snapshot = sub.inspect_snapshot(
///     build_inspect_escalation_substitute_params(
///         InspectEscalationSubstituteParamsOverrides::default(),
///     ),
///     build_inspect_escalation_substitute_payload(InspectEscalationSubstitutePayloadOverrides),
/// );
///
/// // Assert
/// let fresh_view = fresh_out.acknowledgement_receipt.decode_receipt(receipt_params)?;
/// let replay_view = replay_out.acknowledgement_receipt.decode_receipt(receipt_params)?;
/// assert_eq!(fresh_view.record_disposition, EscalationRecordDisposition::NewlyRecorded);
/// assert_eq!(replay_view.record_disposition, EscalationRecordDisposition::DeduplicatedReplay);
/// assert_eq!(clock_advanced.current_unix_millis, 1_700_000_000_500);
/// assert_eq!(
///     transitioned.active_state,
///     OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect
/// );
/// assert_eq!(snapshot.recorded_incidents.len(), 1);
/// assert_eq!(snapshot.recorded_incidents[&key].replay_count, 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct OperatorEscalationPortSubstitute {
    pub(super) declaration: OperatorEscalationMemberDeclaration,
    pub(super) timing_policy: RetentionAndLeasePolicy,
    pub(super) digest_witness: EscalationDigestKeyMaterial,
    pub(super) degraded_dependency: DegradedDependencyKind,
    pub(super) recovery_action: OperatorRecoveryAction,
    pub(super) shared_state: Arc<Mutex<SubstituteEscalationState>>,
}
