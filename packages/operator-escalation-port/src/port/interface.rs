//! Dynamically dispatchable [`IOperatorEscalationPort`] trait and secret-free boundary input, invocation-envelope, output, parameter, payload, direct return-alias, and sendable future-alias types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};

use crate::declaration::{
    OperatorEscalationAlertProduct, OperatorEscalationPlanParams, OperatorEscalationReceiptProduct,
};
use crate::error::OperatorEscalationError;

/// Named boundary input object encapsulating the family's sole [`crate::declaration::OperatorEscalationInputSlot::IncidentAlert`] product (`XA-04@v2`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05@v2
/// // Contract: OperatorEscalationInput encapsulates a sealed secret-free OperatorEscalationAlertProduct that clones by value and decodes exclusively through decode_receipt.
/// // Arrange: valid StageIdempotencyKey, FencingToken, InputFingerprint, and HostProcessUnresolvableLease alert product.
/// // Act: wrap the alert product in OperatorEscalationInput, clone the boundary input, and decode incident_alert via decode_receipt.
/// // Assert: cloned input equals the original input, form_descriptor is HostProcessUnresolvableLease, and decoded recovery_action is InspectStoreRootPermissions.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::KeyedDigest;
/// use operator_escalation_port::declaration::{
///     CORRELATION_ID_BYTE_LENGTH, CustodiedMaterialSummary, DegradedDependencyKind,
///     EscalatedCapabilityKind, EscalatedDurableJobState, EscalationCompatibilityStatus,
///     EscalationDiagnosticContext, HostUnresolvableLeaseAlertView,
///     OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
///     OperatorEscalationAlertProductConstructorParams,
///     OperatorEscalationAlertProductReceiptParams, OperatorEscalationAlertView,
///     OperatorRecoveryAction, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use operator_escalation_port::port::OperatorEscalationInput;
///
/// // Arrange
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 1 })?;
/// let fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x33_u8; 64] },
/// })?;
/// let incident_alert = OperatorEscalationAlertProduct::try_new(
///     OperatorEscalationAlertProductConstructorParams {
///         form_descriptor: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
///         view: OperatorEscalationAlertView::HostProcessUnresolvableLease(
///             HostUnresolvableLeaseAlertView {
///                 diagnostic: EscalationDiagnosticContext {
///                     idempotency_key: key,
///                     fencing_token: token,
///                     input_fingerprint: fingerprint,
///                     escalated_at_unix_millis: 1_700_000_005_000,
///                     attempt_count: 2,
///                     observed_settlement_fact: None,
///                     failed_capability: EscalatedCapabilityKind::FilesystemCommit,
///                     degraded_dependency: DegradedDependencyKind::LocalFilesystem,
///                     compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///                     durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
///                     recovery_action: OperatorRecoveryAction::InspectStoreRootPermissions,
///                     custodied_material: CustodiedMaterialSummary {
///                         custodied_secret_form: None,
///                         custodied_single_use_form: None,
///                         content_commitment: None,
///                     },
///                 },
///             },
///         ),
///     },
/// )?;
///
/// // Act
/// let input = OperatorEscalationInput { incident_alert };
/// let cloned = input.clone();
/// let decoded = cloned.incident_alert.decode_receipt(
///     OperatorEscalationAlertProductReceiptParams {
///         accepted_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(cloned, input);
/// assert_eq!(
///     cloned.incident_alert.form_descriptor(),
///     OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease
/// );
/// assert_eq!(
///     decoded.diagnostic().recovery_action,
///     OperatorRecoveryAction::InspectStoreRootPermissions
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationInput {
    /// Sealed secret-free incident-alert boundary product for [`crate::declaration::OperatorEscalationInputSlot::IncidentAlert`].
    pub incident_alert: OperatorEscalationAlertProduct,
}

/// Closed invocation envelope distinguishing a fresh incident alert from key-only `Resumable` replay or crash-recovery resumption.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OperatorEscalationInvocationEnvelope {
    /// Fresh incident escalation carrying [`OperatorEscalationInput`].
    Fresh(OperatorEscalationInput),
    /// Key-only resumption replaying or completing an already-custodied escalation by [`StageIdempotencyKey`].
    ResumeByKey,
}

/// Named boundary output object wrapping the secret-free acknowledgement receipt product (`XA-04@v2`, `RO-05@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationOutput {
    /// Sealed secret-free acknowledgement receipt product matching [`OperatorEscalationPlanParams::expected_receipt_form`].
    pub acknowledgement_receipt: OperatorEscalationReceiptProduct,
}

/// Admitted stage control parameters consumed by [`IOperatorEscalationPort::escalate_incident`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalateIncidentParams {
    /// Admitted stage plan parameters fixing expected alert and acknowledgement-receipt forms.
    pub plan_params: OperatorEscalationPlanParams,
}

/// Per-invocation execution context and envelope consumed by [`IOperatorEscalationPort::escalate_incident`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EscalateIncidentPayload {
    /// Clock-issued stage, run, inner-call, finalizer, or compensation [`StageIdempotencyKey`].
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh incident alert or key-only resumption envelope.
    pub envelope: OperatorEscalationInvocationEnvelope,
}

/// Direct two-arm family outcome returned by [`IOperatorEscalationPort::escalate_incident`].
pub type EscalateIncidentReturn = Result<OperatorEscalationOutput, OperatorEscalationError>;

/// Heap-allocated `Send` future returned by [`IOperatorEscalationPort::escalate_incident`].
pub type EscalateIncidentFuture<'a> =
    Pin<Box<dyn Future<Output = EscalateIncidentReturn> + Send + 'a>>;

/// Admitted stage control parameters consumed by [`IOperatorEscalationPort::reconcile_incident`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconcileIncidentParams {
    /// Admitted stage plan parameters fixing expected alert and acknowledgement-receipt forms.
    pub plan_params: OperatorEscalationPlanParams,
}

/// Lease-fenced reconciliation context and optional retry alert consumed by [`IOperatorEscalationPort::reconcile_incident`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReconcileIncidentPayload {
    /// Lapsed-record [`StageIdempotencyKey`] under reconciliation.
    pub idempotency_key: StageIdempotencyKey,
    /// Caller-held monotonic [`FencingToken`] for the active reconciliation lease.
    pub fencing_token: FencingToken,
    /// Pre-effect [`InputFingerprint`] recorded on the lapsed idempotency-store lease.
    pub expected_alert_fingerprint: InputFingerprint,
    /// Optional alert product (`None` for read-only sink lookup by key; `Some` to complete unrecorded delivery under `fencing_token`).
    pub retry_alert: Option<OperatorEscalationAlertProduct>,
}

/// Reconciliation outcome modeling an absent external-sink state (`None`) beside a recorded receipt (`Some`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReconcileIncidentOutput {
    /// Recorded acknowledgement receipt when present at or delivered to the sink, or `None` when no effect was observed.
    pub recorded_receipt: Option<OperatorEscalationReceiptProduct>,
}

/// Direct two-arm family outcome returned by [`IOperatorEscalationPort::reconcile_incident`].
pub type ReconcileIncidentReturn = Result<ReconcileIncidentOutput, OperatorEscalationError>;

/// Heap-allocated `Send` future returned by [`IOperatorEscalationPort::reconcile_incident`].
pub type ReconcileIncidentFuture<'a> =
    Pin<Box<dyn Future<Output = ReconcileIncidentReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable port trait surfacing secret-free unresolvable lapsed saga records and compensation failures across process boundaries (`XA-04@v2`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05@v2
/// // Contract: IOperatorEscalationPort dispatches dynamically as &dyn IOperatorEscalationPort, enforcing pre-decode slot acceptance, decoding via decode_receipt, stamping injected-clock recorded_at_unix_millis >= issued_at_unix_millis on expected_receipt_form receipts, and modeling absent reconciliation sinks via None.
/// // Arrange: a dyn-dispatched port implementer carrying injected clock timestamp 1_700_000_009_000, HostOnly UnresolvableLease plan parameters, a valid HostProcessUnresolvableLease alert product with issued_at 1_700_000_000_000 and escalated_at 1_700_000_005_000, and a mismatched HostProcessCompensationAlert product.
/// // Act: invoke escalate_incident on the matching Fresh alert, invoke escalate_incident on the mismatched alert form, and invoke reconcile_incident with retry_alert: None.
/// // Assert: matching escalation yields NewlyRecorded HostUnresolvableLeaseRecorded receipt stamped at injected clock 1_700_000_009_000 (>= issued_at), mismatched form yields whole-equal ValueRefusal ReceiptFormRefusal, and read-only lookup yields recorded_receipt: None.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::KeyedDigest;
/// use operator_escalation_port::declaration::{
///     CORRELATION_ID_BYTE_LENGTH, CompensationStepSummary, CustodiedMaterialSummary,
///     DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
///     EscalationCompatibilityStatus, EscalationDiagnosticContext, EscalationProtocolProfile,
///     EscalationRecordDisposition, HostCompensationAlertView, HostUnresolvableLeaseAlertView,
///     OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
///     OperatorEscalationAlertProductConstructorParams,
///     OperatorEscalationAlertProductReceiptParams, OperatorEscalationAlertView,
///     OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
///     OperatorEscalationInputSlot, OperatorEscalationPlanParams,
///     OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
///     OperatorEscalationReceiptProductConstructorParams,
///     OperatorEscalationReceiptProductReceiptParams, OperatorEscalationReceiptView,
///     OperatorRecoveryAction, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use operator_escalation_port::error::{
///     OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
///     OperatorEscalationTypedFailure,
/// };
/// use operator_escalation_port::port::{
///     EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
///     IOperatorEscalationPort, OperatorEscalationInput,
///     OperatorEscalationInvocationEnvelope, OperatorEscalationOutput,
///     ReconcileIncidentFuture, ReconcileIncidentOutput, ReconcileIncidentParams,
///     ReconcileIncidentPayload,
/// };
///
/// struct ExamplePort {
///     clock_unix_millis: u64,
/// }
///
/// impl IOperatorEscalationPort for ExamplePort {
///     fn escalate_incident<'a>(
///         &'a self,
///         params: EscalateIncidentParams,
///         payload: EscalateIncidentPayload,
///     ) -> EscalateIncidentFuture<'a> {
///         let recorded_at_unix_millis = self.clock_unix_millis;
///         Box::pin(async move {
///             let expected_alert_form = params.plan_params.expected_alert_form();
///             match payload.envelope {
///                 OperatorEscalationInvocationEnvelope::Fresh(input) => {
///                     let received_form = input.incident_alert.form_descriptor();
///                     if received_form != expected_alert_form {
///                         return Err(OperatorEscalationError::new(
///                             OperatorEscalationErrorParams {
///                                 failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
///                                     expected_slot: OperatorEscalationInputSlot::IncidentAlert,
///                                     received_form,
///                                     member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///                                 },
///                                 degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///                                 recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                                 idempotency_key: Some(payload.idempotency_key),
///                                 escalated_capability: None,
///                             },
///                         ));
///                     }
///                     let decoded = input
///                         .incident_alert
///                         .decode_receipt(OperatorEscalationAlertProductReceiptParams {
///                             accepted_form: expected_alert_form,
///                         })
///                         .map_err(|err| {
///                             OperatorEscalationError::new(OperatorEscalationErrorParams {
///                                 failure: OperatorEscalationTypedFailure::MemberSource {
///                                     disposition: OperatorEscalationDisposition::ValueRefusal,
///                                     source: Box::new(err),
///                                     member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///                                 },
///                                 degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///                                 recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                                 idempotency_key: Some(payload.idempotency_key),
///                                 escalated_capability: None,
///                             })
///                         })?;
///                     let diag = decoded.diagnostic();
///                     let receipt = OperatorEscalationReceiptProduct::try_new(
///                         OperatorEscalationReceiptProductConstructorParams {
///                             form_descriptor: params.plan_params.expected_receipt_form(),
///                             view: OperatorEscalationReceiptView {
///                                 idempotency_key: diag.idempotency_key,
///                                 fencing_token: diag.fencing_token,
///                                 alert_fingerprint: diag.input_fingerprint,
///                                 failed_capability: diag.failed_capability,
///                                 degraded_dependency: diag.degraded_dependency,
///                                 compatibility_status: diag.compatibility_status,
///                                 durable_job_state: diag.durable_job_state,
///                                 recovery_action: diag.recovery_action,
///                                 record_disposition: EscalationRecordDisposition::NewlyRecorded,
///                                 recorded_at_unix_millis,
///                             },
///                         },
///                     )
///                     .map_err(|err| {
///                         OperatorEscalationError::new(OperatorEscalationErrorParams {
///                             failure: OperatorEscalationTypedFailure::MemberSource {
///                                 disposition: OperatorEscalationDisposition::ValueRefusal,
///                                 source: Box::new(err),
///                                 member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///                             },
///                             degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///                             recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                             idempotency_key: Some(payload.idempotency_key),
///                             escalated_capability: Some(diag.failed_capability),
///                         })
///                     })?;
///                     Ok(OperatorEscalationOutput {
///                         acknowledgement_receipt: receipt,
///                     })
///                 }
///                 OperatorEscalationInvocationEnvelope::ResumeByKey => {
///                     Err(OperatorEscalationError::new(OperatorEscalationErrorParams {
///                         failure: OperatorEscalationTypedFailure::LiveLeaseConflict {
///                             member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///                         },
///                         degraded_dependency: DegradedDependencyKind::DurableStore,
///                         recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                         idempotency_key: Some(payload.idempotency_key),
///                         escalated_capability: None,
///                     }))
///                 }
///             }
///         })
///     }
///
///     fn reconcile_incident<'a>(
///         &'a self,
///         _params: ReconcileIncidentParams,
///         payload: ReconcileIncidentPayload,
///     ) -> ReconcileIncidentFuture<'a> {
///         Box::pin(async move {
///             match payload.retry_alert {
///                 None => Ok(ReconcileIncidentOutput {
///                     recorded_receipt: None,
///                 }),
///                 Some(_) => Ok(ReconcileIncidentOutput {
///                     recorded_receipt: None,
///                 }),
///             }
///         })
///     }
/// }
///
/// // Arrange
/// let example_port = ExamplePort {
///     clock_unix_millis: 1_700_000_009_000,
/// };
/// let port: &dyn IOperatorEscalationPort = &example_port;
/// let plan_params = OperatorEscalationPlanParams {
///     expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
///     expected_protocol_profile: EscalationProtocolProfile::HostOnly,
/// };
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let comp_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaCompensation,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 1 })?;
/// let fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x33_u8; 64] },
/// })?;
/// let custodied_material = CustodiedMaterialSummary {
///     custodied_secret_form: None,
///     custodied_single_use_form: None,
///     content_commitment: None,
/// };
/// let valid_alert = OperatorEscalationAlertProduct::try_new(
///     OperatorEscalationAlertProductConstructorParams {
///         form_descriptor: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
///         view: OperatorEscalationAlertView::HostProcessUnresolvableLease(
///             HostUnresolvableLeaseAlertView {
///                 diagnostic: EscalationDiagnosticContext {
///                     idempotency_key: stage_key,
///                     fencing_token: token,
///                     input_fingerprint: fingerprint,
///                     escalated_at_unix_millis: 1_700_000_005_000,
///                     attempt_count: 1,
///                     observed_settlement_fact: None,
///                     failed_capability: EscalatedCapabilityKind::FilesystemCommit,
///                     degraded_dependency: DegradedDependencyKind::LocalFilesystem,
///                     compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///                     durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
///                     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                     custodied_material,
///                 },
///             },
///         ),
///     },
/// )?;
/// let mismatched_alert = OperatorEscalationAlertProduct::try_new(
///     OperatorEscalationAlertProductConstructorParams {
///         form_descriptor: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
///         view: OperatorEscalationAlertView::HostProcessCompensationAlert(
///             HostCompensationAlertView {
///                 diagnostic: EscalationDiagnosticContext {
///                     idempotency_key: comp_key,
///                     fencing_token: token,
///                     input_fingerprint: fingerprint,
///                     escalated_at_unix_millis: 1_700_000_005_000,
///                     attempt_count: 1,
///                     observed_settlement_fact: None,
///                     failed_capability: EscalatedCapabilityKind::PackageManagerRedirect,
///                     degraded_dependency: DegradedDependencyKind::PackageToolchain,
///                     compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///                     durable_job_state: EscalatedDurableJobState::CompensationHalted,
///                     recovery_action: OperatorRecoveryAction::RevertPackageRedirectCleanly,
///                     custodied_material,
///                 },
///                 compensation_steps: vec![CompensationStepSummary {
///                     step_key: comp_key,
///                     fencing_token: token,
///                     failed_capability: EscalatedCapabilityKind::PackageManagerRedirect,
///                     observed_settlement_fact: None,
///                 }],
///             },
///         ),
///     },
/// )?;
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
///
/// // Act
/// let mut ok_fut = port.escalate_incident(
///     EscalateIncidentParams { plan_params },
///     EscalateIncidentPayload {
///         idempotency_key: stage_key,
///         envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
///             incident_alert: valid_alert,
///         }),
///     },
/// );
/// let mut refusal_fut = port.escalate_incident(
///     EscalateIncidentParams { plan_params },
///     EscalateIncidentPayload {
///         idempotency_key: stage_key,
///         envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
///             incident_alert: mismatched_alert,
///         }),
///     },
/// );
/// let mut reconcile_fut = port.reconcile_incident(
///     ReconcileIncidentParams { plan_params },
///     ReconcileIncidentPayload {
///         idempotency_key: stage_key,
///         fencing_token: token,
///         expected_alert_fingerprint: fingerprint,
///         retry_alert: None,
///     },
/// );
/// let ok_poll = ok_fut.as_mut().poll(&mut cx);
/// let refusal_poll = refusal_fut.as_mut().poll(&mut cx);
/// let reconcile_poll = reconcile_fut.as_mut().poll(&mut cx);
///
/// // Assert
/// let expected_receipt = OperatorEscalationReceiptProduct::try_new(
///     OperatorEscalationReceiptProductConstructorParams {
///         form_descriptor:
///             OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
///         view: OperatorEscalationReceiptView {
///             idempotency_key: stage_key,
///             fencing_token: token,
///             alert_fingerprint: fingerprint,
///             failed_capability: EscalatedCapabilityKind::FilesystemCommit,
///             degraded_dependency: DegradedDependencyKind::LocalFilesystem,
///             compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///             durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
///             recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///             record_disposition: EscalationRecordDisposition::NewlyRecorded,
///             recorded_at_unix_millis: 1_700_000_009_000,
///         },
///     },
/// )?;
/// let expected_refusal = OperatorEscalationError::new(OperatorEscalationErrorParams {
///     failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
///         expected_slot: OperatorEscalationInputSlot::IncidentAlert,
///         received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
///         member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///     },
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     idempotency_key: Some(stage_key),
///     escalated_capability: None,
/// });
/// assert_eq!(
///     ok_poll,
///     Poll::Ready(Ok(OperatorEscalationOutput {
///         acknowledgement_receipt: expected_receipt,
///     }))
/// );
/// if let Poll::Ready(Ok(ok_output)) = ok_poll {
///     assert_eq!(
///         ok_output.acknowledgement_receipt.form_descriptor(),
///         OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
///     );
///     let decoded_receipt = ok_output.acknowledgement_receipt.decode_receipt(
///         OperatorEscalationReceiptProductReceiptParams {
///             accepted_form:
///                 OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
///         },
///     )?;
///     assert_eq!(
///         decoded_receipt.record_disposition,
///         EscalationRecordDisposition::NewlyRecorded
///     );
///     assert_eq!(decoded_receipt.recorded_at_unix_millis, 1_700_000_009_000);
///     assert!(decoded_receipt.recorded_at_unix_millis >= stage_key.issued_at_unix_millis());
/// }
/// assert_eq!(refusal_poll, Poll::Ready(Err(expected_refusal)));
/// if let Poll::Ready(Err(ref refusal_err)) = refusal_poll {
///     assert_eq!(
///         refusal_err.disposition(),
///         OperatorEscalationDisposition::ValueRefusal
///     );
/// }
/// assert_eq!(
///     reconcile_poll,
///     Poll::Ready(Ok(ReconcileIncidentOutput {
///         recorded_receipt: None,
///     }))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IOperatorEscalationPort: Send + Sync {
    /// Escalates a fresh incident alert or resumes an already-custodied escalation by key under fixed three-slot arity.
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a>;

    /// Reconciles a lapsed escalation lease under caller-held fencing context and optional retry alert without re-acquiring a store lease.
    fn reconcile_incident<'a>(
        &'a self,
        params: ReconcileIncidentParams,
        payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a>;
}
