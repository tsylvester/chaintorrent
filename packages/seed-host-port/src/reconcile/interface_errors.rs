//! Secret-free validation, store-record integrity, post-invoke output-violation, telemetry projection, and move-only [`SeedHostReconcileError`] types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalKind,
    RecoveredSingleUseSlotSummary,
};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    SeedHostIdentifier, SeedHostOperationKind, SeedHostOutputForm, SeedHostOutputSlot,
};
use crate::error::{SeedHostBoundaryError, SeedHostDisposition, SeedHostError};
use crate::port::SeedHostLeaseContext;

use super::interface_identifiers::{
    SeedHostReconcileDomain, SeedHostReconcileErrorKind, SeedHostReconcileFailureDisposition,
    SeedHostReconcileOutputViolationKind, SeedHostStoreRecordIntegrityKind,
};

/// Secret-free uniquely owned thread-safe validation error for reconciliation identifiers and pre-store parameter checks (`XA-03`, `SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostReconcileValidationError {
    /// Boundary text matched no canonical lowercase snake-case spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: SeedHostReconcileDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no variant in `domain` (including `0_u8`).
    UnknownWireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: SeedHostReconcileDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Non-irreversible read-only operation (`ChallengeCustody` or `InspectArchive`) has zero stage-lease custody to reconcile.
    ReadOnlyOperationNotReconcilable {
        /// Refused read-only [`SeedHostOperationKind`].
        operation: SeedHostOperationKind,
    },
    /// Enclosing `SagaRun` key scope occupies `SagaRuns` rather than `StageLeasesAndOutcomes`.
    SagaRunKeyScopeForbidden {
        /// Refused [`IdempotencyScopeKind`].
        scope_kind: IdempotencyScopeKind,
    },
    /// Caller-supplied `execution_context.call_started_at_unix_millis` was strictly below `MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
    ZeroReconcileStartTimestamp,
    /// `expected_outcome_form` declared a single-use or at-rest-encrypted output slot forbidden for public multi-use `SeedHostOutput`.
    SingleUseOrEncryptedOutcomeOutputForbidden {
        /// Offending zero-based output slot index.
        slot_index: u16,
        /// Forbidden single-use or at-rest-encrypted [`OutputSlotCustodyMode`].
        custody_mode: OutputSlotCustodyMode,
    },
    /// `seed_host_input_form.single_use_ticket_form()` carried a secret form, unsupported public material kind, or invalid `DeploymentId` byte width.
    InvalidSingleUseTicketDescriptor {
        /// Rejected [`SingleUseFormDescriptor`].
        ticket_form: SingleUseFormDescriptor,
    },
}

/// Secret-free durable store-record integrity error exposing only form-descriptor custody slot summaries (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostStoreRecordIntegrityError {
    /// Target stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Newly issued authoritative [`FencingToken`] on `ReclaimedInFlight` integrity failures, or `None` on non-reclaimed responses.
    pub active_fencing_token: Option<FencingToken>,
    /// Closed store-record integrity violation classification.
    pub integrity_kind: SeedHostStoreRecordIntegrityKind,
    /// Form-descriptor-only custody slot summaries in encounter order with zero raw secret or single-use payload bytes.
    pub custodied_slot_summaries: Vec<RecoveredSingleUseSlotSummary>,
    /// Optional unchanged upstream boundary-validation or receipt-decode error.
    pub boundary_source: Option<SeedHostBoundaryError>,
}

/// Secret-free post-invoke `SeedHostOutput` form, custody-state, retention, scope, or receipt violation (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostReconcileOutputViolation {
    /// Target stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Selected [`SeedHostIdentifier`] whose port emitted the violating output.
    pub member_id: SeedHostIdentifier,
    /// Reclaimed [`SeedHostLeaseContext`] under which `ISeedHostPort::invoke` executed.
    pub lease_context: SeedHostLeaseContext,
    /// Pre-store accepted [`SeedHostOutputForm`] computed by `accept_seed_host`.
    pub expected_output_form: SeedHostOutputForm,
    /// Closed post-invoke output violation classification.
    pub violation_kind: SeedHostReconcileOutputViolationKind,
    /// Optional offending [`SeedHostOutputSlot`].
    pub slot: Option<SeedHostOutputSlot>,
    /// Optional unchanged upstream receipt-decode [`SeedHostBoundaryError`].
    pub boundary_source: Option<SeedHostBoundaryError>,
}

/// Secret-free structured telemetry projection emitted by [`SeedHostReconcileError::instrumentation_summary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostReconcileErrorInstrumentationView {
    /// Closed failure disposition governing retry, replay, or escalation routing.
    pub failure_disposition: SeedHostReconcileFailureDisposition,
    /// Closed discriminant identifying the active [`SeedHostReconcileError`] variant.
    pub error_kind: SeedHostReconcileErrorKind,
    /// `true` solely when `failure_disposition == SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired`.
    pub requires_operator_escalation: bool,
    /// Optional attributed [`SeedHostIdentifier`].
    pub seed_host_member: Option<SeedHostIdentifier>,
    /// Optional attributed [`SeedHostOperationKind`].
    pub seed_host_operation: Option<SeedHostOperationKind>,
    /// Optional underlying [`SeedHostDisposition`] on `SeedHostPort` failures.
    pub seed_host_disposition: Option<SeedHostDisposition>,
    /// Optional attributed [`IdempotencyStoreIdentifier`] on `IdempotencyStore` failures.
    pub store_member: Option<IdempotencyStoreIdentifier>,
    /// Optional underlying [`IdempotencyStoreDisposition`] on `IdempotencyStore` failures.
    pub store_disposition: Option<IdempotencyStoreDisposition>,
    /// Optional underlying [`IdempotencyStoreRefusalKind`] on `IdempotencyStore` protocol refusals.
    pub store_refusal_kind: Option<IdempotencyStoreRefusalKind>,
    /// Optional [`SeedHostStoreRecordIntegrityKind`] on `StoreRecordIntegrity` failures.
    pub integrity_kind: Option<SeedHostStoreRecordIntegrityKind>,
    /// Optional [`SeedHostReconcileOutputViolationKind`] on `EmittedOutputViolation` failures.
    pub output_violation_kind: Option<SeedHostReconcileOutputViolationKind>,
    /// Optional offending [`SeedHostOutputSlot`].
    pub rejected_output_slot: Option<SeedHostOutputSlot>,
}

/// Move-only uniquely owned thread-safe error returned by [`super::reconcile_seed_host`] carrying callee errors unchanged (`XA-03`, `SW-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, SW-03@v3, BRANCH-ERROR-DISPOSITION-AND-ESCALATION-CLASSIFICATION, BRANCH-ERROR-OPAQUE-MEMBER-SOURCE-DOWNCAST, BRANCH-ERROR-OUTER-EQUALITY-FORMATTING-AND-SOURCE
/// // Contract: SeedHostReconcileError classifies failure dispositions, projects secret-free telemetry summaries, downcasts opaque SeedHostPort member errors by reference, implements outer PartialEq and secret-free Display, and chains std::error::Error::source.
/// // Arrange: two matching SeedHostReconcileError::SeedHostPort instances wrapping a custom thread-safe adapter error under AmbiguousInFlightFailure.
/// // Act: inspect error_kind(), failure_disposition(), requires_operator_escalation(), instrumentation_summary(), downcast_seed_host_member_source(), Display formatting, PartialEq, and Error::source().
/// // Assert: error_kind is SeedHostPort, disposition is RetryableInFlightOrTransient without escalation, telemetry view matches whole expected projection, downcast recovers exact adapter error, Display formats token and message, outer PartialEq holds, and Error::source() exposes SeedHostError.
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
///
/// use boundary_wrappers::idempotency_primitives::FencingToken;
/// use seed_host_port::declaration::{
///     SEED_HOST_DEDUPLICATION_ID_BYTES, SeedHostDeduplicationIdentity,
///     SeedHostDeduplicationIdentityConstructorParams, SeedHostIdentifier, SeedHostOperationKind,
/// };
/// use seed_host_port::error::{
///     SeedHostDisposition, SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams,
///     SeedHostInfallibleCause, SeedHostPostOrInFlightDisposition,
/// };
/// use seed_host_port::port::SeedHostLeaseContext;
/// use seed_host_port::reconcile::{
///     SeedHostReconcileError, SeedHostReconcileErrorInstrumentationView,
///     SeedHostReconcileErrorKind, SeedHostReconcileFailureDisposition,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// struct DocAdapterError(&'static str);
/// impl Display for DocAdapterError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         f.write_str(self.0)
///     }
/// }
/// impl Error for DocAdapterError {}
///
/// // Arrange
/// let dedup = SeedHostDeduplicationIdentity::try_new(
///     SeedHostDeduplicationIdentityConstructorParams {
///         bytes: [0x33_u8; SEED_HOST_DEDUPLICATION_ID_BYTES],
///     },
/// )?;
/// let lease_context = SeedHostLeaseContext {
///     fencing_token: FencingToken::initial(),
///     deduplication_identity: dedup,
/// };
/// let port_error = SeedHostError::new(SeedHostErrorParams {
///     operation: Some(SeedHostOperationKind::PinCustody),
///     cause: SeedHostInfallibleCause::from_member_source(
///         SeedHostIdentifier::Owned,
///         DocAdapterError("timeout"),
///         SeedHostDispositionCustody::PostOrInFlight {
///             disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
///         },
///     ),
/// });
/// let reconcile_error = SeedHostReconcileError::SeedHostPort {
///     lease_context,
///     source: Box::new(port_error),
/// };
///
/// let expected_port_error = SeedHostError::new(SeedHostErrorParams {
///     operation: Some(SeedHostOperationKind::PinCustody),
///     cause: SeedHostInfallibleCause::from_member_source(
///         SeedHostIdentifier::Owned,
///         DocAdapterError("timeout"),
///         SeedHostDispositionCustody::PostOrInFlight {
///             disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
///         },
///     ),
/// });
/// let expected_reconcile_error = SeedHostReconcileError::SeedHostPort {
///     lease_context,
///     source: Box::new(expected_port_error),
/// };
///
/// // Act
/// let summary = reconcile_error.instrumentation_summary();
/// let downcast = reconcile_error.downcast_seed_host_member_source::<DocAdapterError>();
/// let rendered = reconcile_error.to_string();
/// let chained = reconcile_error
///     .source()
///     .and_then(|s| s.downcast_ref::<SeedHostError>());
///
/// // Assert
/// assert_eq!(reconcile_error.error_kind(), SeedHostReconcileErrorKind::SeedHostPort);
/// assert_eq!(
///     reconcile_error.failure_disposition(),
///     SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient
/// );
/// assert!(!reconcile_error.requires_operator_escalation());
/// assert_eq!(
///     summary,
///     SeedHostReconcileErrorInstrumentationView {
///         failure_disposition: SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient,
///         error_kind: SeedHostReconcileErrorKind::SeedHostPort,
///         requires_operator_escalation: false,
///         seed_host_member: Some(SeedHostIdentifier::Owned),
///         seed_host_operation: Some(SeedHostOperationKind::PinCustody),
///         seed_host_disposition: Some(SeedHostDisposition::AmbiguousInFlightFailure),
///         store_member: None,
///         store_disposition: None,
///         store_refusal_kind: None,
///         integrity_kind: None,
///         output_violation_kind: None,
///         rejected_output_slot: None,
///     }
/// );
/// assert_eq!(downcast, Some(&DocAdapterError("timeout")));
/// assert!(rendered.contains("fencing_token=1"));
/// assert!(rendered.contains("timeout"));
/// assert_eq!(chained, expected_reconcile_error.seed_host_error());
/// assert_eq!(reconcile_error, expected_reconcile_error);
/// # Ok::<(), Box<dyn Error>>(())
/// ```
pub enum SeedHostReconcileError {
    /// Target `SeedHostIdentifier` was absent from `deps.seed_hosts` or paired with a mismatched `SeedHostDeclaration::member_id`.
    UnselectedMember {
        /// Requested target [`SeedHostIdentifier`].
        identifier: SeedHostIdentifier,
        /// Miskeyed declaration's [`SeedHostIdentifier`], or `None` when absent from `deps.seed_hosts`.
        declared_member_id: Option<SeedHostIdentifier>,
    },
    /// Pre-store reconciliation validation refusal.
    Validation(SeedHostReconcileValidationError),
    /// Pre-store `accept_seed_host` composition refusal carried unchanged.
    Acceptance(SeedHostCompositionRefusal),
    /// Propagated `idempotency-store-port` error carried unchanged.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Corrupted or inconsistent durable idempotency-store record requiring operator escalation.
    StoreRecordIntegrity(Box<SeedHostStoreRecordIntegrityError>),
    /// Propagated `ISeedHostPort::invoke` error carried unchanged alongside its reclaimed [`SeedHostLeaseContext`].
    SeedHostPort {
        /// Reclaimed [`SeedHostLeaseContext`] supplied to `ISeedHostPort::invoke`.
        lease_context: SeedHostLeaseContext,
        /// Unchanged boxed [`SeedHostError`] returned by the seed-host port.
        source: Box<SeedHostError>,
    },
    /// Post-invoke `SeedHostOutput` form, state, retention, scope, or receipt conformance violation requiring operator escalation.
    EmittedOutputViolation(Box<SeedHostReconcileOutputViolation>),
}
