//! Public constants, closed reconciliation classification identifiers, four-slot standalone reconciliation aliases, and input collaborator/parameter/payload types for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::port::LapsedRecordFilter;

use crate::declaration::{
    LifecycleCommandProduct, LifecycleIdentifier, LifecycleMemberDeclaration,
    LifecycleOperationKind, LifecycleServiceRuntimeState, LifecycleStagePlanParams,
};
use crate::port::ILifecyclePort;

pub use super::interface_errors::{LifecycleReconcileError, LifecycleReconcileValidationError};
pub use super::interface_outcomes::{
    LifecycleReconcileSuccessReturn, ReconcileEscalationNotice, ReconciledConflictSettlement,
    ReconciledHostObservation, ReconciledPortExecution, ReconciledSettledReplay,
};

/// Fixed non-secret big-endian observation-fact byte width (`13`) recorded in [`boundary_wrappers::idempotency_primitives::ObservedServiceSettlement`].
pub const OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH: usize = 13;

/// Canonical child-key derivation prefix combined with inspection operation name and lapsed fencing token sequence.
pub const RECONCILE_INSPECT_CHILD_LABEL_PREFIX: &str =
    "chaintorrent.lifecycle-port.reconcile.inspect.v1";

/// Default bounded `ListLapsedRecords` page ceiling (`64`) within `1..=MAX_SCAN_BATCH_RECORDS`.
pub const DEFAULT_RECONCILE_SCAN_BATCH_LIMIT: u16 = 64_u16;

/// Closed deterministic host-state observation classification emitted by read-only `InspectLock` / `InspectService` evaluation.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SI-06, IC-03, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-PROJECTIONS
/// // Contract: LifecycleHostObservationKind::ALL is strictly ascending under Ord and every variant maps to its canonical lowercase snake-case spelling and Display output.
/// // Arrange: reversed LifecycleHostObservationKind::ALL variants.
/// // Act: collect into BTreeSet and inspect name() and Display output for each variant.
/// // Assert: BTreeSet iteration matches ALL and every variant's Display matches its distinct snake-case name.
/// use std::collections::BTreeSet;
///
/// use lifecycle_port::reconcile::LifecycleHostObservationKind;
///
/// // Arrange
/// let reversed: Vec<LifecycleHostObservationKind> = LifecycleHostObservationKind::ALL
///     .into_iter()
///     .rev()
///     .collect();
///
/// // Act
/// let ordered: Vec<LifecycleHostObservationKind> = reversed
///     .into_iter()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let names: Vec<&str> = ordered.iter().map(|kind| kind.name()).collect();
/// let displayed: Vec<String> = ordered.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), LifecycleHostObservationKind::ALL.as_slice());
/// assert_eq!(
///     names,
///     vec![
///         "applied",
///         "pending_execution",
///         "conflict_observed",
///         "unresolvable_state",
///     ]
/// );
/// assert_eq!(displayed, names);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleHostObservationKind {
    /// Target lock or daemon service mutation is already settled on the host (`"applied"`).
    Applied,
    /// Target mutation has not yet taken effect on the host and should resume through `ILifecyclePort` (`"pending_execution"`).
    PendingExecution,
    /// Host exhibits a definitive non-effect conflict (`"conflict_observed"`).
    ConflictObserved,
    /// Host supervisor state is failed or transitional and requires operator escalation (`"unresolvable_state"`).
    UnresolvableState,
}

/// Closed reconciliation success-arm resolution classification projected from [`LifecycleReconcileSuccessReturn`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SI-06, IC-03, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-PROJECTIONS
/// // Contract: LifecycleReconcileResolutionKind::ALL is strictly ascending under Ord and every variant formats identically via name() and Display.
/// // Arrange: reversed LifecycleReconcileResolutionKind::ALL variants.
/// // Act: collect into BTreeSet and project name() and Display output.
/// // Assert: BTreeSet order matches ALL and Display matches each distinct snake-case spelling.
/// use std::collections::BTreeSet;
///
/// use lifecycle_port::reconcile::LifecycleReconcileResolutionKind;
///
/// // Arrange
/// let reversed: Vec<LifecycleReconcileResolutionKind> = LifecycleReconcileResolutionKind::ALL
///     .into_iter()
///     .rev()
///     .collect();
///
/// // Act
/// let ordered: Vec<LifecycleReconcileResolutionKind> = reversed
///     .into_iter()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let names: Vec<&str> = ordered.iter().map(|kind| kind.name()).collect();
/// let displayed: Vec<String> = ordered.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(
///     ordered.as_slice(),
///     LifecycleReconcileResolutionKind::ALL.as_slice()
/// );
/// assert_eq!(
///     names,
///     vec![
///         "already_settled_replay",
///         "settled_from_host_observation",
///         "settled_observed_conflict",
///         "resumed_through_port",
///         "operator_escalation_required",
///     ]
/// );
/// assert_eq!(displayed, names);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleReconcileResolutionKind {
    /// Stage was already durably settled in `idempotency-store-port` (`"already_settled_replay"`).
    AlreadySettledReplay,
    /// Host inspection proved the mutation settled and reconciliation committed `OutputProducts` (`"settled_from_host_observation"`).
    SettledFromHostObservation,
    /// Host inspection proved a definitive non-effect conflict and reconciliation committed `ObservedServiceSettlement` (`"settled_observed_conflict"`).
    SettledObservedConflict,
    /// Unsettled mutation resumed through `ILifecyclePort::invoke` (`ResumeByKey`) and settled durably (`"resumed_through_port"`).
    ResumedThroughPort,
    /// Unresolvable host state or unsupported inspection without crash repetition left unsettled for operator escalation (`"operator_escalation_required"`).
    OperatorEscalationRequired,
}

/// Closed reason classifying why a lapsed lifecycle stage requires operator escalation without fabricating settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleUnresolvableReason {
    /// Supervisor reported `LifecycleServiceRuntimeState::Failed` on a non-cleanup, non-restart operation.
    FailedRuntimeState,
    /// Supervisor reported a transitional `Starting` or `Stopping` runtime state.
    TransitionalRuntime {
        /// Transitional runtime state observed on the daemon service.
        runtime_state: LifecycleServiceRuntimeState,
    },
    /// Selected member omits `InspectLock`/`InspectService` and the stage plan disallows crash repetition.
    InspectionUnsupportedWithoutCrashRepetition {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Unsettled irreversible operation awaiting escalation.
        operation: LifecycleOperationKind,
    },
}

/// Shared dynamically dispatchable [`ILifecyclePort`] handle stored inside [`LifecycleReconcileMember`].
pub type SharedLifecyclePort = Arc<dyn ILifecyclePort>;

/// Deterministic ordered map pairing [`LifecycleIdentifier`] keys with registered [`LifecycleReconcileMember`] entries.
pub type LifecycleReconcileMemberMap = BTreeMap<LifecycleIdentifier, LifecycleReconcileMember>;

/// Direct two-arm reconciliation return yielding [`LifecycleReconcileSuccessReturn`] or [`LifecycleReconcileError`].
pub type LifecycleReconcileReturn =
    Result<LifecycleReconcileSuccessReturn, LifecycleReconcileError>;

/// Heap-allocated `Send` future returned by [`super::reconcile_lifecycle`].
pub type LifecycleReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = LifecycleReconcileReturn> + Send + 'a>>;

/// Standalone reconciliation function-pointer signature implemented by [`super::reconcile_lifecycle`].
pub type LifecycleReconcileFn = for<'a> fn(
    &'a LifecycleReconcileDeps,
    LifecycleReconcileParams,
    LifecycleReconcilePayload,
) -> LifecycleReconcileFuture<'a>;

/// Registered OS lifecycle member pairing its static [`LifecycleMemberDeclaration`] with a shared [`ILifecyclePort`] handle.
#[derive(Clone)]
pub struct LifecycleReconcileMember {
    /// Static capability, platform, privilege-scope, lock-scope, and finality declaration.
    pub declaration: LifecycleMemberDeclaration,
    /// Shared dynamically dispatchable [`ILifecyclePort`] handle.
    pub port: SharedLifecyclePort,
}

impl Debug for LifecycleReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

/// Collaborator dependency bundle for [`super::reconcile_lifecycle`] holding solely `idempotency-store-port` deps and registered OS lifecycle members.
#[derive(Clone, Debug)]
pub struct LifecycleReconcileDeps {
    /// Registered durable `idempotency-store-port` member table.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Registered OS lifecycle port members keyed deterministically by [`LifecycleIdentifier`].
    pub lifecycle_members: LifecycleReconcileMemberMap,
}

/// Plan parameters pairing holder-scoped `idempotency-store-port` call parameters with the selected OS lifecycle member and stage plan.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleReconcileParams {
    /// Holder-scoped `idempotency-store-port` member identifier and least-authority plan parameters.
    pub store_call_params: IdempotencyStoreCallParams,
    /// Selected OS lifecycle member identifier.
    pub lifecycle_member: LifecycleIdentifier,
    /// Fold-admitted stage plan parameters governing operation, scopes, finality, and crash repetition.
    pub stage_plan_params: LifecycleStagePlanParams,
}

/// Optional secret-keyed `KMAC256` input-fingerprint verification parameters for `Absent`-authorization command-guided reconciliation.
#[derive(Clone)]
pub struct LifecycleFingerprintCheck {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` fingerprinting without exposing raw secret bytes.
    pub secret: SecretWrapper,
    /// Zeroize-on-drop `KMAC256` PRF key wrapper borrowed in place via `expose_secret_bytes`.
    pub digest_key: SecretWrapper,
    /// Public transcript context bytes passed alongside `target_command` to `input_fingerprint`.
    pub context: Vec<u8>,
}

impl Debug for LifecycleFingerprintCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleFingerprintCheck")
            .field("secret", &self.secret)
            .field("digest_key", &self.digest_key)
            .field("context_byte_length", &self.context.len())
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LifecycleFingerprintCheck {
    fn eq(&self, other: &Self) -> bool {
        self.secret == other.secret
            && self.digest_key == other.digest_key
            && self.context == other.context
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LifecycleFingerprintCheck {}

/// Command-guided host-inspection target pairing the expected [`LifecycleCommandProduct`] with optional fingerprint verification.
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct LifecycleInspectTarget {
    /// Caller-supplied target lifecycle command product identifying principal, unit, suite/binary, and fencing token.
    pub target_command: LifecycleCommandProduct,
    /// Optional command-only `KMAC256` fingerprint verification parameters for `Absent`-authorization stages.
    pub fingerprint_check: Option<LifecycleFingerprintCheck>,
}

impl Debug for LifecycleInspectTarget {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleInspectTarget")
            .field(
                "target_command_form",
                &self.target_command.form_descriptor(),
            )
            .field("fingerprint_check", &self.fingerprint_check)
            .finish()
    }
}

/// Closed reconciliation dispatch strategy distinguishing command-guided host inspection from key-only port resumption.
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum LifecycleReconcileTarget {
    /// Query host lock or daemon service state ahead of direct settlement or port resumption.
    InspectWithCommand(Box<LifecycleInspectTarget>),
    /// Resume unsettled mutation directly through `ILifecyclePort::invoke(LifecycleInvocationEnvelope::ResumeByKey)`.
    ResumeByKeyOnly,
}

/// Per-call reconciliation payload supplying run/stage keys, caller clock timestamp, scan ceiling, optional filter/fingerprint, and reconciliation target.
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct LifecycleReconcilePayload {
    /// Enclosing run or stage [`StageIdempotencyKey`] supplying span attribution and store call context.
    pub run_key: StageIdempotencyKey,
    /// Narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`] identifying the reconciled stage record.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Caller's `clock-port`-supplied observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
    /// Bounded `ListLapsedRecords` page ceiling (`>= 1`).
    pub scan_batch_limit: u16,
    /// Optional closed-descriptor [`LapsedRecordFilter`] constraining lapsed-record discovery.
    pub lapsed_filter: Option<LapsedRecordFilter>,
    /// Optional expected composite [`InputFingerprint`] verified against the persisted stage record.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Closed command-guided inspection or key-only port-resumption target.
    pub target: LifecycleReconcileTarget,
}
