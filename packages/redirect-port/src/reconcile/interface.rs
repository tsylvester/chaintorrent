//! Public collaborators, four-slot parameter/payload objects, move-only settled outcomes, signature aliases, and interface re-exports for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
    StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStorePlanParams};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    RedirectBackupSnapshot, RedirectIdentifier, RedirectInputSlotForms, RedirectMemberDeclaration,
    RedirectOutput, RedirectScopedBinding, RedirectStagePlanParams,
};
use crate::port::IRedirectPort;

pub use super::interface_errors::{
    RedirectPriorSnapshotFormMismatch, RedirectReconcileError,
    RedirectReconcileErrorSingleUseSplit, RedirectRefusalSettlementError,
    RedirectRefusalSettlementFailure,
};
pub use super::interface_identifiers::{
    MAX_REDIRECT_SETTLED_SLOT_BYTES, MIN_REDIRECT_SETTLED_SLOT_BYTES,
    REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX, RedirectOutcomeSlotVersion,
    RedirectOutcomeSlotVersionReturn, RedirectReconcileAdmissionError, RedirectReconcileDomain,
    RedirectReconcileDomainReturn, RedirectReconcileErrorKind, RedirectReconcileErrorKindReturn,
    RedirectReconcileOutcomeKind, RedirectReconcileOutcomeKindReturn,
};
pub use super::interface_settled::{
    RedirectSettledOutcomeRecordParams, RedirectSettledOutput, RedirectSettledOutputCandidate,
    RedirectSettledOutputConstructorParams, RedirectSettledOutputReturn,
    RedirectSettledSlotDecodeError, ValidatedRedirectBaselineParts, ValidatedRedirectBindingParts,
    ValidatedRedirectSettledOutputParams,
};

/// Thread-safe shared handle to a dynamically dispatched [`IRedirectPort`] implementation (`XA-03`, `SI-07`, `IC-06`).
pub type SharedRedirectPort = Arc<dyn IRedirectPort>;

/// Deterministic ordered map keying constructed [`RedirectReconcileMember`] entries by [`RedirectIdentifier`] (`XA-03`, `SI-07`, `IC-06`).
pub type RedirectReconcileMemberMap = BTreeMap<RedirectIdentifier, RedirectReconcileMember>;

/// Constructed package-manager redirect adapter member paired with its capability [`RedirectMemberDeclaration`] (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone)]
pub struct RedirectReconcileMember {
    /// Selected redirect member's capability, scope, policy, and finality declaration.
    pub declaration: RedirectMemberDeclaration,
    /// Shared dynamically dispatchable [`IRedirectPort`] handle.
    pub port: SharedRedirectPort,
}

/// Collaborator dependency map for [`super::reconcile_redirect`] holding solely registered redirect members and durable idempotency-store call dependencies (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug)]
pub struct RedirectReconcileDeps {
    /// Ordered map of constructed redirect adapter members keyed by [`RedirectIdentifier`].
    pub redirect_members: RedirectReconcileMemberMap,
    /// Registered durable idempotency-store collaborators handed directly to `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
}

/// Admitted plan parameters for [`super::reconcile_redirect`] selecting redirect and store members alongside their respective stage/holder plan parameters (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectReconcileParams {
    /// Selected package-manager redirect member identifier.
    pub redirect_member: RedirectIdentifier,
    /// Admitted stage plan parameters governing operation, scope, backup policy, finality, wiring, and loopback port.
    pub redirect_plan_params: RedirectStagePlanParams,
    /// Selected durable idempotency-store member identifier.
    pub store_member: IdempotencyStoreIdentifier,
    /// Admitted holder-scoped least-authority namespace, timing policy, tables, and operations for the store.
    pub store_plan_params: IdempotencyStorePlanParams,
}

/// Per-reconciliation invocation payload carrying enclosing run attribution, caller clock start timestamp, execution key, input slot forms, and secret-free host-observation inputs (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectReconcilePayload {
    /// Enclosing run or stage [`StageIdempotencyKey`] forwarded to `IdempotencyCallExecutionContext` for durable store execution attribution.
    pub run_key: StageIdempotencyKey,
    /// Caller's `clock-port`-issued reconciliation start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub reconcile_started_at_unix_millis: u64,
    /// Narrowed non-`SagaRun` execution idempotency key whose lapsed lease is being reconciled.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Optional expected composite [`InputFingerprint`] checked against the persisted store record.
    pub expected_input_fingerprint: Option<InputFingerprint>,
    /// Declared input slot forms checked via `accept_redirect` ahead of store lease reclamation.
    pub input_slot_forms: RedirectInputSlotForms,
    /// Authorizing control [`PrincipalId`] product for non-mutating host observation.
    pub authorizing_principal: PrincipalId,
    /// Runtime [`RedirectScopedBinding`] carrying any directory-root commitment for host observation.
    pub scoped_binding: RedirectScopedBinding,
    /// Optional prior [`RedirectBackupSnapshot`] boxed to bound payload size (`None` on `BackupAndApply`; `Some` on restore/finalize).
    pub prior_snapshot: Option<Box<RedirectBackupSnapshot>>,
}

/// Settled or replayed [`RedirectOutput`] paired with its authoritative fencing lease and retention metadata (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectReconciledOutput {
    /// Receipt-verified restorable [`RedirectOutput`].
    pub output: RedirectOutput,
    /// Authoritative [`FencingToken`] under which `output` settled.
    pub active_fencing_token: FencingToken,
    /// Superseded lapsed [`FencingToken`] when reclaimed during this reconciliation, or `None` on direct `SettledReplay`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
}

/// Move-only settled non-output [`ObservedSettlementOutcome`] preserving any `NoEffectObserved`-released [`SingleUseWrapper`] by move (`XA-03`, `SI-07`, `IC-06`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectSettledObservedState {
    /// Data-only settled external-service observation record.
    pub settled_outcome: ObservedSettlementOutcome,
    /// Authoritative reclaimed [`FencingToken`] under which `settled_outcome` was committed.
    pub reclaimed_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by this reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Single `NoEffectObserved`-released move-only [`SingleUseWrapper`] when present (`None` on non-`NoEffectObserved` or `SagaGoverned` transitions).
    pub released_single_use: Option<SingleUseWrapper>,
}

/// Move-only settled reconciliation outcome sum boxing all composite arms for pointer-width size parity (`XA-03`, `SI-07`, `IC-06`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum RedirectReconcileOutcome {
    /// Existing settled `OutputProducts` record decoded and verified directly from durable store replay.
    ReplayedOutput(Box<RedirectReconciledOutput>),
    /// Host `observe_settlement` reported a conformant `CommittedOutput` which was settled to the store.
    CommittedHostOutput(Box<RedirectReconciledOutput>),
    /// Unapplied host transition was re-executed under the reclaimed fencing token and settled to the store.
    ReExecutedHostOutput(Box<RedirectReconciledOutput>),
    /// Objective non-output `ObservedServiceSettlement` fact was settled to the store with any `NoEffectObserved` single-use recovery.
    ObservedServiceSettlement(Box<RedirectSettledObservedState>),
}

/// Direct two-arm reconciliation outcome returning [`RedirectReconcileOutcome`] or move-only [`RedirectReconcileError`].
pub type RedirectReconcileReturn = Result<RedirectReconcileOutcome, RedirectReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_redirect`].
pub type RedirectReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = RedirectReconcileReturn> + Send + 'a>>;

/// Standalone four-slot reconciliation function pointer signature implemented by [`super::reconcile_redirect`].
pub type ReconcileRedirectFn = for<'a> fn(
    &'a RedirectReconcileDeps,
    RedirectReconcileParams,
    RedirectReconcilePayload,
) -> RedirectReconcileFuture<'a>;
