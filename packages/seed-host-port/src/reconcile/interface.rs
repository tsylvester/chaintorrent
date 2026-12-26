//! Four-slot reconciliation aliases, collaborator/parameter/payload bundles, discrete success records, and re-exported identifier and error types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use idempotency_store_port::call::{IdempotencyCallExecutionContext, IdempotencyStoreCallDeps};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
};
use idempotency_store_port::port::SettledStageReplay;

use crate::declaration::{
    SeedHostDeclaration, SeedHostDeduplicationIdentity, SeedHostIdentifier, SeedHostInputForm,
    SeedHostOutput, SeedHostOutputForm, SeedHostPlanParams,
};
use crate::port::ISeedHostPort;

pub use super::interface_errors::{
    SeedHostReconcileError, SeedHostReconcileErrorInstrumentationView,
    SeedHostReconcileOutputViolation, SeedHostReconcileValidationError,
    SeedHostStoreRecordIntegrityError,
};
pub use super::interface_identifiers::{
    SeedHostReconcileDomain, SeedHostReconcileDomainAdmissionReturn, SeedHostReconcileErrorKind,
    SeedHostReconcileErrorKindAdmissionReturn, SeedHostReconcileFailureDisposition,
    SeedHostReconcileFailureDispositionAdmissionReturn, SeedHostReconcileOutputViolationKind,
    SeedHostReconcileOutputViolationKindAdmissionReturn, SeedHostReconcileResolutionKind,
    SeedHostReconcileResolutionKindAdmissionReturn, SeedHostStoreRecordIntegrityKind,
    SeedHostStoreRecordIntegrityKindAdmissionReturn,
};

/// Shared dynamically dispatchable [`ISeedHostPort`] handle paired with its declaration in [`SeedHostReconcileRegisteredMember`].
pub type SharedSeedHostPort = Arc<dyn ISeedHostPort>;

/// Deterministic ordered member map keying constructed [`SeedHostReconcileRegisteredMember`] entries by [`SeedHostIdentifier`].
pub type SeedHostReconcileMemberMap =
    BTreeMap<SeedHostIdentifier, SeedHostReconcileRegisteredMember>;

/// Direct two-arm reconciliation return yielding [`SeedHostReconcileSuccessReturn`] or [`SeedHostReconcileError`].
pub type SeedHostReconcileReturn = Result<SeedHostReconcileSuccessReturn, SeedHostReconcileError>;

/// Heap-allocated `'a`-lifetime-bound `Send` future returned by [`super::reconcile_seed_host`].
pub type SeedHostReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = SeedHostReconcileReturn> + Send + 'a>>;

/// Standalone four-slot reconciliation function pointer signature implemented by [`super::reconcile_seed_host`].
pub type ReconcileSeedHostFn = for<'a> fn(
    &'a SeedHostReconcileDeps,
    SeedHostReconcileParams,
    SeedHostReconcilePayload,
) -> SeedHostReconcileFuture<'a>;

/// Constructed [`ISeedHostPort`] member paired with its capability and scope [`SeedHostDeclaration`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, SW-03@v3, BRANCH-REGISTERED-MEMBER-DEBUG-DECLARATION-ONLY
/// // Contract: SeedHostReconcileRegisteredMember formats SeedHostDeclaration alone via Debug without requiring Debug on dyn ISeedHostPort or leaking private adapter state.
/// // Arrange: a non-Debug ISeedHostPort implementer holding a private sentinel string paired with a validated Owned SeedHostDeclaration.
/// // Act: format SeedHostReconcileRegisteredMember via std::fmt::Debug.
/// // Assert: output includes SeedHostReconcileRegisteredMember and Owned while omitting the private sentinel.
/// use std::collections::BTreeSet;
/// use std::sync::Arc;
///
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use seed_host_port::declaration::{
///     SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams, SeedHostCapacityQuota,
///     SeedHostCapacityQuotaConstructorParams, SeedHostCrashRepetitionBehavior, SeedHostDeclaration,
///     SeedHostDeclarationConstructorParams, SeedHostFinalityDeclaration,
///     SeedHostFinalityDeclarationConstructorParams, SeedHostFinalityMode, SeedHostIdentifier,
///     SeedHostObjectRole, SeedHostOperationKind, SeedHostQuotaMode,
/// };
/// use seed_host_port::error::{
///     SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
///     SeedHostPreEffectRefusal,
/// };
/// use seed_host_port::port::{
///     ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload,
/// };
/// use seed_host_port::reconcile::SeedHostReconcileRegisteredMember;
///
/// struct OpaqueSeedHost {
///     private_sentinel: &'static str,
/// }
/// impl ISeedHostPort for OpaqueSeedHost {
///     fn invoke<'a>(
///         &'a self,
///         params: SeedHostPortParams,
///         payload: SeedHostPortPayload,
///     ) -> SeedHostPortFuture<'a> {
///         let _ = self.private_sentinel;
///         Box::pin(std::future::ready(Err(SeedHostError::new(
///             SeedHostErrorParams {
///                 operation: Some(params.plan_params.operation()),
///                 cause: SeedHostInfallibleCause::PreEffectRefusal {
///                     disposition: SeedHostPreEffectDisposition::ValueRefusal,
///                     member_id: Some(SeedHostIdentifier::Owned),
///                     refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
///                         stage_key: payload.idempotency_key,
///                     },
///                     unconsumed_single_use_ticket: None,
///                 },
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let scope = SeedHostAuthorityScope::try_new(SeedHostAuthorityScopeConstructorParams {
///     admitted_operations: BTreeSet::from([SeedHostOperationKind::InspectArchive]),
///     admitted_object_roles: BTreeSet::from([SeedHostObjectRole::Ciphertext]),
///     admitted_holding_kinds: BTreeSet::new(),
///     admitted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///     max_capacity_quota: quota,
/// })?;
/// let finality = SeedHostFinalityDeclaration::try_new(
///     SeedHostFinalityDeclarationConstructorParams {
///         admitted_custody_finality_modes: BTreeSet::from([SeedHostFinalityMode::Resumable]),
///         crash_repetition: SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity,
///         can_refuse_after_admission: false,
///         can_refuse_after_own_effect: false,
///     },
/// )?;
/// let declaration = SeedHostDeclaration::try_new(SeedHostDeclarationConstructorParams {
///     member_id: SeedHostIdentifier::Owned,
///     authority_scope: scope,
///     accepted_merkle_codecs: BTreeSet::from([MerkleCodecKind::FieldFrame]),
///     accepted_swarm_codecs: BTreeSet::from([SwarmCodecKind::FieldFrame]),
///     accepted_locator_kinds: BTreeSet::from([SwarmLocatorKind::BitTorrentV1]),
///     accepted_piece_geometry_forms: BTreeSet::new(),
///     admitted_single_use_ticket_forms: BTreeSet::new(),
///     requires_delegated_custody_challenge: false,
///     declared_inner_families: BTreeSet::new(),
///     finality,
/// })?;
/// let member = SeedHostReconcileRegisteredMember {
///     declaration,
///     port: Arc::new(OpaqueSeedHost {
///         private_sentinel: "HIDDEN_SEED_HOST_SENTINEL",
///     }),
/// };
///
/// // Act
/// let debug_text = format!("{member:?}");
///
/// // Assert
/// assert!(debug_text.contains("SeedHostReconcileRegisteredMember"));
/// assert!(debug_text.contains("Owned"));
/// assert!(!debug_text.contains("HIDDEN_SEED_HOST_SENTINEL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct SeedHostReconcileRegisteredMember {
    /// Selected seed-host member's static capability, authority-scope, codec, and finality declaration.
    pub declaration: SeedHostDeclaration,
    /// Shared dynamically dispatchable [`ISeedHostPort`] handle.
    pub port: SharedSeedHostPort,
}

/// Collaborator dependency bundle for [`super::reconcile_seed_host`] holding strictly the durable idempotency store and registered seed-host ports.
#[derive(Clone, Debug)]
pub struct SeedHostReconcileDeps {
    /// Durable idempotency-store collaborator map handed directly to [`idempotency_store_port::call::call_idempotency_store`].
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Deterministic ordered map of registered seed-host ports keyed by [`SeedHostIdentifier`].
    pub seed_hosts: SeedHostReconcileMemberMap,
}

/// Fixed fold-admitted seed-host and idempotency-store plan parameters for [`super::reconcile_seed_host`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostReconcileParams {
    /// Target [`SeedHostIdentifier`] selected in `deps.seed_hosts`.
    pub seed_host_identifier: SeedHostIdentifier,
    /// Fold-admitted [`SeedHostPlanParams`] for the irreversible stage being reconciled.
    pub seed_host_plan_params: SeedHostPlanParams,
    /// Target durable [`IdempotencyStoreIdentifier`] selected in `deps.idempotency_store`.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped [`IdempotencyStorePlanParams`] admitting `ResumeStageByKey` over `StageLeasesAndOutcomes`.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Expected public multi-use [`IdempotencyOutcomeRecordForm`] checked on pre-store admission and settled replays.
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
}

/// Key-only per-run reconciliation payload carrying caller clock context, target stage key, declared input form, and optional fingerprint pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostReconcilePayload {
    /// Enclosing run key and caller `clock-port`-issued start timestamp in Unix milliseconds.
    pub execution_context: IdempotencyCallExecutionContext,
    /// Target `StageLeasesAndOutcomes` [`StageIdempotencyKey`] identifying the lapsed or settled stage record.
    pub stage_key: StageIdempotencyKey,
    /// Stage's declared [`SeedHostInputForm`] checked via `accept_seed_host` and used to derive expected custody slots.
    pub seed_host_input_form: SeedHostInputForm,
    /// Optional composite [`InputFingerprint`] (`None` for key-only completer scans; `Some` for retry callers verifying parity).
    pub expected_fingerprint: Option<InputFingerprint>,
}

/// Provenance and receipt-verified [`SeedHostOutput`] returned after reclaiming a lapsed in-flight lease and executing `ResumeByKey` (`XA-03`, `SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostReconciledInFlightRecord {
    /// Target stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Selected [`SeedHostIdentifier`] that reconciled the stage.
    pub member_id: SeedHostIdentifier,
    /// Selected [`IdempotencyStoreIdentifier`] that reclaimed the lapsed lease.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Newly advanced authoritative [`FencingToken`] granted on lease reclamation.
    pub reclaimed_fencing_token: FencingToken,
    /// Superseded prior lapsed [`FencingToken`].
    pub previous_lapsed_token: FencingToken,
    /// Store clock Unix timestamp in milliseconds when the reclaimed lease was granted.
    pub lease_granted_at_unix_millis: u64,
    /// Reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Deterministic `64`-byte external service [`SeedHostDeduplicationIdentity`] derived from `stage_key`.
    pub deduplication_identity: SeedHostDeduplicationIdentity,
    /// Persisted composite [`InputFingerprint`] recorded when the stage first entered store custody.
    pub recorded_fingerprint: InputFingerprint,
    /// Pre-store accepted [`SeedHostOutputForm`] computed by `accept_seed_host`.
    pub accepted_output_form: SeedHostOutputForm,
    /// Receipt-verified [`SeedHostOutput`] emitted by `ISeedHostPort::invoke`.
    pub seed_host_output: SeedHostOutput,
}

/// Already-settled `OutputProducts` replay surfaced directly from `idempotency-store-port` without re-invoking the seed host (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostSettledReplayRecord {
    /// Target stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Selected [`SeedHostIdentifier`] bound to the stage plan.
    pub member_id: SeedHostIdentifier,
    /// Selected [`IdempotencyStoreIdentifier`] that returned the settled replay.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Pre-store accepted [`SeedHostOutputForm`] computed by `accept_seed_host`.
    pub accepted_output_form: SeedHostOutputForm,
    /// Verified data-only [`SettledStageReplay`] matching `params.expected_outcome_form`.
    pub settled_replay: SettledStageReplay,
}

/// Discrete success flavors returned inside the `Ok` arm of [`SeedHostReconcileReturn`] (`XA-03`, `SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostReconcileSuccessReturn {
    /// Lapsed in-flight lease reclaimed and reconciled into a receipt-verified [`SeedHostOutput`].
    ReconciledInFlight(Box<SeedHostReconciledInFlightRecord>),
    /// Stage already settled in durable idempotency storage and replayed without invoking `ISeedHostPort`.
    AlreadySettledReplay(Box<SeedHostSettledReplayRecord>),
}
