//! Four-slot family-call dependency, parameter, and move-only payload bundles, direct two-arm return and `Send` boxed-future aliases, and `test-support` contract-runner types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{
    SeedHostIdentifier, SeedHostInvocationEnvelope, SeedHostOutput, SeedHostPlanParams,
};
use crate::error::SeedHostError;
use crate::port::ISeedHostPort;

/// Dynamically dispatched thread-safe `seed-host-port` member handle (`SW-03`).
pub type SeedHostMemberHandle = Arc<dyn ISeedHostPort>;

/// Deterministic ascending `BTreeMap` of constructed [`ISeedHostPort`] member handles keyed by [`SeedHostIdentifier`] (`SW-03`).
pub type SeedHostMemberMap = BTreeMap<SeedHostIdentifier, SeedHostMemberHandle>;

/// Direct two-arm family-call return pairing [`SeedHostOutput`] with [`SeedHostError`] with zero per-function return wrapper (`SW-03`).
pub type SeedHostCallReturn = Result<SeedHostOutput, SeedHostError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`super::call_seed_host`] (`SW-03`).
pub type SeedHostCallFuture<'a> = Pin<Box<dyn Future<Output = SeedHostCallReturn> + Send + 'a>>;

/// Four-slot family-call function-pointer signature implemented by [`super::call_seed_host`] (`SW-03`).
pub type CallSeedHostFn = for<'a> fn(
    &'a SeedHostCallDeps,
    SeedHostCallParams,
    SeedHostCallPayload,
) -> SeedHostCallFuture<'a>;

/// Post-fold injected [`ISeedHostPort`] member map consumed by [`super::call_seed_host`] (`SW-03`).
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v4, BRANCH-CALL-BUNDLE-DIAGNOSTICS-ORDER-AND-TEST-EQUALITY
/// // Contract: SeedHostCallDeps formats registered SeedHostIdentifier keys in ascending BTreeMap order without requiring Debug on dyn ISeedHostPort, and SeedHostCallParams orders deterministically by identifier then plan_params.
/// // Arrange: Rqbit and Owned ISeedHostPort handles inserted in reverse order into SeedHostMemberMap alongside Rqbit and Owned SeedHostCallParams.
/// // Act: format SeedHostCallDeps via Debug and collect SeedHostCallParams into a BTreeSet.
/// // Assert: Debug lists ["owned", "rqbit"] in canonical ascending order and BTreeSet orders Owned ahead of Rqbit.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use seed_host_port::call::{
///     SeedHostCallDeps, SeedHostCallParams, SeedHostMemberHandle, SeedHostMemberMap,
/// };
/// use seed_host_port::declaration::{
///     SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostEvictionPolicy,
///     SeedHostIdentifier, SeedHostOperationKind, SeedHostPlanParams,
///     SeedHostPlanParamsConstructorParams, SeedHostQuotaMode, VoluntaryHoldingPolicy,
/// };
/// use seed_host_port::error::{
///     SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
///     SeedHostPreEffectRefusal,
/// };
/// use seed_host_port::port::{
///     ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload,
/// };
///
/// struct StubSeedHostPort;
///
/// impl ISeedHostPort for StubSeedHostPort {
///     fn invoke<'a>(
///         &'a self,
///         params: SeedHostPortParams,
///         payload: SeedHostPortPayload,
///     ) -> SeedHostPortFuture<'a> {
///         let error = SeedHostError::new(SeedHostErrorParams {
///             operation: Some(params.plan_params.operation()),
///             cause: SeedHostInfallibleCause::PreEffectRefusal {
///                 disposition: SeedHostPreEffectDisposition::ValueRefusal,
///                 member_id: Some(SeedHostIdentifier::Owned),
///                 refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
///                     stage_key: payload.idempotency_key,
///                 },
///                 unconsumed_single_use_ticket: payload.envelope.into_single_use_ticket(),
///             },
///         });
///         Box::pin(async move { Err(error) })
///     }
/// }
///
/// // Arrange
/// let mut members: SeedHostMemberMap = BTreeMap::new();
/// let handle: SeedHostMemberHandle = Arc::new(StubSeedHostPort);
/// members.insert(SeedHostIdentifier::Rqbit, Arc::clone(&handle));
/// members.insert(SeedHostIdentifier::Owned, handle);
/// let deps = SeedHostCallDeps { members };
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let plan_params = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
///     operation: SeedHostOperationKind::InspectArchive,
///     object_role: None,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     holding_kind: None,
///     voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
///     capacity_quota: quota,
///     eviction_policy: SeedHostEvictionPolicy::RefuseOverQuota,
///     requested_finality: None,
///     admits_crash_repetition: false,
/// })?;
/// let rqbit_params = SeedHostCallParams {
///     identifier: SeedHostIdentifier::Rqbit,
///     plan_params,
/// };
/// let owned_params = SeedHostCallParams {
///     identifier: SeedHostIdentifier::Owned,
///     plan_params,
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let ordered_params: Vec<SeedHostCallParams> =
///     BTreeSet::from([rqbit_params, owned_params]).into_iter().collect();
///
/// // Assert
/// assert_eq!(debug_text, "SeedHostCallDeps { members: [\"owned\", \"rqbit\"] }");
/// assert_eq!(ordered_params, vec![owned_params, rqbit_params]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct SeedHostCallDeps {
    /// Constructed [`ISeedHostPort`] handles keyed in canonical ascending `Ord` order by [`SeedHostIdentifier`].
    pub members: SeedHostMemberMap,
}

/// Selected [`SeedHostIdentifier`] paired with fold-admitted [`SeedHostPlanParams`] for [`super::call_seed_host`] (`SW-03`).
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v4, BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v3, BRANCH-CALL-UNSELECTED-MEMBER-REFUSED@v3
/// // Contract: call_seed_host forwards selected Fresh invocations to the matching ISeedHostPort handle with lease_context None and refuses unselected identifiers infallibly via SeedHostError::new with UnselectedIdentifier.
/// // Arrange: an Owned ISeedHostPort handle registered in SeedHostCallDeps, an InspectArchive Fresh payload, and Owned versus unselected Rqbit SeedHostCallParams.
/// // Act: invoke call_seed_host first with Owned and second with Rqbit, polling both returned SeedHostCallFuture instances.
/// // Assert: Owned resolves to Some(Ok(expected_output)) and Rqbit resolves to Some(Err(expected_unselected_error)).
/// use std::collections::BTreeMap;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use seed_host_port::call::{
///     SeedHostCallDeps, SeedHostCallParams, SeedHostCallPayload, SeedHostMemberHandle,
///     call_seed_host,
/// };
/// use seed_host_port::declaration::{
///     SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostCapacitySnapshot,
///     SeedHostCapacitySnapshotConstructorParams, SeedHostEvictionPolicy, SeedHostIdentifier,
///     SeedHostInput, SeedHostInputConstructorParams, SeedHostInspectArchiveRequest,
///     SeedHostInspectArchiveRequestConstructorParams, SeedHostInvocationEnvelope,
///     SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutput,
///     SeedHostOutputConstructorParams, SeedHostOutputPayload, SeedHostPlanParams,
///     SeedHostPlanParamsConstructorParams, SeedHostQuotaMode, VoluntaryHoldingPolicy,
/// };
/// use seed_host_port::error::{
///     SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause,
/// };
/// use seed_host_port::port::{
///     ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload,
/// };
///
/// struct FixedArchivePort {
///     output: SeedHostOutput,
/// }
///
/// impl ISeedHostPort for FixedArchivePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: SeedHostPortParams,
///         payload: SeedHostPortPayload,
///     ) -> SeedHostPortFuture<'a> {
///         assert!(payload.lease_context.is_none());
///         let out = self.output.clone();
///         Box::pin(async move { Ok(out) })
///     }
/// }
///
/// // Arrange
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let snapshot = SeedHostCapacitySnapshot::try_new(SeedHostCapacitySnapshotConstructorParams {
///     capacity_quota: quota,
///     eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
///     voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
///     obligated_bytes: 0,
///     voluntary_bytes: 0,
///     total_held_bytes: 0,
///     obligated_object_count: 0,
///     voluntary_object_count: 0,
/// })?;
/// let expected_output = SeedHostOutput::try_new(SeedHostOutputConstructorParams {
///     payload: SeedHostOutputPayload::ArchiveSnapshot {
///         holdings: Vec::new(),
///     },
///     capacity_snapshot: snapshot,
/// })?;
/// let handle: SeedHostMemberHandle = Arc::new(FixedArchivePort {
///     output: expected_output.clone(),
/// });
/// let deps = SeedHostCallDeps {
///     members: BTreeMap::from([(SeedHostIdentifier::Owned, handle)]),
/// };
/// let plan_params = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
///     operation: SeedHostOperationKind::InspectArchive,
///     object_role: None,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     holding_kind: None,
///     voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
///     capacity_quota: quota,
///     eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
///     requested_finality: None,
///     admits_crash_repetition: false,
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x17_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x28_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_050_000,
/// })?;
/// let inspect_req = SeedHostInspectArchiveRequest::try_new(
///     SeedHostInspectArchiveRequestConstructorParams {
///         object_role: None,
///         target_root: None,
///         deployment_id: None,
///         holding_kind: None,
///     },
/// )?;
/// let fresh_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
///     payload: SeedHostOperationPayload::InspectArchive(inspect_req),
/// })?;
/// let expected_unselected_error = SeedHostError::new(SeedHostErrorParams {
///     operation: Some(SeedHostOperationKind::InspectArchive),
///     cause: SeedHostInfallibleCause::UnselectedIdentifier {
///         identifier: SeedHostIdentifier::Rqbit,
///         attribute_member_id: false,
///         unconsumed_single_use_ticket: None,
///     },
/// });
///
/// // Act
/// let mut ok_future = call_seed_host(
///     &deps,
///     SeedHostCallParams {
///         identifier: SeedHostIdentifier::Owned,
///         plan_params,
///     },
///     SeedHostCallPayload {
///         idempotency_key,
///         envelope: SeedHostInvocationEnvelope::Fresh(fresh_input),
///     },
/// );
/// let mut err_future = call_seed_host(
///     &deps,
///     SeedHostCallParams {
///         identifier: SeedHostIdentifier::Rqbit,
///         plan_params,
///     },
///     SeedHostCallPayload {
///         idempotency_key,
///         envelope: SeedHostInvocationEnvelope::ResumeByKey,
///     },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let ok_resolved = match Pin::as_mut(&mut ok_future).poll(&mut cx) {
///     Poll::Ready(res) => Some(res),
///     Poll::Pending => None,
/// };
/// let err_resolved = match Pin::as_mut(&mut err_future).poll(&mut cx) {
///     Poll::Ready(res) => Some(res),
///     Poll::Pending => None,
/// };
///
/// // Assert
/// assert_eq!(ok_resolved, Some(Ok(expected_output)));
/// assert_eq!(err_resolved, Some(Err(expected_unselected_error)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostCallParams {
    /// Selected seed-host family member identifier (`Owned` or `Rqbit`).
    pub identifier: SeedHostIdentifier,
    /// Fold-admitted stage plan parameters fixing operation, role, scheme, codecs, holding kind, quota, eviction policy, finality, and crash-repetition behavior.
    pub plan_params: SeedHostPlanParams,
}

/// Move-only per-run stage idempotency key and fresh-or-resume invocation envelope consumed by [`super::call_seed_host`] (`SW-03`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostCallPayload {
    /// Deterministic stage- or child-call-scoped idempotency key governing lease custody and replay.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only stage invocation envelope (`Fresh(SeedHostInput)` or store-custody `ResumeByKey`).
    pub envelope: SeedHostInvocationEnvelope,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) use super::interface_contract::{
    AcceptedFreshStageOutcome, AcceptedFreshStageReturn, ReconstructedTicketPair,
    ReconstructedTicketPairReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    ISeedHostContractHarness, MaterializeMerkleFixtureFuture, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, MaterializeMerkleFixtureReturn, ReadHarnessDeclarationParams,
    ReadHarnessDeclarationPayload, RunSeedHostConsumerContractFn, RunSeedHostProducerContractFn,
    SeedHostConsumerContractFuture, SeedHostConsumerContractPayload,
    SeedHostConsumerContractReturn, SeedHostConsumerContractSuccessReturn,
    SeedHostContractCheckKind, SeedHostContractCheckKindAdmissionReturn, SeedHostContractDomain,
    SeedHostContractDomainAdmissionReturn, SeedHostContractEntryMode,
    SeedHostContractEntryModeAdmissionReturn, SeedHostContractError, SeedHostContractHarnessHandle,
    SeedHostContractRegressionCase, SeedHostContractRunnerDeps, SeedHostContractRunnerParams,
    SeedHostMerkleObjectFixture, SeedHostProducerContractFuture, SeedHostProducerContractPayload,
    SeedHostProducerContractReturn, SeedHostProducerContractSuccessReturn,
    SpawnHarnessMemberFuture, SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
    SpawnHarnessMemberReturn,
};
#[cfg(test)]
pub(super) use super::interface_contract::{
    OptionalTicketCommitOutcome, OptionalTicketCommitReturn, StoredHoldingKey,
};
