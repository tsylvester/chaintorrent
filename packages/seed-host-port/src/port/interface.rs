//! Dynamically dispatchable [`ISeedHostPort`] trait, direct two-arm [`SeedHostPortReturn`] and `Send` [`SeedHostPortFuture`] aliases, and [`SeedHostPortParams`], [`SeedHostLeaseContext`], and move-only [`SeedHostPortPayload`] call boundary structs for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};

use crate::declaration::{
    SeedHostDeduplicationIdentity, SeedHostInvocationEnvelope, SeedHostOutput, SeedHostPlanParams,
};
use crate::error::SeedHostError;

/// Direct two-arm port return pairing [`SeedHostOutput`] with [`SeedHostError`] without a per-function return wrapper.
pub type SeedHostPortReturn = Result<SeedHostOutput, SeedHostError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`ISeedHostPort::invoke`] across multi-threaded async runtimes; dropping an unpolled or pending future cancels without returning a value, leaving zero effect or custody pre-custody and leaving an unsettled in-flight record to lapse to reconciliation (`SW-03@v2`).
pub type SeedHostPortFuture<'a> = Pin<Box<dyn Future<Output = SeedHostPortReturn> + Send + 'a>>;

/// Fixed fold-admitted call parameters for [`ISeedHostPort::invoke`] omitting member-dispatch [`crate::declaration::SeedHostIdentifier`].
///
/// # Examples
///
/// ```
/// // Covers: SW-04
/// // Contract: SeedHostPortParams carries fold-admitted ChallengeCustody plan parameters through Box<dyn ISeedHostPort> and surfaces fail-closed CustodyChallengeFailed refusals constructed infallibly via SeedHostError::new.
/// // Arrange: a ChallengeCustody SeedHostPortParams, a ResumeByKey SeedHostPortPayload, and a delegated-challenge port adapter returning FalsePossessionMissingObject.
/// // Act: box the adapter as Box<dyn ISeedHostPort>, invoke the port, and poll the returned SeedHostPortFuture to completion.
/// // Assert: the resolved outcome equals Err(expected_error) carrying ValueRefusal, Rqbit attribution, ChallengeCustody operation, and CustodyChallengeFailed(FalsePossessionMissingObject).
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
///     MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use seed_host_port::declaration::{
///     SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostCustodyState,
///     SeedHostEvictionPolicy, SeedHostIdentifier, SeedHostInvocationEnvelope, SeedHostObjectRole,
///     SeedHostOperationKind, SeedHostPlanParams, SeedHostPlanParamsConstructorParams,
///     SeedHostQuotaMode, VoluntaryHoldingPolicy,
/// };
/// use seed_host_port::error::{
///     SeedHostAnyDispositionRefusal, SeedHostChallengePacketShape,
///     SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailParams,
///     SeedHostCustodyChallengeFailureState, SeedHostDispositionCustody, SeedHostError,
///     SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
/// };
/// use seed_host_port::port::{
///     ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload,
/// };
///
/// struct DelegatedChallengePortParams {
///     challenged_root: MerkleRoot,
/// }
///
/// struct DelegatedChallengePort {
///     challenged_root: MerkleRoot,
/// }
///
/// impl DelegatedChallengePort {
///     fn new(params: DelegatedChallengePortParams) -> Self {
///         Self {
///             challenged_root: params.challenged_root,
///         }
///     }
/// }
///
/// impl ISeedHostPort for DelegatedChallengePort {
///     fn invoke<'a>(
///         &'a self,
///         params: SeedHostPortParams,
///         _payload: SeedHostPortPayload,
///     ) -> SeedHostPortFuture<'a> {
///         let detail = SeedHostCustodyChallengeFailureDetail::new(
///             SeedHostCustodyChallengeFailureDetailParams {
///                 object_role: SeedHostObjectRole::Ciphertext,
///                 target_root: self.challenged_root,
///                 challenge_shape: Some(SeedHostChallengePacketShape::Request {
///                     codec_kind: params.plan_params.merkle_codec_kind(),
///                 }),
///                 challenged_leaf_index: Some(0),
///                 failure_state:
///                     SeedHostCustodyChallengeFailureState::FalsePossessionMissingObject {
///                         observed_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
///                     },
///             },
///         );
///         let error = SeedHostError::new(SeedHostErrorParams {
///             operation: Some(params.plan_params.operation()),
///             cause: SeedHostInfallibleCause::AnyDispositionRefusal {
///                 member_id: Some(SeedHostIdentifier::Rqbit),
///                 refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
///                     detail,
///                 )),
///                 custody: SeedHostDispositionCustody::PreEffect {
///                     disposition: SeedHostPreEffectDisposition::ValueRefusal,
///                     unconsumed_single_use_ticket: None,
///                 },
///             },
///         });
///         Box::pin(async move { Err(error) })
///     }
/// }
///
/// // Arrange
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let plan_params = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
///     operation: SeedHostOperationKind::ChallengeCustody,
///     object_role: Some(SeedHostObjectRole::Ciphertext),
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
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let expected_detail = SeedHostCustodyChallengeFailureDetail::new(
///     SeedHostCustodyChallengeFailureDetailParams {
///         object_role: SeedHostObjectRole::Ciphertext,
///         target_root: root,
///         challenge_shape: Some(SeedHostChallengePacketShape::Request {
///             codec_kind: MerkleCodecKind::FieldFrame,
///         }),
///         challenged_leaf_index: Some(0),
///         failure_state: SeedHostCustodyChallengeFailureState::FalsePossessionMissingObject {
///             observed_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
///         },
///     },
/// );
/// let expected_error = SeedHostError::new(SeedHostErrorParams {
///     operation: Some(SeedHostOperationKind::ChallengeCustody),
///     cause: SeedHostInfallibleCause::AnyDispositionRefusal {
///         member_id: Some(SeedHostIdentifier::Rqbit),
///         refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
///             expected_detail,
///         )),
///         custody: SeedHostDispositionCustody::PreEffect {
///             disposition: SeedHostPreEffectDisposition::ValueRefusal,
///             unconsumed_single_use_ticket: None,
///         },
///     },
/// });
/// let port: Box<dyn ISeedHostPort> =
///     Box::new(DelegatedChallengePort::new(DelegatedChallengePortParams {
///         challenged_root: root,
///     }));
///
/// // Act
/// let mut future = port.invoke(
///     SeedHostPortParams { plan_params },
///     SeedHostPortPayload {
///         idempotency_key,
///         lease_context: None,
///         envelope: SeedHostInvocationEnvelope::ResumeByKey,
///     },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let resolved = match Pin::as_mut(&mut future).poll(&mut cx) {
///     Poll::Ready(res) => Some(res),
///     Poll::Pending => None,
/// };
///
/// // Assert
/// assert_eq!(resolved, Some(Err(expected_error)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostPortParams {
    /// Fold-admitted stage plan parameters fixing operation, object role, commitment scheme, codecs, retention policy, quota, eviction policy, finality, and crash-repetition behavior.
    pub plan_params: SeedHostPlanParams,
}

/// Active lease grant and pre-effect external deduplication identity supplied during lapsed-lease reconciliation (`SW-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2
/// // Contract: SeedHostLeaseContext pairs an active FencingToken and non-zero 64-byte SeedHostDeduplicationIdentity so &dyn ISeedHostPort reconciliation calls refuse superseded lease tokens with SupersededLeaseToken and refuse mismatched deduplication identities with ResumeCustodyNotFound.
/// // Arrange: an initial stale FencingToken, an advanced active grant FencingToken, a recorded 0x9C-filled SeedHostDeduplicationIdentity, a mismatched 0xAB-filled SeedHostDeduplicationIdentity, and a lease-fenced &dyn ISeedHostPort adapter.
/// // Act: invoke the port under ResumeByKey first with the superseded FencingToken and recorded identity, and second with the active FencingToken and mismatched identity, polling each SeedHostPortFuture.
/// // Assert: the superseded call resolves to Some(Err(expected_superseded_error)) carrying PreEffectFailure and SupersededLeaseToken, and the mismatched-identity call resolves to Some(Err(expected_identity_error)) carrying ValueRefusal and ResumeCustodyNotFound.
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use seed_host_port::declaration::{
///     SEED_HOST_DEDUPLICATION_ID_BYTES, SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams,
///     SeedHostDeduplicationIdentity, SeedHostDeduplicationIdentityConstructorParams, SeedHostEvictionPolicy,
///     SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInvocationEnvelope,
///     SeedHostOperationKind, SeedHostPlanParams, SeedHostPlanParamsConstructorParams, SeedHostQuotaMode,
///     VoluntaryHoldingPolicy,
/// };
/// use seed_host_port::error::{
///     SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostLeaseTokenFailurePhase,
///     SeedHostPreEffectDisposition, SeedHostPreEffectRefusal,
/// };
/// use seed_host_port::port::{
///     ISeedHostPort, SeedHostLeaseContext, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload,
/// };
///
/// struct LeaseFencedPortParams {
///     current_grant: FencingToken,
///     recorded_identity: SeedHostDeduplicationIdentity,
/// }
/// struct LeaseFencedPort {
///     current_grant: FencingToken,
///     recorded_identity: SeedHostDeduplicationIdentity,
/// }
/// impl LeaseFencedPort {
///     fn new(params: LeaseFencedPortParams) -> Self {
///         Self { current_grant: params.current_grant, recorded_identity: params.recorded_identity }
///     }
/// }
///
/// impl ISeedHostPort for LeaseFencedPort {
///     fn invoke<'a>(&'a self, params: SeedHostPortParams, payload: SeedHostPortPayload) -> SeedHostPortFuture<'a> {
///         let stage_key = payload.idempotency_key;
///         let cause = match payload.lease_context {
///             Some(ctx) if ctx.fencing_token < self.current_grant => {
///                 SeedHostInfallibleCause::SupersededLeaseToken {
///                     member_id: Some(SeedHostIdentifier::Owned),
///                     stage_key,
///                     presented_token: ctx.fencing_token,
///                     current_grant: self.current_grant,
///                     phase: SeedHostLeaseTokenFailurePhase::PreEffect { unconsumed_single_use_ticket: None },
///                 }
///             }
///             Some(ctx) if ctx.deduplication_identity != self.recorded_identity => {
///                 SeedHostInfallibleCause::PreEffectRefusal {
///                     disposition: SeedHostPreEffectDisposition::ValueRefusal,
///                     member_id: Some(SeedHostIdentifier::Owned),
///                     refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key },
///                     unconsumed_single_use_ticket: None,
///                 }
///             }
///             Some(_) | None => SeedHostInfallibleCause::PreEffectRefusal {
///                 disposition: SeedHostPreEffectDisposition::PreEffectFailure,
///                 member_id: Some(SeedHostIdentifier::Owned),
///                 refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key },
///                 unconsumed_single_use_ticket: None,
///             },
///         };
///         let error = SeedHostError::new(SeedHostErrorParams {
///             operation: Some(params.plan_params.operation()),
///             cause,
///         });
///         Box::pin(async move { Err(error) })
///     }
/// }
///
/// // Arrange
/// let stale_token = FencingToken::initial();
/// let current_grant = stale_token.advance()?;
/// let recorded_identity = SeedHostDeduplicationIdentity::try_new(SeedHostDeduplicationIdentityConstructorParams {
///     bytes: [0x9C_u8; SEED_HOST_DEDUPLICATION_ID_BYTES],
/// })?;
/// let mismatched_identity = SeedHostDeduplicationIdentity::try_new(SeedHostDeduplicationIdentityConstructorParams {
///     bytes: [0xAB_u8; SEED_HOST_DEDUPLICATION_ID_BYTES],
/// })?;
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let plan_params = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
///     operation: SeedHostOperationKind::EvictVoluntary,
///     object_role: None,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     holding_kind: Some(SeedHostHoldingKind::Voluntary),
///     voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
///     capacity_quota: quota,
///     eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
///     requested_finality: Some(SeedHostFinalityMode::Resumable),
///     admits_crash_repetition: true,
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x42_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_010_000,
/// })?;
/// let expected_superseded_error = SeedHostError::new(SeedHostErrorParams {
///     operation: Some(SeedHostOperationKind::EvictVoluntary),
///     cause: SeedHostInfallibleCause::SupersededLeaseToken {
///         member_id: Some(SeedHostIdentifier::Owned),
///         stage_key: idempotency_key,
///         presented_token: stale_token,
///         current_grant,
///         phase: SeedHostLeaseTokenFailurePhase::PreEffect { unconsumed_single_use_ticket: None },
///     },
/// });
/// let expected_identity_error = SeedHostError::new(SeedHostErrorParams {
///     operation: Some(SeedHostOperationKind::EvictVoluntary),
///     cause: SeedHostInfallibleCause::PreEffectRefusal {
///         disposition: SeedHostPreEffectDisposition::ValueRefusal,
///         member_id: Some(SeedHostIdentifier::Owned),
///         refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key: idempotency_key },
///         unconsumed_single_use_ticket: None,
///     },
/// });
/// let adapter = LeaseFencedPort::new(LeaseFencedPortParams { current_grant, recorded_identity });
/// let port: &dyn ISeedHostPort = &adapter;
///
/// // Act
/// let mut superseded_future = port.invoke(
///     SeedHostPortParams { plan_params },
///     SeedHostPortPayload {
///         idempotency_key,
///         lease_context: Some(SeedHostLeaseContext { fencing_token: stale_token, deduplication_identity: recorded_identity }),
///         envelope: SeedHostInvocationEnvelope::ResumeByKey,
///     },
/// );
/// let mut mismatched_future = port.invoke(
///     SeedHostPortParams { plan_params },
///     SeedHostPortPayload {
///         idempotency_key,
///         lease_context: Some(SeedHostLeaseContext { fencing_token: current_grant, deduplication_identity: mismatched_identity }),
///         envelope: SeedHostInvocationEnvelope::ResumeByKey,
///     },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let superseded_outcome = match Pin::as_mut(&mut superseded_future).poll(&mut cx) {
///     Poll::Ready(res) => Some(res),
///     Poll::Pending => None,
/// };
/// let mismatched_outcome = match Pin::as_mut(&mut mismatched_future).poll(&mut cx) {
///     Poll::Ready(res) => Some(res),
///     Poll::Pending => None,
/// };
///
/// // Assert
/// assert_eq!(superseded_outcome, Some(Err(expected_superseded_error)));
/// assert_eq!(mismatched_outcome, Some(Err(expected_identity_error)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostLeaseContext {
    /// Active monotonic lease fencing token claimed from durable idempotency storage.
    pub fencing_token: FencingToken,
    /// Recorded non-zero `64`-byte external service deduplication identity.
    pub deduplication_identity: SeedHostDeduplicationIdentity,
}

/// Move-only per-run invocation payload consumed by [`ISeedHostPort::invoke`] (`SW-03@v2`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostPortPayload {
    /// Deterministic stage- or child-call-scoped idempotency key governing lease custody and replay.
    pub idempotency_key: StageIdempotencyKey,
    /// Optional active reconciliation lease context (`None` on primary `call` execution; `Some` on `reconcile` execution).
    pub lease_context: Option<SeedHostLeaseContext>,
    /// Move-only stage invocation envelope (`Fresh(SeedHostInput)` or store-custody `ResumeByKey`).
    pub envelope: SeedHostInvocationEnvelope,
}

/// Cohesive, dynamically dispatchable (`dyn ISeedHostPort`) ciphertext seed-host port implemented whole by every family member (`SW-03@v2`, `SW-04`, `SW-07`).
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, SW-07
/// // Contract: Arc<dyn ISeedHostPort> shares across Send + Sync boundaries and invokes InspectArchive over Fresh(SeedHostInput) returning a Send SeedHostPortFuture that derives an ArchiveSnapshot alongside SeedHostCapacitySnapshot.
/// // Arrange: an Arc<dyn ISeedHostPort> adapter configured with an Unbounded SeedHostCapacityQuota, an InspectArchive SeedHostPortParams, and a Fresh(SeedHostInput) InspectArchive SeedHostPortPayload.
/// // Act: verify Send + Sync bounds, invoke port.invoke(params, payload), and poll the returned SeedHostPortFuture to completion.
/// // Assert: the resolved SeedHostPortReturn carries InspectArchive operation_kind, total_held_bytes == 0, and equals Some(Ok(expected_output)).
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use seed_host_port::declaration::{
///     SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostCapacitySnapshot,
///     SeedHostCapacitySnapshotConstructorParams, SeedHostEvictionPolicy, SeedHostIdentifier, SeedHostInput,
///     SeedHostInputConstructorParams, SeedHostInspectArchiveRequest,
///     SeedHostInspectArchiveRequestConstructorParams, SeedHostInvocationEnvelope, SeedHostOperationKind,
///     SeedHostOperationPayload, SeedHostOutput, SeedHostOutputConstructorParams, SeedHostOutputPayload,
///     SeedHostPlanParams, SeedHostPlanParamsConstructorParams, SeedHostQuotaMode, VoluntaryHoldingPolicy,
/// };
/// use seed_host_port::error::{
///     SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody, SeedHostError,
///     SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition, SeedHostPreEffectRefusal,
/// };
/// use seed_host_port::port::{ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload};
///
/// struct ArchivePortAdapterParams {
///     capacity_quota: SeedHostCapacityQuota,
/// }
/// struct ArchivePortAdapter {
///     capacity_quota: SeedHostCapacityQuota,
/// }
/// impl ArchivePortAdapter {
///     fn new(params: ArchivePortAdapterParams) -> Self {
///         Self { capacity_quota: params.capacity_quota }
///     }
/// }
///
/// impl ISeedHostPort for ArchivePortAdapter {
///     fn invoke<'a>(&'a self, params: SeedHostPortParams, payload: SeedHostPortPayload) -> SeedHostPortFuture<'a> {
///         let invalid_envelope_error = |unconsumed_single_use_ticket| {
///             SeedHostError::new(SeedHostErrorParams {
///                 operation: Some(params.plan_params.operation()),
///                 cause: SeedHostInfallibleCause::PreEffectRefusal {
///                     disposition: SeedHostPreEffectDisposition::ValueRefusal,
///                     member_id: Some(SeedHostIdentifier::Owned),
///                     refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key: payload.idempotency_key },
///                     unconsumed_single_use_ticket,
///                 },
///             })
///         };
///         let outcome = match payload.envelope {
///             SeedHostInvocationEnvelope::Fresh(input)
///                 if params.plan_params.operation() == SeedHostOperationKind::InspectArchive
///                     && input.operation_kind() == SeedHostOperationKind::InspectArchive =>
///             {
///                 SeedHostCapacitySnapshot::try_new(SeedHostCapacitySnapshotConstructorParams {
///                     capacity_quota: self.capacity_quota,
///                     eviction_policy: params.plan_params.eviction_policy(),
///                     voluntary_policy: params.plan_params.voluntary_policy(),
///                     obligated_bytes: 0,
///                     voluntary_bytes: 0,
///                     total_held_bytes: 0,
///                     obligated_object_count: 0,
///                     voluntary_object_count: 0,
///                 })
///                 .and_then(|capacity_snapshot| {
///                     SeedHostOutput::try_new(SeedHostOutputConstructorParams {
///                         payload: SeedHostOutputPayload::ArchiveSnapshot { holdings: Vec::new() },
///                         capacity_snapshot,
///                     })
///                 })
///                 .map_err(|err| {
///                     SeedHostError::new(SeedHostErrorParams {
///                         operation: Some(params.plan_params.operation()),
///                         cause: SeedHostInfallibleCause::AnyDispositionRefusal {
///                             member_id: Some(SeedHostIdentifier::Owned),
///                             refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
///                                 slot: None,
///                                 source: Box::new(SeedHostBoundaryError::Declaration(err)),
///                             },
///                             custody: SeedHostDispositionCustody::PreEffect {
///                                 disposition: SeedHostPreEffectDisposition::ValueRefusal,
///                                 unconsumed_single_use_ticket: None,
///                             },
///                         },
///                     })
///                 })
///             }
///             SeedHostInvocationEnvelope::Fresh(input) => Err(invalid_envelope_error(input.into_single_use_ticket())),
///             SeedHostInvocationEnvelope::ResumeByKey => Err(invalid_envelope_error(None)),
///         };
///         Box::pin(async move { outcome })
///     }
/// }
///
/// fn assert_send<T: Send>(_value: &T) {}
/// fn assert_send_sync<T: Send + Sync>(_value: &T) {}
///
/// // Arrange
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let capacity_snapshot = SeedHostCapacitySnapshot::try_new(SeedHostCapacitySnapshotConstructorParams {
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
///     payload: SeedHostOutputPayload::ArchiveSnapshot { holdings: Vec::new() },
///     capacity_snapshot,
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
///     eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
///     requested_finality: None,
///     admits_crash_repetition: false,
/// })?;
/// let inspect_request = SeedHostInspectArchiveRequest::try_new(SeedHostInspectArchiveRequestConstructorParams {
///     object_role: None,
///     target_root: None,
///     deployment_id: None,
///     holding_kind: None,
/// })?;
/// let input = SeedHostInput::try_new(SeedHostInputConstructorParams {
///     payload: SeedHostOperationPayload::InspectArchive(inspect_request),
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x71_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x82_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_020_000,
/// })?;
/// let port: Arc<dyn ISeedHostPort> = Arc::new(ArchivePortAdapter::new(ArchivePortAdapterParams {
///     capacity_quota: quota,
/// }));
/// let payload = SeedHostPortPayload {
///     idempotency_key,
///     lease_context: None,
///     envelope: SeedHostInvocationEnvelope::Fresh(input),
/// };
/// assert_send_sync(&port);
/// assert_send_sync(&payload);
///
/// // Act
/// let mut future = port.invoke(SeedHostPortParams { plan_params }, payload);
/// assert_send(&future);
/// let mut cx = Context::from_waker(Waker::noop());
/// let resolved = match Pin::as_mut(&mut future).poll(&mut cx) {
///     Poll::Ready(res) => Some(res),
///     Poll::Pending => None,
/// };
///
/// // Assert
/// let summary = match resolved {
///     Some(Ok(ref out)) => Some((out.operation_kind(), out.capacity_snapshot().total_held_bytes())),
///     Some(Err(_)) | None => None,
/// };
/// assert_eq!(summary, Some((SeedHostOperationKind::InspectArchive, 0)));
/// assert_eq!(resolved, Some(Ok(expected_output)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait ISeedHostPort: Send + Sync {
    /// Executes one seed-host custody lifecycle, verified-streaming Merkle custody challenge, or visible archive inspection operation under `params` and move-only `payload`.
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a>;
}
