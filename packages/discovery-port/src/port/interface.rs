//! Per-call parameter carrier [`DiscoveryPortParams`], direct two-arm outcome alias [`DiscoveryPortReturn`], heap-allocated sendable future alias [`DiscoveryPortCallFuture`], and dynamically dispatchable [`IDiscoveryPort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::{
    DiscoveryInvocationPayload, DiscoveryMemberCandidateBatch, DiscoveryStagePlanParams,
};
use crate::error::DiscoveryError;

/// Per-call control and stage-plan parameter carrier supplied to [`IDiscoveryPort::invoke`] (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02
/// // Contract: DiscoveryPortParams wraps validated DiscoveryStagePlanParams with deterministic value equality and total ordering across configured non-authoritative source sets.
/// // Arrange: one Dht-plus-SeederMap GlobalUnicast stage plan and one Local-only LocalNetwork stage plan.
/// // Act: wrap both plans in DiscoveryPortParams, inspect plan_params accessors, and order them in a BTreeSet.
/// // Assert: Local-only params precede Dht-plus-SeederMap params under Ord, and wan_params preserves SeederMap membership and the 64 per-source candidate ceiling.
/// use std::collections::BTreeSet;
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryDeclarationError, DiscoveryIdentifier,
///     DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
/// };
/// use discovery_port::port::DiscoveryPortParams;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::swarm_locators::SwarmCodecKind;
///
/// // Arrange
/// let wan_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([
///             DiscoveryIdentifier::Dht,
///             DiscoveryIdentifier::SeederMap,
///         ]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::FieldFrame,
///         max_candidates_per_source: 64,
///         max_aggregated_candidates: 256,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Hard,
///     },
/// )?;
/// let lan_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([DiscoveryIdentifier::Local]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::LocalNetwork,
///         output_codec_kind: SwarmCodecKind::EvmAbi,
///         max_candidates_per_source: 32,
///         max_aggregated_candidates: 32,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
///
/// // Act
/// let wan_params = DiscoveryPortParams { plan_params: wan_plan };
/// let lan_params = DiscoveryPortParams { plan_params: lan_plan };
/// let ordered: Vec<DiscoveryPortParams> = BTreeSet::from([wan_params.clone(), lan_params.clone()])
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(ordered, vec![lan_params, wan_params.clone()]);
/// assert!(wan_params.plan_params.includes_source(DiscoveryIdentifier::SeederMap));
/// assert_eq!(wan_params.plan_params.max_candidates_per_source(), 64);
/// # Ok::<(), DiscoveryDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortParams {
    /// Validated stage plan parameters governing configured discovery sources, reachability policy, output codec, per-source and aggregated candidate ceilings, and `seeder_map` settlement tier.
    pub plan_params: DiscoveryStagePlanParams,
}

/// Direct two-arm port outcome returning a single source's [`DiscoveryMemberCandidateBatch`] or a uniquely owned thread-safe [`DiscoveryError`] (`SW-02`).
pub type DiscoveryPortReturn = Result<DiscoveryMemberCandidateBatch, DiscoveryError>;

/// Heap-allocated sendable future returned by [`IDiscoveryPort::invoke`], tying lifetime `'a` strictly to `&'a self` while consuming per-call parameters and payload by value.
pub type DiscoveryPortCallFuture<'a> =
    Pin<Box<dyn Future<Output = DiscoveryPortReturn> + Send + 'a>>;

/// Dynamically dispatchable non-authoritative peer-discovery port trait implemented whole by every `discovery-port` adapter and `port_substitute` (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02
/// // Contract: IDiscoveryPort is dyn-compatible and Send + Sync across &dyn, Box<dyn>, and Arc<dyn>, delivering source-tagged DiscoveryMemberCandidateBatch on Fresh locator queries and refusing ResumeByKey with UnsupportedResumeEnvelope inside a Send DiscoveryPortCallFuture.
/// // Arrange: an infallible static Dht port adapter holding a validated source-tagged CandidatePeerProduct batch committed to a CtMerkle512_4kV1 MerkleRoot, Fresh and ResumeByKey DiscoveryInvocationPayload envelopes sharing a StageIdempotencyKey, and validated DiscoveryPortParams.
/// // Act: assert Send + Sync bounds, invoke &dyn IDiscoveryPort and Arc<dyn IDiscoveryPort> with Fresh, and invoke Box<dyn IDiscoveryPort> with ResumeByKey.
/// // Assert: Fresh calls resolve Ready(Ok(batch)) attributed to DiscoveryIdentifier::Dht, and ResumeByKey resolves Ready(Err(DiscoveryError)) with ValueRefusal and UnsupportedResumeEnvelope carrying the exact StageIdempotencyKey.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryEffectPosture, DiscoveryIdentifier,
///     DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
///     DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm,
///     DiscoveryMemberCandidateBatch, DiscoveryMemberCandidateBatchConstructorParams,
///     DiscoveryMemberOutputForm, DiscoveryStagePlanParams,
///     DiscoveryStagePlanParamsConstructorParams,
/// };
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail,
///     DiscoveryRefusalDetailErrorParams,
/// };
/// use discovery_port::port::{
///     DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, CandidatePeerEndpoint, CandidatePeerForm,
///     CandidatePeerProduct, CandidatePeerProductConstructorParams, CandidatePeerView,
///     DecodeSwarmLocatorParams, DiscoverySourceId, Ipv4PeerEndpoint, SwarmCodecKind,
///     SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
///     SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
/// };
///
/// struct StaticDhtAdapterParams {
///     expected_root: MerkleRoot,
///     batch: DiscoveryMemberCandidateBatch,
/// }
///
/// struct StaticDhtAdapter {
///     expected_root: MerkleRoot,
///     batch: DiscoveryMemberCandidateBatch,
/// }
///
/// impl StaticDhtAdapter {
///     fn new(params: StaticDhtAdapterParams) -> Self {
///         Self {
///             expected_root: params.expected_root,
///             batch: params.batch,
///         }
///     }
/// }
///
/// impl IDiscoveryPort for StaticDhtAdapter {
///     fn invoke<'a>(
///         &'a self,
///         params: DiscoveryPortParams,
///         payload: DiscoveryInvocationPayload,
///     ) -> DiscoveryPortCallFuture<'a> {
///         Box::pin(async move {
///             match payload.envelope {
///                 DiscoveryInvocationEnvelope::ResumeByKey => {
///                     Err(DiscoveryError::from_refusal_detail(
///                         DiscoveryRefusalDetailErrorParams {
///                             disposition: DiscoveryDisposition::ValueRefusal,
///                             member: Some(DiscoveryIdentifier::Dht),
///                             detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
///                                 idempotency_key: payload.idempotency_key,
///                                 effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///                             },
///                         },
///                     ))
///                 }
///                 DiscoveryInvocationEnvelope::Fresh(query) => {
///                     if !params.plan_params.includes_source(DiscoveryIdentifier::Dht) {
///                         return Err(DiscoveryError::from_refusal_detail(
///                             DiscoveryRefusalDetailErrorParams {
///                                 disposition: DiscoveryDisposition::ValueRefusal,
///                                 member: Some(DiscoveryIdentifier::Dht),
///                                 detail: DiscoveryRefusalDetail::UnselectedIdentifier {
///                                     identifier: DiscoveryIdentifier::Dht,
///                                 },
///                             },
///                         ));
///                     }
///                     for locator in query.locators() {
///                         let decoded = locator
///                             .decode_receipt(DecodeSwarmLocatorParams {
///                                 accepted_form: locator.form(),
///                             })
///                             .map_err(|err| {
///                                 DiscoveryError::from_refusal_detail(
///                                     DiscoveryRefusalDetailErrorParams {
///                                         disposition: DiscoveryDisposition::ValueRefusal,
///                                         member: Some(DiscoveryIdentifier::Dht),
///                                         detail: DiscoveryRefusalDetail::SwarmLocators(err),
///                                     },
///                                 )
///                             })?;
///                         let actual_root = *decoded.view.target.object_root();
///                         if actual_root != self.expected_root {
///                             return Err(DiscoveryError::from_refusal_detail(
///                                 DiscoveryRefusalDetailErrorParams {
///                                     disposition: DiscoveryDisposition::ValueRefusal,
///                                     member: Some(DiscoveryIdentifier::Dht),
///                                     detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
///                                         expected_root: self.expected_root,
///                                         actual_root,
///                                     },
///                                 },
///                             ));
///                         }
///                     }
///                     Ok(self.batch.clone())
///                 }
///             }
///         })
///     }
/// }
///
/// fn assert_send<T: Send>() {}
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// // Arrange
/// assert_send_sync::<dyn IDiscoveryPort>();
/// assert_send::<DiscoveryPortCallFuture<'_>>();
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x33_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: SwarmLocatorForm::BitTorrentV1RootOnly {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     },
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::RootOnly { object_root },
///         addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
///             btih: [0x44_u8; BTIH_V1_BYTE_LENGTH],
///             magnet_uri: format!("magnet:?xt=urn:btih:{}", "44".repeat(BTIH_V1_BYTE_LENGTH)),
///         }),
///     },
/// })?;
/// let candidate = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form: CandidatePeerForm::GlobalUnicastAdmitted {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     },
///     view: CandidatePeerView {
///         source_id: DiscoverySourceId::Dht,
///         object_root,
///         endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///             octets: [1, 1, 1, 1],
///             port: 6_881,
///         }),
///     },
/// })?;
/// let expected_batch = DiscoveryMemberCandidateBatch::try_new(
///     DiscoveryMemberCandidateBatchConstructorParams {
///         output_form: DiscoveryMemberOutputForm::GlobalUnicast {
///             source: DiscoveryIdentifier::Dht,
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: SwarmCodecKind::FieldFrame,
///         },
///         candidates: vec![candidate],
///     },
/// )?;
/// let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
///     query_form: DiscoveryLocatorQueryForm::RootOnly {
///         locator_kind: SwarmLocatorKind::BitTorrentV1,
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     },
///     locators: vec![locator],
/// })?;
/// let params = DiscoveryPortParams {
///     plan_params: DiscoveryStagePlanParams::try_new(
///         DiscoveryStagePlanParamsConstructorParams {
///             configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
///             admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///             output_codec_kind: SwarmCodecKind::FieldFrame,
///             max_candidates_per_source: 16,
///             max_aggregated_candidates: 64,
///             minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///         },
///     )?,
/// };
/// let adapter = StaticDhtAdapter::new(StaticDhtAdapterParams {
///     expected_root: object_root,
///     batch: expected_batch.clone(),
/// });
/// let borrowed_port: &dyn IDiscoveryPort = &adapter;
/// let shared_port: Arc<dyn IDiscoveryPort> = Arc::new(StaticDhtAdapter::new(
///     StaticDhtAdapterParams {
///         expected_root: object_root,
///         batch: expected_batch.clone(),
///     },
/// ));
/// let boxed_port: Box<dyn IDiscoveryPort> = Box::new(StaticDhtAdapter::new(
///     StaticDhtAdapterParams {
///         expected_root: object_root,
///         batch: expected_batch.clone(),
///     },
/// ));
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut borrowed_fut = borrowed_port.invoke(
///     params.clone(),
///     DiscoveryInvocationPayload {
///         idempotency_key: key,
///         envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
///     },
/// );
/// let mut shared_fut = shared_port.invoke(
///     params.clone(),
///     DiscoveryInvocationPayload {
///         idempotency_key: key,
///         envelope: DiscoveryInvocationEnvelope::Fresh(query),
///     },
/// );
/// let mut resume_fut = boxed_port.invoke(
///     params,
///     DiscoveryInvocationPayload {
///         idempotency_key: key,
///         envelope: DiscoveryInvocationEnvelope::ResumeByKey,
///     },
/// );
///
/// // Assert
/// assert_eq!(borrowed_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(expected_batch.clone())));
/// assert_eq!(shared_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(expected_batch)));
/// assert_eq!(
///     resume_fut.as_mut().poll(&mut cx),
///     Poll::Ready(Err(DiscoveryError::from_refusal_detail(
///         DiscoveryRefusalDetailErrorParams {
///             disposition: DiscoveryDisposition::ValueRefusal,
///             member: Some(DiscoveryIdentifier::Dht),
///             detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
///                 idempotency_key: key,
///                 effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///             },
///         },
///     )))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IDiscoveryPort: Send + Sync {
    /// Executes a single read-only discovery invocation over validated stage plan parameters and locator-query payload, returning a source-attributed [`DiscoveryMemberCandidateBatch`] or [`DiscoveryError`] inside a heap-allocated [`Send`] future.
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a>;
}
