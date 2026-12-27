//! Public telemetry target constant, adapter constructor parameters, return alias, and cohesive
//! [`RqbitTransportAdapter`] struct for [`super`].

use clock_port::call::CallClockDeps;
use clock_port::declaration::RetryBackoffBounds;
use hashing_port::call::HashingCallDeps;

use crate::declaration::RqbitTransportDeclaration;
use crate::error::RqbitTransportError;
use crate::settings::RqbitTransportSettings;

/// Fixed `tracing` target attached to every adapter operation span, inner-call span, and
/// structured outcome, retry, deadline, or bound event (`RO-04`, `RO-05@v2`, `XA-10@v3`).
pub const RQBIT_TRANSPORT_TELEMETRY_TARGET: &str = "adapter_transport_rqbit::adapter";

/// Constructor parameters consumed by [`RqbitTransportAdapter::try_new`], pairing admitted
/// [`RqbitTransportSettings`] with constructed [`HashingCallDeps`] and [`CallClockDeps`].
#[derive(Debug)]
pub struct RqbitTransportAdapterConstructorParams {
    /// Pre-fold admitted operational settings restricted to `SwarmLocatorKind::BitTorrentV1`.
    pub settings: RqbitTransportSettings,
    /// Constructed `hashing-port/call` collaborator map carrying wired `CtMerkle` and `Blake3Bao`.
    pub hashing_deps: HashingCallDeps,
    /// Constructed `clock-port/call` collaborator map carrying wired `OsClock` for split
    /// `read_clock` monotonic deadline tracking and `wait_clock_retry` backoff waits (`XA-10@v3`).
    pub clock_deps: CallClockDeps,
}

/// Direct two-arm construction outcome returned by [`RqbitTransportAdapter::try_new`].
pub type RqbitTransportAdapterTryNewReturn = Result<RqbitTransportAdapter, RqbitTransportError>;

/// Private encapsulated `librqbit` `chaintorrent-overlay` session engine state.
pub(super) struct RqbitEngineState {
    pub(super) inner: super::engine::RqbitSessionEngine,
}

/// Internal boxed-error result alias avoiding `clippy::result_large_err` on private helpers.
pub(super) type InternalAdapterReturn<T> = Result<T, Box<transport_port::error::TransportError>>;

/// Cohesive `ITransportPort` swarm object transport adapter for `TransportIdentifier::Rqbit`
/// over private `librqbit` `9.0.1` `chaintorrent-overlay` (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`,
/// `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-ADAPTER-NEW-VALID-AND-PROJECTIONS, BRANCH-TRANSLATE-SUCCESS
/// // Contract: RqbitTransportAdapter::try_new validates wired inner hashing and clock collaborators, exposes read-only settings/declaration and secret-free Debug, converts to SharedTransportPort, and translates a 0-byte EmptyObjectRootLeaf into a BitTorrentV1 SwarmLocatorProduct.
/// // Arrange: loopback-only RqbitTransportSettings with UPnP disabled, wired concrete-hashing-ct-merkle and concrete-hashing-blake3-bao HashingCallDeps, wired clock-port substitute CallClockDeps, and a 0-byte RootScopedCiphertext TranslateRootToLocator invocation.
/// // Act: construct RqbitTransportAdapter::try_new, inspect settings/declaration/Debug, convert into SharedTransportPort, and poll ITransportPort::invoke on TranslateRootToLocator.
/// // Assert: try_new succeeds, Debug exposes declaration and settings without private engine handles, and TranslateRootToLocator resolves to Ok(TransportFamilyOutput::LocatorTranslated) carrying a canonical BitTorrentV1 magnet URI.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use adapter_transport_rqbit::adapter::{
///     RQBIT_TRANSPORT_TELEMETRY_TARGET, RqbitTransportAdapter,
///     RqbitTransportAdapterConstructorParams,
/// };
/// use adapter_transport_rqbit::settings::{
///     ListenInterfaceScope, ListenPortPolicy, RqbitTransportSettings,
///     RqbitTransportSettingsConstructorParams, RqbitSettingsSchemaVersion,
///     PeerEncryptionPolicy, DEFAULT_CALL_DEADLINE_MILLIS,
///     DEFAULT_PEER_CONNECTIONS_PER_OBJECT, DEFAULT_RETRY_ATTEMPTS,
///     DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
///     DEFAULT_TOTAL_PEER_CONNECTIONS,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use clock_port::call::{
///     CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
///     build_wired_clock_member,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
///     ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
/// };
/// use clock_port::port_substitute::{
///     ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides,
///     build_clock_port_substitute,
/// };
/// use concrete_hashing_blake3_bao::concrete::{
///     ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
///     ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
/// };
/// use concrete_hashing_blake3_bao::settings::{
///     AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
/// };
/// use concrete_hashing_ct_merkle::concrete::{
///     CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::declaration::{
///     CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
/// use hashing_port::call::{HashingCallDeps, HashingCallMember, HashingCallParams, call_hashing};
/// use hashing_port::declaration::{
///     HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
///     HashingByteInputRole, HashingByteInputView, HashingIdentifier, HashingInput, HashingOutput,
///     HashingSliceRangeForm, HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
///     HashingSliceRangeView, HashingStagePlanParams,
/// };
/// use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PieceGeometry,
///     PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct, PieceGeometryView,
///     PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView,
/// };
/// use transport_port::declaration::{
///     AdmittedTransportHolderScopeParams, AdmittedTransportStagePlanParams,
///     RootToLocatorTranslationEnvelope, RootToLocatorTranslationEnvelopeConstructorParams,
///     SwarmObjectIdentity, SwarmObjectTarget, SwarmObjectTargetConstructorParams,
///     TransportDialingOperationKind, TransportExecutionContext, TransportFamilyOutput,
///     TransportHolderOperationScope, TransportHolderScope, TransportObjectKind,
///     TransportObjectTargetForm, TransportOperationKind, TransportPeerDialPolicy,
///     TransportStageOperationPlan, TransportStagePlanParams, TransportTransferEnvelope,
///     VerifiedPieceBatchPayload,
/// };
/// use transport_port::port::{TransportPortParams, TransportPortPayload};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Arrange
/// let holder_scope = TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
///     operation_scope: TransportHolderOperationScope::Dialing {
///         first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
///         additional_operations: BTreeSet::from([
///             TransportOperationKind::TranslateRootToLocator,
///             TransportOperationKind::StageVerifiedObjectForSeeding,
///         ]),
///         first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
///         additional_peer_dial_policies: BTreeSet::new(),
///     },
///     first_object_kind: TransportObjectKind::DeploymentCiphertext,
///     additional_object_kinds: BTreeSet::from([
///         TransportObjectKind::HeaderSidecar,
///         TransportObjectKind::RootScopedCiphertext,
///     ]),
///     first_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     additional_locator_kinds: BTreeSet::new(),
/// });
/// let settings = RqbitTransportSettings::try_new(RqbitTransportSettingsConstructorParams {
///     schema_version: RqbitSettingsSchemaVersion::V1,
///     holder_scope,
///     listen_interface: ListenInterfaceScope::LoopbackOnly,
///     listen_port: ListenPortPolicy::RandomEphemeral,
///     enable_upnp_port_mapping: false,
///     max_peer_connections_per_object: DEFAULT_PEER_CONNECTIONS_PER_OBJECT,
///     max_total_peer_connections: DEFAULT_TOTAL_PEER_CONNECTIONS,
///     peer_encryption_policy: PeerEncryptionPolicy::Required,
///     call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
///     retry_initial_backoff_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
///     retry_backoff_ceiling_millis: DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
///     max_retry_attempts: DEFAULT_RETRY_ATTEMPTS,
/// })?;
/// let ct_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::json!({}),
/// })?;
/// let ct_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
///     member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
///     admitted_settings: Some(ct_settings),
/// })?;
/// let ct_member_decl = ct_decl.member_declaration().clone();
/// let ct_port = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
///     settings: ct_settings,
///     declaration: ct_decl,
/// });
/// let bao_settings = admit_blake3_bao_settings(
///     &AdmitBlake3BaoSettingsDeps {},
///     AdmitBlake3BaoSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let bao_member = construct_blake3_bao_hashing(
///     &ConstructBlake3BaoHashingDeps {},
///     ConstructBlake3BaoHashingParams {},
///     ConstructBlake3BaoHashingPayload { settings: bao_settings },
/// )?
/// .member;
/// let hashing_deps = HashingCallDeps {
///     members: BTreeMap::from([
///         (
///             HashingIdentifier::CtMerkle,
///             HashingCallMember {
///                 declaration: ct_member_decl,
///                 port: Arc::new(ct_port),
///             },
///         ),
///         (HashingIdentifier::Blake3Bao, bao_member),
///     ]),
/// };
/// let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///     base_delay_millis: settings.retry_initial_backoff_millis(),
///     max_ceiling_millis: settings.retry_backoff_ceiling_millis(),
///     max_attempts: u32::from(settings.max_retry_attempts()),
/// })?;
/// let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
///     accepted_request_forms: BTreeSet::from([
///         ClockRequestForm::MonotonicSample,
///         ClockRequestForm::RetryBackoffWait(retry_bounds),
///     ]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })?;
/// let clock_sub: ClockPortSubstitute = build_clock_port_substitute(
///     ClockPortSubstituteConstructorParamsOverrides {
///         declaration: Some(clock_decl.clone()),
///         ..Default::default()
///     },
/// );
/// let clock_deps: CallClockDeps = build_call_clock_deps(
///     BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         build_wired_clock_member(
///             Box::new(clock_sub),
///             WiredClockMemberOverrides {
///                 declaration: Some(clock_decl),
///             },
///         ),
///     )]),
///     CallClockDepsOverrides::default(),
/// );
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000_u64,
/// })?;
/// let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
///     form: HashingByteInputForm {
///         input_role: HashingByteInputRole::EncryptedPayload,
///         max_payload_bytes: 0,
///     },
///     view: HashingByteInputView {
///         input_role: HashingByteInputRole::EncryptedPayload,
///         payload_bytes: Vec::new(),
///     },
/// })?;
/// let HashingOutput::CommitMerkle { root, outboard: Some(outboard) } = call_hashing(
///     &hashing_deps,
///     HashingCallParams {
///         identifier: HashingIdentifier::CtMerkle,
///         plan_params: HashingStagePlanParams::CommitMerkle {
///             target_root_form: MerkleRootForm::Ciphertext {
///                 scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///             emit_outboard: true,
///         },
///     },
///     HashingPortPayload {
///         idempotency_key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
///             payload_bytes: byte_input.clone(),
///             verification_secret: None,
///         }),
///     },
/// )?
/// else {
///     return Err("expected CommitMerkle".into());
/// };
/// let slice_range = HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
///     form: HashingSliceRangeForm { max_slice_bytes: 0 },
///     view: HashingSliceRangeView { slice_start: 0, slice_byte_length: 0 },
/// })?;
/// let HashingOutput::ExtractVerifiedSlice { verified_slice } = call_hashing(
///     &hashing_deps,
///     HashingCallParams {
///         identifier: HashingIdentifier::CtMerkle,
///         plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
///             max_slice_bytes: 0,
///         },
///     },
///     HashingPortPayload {
///         idempotency_key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
///             object_bytes: byte_input,
///             outboard: outboard.clone(),
///             slice_range,
///             verification_secret: None,
///         }),
///     },
/// )?
/// else {
///     return Err("expected ExtractVerifiedSlice".into());
/// };
/// let geometry_form = PieceGeometryForm::FieldFrame {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     extent_width: ExtentWireWidth::SixtyFour,
/// };
/// let target_form = TransportObjectTargetForm {
///     object_kind: TransportObjectKind::RootScopedCiphertext,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     geometry_form,
/// };
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
///         bytes: MIN_PIECE_SIZE_BYTES,
///     })?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: 0,
///     })?,
/// })?;
/// let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: geometry_form,
///     view: PieceGeometryView { geometry },
/// })?;
/// let target = SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
///     form: target_form,
///     identity: SwarmObjectIdentity::RootScopedCiphertext,
///     object_root: root,
///     piece_geometry,
/// })?;
/// let plan_params = TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
///     operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
///     target_form,
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
/// });
/// let envelope = TransportTransferEnvelope::TranslateRootToLocator(
///     RootToLocatorTranslationEnvelope::try_new(RootToLocatorTranslationEnvelopeConstructorParams {
///         form: plan_params.expected_input_form(),
///         target,
///         outboard,
///         verified_payload: VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
///             root_leaf_slice: verified_slice,
///         },
///         relay_hint_uri: None,
///     })?,
/// );
/// let runtime = tokio::runtime::Builder::new_current_thread().build()?;
///
/// // Act
/// let adapter = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
///     settings: settings.clone(),
///     hashing_deps,
///     clock_deps,
/// })?;
/// let debug_text = format!("{adapter:?}");
/// assert_eq!(adapter.settings(), &settings);
/// assert_eq!(adapter.declaration().holder_scope(), settings.holder_scope());
/// let shared_port = adapter.into_shared_port();
/// let outcome = runtime.block_on(shared_port.invoke(
///     TransportPortParams { plan_params },
///     TransportPortPayload {
///         execution_context: TransportExecutionContext { idempotency_key },
///         envelope,
///     },
/// ))?;
///
/// // Assert
/// assert_eq!(RQBIT_TRANSPORT_TELEMETRY_TARGET, "adapter_transport_rqbit::adapter");
/// assert!(debug_text.contains("RqbitTransportAdapter"));
/// assert!(debug_text.contains("declaration"));
/// assert!(debug_text.contains("settings"));
/// let TransportFamilyOutput::LocatorTranslated(translated) = outcome else {
///     return Err("expected LocatorTranslated".into());
/// };
/// let decoded_locator = translated.locator().decode_receipt(DecodeSwarmLocatorParams {
///     accepted_form: translated.locator().form(),
/// })?;
/// let SwarmLocatorPayloadView::BitTorrentV1(v1) = decoded_locator.view.addressing else {
///     return Err("expected BitTorrentV1".into());
/// };
/// assert!(v1.magnet_uri.starts_with("magnet:?xt=urn:btih:"));
/// assert!(!v1.magnet_uri.contains("x.pe="));
/// # Ok(())
/// # }
/// ```
pub struct RqbitTransportAdapter {
    pub(super) settings: RqbitTransportSettings,
    pub(super) declaration: RqbitTransportDeclaration,
    pub(super) hashing_deps: HashingCallDeps,
    pub(super) clock_deps: CallClockDeps,
    pub(super) retry_bounds: Option<RetryBackoffBounds>,
    pub(super) engine: RqbitEngineState,
}
