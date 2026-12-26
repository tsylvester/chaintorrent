//! Ordered member table, family-call dependency, parameter, and payload records, and direct two-arm outcome, sendable future, and function-pointer aliases for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use crate::declaration::{
    TransportExecutionContext, TransportFamilyOutput, TransportIdentifier,
    TransportStagePlanParams, TransportTransferEnvelope,
};
use crate::error::TransportError;
use crate::port::SharedTransportPort;

/// Ordered member table keyed by closed [`TransportIdentifier`] and holding dynamically dispatchable [`SharedTransportPort`] handles (`SW-01`).
pub type TransportMemberMap = BTreeMap<TransportIdentifier, SharedTransportPort>;

/// Family-call dependencies holding only the constructed [`crate::port::ITransportPort`] member handles wired by a composition root or test target (`SW-01`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v4, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// // Contract: TransportCallDeps formats secret-free member identifier spellings via Debug and call_transport refuses an unwired TransportIdentifier with ValueRefusal and UnselectedIdentifier.
/// // Arrange: empty TransportCallDeps, a TranslateRootToLocator TransportStagePlanParams, and a RootScopedCiphertext empty-object translation envelope.
/// // Act: render TransportCallDeps through Debug and poll call_transport against the empty member table.
/// // Assert: Debug text equals "TransportCallDeps { members: [] }" and call_transport returns whole-equal Err(TransportError) with ValueRefusal and UnselectedIdentifier(Rqbit).
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleOutboardProduct,
///     MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
///     MerkleRootProductConstructorParams, MerkleRootView, MerkleVerifiedSliceProduct,
///     MerkleVerifiedSliceProductConstructorParams, MerkleVerifiedSliceView,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PieceGeometry,
///     PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct,
///     PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize,
///     PieceSizeConstructorParams,
/// };
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use transport_port::call::{
///     TransportCallDeps, TransportCallParams, TransportCallPayload, call_transport,
/// };
/// use transport_port::declaration::{
///     AdmittedTransportStagePlanParams, RootToLocatorTranslationEnvelope,
///     RootToLocatorTranslationEnvelopeConstructorParams, SwarmObjectIdentity,
///     SwarmObjectTarget, SwarmObjectTargetConstructorParams, TransportExecutionContext,
///     TransportIdentifier, TransportObjectKind, TransportObjectTargetForm,
///     TransportOperationKind, TransportStageOperationPlan, TransportStagePlanParams,
///     TransportTransferEnvelope, VerifiedPieceBatchPayload,
/// };
/// use transport_port::error::{
///     TransportDisposition, TransportError, TransportRefusalDetail,
///     TransportUnselectedIdentifierDisposition, TransportUnselectedIdentifierErrorParams,
/// };
///
/// // Arrange
/// let deps = TransportCallDeps { members: BTreeMap::new() };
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
/// let plan_params = TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
///     operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
///     target_form,
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
/// });
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x44_u8; MERKLE_ROOT_BYTE_LENGTH],
/// }).unwrap();
/// let object_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: MerkleRootForm::Ciphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
///     view: MerkleRootView::Ciphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         root,
///     },
/// }).unwrap();
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES }).unwrap(),
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES }).unwrap(),
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: 0,
///     }).unwrap(),
/// }).unwrap();
/// let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: geometry_form,
///     view: PieceGeometryView { geometry },
/// }).unwrap();
/// let target = SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
///     form: target_form,
///     identity: SwarmObjectIdentity::RootScopedCiphertext,
///     object_root,
///     piece_geometry,
/// }).unwrap();
/// let outboard = MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
///     form: target_form.merkle_outboard_form(),
///     view: MerkleOutboardView {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         disclosure_mode: target_form.merkle_outboard_form().disclosure_mode(),
///         root,
///         total_byte_length: 0,
///         outboard_bytes: 0_u64.to_le_bytes().to_vec(),
///     },
/// }).unwrap();
/// let root_leaf_slice = MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
///     form: target_form.merkle_verified_slice_form(),
///     view: MerkleVerifiedSliceView {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         disclosure_mode: target_form.merkle_verified_slice_form().disclosure_mode(),
///         root,
///         total_byte_length: 0,
///         slice_start: 0,
///         first_leaf_index: 0,
///         spanned_leaf_count: 1,
///         final_leaf_byte_length: 0,
///         proof_bytes: 0_u64.to_le_bytes().to_vec(),
///         slice_bytes: Vec::new(),
///         leading_leaf_prefix_bytes: Vec::new(),
///         trailing_leaf_suffix_bytes: Vec::new(),
///     },
/// }).unwrap();
/// let envelope = TransportTransferEnvelope::TranslateRootToLocator(
///     RootToLocatorTranslationEnvelope::try_new(RootToLocatorTranslationEnvelopeConstructorParams {
///         form: plan_params.expected_input_form(),
///         target,
///         outboard,
///         verified_payload: VerifiedPieceBatchPayload::EmptyObjectRootLeaf { root_leaf_slice },
///         relay_hint_uri: None,
///     }).unwrap(),
/// );
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// }).unwrap();
/// let params = TransportCallParams { identifier: TransportIdentifier::Rqbit, plan_params };
/// let payload = TransportCallPayload {
///     execution_context: TransportExecutionContext { idempotency_key: key },
///     envelope,
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let mut fut = call_transport(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) else {
///     panic!("unselected identifier refusal resolves immediately");
/// };
///
/// // Assert
/// assert_eq!(debug_text, "TransportCallDeps { members: [] }");
/// let expected_err = TransportError::unselected_identifier(
///     TransportUnselectedIdentifierErrorParams {
///         disposition: TransportUnselectedIdentifierDisposition::ValueRefusal,
///         identifier: TransportIdentifier::Rqbit,
///         operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
///         idempotency_key: Some(key),
///     },
/// );
/// let err = outcome.expect_err("absent member identifier must refuse dispatch");
/// assert_eq!(err, expected_err);
/// assert_eq!(err.disposition(), TransportDisposition::ValueRefusal);
/// assert_eq!(err.member_identifier(), Some(TransportIdentifier::Rqbit));
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&TransportRefusalDetail::UnselectedIdentifier {
///         identifier: TransportIdentifier::Rqbit,
///     })
/// );
/// ```
#[derive(Clone)]
pub struct TransportCallDeps {
    /// Ordered table of dynamically dispatchable [`SharedTransportPort`] handles keyed by [`TransportIdentifier`].
    pub members: TransportMemberMap,
}

/// Selected member identifier and fold-admitted stage plan parameters for [`super::call_transport`] (`SW-01`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v4, BRANCH-CALL-PARAMS-ORDER
/// // Contract: TransportCallParams projects expected_input_form and computed_output_form deterministically without reading runtime payload bytes and orders deterministically by identifier then plan_params.
/// // Arrange: two TransportCallParams values under TransportIdentifier::Rqbit for TranslateRootToLocator and AcquireVerifiedPieces.
/// // Act: project expected_input_form and computed_output_form and collect both parameters into a BTreeSet in reverse order.
/// // Assert: expected_input_form equals TranslateRootToLocator, computed_output_form equals VerifiedPieceBatch, and BTreeSet ranks TranslateRootToLocator before AcquireVerifiedPieces.
/// use std::collections::BTreeSet;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use transport_port::call::TransportCallParams;
/// use transport_port::declaration::{
///     AdmittedTransportStagePlanParams, TransportDialingOperationKind, TransportIdentifier,
///     TransportObjectKind, TransportObjectTargetForm, TransportPeerDialPolicy,
///     TransportStageOperationPlan, TransportStagePlanParams, TransportTransferEnvelopeForm,
///     TransportVerifiedOutputForm,
/// };
///
/// // Arrange
/// let target_form = TransportObjectTargetForm {
///     object_kind: TransportObjectKind::RootScopedCiphertext,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     geometry_form: PieceGeometryForm::FieldFrame {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
/// };
/// let translate_params = TransportCallParams {
///     identifier: TransportIdentifier::Rqbit,
///     plan_params: TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
///         operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
///         target_form,
///         locator_kind: SwarmLocatorKind::BitTorrentV1,
///         swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     }),
/// };
/// let acquire_params = TransportCallParams {
///     identifier: TransportIdentifier::Rqbit,
///     plan_params: TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
///         operation_plan: TransportStageOperationPlan::Dialing {
///             operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
///             peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
///         },
///         target_form,
///         locator_kind: SwarmLocatorKind::BitTorrentV1,
///         swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     }),
/// };
///
/// // Act
/// let ordered: Vec<TransportCallParams> = BTreeSet::from([acquire_params, translate_params])
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     translate_params.expected_input_form(),
///     TransportTransferEnvelopeForm::TranslateRootToLocator {
///         target_form,
///         emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
///         emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     }
/// );
/// assert_eq!(
///     acquire_params.computed_output_form(),
///     TransportVerifiedOutputForm::VerifiedPieceBatch {
///         target_form,
///         locator_kind: SwarmLocatorKind::BitTorrentV1,
///         swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     }
/// );
/// assert_eq!(ordered, vec![translate_params, acquire_params]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportCallParams {
    /// Selected [`TransportIdentifier`] member key in [`TransportCallDeps::members`].
    pub identifier: TransportIdentifier,
    /// Fold-admitted [`TransportStagePlanParams`] projecting expected input and computed output forms deterministically.
    pub plan_params: TransportStagePlanParams,
}

/// Per-call execution context and per-object swarm transfer envelope for [`super::call_transport`] (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportCallPayload {
    /// Per-call execution context carrying [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`].
    pub execution_context: TransportExecutionContext,
    /// Per-object swarm transfer input envelope (`TranslateRootToLocator`, `AcquireVerifiedPieces`, or `StageVerifiedObjectForSeeding`).
    pub envelope: TransportTransferEnvelope,
}

/// Direct two-arm family-call outcome returning [`TransportFamilyOutput`] or [`TransportError`] with zero per-function return wrapper (`SW-01`).
pub type TransportCallReturn = Result<TransportFamilyOutput, TransportError>;

/// Heap-allocated sendable future returned by [`super::call_transport`] (`SW-01`).
pub type TransportCallFuture<'a> = Pin<Box<dyn Future<Output = TransportCallReturn> + Send + 'a>>;

/// Function-pointer signature of [`super::call_transport`] (`SW-01`).
pub type CallTransportFn = for<'a> fn(
    &'a TransportCallDeps,
    TransportCallParams,
    TransportCallPayload,
) -> TransportCallFuture<'a>;

pub(super) type InternalOutputValidationReturn =
    Result<(), crate::declaration::TransportDeclarationError>;
