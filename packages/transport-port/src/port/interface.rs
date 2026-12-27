//! Dynamically dispatchable [`ITransportPort`] trait, three-argument invocation parameter and payload structs, direct two-arm outcome and sendable future type aliases, and named trait-object handle aliases for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::declaration::{
    TransportExecutionContext, TransportFamilyOutput, TransportStagePlanParams,
    TransportTransferEnvelope,
};
use crate::error::TransportError;

/// Fixed call parameters for [`ITransportPort::invoke`] carrying fold-admitted [`TransportStagePlanParams`] without [`crate::declaration::TransportIdentifier`] (`SW-01@v2`, `SW-06@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportPortParams {
    /// Fold-admitted stage plan parameters projecting expected input and computed output form descriptors with zero runtime payload values.
    pub plan_params: TransportStagePlanParams,
}

/// Per-call runtime payload for [`ITransportPort::invoke`] pairing [`TransportExecutionContext`] with one per-object [`TransportTransferEnvelope`] (`SW-01@v2`, `SW-06@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, SW-06@v2
/// // Contract: AcquireVerifiedPieces over BorrowedTransportPort refuses corrupted unverified pieces as ValueRefusal (PieceMerkleVerificationRefusal) and reports mid-window peer disconnects as PreEffectFailure (ResumableTransferInterrupted) with exact missing-piece progress and zero unauthenticated partial byte exposure.
/// // Arrange: a 2-piece (32 KiB) RootScopedCiphertext SwarmObjectTarget, AcquireVerifiedPieces TransportPortParams and TransportPortPayload requesting [PieceIndex(0), PieceIndex(1)], and two BorrowedTransportPort substitutes simulating pre-storage Merkle failure and mid-window peer disconnection after PieceIndex(0).
/// // Act: invoke both BorrowedTransportPort handles with (params, payload) and poll their TransportPortCallFuture values.
/// // Assert: the Merkle-refusing port returns whole-equal Err(TransportError) with ValueRefusal (PieceMerkleVerificationRefusal on PieceIndex(1)) and the interrupted port returns whole-equal Err(TransportError) with PreEffectFailure (ResumableTransferInterrupted with verified_piece_count == 1, remaining_piece_count == 1, and next_missing_piece_index == Some(PieceIndex(1))), both preserving resumable pre-effect state.
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootProduct, MerkleRootProductConstructorParams,
///     MerkleRootView,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PieceGeometry,
///     PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct,
///     PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams, PieceIndex,
///     PieceIndexConstructorParams, PieceSize, PieceSizeConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView,
///     SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
///     SwarmLocatorView,
/// };
/// use transport_port::declaration::{
///     AdmittedTransportStagePlanParams, PieceAcquisitionEnvelopeConstructorParams,
///     PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope, SwarmObjectIdentity,
///     SwarmObjectTarget, SwarmObjectTargetConstructorParams, TransportDeclarationError,
///     TransportDialingOperationKind, TransportExecutionContext, TransportIdentifier,
///     TransportObjectKind, TransportObjectTargetForm, TransportOperationKind,
///     TransportPeerDialPolicy, TransportStageOperationPlan, TransportStagePlanParams,
///     TransportTransferEnvelope,
/// };
/// use transport_port::error::{
///     TransportDisposition, TransportError, TransportErrorCause, TransportErrorConstructorParams,
///     TransportInterruptionReason, TransportNetworkOperationKind, TransportObjectErrorScope,
///     TransportPieceMerkleVerificationRefusalParams, TransportPieceVerificationFailureReason,
///     TransportRefusalDetail, TransportResumableTransferInterruptedParams,
///     TransportResumableWindowProgress, TransportResumableWindowProgressConstructorParams,
///     TransportWindowProgressParams, TransportWindowProgressState, VerifiedWindowPieceCount,
/// };
/// use transport_port::port::{
///     BorrowedTransportPort, ITransportPort, TransportPortCallFuture, TransportPortParams,
///     TransportPortPayload, TransportPortReturn,
/// };
///
/// struct CannedFailurePort {
///     merkle_refusal: bool,
///     object_root: MerkleRoot,
///     geometry_form: PieceGeometryForm,
///     piece_one: PieceIndex,
/// }
///
/// impl ITransportPort for CannedFailurePort {
///     fn invoke<'a>(
///         &'a self,
///         params: TransportPortParams,
///         payload: TransportPortPayload,
///     ) -> TransportPortCallFuture<'a> {
///         Box::pin(async move {
///             let scope = TransportObjectErrorScope::RootScopedCiphertext {
///                 object_root: self.object_root,
///             };
///             if self.merkle_refusal {
///                 Err(TransportError::piece_merkle_verification_refusal(
///                     TransportPieceMerkleVerificationRefusalParams {
///                         member_identifier: Some(TransportIdentifier::Rqbit),
///                         operation_kind: Some(params.plan_params.operation_kind()),
///                         idempotency_key: Some(payload.execution_context.idempotency_key),
///                         object_scope: scope,
///                         merkle_codec_kind: params.plan_params.target_form().merkle_codec_kind,
///                         swarm_codec_kind: params.plan_params.swarm_codec_kind(),
///                         offending_piece_index: Some(self.piece_one),
///                         reason:
///                             TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
///                     },
///                 ))
///             } else {
///                 let progress = TransportResumableWindowProgress::from_window_state(
///                     TransportWindowProgressParams {
///                         geometry_form: self.geometry_form,
///                         state: TransportWindowProgressState::MissingPiecesRemain {
///                             verified_pieces: VerifiedWindowPieceCount::WindowCount(1),
///                             next_missing_piece_index: self.piece_one,
///                             additional_pieces_beyond_floor: 0,
///                         },
///                     },
///                 );
///                 Err(TransportError::resumable_transfer_interrupted(
///                     TransportResumableTransferInterruptedParams {
///                         member_identifier: Some(TransportIdentifier::Rqbit),
///                         idempotency_key: Some(payload.execution_context.idempotency_key),
///                         network_operation_kind:
///                             TransportNetworkOperationKind::AcquireVerifiedPieces,
///                         object_scope: scope,
///                         locator_kind: params.plan_params.locator_kind(),
///                         reason: TransportInterruptionReason::PeerDisconnected,
///                         progress,
///                     },
///                 ))
///             }
///         })
///     }
/// }
///
/// fn poll_once(mut future: TransportPortCallFuture<'_>) -> Option<TransportPortReturn> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(outcome) => Some(outcome),
///         Poll::Pending => None,
///     }
/// }
///
/// // Arrange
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
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x58_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(TransportDeclarationError::MerkleCommitment)?;
/// let object_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: target_form.merkle_root_form(),
///     view: MerkleRootView::Ciphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         root,
///     },
/// })
/// .map_err(TransportDeclarationError::MerkleCommitment)?;
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })
///         .map_err(TransportDeclarationError::PieceGeometry)?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
///         bytes: MIN_PIECE_SIZE_BYTES,
///     })
///     .map_err(TransportDeclarationError::PieceGeometry)?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: 32_768,
///     })
///     .map_err(TransportDeclarationError::PieceGeometry)?,
/// })
/// .map_err(TransportDeclarationError::PieceGeometry)?;
/// let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: geometry_form,
///     view: PieceGeometryView { geometry },
/// })
/// .map_err(TransportDeclarationError::PieceGeometry)?;
/// let target = SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
///     form: target_form,
///     identity: SwarmObjectIdentity::RootScopedCiphertext,
///     object_root,
///     piece_geometry,
/// })?;
/// let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: target_form.expected_swarm_locator_form(
///         SwarmLocatorKind::MerkleStreamNative,
///         SwarmCodecKind::FieldFrame,
///     ),
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::RootOnly { object_root: root },
///         addressing: SwarmLocatorPayloadView::MerkleStreamNative(
///             MerkleStreamLocatorView { relay_hint_uri: None },
///         ),
///     },
/// })
/// .map_err(TransportDeclarationError::SwarmLocators)?;
/// let piece_zero = PieceIndex::try_new(PieceIndexConstructorParams { index: 0 })
///     .map_err(TransportDeclarationError::PieceGeometry)?;
/// let piece_one = PieceIndex::try_new(PieceIndexConstructorParams { index: 1 })
///     .map_err(TransportDeclarationError::PieceGeometry)?;
/// let plan_params = TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
///     operation_plan: TransportStageOperationPlan::Dialing {
///         operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
///         peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
///     },
///     target_form,
///     locator_kind: SwarmLocatorKind::MerkleStreamNative,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
/// });
/// let params = TransportPortParams { plan_params };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x62_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_005_000,
/// })
/// .map_err(TransportDeclarationError::IdempotencyPrimitives)?;
/// let payload = TransportPortPayload {
///     execution_context: TransportExecutionContext { idempotency_key },
///     envelope: TransportTransferEnvelope::AcquireVerifiedPieces(
///         PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
///             form: plan_params.expected_input_form(),
///             target,
///             locators: vec![locator],
///             selection: PieceAcquisitionSelection::MissingPieces {
///                 piece_indices: vec![piece_zero, piece_one],
///             },
///             candidate_peers: Vec::new(),
///         })?,
///     ),
/// };
/// let corrupt_adapter = CannedFailurePort { merkle_refusal: true, object_root: root, geometry_form, piece_one };
/// let disconnect_adapter = CannedFailurePort { merkle_refusal: false, object_root: root, geometry_form, piece_one };
/// let corrupt_port: BorrowedTransportPort<'_> = &corrupt_adapter;
/// let disconnect_port: BorrowedTransportPort<'_> = &disconnect_adapter;
///
/// // Act
/// let corrupt_outcome = poll_once(corrupt_port.invoke(params, payload.clone()));
/// let disconnect_outcome = poll_once(disconnect_port.invoke(params, payload));
///
/// // Assert
/// let object_scope = TransportObjectErrorScope::RootScopedCiphertext { object_root: root };
/// let expected_corrupt = TransportError::try_new(TransportErrorConstructorParams {
///     disposition: TransportDisposition::ValueRefusal,
///     operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
///     idempotency_key: Some(idempotency_key),
///     cause: TransportErrorCause::RefusalDetail {
///         member_identifier: Some(TransportIdentifier::Rqbit),
///         detail: Box::new(TransportRefusalDetail::PieceMerkleVerificationRefusal {
///             object_scope: object_scope.clone(),
///             commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             merkle_codec_kind: MerkleCodecKind::FieldFrame,
///             swarm_codec_kind: SwarmCodecKind::FieldFrame,
///             offending_piece_index: Some(piece_one),
///             reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
///         }),
///     },
/// })
/// .expect("valid expected PieceMerkleVerificationRefusal error");
/// let expected_progress = TransportResumableWindowProgress::try_new(
///     TransportResumableWindowProgressConstructorParams {
///         geometry_form,
///         total_piece_count: 2,
///         verified_piece_count: 1,
///         next_missing_piece_index: Some(piece_one),
///     },
/// )
/// .expect("in-bounds missing PieceIndex(1) constructs valid progress");
/// let expected_disconnect = TransportError::try_new(TransportErrorConstructorParams {
///     disposition: TransportDisposition::PreEffectFailure,
///     operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
///     idempotency_key: Some(idempotency_key),
///     cause: TransportErrorCause::RefusalDetail {
///         member_identifier: Some(TransportIdentifier::Rqbit),
///         detail: Box::new(TransportRefusalDetail::ResumableTransferInterrupted {
///             operation_kind: TransportOperationKind::AcquireVerifiedPieces,
///             object_scope,
///             locator_kind: SwarmLocatorKind::MerkleStreamNative,
///             reason: TransportInterruptionReason::PeerDisconnected,
///             progress: expected_progress,
///         }),
///     },
/// })
/// .expect("valid expected ResumableTransferInterrupted error");
/// assert!(expected_corrupt.disposition().preserves_resumable_pre_effect_state());
/// assert!(expected_disconnect.disposition().preserves_resumable_pre_effect_state());
/// assert_eq!(expected_progress.verified_piece_count(), 1);
/// assert_eq!(expected_progress.remaining_piece_count(), 1);
/// assert_eq!(expected_progress.next_missing_piece_index(), Some(piece_one));
/// assert_eq!(corrupt_outcome, Some(Err(expected_corrupt)));
/// assert_eq!(disconnect_outcome, Some(Err(expected_disconnect)));
/// # Ok::<(), TransportDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportPortPayload {
    /// Caller-issued execution context carrying [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`].
    pub execution_context: TransportExecutionContext,
    /// Direct per-object transfer envelope without a `ResumeByKey` custody wrapper because interrupted non-irreversible work resumes via bounded missing-piece selections (`SW-06@v2`).
    pub envelope: TransportTransferEnvelope,
}

/// Direct two-arm port outcome returning [`TransportFamilyOutput`] or [`TransportError`] with zero per-function return wrapper struct.
pub type TransportPortReturn = Result<TransportFamilyOutput, TransportError>;

/// Heap-allocated `Send` future tied to the `&'a self` receiver borrow returned by [`ITransportPort::invoke`].
pub type TransportPortCallFuture<'a> =
    Pin<Box<dyn Future<Output = TransportPortReturn> + Send + 'a>>;

/// Cohesive, strictly `dyn`-compatible swarm object transport port trait exchanging locator products, peer-address products, and streaming-Merkle-verified piece payloads (`SW-01@v2`, `SW-06@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, SW-06@v2
/// // Contract: dyn ITransportPort dispatches Send futures polymorphically across BorrowedTransportPort, OwnedTransportPort, and SharedTransportPort to translate a verified object root into a SwarmLocatorProduct matching computed_output_form.
/// // Arrange: a 0-byte RootScopedCiphertext CtMerkle512_4kV1 SwarmObjectTarget, matching outboard and root-leaf slice, fold-admitted TranslateRootToLocator TransportPortParams, TransportPortPayload, and a dyn-compatible ITransportPort implementer.
/// // Act: invoke the port polymorphically through BorrowedTransportPort, OwnedTransportPort, and SharedTransportPort handles and poll each Send TransportPortCallFuture to completion.
/// // Assert: all three dynamically dispatched handles return identical LocatorTranslated outputs whose validated view matches computed_output_form, the SwarmObjectTargetView, and the authenticated object root.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleOutboardProduct,
///     MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootProduct, MerkleRootProductConstructorParams,
///     MerkleRootView, MerkleVerifiedSliceProduct,
///     MerkleVerifiedSliceProductConstructorParams, MerkleVerifiedSliceView,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PieceGeometry,
///     PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct,
///     PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize,
///     PieceSizeConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView,
///     SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
///     SwarmLocatorView,
/// };
/// use transport_port::declaration::{
///     AdmittedTransportStagePlanParams, RootToLocatorTranslationEnvelope,
///     RootToLocatorTranslationEnvelopeConstructorParams, SwarmObjectIdentity,
///     SwarmObjectTarget, SwarmObjectTargetConstructorParams, SwarmObjectTargetView,
///     TransportDeclarationError, TransportExecutionContext, TransportFamilyOutput,
///     TransportFamilyOutputView, TransportIdentifier,
///     TransportLocatorTranslationConstructorParams, TransportLocatorTranslationForm,
///     TransportLocatorTranslationProduct, TransportLocatorTranslationView, TransportObjectKind,
///     TransportObjectTargetForm, TransportStageOperationPlan, TransportStagePlanParams,
///     TransportTransferEnvelope, ValidateTransportFamilyOutputParams,
///     ValidateTransportTransferEnvelopeParams, VerifiedPieceBatchPayload,
/// };
/// use transport_port::error::{
///     TransportDeclarationValidationRefusalParams, TransportError, TransportReceiptBoundary,
/// };
/// use transport_port::port::{
///     BorrowedTransportPort, ITransportPort, OwnedTransportPort, SharedTransportPort,
///     TransportPortCallFuture, TransportPortParams, TransportPortPayload, TransportPortReturn,
/// };
///
/// struct DeterministicTranslationPort {
///     translated_output: TransportFamilyOutput,
/// }
///
/// impl ITransportPort for DeterministicTranslationPort {
///     fn invoke<'a>(
///         &'a self,
///         params: TransportPortParams,
///         payload: TransportPortPayload,
///     ) -> TransportPortCallFuture<'a> {
///         Box::pin(async move {
///             payload
///                 .envelope
///                 .validate_receipt(ValidateTransportTransferEnvelopeParams {
///                     accepted_form: params.plan_params.expected_input_form(),
///                 })
///                 .map_err(|error| {
///                     TransportError::declaration_validation_refusal(
///                         TransportDeclarationValidationRefusalParams {
///                             member_identifier: Some(TransportIdentifier::Rqbit),
///                             operation_kind: Some(params.plan_params.operation_kind()),
///                             idempotency_key: Some(payload.execution_context.idempotency_key),
///                             boundary: TransportReceiptBoundary::InputEnvelope,
///                             error,
///                         },
///                     )
///                 })?;
///             Ok(self.translated_output.clone())
///         })
///     }
/// }
///
/// fn poll_send_future<F: std::future::Future<Output = TransportPortReturn> + Send + ?Sized>(
///     mut future: std::pin::Pin<Box<F>>,
/// ) -> Option<TransportPortReturn> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(outcome) => Some(outcome),
///         Poll::Pending => None,
///     }
/// }
///
/// // Arrange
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
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x44_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(TransportDeclarationError::MerkleCommitment)?;
/// let object_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: target_form.merkle_root_form(),
///     view: MerkleRootView::Ciphertext { scheme_id: CommitmentSchemeId::CtMerkle512_4kV1, root },
/// })
/// .map_err(TransportDeclarationError::MerkleCommitment)?;
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })
///         .map_err(TransportDeclarationError::PieceGeometry)?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })
///         .map_err(TransportDeclarationError::PieceGeometry)?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: 0,
///     })
///     .map_err(TransportDeclarationError::PieceGeometry)?,
/// })
/// .map_err(TransportDeclarationError::PieceGeometry)?;
/// let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: geometry_form,
///     view: PieceGeometryView { geometry },
/// })
/// .map_err(TransportDeclarationError::PieceGeometry)?;
/// let target = SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
///     form: target_form,
///     identity: SwarmObjectIdentity::RootScopedCiphertext,
///     object_root,
///     piece_geometry,
/// })?;
/// let outboard = MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
///     form: target_form.merkle_outboard_form(),
///     view: MerkleOutboardView {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         disclosure_mode: None,
///         root,
///         total_byte_length: 0,
///         outboard_bytes: 0_u64.to_le_bytes().to_vec(),
///     },
/// })
/// .map_err(TransportDeclarationError::MerkleCommitment)?;
/// let root_leaf_slice = MerkleVerifiedSliceProduct::try_new(
///     MerkleVerifiedSliceProductConstructorParams {
///         form: target_form.merkle_verified_slice_form(),
///         view: MerkleVerifiedSliceView {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             disclosure_mode: None,
///             root,
///             total_byte_length: 0,
///             slice_start: 0,
///             first_leaf_index: 0,
///             spanned_leaf_count: 1,
///             final_leaf_byte_length: 0,
///             proof_bytes: 0_u64.to_le_bytes().to_vec(),
///             slice_bytes: Vec::new(),
///             leading_leaf_prefix_bytes: Vec::new(),
///             trailing_leaf_suffix_bytes: Vec::new(),
///         },
///     },
/// )
/// .map_err(TransportDeclarationError::MerkleCommitment)?;
/// let plan_params = TransportStagePlanParams::from_operation_plan(
///     AdmittedTransportStagePlanParams {
///         operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
///         target_form,
///         locator_kind: SwarmLocatorKind::MerkleStreamNative,
///         swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     },
/// );
/// let params = TransportPortParams { plan_params };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })
/// .map_err(TransportDeclarationError::IdempotencyPrimitives)?;
/// let payload = TransportPortPayload {
///     execution_context: TransportExecutionContext { idempotency_key },
///     envelope: TransportTransferEnvelope::TranslateRootToLocator(
///         RootToLocatorTranslationEnvelope::try_new(
///             RootToLocatorTranslationEnvelopeConstructorParams {
///                 form: plan_params.expected_input_form(),
///                 target: target.clone(),
///                 outboard,
///                 verified_payload: VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
///                     root_leaf_slice,
///                 },
///                 relay_hint_uri: None,
///             },
///         )?,
///     ),
/// };
/// let locator_view = SwarmLocatorView {
///     target: SwarmLocatorTargetView::RootOnly { object_root: root },
///     addressing: SwarmLocatorPayloadView::MerkleStreamNative(
///         MerkleStreamLocatorView { relay_hint_uri: None },
///     ),
/// };
/// let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: target_form.expected_swarm_locator_form(
///         SwarmLocatorKind::MerkleStreamNative,
///         SwarmCodecKind::FieldFrame,
///     ),
///     view: locator_view.clone(),
/// })
/// .map_err(TransportDeclarationError::SwarmLocators)?;
/// let translation_form = TransportLocatorTranslationForm {
///     target_form,
///     locator_kind: SwarmLocatorKind::MerkleStreamNative,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
/// };
/// let expected_output = TransportFamilyOutput::LocatorTranslated(
///     TransportLocatorTranslationProduct::try_new(
///         TransportLocatorTranslationConstructorParams { form: translation_form, target, locator },
///     )?,
/// );
/// let concrete = DeterministicTranslationPort { translated_output: expected_output.clone() };
/// let borrowed: BorrowedTransportPort<'_> = &concrete;
/// let owned: OwnedTransportPort = Box::new(DeterministicTranslationPort {
///     translated_output: expected_output.clone(),
/// });
/// let shared: SharedTransportPort = Arc::new(DeterministicTranslationPort {
///     translated_output: expected_output.clone(),
/// });
///
/// // Act
/// let borrowed_outcome = poll_send_future(borrowed.invoke(params, payload.clone()));
/// let owned_outcome = poll_send_future(owned.invoke(params, payload.clone()));
/// let shared_outcome = poll_send_future(shared.invoke(params, payload));
///
/// // Assert
/// assert_eq!(borrowed_outcome, Some(Ok(expected_output.clone())));
/// assert_eq!(owned_outcome, Some(Ok(expected_output.clone())));
/// assert_eq!(shared_outcome, Some(Ok(expected_output)));
/// let returned_output = borrowed_outcome
///     .expect("DeterministicTranslationPort future resolves in one poll")
///     .expect("DeterministicTranslationPort translation succeeds");
/// let validated_view = returned_output.validate_receipt(ValidateTransportFamilyOutputParams {
///     accepted_form: params.plan_params.computed_output_form(),
/// })?;
/// assert_eq!(
///     validated_view,
///     TransportFamilyOutputView::LocatorTranslated(TransportLocatorTranslationView {
///         form: translation_form,
///         target: SwarmObjectTargetView {
///             form: target_form,
///             deployment_id: None,
///             parameter_set_digest: None,
///             object_root: root,
///             geometry,
///             total_byte_length: 0,
///         },
///         locator: locator_view,
///     })
/// );
/// # Ok::<(), TransportDeclarationError>(())
/// ```
pub trait ITransportPort: Send + Sync {
    /// Executes one cohesive swarm transport operation (`TranslateRootToLocator`, `AcquireVerifiedPieces`, or `StageVerifiedObjectForSeeding`) by shared reference over typed [`TransportPortParams`] and [`TransportPortPayload`] slots.
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a>;
}

/// Shared borrowed dynamically dispatchable [`ITransportPort`] collaborator handle.
pub type BorrowedTransportPort<'a> = &'a dyn ITransportPort;

/// Uniquely owned heap-allocated dynamically dispatchable [`ITransportPort`] collaborator handle.
pub type OwnedTransportPort = Box<dyn ITransportPort>;

/// Thread-safe reference-counted dynamically dispatchable [`ITransportPort`] collaborator handle for identifier-keyed member tables.
pub type SharedTransportPort = Arc<dyn ITransportPort>;
