//! Concrete-independent swarm transport and piece-verification failure dispositions, family refusal details, and thread-safe transport family errors with opaque member sources over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This folder defines the single concrete-independent error surface for `transport-port` and all its adapters, holding zero concrete-specific or torrent-engine variants, zero leaked engine handles, zero reference-shared pointers (`Arc` or `Rc`), and zero raw secret bytes.
//! Every swarm transport or piece-verification failure pairs a closed `TransportDisposition` with either a uniquely owned thread-safe opaque member error (`Box<dyn std::error::Error + Send + Sync + 'static>`, recoverable by shared reference only by callers naming that adapter's error type) or a closed `TransportRefusalDetail` recording pre-decode receipt-form mismatches, holder-scope capability violations, intact `TransportDeclarationError` validation failures, streaming Merkle piece-verification refusals before storage (`SW-01`), resumable missing-piece window interruptions with zero unauthenticated partial byte exposure (`SW-06`), and family dispatch or idempotency refusals.
//!
//! Requirements:
//! - `SW-01`
//! - `SW-06`
//!
//! Architectural surface and owned types:
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in declared and strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (reserving `0_u8` outside `ALL` so zero-initialized memory never aliases a valid closed variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `TransportErrorDomain` (`Domain`, `Disposition`, `ReceiptBoundary`, `PieceVerificationFailureReason`, `InterruptionReason`; spellings `"domain"`, `"disposition"`, `"receipt_boundary"`, `"piece_verification_failure_reason"`, `"interruption_reason"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code boundary refusals in `TransportErrorValidationError` without holding closed-set domain names as raw text.
//!   - `TransportDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`), pairing concrete-independent failure classification with `const fn preserves_resumable_pre_effect_state(self) -> bool` returning `true` on `ValueRefusal` and `PreEffectFailure` (where no irreversible effect entered custody and zero unauthenticated partial bytes entered storage; `SW-01`, `SW-06`) and `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!   - `TransportReceiptBoundary` (`InputEnvelope`, `InputSlot`, `EmittedOutput`; spellings `"input_envelope"`, `"input_slot"`, `"emitted_output"`, wire codes `1_u8..=3_u8`) distinguishing pre-decode input transfer-envelope checks, per-slot form or relation checks, and post-call emitted output checks.
//!   - `TransportPieceVerificationFailureReason` (`StreamingMerklePathMismatch`, `FinalLeafByteLengthMismatch`, `PieceSpanCoverageMismatch`, `ObjectRootOrExtentDisagreement`; spellings `"streaming_merkle_path_mismatch"`, `"final_leaf_byte_length_mismatch"`, `"piece_span_coverage_mismatch"`, `"object_root_or_extent_disagreement"`, wire codes `1_u8..=4_u8`) classifying why received piece or slice bytes failed streaming Merkle verification against the authenticated `bytes64` `MerkleRoot` under `CommitmentSchemeId` after any transport-layer framing check (such as BitTorrent v1 SHA-1) and before entering storage (`SW-01`).
//!   - `TransportInterruptionReason` (`PeerDisconnected`, `CallDeadlineElapsed`, `TransferCancelled`, `NoReachableCandidatePeers`; spellings `"peer_disconnected"`, `"call_deadline_elapsed"`, `"transfer_cancelled"`, `"no_reachable_candidate_peers"`, wire codes `1_u8..=4_u8`) classifying why a process-boundary acquisition or seed-staging call halted cleanly at a verified piece boundary while leaving remaining missing pieces resumable (`SW-06`).
//!   - Public named two-arm admission return aliases (`Result<<Identifier>, TransportErrorValidationError>`): `TransportErrorDomainAdmissionReturn`, `TransportDispositionAdmissionReturn`, `TransportReceiptBoundaryAdmissionReturn`, `TransportPieceVerificationFailureReasonAdmissionReturn`, and `TransportInterruptionReasonAdmissionReturn`.
//! - Closed receipt-form mismatch descriptor, swarm-object error scope, resumable window progress value object, and family-level refusal detail:
//!   - `TransportReceiptFormMismatch` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Enumerates `InputEnvelopeForm { expected_form: TransportTransferEnvelopeForm, actual_form: TransportTransferEnvelopeForm }`, `InputSlotCapability { slot: TransportInputSlot, capability_field: TransportCapabilityField }`, `SlotRelation { violated_relation: TransportSlotRelation }`, and `OutputEnvelopeForm { expected_form: TransportVerifiedOutputForm, actual_form: TransportVerifiedOutputForm }` over [`crate::declaration`], exposing `const fn boundary(self) -> TransportReceiptBoundary` and `const fn implied_operation_kind(self) -> Option<TransportOperationKind>` so pre-decode input, capability, cross-slot relation, and emitted-output form mismatches carry zero nullable-field ambiguity.
//!   - `TransportObjectErrorScope` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!     Enumerates `DeploymentCiphertext { deployment_id: DeploymentId, object_root: MerkleRoot }`, `HeaderSidecar { deployment_id: DeploymentId, parameter_set_digest: ParameterSetDigest, object_root: MerkleRoot }`, and `RootScopedCiphertext { object_root: MerkleRoot }` over [`protocol_products::deployment_identity`] and [`protocol_products::merkle_commitment`], exposing `const fn object_kind(&self) -> TransportObjectKind` ([`crate::declaration`]), `const fn locator_scope(&self) -> SwarmLocatorScope` ([`protocol_products::swarm_locators`]), `const fn object_root(&self) -> MerkleRoot`, `const fn deployment_id(&self) -> Option<&DeploymentId>`, and `const fn parameter_set_digest(&self) -> Option<&ParameterSetDigest>` so ciphertext and independent per-parameter-set header-sidecar failure contexts never conflate targets (`SW-01`).
//!   - `TransportResumableWindowProgress` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Holds private `geometry_form: PieceGeometryForm`, `total_piece_count: u64`, `verified_piece_count: u64`, `remaining_piece_count: u64`, and `next_missing_piece_index: Option<PieceIndex>` over [`protocol_products::piece_geometry`].
//!     - Constructed exclusively via `TransportResumableWindowProgress::try_new(params: TransportResumableWindowProgressConstructorParams) -> TransportResumableWindowProgressTryNewReturn` (`Result<TransportResumableWindowProgress, TransportErrorValidationError>`), deriving `remaining_piece_count` via `total_piece_count.checked_sub(verified_piece_count)` (refusing `verified_piece_count > total_piece_count`), requiring `next_missing_piece_index.is_none()` when `verified_piece_count == total_piece_count`, and requiring `Some(index)` with `index.index() < total_piece_count` when `verified_piece_count < total_piece_count`.
//!     - Exposes `const fn` accessors `geometry_form(&self) -> PieceGeometryForm`, `total_piece_count(&self) -> u64`, `verified_piece_count(&self) -> u64`, `remaining_piece_count(&self) -> u64`, and `next_missing_piece_index(&self) -> Option<PieceIndex>` so interrupted acquisition and seeding runs resume missing pieces without exposing unauthenticated partial bytes (`SW-06`).
//!   - `TransportRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, holding zero concrete-specific variants and zero raw secret bytes):
//!     - `ReceiptFormRefusal { mismatch: TransportReceiptFormMismatch }`: pre-decode input envelope, input-slot capability, slot-relation, or emitted output form refusal before payload use.
//!     - `HolderScopeRefusal { violated_field: TransportCapabilityField, operation_kind: TransportOperationKind, object_kind: TransportObjectKind, locator_kind: SwarmLocatorKind, peer_dial_policy: Option<CandidatePeerPolicy> }`: least-authority `TransportHolderScope` refusal over [`crate::declaration`] and [`protocol_products::swarm_locators`].
//!     - `DeclarationValidation { boundary: TransportReceiptBoundary, error: TransportDeclarationError }`: envelope or output receipt-conformance refusal carrying `TransportDeclarationError` from [`crate::declaration`] unchanged.
//!     - `PieceMerkleVerificationRefusal { object_scope: TransportObjectErrorScope, commitment_scheme_id: CommitmentSchemeId, merkle_codec_kind: MerkleCodecKind, swarm_codec_kind: SwarmCodecKind, offending_piece_index: Option<PieceIndex>, reason: TransportPieceVerificationFailureReason }`: streaming Merkle verification refusal against the ciphertext or sidecar `MerkleRoot` (`CT-MERKLE-512-4K-V1` or declared `CommitmentSchemeId` from [`protocol_products::merkle_commitment`]) at `offending_piece_index` (`None` for a `0`-byte root leaf, `Some(PieceIndex)` from [`protocol_products::piece_geometry`] for a piece) before storage (`SW-01`).
//!     - `ResumableTransferInterrupted { operation_kind: TransportOperationKind, object_scope: TransportObjectErrorScope, locator_kind: SwarmLocatorKind, reason: TransportInterruptionReason, progress: TransportResumableWindowProgress }`: network peer disconnect, elapsed call deadline, cancellation, or exhausted peer set halting an acquisition or seed-staging call cleanly at `progress` with zero unauthenticated partial data exposed (`SW-06`).
//!     - `UnselectedIdentifier { identifier: TransportIdentifier }`: dispatch refusal when `identifier` from [`crate::declaration`] is absent from the wired port table.
//!     - `ReplayedFailure { idempotency_key: StageIdempotencyKey, outcome: SettlementOutcomeEnvelope }`: settled-failure replay carrying the data-only `SettlementOutcomeEnvelope` (`ObservedSettlement`) from [`boundary_wrappers::idempotency_primitives`] without stored error strings or codes.
//!     - `LiveLeaseConflict { idempotency_key: StageIdempotencyKey, active_fencing_token: FencingToken }`: active in-flight lease conflict under `active_fencing_token` from [`boundary_wrappers::idempotency_primitives`].
//!     - `KeyPayloadMismatch { idempotency_key: StageIdempotencyKey, expected_fingerprint: InputFingerprint, actual_fingerprint: InputFingerprint }`: idempotency-key reuse with differing `InputFingerprint` values from [`boundary_wrappers::idempotency_primitives`].
//!     - `AlreadyClaimedSingleUseOutput { idempotency_key: StageIdempotencyKey }`: repeat claim against an already-delivered claim-once output slot under `idempotency_key` from [`boundary_wrappers::idempotency_primitives`].
//!     - Exposes `const fn default_disposition(&self) -> TransportDisposition`, `const fn admits_disposition(&self, disposition: TransportDisposition) -> bool`, `const fn implied_operation_kind(&self) -> Option<TransportOperationKind>`, and `const fn implied_idempotency_key(&self) -> Option<StageIdempotencyKey>`.
//! - Opaque member-source cause, thread-safe move-only family error `TransportError`, and validation error `TransportErrorValidationError`:
//!   - Named opaque member-source aliases `OpaqueTransportMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`), `BorrowedTransportMemberError<'a>` (`&'a (dyn std::error::Error + Send + Sync + 'static)`), and `OptionalBorrowedTransportMemberError<'a>` (`Option<BorrowedTransportMemberError<'a>>`), keeping signatures free of inline composed trait-object types.
//!   - Move-only closed family cause `TransportErrorCause` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, zero `Arc` or `Rc`) enumerating `MemberSource { member_identifier: TransportIdentifier, source: OpaqueTransportMemberError }` and `RefusalDetail { member_identifier: Option<TransportIdentifier>, detail: Box<TransportRefusalDetail> }`, paired with borrowed `TransportErrorCauseView<'a>` (`Clone`, `Copy`, `Debug`) enumerating `MemberSource { member_identifier: TransportIdentifier, source: BorrowedTransportMemberError<'a> }` and `RefusalDetail { member_identifier: Option<TransportIdentifier>, detail: &'a TransportRefusalDetail }`.
//!   - `TransportError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes):
//!     - Holds private `disposition: TransportDisposition`, `operation_kind: Option<TransportOperationKind>`, `idempotency_key: Option<StageIdempotencyKey>`, and `cause: TransportErrorCause` (`transport-port` envelopes and products carry no `SingleUseWrapper`, so pre-effect failures preserve resumable piece-window inputs without single-use by-move extraction).
//!     - Constructed exclusively via `TransportError::try_new(params: TransportErrorConstructorParams) -> TransportErrorTryNewReturn` (`Result<TransportError, TransportErrorValidationError>` over `TransportErrorConstructorParams { pub disposition: TransportDisposition, pub operation_kind: Option<TransportOperationKind>, pub idempotency_key: Option<StageIdempotencyKey>, pub cause: TransportErrorCause }`), enforcing refusal-detail invariants, disposition compatibility, and non-conflicting `operation_kind`, `member_identifier`, and `idempotency_key` metadata (populating `operation_kind` from `detail.implied_operation_kind()` and `idempotency_key` from `detail.implied_idempotency_key()` when omitted).
//!     - Exposes `const fn disposition(&self) -> TransportDisposition`, `const fn operation_kind(&self) -> Option<TransportOperationKind>`, `const fn idempotency_key(&self) -> Option<StageIdempotencyKey>`, `const fn member_identifier(&self) -> Option<TransportIdentifier>`, `cause(&self) -> TransportErrorCauseView<'_>`, `const fn refusal_detail(&self) -> Option<&TransportRefusalDetail>`, `member_source(&self) -> OptionalBorrowedTransportMemberError<'_>`, and `downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`.
//!     - Implements outer `PartialEq` and `Eq` over `disposition`, `operation_kind`, `idempotency_key`, cause arm, `member_identifier`, and `TransportRefusalDetail` while omitting opaque `OpaqueTransportMemberError` payloads so member errors lacking equality stop at the opaque source boundary.
//!   - `TransportErrorValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero shared variant prefix or suffix):
//!     - Identifier and progress variants: `UnknownIdentifierName { domain: TransportErrorDomain, unrecognized_name: String }`, `UnknownWireCode { domain: TransportErrorDomain, wire_code: u8 }`, `VerifiedPieceCountExceedsTotal { verified_piece_count: u64, total_piece_count: u64 }`, `UnexpectedMissingPieceWhenComplete { next_missing_piece_index: PieceIndex, total_piece_count: u64 }`, `MissingNextPieceIndexForIncompleteWindow { verified_piece_count: u64, total_piece_count: u64 }`, and `NextMissingPieceIndexOutOfRange { next_missing_piece_index: PieceIndex, total_piece_count: u64 }`.
//!     - Cause-invariant and context-consistency variants: `IdenticalInputEnvelopeForms { form: TransportTransferEnvelopeForm }`, `IdenticalOutputEnvelopeForms { form: TransportVerifiedOutputForm }`, `PieceVerificationSchemeDisagreement { root_scheme_id: CommitmentSchemeId, declared_scheme_id: CommitmentSchemeId }`, `NonNetworkOperationCannotInterruptTransfer { operation_kind: TransportOperationKind }`, `ConflictingMemberIdentifierContext { outer_identifier: TransportIdentifier, detail_identifier: TransportIdentifier }`, `ReplayedFailureCarriesOutputProducts`, `IdenticalKeyPayloadFingerprints`, `IncompatibleRefusalDisposition { disposition: TransportDisposition, default_disposition: TransportDisposition }`, `ConflictingOperationKindContext { outer_operation_kind: TransportOperationKind, detail_operation_kind: TransportOperationKind }`, and `ConflictingIdempotencyKeyContext { outer_key: Box<StageIdempotencyKey>, detail_key: Box<StageIdempotencyKey> }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Concrete-independent synthetic member error `SyntheticTransportMemberError { pub label: &'static str, pub detail_code: u32 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) with `SyntheticTransportMemberErrorOverrides` and `build_synthetic_transport_member_error` for testing opaque `MemberSource` downcasting without importing an adapter package.
//!   - Standard `<Type>Overrides` and `build_<type>` builders: `TransportResumableWindowProgressConstructorParamsOverrides`, `build_transport_resumable_window_progress_constructor_params`, `build_transport_resumable_window_progress`, `build_transport_object_error_scope`, `build_transport_refusal_detail`, `TransportErrorConstructorParamsOverrides`, `build_transport_error_constructor_params`, and `build_transport_error`.
//!
//! Branches (closed identifier projections: `name`, `wire_code`, and `TransportDisposition::preserves_resumable_pre_effect_state`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `TransportErrorDomain`, `TransportDisposition`, `TransportReceiptBoundary`, `TransportPieceVerificationFailureReason`, or `TransportInterruptionReason` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical static spelling.
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of `TransportErrorDomain`, `TransportDisposition`, `TransportReceiptBoundary`, `TransportPieceVerificationFailureReason`, or `TransportInterruptionReason` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`).
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-DISPOSITION-RESUMABLE-PRE-EFFECT-STATE`: Condition: `TransportDisposition::preserves_resumable_pre_effect_state(self)` inspects `self`.
//!   Decision: exhaustive `match` classifies `ValueRefusal` and `PreEffectFailure` as leaving resumable pre-effect transfer state with zero unauthenticated partial data stored (`SW-01`, `SW-06`), and `SettledPostEffectFailure` and `AmbiguousInFlightFailure` as post- or in-flight effect states.
//!   Dependency: none.
//!   Outcome: returns `true` on `ValueRefusal` and `PreEffectFailure`, and `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!
//! Branches (`try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across `TransportErrorDomain`, `TransportDisposition`, `TransportReceiptBoundary`, `TransportPieceVerificationFailureReason`, and `TransportInterruptionReason`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` equals a spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(TransportErrorValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code check refuses unrecognized code fail-closed at the boundary.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(TransportErrorValidationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`TransportReceiptFormMismatch` and `TransportObjectErrorScope` projections):
//! - `BRANCH-RECEIPT-MISMATCH-PROJECTION`: Condition: `TransportReceiptFormMismatch` is queried for `boundary(self)` or `implied_operation_kind(self)`.
//!   Decision: exhaustive `match` maps `InputEnvelopeForm` to `(TransportReceiptBoundary::InputEnvelope, Some(expected_form.operation_kind()))`, `InputSlotCapability` and `SlotRelation` to `(TransportReceiptBoundary::InputSlot, None)`, and `OutputEnvelopeForm` to `(TransportReceiptBoundary::EmittedOutput, Some(expected_form.operation_kind()))`.
//!   Dependency: `TransportTransferEnvelopeForm::operation_kind`, `TransportVerifiedOutputForm::operation_kind` from [`crate::declaration`].
//!   Outcome: returns the exact `TransportReceiptBoundary` or `Option<TransportOperationKind>`.
//! - `BRANCH-OBJECT-SCOPE-PROJECTION`: Condition: `TransportObjectErrorScope` is queried for `object_kind`, `locator_scope`, `object_root`, `deployment_id`, or `parameter_set_digest`.
//!   Decision: exhaustive `match` projects `DeploymentCiphertext`, `HeaderSidecar`, and `RootScopedCiphertext` onto their corresponding `TransportObjectKind`, `SwarmLocatorScope`, `MerkleRoot`, `Option<&DeploymentId>`, and `Option<&ParameterSetDigest>`.
//!   Dependency: none.
//!   Outcome: returns the projected identifier, `MerkleRoot`, or borrowed optional identity product.
//!
//! Branches (`TransportResumableWindowProgress::try_new` and `TransportResumableWindowProgress` accessors):
//! - `BRANCH-PROGRESS-VERIFIED-EXCEEDS-TOTAL`: Condition: `params.total_piece_count.checked_sub(params.verified_piece_count)` returns `None` (`params.verified_piece_count > params.total_piece_count`).
//!   Decision: checked subtraction refuses verified piece counts exceeding the object's declared piece count (`SW-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(TransportErrorValidationError::VerifiedPieceCountExceedsTotal { verified_piece_count: params.verified_piece_count, total_piece_count: params.total_piece_count })`.
//! - `BRANCH-PROGRESS-UNEXPECTED-MISSING-WHEN-COMPLETE`: Condition: `params.verified_piece_count == params.total_piece_count` (`remaining_piece_count == 0`) and `params.next_missing_piece_index` is `Some(next_missing_piece_index)`.
//!   Decision: refuses a missing-piece cursor on a window with zero remaining unfetched pieces.
//!   Dependency: none.
//!   Outcome: returns `Err(TransportErrorValidationError::UnexpectedMissingPieceWhenComplete { next_missing_piece_index, total_piece_count: params.total_piece_count })`.
//! - `BRANCH-PROGRESS-MISSING-NEXT-INDEX-OR-OUT-OF-RANGE`: Condition: `params.verified_piece_count < params.total_piece_count` (`remaining_piece_count > 0`) and `params.next_missing_piece_index` is `None` or `Some(index)` with `index.index() >= params.total_piece_count`.
//!   Decision: requires an in-bounds `PieceIndex` resumption cursor whenever unfetched pieces remain (`SW-06`).
//!   Dependency: `PieceIndex::index` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(TransportErrorValidationError::MissingNextPieceIndexForIncompleteWindow { verified_piece_count: params.verified_piece_count, total_piece_count: params.total_piece_count })` or `Err(TransportErrorValidationError::NextMissingPieceIndexOutOfRange { next_missing_piece_index: index, total_piece_count: params.total_piece_count })`.
//! - `BRANCH-PROGRESS-VALID-AND-INSPECT`: Condition: `params.verified_piece_count <= params.total_piece_count` and `params.next_missing_piece_index` is `None` when `remaining_piece_count == 0` or `Some(index)` with `index.index() < params.total_piece_count` when `remaining_piece_count > 0`.
//!   Decision: stores private `geometry_form`, `total_piece_count`, `verified_piece_count`, `remaining_piece_count`, and `next_missing_piece_index`, and exposes them by copy through `geometry_form`, `total_piece_count`, `verified_piece_count`, `remaining_piece_count`, and `next_missing_piece_index`.
//!   Dependency: `PieceIndex::index` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Ok(TransportResumableWindowProgress)` and exact field values on inspection.
//!
//! Branches (`TransportRefusalDetail` disposition and implied-context projections):
//! - `BRANCH-REFUSAL-DETAIL-DISPOSITION-RULES`: Condition: any `TransportRefusalDetail` variant is queried via `default_disposition(&self)` or `admits_disposition(&self, disposition)`.
//!   Decision: exhaustive `match` assigns `ValueRefusal` (sole admitted disposition) to `ReceiptFormRefusal`, `HolderScopeRefusal`, `DeclarationValidation`, `PieceMerkleVerificationRefusal`, and `KeyPayloadMismatch`, assigns `PreEffectFailure` (sole admitted disposition) to `ResumableTransferInterrupted`, assigns default `ValueRefusal` admitting `{ValueRefusal, PreEffectFailure}` to `UnselectedIdentifier`, assigns default `PreEffectFailure` admitting `{PreEffectFailure, AmbiguousInFlightFailure}` to `LiveLeaseConflict`, assigns default `ValueRefusal` admitting `{ValueRefusal, SettledPostEffectFailure}` to `AlreadyClaimedSingleUseOutput`, and assigns default `SettledPostEffectFailure` admitting `{ValueRefusal, SettledPostEffectFailure}` to `ReplayedFailure`.
//!   Dependency: none.
//!   Outcome: returns the canonical `TransportDisposition` or `bool` admission verdict.
//! - `BRANCH-REFUSAL-DETAIL-IMPLIED-CONTEXT`: Condition: any `TransportRefusalDetail` variant is queried via `implied_operation_kind(&self)` or `implied_idempotency_key(&self)`.
//!   Decision: exhaustive `match` returns `mismatch.implied_operation_kind()` on `ReceiptFormRefusal`, `Some(*operation_kind)` on `HolderScopeRefusal` and `ResumableTransferInterrupted`, and `None` otherwise for `implied_operation_kind`, and returns `Some(*idempotency_key)` on `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput` and `None` otherwise for `implied_idempotency_key`.
//!   Dependency: `TransportReceiptFormMismatch::implied_operation_kind`.
//!   Outcome: returns `Option<TransportOperationKind>` or `Option<StageIdempotencyKey>`.
//!
//! Branches (`TransportError::try_new`):
//! - `BRANCH-TRANSPORT-ERROR-REFUSAL-INVARIANT-VIOLATION`: Condition: `params.cause` is `TransportErrorCause::RefusalDetail { member_identifier, detail }` where `InputEnvelopeForm` has `expected_form == actual_form`, `OutputEnvelopeForm` has `expected_form == actual_form`, `PieceMerkleVerificationRefusal` has `object_scope.object_root().scheme_id() != *commitment_scheme_id`, `ResumableTransferInterrupted` has `!operation_kind.uses_network_peers()`, `UnselectedIdentifier { identifier }` has `member_identifier == Some(outer_id)` with `outer_id != *identifier`, `ReplayedFailure` carries `SettlementOutcomePayload::OutputProducts`, or `KeyPayloadMismatch` has `expected_fingerprint == actual_fingerprint`.
//!   Decision: exhaustive validation refuses contradictory refusal-detail payloads fail-closed (`SW-01`, `SW-06`).
//!   Dependency: `TransportObjectErrorScope::object_root`, `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`], `TransportOperationKind::uses_network_peers` from [`crate::declaration`], `SettlementOutcomeEnvelope::payload` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(TransportErrorValidationError::IdenticalInputEnvelopeForms { .. })`, `Err(TransportErrorValidationError::IdenticalOutputEnvelopeForms { .. })`, `Err(TransportErrorValidationError::PieceVerificationSchemeDisagreement { .. })`, `Err(TransportErrorValidationError::NonNetworkOperationCannotInterruptTransfer { .. })`, `Err(TransportErrorValidationError::ConflictingMemberIdentifierContext { .. })`, `Err(TransportErrorValidationError::ReplayedFailureCarriesOutputProducts)`, or `Err(TransportErrorValidationError::IdenticalKeyPayloadFingerprints)`.
//! - `BRANCH-TRANSPORT-ERROR-DISPOSITION-OR-CONTEXT-CONFLICT`: Condition: `params.cause` is `TransportErrorCause::RefusalDetail { detail, .. }` passing detail-level checks, and `!detail.admits_disposition(params.disposition)`, or `params.operation_kind == Some(outer_op)` disagrees with `detail.implied_operation_kind() == Some(detail_op)`, or `params.idempotency_key == Some(outer_key)` disagrees with `detail.implied_idempotency_key() == Some(detail_key)`.
//!   Decision: refuses incompatible `(TransportDisposition, TransportRefusalDetail)` pairings and conflicting outer operation or idempotency-key metadata.
//!   Dependency: `TransportRefusalDetail::admits_disposition`, `TransportRefusalDetail::default_disposition`, `TransportRefusalDetail::implied_operation_kind`, `TransportRefusalDetail::implied_idempotency_key`.
//!   Outcome: returns `Err(TransportErrorValidationError::IncompatibleRefusalDisposition { .. })`, `Err(TransportErrorValidationError::ConflictingOperationKindContext { .. })`, or `Err(TransportErrorValidationError::ConflictingIdempotencyKeyContext { .. })`.
//! - `BRANCH-TRANSPORT-ERROR-MEMBER-SOURCE-VALID`: Condition: `params.cause` is `TransportErrorCause::MemberSource { member_identifier, source }`.
//!   Decision: preserves the adapter's uniquely owned thread-safe opaque error unchanged under `params.disposition`, `params.operation_kind`, and `params.idempotency_key`.
//!   Dependency: none.
//!   Outcome: returns `Ok(TransportError)`.
//! - `BRANCH-TRANSPORT-ERROR-REFUSAL-DETAIL-VALID`: Condition: `params.cause` is `TransportErrorCause::RefusalDetail { member_identifier, detail }` passing all detail-level, disposition, operation-kind, and idempotency-key checks.
//!   Decision: backfills `operation_kind` from `detail.implied_operation_kind()` when `params.operation_kind.is_none()` and `idempotency_key` from `detail.implied_idempotency_key()` when `params.idempotency_key.is_none()`, storing private fields intact.
//!   Dependency: `TransportRefusalDetail::admits_disposition`, `TransportRefusalDetail::implied_operation_kind`, `TransportRefusalDetail::implied_idempotency_key`.
//!   Outcome: returns `Ok(TransportError)`.
//!
//! Branches (`TransportError` inspection, opaque member-source recovery, and outer equality):
//! - `BRANCH-TRANSPORT-ERROR-INSPECT-AND-DOWNCAST-MEMBER`: Condition: `self` holds `TransportErrorCause::MemberSource { member_identifier, source }` and is queried via `disposition`, `operation_kind`, `idempotency_key`, `member_identifier`, `cause`, `refusal_detail`, `member_source`, or `downcast_member_source_ref::<E>()`.
//!   Decision: returns outer metadata, `Some(member_identifier)`, `TransportErrorCauseView::MemberSource`, `None` for `refusal_detail`, `Some(source.as_ref())` for `member_source`, and delegates `downcast_member_source_ref::<E>()` to `source.downcast_ref::<E>()`.
//!   Dependency: `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: returns `Some(&E)` when `E` matches the adapter's member error type, `None` when `E` is another error type, and exact outer fields.
//! - `BRANCH-TRANSPORT-ERROR-INSPECT-REFUSAL-DETAIL`: Condition: `self` holds `TransportErrorCause::RefusalDetail { member_identifier, detail }` and is queried via `disposition`, `operation_kind`, `idempotency_key`, `member_identifier`, `cause`, `refusal_detail`, `member_source`, or `downcast_member_source_ref::<E>()`.
//!   Decision: returns outer metadata, `Some(identifier)` when `detail` is `UnselectedIdentifier { identifier }` or `member_identifier` otherwise, `TransportErrorCauseView::RefusalDetail`, `Some(detail)` for `refusal_detail`, and `None` for `member_source` and `downcast_member_source_ref::<E>()`.
//!   Dependency: none.
//!   Outcome: returns `Some(detail)` on `refusal_detail` and `None` on member-source queries.
//! - `BRANCH-TRANSPORT-ERROR-OUTER-EQUALITY`: Condition: two `TransportError` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `operation_kind`, `idempotency_key`, cause arm (`MemberSource` versus `RefusalDetail`), `member_identifier`, and `TransportRefusalDetail`, omitting opaque `OpaqueTransportMemberError` boxes.
//!   Dependency: none.
//!   Outcome: returns `true` when all outer fields and any `TransportRefusalDetail` match, and `false` otherwise.
//!
//! Branches (`Display` and `std::error::Error::source` across `TransportError` and `TransportErrorValidationError`):
//! - `BRANCH-TRANSPORT-ERROR-DISPLAY-SECRET-FREE`: Condition: `TransportError::fmt` formats any `MemberSource` or `RefusalDetail` instance via `std::fmt::Display`.
//!   Decision: renders canonical identifier spellings (`name()`), form descriptors, non-secret piece counts, or delegates to `source` / `TransportDeclarationError` with zero raw secret bytes.
//!   Dependency: `TransportDisposition::name`, `TransportOperationKind::name`, `TransportIdentifier::name` from [`crate::declaration`], `TransportDeclarationError::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-TRANSPORT-ERROR-SOURCE-MEMBER`: Condition: `std::error::Error::source(&self)` inspects a `TransportError` holding `TransportErrorCause::MemberSource { source, .. }`.
//!   Decision: exposes the boxed opaque member error reference unchanged for standard error-trait downcasting.
//!   Dependency: none.
//!   Outcome: returns `Some(source.as_ref())` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-TRANSPORT-ERROR-SOURCE-DECLARATION`: Condition: `std::error::Error::source(&self)` inspects a `TransportError` holding `TransportErrorCause::RefusalDetail` whose boxed `detail` is `TransportRefusalDetail::DeclarationValidation { error, .. }`.
//!   Decision: exposes the wrapped `TransportDeclarationError` reference unchanged.
//!   Dependency: none.
//!   Outcome: returns `Some(error)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-TRANSPORT-ERROR-SOURCE-NONE`: Condition: `std::error::Error::source(&self)` inspects a `TransportError` holding any `TransportRefusalDetail` variant other than `DeclarationValidation`.
//!   Decision: exhaustive `match` reports zero nested `std::error::Error` cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `TransportErrorValidationError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free domain, progress, form, scheme, operation, key, or disposition diagnostics using canonical `name()` spellings and returns `None` from `source()`.
//!   Dependency: `TransportErrorDomain::name`, `TransportDisposition::name`, `TransportOperationKind::name`, `TransportIdentifier::name`, `CommitmentSchemeId::name`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message for `Display` and returns `None` for `Error::source`.
//!
//! Branches (canonical closed-set ordering across `TransportErrorDomain`, `TransportDisposition`, `TransportReceiptBoundary`, `TransportPieceVerificationFailureReason`, `TransportInterruptionReason`, `TransportReceiptFormMismatch`, and `TransportResumableWindowProgress`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `error` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice (and orders parameterized variants by variant then declared fields).
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod projections;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_fmt;
#[cfg(test)]
mod test_progress_and_refusal;
#[cfg(test)]
mod test_transport_error;

use boundary_wrappers::idempotency_primitives::{SettlementOutcomePayload, StageIdempotencyKey};
use protocol_products::piece_geometry::{PieceGeometryForm, PieceIndex};

use crate::declaration::{TransportIdentifier, TransportOperationKind};

use self::interface::{
    ValidateRefusalDetailInvariantsReturn, ValidateRefusalDetailInvariantsSuccessReturn,
};

pub use self::interface::{
    BorrowedTransportMemberError, OpaqueTransportMemberError, OptionalBorrowedTransportMemberError,
    TransportDisposition, TransportDispositionAdmissionReturn, TransportError, TransportErrorCause,
    TransportErrorCauseView, TransportErrorConstructorParams, TransportErrorDomain,
    TransportErrorDomainAdmissionReturn, TransportErrorTryNewReturn, TransportErrorValidationError,
    TransportInterruptionReason, TransportInterruptionReasonAdmissionReturn,
    TransportObjectErrorScope, TransportPieceVerificationFailureReason,
    TransportPieceVerificationFailureReasonAdmissionReturn, TransportReceiptBoundary,
    TransportReceiptBoundaryAdmissionReturn, TransportReceiptFormMismatch, TransportRefusalDetail,
    TransportResumableWindowProgress, TransportResumableWindowProgressConstructorParams,
    TransportResumableWindowProgressTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides,
    TransportErrorConstructorParamsOverrides,
    TransportResumableWindowProgressConstructorParamsOverrides,
    build_synthetic_transport_member_error, build_transport_error,
    build_transport_error_constructor_params, build_transport_object_error_scope,
    build_transport_refusal_detail, build_transport_resumable_window_progress,
    build_transport_resumable_window_progress_constructor_params,
};

impl TransportResumableWindowProgress {
    /// Validates verified-piece accounting and missing-piece resumption cursor bounds via checked subtraction (`SW-06`).
    pub const fn try_new(
        params: TransportResumableWindowProgressConstructorParams,
    ) -> TransportResumableWindowProgressTryNewReturn {
        let Some(remaining_piece_count) = params
            .total_piece_count
            .checked_sub(params.verified_piece_count)
        else {
            return Err(
                TransportErrorValidationError::VerifiedPieceCountExceedsTotal {
                    verified_piece_count: params.verified_piece_count,
                    total_piece_count: params.total_piece_count,
                },
            );
        };
        if remaining_piece_count == 0 {
            if let Some(next_missing_piece_index) = params.next_missing_piece_index {
                return Err(
                    TransportErrorValidationError::UnexpectedMissingPieceWhenComplete {
                        next_missing_piece_index,
                        total_piece_count: params.total_piece_count,
                    },
                );
            }
        } else {
            match params.next_missing_piece_index {
                None => {
                    return Err(
                        TransportErrorValidationError::MissingNextPieceIndexForIncompleteWindow {
                            verified_piece_count: params.verified_piece_count,
                            total_piece_count: params.total_piece_count,
                        },
                    );
                }
                Some(index) => {
                    if index.index() >= params.total_piece_count {
                        return Err(
                            TransportErrorValidationError::NextMissingPieceIndexOutOfRange {
                                next_missing_piece_index: index,
                                total_piece_count: params.total_piece_count,
                            },
                        );
                    }
                }
            }
        }
        Ok(Self {
            geometry_form: params.geometry_form,
            total_piece_count: params.total_piece_count,
            verified_piece_count: params.verified_piece_count,
            remaining_piece_count,
            next_missing_piece_index: params.next_missing_piece_index,
        })
    }

    /// Returns the piece geometry form descriptor governing piece indexing.
    #[must_use]
    pub const fn geometry_form(&self) -> PieceGeometryForm {
        self.geometry_form
    }

    /// Returns the declared total piece count of the target swarm object.
    #[must_use]
    pub const fn total_piece_count(&self) -> u64 {
        self.total_piece_count
    }

    /// Returns the count of streaming-Merkle-verified pieces completed before interruption.
    #[must_use]
    pub const fn verified_piece_count(&self) -> u64 {
        self.verified_piece_count
    }

    /// Returns the remaining unfetched piece count (`total_piece_count - verified_piece_count`).
    #[must_use]
    pub const fn remaining_piece_count(&self) -> u64 {
        self.remaining_piece_count
    }

    /// Returns the next missing piece cursor (`None` when complete, `Some(PieceIndex)` when incomplete).
    #[must_use]
    pub const fn next_missing_piece_index(&self) -> Option<PieceIndex> {
        self.next_missing_piece_index
    }
}

fn validate_refusal_detail_invariants(
    member_identifier: Option<TransportIdentifier>,
    detail: &TransportRefusalDetail,
) -> ValidateRefusalDetailInvariantsReturn {
    match detail {
        TransportRefusalDetail::ReceiptFormRefusal { mismatch } => match mismatch {
            TransportReceiptFormMismatch::InputEnvelopeForm {
                expected_form,
                actual_form,
            } => {
                if expected_form == actual_form {
                    return Err(TransportErrorValidationError::IdenticalInputEnvelopeForms {
                        form: *expected_form,
                    });
                }
            }
            TransportReceiptFormMismatch::OutputEnvelopeForm {
                expected_form,
                actual_form,
            } => {
                if expected_form == actual_form {
                    return Err(
                        TransportErrorValidationError::IdenticalOutputEnvelopeForms {
                            form: *expected_form,
                        },
                    );
                }
            }
            TransportReceiptFormMismatch::InputSlotCapability { .. }
            | TransportReceiptFormMismatch::SlotRelation { .. } => {}
        },
        TransportRefusalDetail::PieceMerkleVerificationRefusal {
            object_scope,
            commitment_scheme_id,
            ..
        } => {
            let root_scheme_id = object_scope.object_root().scheme_id();
            if root_scheme_id != *commitment_scheme_id {
                return Err(
                    TransportErrorValidationError::PieceVerificationSchemeDisagreement {
                        root_scheme_id,
                        declared_scheme_id: *commitment_scheme_id,
                    },
                );
            }
        }
        TransportRefusalDetail::ResumableTransferInterrupted { operation_kind, .. } => {
            if !operation_kind.uses_network_peers() {
                return Err(
                    TransportErrorValidationError::NonNetworkOperationCannotInterruptTransfer {
                        operation_kind: *operation_kind,
                    },
                );
            }
        }
        TransportRefusalDetail::UnselectedIdentifier { identifier } => {
            if let Some(outer_identifier) = member_identifier
                && outer_identifier != *identifier
            {
                return Err(
                    TransportErrorValidationError::ConflictingMemberIdentifierContext {
                        outer_identifier,
                        detail_identifier: *identifier,
                    },
                );
            }
        }
        TransportRefusalDetail::ReplayedFailure { outcome, .. } => match outcome.payload() {
            SettlementOutcomePayload::OutputProducts { .. } => {
                return Err(TransportErrorValidationError::ReplayedFailureCarriesOutputProducts);
            }
            SettlementOutcomePayload::ObservedSettlement(_) => {}
        },
        TransportRefusalDetail::KeyPayloadMismatch {
            expected_fingerprint,
            actual_fingerprint,
            ..
        } => {
            if expected_fingerprint == actual_fingerprint {
                return Err(TransportErrorValidationError::IdenticalKeyPayloadFingerprints);
            }
        }
        TransportRefusalDetail::HolderScopeRefusal { .. }
        | TransportRefusalDetail::DeclarationValidation { .. }
        | TransportRefusalDetail::LiveLeaseConflict { .. }
        | TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {}
    }
    Ok(ValidateRefusalDetailInvariantsSuccessReturn)
}

impl TransportError {
    /// Enforces refusal-detail invariants, disposition compatibility, and non-conflicting operation or idempotency-key context (`SW-01`, `SW-06`).
    pub fn try_new(params: TransportErrorConstructorParams) -> TransportErrorTryNewReturn {
        match &params.cause {
            TransportErrorCause::MemberSource { .. } => Ok(Self {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                idempotency_key: params.idempotency_key,
                cause: params.cause,
            }),
            TransportErrorCause::RefusalDetail {
                member_identifier,
                detail,
            } => {
                validate_refusal_detail_invariants(*member_identifier, detail)?;
                if !detail.admits_disposition(params.disposition) {
                    return Err(
                        TransportErrorValidationError::IncompatibleRefusalDisposition {
                            disposition: params.disposition,
                            default_disposition: detail.default_disposition(),
                        },
                    );
                }
                let implied_op = detail.implied_operation_kind();
                if let (Some(outer_operation_kind), Some(detail_operation_kind)) =
                    (params.operation_kind, implied_op)
                    && outer_operation_kind != detail_operation_kind
                {
                    return Err(
                        TransportErrorValidationError::ConflictingOperationKindContext {
                            outer_operation_kind,
                            detail_operation_kind,
                        },
                    );
                }
                let implied_key = detail.implied_idempotency_key();
                if let (Some(outer_key), Some(detail_key)) = (params.idempotency_key, implied_key)
                    && outer_key != detail_key
                {
                    return Err(
                        TransportErrorValidationError::ConflictingIdempotencyKeyContext {
                            outer_key: Box::new(outer_key),
                            detail_key: Box::new(detail_key),
                        },
                    );
                }
                Ok(Self {
                    disposition: params.disposition,
                    operation_kind: params.operation_kind.or(implied_op),
                    idempotency_key: params.idempotency_key.or(implied_key),
                    cause: params.cause,
                })
            }
        }
    }

    /// Returns the concrete-independent failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> TransportDisposition {
        self.disposition
    }

    /// Returns the stage operation kind associated with this transport failure, if known.
    #[must_use]
    pub const fn operation_kind(&self) -> Option<TransportOperationKind> {
        self.operation_kind
    }

    /// Returns the stage idempotency key associated with this transport failure, if known.
    #[must_use]
    pub const fn idempotency_key(&self) -> Option<StageIdempotencyKey> {
        self.idempotency_key
    }

    /// Returns the selected or unselected transport member identifier associated with this failure, if any.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<TransportIdentifier> {
        match &self.cause {
            TransportErrorCause::MemberSource {
                member_identifier, ..
            } => Some(*member_identifier),
            TransportErrorCause::RefusalDetail {
                member_identifier,
                detail,
            } => match &**detail {
                TransportRefusalDetail::UnselectedIdentifier { identifier } => Some(*identifier),
                TransportRefusalDetail::ReceiptFormRefusal { .. }
                | TransportRefusalDetail::HolderScopeRefusal { .. }
                | TransportRefusalDetail::DeclarationValidation { .. }
                | TransportRefusalDetail::PieceMerkleVerificationRefusal { .. }
                | TransportRefusalDetail::ResumableTransferInterrupted { .. }
                | TransportRefusalDetail::ReplayedFailure { .. }
                | TransportRefusalDetail::LiveLeaseConflict { .. }
                | TransportRefusalDetail::KeyPayloadMismatch { .. }
                | TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {
                    *member_identifier
                }
            },
        }
    }

    /// Projects a borrowed view over the underlying [`TransportErrorCause`].
    #[must_use]
    pub fn cause(&self) -> TransportErrorCauseView<'_> {
        match &self.cause {
            TransportErrorCause::MemberSource {
                member_identifier,
                source,
            } => TransportErrorCauseView::MemberSource {
                member_identifier: *member_identifier,
                source: source.as_ref(),
            },
            TransportErrorCause::RefusalDetail {
                member_identifier,
                detail,
            } => TransportErrorCauseView::RefusalDetail {
                member_identifier: *member_identifier,
                detail: detail.as_ref(),
            },
        }
    }

    /// Borrows the [`TransportRefusalDetail`] when this error carries a family refusal detail.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&TransportRefusalDetail> {
        match &self.cause {
            TransportErrorCause::MemberSource { .. } => None,
            TransportErrorCause::RefusalDetail { detail, .. } => Some(&**detail),
        }
    }

    /// Borrows the opaque thread-safe adapter error when this error carries a `MemberSource`.
    #[must_use]
    pub fn member_source(&self) -> OptionalBorrowedTransportMemberError<'_> {
        match &self.cause {
            TransportErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            TransportErrorCause::RefusalDetail { .. } => None,
        }
    }

    /// Downcasts the opaque adapter error by shared reference when `E` matches the member's error type.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            TransportErrorCause::MemberSource { source, .. } => source.downcast_ref::<E>(),
            TransportErrorCause::RefusalDetail { .. } => None,
        }
    }
}

impl PartialEq for TransportError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition != other.disposition
            || self.operation_kind != other.operation_kind
            || self.idempotency_key != other.idempotency_key
        {
            return false;
        }
        match (&self.cause, &other.cause) {
            (
                TransportErrorCause::MemberSource {
                    member_identifier: left_member,
                    ..
                },
                TransportErrorCause::MemberSource {
                    member_identifier: right_member,
                    ..
                },
            ) => left_member == right_member,
            (
                TransportErrorCause::RefusalDetail {
                    member_identifier: left_member,
                    detail: left,
                },
                TransportErrorCause::RefusalDetail {
                    member_identifier: right_member,
                    detail: right,
                },
            ) => left_member == right_member && left == right,
            (
                TransportErrorCause::MemberSource { .. },
                TransportErrorCause::RefusalDetail { .. },
            )
            | (
                TransportErrorCause::RefusalDetail { .. },
                TransportErrorCause::MemberSource { .. },
            ) => false,
        }
    }
}

impl Eq for TransportError {}
