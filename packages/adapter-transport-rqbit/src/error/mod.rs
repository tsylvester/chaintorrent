//! Uniquely owned thread-safe `RqbitTransportError` confining private transport-engine failures locally while preserving inner `HashingError` and `ClockError` causes unchanged over [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`transport_port::declaration`], and [`transport_port::error`].
//!
//! This adapter error folder defines the sole member error surface for `adapter-transport-rqbit` (`TransportIdentifier::Rqbit`), holding zero vendor transport-engine types or handles, zero reference-shared pointers (`Arc` or `Rc`), zero `unsafe`, zero raw secret bytes, and zero production `Default` implementations.
//! Every failure identifies its failed capability and safe secret-free recovery action with zero insecure bypass suggestions (`XA-04@v4`), preserves inner `HashingError` from [`hashing_port::error`] and `ClockError` from [`clock_port::error`] unchanged for `std::error::Error::source` traversal and typed inspection, records post-SHA-1 streaming Merkle piece and `EmptyObjectRootLeaf` verification refusals before storage (`SW-01@v3`, `EC-02@v3`), preserves verified resumable missing-piece window progress on clean transfer interruptions without exposing unauthenticated partial bytes (`SW-06@v2`), and lifts unchanged into `TransportError` (`TransportErrorCause::MemberSource`) from [`transport_port::error`].
//!
//! Requirements:
//! - `SW-01@v3`
//! - `SW-06@v2`
//! - `EC-02@v3`
//! - `XA-04@v4`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero vendor transport types, zero raw secret bytes, and zero shared word prefix or suffix across any closed enum's variants):
//! - Diagnostic bound constant:
//!   - `MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES: usize = 512` (bounding secret-free sanitized private transport-engine diagnostic summaries so vendor text never causes unbounded allocation or leaks opaque handles; `XA-04@v4`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`), each declaring `ALL` in declaration and strictly ascending nonzero `wire_code` order (`1_u8..=N`, reserving `0_u8` outside `ALL` so zero-initialized memory never aliases a valid variant), total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<<Identifier>, RqbitTransportErrorValidationError>`):
//!   - `RqbitErrorDomain` (`Domain`, `Category`, `Recovery`, `EngineFault`, `VerificationDefect`; spellings `"domain"`, `"category"`, `"recovery"`, `"engine_fault"`, `"verification_defect"`, wire codes `1_u8..=5_u8`, alias `RqbitErrorDomainAdmissionReturn`) typing unknown-spelling and invalid-wire-code refusals without holding closed-set domain names as raw text.
//!   - `RqbitFailureCategory` (`DeclarationRefusal`, `HashingFailure`, `ClockFault`, `MerkleVerification`, `EngineOperation`, `TransferInterruption`; spellings `"declaration_refusal"`, `"hashing_failure"`, `"clock_fault"`, `"merkle_verification"`, `"engine_operation"`, `"transfer_interruption"`, wire codes `1_u8..=6_u8`, domain `RqbitErrorDomain::Category`, alias `RqbitFailureCategoryAdmissionReturn`) naming the exact failed capability across adapter boundaries (`XA-04@v4`).
//!   - `RqbitRecoveryAction` (`ReconcileDeclaration`, `ResumeMissingWindow`, `RefreshPeerCandidates`, `DiscardUnverifiedPiece`, `InspectClockService`, `RestartTransportSession`; spellings `"reconcile_declaration"`, `"resume_missing_window"`, `"refresh_peer_candidates"`, `"discard_unverified_piece"`, `"inspect_clock_service"`, `"restart_transport_session"`, wire codes `1_u8..=6_u8`, domain `RqbitErrorDomain::Recovery`, alias `RqbitRecoveryActionAdmissionReturn`) naming the safe recovery action without suggesting insecure bypasses (`XA-04@v4`, `SW-06@v2`).
//!   - `RqbitEngineFaultKind` (`SessionUnavailable`, `BindPortRefused`, `TorrentMetadataInvalid`, `PeerEncryptionRequired`, `StorageIoBlocked`, `RuntimeTrapContained`; spellings `"session_unavailable"`, `"bind_port_refused"`, `"torrent_metadata_invalid"`, `"peer_encryption_required"`, `"storage_io_blocked"`, `"runtime_trap_contained"`, wire codes `1_u8..=6_u8`, domain `RqbitErrorDomain::EngineFault`, alias `RqbitEngineFaultKindAdmissionReturn`) classifying private transport-engine failures without exposing vendor types.
//!   - `RqbitVerificationDefectKind` (`MerkleProofMismatch`, `EmptyLeafLengthInvalid`, `PieceSpanDivergence`, `OutboardHeaderDisagreement`, `SchemeAlignmentBroken`; spellings `"merkle_proof_mismatch"`, `"empty_leaf_length_invalid"`, `"piece_span_divergence"`, `"outboard_header_disagreement"`, `"scheme_alignment_broken"`, wire codes `1_u8..=5_u8`, domain `RqbitErrorDomain::VerificationDefect`, alias `RqbitVerificationDefectKindAdmissionReturn`) classifying post-SHA-1 streaming Merkle piece and `EmptyObjectRootLeaf` verification failures (`SW-01@v3`, `EC-02@v3`) and exposing `const fn into_port_reason(self) -> TransportPieceVerificationFailureReason` mapping onto [`transport_port::error`].
//! - Bounded secret-free engine diagnostic summary value object (`RqbitEngineDiagnosticSummary`, `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`):
//!   - Holds private `summary: String` guaranteed trimmed non-empty (`1..=MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES` UTF-8 bytes), constructed at unvalidated boundaries via `RqbitEngineDiagnosticSummary::try_new(params: RqbitEngineDiagnosticSummaryParams<'_>) -> RqbitEngineDiagnosticSummaryTryNewReturn` (`Result<RqbitEngineDiagnosticSummary, RqbitTransportErrorValidationError>`) over `RqbitEngineDiagnosticSummaryParams<'a> { pub raw_summary: &'a str }`, or infallibly from a closed fault via `RqbitEngineDiagnosticSummary::from_static_fault(fault: RqbitEngineFaultKind) -> RqbitEngineDiagnosticSummary` using `fault.name()`, and exposing `as_str(&self) -> &str`.
//! - Closed adapter error cause `RqbitTransportErrorCause` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero vendor types):
//!   - `Declaration(RqbitTransportDeclarationError)` — pre-call declaration, holder-scope, or stage-plan admission failure from [`crate::declaration`], preserved unchanged.
//!   - `Hashing { operation: HashingOperationKind, source: Box<HashingError> }` — inner `hashing-port` call failure carrying `HashingOperationKind` from [`hashing_port::declaration`] and boxed `HashingError` from [`hashing_port::error`] unchanged.
//!   - `Clock { operation: ClockOperationKind, source: Box<ClockError> }` — inner `clock-port` call failure carrying `ClockOperationKind` from [`clock_port::declaration`] and boxed `ClockError` from [`clock_port::error`] unchanged.
//!   - `Verification { defect: RqbitVerificationDefectKind, object_scope: Box<TransportObjectErrorScope>, offending_piece_index: Option<u64> }` — post-SHA-1 streaming Merkle verification refusal against the authenticated `bytes64` `MerkleRoot` (`None` for a `0`-byte `EmptyObjectRootLeaf`, `Some(piece_index)` for a piece) scoped by `TransportObjectErrorScope` from [`transport_port::error`] before any bytes enter storage (`SW-01@v3`, `EC-02@v3`).
//!   - `Engine { fault: RqbitEngineFaultKind, summary: RqbitEngineDiagnosticSummary }` — private transport-engine runtime failure confined locally behind `RqbitEngineFaultKind` and bounded secret-free `RqbitEngineDiagnosticSummary`.
//!   - `Interruption { network_operation: TransportNetworkOperationKind, object_scope: Box<TransportObjectErrorScope>, reason: TransportInterruptionReason, progress: TransportResumableWindowProgress }` — clean network acquisition or seed-staging interruption using narrowed `TransportNetworkOperationKind`, `TransportObjectErrorScope`, `TransportInterruptionReason`, and `TransportResumableWindowProgress` from [`transport_port::error`] with zero unauthenticated partial data exposed (`SW-06@v2`).
//!   - Exposes `const fn category(&self) -> RqbitFailureCategory` and `const fn admits_disposition(&self, disposition: TransportDisposition) -> bool`.
//! - Uniquely owned thread-safe adapter member error `RqbitTransportError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero production `Default`):
//!   - Holds private `operation_kind: Option<TransportOperationKind>` ([`transport_port::declaration`]), `disposition: TransportDisposition` ([`transport_port::error`]), `recovery_action: RqbitRecoveryAction`, and `cause: RqbitTransportErrorCause`.
//!   - Rationale for omitting single-use recovery slots on `RqbitTransportError`: `adapter-transport-rqbit` declares `TransportFinalityProfile::NonIrreversible` in [`crate::declaration`] and `transport-port` transfer envelopes carry zero single-use wrappers, while inner `HashingError` instances are carried unchanged inside `RqbitTransportErrorCause::Hashing`.
//!   - Constructed at unvalidated boundaries via `RqbitTransportError::try_new(params: RqbitTransportErrorConstructorParams) -> RqbitTransportErrorTryNewReturn` (`Result<RqbitTransportError, RqbitTransportErrorValidationError>`) over `RqbitTransportErrorConstructorParams { pub operation_kind: Option<TransportOperationKind>, pub disposition: TransportDisposition, pub recovery_action: RqbitRecoveryAction, pub cause: RqbitTransportErrorCause }`, enforcing `cause.admits_disposition(disposition)` and confirming that any explicit `operation_kind` on `Interruption` agrees with `network_operation.into_operation_kind()`.
//!   - Constructed infallibly in production from typed state via six dedicated typed-parameter constructors returning `RqbitTransportError` directly with zero runtime checks, zero `unwrap`, `expect`, or `panic!`:
//!     - `RqbitTransportError::from_declaration_error(params: RqbitDeclarationErrorParams) -> RqbitTransportError` (`RqbitDeclarationErrorParams { pub operation_kind: Option<TransportOperationKind>, pub error: RqbitTransportDeclarationError }`; binds `TransportDisposition::ValueRefusal` and `RqbitRecoveryAction::ReconcileDeclaration`).
//!     - `RqbitTransportError::from_hashing_error(params: RqbitHashingErrorParams) -> RqbitTransportError` (`RqbitHashingErrorParams { pub transport_operation: Option<TransportOperationKind>, pub hashing_operation: HashingOperationKind, pub source: HashingError }`; preserves `source` unchanged, mapping `HashingDisposition::ValueRefusal` to `(TransportDisposition::ValueRefusal, RqbitRecoveryAction::DiscardUnverifiedPiece)` and all other `HashingDisposition` variants to `(TransportDisposition::PreEffectFailure, RqbitRecoveryAction::RestartTransportSession)`).
//!     - `RqbitTransportError::from_clock_error(params: RqbitClockErrorParams) -> RqbitTransportError` (`RqbitClockErrorParams { pub transport_operation: Option<TransportOperationKind>, pub clock_operation: ClockOperationKind, pub source: ClockError }`; preserves `source` unchanged, mapping `ClockDisposition::ValueRefusal` to `TransportDisposition::ValueRefusal` and all other `ClockDisposition` variants to `TransportDisposition::PreEffectFailure`, with `RqbitRecoveryAction::InspectClockService`).
//!     - `RqbitTransportError::from_verification_defect(params: RqbitVerificationDefectParams) -> RqbitTransportError` (`RqbitVerificationDefectParams { pub operation_kind: Option<TransportOperationKind>, pub defect: RqbitVerificationDefectKind, pub object_scope: TransportObjectErrorScope, pub offending_piece_index: Option<u64> }`; binds `TransportDisposition::ValueRefusal` and `RqbitRecoveryAction::DiscardUnverifiedPiece`; `SW-01@v3`, `EC-02@v3`).
//!     - `RqbitTransportError::from_engine_fault(params: RqbitEngineFaultParams) -> RqbitTransportError` (`RqbitEngineFaultParams { pub operation_kind: Option<TransportOperationKind>, pub fault: RqbitEngineFaultKind, pub summary: RqbitEngineDiagnosticSummary }`; maps `TorrentMetadataInvalid` and `PeerEncryptionRequired` to `(TransportDisposition::ValueRefusal, RqbitRecoveryAction::ReconcileDeclaration)` and `SessionUnavailable`, `BindPortRefused`, `StorageIoBlocked`, and `RuntimeTrapContained` to `(TransportDisposition::PreEffectFailure, RqbitRecoveryAction::RestartTransportSession)`).
//!     - `RqbitTransportError::from_transfer_interruption(params: RqbitTransferInterruptionParams) -> RqbitTransportError` (`RqbitTransferInterruptionParams { pub network_operation: TransportNetworkOperationKind, pub object_scope: TransportObjectErrorScope, pub reason: TransportInterruptionReason, pub progress: TransportResumableWindowProgress }`; binds `operation_kind: Some(params.network_operation.into_operation_kind())`, `TransportDisposition::PreEffectFailure`, and selects `RqbitRecoveryAction::RefreshPeerCandidates` on `PeerDisconnected` or `NoReachableCandidatePeers` and `RqbitRecoveryAction::ResumeMissingWindow` on `CallDeadlineElapsed`; `SW-06@v2`).
//!   - Exposes read-only accessors and inner-error recovery: `const fn operation_kind(&self) -> Option<TransportOperationKind>`, `const fn disposition(&self) -> TransportDisposition`, `const fn category(&self) -> RqbitFailureCategory`, `const fn recovery_action(&self) -> RqbitRecoveryAction`, `const fn cause(&self) -> &RqbitTransportErrorCause`, `const fn declaration_error(&self) -> Option<&RqbitTransportDeclarationError>`, `fn hashing_error(&self) -> Option<&HashingError>`, `fn clock_error(&self) -> Option<&ClockError>`, and `const fn resumable_progress(&self) -> Option<TransportResumableWindowProgress>`.
//!   - Exposes consuming family-error lift `pub fn into_transport_error(self) -> TransportError` delegating to `TransportError::from_member_source` in [`transport_port::error`] with `member_identifier: TransportIdentifier::Rqbit` ([`transport_port::declaration`]), `disposition: self.disposition`, `operation_kind: self.operation_kind`, `idempotency_key: None`, and `source: Box::new(self)` so callers naming `RqbitTransportError` recover `&RqbitTransportError` via `TransportError::downcast_member_source_ref`.
//! - Distinct boundary validation error `RqbitTransportErrorValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero production `Default`):
//!   - `UnrecognizedName { domain: RqbitErrorDomain, unrecognized_name: String }`
//!   - `InvalidWireCode { domain: RqbitErrorDomain, wire_code: u8 }`
//!   - `BlankEngineMessage`
//!   - `OversizedDiagnostic { max_bytes: usize, actual_bytes: usize }`
//!   - `NonNetworkInterruption { operation_kind: TransportOperationKind }`
//!   - `IncompatibleDisposition { category: RqbitFailureCategory, disposition: TransportDisposition }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `#[derive(Default)]` `<Type>Overrides` and `build_<type>` builders for `RqbitEngineDiagnosticSummary`, `RqbitDeclarationErrorParams`, `RqbitHashingErrorParams`, `RqbitClockErrorParams`, `RqbitVerificationDefectParams`, `RqbitEngineFaultParams`, `RqbitTransferInterruptionParams`, `RqbitTransportErrorConstructorParams`, and `RqbitTransportError`, composing `build_hashing_error` from [`hashing_port::error`], `build_clock_error` from [`clock_port::error`], and `build_transport_object_error_scope` / `build_transport_resumable_window_progress` from [`transport_port::error`].
//!
//! Branches (closed identifier projections: `name`, `wire_code`, and `RqbitVerificationDefectKind::into_port_reason` across `RqbitErrorDomain`, `RqbitFailureCategory`, `RqbitRecoveryAction`, `RqbitEngineFaultKind`, and `RqbitVerificationDefectKind`):
//! - `BRANCH-ERR-IDENTIFIER-SPELLING`: Condition: any closed variant of `RqbitErrorDomain`, `RqbitFailureCategory`, `RqbitRecoveryAction`, `RqbitEngineFaultKind`, or `RqbitVerificationDefectKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's static spelling.
//! - `BRANCH-ERR-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of the five closed identifier enums in `error` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`). Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-ERR-VERIFICATION-DEFECT-PORT-REASON`: Condition: `RqbitVerificationDefectKind::into_port_reason(self)` projects any closed verification defect onto [`transport_port::error`].
//!   Decision: exhaustive `match` maps `MerkleProofMismatch` to `TransportPieceVerificationFailureReason::StreamingMerklePathMismatch`, `EmptyLeafLengthInvalid` to `FinalLeafByteLengthMismatch`, `PieceSpanDivergence` to `PieceSpanCoverageMismatch`, and `OutboardHeaderDisagreement` / `SchemeAlignmentBroken` to `ObjectRootOrExtentDisagreement` (`SW-01@v3`, `EC-02@v3`). Dependency: none.
//!   Outcome: returns `TransportPieceVerificationFailureReason`.
//!
//! Branches (`try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across `RqbitErrorDomain`, `RqbitFailureCategory`, `RqbitRecoveryAction`, `RqbitEngineFaultKind`, and `RqbitVerificationDefectKind`):
//! - `BRANCH-ERR-IDENTIFIER-ADMIT-NAME`: Condition: boundary `name` matches a spelling in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` compares `name` against each variant's `name()`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERR-IDENTIFIER-REFUSE-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: total scan exhausts `ALL` without a match and fails closed at the text boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(RqbitTransportErrorValidationError::UnrecognizedName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-ERR-IDENTIFIER-ADMIT-WIRE-CODE`: Condition: boundary `wire_code` equals the nonzero `u8` wire code of a variant in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` selects the owning variant. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERR-IDENTIFIER-REFUSE-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code scan fails closed at the boundary. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(RqbitTransportErrorValidationError::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (canonical closed-set ordering across `RqbitErrorDomain`, `RqbitFailureCategory`, `RqbitRecoveryAction`, `RqbitEngineFaultKind`, `RqbitVerificationDefectKind`, and `RqbitEngineDiagnosticSummary`):
//! - `BRANCH-ERR-CLOSED-SET-ORDER`: Condition: closed-set identifiers (`ALL` slices) or diagnostic summaries are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed identifier strictly in declaration and ascending `wire_code` order matching its `ALL` slice, and orders diagnostic summaries deterministically by their trimmed UTF-8 text. Dependency: none.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//!
//! Branches (`RqbitEngineDiagnosticSummary::try_new`, `from_static_fault`, and `as_str`):
//! - `BRANCH-ENGINE-SUMMARY-BLANK-REFUSED`: Condition: `params.raw_summary.trim().is_empty()`.
//!   Decision: refuses empty or whitespace-only engine diagnostic summaries so failures always identify what failed (`XA-04@v4`). Dependency: none.
//!   Outcome: returns `Err(RqbitTransportErrorValidationError::BlankEngineMessage)`.
//! - `BRANCH-ENGINE-SUMMARY-OVERSIZED-REFUSED`: Condition: `params.raw_summary.trim().len() > MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES` (`512`).
//!   Decision: refuses diagnostic summaries exceeding `MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES` to keep vendor diagnostics strictly bounded. Dependency: none.
//!   Outcome: returns `Err(RqbitTransportErrorValidationError::OversizedDiagnostic { max_bytes: MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES, actual_bytes })`.
//! - `BRANCH-ENGINE-SUMMARY-ADMITTED`: Condition: `params.raw_summary.trim().len()` lies in `1..=MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES` (or `from_static_fault(fault)` is called, or `as_str(&self)` borrows the stored summary).
//!   Decision: stores the trimmed bounded string (or `fault.name().to_owned()` infallibly) inside private `summary: String` and borrows it via `as_str`. Dependency: `RqbitEngineFaultKind::name`.
//!   Outcome: returns `Ok(RqbitEngineDiagnosticSummary)`, `RqbitEngineDiagnosticSummary`, or `&str`.
//!
//! Branches (`RqbitTransportErrorCause::category` and `RqbitTransportErrorCause::admits_disposition`):
//! - `BRANCH-CAUSE-CATEGORY-PROJECTION`: Condition: `RqbitTransportErrorCause::category(&self)` inspects any closed `RqbitTransportErrorCause` variant.
//!   Decision: exhaustive `match` maps `Declaration` to `DeclarationRefusal`, `Hashing` to `HashingFailure`, `Clock` to `ClockFault`, `Verification` to `MerkleVerification`, `Engine` to `EngineOperation`, and `Interruption` to `TransferInterruption`. Dependency: none.
//!   Outcome: returns the matching `RqbitFailureCategory`.
//! - `BRANCH-CAUSE-DISPOSITION-ADMITTED`: Condition: `admits_disposition(&self, disposition)` pairs `Declaration` or `Verification` with `TransportDisposition::ValueRefusal`; `Interruption` with `TransportDisposition::PreEffectFailure`; or `Hashing`, `Clock`, or `Engine` with `TransportDisposition::ValueRefusal` or `TransportDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` enforces non-irreversible transport disposition bounds so `SettledPostEffectFailure` and `AmbiguousInFlightFailure` are never attached to `adapter-transport-rqbit` causes (`SW-01@v3`, `SW-06@v2`). Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-CAUSE-DISPOSITION-REFUSED`: Condition: `admits_disposition(&self, disposition)` receives `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, or a disposition incompatible with the cause variant (such as `PreEffectFailure` on `Declaration` or `Verification`, or `ValueRefusal` on `Interruption`).
//!   Decision: exhaustive `match` rejects incompatible disposition-cause pairings. Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`RqbitTransportError::try_new`):
//! - `BRANCH-ERR-TRY-NEW-DISPOSITION-REFUSED`: Condition: `!params.cause.admits_disposition(params.disposition)`.
//!   Decision: rejects incompatible `(cause, disposition)` pairings at the boundary before constructing `RqbitTransportError`. Dependency: `RqbitTransportErrorCause::{admits_disposition, category}`.
//!   Outcome: returns `Err(RqbitTransportErrorValidationError::IncompatibleDisposition { category, disposition: params.disposition })`.
//! - `BRANCH-ERR-TRY-NEW-INTERRUPTION-OPERATION-REFUSED`: Condition: `params.cause.admits_disposition(params.disposition)` holds, `params.cause` is `RqbitTransportErrorCause::Interruption { network_operation, .. }`, and `params.operation_kind` is `Some(op)` with `op != network_operation.into_operation_kind()`.
//!   Decision: refuses conflicting or non-network `TransportOperationKind` metadata on a network transfer interruption (`SW-06@v2`). Dependency: `TransportNetworkOperationKind::into_operation_kind` from [`transport_port::error`].
//!   Outcome: returns `Err(RqbitTransportErrorValidationError::NonNetworkInterruption { operation_kind: op })`.
//! - `BRANCH-ERR-TRY-NEW-VALID`: Condition: `params.cause.admits_disposition(params.disposition)` holds and any `Interruption` `operation_kind` is either `None` (resolved to `Some(network_operation.into_operation_kind())`) or matches `network_operation.into_operation_kind()`.
//!   Decision: moves `operation_kind`, `disposition`, `recovery_action`, and `cause` into private fields of `RqbitTransportError`. Dependency: `TransportNetworkOperationKind::into_operation_kind` from [`transport_port::error`].
//!   Outcome: returns `Ok(RqbitTransportError)`.
//!
//! Branches (infallible typed-parameter constructors: `from_declaration_error`, `from_hashing_error`, `from_clock_error`, `from_verification_defect`, `from_engine_fault`, and `from_transfer_interruption`):
//! - `BRANCH-ERR-FROM-DECLARATION`: Condition: `RqbitTransportError::from_declaration_error(params)` is called with `RqbitDeclarationErrorParams`.
//!   Decision: wraps `params.error` unchanged into `RqbitTransportErrorCause::Declaration`, fixing `TransportDisposition::ValueRefusal` and `RqbitRecoveryAction::ReconcileDeclaration`. Dependency: none.
//!   Outcome: returns `RqbitTransportError`.
//! - `BRANCH-ERR-FROM-HASHING`: Condition: `RqbitTransportError::from_hashing_error(params)` is called with `RqbitHashingErrorParams`.
//!   Decision: inspects `params.source.disposition()`, mapping `HashingDisposition::ValueRefusal` to `(TransportDisposition::ValueRefusal, RqbitRecoveryAction::DiscardUnverifiedPiece)` and all other `HashingDisposition` variants to `(TransportDisposition::PreEffectFailure, RqbitRecoveryAction::RestartTransportSession)`, and boxes `params.source` unchanged into `RqbitTransportErrorCause::Hashing` (`SW-01@v3`, `EC-02@v3`, `XA-04@v4`). Dependency: `HashingError::disposition` from [`hashing_port::error`].
//!   Outcome: returns `RqbitTransportError` preserving the unchanged inner `HashingError`.
//! - `BRANCH-ERR-FROM-CLOCK`: Condition: `RqbitTransportError::from_clock_error(params)` is called with `RqbitClockErrorParams`.
//!   Decision: inspects `params.source.disposition()`, mapping `ClockDisposition::ValueRefusal` to `TransportDisposition::ValueRefusal` and all other `ClockDisposition` variants to `TransportDisposition::PreEffectFailure`, fixing `RqbitRecoveryAction::InspectClockService` and boxing `params.source` unchanged into `RqbitTransportErrorCause::Clock` (`XA-04@v4`). Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns `RqbitTransportError` preserving the unchanged inner `ClockError`.
//! - `BRANCH-ERR-FROM-VERIFICATION-DEFECT`: Condition: `RqbitTransportError::from_verification_defect(params)` is called with `RqbitVerificationDefectParams`.
//!   Decision: wraps `params.defect`, boxed `params.object_scope`, and `params.offending_piece_index` into `RqbitTransportErrorCause::Verification` under `TransportDisposition::ValueRefusal` and `RqbitRecoveryAction::DiscardUnverifiedPiece` so corrupted pieces or root leaves fail closed before storage (`SW-01@v3`, `EC-02@v3`). Dependency: none.
//!   Outcome: returns `RqbitTransportError`.
//! - `BRANCH-ERR-FROM-ENGINE-FAULT`: Condition: `RqbitTransportError::from_engine_fault(params)` is called with `RqbitEngineFaultParams`.
//!   Decision: exhaustive `match` on `params.fault` maps `TorrentMetadataInvalid` and `PeerEncryptionRequired` to `(TransportDisposition::ValueRefusal, RqbitRecoveryAction::ReconcileDeclaration)` and `SessionUnavailable`, `BindPortRefused`, `StorageIoBlocked`, and `RuntimeTrapContained` to `(TransportDisposition::PreEffectFailure, RqbitRecoveryAction::RestartTransportSession)`, storing `params.summary` inside `RqbitTransportErrorCause::Engine` (`XA-04@v4`). Dependency: none.
//!   Outcome: returns `RqbitTransportError`.
//! - `BRANCH-ERR-FROM-TRANSFER-INTERRUPTION`: Condition: `RqbitTransportError::from_transfer_interruption(params)` is called with `RqbitTransferInterruptionParams`.
//!   Decision: maps `params.reason` (`PeerDisconnected` or `NoReachableCandidatePeers` -> `RqbitRecoveryAction::RefreshPeerCandidates`; `CallDeadlineElapsed` -> `RqbitRecoveryAction::ResumeMissingWindow`), binds `operation_kind: Some(params.network_operation.into_operation_kind())` and `TransportDisposition::PreEffectFailure`, and stores `params.progress` inside `RqbitTransportErrorCause::Interruption` (`SW-06@v2`, `XA-04@v4`). Dependency: `TransportNetworkOperationKind::into_operation_kind` from [`transport_port::error`].
//!   Outcome: returns `RqbitTransportError`.
//!
//! Branches (`RqbitTransportError` accessors, `into_transport_error`, `std::error::Error::source`, and `std::fmt::Display` across `RqbitTransportError` and `RqbitTransportErrorValidationError`):
//! - `BRANCH-ERR-INSPECT-METADATA-AND-INNER-SOURCES`: Condition: `operation_kind`, `disposition`, `category`, `recovery_action`, `cause`, `declaration_error`, `hashing_error`, `clock_error`, or `resumable_progress` is queried on `RqbitTransportError`.
//!   Decision: returns copyable metadata directly, borrows `&self.cause`, and matches `&self.cause` to project `Some(&RqbitTransportDeclarationError)`, `Some(&HashingError)`, `Some(&ClockError)`, or `Some(TransportResumableWindowProgress)` on matching arms and `None` on all other arms. Dependency: `RqbitTransportErrorCause::category`.
//!   Outcome: returns the requested metadata or optional inner reference/progress without consuming `self`.
//! - `BRANCH-ERR-INTO-TRANSPORT-ERROR`: Condition: `RqbitTransportError::into_transport_error(self)` lifts `self` into [`transport_port::error`].
//!   Decision: boxes `self` unchanged as `OpaqueTransportMemberError` and constructs `TransportError` via `TransportError::from_member_source` with `member_identifier: TransportIdentifier::Rqbit`, `disposition: self.disposition`, `operation_kind: self.operation_kind`, and `idempotency_key: None`. Dependency: `TransportError::from_member_source` from [`transport_port::error`].
//!   Outcome: returns `TransportError` recoverable by reference via `TransportError::downcast_member_source_ref::<RqbitTransportError>()`.
//! - `BRANCH-ERR-STD-ERROR-SOURCE-WRAPPED`: Condition: `std::error::Error::source(&self)` is called on `RqbitTransportError` whose `cause` is `Declaration(err)`, `Hashing { source, .. }`, or `Clock { source, .. }`.
//!   Decision: borrows the intact wrapped upstream error as `&(dyn std::error::Error + 'static)` without lossy conversion. Dependency: `AsRef::as_ref`.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-ERR-STD-ERROR-SOURCE-LOCAL-NONE`: Condition: `std::error::Error::source(&self)` is called on `RqbitTransportError` whose `cause` is `Verification`, `Engine`, or `Interruption` (or on any `RqbitTransportErrorValidationError` variant).
//!   Decision: confirms the failure originated locally with zero wrapped upstream error. Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERR-DISPLAY-SECRET-FREE`: Condition: any `RqbitTransportError` or `RqbitTransportErrorValidationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`category().name()`, `disposition().name()`, `recovery_action().name()`, `TransportOperationKind::name`, `HashingOperationKind::name`, `ClockOperationKind::name`, `RqbitVerificationDefectKind::name`, `RqbitEngineFaultKind::name`, `TransportInterruptionReason::name`), non-secret object scopes, verified piece counts, and bounded summaries with zero raw secret bytes and zero insecure bypass suggestions (`XA-04@v4`). Dependency: `<Identifier>::name` across local identifiers, [`clock_port::declaration`], [`hashing_port::declaration`], [`transport_port::declaration`], and [`transport_port::error`], plus `std::fmt::Display::fmt` on wrapped upstream errors.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.

mod identifiers;
mod impl_error;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_constructors;
#[cfg(test)]
mod test_display_and_lift;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
