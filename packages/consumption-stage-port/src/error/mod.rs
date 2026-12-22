//! Concrete-independent `ConsumptionStageDisposition`, `ConsumptionStageRefusalDetail`, and thread-safe `ConsumptionStageError` returning unconsumed single-use decrypt inputs by move on pre-effect refusal (`EC-03` to `EC-08`, `CR-07`, `XA-04`, `XA-06`, `XA-10`) over [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This folder of the separated cohesive non-irreversible read-path `consumption-stage-port` family package owns the single family error surface shared across `consumption-stage-port/{port,call}`, `concrete-consumption-stage`, `plan-orchestrator`, and driving composition roots, with zero concrete-specific variants, zero `Arc` or `Rc` sharing, zero raw secret material in diagnostics or stored records, and zero leaked concrete, adapter, algebraic, or vendor types.
//!
//! Requirements:
//! - `EC-03`
//! - `EC-04`
//! - `EC-05`
//! - `EC-06`
//! - `EC-07`
//! - `EC-08`
//! - `CR-07`
//! - `XA-04`
//! - `XA-06`
//! - `XA-10`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across every closed enum):
//! - Closed concrete-independent domain, disposition, capability, recovery, refusal-kind, and rejection-subset identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<Self, ConsumptionStageErrorValidationError>`, delegated by `TryFrom<&str>`):
//!   - `ConsumptionStageErrorDomain` (`Domain`, `Disposition`, `FailedCapability`, `RecoveryAction`, `RefusalDetailKind`, `QuorumRejectionReason`, `DeviceRejectionReason`, `IntervalStopReason`; spellings `"domain"`, `"disposition"`, `"failed_capability"`, `"recovery_action"`, `"refusal_detail_kind"`, `"quorum_rejection_reason"`, `"device_rejection_reason"`, `"interval_stop_reason"`; admission return `ConsumptionStageErrorDomainAdmissionReturn`) typing unknown-spelling refusals without holding closed-set names as text.
//!   - `ConsumptionStageDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL: [Self; 4]`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`; admission return `ConsumptionStageDispositionAdmissionReturn`), exposing `const fn permits_single_use_recovery(self) -> bool` returning `true` solely on `ValueRefusal` and `PreEffectFailure` so unconsumed single-use decrypt inputs return by move only when no irreversible effect is in flight or settled (`CR-07`, `EC-08`).
//!   - `ConsumptionFailedCapability` (`FamilyDispatch`, `ReceiptValidation`, `QuorumAuthorization`, `EnvelopeUnwrap`, `CredentialCheck`, `CapsuleDecapsulation`, `StreamingDecryption`, `PlaintextVerification`, `IntervalZeroization`, `CustodyAccess`; canonical snake-case spellings; admission return `ConsumptionFailedCapabilityAdmissionReturn`) identifying the concrete-independent consumption capability that failed without naming any concrete or adapter (`XA-04`, `EC-03` to `EC-08`, `XA-06`, `XA-10`).
//!   - `ConsumptionRecoveryAction` (`AlignPlanDeclarationAndRetry`, `RetryWithBoundedBackoff`, `RefreshQuorumStateView`, `RefreshDeviceWalletAssertion`, `PurgeLocalEnvelopesAndReEnrollDevice`, `AcquireValidEntitlementSeparately`, `ReFetchAuthenticatedObjectAndSidecar`, `VerifyRecipientCustodyBinding`, `ReconcileInnerEffectStatus`, `InspectMemberDiagnosticsAndEscalate`; canonical snake-case spellings; admission return `ConsumptionRecoveryActionAdmissionReturn`), exposing total `const fn guidance_message(self) -> &'static str` emitting a secret-free actionable recovery instruction that never suggests skipping quorum, freshness, verification, or custody checks (`XA-04`, `CR-07`).
//!   - `ConsumptionStageRefusalDetailKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `CrossSlotRelationViolation`, `QuorumViewRejection`, `DeviceAuthorizationRejection`, `AttemptDenied`, `PendingSettlementRetryExhausted`, `IntervalTransferObserved`, `PreDecapsulationCheckFailure`, `PlaintextIntegrityMismatch`; canonical snake-case spellings; admission return `ConsumptionStageRefusalDetailKindAdmissionReturn`) classifying every closed family-level refusal detail arm for validation errors without carrying heap-owned refusal payloads.
//!   - `QuorumRejectionReason` (`DivergentStateAtCommonReference`, `InsufficientFreshReachableNodes`, `StaleViewExceedsTauSoft`, `InvalidChainPqProof`; canonical snake-case spellings; admission return `QuorumRejectionReasonAdmissionReturn`), exposing total `const fn into_quorum_outcome(self) -> QuorumAgreementOutcome` and fallible `try_from_quorum_outcome(outcome: QuorumAgreementOutcome) -> QuorumRejectionReasonReturn` (`Result<QuorumRejectionReason, ConsumptionStageErrorValidationError>`) refusing `QuorumAgreementOutcome::QuorumAgreed` so an admitted quorum view is unrepresentable inside a refusal detail (`EC-04`, `XA-06`).
//!   - `DeviceRejectionReason` (`AssertionExceedsTauWallet`, `AssertionMissing`, `RevokedPurgeRequired`; canonical snake-case spellings; admission return `DeviceRejectionReasonAdmissionReturn`), exposing total `const fn into_device_status(self) -> DeviceAuthorizationStatus`, `const fn requires_local_envelope_purge(self) -> bool` (`true` solely on `RevokedPurgeRequired`), and fallible `try_from_device_status(status: DeviceAuthorizationStatus) -> DeviceRejectionReasonReturn` (`Result<DeviceRejectionReason, ConsumptionStageErrorValidationError>`) refusing `DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow` (`EC-04`).
//!   - `IntervalStopReason` (`StopNewAttemptsRetainDecryptState`, `DestroyDecryptMaterialRetainPersistentCustody`, `PurgeEnvelopesAndDecryptMaterialForRevokedDevice`; canonical snake-case spellings; admission return `IntervalStopReasonAdmissionReturn`), exposing total `const fn into_zeroization_action(self) -> IntervalZeroizationAction` and fallible `try_from_zeroization_action(action: IntervalZeroizationAction) -> IntervalStopReasonReturn` (`Result<IntervalStopReason, ConsumptionStageErrorValidationError>`) refusing `IntervalZeroizationAction::ContinueAttempts` (`EC-04`, `EC-08`).
//! - Validated bounded retry-ceiling report and closed concrete-independent family refusal detail:
//!   - `PendingSettlementCeilingReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `EC-05`, `XA-10`): holds private validated `attempts_made: u16`, `max_attempts: u16`, `max_delay_millis: u64`, and `total_deadline_millis: u64`.
//!     Constructed exclusively via `PendingSettlementCeilingReport::try_new(params: PendingSettlementCeilingReportParams) -> PendingSettlementCeilingReportReturn` (`Result<PendingSettlementCeilingReport, ConsumptionStageErrorValidationError>`) enforcing `MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS <= attempts_made <= max_attempts <= MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS`, `MIN_BACKOFF_DELAY_MILLIS <= max_delay_millis <= MAX_BACKOFF_CEILING_DELAY_MILLIS`, and `max_delay_millis <= total_deadline_millis <= MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS` (constants reused from [`crate::declaration`]), or via `PendingSettlementCeilingReport::from_backoff_bounds(params: PendingSettlementCeilingFromBoundsParams<'_>) -> PendingSettlementCeilingReportReturn` over `{ pub backoff_bounds: &'a PendingSettlementBackoffBounds, pub attempts_made: u16 }`, exposing getters `attempts_made`, `max_attempts`, `max_delay_millis`, and `total_deadline_millis`.
//!   - `ConsumptionStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`): concrete-independent family-level refusal cause enumerating the standard family refusals (`ReceiptFormRefusal { expected_slot: ConsumptionInputSlot }`, `UnselectedIdentifier { identifier: ConsumptionStageIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` over `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] carrying data-only settlement facts with zero stored errors or error codes, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`).
//!     Also enumerates read-path consumption protocol refusals (`CrossSlotRelationViolation { relation: ConsumptionCrossSlotRelation }`, `QuorumViewRejection { reason: QuorumRejectionReason }`, `DeviceAuthorizationRejection { reason: DeviceRejectionReason }`, `AttemptDenied` keeping terminal `DENIED` distinct from retryable `PendingSettlement` per `EC-05`, `PendingSettlementRetryExhausted { ceiling_report: PendingSettlementCeilingReport }` per `EC-05` and `XA-10`, `IntervalTransferObserved { observed_tier: SettlementTierIdentifier, stop_reason: IntervalStopReason }` per `EC-08`, `PreDecapsulationCheckFailure { slot: ConsumptionInputSlot }` per `EC-06`, and `PlaintextIntegrityMismatch { disclosure_mode: PlaintextRootDisclosureMode }` per `EC-07`).
//!     Exposes `const fn kind(&self) -> ConsumptionStageRefusalDetailKind` and `const fn admits_disposition(&self, disposition: ConsumptionStageDisposition) -> bool`.
//! - Thread-safe, uniquely owned, move-only family error `ConsumptionStageError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `Display`, `std::error::Error`, `PartialEq`, `Eq`; zero `Arc`/`Rc`, zero concrete variants, zero raw secret bytes in `Debug`/`Display`):
//!   - Holds private `disposition: ConsumptionStageDisposition`, `operation: ConsumptionOperationKind`, `failed_capability: ConsumptionFailedCapability`, `recovery_action: ConsumptionRecoveryAction`, private two-arm cause (`Refusal(ConsumptionStageRefusalDetail)` or uniquely owned opaque `MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)`), and ordered `unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>` (ordered by caller input slot order matching `UnwrapAndDecryptGroupInput::single_use_decrypt_inputs` and `EvaluateIntervalZeroizationInput::live_single_use_inputs`, bounded by `MAX_DECRYPT_PIECE_RANGE_COUNT` from [`crate::declaration`]).
//!   - Constructed exclusively via `ConsumptionStageError::try_from_refusal(params: ConsumptionStageRefusalErrorParams) -> ConsumptionStageErrorBuildReturn` and `ConsumptionStageError::try_from_member_source(params: ConsumptionStageMemberErrorParams) -> ConsumptionStageErrorBuildReturn` (`Result<ConsumptionStageError, ConsumptionStageErrorBuildError>`), where `ConsumptionStageRefusalErrorParams` and `ConsumptionStageMemberErrorParams` are move-only (`!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`).
//!   - Exposes `disposition`, `operation`, `failed_capability`, `recovery_action`, `refusal_detail(&self) -> Option<&ConsumptionStageRefusalDetail>`, `has_member_source(&self) -> bool`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + Send + Sync + 'static>(&self) -> Option<&E>`, `unconsumed_single_use_input_forms(&self) -> Vec<SingleUseFormDescriptor>` (preserving 1-to-1 caller input slot order; identical descriptors may repeat across distinct carried inputs), `unconsumed_single_use_input_count(&self) -> usize`, and consuming by-value move extractor `into_unconsumed_single_use_inputs(self) -> Vec<ConsumptionDecryptSingleUseInputs>`.
//!   - Implements `std::error::Error::source` returning `Some(source.as_ref())` on `MemberSource` and `None` on `Refusal`, implements unconditional outer `PartialEq`/`Eq` over `disposition`, `operation`, `failed_capability`, `recovery_action`, cause arm (`Refusal(a) == Refusal(b)` or both `MemberSource`), and ordered `unconsumed_single_use_input_forms` (ignoring opaque member-source identity; tests additionally downcast member sources and extract returned single-use wrappers for constant-time wrapper equality), and renders `disposition`, `operation`, `failed_capability`, `recovery_action` with `guidance_message`, cause summary, and form-descriptor-only single-use metadata in `Display` and `Debug` (`XA-04`, `CR-07`).
//! - Validation and move-preserving construction errors (`Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free):
//!   - `ConsumptionStageErrorValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`) enumerating `UnknownIdentifierName { domain: ConsumptionStageErrorDomain, unrecognized_name: String }`, `AdmittedQuorumOutcomeNotARejection`, `AdmittedDeviceStatusNotARejection`, `ContinueActionNotAnIntervalStop`, `RetryAttemptsOutOfBounds { attempts_made: u16, max_attempts: u16, min_attempts: u16, ceiling_attempts: u16 }`, `BackoffCeilingOutOfBounds { max_delay_millis: u64, total_deadline_millis: u64 }`, `IncompatibleDispositionForRefusalDetail { disposition: ConsumptionStageDisposition, detail_kind: ConsumptionStageRefusalDetailKind }`, `SingleUseInputsForbiddenForDispositionOrDetail { disposition: ConsumptionStageDisposition, detail_kind: Option<ConsumptionStageRefusalDetailKind> }`, and `SingleUseInputCountExceedsMaximum { actual_count: usize, max_count: usize }`.
//!   - `ConsumptionStageErrorBuildError` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `std::error::Error` with `source()` returning `Some(&self.reason)`, unconditional `PartialEq` and `Eq` over `reason`, `has_returned_source`, and `unconsumed_single_use_input_forms`): holds private `reason: ConsumptionStageErrorValidationError`, `unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>`, and `returned_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>`.
//!     Exposes `reason`, `unconsumed_single_use_input_forms(&self) -> Vec<SingleUseFormDescriptor>` (preserving 1-to-1 caller input slot order; identical descriptors may repeat across distinct carried inputs), `has_returned_source`, `downcast_returned_source<E: std::error::Error + Send + Sync + 'static>(&self) -> Option<&E>`, `into_unconsumed_single_use_inputs(self) -> Vec<ConsumptionDecryptSingleUseInputs>`, and `into_parts(self) -> ConsumptionStageErrorBuildErrorParts` (`{ pub reason, pub unconsumed_single_use_inputs, pub returned_source }`) so a refused error construction never drops moved single-use inputs or opaque sources (`CR-07`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `<Type>Overrides` and `build_<type>` builders for `PendingSettlementCeilingReportParams`, `PendingSettlementCeilingReport`, `PendingSettlementCeilingFromBoundsParams` (taking handed `&'a PendingSettlementBackoffBounds` ahead of `overrides`), `ConsumptionStageRefusalErrorParams`, `ConsumptionStageError` (via `build_consumption_stage_refusal_error` and `build_consumption_stage_member_error` taking handed `Box<dyn std::error::Error + Send + Sync + 'static>` ahead of `overrides`), `ConsumptionStageMemberErrorParams` (taking handed `Box<dyn std::error::Error + Send + Sync + 'static>` ahead of `overrides`), `ConsumptionStageErrorBuildErrorParts`, and `ConsumptionStageErrorBuildError` (with zero enum builders for closed enums and zero concrete or adapter fixture types).
//!
//! Branches (closed-set canonical `Ord` and `ALL` ordering across `ConsumptionStageErrorDomain`, `ConsumptionStageDisposition`, `ConsumptionFailedCapability`, `ConsumptionRecoveryAction`, `ConsumptionStageRefusalDetailKind`, `QuorumRejectionReason`, `DeviceRejectionReason`, and `IntervalStopReason`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier enum in this folder is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed identifier variant in strictly ascending `ALL` order without hand-written `Ord` implementations.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (`name` across all closed identifier enums):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `ConsumptionStageErrorDomain`, `ConsumptionStageDisposition`, `ConsumptionFailedCapability`, `ConsumptionRecoveryAction`, `ConsumptionStageRefusalDetailKind`, `QuorumRejectionReason`, `DeviceRejectionReason`, or `IntervalStopReason` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all closed identifier enums):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier enum's `ALL` slice.
//!   Decision: total spelling comparison locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier enum's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ConsumptionStageErrorValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`ConsumptionStageDisposition::permits_single_use_recovery`):
//! - `BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY`: Condition: `self` equals `ConsumptionStageDisposition::ValueRefusal` or `ConsumptionStageDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` admits move recovery of unconsumed single-use decrypt inputs because no irreversible effect entered in-flight custody or settled.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY`: Condition: `self` equals `ConsumptionStageDisposition::SettledPostEffectFailure` or `ConsumptionStageDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` forbids carrying single-use decrypt inputs after an inner irreversible effect settled or while unsettled in flight.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`ConsumptionRecoveryAction::guidance_message`):
//! - `BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE`: Condition: `self` is any closed `ConsumptionRecoveryAction` variant.
//!   Decision: exhaustive `match` projects each variant onto its concrete-independent, secret-free, actionable safe recovery guidance string that never recommends bypassing quorum, freshness, verification, or custody controls (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the variant's non-empty static `&'static str` recovery guidance.
//!
//! Branches (`QuorumRejectionReason::into_quorum_outcome` and `QuorumRejectionReason::try_from_quorum_outcome`):
//! - `BRANCH-QUORUM-REJECTION-WIDEN`: Condition: `self` is any closed `QuorumRejectionReason` variant.
//!   Decision: exhaustive `match` widens each rejection reason onto its corresponding non-agreed `QuorumAgreementOutcome` variant from [`crate::declaration`].
//!   Dependency: none.
//!   Outcome: returns the matching `QuorumAgreementOutcome` (`is_admitted_view() == false`).
//! - `BRANCH-QUORUM-REJECTION-NARROW-REJECTED`: Condition: `outcome` is `DivergentStateAtCommonReference`, `InsufficientFreshReachableNodes`, `StaleViewExceedsTauSoft`, or `InvalidChainPqProof`.
//!   Decision: exhaustive `match` narrows the fail-closed quorum outcome onto its matching `QuorumRejectionReason` (`XA-06`).
//!   Dependency: none.
//!   Outcome: returns `Ok(QuorumRejectionReason)`.
//! - `BRANCH-QUORUM-REJECTION-REFUSE-AGREED`: Condition: `outcome` equals `QuorumAgreementOutcome::QuorumAgreed`.
//!   Decision: exhaustive `match` refuses to construct a rejection reason from an admitted 2-of-3 quorum view so illegal refusal states remain unrepresentable (`XA-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(ConsumptionStageErrorValidationError::AdmittedQuorumOutcomeNotARejection)`.
//!
//! Branches (`DeviceRejectionReason::into_device_status`, `DeviceRejectionReason::try_from_device_status`, and `DeviceRejectionReason::requires_local_envelope_purge`):
//! - `BRANCH-DEVICE-REJECTION-WIDEN`: Condition: `self` is any closed `DeviceRejectionReason` variant.
//!   Decision: exhaustive `match` widens each rejection reason onto its corresponding non-admitted `DeviceAuthorizationStatus` variant from [`crate::declaration`].
//!   Dependency: none.
//!   Outcome: returns the matching `DeviceAuthorizationStatus` (`permits_attempt() == false`).
//! - `BRANCH-DEVICE-REJECTION-NARROW-REJECTED`: Condition: `status` is `AssertionExceedsTauWallet`, `AssertionMissing`, or `RevokedPurgeRequired`.
//!   Decision: exhaustive `match` narrows the rejected device status onto its matching `DeviceRejectionReason` (`EC-04`).
//!   Dependency: none.
//!   Outcome: returns `Ok(DeviceRejectionReason)`.
//! - `BRANCH-DEVICE-REJECTION-REFUSE-ADMITTED`: Condition: `status` equals `DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow`.
//!   Decision: exhaustive `match` refuses to construct a rejection reason from an admitted device status (`EC-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(ConsumptionStageErrorValidationError::AdmittedDeviceStatusNotARejection)`.
//! - `BRANCH-DEVICE-REJECTION-PURGE-REQUIRED`: Condition: `self` equals `DeviceRejectionReason::RevokedPurgeRequired`.
//!   Decision: exhaustive `match` flags mandatory local purge of envelopes and envelope secrets for a revoked device key (`EC-04`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DEVICE-REJECTION-PURGE-NOT-REQUIRED`: Condition: `self` equals `DeviceRejectionReason::AssertionExceedsTauWallet` or `DeviceRejectionReason::AssertionMissing`.
//!   Decision: exhaustive `match` denies the attempt without flagging local envelope purge for an unrevoked device (`EC-04`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`IntervalStopReason::into_zeroization_action` and `IntervalStopReason::try_from_zeroization_action`):
//! - `BRANCH-INTERVAL-STOP-WIDEN`: Condition: `self` is any closed `IntervalStopReason` variant.
//!   Decision: exhaustive `match` widens each stop reason onto its corresponding non-continue `IntervalZeroizationAction` variant from [`crate::declaration`].
//!   Dependency: none.
//!   Outcome: returns the matching `IntervalZeroizationAction`.
//! - `BRANCH-INTERVAL-STOP-NARROW-STOPPED`: Condition: `action` is `StopNewAttemptsRetainDecryptState`, `DestroyDecryptMaterialRetainPersistentCustody`, or `PurgeEnvelopesAndDecryptMaterialForRevokedDevice`.
//!   Decision: exhaustive `match` narrows the stop, destroy, or purge action onto its matching `IntervalStopReason` (`EC-04`, `EC-08`).
//!   Dependency: none.
//!   Outcome: returns `Ok(IntervalStopReason)`.
//! - `BRANCH-INTERVAL-STOP-REFUSE-CONTINUE`: Condition: `action` equals `IntervalZeroizationAction::ContinueAttempts`.
//!   Decision: exhaustive `match` refuses to construct an interval-stop refusal reason from a continuing attempt action (`EC-08`).
//!   Dependency: none.
//!   Outcome: returns `Err(ConsumptionStageErrorValidationError::ContinueActionNotAnIntervalStop)`.
//!
//! Branches (`PendingSettlementCeilingReport::try_new` and `PendingSettlementCeilingReport::from_backoff_bounds`):
//! - `BRANCH-CEILING-REPORT-ATTEMPTS-OUT-OF-BOUNDS`: Condition: `params.attempts_made < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS`, `params.max_attempts < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS`, `params.max_attempts > MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS`, or `params.attempts_made > params.max_attempts`.
//!   Decision: rejects zero, inverted, or out-of-range retry attempt counts outside the declared [`crate::declaration`] bounds (`EC-05`, `XA-10`).
//!   Dependency: none.
//!   Outcome: returns `Err(ConsumptionStageErrorValidationError::RetryAttemptsOutOfBounds { attempts_made, max_attempts, min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, ceiling_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS })`.
//! - `BRANCH-CEILING-REPORT-DELAY-OR-DEADLINE-OUT-OF-BOUNDS`: Condition: attempt counts are valid and `params.max_delay_millis < MIN_BACKOFF_DELAY_MILLIS`, `params.max_delay_millis > MAX_BACKOFF_CEILING_DELAY_MILLIS`, `params.total_deadline_millis < params.max_delay_millis`, or `params.total_deadline_millis > MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS`.
//!   Decision: rejects zero, inverted, or unbounded exponential-backoff ceiling or deadline values (`XA-10`).
//!   Dependency: none.
//!   Outcome: returns `Err(ConsumptionStageErrorValidationError::BackoffCeilingOutOfBounds { max_delay_millis, total_deadline_millis })`.
//! - `BRANCH-CEILING-REPORT-VALID`: Condition: attempt counts, delay ceiling, and deadline all lie within the declared [`crate::declaration`] bounds with `attempts_made <= max_attempts` and `max_delay_millis <= total_deadline_millis`.
//!   Decision: admits the validated retry ceiling report for truthful `PENDING_SETTLEMENT` exhaustion reporting (`EC-05`, `XA-10`).
//!   Dependency: none.
//!   Outcome: returns `Ok(PendingSettlementCeilingReport)`.
//! - `BRANCH-CEILING-REPORT-FROM-BACKOFF-BOUNDS-OUT-OF-BOUNDS`: Condition: `params.attempts_made < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS` or `params.attempts_made > params.backoff_bounds.max_attempts()`.
//!   Decision: rejects retry attempt counts outside `[MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, backoff_bounds.max_attempts()]` without re-validating already-validated `PendingSettlementBackoffBounds` ceilings (`XA-10`).
//!   Dependency: `PendingSettlementBackoffBounds::max_attempts`.
//!   Outcome: returns `Err(ConsumptionStageErrorValidationError::RetryAttemptsOutOfBounds { attempts_made, max_attempts: params.backoff_bounds.max_attempts(), min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, ceiling_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS })`.
//! - `BRANCH-CEILING-REPORT-FROM-BACKOFF-BOUNDS-VALID`: Condition: `params.attempts_made` lies within `[MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, params.backoff_bounds.max_attempts()]`.
//!   Decision: projects `max_attempts`, `max_delay_millis`, and `total_deadline_millis` directly from `params.backoff_bounds` into `PendingSettlementCeilingReport` (`EC-05`, `XA-10`).
//!   Dependency: `PendingSettlementBackoffBounds::max_attempts`, `PendingSettlementBackoffBounds::max_delay_millis`, and `PendingSettlementBackoffBounds::total_deadline_millis`.
//!   Outcome: returns `Ok(PendingSettlementCeilingReport)`.
//!
//! Branches (`ConsumptionStageRefusalDetail::kind` and `ConsumptionStageRefusalDetail::admits_disposition`):
//! - `BRANCH-REFUSAL-DETAIL-KIND`: Condition: `self` is any closed `ConsumptionStageRefusalDetail` variant.
//!   Decision: exhaustive `match` projects each variant onto its matching `ConsumptionStageRefusalDetailKind` identifier.
//!   Dependency: none.
//!   Outcome: returns the matching `ConsumptionStageRefusalDetailKind`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-PRE-EFFECT-ONLY`: Condition: `self` is `ReceiptFormRefusal`, `UnselectedIdentifier`, `KeyPayloadMismatch`, `CrossSlotRelationViolation`, `QuorumViewRejection`, `DeviceAuthorizationRejection`, `AttemptDenied`, `PendingSettlementRetryExhausted`, `IntervalTransferObserved`, `PreDecapsulationCheckFailure`, or `PlaintextIntegrityMismatch`.
//!   Decision: exhaustive `match` admits `ValueRefusal` and `PreEffectFailure` and refuses `SettledPostEffectFailure` and `AmbiguousInFlightFailure` because these family refusals occur without an own or settled irreversible effect (`EC-03` to `EC-08`, `XA-06`, `XA-10`).
//!   Dependency: `ConsumptionStageDisposition::permits_single_use_recovery`.
//!   Outcome: returns `true` for `ValueRefusal` and `PreEffectFailure`, and `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-SETTLED-OR-VALUE-REFUSAL`: Condition: `self` is `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`.
//!   Decision: exhaustive `match` admits `ValueRefusal` and `SettledPostEffectFailure` and refuses `PreEffectFailure` and `AmbiguousInFlightFailure`.
//!   Dependency: none.
//!   Outcome: returns `true` for `ValueRefusal` and `SettledPostEffectFailure`, and `false` for `PreEffectFailure` and `AmbiguousInFlightFailure`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-LIVE-LEASE-CONFLICT`: Condition: `self` is `LiveLeaseConflict`.
//!   Decision: exhaustive `match` admits `ValueRefusal`, `PreEffectFailure`, and `AmbiguousInFlightFailure` and refuses `SettledPostEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `true` for `ValueRefusal`, `PreEffectFailure`, and `AmbiguousInFlightFailure`, and `false` for `SettledPostEffectFailure`.
//!
//! Branches (`ConsumptionStageError::try_from_refusal`):
//! - `BRANCH-ERROR-FROM-REFUSAL-INCOMPATIBLE-DISPOSITION`: Condition: `!params.detail.admits_disposition(params.disposition)`.
//!   Decision: refuses incompatible `(disposition, detail)` pairing before constructing `ConsumptionStageError` and preserves `params.unconsumed_single_use_inputs` by move (`CR-07`).
//!   Dependency: `ConsumptionStageRefusalDetail::admits_disposition` and `ConsumptionStageRefusalDetail::kind`.
//!   Outcome: returns `Err(ConsumptionStageErrorBuildError)` holding `IncompatibleDispositionForRefusalDetail { disposition: params.disposition, detail_kind: params.detail.kind() }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: None`.
//! - `BRANCH-ERROR-FROM-REFUSAL-SINGLE-USE-FORBIDDEN`: Condition: `params.detail.admits_disposition(params.disposition)` holds, `!params.unconsumed_single_use_inputs.is_empty()`, and either `matches!(params.detail, ConsumptionStageRefusalDetail::ReplayedFailure { .. } | ConsumptionStageRefusalDetail::AlreadyClaimedSingleUseOutput)` or `!params.disposition.permits_single_use_recovery()`.
//!   Decision: enforces that `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` never carry single-use decrypt inputs, returning the moved inputs unchanged inside the construction error (`CR-07`).
//!   Dependency: `ConsumptionStageDisposition::permits_single_use_recovery` and `ConsumptionStageRefusalDetail::kind`.
//!   Outcome: returns `Err(ConsumptionStageErrorBuildError)` holding `SingleUseInputsForbiddenForDispositionOrDetail { disposition: params.disposition, detail_kind: Some(params.detail.kind()) }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: None`.
//! - `BRANCH-ERROR-FROM-REFUSAL-SINGLE-USE-COUNT-EXCEEDS-MAX`: Condition: disposition and single-use recovery checks pass and `params.unconsumed_single_use_inputs.len() > max_count` where `max_count` is derived via `usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT)` (`1_024`).
//!   Decision: refuses oversized single-use input batches exceeding `MAX_DECRYPT_PIECE_RANGE_COUNT` from [`crate::declaration`] while returning `params.unconsumed_single_use_inputs` by move (`CR-07`).
//!   Dependency: `usize::try_from`.
//!   Outcome: returns `Err(ConsumptionStageErrorBuildError)` holding `SingleUseInputCountExceedsMaximum { actual_count, max_count }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: None`.
//! - `BRANCH-ERROR-FROM-REFUSAL-VALID`: Condition: `params.detail.admits_disposition(params.disposition)` holds, single-use inputs are empty whenever forbidden, and `params.unconsumed_single_use_inputs.len() <= max_count`.
//!   Decision: constructs uniquely owned, thread-safe, move-only `ConsumptionStageError` carrying `params.detail`, `params.failed_capability`, `params.recovery_action`, and moved `params.unconsumed_single_use_inputs` (`EC-03` to `EC-08`, `CR-07`, `XA-04`, `XA-06`, `XA-10`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ConsumptionStageError)`.
//!
//! Branches (`ConsumptionStageError::try_from_member_source`):
//! - `BRANCH-ERROR-FROM-MEMBER-SOURCE-SINGLE-USE-FORBIDDEN`: Condition: `!params.unconsumed_single_use_inputs.is_empty()` and `!params.disposition.permits_single_use_recovery()`.
//!   Decision: refuses carrying single-use decrypt inputs on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, returning both `params.unconsumed_single_use_inputs` and `Some(params.source)` by move (`CR-07`).
//!   Dependency: `ConsumptionStageDisposition::permits_single_use_recovery`.
//!   Outcome: returns `Err(ConsumptionStageErrorBuildError)` holding `SingleUseInputsForbiddenForDispositionOrDetail { disposition: params.disposition, detail_kind: None }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: Some(params.source)`.
//! - `BRANCH-ERROR-FROM-MEMBER-SOURCE-SINGLE-USE-COUNT-EXCEEDS-MAX`: Condition: single-use recovery gating passes and `params.unconsumed_single_use_inputs.len() > max_count` where `max_count` is derived via `usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT)` (`1_024`).
//!   Decision: refuses oversized single-use input batches while returning both `params.unconsumed_single_use_inputs` and `Some(params.source)` by move (`CR-07`).
//!   Dependency: `usize::try_from`.
//!   Outcome: returns `Err(ConsumptionStageErrorBuildError)` holding `SingleUseInputCountExceedsMaximum { actual_count, max_count }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: Some(params.source)`.
//! - `BRANCH-ERROR-FROM-MEMBER-SOURCE-VALID`: Condition: single-use inputs are empty whenever `!params.disposition.permits_single_use_recovery()` and `params.unconsumed_single_use_inputs.len() <= max_count`.
//!   Decision: wraps `params.source` unchanged as a uniquely owned opaque `Box<dyn std::error::Error + Send + Sync + 'static>` alongside `params.disposition`, `params.operation`, `params.failed_capability`, `params.recovery_action`, and moved `params.unconsumed_single_use_inputs` (`XA-04`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ConsumptionStageError)`.
//!
//! Branches (`ConsumptionStageError` cause inspection, `downcast_member_source`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-REFUSAL-CAUSE`: Condition: `ConsumptionStageError` carries a family-level `ConsumptionStageRefusalDetail`.
//!   Decision: exposes the refusal detail by reference and reports absence of any opaque member source across `refusal_detail`, `has_member_source`, `member_source`, `downcast_member_source::<E>`, and `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: `refusal_detail()` returns `Some(&ConsumptionStageRefusalDetail)`, `has_member_source()` returns `false`, and `member_source()`, `downcast_member_source::<E>()`, and `Error::source()` each return `None`.
//! - `BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MATCH`: Condition: `ConsumptionStageError` carries an opaque member source whose concrete type equals `E`.
//!   Decision: exposes the opaque source by reference and recovers `&E` via `std::error::Error::downcast_ref::<E>` without altering or cloning the source.
//!   Dependency: `std::error::Error::downcast_ref`.
//!   Outcome: `refusal_detail()` returns `None`, `has_member_source()` returns `true`, `member_source()` and `Error::source()` return `Some(source.as_ref())`, and `downcast_member_source::<E>()` returns `Some(&E)`.
//! - `BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MISMATCH`: Condition: `ConsumptionStageError` carries an opaque member source whose concrete type differs from `E`.
//!   Decision: `downcast_ref::<E>` fails to match while preserving opaque source exposure through `member_source()` and `Error::source()`.
//!   Dependency: `std::error::Error::downcast_ref`.
//!   Outcome: `downcast_member_source::<E>()` returns `None` while `has_member_source()` returns `true` and `member_source()` and `Error::source()` return `Some(source.as_ref())`.
//!
//! Branches (`ConsumptionStageError` single-use inspection and move recovery: `unconsumed_single_use_input_forms`, `unconsumed_single_use_input_count`, and `into_unconsumed_single_use_inputs`):
//! - `BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY`: Condition: `ConsumptionStageError` was constructed on `ValueRefusal` or `PreEffectFailure` with one or more `ConsumptionDecryptSingleUseInputs`.
//!   Decision: borrows each carried input's `SingleUseFormDescriptor` without copying or exposing secret bytes and moves the exact ordered `Vec<ConsumptionDecryptSingleUseInputs>` out on `into_unconsumed_single_use_inputs(self)` (`CR-07`, `EC-08`).
//!   Dependency: `ConsumptionDecryptSingleUseInputs::form_descriptor`.
//!   Outcome: `unconsumed_single_use_input_forms()` returns the ordered `Vec<SingleUseFormDescriptor>`, `unconsumed_single_use_input_count()` returns the input count, and `into_unconsumed_single_use_inputs(self)` returns the exact unconsumed `Vec<ConsumptionDecryptSingleUseInputs>` by move.
//! - `BRANCH-SINGLE-USE-RECOVERY-EMPTY`: Condition: `ConsumptionStageError` carries zero unconsumed single-use decrypt inputs (including `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`).
//!   Decision: reports zero carried single-use inputs and yields an empty vector on extraction.
//!   Dependency: none.
//!   Outcome: `unconsumed_single_use_input_forms()` returns `Vec::new()`, `unconsumed_single_use_input_count()` returns `0`, and `into_unconsumed_single_use_inputs(self)` returns `Vec::new()`.
//!
//! Branches (`ConsumptionStageError` outer equality, secret-free `Debug`/`Display`, and `ConsumptionStageErrorBuildError` recovery and outer equality):
//! - `BRANCH-ERROR-OUTER-EQUALITY-REFUSAL`: Condition: two `ConsumptionStageError` values are compared via `PartialEq::eq` where at least one carries a `ConsumptionStageRefusalDetail`.
//!   Decision: compares `disposition`, `operation`, `failed_capability`, `recovery_action`, `ConsumptionStageRefusalDetail` equality, and pairwise ordered `SingleUseFormDescriptor` equality across carried single-use inputs (always `false` when one holds `Refusal` and the other holds `MemberSource`).
//!   Dependency: `PartialEq::eq` and `ConsumptionDecryptSingleUseInputs::form_descriptor`.
//!   Outcome: returns `true` iff every compared outer field, refusal detail, and ordered single-use form descriptor matches.
//! - `BRANCH-ERROR-OUTER-EQUALITY-MEMBER-SOURCE`: Condition: two `ConsumptionStageError` values carrying opaque member sources are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `operation`, `failed_capability`, `recovery_action`, and pairwise ordered `SingleUseFormDescriptor` equality across carried single-use inputs while ignoring opaque member-source identity.
//!   Dependency: `PartialEq::eq` and `ConsumptionDecryptSingleUseInputs::form_descriptor`.
//!   Outcome: returns `true` iff every outer field and ordered single-use form descriptor matches.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `ConsumptionStageError`, `ConsumptionStageRefusalDetail`, `ConsumptionStageRefusalErrorParams`, `ConsumptionStageMemberErrorParams`, `ConsumptionStageErrorValidationError`, or `ConsumptionStageErrorBuildError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders concrete-independent `disposition.name()`, `operation.name()`, `failed_capability.name()`, `recovery_action.name()`, `recovery_action.guidance_message()`, cause metadata, and form-descriptor-only summaries for any carried single-use inputs, never reading or formatting raw secret bytes and never suggesting insecure bypasses (`XA-04`, `CR-07`, `EC-08`).
//!   Dependency: `ConsumptionStageDisposition::name`, `ConsumptionOperationKind::name`, `ConsumptionFailedCapability::name`, `ConsumptionRecoveryAction::name`, `ConsumptionRecoveryAction::guidance_message`, `ConsumptionDecryptSingleUseInputs::form_descriptor`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free concrete-independent diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-BUILD-ERROR-RECOVERY`: Condition: `ConsumptionStageErrorBuildError` is inspected via `reason`, `unconsumed_single_use_input_forms`, `has_returned_source`, `downcast_returned_source::<E>`, `std::error::Error::source`, or consumed via `into_unconsumed_single_use_inputs` or `into_parts`.
//!   Decision: exposes `reason` by reference and via `Error::source()`, downcasts any returned opaque source by reference without altering it, and returns moved `unconsumed_single_use_inputs` (and optional `returned_source`) intact (`CR-07`).
//!   Dependency: `ConsumptionDecryptSingleUseInputs::form_descriptor` and `std::error::Error::downcast_ref`.
//!   Outcome: preserves validation reason, opaque source recovery, and unconsumed single-use inputs by move across every construction refusal.
//! - `BRANCH-BUILD-ERROR-OUTER-EQUALITY`: Condition: two `ConsumptionStageErrorBuildError` values are compared via `PartialEq::eq`.
//!   Decision: compares `reason`, `has_returned_source()`, and pairwise ordered `SingleUseFormDescriptor` equality across carried `unconsumed_single_use_inputs` while ignoring opaque `returned_source` identity.
//!   Dependency: `PartialEq::eq` and `ConsumptionDecryptSingleUseInputs::form_descriptor`.
//!   Outcome: returns `true` iff `reason`, `has_returned_source()`, and ordered single-use form descriptors match.

mod ceiling_and_refusal;
mod error_fmt;
mod family_error;
mod identifiers;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_build_error_recovery;
#[cfg(test)]
mod test_ceiling_and_refusal;
#[cfg(test)]
mod test_error_construction;
#[cfg(test)]
mod test_error_equality_and_fmt;
#[cfg(test)]
mod test_error_fmt;
#[cfg(test)]
mod test_error_inspection_and_recovery;
#[cfg(test)]
mod test_member_error_construction;

pub use self::interface::{
    ConsumptionFailedCapability, ConsumptionFailedCapabilityAdmissionReturn,
    ConsumptionRecoveryAction, ConsumptionRecoveryActionAdmissionReturn,
    ConsumptionStageDisposition, ConsumptionStageDispositionAdmissionReturn, ConsumptionStageError,
    ConsumptionStageErrorBuildError, ConsumptionStageErrorBuildErrorParts,
    ConsumptionStageErrorBuildReturn, ConsumptionStageErrorDomain,
    ConsumptionStageErrorDomainAdmissionReturn, ConsumptionStageErrorValidationError,
    ConsumptionStageMemberErrorParams, ConsumptionStageRefusalDetail,
    ConsumptionStageRefusalDetailKind, ConsumptionStageRefusalDetailKindAdmissionReturn,
    ConsumptionStageRefusalErrorParams, DeviceRejectionReason,
    DeviceRejectionReasonAdmissionReturn, DeviceRejectionReasonReturn, IntervalStopReason,
    IntervalStopReasonAdmissionReturn, IntervalStopReasonReturn,
    PendingSettlementCeilingFromBoundsParams, PendingSettlementCeilingReport,
    PendingSettlementCeilingReportParams, PendingSettlementCeilingReportReturn,
    QuorumRejectionReason, QuorumRejectionReasonAdmissionReturn, QuorumRejectionReasonReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ConsumptionStageErrorBuildErrorOverrides, ConsumptionStageErrorBuildErrorPartsOverrides,
    ConsumptionStageMemberErrorParamsOverrides, ConsumptionStageRefusalErrorParamsOverrides,
    PendingSettlementCeilingFromBoundsParamsOverrides,
    PendingSettlementCeilingReportParamsOverrides, build_consumption_stage_error_build_error,
    build_consumption_stage_error_build_error_parts, build_consumption_stage_member_error,
    build_consumption_stage_member_error_params, build_consumption_stage_refusal_error,
    build_consumption_stage_refusal_error_params,
    build_pending_settlement_ceiling_from_bounds_params, build_pending_settlement_ceiling_report,
    build_pending_settlement_ceiling_report_params,
};
