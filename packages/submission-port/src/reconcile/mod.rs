//! Lapsed-lease intent-submission chain-state reconciliation entrypoint (`XA-03`, `LC-13`, `LC07`, `X33`) over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//!
//! This irreversible-reconciliation folder of `submission-port` holds zero concrete, adapter, or vendor runtime dependencies and zero direct operating-system clock, entropy, or network reads, owning the single family reconciliation entrypoint (`reconcile_submission_lapsed_lease`) invoked by retrying callers and `plan-orchestrator/completer` after an in-flight submission lease lapses.
//! It coordinates strictly through `call_idempotency_store` from [`idempotency_store_port::call`] (`ResumeStageByKey` and `SettleStageOutcome`), `admit_submission_composition` from [`crate::acceptance`], and `ISubmissionPort::invoke` from [`crate::port`] (`QueryReceipt` plus optional explicit-`IntentNonce` deduplicated re-execution), inspecting `SubmissionMemberDeclaration`'s `funding_mode` and declared capability sets rather than branching on `SubmissionIdentifier` variants so adding a further submission adapter requires zero changes to reconciliation logic.
//! Every reconciliation pass enforces `X33` signature-byte-independent `SubmissionDeduplicationKey` identity, `XA-11` `0-RTT`-rejecting TLS 1.3 transport profiles, `LC07` / `RO-01` / `RO-02` sponsorship and quota admission, monotonic `FencingToken` write fencing, strictly data-only `SettlementOutcomeEnvelope` persistence with zero stored errors or error codes, and single-use `SignedIntentProduct` custody integrity (releasing an unconsumed `SignedIntentProduct` by move solely when `SettleStageOutcome` commits `ObservedSettlementFactKind::NoEffectObserved` and erases durable store custody, never returning a duplicate copy while durable custody remains persisted).
//!
//! Requirements:
//! - `XA-03`
//! - `LC-13`
//! - `LC07`
//! - `X33`
//!
//! Architectural surface and owned types (with zero production `Default` implementations, zero `Arc` or `Rc` in errors, zero concrete-specific variants, zero raw secret or intent-payload bytes in diagnostics, and zero shared prefix or suffix across any closed enum's variants):
//! - Closed reconciliation identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str` (used by `Display::fmt` and structured `tracing` events without relying on `Debug` text), and boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`) returning its named `*AdmissionReturn` alias (`Result<<Identifier>, SubmissionReconcileError>`):
//!   - `SubmissionReconcileDomain` (`SubmissionReconcileDomainAdmissionReturn`; `Domain`, `AbsencePolicy`, `OutcomeKind`; spellings `"domain"`, `"absence_policy"`, `"outcome_kind"`) typing unknown-spelling refusals without carrying closed-set names as text.
//!   - `SubmissionReconcileAbsencePolicy` (`SubmissionReconcileAbsencePolicyAdmissionReturn`; `RerunUnderDeduplicationKey`, `SettleNoEffectObserved`; spellings `"rerun_under_deduplication_key"`, `"settle_no_effect_observed"`):
//!     Controls behavior when `QueryReceipt` returns `SubmissionOutput::Absent` for the reclaimed `SubmissionDeduplicationKey`: `RerunUnderDeduplicationKey` re-executes the original irreversible operation under the identical `X33` explicit-`IntentNonce` deduplication key and active `FencingToken`, whereas `SettleNoEffectObserved` settles `ObservedSettlementFactKind::NoEffectObserved` directly so the store erases durable custody and returns any unconsumed `SignedIntentProduct` once by move.
//!   - `SubmissionReconcileOutcomeKind` (`SubmissionReconcileOutcomeKindAdmissionReturn`; `AlreadySettledReceipt`, `AlreadySettledObservedRefusal`, `SettledFromQueryReceipt`, `SettledAfterRerun`, `SettledObservedRefusal`, `StillPendingOnChain`; spellings `"already_settled_receipt"`, `"already_settled_observed_refusal"`, `"settled_from_query_receipt"`, `"settled_after_rerun"`, `"settled_observed_refusal"`, `"still_pending_on_chain"`), exposing `const fn is_terminal_settlement(self) -> bool` returning `false` solely for `StillPendingOnChain`.
//! - Named collaborator, map, direct two-arm return, `Send` future, and function-pointer aliases (eliminating inline `Arc<dyn ...>`, `BTreeMap<...>`, `Pin<Box<dyn Future<...>>>`, and composed `Result<...>` signatures):
//!   - `SharedSubmissionPort` (`std::sync::Arc<dyn ISubmissionPort>` over `ISubmissionPort` from [`crate::port`]) and `SubmissionReconcileMemberMap` (`std::collections::BTreeMap<SubmissionIdentifier, SubmissionReconcileRegisteredMember>` over `SubmissionIdentifier` from [`crate::declaration`], using ordered `BTreeMap` for deterministic iteration order).
//!   - `SubmissionReconcileReturn` (`Result<SubmissionReconcileOutcome, SubmissionReconcileError>`), `SubmissionReconcileFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = SubmissionReconcileReturn> + Send + 'a>>`), and `ReconcileSubmissionLapsedLeaseFn` (`for<'a> fn(&'a SubmissionReconcileDeps, SubmissionReconcileParams, SubmissionReconcilePayload) -> SubmissionReconcileFuture<'a>`).
//! - Four-slot reconciliation input types (`deps`, `params`, `payload`):
//!   - `SubmissionReconcileRegisteredMember` (`Clone`, `Send + Sync + 'static`, custom `std::fmt::Debug` rendering `declaration` alone without requiring `Debug` on `dyn ISubmissionPort` or exposing private adapter state; `pub declaration: SubmissionMemberDeclaration`, `pub port: SharedSubmissionPort`).
//!   - `SubmissionReconcileDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `pub submission_members: SubmissionReconcileMemberMap`, `pub idempotency_store_deps: IdempotencyStoreCallDeps` from [`idempotency_store_port::call`]), holding solely the constructed `ISubmissionPort` member map and the `idempotency-store-port/call` collaborator map invoked by `reconcile_submission_lapsed_lease` with zero unused handles.
//!   - `SubmissionReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!     - `pub identifier: SubmissionIdentifier` (from [`crate::declaration`], selecting the bound submission member without branching on `SubmissionIdentifier` variants).
//!     - `pub submission_plan_params: SubmissionPlanParameters` (from [`crate::declaration`], fixing the original irreversible submission operation — `SubmitIntent`, `CompensateProvisional`, or `FinalizeProvisional` — and deriving the matching `Resumable` `QueryReceipt` plan parameters deterministically so query and submission parameters never drift).
//!     - `pub store_call_params: IdempotencyStoreCallParams` (from [`idempotency_store_port::call`], carrying `IdempotencyStoreIdentifier` and holder-scoped `IdempotencyStorePlanParams` from [`idempotency_store_port::declaration`]).
//!     - `pub outcome_record_version: SettlementOutcomeRecordVersion` (from [`boundary_wrappers::idempotency_primitives`], checked against `member.declaration.emitted_outcome_record_versions()`).
//!     - `pub absence_policy: SubmissionReconcileAbsencePolicy`.
//!   - `SubmissionReconcilePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!     - `pub execution_context: IdempotencyCallExecutionContext` (from [`idempotency_store_port::call`], supplying `run_key` for span attribution and caller's `clock-port`-issued `call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` for deterministic `duration_millis` without reading OS clocks directly).
//!     - `pub stage_key: ExecutionStageIdempotencyKey` (narrowed non-`SagaRun` key from [`boundary_wrappers::idempotency_primitives`], making `SagaRun` keys unrepresentable by construction).
//!     - `pub deduplication_key: SubmissionDeduplicationKey` (signature-byte-independent `X33` explicit-`IntentNonce` identity from [`crate::declaration`]).
//!     - `pub expected_input_fingerprint: Option<InputFingerprint>` (optional secret-safe `64`-byte `KMAC256` fingerprint from [`boundary_wrappers::idempotency_primitives`] over `KeyedDigest` from [`boundary_wrappers::secret_wrapper`], verified during `ResumeStageByKey` for `KeyPayloadMismatch` protection).
//!     - `pub tls_profile: TlsProfileDescriptor` (`XA-11` `0-RTT`-rejecting TLS 1.3 transport profile from [`protocol_products::key_commitment`]).
//!     - `pub sponsorship_envelope: Option<SponsorshipEnvelope>` (`RO-01`, `LC07` multi-use sponsorship envelope from [`crate::declaration`]; required `None` on `SubmissionFundingMode::SelfFunded`, on non-`SubmitIntent` operations, or whenever `submission_plan_params.sponsorship_envelope_form().is_none()`, validated when present, and required `Some` on `SubmitIntent` with `RerunUnderDeduplicationKey` whenever `submission_plan_params.sponsorship_envelope_form().is_some()`).
//!     - `pub quota_allowance: Option<QuotaAllowance>` (`LC07` multi-use account-level quota allowance from [`crate::declaration`]; required `None` on `SubmissionFundingMode::SelfFunded`, on non-`SubmitIntent` operations, or whenever `submission_plan_params.quota_allowance_form().is_none()`, validated when present, and required `Some` on `SubmitIntent` with `RerunUnderDeduplicationKey` whenever `submission_plan_params.quota_allowance_form().is_some()`).
//! - Structured reconciliation outcome types (each carrying `pub` fields, zero production `Default`, zero `Arc` or `Rc`, and zero stored errors or error codes):
//!   - `SubmissionReconcileAlreadySettledReceipt` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): `pub stage_key: ExecutionStageIdempotencyKey`, `pub outcome_record: SubmissionOutcomeRecord`, `pub receipt: SubmissionReceipt`, `pub retention_expires_at_unix_millis: u64`, and `pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>` (from [`idempotency_store_port::port`]).
//!   - `SubmissionReconcileAlreadySettledRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): `pub stage_key: ExecutionStageIdempotencyKey`, `pub outcome_record: SubmissionOutcomeRecord`, `pub fencing_token: FencingToken`, `pub settled_at_unix_millis: u64`, and `pub observation: ObservedServiceSettlement` (from [`boundary_wrappers::idempotency_primitives`]).
//!   - `SubmissionReconcileSettledReceipt` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): `pub stage_key: ExecutionStageIdempotencyKey`, `pub active_fencing_token: FencingToken`, `pub previous_lapsed_token: FencingToken`, `pub outcome_record: SubmissionOutcomeRecord`, `pub receipt: SubmissionReceipt`, `pub settled_at_unix_millis: u64`, and `pub retention_expires_at_unix_millis: u64`.
//!   - `SubmissionReconcileSettledRefusal` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` rendering `released_unconsumed_signed_intent` as `Option<SignedIntentFormDescriptor>` alone without exposing payload or signature bytes, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     `pub stage_key: ExecutionStageIdempotencyKey`, `pub active_fencing_token: FencingToken`, `pub previous_lapsed_token: FencingToken`, `pub outcome_record: SubmissionOutcomeRecord`, `pub observation: ObservedServiceSettlement`, `pub settled_at_unix_millis: u64`, `pub retention_expires_at_unix_millis: u64`, and `pub released_unconsumed_signed_intent: Option<SignedIntentProduct>` (populated solely when `SettleStageOutcome` settles `ObservedSettlementFactKind::NoEffectObserved` on `SubmitIntent` and erases durable custody, returning the single-use `SignedIntentProduct` from [`protocol_products::intent_and_voucher_forms`] over [`boundary_wrappers::single_use_wrapper`] once by move).
//!   - `SubmissionReconcilePending` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): `pub stage_key: ExecutionStageIdempotencyKey`, `pub active_fencing_token: FencingToken`, `pub previous_lapsed_token: FencingToken`, `pub lease_expires_at_unix_millis: u64`, and `pub pending_status: SubmissionPendingStatus` (from [`crate::port`]).
//!   - Closed six-arm reconciliation outcome `SubmissionReconcileOutcome` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`; every arm boxed to prevent stack inflation):
//!     `AlreadySettledReceipt(Box<SubmissionReconcileAlreadySettledReceipt>)`, `AlreadySettledObservedRefusal(Box<SubmissionReconcileAlreadySettledRefusal>)`, `SettledFromQueryReceipt(Box<SubmissionReconcileSettledReceipt>)`, `SettledAfterRerun(Box<SubmissionReconcileSettledReceipt>)`, `SettledObservedRefusal(Box<SubmissionReconcileSettledRefusal>)`, and `StillPendingOnChain(Box<SubmissionReconcilePending>)`, exposing `const fn outcome_kind(&self) -> SubmissionReconcileOutcomeKind` and consuming `fn into_released_signed_intent(self) -> Option<SignedIntentProduct>`.
//! - Uniquely owned secret-free reconciliation error `SubmissionReconcileError` (`!Clone`, `!Copy`, `PartialEq`, `Eq`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, carrying callee errors unchanged with `std::error::Error::source` delegating solely to the seven callee-error variants):
//!   - Callee-error variants named by distinguishing callee noun:
//!     `Submission(Box<SubmissionError>)` (from [`crate::error`], preserving opaque member-error downcasting and outer equality; on failed re-run, any reconstructed `SignedIntentProduct` is stripped via `SubmissionError::into_recovery_split().error_without_input` because durable custody stays intact in `idempotency-store-port`, preventing duplicate single-use copies under `X33`), `IdempotencyStore(Box<IdempotencyStoreError>)` (from [`idempotency_store_port::error`]), `Declaration(Box<SubmissionDeclarationError>)` (from [`crate::declaration`]), `Composition(SubmissionCompositionRefusal)` (from [`crate::acceptance`]), `IdempotencyPrimitive(IdempotencyPrimitiveError)` (from [`boundary_wrappers::idempotency_primitives`]), `IdempotencyStoreDeclaration(Box<IdempotencyStoreDeclarationError>)` (from [`idempotency_store_port::declaration`]), and `IntentAndVoucherForms(Box<IntentAndVoucherFormsError>)` (from [`protocol_products::intent_and_voucher_forms`]).
//!   - Reconcile-originated boundary, pre-dispatch, and authority-check variants: `UnknownIdentifierName { domain: SubmissionReconcileDomain, unrecognized_name: String }`, `NonIrreversibleOperationDisallowed { operation_kind: SubmissionOperationKind }`, `ZeroCallStartTimestamp`, `UnselectedSubmissionMember { identifier: SubmissionIdentifier }`, `MemberDeclarationIdentifierMismatch { expected_identifier: SubmissionIdentifier, actual_identifier: SubmissionIdentifier }`, `OutcomeRecordVersionNotEmitted { record_version: SettlementOutcomeRecordVersion }`, `StoreHolderAuthorityInsufficient { missing_table: Option<IdempotencyRecordTableKind>, missing_operation: Option<IdempotencyStoreOperationKind> }`, and `DeduplicationChainMismatch { plan_chain_id: Box<Caip2ChainId>, dedup_chain_id: Box<Caip2ChainId> }`.
//!   - Sponsorship and quota pre-dispatch variants: `UnexpectedSponsorSlotOnInput { slot: SubmissionSlotIdentifier }`, `MissingRerunSponsorSlot { slot: SubmissionSlotIdentifier }`, `SponsorSlotFormMismatch { slot: SubmissionSlotIdentifier }`, `SponsorSlotDeduplicationMismatch { slot: SubmissionSlotIdentifier }`, and `QuotaActionDisallowed { action_kind: IntentActionKind }`.
//!   - Store-custody conformance variants: `StoreOutputOperationMismatch { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }`, `RecordedDeduplicationMismatch`, `CustodySlotContractInvalid { expected_slot_count: usize, actual_slot_count: usize }`, `CustodySignedIntentFormMismatch { expected_form: SignedIntentFormDescriptor, actual_form: SignedIntentFormDescriptor }`, `CustodyDeduplicationMismatch`, and `UnexpectedReleasedCustody { expected_signed_intent_count: usize, actual_total_slot_count: usize }`.
//!   - Port-response conformance variants: `PortResponseIdentityMismatch { expected_identifier: SubmissionIdentifier, actual_identifier: SubmissionIdentifier }`, `PortResponseDeduplicationMismatch`, `PortReceiptFormDisallowed { expected_form: SubmissionReceiptFormDescriptor, actual_form: SubmissionReceiptFormDescriptor }`, `PortReceiptFundingMismatch { expected_mode: SubmissionFundingMode, actual_mode: SubmissionFundingMode }`, `PortReceiptTierBelowMinimum { minimum_tier: SettlementTierIdentifier, actual_tier: SettlementTierIdentifier }`, `PortTimestampPrecedesKeyIssue { issued_at_unix_millis: u64, observed_at_unix_millis: u64 }`, and `RerunReturnedAbsent`.
//! - Single primary production entrypoint `reconcile_submission_lapsed_lease<'a>(deps: &'a SubmissionReconcileDeps, params: SubmissionReconcileParams, payload: SubmissionReconcilePayload) -> SubmissionReconcileFuture<'a>`:
//!   - Direct workspace `tracing` instrumentation attaches a `"submission_reconcile"` `tracing::info_span!` across `.await` via `tracing::Instrument::instrument` (never holding a span guard across `.await`) carrying `run_key_scope`, `run_key_issued_at_unix_millis`, `stage_key_scope`, `stage_key_issued_at_unix_millis`, `store_namespace`, `member_identifier`, `operation_kind`, `funding_mode`, `absence_policy`, `chain_namespace`, `action_kind`, and `intent_nonce_counter` with zero secret, signature, or calldata bytes.
//!   - Emits a structured outcome `tracing` event on every exit carrying `duration_millis` (computed via `u64::saturating_sub` against `payload.execution_context.call_started_at_unix_millis`, `0_u64` on pre-dispatch refusals or errors lacking an observation timestamp) plus `outcome_kind` (`name()`) on `Ok` or secret-free error diagnostics on `Err`, and emits setting-named `tracing` events (`"submission_plan_params.deadline_millis"`, `"store_plan_params.timing_policy.lease_duration_millis"`, `"store_plan_params.timing_policy.retention_duration_millis"`) when reclaiming a lapsed lease, observing an unsettled pending submission, or persisting settled retention expiry.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `SubmissionReconcileRegisteredMember` (taking handed `port: SharedSubmissionPort` ahead of `overrides`), `SubmissionReconcileDeps`, `SubmissionReconcileParams`, `SubmissionReconcilePayload`, `SubmissionReconcileAlreadySettledReceipt`, `SubmissionReconcileAlreadySettledRefusal`, `SubmissionReconcileSettledReceipt`, `SubmissionReconcileSettledRefusal`, and `SubmissionReconcilePending` (zero enum builders on pure closed-set enums or `SubmissionReconcileOutcome`, whose arm structs each provide their own builders).
//!   - Production-typed function mock `mock_reconcile_submission_lapsed_lease` implementing `ReconcileSubmissionLapsedLeaseFn` with zero extra parameters and zero call-recording state, returning a boxed ready `Send` future yielding a valid `Ok(SubmissionReconcileOutcome::SettledFromQueryReceipt(_))` aligned with `params` and `payload`.
//!   - Unit tests in `test.rs` verify every branch against `IdempotencyStorePortSubstitute` from `idempotency_store_port::port_substitute` (advancing its virtual clock past `lease_duration_millis` without wall-clock sleeps) and a local test-only `ISubmissionPort` stub.
//!
//! Branches (`SubmissionReconcileDomain`, `SubmissionReconcileAbsencePolicy`, and `SubmissionReconcileOutcomeKind` canonical `Ord`, `ALL` ordering, `name`, `Display`, `is_terminal_settlement`, and `try_from_name` / `TryFrom<&str>`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `SubmissionReconcileDomain`, `SubmissionReconcileAbsencePolicy`, and `SubmissionReconcileOutcomeKind` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` order matching declaration order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY`: Condition: any variant of `SubmissionReconcileDomain`, `SubmissionReconcileAbsencePolicy`, or `SubmissionReconcileOutcomeKind` is queried via `name(self)` or formatted via `Display::fmt`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling, and `Display::fmt` delegates to `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the exact `&'static str` spelling or writes it to the formatter.
//! - `BRANCH-OUTCOME-KIND-TERMINALITY`: Condition: `SubmissionReconcileOutcomeKind::is_terminal_settlement` is called on any closed `SubmissionReconcileOutcomeKind` variant.
//!   Decision: exhaustive `match` returns `false` solely for `StillPendingOnChain` and `true` for `AlreadySettledReceipt`, `AlreadySettledObservedRefusal`, `SettledFromQueryReceipt`, `SettledAfterRerun`, and `SettledObservedRefusal`.
//!   Dependency: none.
//!   Outcome: returns `true` for settled reconciliation outcomes and `false` for `StillPendingOnChain`.
//! - `BRANCH-IDENTIFIER-FROM-NAME-VALID`: Condition: `try_from_name` (or `TryFrom<&str>`) receives an exact declared canonical spelling for `SubmissionReconcileDomain`, `SubmissionReconcileAbsencePolicy`, or `SubmissionReconcileOutcomeKind`.
//!   Decision: matches the exact canonical spelling and returns the corresponding closed variant.
//!   Dependency: none.
//!   Outcome: returns `Ok(<Identifier>)`.
//! - `BRANCH-IDENTIFIER-FROM-NAME-UNKNOWN`: Condition: `try_from_name` (or `TryFrom<&str>`) receives an unrecognized, uppercase, whitespace-padded, or empty text value.
//!   Decision: refuses non-canonical boundary text fail-closed under the matching `SubmissionReconcileDomain` variant.
//!   Dependency: none.
//!   Outcome: returns `Err(SubmissionReconcileError::UnknownIdentifierName { domain, unrecognized_name })`.
//!
//! Branches (`SubmissionReconcileOutcome::outcome_kind` and `SubmissionReconcileOutcome::into_released_signed_intent`):
//! - `BRANCH-OUTCOME-KIND-AND-RELEASED-INTENT`: Condition: `outcome_kind(&self)` or `into_released_signed_intent(self)` is called on any closed arm of `SubmissionReconcileOutcome`.
//!   Decision: exhaustive `match` maps each arm to its matching `SubmissionReconcileOutcomeKind` variant; `into_released_signed_intent` moves `released_unconsumed_signed_intent` out of `SettledObservedRefusal` without cloning and returns `None` for all other arms.
//!   Dependency: none.
//!   Outcome: returns the exact `SubmissionReconcileOutcomeKind` or `Option<SignedIntentProduct>`.
//!
//! Branches (`SubmissionReconcileRegisteredMember`, `SubmissionReconcileSettledRefusal`, `SubmissionReconcileOutcome`, and `SubmissionReconcileError` `Debug`, `Display`, and `std::error::Error::source`):
//! - `BRANCH-DIAGNOSTICS-AND-ERROR-SOURCE`: Condition: `Debug::fmt` is invoked on `SubmissionReconcileRegisteredMember`, `SubmissionReconcileSettledRefusal`, `SubmissionReconcileOutcome`, or `SubmissionReconcileError`, or `Display::fmt` / `std::error::Error::source` is invoked on `SubmissionReconcileError`.
//!   Decision: `Debug::fmt` renders `SubmissionMemberDeclaration` alone on `SubmissionReconcileRegisteredMember` and renders `released_unconsumed_signed_intent` solely as `Option<SignedIntentFormDescriptor>` on `SubmissionReconcileSettledRefusal` and `SubmissionReconcileOutcome`; `SubmissionReconcileError::fmt` emits secret-free diagnostic text using closed identifier `name()` methods, form descriptors, and callee `Display` alone; and `SubmissionReconcileError::source` returns `Some(inner)` solely on the seven callee-error variants (`Submission`, `IdempotencyStore`, `Declaration`, `Composition`, `IdempotencyPrimitive`, `IdempotencyStoreDeclaration`, `IntentAndVoucherForms`) and `None` on all reconcile-originated variants.
//!   Dependency: `SignedIntentProduct::form_descriptor`, closed identifier `name()` methods, callee `Display::fmt`, `std::fmt::Formatter::debug_struct`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns the exact `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`reconcile_submission_lapsed_lease`):
//! - `BRANCH-RECONCILE-PRECHECK-OPERATION-OR-TIMING-REFUSED`: Condition: `!params.submission_plan_params.operation_kind().performs_irreversible_effect()` (`SubmissionOperationKind::QueryReceipt`), `payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, or `params.store_call_params.plan_params` omits `IdempotencyRecordTableKind::StageLeasesAndOutcomes` from `admitted_tables` or omits either `IdempotencyStoreOperationKind::ResumeStageByKey` or `IdempotencyStoreOperationKind::SettleStageOutcome` from `admitted_operations`.
//!   Decision: refuses non-irreversible operations, zero start timestamps, and insufficient holder store permissions fail-closed ahead of `ResumeStageByKey` so a caller lacking `SettleStageOutcome` authority never reclaims a lease and advances a `FencingToken` without settlement authority (`XA-03`).
//!   Dependency: `SubmissionOperationKind::performs_irreversible_effect` and `IdempotencyStorePlanParams::{admitted_tables, admitted_operations}`.
//!   Outcome: returns `Err(SubmissionReconcileError)` (`NonIrreversibleOperationDisallowed`, `ZeroCallStartTimestamp`, or `StoreHolderAuthorityInsufficient`).
//! - `BRANCH-RECONCILE-MEMBER-OR-VERSION-REFUSED`: Condition: pre-checks hold, and `params.identifier` is absent from `deps.submission_members`, `member.declaration.identifier() != params.identifier`, or `!member.declaration.emitted_outcome_record_versions().contains(&params.outcome_record_version)`.
//!   Decision: enforces bound member selection, map-key-to-declaration identity integrity, and additive outcome-record version admission without branching on `SubmissionIdentifier` variants.
//!   Dependency: `BTreeMap::get` and `SubmissionMemberDeclaration::{identifier, emitted_outcome_record_versions}`.
//!   Outcome: returns `Err(SubmissionReconcileError)` (`UnselectedSubmissionMember`, `MemberDeclarationIdentifierMismatch`, or `OutcomeRecordVersionNotEmitted`).
//! - `BRANCH-RECONCILE-TLS-DEDUP-OR-SPONSOR-INPUT-REFUSED`: Condition: member checks hold, and `member.declaration.admits_tls_profile(&payload.tls_profile)` refuses `payload.tls_profile` (`XA-11`, including `0-RTT` enabled or unaccepted TLS form), `payload.deduplication_key.chain_id() != params.submission_plan_params.target_chain_id()` (`LC-13`), or `payload.sponsorship_envelope` / `payload.quota_allowance` is `Some(_)` under `SubmissionFundingMode::SelfFunded`, on non-`SubmitIntent` operations (`RO-02`), or when the matching `submission_plan_params` slot form (`sponsorship_envelope_form()` / `quota_allowance_form()`) is `None`;
//!   or `params.absence_policy == SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey` on `SubmitIntent` omits a `sponsorship_envelope` or `quota_allowance` declared by `params.submission_plan_params`, or any supplied `SponsorshipEnvelope` or `QuotaAllowance` fails `decode_receipt`, form-descriptor match, chain/principal/nonce/digest alignment with `payload.deduplication_key`, or `QuotaAllowance::admits_action` (`LC07`, `X33`, `RO-02`).
//!   Decision: validates `XA-11` TLS profile conformance, `CAIP-2` chain alignment, `RO-02` self-funded slot exclusion, and `LC07` sponsorship/quota receipt conformance and action eligibility ahead of reclaiming any store lease.
//!   Dependency: `SubmissionMemberDeclaration::admits_tls_profile`, `SponsorshipEnvelope::decode_receipt`, `QuotaAllowance::{decode_receipt, admits_action}`, and `SubmissionDeduplicationKey` accessors.
//!   Outcome: returns `Err(SubmissionReconcileError)` (`Declaration`, `DeduplicationChainMismatch`, `UnexpectedSponsorSlotOnInput`, `MissingRerunSponsorSlot`, `SponsorSlotFormMismatch`, `SponsorSlotDeduplicationMismatch`, or `QuotaActionDisallowed`).
//! - `BRANCH-RECONCILE-ACCEPTANCE-REFUSED`: Condition: input checks hold, and `admit_submission_composition` from [`crate::acceptance`] refuses either the derived `Resumable` `QueryReceipt` plan parameters (`query_plan_params` + `query_input_forms`) or the original irreversible `params.submission_plan_params` (`submission_input_forms`) against `member.declaration`.
//!   Decision: enforces `IC-05`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, and `X33` composition admission for both query and irreversible submission paths ahead of touching `idempotency-store-port`.
//!   Dependency: `SubmissionPlanParameters::try_new`, `signed_intent_single_use_form_descriptor`, and `admit_submission_composition`.
//!   Outcome: returns `Err(SubmissionReconcileError::Composition(refusal))` or `Err(SubmissionReconcileError::Declaration(_))`.
//! - `BRANCH-RECONCILE-STORE-ALREADY-SETTLED-RECEIPT`: Condition: pre-dispatch acceptance holds, and `call_idempotency_store` (`ResumeStageByKey`) returns `Ok(IdempotencyStoreOutput::StageResumedOrReplay(response))` with `StageResumeDecision::SettledReplay(replay)`.
//!   Decision: checks any `replay.outcome_record.deduplication_identity()` against `payload.deduplication_key` (`X33`), narrows slot `0` via `SubmissionOutcomeRecord::from_outcome_envelope` against `accepted_submission_forms.receipt_form`, and extracts the canonical `SubmissionReceipt` without invoking `ISubmissionPort`.
//!   Dependency: `call_idempotency_store` and `SubmissionOutcomeRecord::from_outcome_envelope`.
//!   Outcome: returns `Ok(SubmissionReconcileOutcome::AlreadySettledReceipt(_))`, or `Err(SubmissionReconcileError)` (`RecordedDeduplicationMismatch` or `Declaration`) on mismatch or decode refusal.
//! - `BRANCH-RECONCILE-STORE-ALREADY-SETTLED-OBSERVED-REFUSAL`: Condition: pre-dispatch acceptance holds, and `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_err)` whose `refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record))`.
//!   Decision: verifies any `observed_record.deduplication_identity()` against `payload.deduplication_key` and wraps the retained data-only `ObservedServiceSettlement` into `ObservedSettlementOutcome` and `SubmissionOutcomeRecord` without invoking `ISubmissionPort` or releasing any single-use wrapper (already erased on original settlement).
//!   Dependency: `call_idempotency_store`, `IdempotencyStoreError::refusal_detail`, `ObservedSettlementOutcome::try_new`, and `SubmissionOutcomeRecord::try_new`.
//!   Outcome: returns `Ok(SubmissionReconcileOutcome::AlreadySettledObservedRefusal(_))`, or `Err(SubmissionReconcileError)` (`RecordedDeduplicationMismatch`, `IdempotencyPrimitive`, or `Declaration`) on mismatch or validation failure.
//! - `BRANCH-RECONCILE-STORE-RESUME-ERROR-OR-UNEXPECTED-OUTPUT`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_err)` with any cause other than `IdempotencyStoreRefusalDetail::ReplayedFailure` (including `LiveLeaseConflict`, `KeyPayloadMismatch`, `RecordNotFound`, `ReceiptFormRefusal`, `UnselectedIdentifier`, or opaque `MemberSource`), or returns a non-`StageResumedOrReplay` `IdempotencyStoreOutput` variant.
//!   Decision: surfaces `store_err` unchanged (preserving outer equality, `Error::source`, and `downcast_member_source`) or refuses an unexpected output envelope variant fail-closed.
//!   Dependency: `call_idempotency_store` and `IdempotencyStoreError::refusal_detail`.
//!   Outcome: returns `Err(SubmissionReconcileError::IdempotencyStore(Box::new(store_err)))` or `Err(SubmissionReconcileError::StoreOutputOperationMismatch { expected_operation: ResumeStageByKey, actual_operation })`.
//! - `BRANCH-RECONCILE-RECLAIMED-CUSTODY-OR-DEDUP-INVALID`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `StageResumeDecision::ReclaimedInFlight(reclaimed)`, and either `reclaimed.recorded_deduplication` is not `Some(ServiceDeduplicationIdentity::ChainIntent { .. })` matching `payload.deduplication_key` (`chain_id`, `acting_identity`, `action_kind`, `intent_nonce`), or `reclaimed.in_flight_custody_slots` violates operation custody (`SubmitIntent` lacking exact single slot at `slot_index == 0` holding `SingleUseCustodyValue::SignedIntent` matching `signed_intent_form`, failing `SignedIntentProduct::decode_receipt`, or deriving a `SubmissionDeduplicationKey::from_signed_intent_view` disagreeing with `payload.deduplication_key`; or `CompensateProvisional`/`FinalizeProvisional` holding non-empty custody slots).
//!   Decision: refuses mismatched store custody or deduplication metadata ahead of invoking `ISubmissionPort` while leaving durable custody intact inside `idempotency-store-port` (`XA-03`, `X33`).
//!   Dependency: `SignedIntentProduct::decode_receipt` and `SubmissionDeduplicationKey::from_signed_intent_view`.
//!   Outcome: returns `Err(SubmissionReconcileError)` (`RecordedDeduplicationMismatch`, `CustodySlotContractInvalid`, `CustodySignedIntentFormMismatch`, `IntentAndVoucherForms`, `Declaration`, or `CustodyDeduplicationMismatch`).
//! - `BRANCH-RECONCILE-QUERY-PORT-ERROR`: Condition: reclaimed lease, deduplication identity, and custody verify cleanly, and `member.port.invoke` (`QueryReceipt`, `fencing_token: None`, `ResumeByKey`) returns `Err(submission_err)`.
//!   Decision: surfaces `submission_err` unchanged while durable custody stays in `idempotency-store-port` for subsequent reconciliation or operator escalation.
//!   Dependency: `ISubmissionPort::invoke`.
//!   Outcome: returns `Err(SubmissionReconcileError::Submission(Box::new(submission_err)))`.
//! - `BRANCH-RECONCILE-QUERY-RECEIPT-SETTLED`: Condition: `member.port.invoke` (`QueryReceipt`) returns `Ok(SubmissionOutput::Receipt(receipt))`.
//!   Decision: decodes `receipt` against `accepted_submission_forms.receipt_form` (also admitting `SubmissionReceiptFormDescriptor::ConfirmedSettlement` on `SubmissionFinalityMode::Terminal` plans and canonicalizing it into `SubmissionReceiptFormDescriptor::OnChainCommit` with `ConfirmedAtTier`), verifies `identifier`, `funding_mode`, `deduplication_key`, `settlement_tier.satisfies_minimum(minimum_confirmation_tier)`, and `settled_at_unix_millis >= payload.stage_key.issued_at_unix_millis()`, and persists `OutputProducts` (`slot_index: 0`, `OutputSlotCustodyMode::PublicMultiUse`) via `call_idempotency_store` (`SettleStageOutcome` under `reclaimed.active_fencing_token`).
//!   Dependency: `ISubmissionPort::invoke`, `SubmissionReceipt::{decode_receipt, try_new, to_settled_output_slot}`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, `SubmissionOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: returns `Ok(SubmissionReconcileOutcome::SettledFromQueryReceipt(_))`, or `Err(SubmissionReconcileError)` on receipt conformance refusal or `SettleStageOutcome` error (`IdempotencyStore` / `StoreOutputOperationMismatch`).
//! - `BRANCH-RECONCILE-QUERY-PENDING`: Condition: `member.port.invoke` (`QueryReceipt`) returns `Ok(SubmissionOutput::Pending(pending_status))`.
//!   Decision: verifies `pending_status.identifier == params.identifier` and `pending_status.deduplication_key == payload.deduplication_key`, leaving the reclaimed lease and durable custody open in `idempotency-store-port` without re-submitting or settling.
//!   Dependency: `ISubmissionPort::invoke`.
//!   Outcome: returns `Ok(SubmissionReconcileOutcome::StillPendingOnChain(_))`, or `Err(SubmissionReconcileError)` (`PortResponseIdentityMismatch` or `PortResponseDeduplicationMismatch`).
//! - `BRANCH-RECONCILE-QUERY-OBSERVED-REFUSAL-SETTLED`: Condition: `member.port.invoke` (`QueryReceipt`) returns `Ok(SubmissionOutput::ObservedRefusal(observed_refusal))`.
//!   Decision: verifies `identifier`, `deduplication_key`, and `observed_at_unix_millis >= payload.stage_key.issued_at_unix_millis()`, persists data-only `ObservedServiceSettlement` via `call_idempotency_store` (`SettleStageOutcome` under `reclaimed.active_fencing_token` with `settled_at_unix_millis = observation.observed_at_unix_millis().max(reclaimed.granted_at_unix_millis)`), and moves out the single released `SignedIntentProduct` from `StageOutcomeSettledResponse::released_unconsumed_inputs` exclusively on `SubmitIntent` with `ObservedSettlementFactKind::NoEffectObserved` (verifying empty released inputs on all other facts and non-`SubmitIntent` operations).
//!   Dependency: `ISubmissionPort::invoke`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, `ObservedSettlementOutcome::try_new`, `SubmissionOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: returns `Ok(SubmissionReconcileOutcome::SettledObservedRefusal(_))` carrying `SubmissionOutcomeRecord` and `released_unconsumed_signed_intent`, or `Err(SubmissionReconcileError)` on validation, `SettleStageOutcome`, or `UnexpectedReleasedCustody` refusal.
//! - `BRANCH-RECONCILE-ABSENT-SETTLE-NO-EFFECT`: Condition: `member.port.invoke` (`QueryReceipt`) returns conforming `Ok(SubmissionOutput::Absent(absent_status))` (`identifier`, `deduplication_key`, and `observed_at_unix_millis.get() >= payload.stage_key.issued_at_unix_millis()`) and `params.absence_policy == SubmissionReconcileAbsencePolicy::SettleNoEffectObserved`.
//!   Decision: constructs `ObservedServiceSettlement` with `ObservedSettlementFactKind::NoEffectObserved`, `observed_at_unix_millis: absent_status.observed_at_unix_millis.get()`, and `observed_fact_bytes: payload.deduplication_key.encode_canonical()`, settles via `call_idempotency_store` (`SettleStageOutcome` under `reclaimed.active_fencing_token`), and moves out the single released `SignedIntentProduct` on `SubmitIntent` (or `None` on `CompensateProvisional`/`FinalizeProvisional`).
//!   Dependency: `ISubmissionPort::invoke`, `SubmissionDeduplicationKey::encode_canonical`, `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, `ObservedSettlementOutcome::try_new`, `SubmissionOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: returns `Ok(SubmissionReconcileOutcome::SettledObservedRefusal(_))`, or `Err(SubmissionReconcileError)` on validation, store settlement, or `UnexpectedReleasedCustody` refusal.
//! - `BRANCH-RECONCILE-ABSENT-RERUN-SETTLED-OR-PENDING`: Condition: `member.port.invoke` (`QueryReceipt`) returns conforming `Ok(SubmissionOutput::Absent(_))` and `params.absence_policy == SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey`.
//!   Decision: re-invokes `member.port.invoke` under `params.submission_plan_params`, `fencing_token: Some(reclaimed.active_fencing_token)`, `input_fingerprint: Some(reclaimed.recorded_fingerprint.composite_fingerprint())`, and either `SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput { signed_intent, tls_profile, sponsorship_envelope, quota_allowance })` (`SubmitIntent`) or `SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest { deduplication_key, tls_profile })` (`CompensateProvisional`/`FinalizeProvisional`) under the exact `X33` explicit-`IntentNonce` deduplication identity; validates any returned `Receipt`, `ObservedRefusal`, or `Pending` response and settles `Receipt` (`SettledAfterRerun`) or `ObservedRefusal` (`SettledObservedRefusal`) via `call_idempotency_store` (`SettleStageOutcome`).
//!   Dependency: `ISubmissionPort::invoke`, `SubmissionReceipt::{decode_receipt, to_settled_output_slot}`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, `ObservedSettlementOutcome::try_new`, `SubmissionOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: returns `Ok(SubmissionReconcileOutcome)` (`SettledAfterRerun`, `SettledObservedRefusal`, or `StillPendingOnChain`), or `Err(SubmissionReconcileError)` on conformance, settlement, or `UnexpectedReleasedCustody` refusal.
//! - `BRANCH-RECONCILE-ABSENT-RERUN-ERROR-OR-UNEXPECTED-ABSENT`: Condition: re-run `member.port.invoke` returns `Err(submission_err)` or `Ok(SubmissionOutput::Absent(_))`.
//!   Decision: strips any reconstructed `SignedIntentProduct` from `submission_err` via `SubmissionError::into_recovery_split().error_without_input` (preserving `disposition`, `identifier`, `cause`, opaque member source, and `recovery_action` verbatim while preventing duplicate single-use copies while durable custody remains in `idempotency-store-port` per `X33`), or refuses `Absent` on a submission/provisional operation fail-closed.
//!   Dependency: `ISubmissionPort::invoke` and `SubmissionError::into_recovery_split`.
//!   Outcome: returns `Err(SubmissionReconcileError::Submission(Box::new(error_without_input)))` or `Err(SubmissionReconcileError::RerunReturnedAbsent)`.
//!
//! Branches (`mock_reconcile_submission_lapsed_lease`, behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-MOCK-RECONCILE-VALID`: Condition: `mock_reconcile_submission_lapsed_lease` is called with any `(deps, params, payload)` matching `ReconcileSubmissionLapsedLeaseFn`.
//!   Decision: constructs a valid `SubmissionReceipt` and `SubmissionOutcomeRecord` aligned with `params.identifier`, `params.submission_plan_params`, `params.outcome_record_version`, and `payload.deduplication_key` with zero call-recording state or extra parameters.
//!   Dependency: `SubmissionReceipt::try_new` and `SubmissionOutcomeRecord::try_new`.
//!   Outcome: returns a boxed ready `Send` future yielding `Ok(SubmissionReconcileOutcome::SettledFromQueryReceipt(_))`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]

mod diagnostics;
mod dispatch;
mod identifiers;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod settlement;
mod telemetry;
#[cfg(test)]
mod test;
mod validation;

pub use self::interface::{
    ReconcileSubmissionLapsedLeaseFn, SharedSubmissionPort, SubmissionReconcileAbsencePolicy,
    SubmissionReconcileAbsencePolicyAdmissionReturn, SubmissionReconcileAlreadySettledReceipt,
    SubmissionReconcileAlreadySettledRefusal, SubmissionReconcileDeps, SubmissionReconcileDomain,
    SubmissionReconcileDomainAdmissionReturn, SubmissionReconcileError, SubmissionReconcileFuture,
    SubmissionReconcileMemberMap, SubmissionReconcileOutcome, SubmissionReconcileOutcomeKind,
    SubmissionReconcileOutcomeKindAdmissionReturn, SubmissionReconcileParams,
    SubmissionReconcilePayload, SubmissionReconcilePending, SubmissionReconcileRegisteredMember,
    SubmissionReconcileReturn, SubmissionReconcileSettledReceipt,
    SubmissionReconcileSettledRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SubmissionReconcileAlreadySettledReceiptOverrides,
    SubmissionReconcileAlreadySettledRefusalOverrides, SubmissionReconcileDepsOverrides,
    SubmissionReconcileParamsOverrides, SubmissionReconcilePayloadOverrides,
    SubmissionReconcilePendingOverrides, SubmissionReconcileRegisteredMemberOverrides,
    SubmissionReconcileSettledReceiptOverrides, SubmissionReconcileSettledRefusalOverrides,
    build_submission_reconcile_already_settled_receipt,
    build_submission_reconcile_already_settled_refusal, build_submission_reconcile_deps,
    build_submission_reconcile_params, build_submission_reconcile_payload,
    build_submission_reconcile_pending, build_submission_reconcile_registered_member,
    build_submission_reconcile_settled_receipt, build_submission_reconcile_settled_refusal,
    mock_reconcile_submission_lapsed_lease,
};

use tracing::Instrument;

use self::dispatch::execute_reconcile_submission_lapsed_lease;
use self::telemetry::build_reconcile_span;

/// Sole lapsed-lease intent-submission chain-state reconciliation entrypoint coordinating `idempotency-store-port/call`, `submission-port/acceptance`, and `ISubmissionPort::invoke` under direct workspace `tracing` instrumentation (`XA-03`, `LC-13`, `LC07`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, LC-13, LC07, X33, BRANCH-RECONCILE-PRECHECK-OPERATION-OR-TIMING-REFUSED, BRANCH-RECONCILE-MEMBER-OR-VERSION-REFUSED
/// // Contract: reconcile_submission_lapsed_lease enforces pre-dispatch operation irreversibility and bound member selection ahead of touching idempotency-store-port.
/// // Arrange: empty SubmissionReconcileDeps, one QueryReceipt SubmissionReconcileParams, one SubmitIntent SubmissionReconcileParams, and a valid Base SubmissionReconcilePayload.
/// // Act: poll reconcile_submission_lapsed_lease for both plans.
/// // Assert: QueryReceipt returns NonIrreversibleOperationDisallowed and SubmitIntent with empty deps returns UnselectedSubmissionMember.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::call::{
///     IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
///     IntentNonce, IntentNonceConstructorParams, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     PinnedTlsProfileView, ReplayKeyingModeIdentifier, SignatureSchemeId,
///     TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode,
///     TlsProfileDescriptor, TlsProfileDescriptorConstructorParams,
///     TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView,
/// };
/// use submission_port::declaration::{
///     SubmissionDeduplicationKey, SubmissionDeduplicationKeyConstructorParams,
///     SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
///     SubmissionOperationKind, SubmissionPaymentClassForm, SubmissionPlanParameters,
///     SubmissionPlanParametersConstructorParams,
/// };
/// use submission_port::reconcile::{
///     SubmissionReconcileAbsencePolicy, SubmissionReconcileDeps, SubmissionReconcileError,
///     SubmissionReconcileParams, SubmissionReconcilePayload, reconcile_submission_lapsed_lease,
/// };
///
/// // Arrange
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })?;
/// let store_call_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "submission.doc".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///         additional_operations: BTreeSet::from([
///             IdempotencyStoreOperationKind::SettleStageOutcome,
///         ]),
///     }),
/// };
/// let query_plan = SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
///     funding_mode: SubmissionFundingMode::SelfFunded,
///     target_chain_id: chain_id.clone(),
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     operation_kind: SubmissionOperationKind::QueryReceipt,
///     payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     sponsorship_envelope_form: None,
///     quota_allowance_form: None,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     minimum_confirmation_tier: SettlementTierIdentifier::Soft,
///     finality_mode: SubmissionFinalityMode::Resumable,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     max_call_payload_bytes: 4_096,
///     deadline_millis: 5_000,
///     max_sponsor_units: 0,
/// })?;
/// let submit_plan = SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
///     funding_mode: SubmissionFundingMode::SelfFunded,
///     target_chain_id: chain_id.clone(),
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     operation_kind: SubmissionOperationKind::SubmitIntent,
///     payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     sponsorship_envelope_form: None,
///     quota_allowance_form: None,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     minimum_confirmation_tier: SettlementTierIdentifier::Soft,
///     finality_mode: SubmissionFinalityMode::Terminal,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     max_call_payload_bytes: 4_096,
///     deadline_millis: 5_000,
///     max_sponsor_units: 0,
/// })?;
/// let acting = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let target = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let dedup = SubmissionDeduplicationKey::try_new(SubmissionDeduplicationKeyConstructorParams {
///     chain_id,
///     acting_identity: acting,
///     target_contract: target,
///     action_kind: IntentActionKind::Grant,
///     intent_nonce: IntentNonce::try_new(IntentNonceConstructorParams {
///         replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///         counter: 1,
///     })?,
///     expires_at_unix_seconds: 1_900_000_600,
///     unsigned_intent_commitment: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
/// })?;
/// let tls_profile = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
///     form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     view: TlsProfileDescriptorView::PinnedMlDsa87Channel(PinnedTlsProfileView {
///         primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
///         fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
///         cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
///         peer_authentication_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
///         classical_only_ecdhe_enabled: false,
///         kyber_draft_enabled: false,
///         fips203_ek_validation_required: true,
///         hedged_encapsulation_rng_required: true,
///         zero_rtt_early_data_enabled: false,
///         pinned_peer_scheme: SignatureSchemeId::MlDsa87,
///         pinned_mldsa87_key_commitment: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let stage_key =
///     ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?;
/// let deps = SubmissionReconcileDeps {
///     submission_members: BTreeMap::new(),
///     idempotency_store_deps: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let payload = SubmissionReconcilePayload {
///     execution_context: IdempotencyCallExecutionContext {
///         run_key,
///         call_started_at_unix_millis: 1_700_000_006_000,
///     },
///     stage_key,
///     deduplication_key: dedup,
///     expected_input_fingerprint: None,
///     tls_profile,
///     sponsorship_envelope: None,
///     quota_allowance: None,
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut query_fut = reconcile_submission_lapsed_lease(
///     &deps,
///     SubmissionReconcileParams {
///         identifier: SubmissionIdentifier::SelfFunded,
///         submission_plan_params: query_plan,
///         store_call_params: store_call_params.clone(),
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         absence_policy: SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey,
///     },
///     payload.clone(),
/// );
/// let err_query = match query_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(Err(err)) => err,
///     Poll::Ready(Ok(_)) | Poll::Pending => return Err("expected QueryReceipt refusal".into()),
/// };
/// let mut submit_fut = reconcile_submission_lapsed_lease(
///     &deps,
///     SubmissionReconcileParams {
///         identifier: SubmissionIdentifier::SelfFunded,
///         submission_plan_params: submit_plan,
///         store_call_params,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         absence_policy: SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey,
///     },
///     payload,
/// );
/// let err_unselected = match submit_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(Err(err)) => err,
///     Poll::Ready(Ok(_)) | Poll::Pending => return Err("expected UnselectedSubmissionMember".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     err_query,
///     SubmissionReconcileError::NonIrreversibleOperationDisallowed {
///         operation_kind: SubmissionOperationKind::QueryReceipt,
///     }
/// );
/// assert_eq!(
///     err_unselected,
///     SubmissionReconcileError::UnselectedSubmissionMember {
///         identifier: SubmissionIdentifier::SelfFunded,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_submission_lapsed_lease<'a>(
    deps: &'a SubmissionReconcileDeps,
    params: SubmissionReconcileParams,
    payload: SubmissionReconcilePayload,
) -> SubmissionReconcileFuture<'a> {
    let span = build_reconcile_span(&params, &payload);
    Box::pin(execute_reconcile_submission_lapsed_lease(deps, params, payload).instrument(span))
}
