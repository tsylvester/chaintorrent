//! Lapsed-lease `resumable` operator-escalation reconciliation entrypoint querying and completing durable lease-fenced escalation records over [`idempotency_store_port::call`] and `IOperatorEscalationPort`.
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and durable idempotency-store declarations, errors, port boundary types, acceptance checks, and call surfaces in [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//! Also cross-references upstream custody wrappers and idempotency primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], alongside deployment-identity, Merkle-commitment, key-commitment, credential-form, and explicit-nonce intent and voucher product forms in [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This family-reconciliation folder sits above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] alongside [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`] with zero concrete, adapter, IPC-transport, or vendor dependencies, zero direct operating-system entropy or filesystem reads, and zero operating-system clock reads for any domain timestamp or branch decision (the monotonic `std::time::Instant` measures outcome-event duration alone).
//! Separating lapsed-lease reconciliation from `IOperatorEscalationPort::escalate_incident` avoids self-conflicting `LiveLeaseConflict` refusals once `call_idempotency_store` (`ResumeStageByKey`) reclaims an expired lease under an incremented monotonic `FencingToken`, while keeping every durable store scan, lease reclamation, and outcome settlement strictly behind `call_idempotency_store` and every external sink lookup or retry delivery behind `IOperatorEscalationPort::reconcile_incident`.
//! Because incident-alert and acknowledgement-receipt products in [`crate::declaration`] carry zero `SecretWrapper` values from [`boundary_wrappers::secret_wrapper`] and zero move-only `SingleUseWrapper` custody inputs from [`boundary_wrappers::single_use_wrapper`], every reconciled escalation record enforces zero persisted single-use custody slots while preserving data-only `SettlementOutcomeEnvelope` records from [`boundary_wrappers::idempotency_primitives`] (with zero stored errors or error codes) and surfacing every store, escalation-port, composition, and protocol failure intact.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `XA-04@v3`
//!
//! Architectural surface and owned types in `interface.rs` (with zero production `Default` derives, zero per-function wrapper around callee errors, and zero shared word prefix or suffix across every closed enum's variants):
//! - Closed absent-sink policy, request-mode, resolution-kind, descriptor-conflict, and receipt-violation identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` declaration order and total lowercase snake-case `const fn name(self) -> &'static str` with zero wildcard arms:
//!   - `OperatorEscalationAbsentSinkPolicy` (`AwaitRetry`, `SettleNoEffect`, spellings `"await_retry"`, `"settle_no_effect"`), selecting whether a key-only sink probe (`retry_alert: None`) observing `ReconcileIncidentOutput { recorded_receipt: None }` keeps the reclaimed `OperatorEscalationFinalityMode::Resumable` lease active awaiting `retry_alert: Some(_)` completion (`AwaitRetry`) or commits a data-only `ObservedSettlementFactKind::NoEffectObserved` record on a `EscalationCrashRepetition::KeyDeduplicated` member (`SettleNoEffect`).
//!   - `OperatorEscalationReconcileMode` (`SingleKey`, `LapsedBatch`, spellings `"single_key"`, `"lapsed_batch"`), classifying targeted single-record reconciliation versus bounded `IdempotencyRecordTableKind::StageLeasesAndOutcomes` lapsed-batch discovery and completion without string matching.
//!   - `EscalationReconcileResolutionKind` (`SettledReplay`, `ReceiptCommitted`, `NoEffectSettled`, `RetryPending`, spellings `"settled_replay"`, `"receipt_committed"`, `"no_effect_settled"`, `"retry_pending"`), classifying each per-record reconciliation outcome for structured telemetry and typed control-surface inspection.
//!   - `EscalationDescriptorConflictField` (`KeyScope`, `DurableJobState`, `CustodiedSecret`, `CustodiedSingleUse`, `ContentCommitmentRoot`, `Caip2Namespace`, `Principal`, `Entitlement`, `HandshakeKeyCommitment`, `Credential`, `SignedIntent`, `ClaimVoucher`, spellings `"key_scope"` through `"claim_voucher"`), typing disagreements between caller-supplied `EscalationUpstreamDescriptorBindings` and descriptors projected from `OperatorEscalationAlertView` or `DeduplicationDescriptorSummary` without raw field-name strings.
//!   - `ReconciledReceiptViolationKind` (`FormDescriptorMismatch`, `IdempotencyKeyMismatch`, `AlertFingerprintMismatch`, `FencingTokenMismatchOnNewRecord`, `UnexpectedNewRecordWithoutRetryAlert`, spellings `"form_descriptor_mismatch"` through `"unexpected_new_record_without_retry_alert"`), typing post-reconcile acknowledgement-receipt invariant violations ahead of durable outcome settlement.
//! - Named collaborator, member-map, direct two-arm return, sendable future, and function-pointer aliases:
//!   - `SharedOperatorEscalationPort` (`std::sync::Arc<dyn IOperatorEscalationPort>` over `IOperatorEscalationPort` from [`crate::port`]) and `OperatorEscalationReconcileMemberMap` (`std::collections::BTreeMap<OperatorEscalationIdentifier, OperatorEscalationReconcileMember>` over `OperatorEscalationIdentifier` from [`crate::declaration`], using ordered `BTreeMap` rather than `HashMap` for deterministic member lookup).
//!   - `OperatorEscalationReconcileReturn` (`Result<OperatorEscalationReconcileSuccessReturn, OperatorEscalationReconcileErrorReturn>`), `OperatorEscalationReconcileFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = OperatorEscalationReconcileReturn> + Send + 'a>>`), and `ReconcileOperatorEscalationFn` (`for<'a> fn(&'a OperatorEscalationReconcileDeps, OperatorEscalationReconcileParams, OperatorEscalationReconcilePayload) -> OperatorEscalationReconcileFuture<'a>`).
//! - Four-slot reconciliation `deps`, `params`, execution-context, digest-witness, request, and `payload` types:
//!   - `OperatorEscalationReconcileMember` (`Clone`, `Send + Sync + 'static`, custom metadata-only `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn IOperatorEscalationPort`; `{ pub declaration: OperatorEscalationMemberDeclaration, pub port: SharedOperatorEscalationPort }` over [`crate::declaration`], where `declaration` carries `declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>` built from `OperatorEscalationTypedDeclarationParams` or `OperatorEscalationMemberDeclarationParams`).
//!   - `OperatorEscalationReconcileDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `{ pub idempotency_store: IdempotencyStoreCallDeps, pub escalation_members: OperatorEscalationReconcileMemberMap }` over `IdempotencyStoreCallDeps` from [`idempotency_store_port::call`]), holding solely the durable store call dependencies handed to `call_idempotency_store` and the registered `IOperatorEscalationPort` members invoked on `reconcile_incident`.
//!   - `OperatorEscalationReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub escalation_identifier: OperatorEscalationIdentifier, pub escalation_plan_params: OperatorEscalationPlanParams, pub finality_order_context: EscalationFinalityOrderContext, pub repetition_policy: EscalationStageRepetitionPolicy, pub absent_sink_policy: OperatorEscalationAbsentSinkPolicy, pub degraded_dependency: DegradedDependencyKind, pub recovery_action: OperatorRecoveryAction, pub store_identifier: IdempotencyStoreIdentifier, pub store_plan_params: IdempotencyStorePlanParams }` over [`crate::declaration`], [`crate::acceptance`], and [`idempotency_store_port::declaration`]), carrying explicit `degraded_dependency` and safe non-bypass `recovery_action` context so pre-decode family `OperatorEscalationError` values construct without hidden production defaults (`XA-04`).
//!   - `EscalationReconcileExecutionContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub run_key: StageIdempotencyKey, pub reconcile_started_at_unix_millis: u64 }` over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]), supplying span attribution and caller clock-issued start time (`>= MIN_ISSUED_AT_UNIX_MILLIS`) for each `call_idempotency_store` execution context.
//!   - `EscalationDigestKeyMaterial` (`Clone`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`; `{ pub key_secret: SecretWrapper, pub digest_key: Vec<u8>, pub transcript_context: Vec<u8> }` over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`]), pairing zeroize-on-drop `SecretWrapper` witness custody with bounded `KMAC256` `digest_key` and `transcript_context` inputs so `OperatorEscalationAlertProduct::keyed_digest` evaluates `ProductKeyedDigestParams` from [`protocol_products::deployment_identity`] without exposing raw secret bytes.
//!   - `SingleEscalationReconcileRequest` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub stage_key: StageIdempotencyKey, pub expected_fingerprint: Option<InputFingerprint>, pub retry_alert: Option<OperatorEscalationAlertProduct> }`), `LapsedEscalationBatchReconcileRequest` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub batch_limit: u16, pub resume_after_key: Option<StageIdempotencyKey>, pub filter: Option<LapsedRecordFilter>, pub retry_alerts_by_key: std::collections::BTreeMap<StageIdempotencyKey, OperatorEscalationAlertProduct> }` over `LapsedRecordFilter` from [`idempotency_store_port::port`]), and `OperatorEscalationReconcileRequest` (`Clone`, `Debug`, `PartialEq`, `Eq`; `SingleKey(SingleEscalationReconcileRequest)`, `LapsedBatch(LapsedEscalationBatchReconcileRequest)`, exposing `const fn mode(&self) -> OperatorEscalationReconcileMode`).
//!   - `OperatorEscalationReconcilePayload` (`Clone`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`; `{ pub execution_context: EscalationReconcileExecutionContext, pub request: OperatorEscalationReconcileRequest, pub upstream_descriptors: Option<EscalationUpstreamDescriptorBindings>, pub digest_witness: Option<EscalationDigestKeyMaterial> }` over `EscalationUpstreamDescriptorBindings` from [`crate::acceptance`]).
//! - Discrete reconciliation success records, nested two-arm success flavors, and uniquely owned thread-safe errors (`Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes):
//!   - Per-record outcome records (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `SettledEscalationReplayRecord` (`{ pub stage_key: StageIdempotencyKey, pub settled_fencing_token: FencingToken, pub settled_at_unix_millis: u64, pub retention_expires_at_unix_millis: u64, pub acknowledgement_receipt: OperatorEscalationReceiptProduct, pub receipt_view: OperatorEscalationReceiptView }`).
//!     - `CommittedEscalationReceiptRecord` (`{ pub stage_key: StageIdempotencyKey, pub active_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub settled_at_unix_millis: u64, pub retention_expires_at_unix_millis: u64, pub acknowledgement_receipt: OperatorEscalationReceiptProduct, pub receipt_view: OperatorEscalationReceiptView }`).
//!     - `NoEffectEscalationSettledRecord` (`{ pub stage_key: StageIdempotencyKey, pub active_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub observed_fact: ObservedSettlementFactKind, pub settled_at_unix_millis: u64, pub retention_expires_at_unix_millis: u64 }`).
//!     - `PendingEscalationRetryRecord` (`{ pub stage_key: StageIdempotencyKey, pub active_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub lease_expires_at_unix_millis: u64, pub expected_alert_fingerprint: InputFingerprint, pub crash_repetition: EscalationCrashRepetition }`).
//!   - `EscalationRecordReconcileOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`; `SettledReplay(SettledEscalationReplayRecord)`, `ReceiptCommitted(CommittedEscalationReceiptRecord)`, `NoEffectSettled(NoEffectEscalationSettledRecord)`, `RetryPending(PendingEscalationRetryRecord)`, exposing `const fn resolution_kind(&self) -> EscalationReconcileResolutionKind` and `const fn stage_key(&self) -> StageIdempotencyKey`), `LapsedEscalationBatchReconcileReport` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub observed_at_unix_millis: u64, pub reconciled_records: Vec<EscalationRecordReconcileOutcome>, pub next_cursor: Option<StageIdempotencyKey> }`), and `OperatorEscalationReconcileSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`; `SingleKey(Box<EscalationRecordReconcileOutcome>)`, `LapsedBatch(LapsedEscalationBatchReconcileReport)`, exposing `const fn mode(&self) -> OperatorEscalationReconcileMode`).
//!   - `OperatorEscalationReconcileProtocolError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`):
//!     - Intake, key, and digest-verification variants: `ZeroStartTimestamp`, `AlertStageKeyMismatch { expected_key: StageIdempotencyKey, alert_key: StageIdempotencyKey }`, `AlertDigestCalculation(OperatorEscalationDeclarationError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `StoreDeclaration(IdempotencyStoreDeclarationError)`, `AlertDigestFingerprintMismatch { expected_fingerprint: InputFingerprint, computed_fingerprint: InputFingerprint }`, and `ConflictingUpstreamDescriptors { field_name: EscalationDescriptorConflictField }`.
//!     - Store-output, scan-entry, and receipt-settlement variants: `UnexpectedStoreOutput { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }`, `UnexpectedSagaEntryInStageScan { run_key: StageIdempotencyKey }`, `UnexpectedSingleUseCustody { stage_key: StageIdempotencyKey, slot_count: usize }`, `SettledReplaySlotInvalid { stage_key: StageIdempotencyKey, slot_count: usize }`, `SettledReceiptDecode(OperatorEscalationDeclarationError)`, `ReconciledReceiptInvariantViolation { stage_key: StageIdempotencyKey, reason: ReconciledReceiptViolationKind }`, `MissingReceiptAfterRetry { identifier: OperatorEscalationIdentifier, stage_key: StageIdempotencyKey, fencing_token: FencingToken }`, and `CrashRepeatingNoEffectUnprovable { identifier: OperatorEscalationIdentifier, stage_key: StageIdempotencyKey, fencing_token: FencingToken }`.
//!   - `OperatorEscalationReconcileErrorReturn` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`; `IdempotencyStore(Box<IdempotencyStoreError>)`, `OperatorEscalation(Box<OperatorEscalationError>)`, `Composition(OperatorEscalationCompositionRefusal)`, `Protocol(OperatorEscalationReconcileProtocolError)`), carrying callee errors from [`idempotency_store_port::error`], [`crate::error`], and [`crate::acceptance`] unchanged and exposing each via `std::error::Error::source`.
//! - Single primary production entrypoint `pub fn reconcile_operator_escalation<'a>(deps: &'a OperatorEscalationReconcileDeps, params: OperatorEscalationReconcileParams, payload: OperatorEscalationReconcilePayload) -> OperatorEscalationReconcileFuture<'a>` in `mod.rs`:
//!   - Exhaustive upstream descriptor projection and merge across [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`]:
//!     Projects `EscalationUpstreamDescriptorBindings` from decoded `OperatorEscalationAlertView` (`key_scope_kind`, `durable_job_state`, `custodied_secret_form`, `custodied_single_use_form`, `ContentCommitmentAnchor` mapped exhaustively over `MerkleObjectRole` and `CommitmentSchemeId` under `MerkleCodecKind::FieldFrame` to `MerkleRootForm`, and `ProtocolEscalationAnchor` mapped to `Caip2ChainNamespace`, `PrincipalIdFormDescriptor`, `EntitlementIdFormDescriptor`, `HandshakeKeyCommitmentFormDescriptor`, `CredentialForm`, and `EscalationReplayWitness` `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor`) and from `LapsedStageLeaseSummary::deduplication_summary` (`caip2_namespace` and `principal_form` on `BaseEvm` and `ChainPq` profiles), merging with `payload.upstream_descriptors` and refusing conflicting field bindings via `ConflictingUpstreamDescriptors`.
//!   - Canonical `OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES` (`193`-byte) outcome-slot framing and replay verification:
//!     Encodes validated `(emitted_receipt_form, OperatorEscalationReceiptView)` into `SettledOutputSlot` (`slot_index: 0_u16`, `custody_mode: OutputSlotCustodyMode::PublicMultiUse`) as `[OperatorEscalationEncodingVersion::V1.wire_code(), emitted_receipt_form.wire_code(), idempotency_key.scope_kind().tag(), ..correlation_id, ..stage_identity_digest, ..issued_at_unix_millis.to_le_bytes(), ..fencing_token.sequence().to_le_bytes(), ..alert_fingerprint.as_bytes(), failed_capability.wire_code(), degraded_dependency.wire_code(), compatibility_status.wire_code(), durable_job_state.wire_code(), recovery_action.wire_code(), record_disposition.wire_code(), ..recorded_at_unix_millis.to_le_bytes()]`, and reconstructs `SettledStageReplay` records through boundary wire-code/tag admission, `OperatorEscalationReceiptProduct::try_new`, and `OperatorEscalationReceiptProduct::decode_receipt`.
//!   - Direct workspace `tracing` instrumentation and non-blocking concurrency:
//!     Runs every invocation inside an `"operator_escalation_reconcile"` `tracing::info_span!` (attached across `.await` via `tracing::Instrument::instrument` with zero non-`Send` span guard, mutex guard, or borrowed cell held across `.await`) carrying `run_key` (lowercase hex of `payload.execution_context.run_key.correlation_id()`), `run_key_scope = payload.execution_context.run_key.scope_kind().name()`, `run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis()`, `stage_namespace = params.store_plan_params.namespace().as_str()`, `expected_alert_form = params.escalation_plan_params.expected_alert_form().name()`, `reconcile_mode = payload.request.mode().name()`, `escalation_member = params.escalation_identifier.name()`, and `store_member = params.store_identifier.name()`.
//!     The stage identifier is `stage_identity_digest` (lowercase hex of the stage key's `stage_identity_digest()`) with `stage_key_scope` (`scope_kind().name()`): a `SingleKey` invocation span carries both for `single_req.stage_key`.
//!     On `LapsedBatch`, each listed stage record reconciles inside its own child `"operator_escalation_reconcile_record"` span carrying `run_key`, `stage_identity_digest`, `stage_key_scope`, and `escalation_member`, and that record's success or error outcome event is emitted in that span.
//!     Emits a structured outcome `tracing` event on every exit carrying `duration_millis`, the elapsed time of the invocation (or of the record, in its record span) measured under `#[cfg(not(target_arch = "wasm32"))]` from a `std::time::Instant::now()` captured on entry (`u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)`) and `0_u64` on `wasm32`, plus closed `.name()` identifiers and form descriptors, and on an error its disposition and refusal detail.
//!     Emits setting-named events (`"timing_policy.lease_duration_millis"` on listed or reclaimed lapsed leases, `"repetition_policy"` on retry-alert delivery, and `"declaration.max_scan_batch_records"` when a `LapsedBatch` scan reaches `batch_limit`).
//!     Instrumentation assertions in `#[cfg(test)]` tests capture and verify the `"operator_escalation_reconcile"` and `"operator_escalation_reconcile_record"` spans, the `INFO` and `WARN` structured outcome events, and the setting-named events (`"timing_policy.lease_duration_millis"`, `"repetition_policy"`, and `"declaration.max_scan_batch_records"`) exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`).
//!     Those tests hold zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, and zero local capture harness or serialization lock.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and function mock in `mock.rs` (adding zero mock variants to `OperatorEscalationIdentifier` or `IdempotencyStoreIdentifier` and zero `unsafe`, `unwrap`, `expect`, or `panic!` in library targets):
//!   - Collaborator and parameter builders: `OperatorEscalationReconcileMemberOverrides` (`Default`) and `build_operator_escalation_reconcile_member` (taking handed `port: SharedOperatorEscalationPort` ahead of `overrides` and defaulting `declaration` to `OperatorEscalationIdentifier::Ipc.canonical_declaration()` carrying `BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)`), `OperatorEscalationReconcileDepsOverrides` (`Default`) and `build_operator_escalation_reconcile_deps` (wiring a default `IdempotencyStorePortSubstitute` instance), and `OperatorEscalationReconcileParamsOverrides` (`Default`) and `build_operator_escalation_reconcile_params`.
//!   - Execution-context, digest-witness, and request builders: `EscalationReconcileExecutionContextOverrides` (`Default`) and `build_escalation_reconcile_execution_context`, `EscalationDigestKeyMaterialOverrides` (`Default`) and `build_escalation_digest_key_material`, `SingleEscalationReconcileRequestOverrides` (`Default`) and `build_single_escalation_reconcile_request`, `LapsedEscalationBatchReconcileRequestOverrides` (`Default`) and `build_lapsed_escalation_batch_reconcile_request`, `build_operator_escalation_reconcile_request`, and `OperatorEscalationReconcilePayloadOverrides` (`Default`) and `build_operator_escalation_reconcile_payload`.
//!   - Outcome, error, and function-mock builders: `SettledEscalationReplayRecordOverrides` (`Default`) and `build_settled_escalation_replay_record`, `CommittedEscalationReceiptRecordOverrides` (`Default`) and `build_committed_escalation_receipt_record`, `NoEffectEscalationSettledRecordOverrides` (`Default`) and `build_no_effect_escalation_settled_record`, `PendingEscalationRetryRecordOverrides` (`Default`) and `build_pending_escalation_retry_record`, `build_escalation_record_reconcile_outcome`, `LapsedEscalationBatchReconcileReportOverrides` (`Default`) and `build_lapsed_escalation_batch_reconcile_report`, `build_operator_escalation_reconcile_success_return`, `build_operator_escalation_reconcile_protocol_error`, `build_operator_escalation_reconcile_error_return`, and production-typed `mock_reconcile_operator_escalation` implementing `ReconcileOperatorEscalationFn` with zero extra parameters and zero call-recording state.
//!
//! Branches (`OperatorEscalationAbsentSinkPolicy::name`, `OperatorEscalationReconcileMode::name`, `EscalationReconcileResolutionKind::name`, `EscalationDescriptorConflictField::name`, and `ReconciledReceiptViolationKind::name`):
//! - `BRANCH-RECONCILE-ENUM-SPELLING`: Condition: `self` is any closed variant of `OperatorEscalationAbsentSinkPolicy`, `OperatorEscalationReconcileMode`, `EscalationReconcileResolutionKind`, `EscalationDescriptorConflictField`, or `ReconciledReceiptViolationKind`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`OperatorEscalationReconcileRequest::mode`, `EscalationRecordReconcileOutcome::resolution_kind`, `EscalationRecordReconcileOutcome::stage_key`, and `OperatorEscalationReconcileSuccessReturn::mode`):
//! - `BRANCH-RECONCILE-UNION-PROJECTIONS`: Condition: `self` is any closed arm of `OperatorEscalationReconcileRequest` (`SingleKey` or `LapsedBatch`), `EscalationRecordReconcileOutcome` (`SettledReplay`, `ReceiptCommitted`, `NoEffectSettled`, or `RetryPending`), or `OperatorEscalationReconcileSuccessReturn` (`SingleKey` or `LapsedBatch`).
//!   Decision: exhaustive `match` with zero wildcard arms projects `mode(&self)` onto `OperatorEscalationReconcileMode`, `resolution_kind(&self)` onto `EscalationReconcileResolutionKind`, and `stage_key(&self)` onto the carried record's `StageIdempotencyKey`. Dependency: none.
//!   Outcome: returns `OperatorEscalationReconcileMode`, `EscalationReconcileResolutionKind`, or `StageIdempotencyKey` by copy.
//!
//! Branches (`OperatorEscalationReconcileMember::fmt`, `EscalationDigestKeyMaterial::fmt`, and `OperatorEscalationReconcilePayload::fmt` for `std::fmt::Debug`):
//! - `BRANCH-MEMBER-DEBUG-METADATA-ONLY`: Condition: `OperatorEscalationReconcileMember` (including inside `OperatorEscalationReconcileDeps`), `EscalationDigestKeyMaterial`, or `OperatorEscalationReconcilePayload` is formatted through `std::fmt::Debug`.
//!   Decision: formats `declaration` alone on `OperatorEscalationReconcileMember` (omitting opaque `dyn IOperatorEscalationPort` state) and formats `EscalationDigestKeyMaterial` via `SecretWrapper`'s form-descriptor-only `Debug` alongside `digest_key.len()` and `transcript_context.len()` byte-length metadata without exposing raw secret, digest-key, or transcript bytes.
//!   Dependency: `std::fmt::Formatter::debug_struct`, `OperatorEscalationMemberDeclaration::fmt`, and `SecretWrapper::fmt`.
//!   Outcome: writes secret-free metadata- and form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`OperatorEscalationReconcileProtocolError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-PROTOCOL-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed `OperatorEscalationReconcileProtocolError` variant is formatted through `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms renders a deterministic secret-free message from canonical `.name()` spellings, `StageIdempotencyKey` scope and issue-timestamp metadata, `FencingToken::sequence()`, numeric bounds, or secret-free upstream `Display` implementations (`XA-04`), while `Error::source` returns `Some(source)` on `AlertDigestCalculation`, `IdempotencyPrimitive`, `StoreDeclaration`, and `SettledReceiptDecode` and `None` on locally originated invariant variants.
//!   Dependency: closed identifier `.name()` methods across [`crate::declaration`], [`idempotency_store_port::declaration`], and [`boundary_wrappers::idempotency_primitives`], `StageIdempotencyKey::scope_kind`, `StageIdempotencyKey::issued_at_unix_millis`, `FencingToken::sequence`, and upstream `Display` implementations.
//!   Outcome: writes the secret-free diagnostic message returning `std::fmt::Result` from `Display::fmt` and returns `Option<&(dyn std::error::Error + 'static)>` from `Error::source`.
//!
//! Branches (`OperatorEscalationReconcileErrorReturn::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-RECONCILE-ERROR-DISPLAY-AND-SOURCE`: Condition: `self` is any closed `OperatorEscalationReconcileErrorReturn` arm (`IdempotencyStore`, `OperatorEscalation`, `Composition`, or `Protocol`) formatted through `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms delegates `Display::fmt` to the unchanged inner error's secret-free `Display` implementation and returns `Some(inner)` as `&(dyn std::error::Error + 'static)` from `Error::source` across all four arms so callers recover `IdempotencyStoreError`, `OperatorEscalationError`, `OperatorEscalationCompositionRefusal`, or `OperatorEscalationReconcileProtocolError` intact by reference.
//!   Dependency: `IdempotencyStoreError::fmt`, `OperatorEscalationError::fmt`, `OperatorEscalationCompositionRefusal::fmt`, and `OperatorEscalationReconcileProtocolError::fmt`.
//!   Outcome: writes the inner error's secret-free message returning `std::fmt::Result` and returns `Some(&(dyn std::error::Error + 'static))` from `Error::source`.
//!
//! Branches (`reconcile_operator_escalation`):
//! - `BRANCH-RECONCILE-UNSELECTED-ESCALATION-MEMBER@v2`: Condition: `deps.escalation_members.get(&params.escalation_identifier)` returns `None`, or returns `Some(member)` with `member.declaration.identifier() != params.escalation_identifier`.
//!   Decision: refuses dispatch ahead of store or port I/O, constructs `OperatorEscalationError::new` over `OperatorEscalationTypedFailure::UnselectedIdentifier { identifier: params.escalation_identifier }` with `params.degraded_dependency` and `params.recovery_action`, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) inside `"operator_escalation_reconcile"`.
//!   Dependency: `BTreeMap::get`, `OperatorEscalationMemberDeclaration::identifier`, and `OperatorEscalationError::new`.
//!   Outcome: returns a ready future resolving to `Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(error)))` (`OperatorEscalationDisposition::PreEffectFailure`, `OperatorEscalationRefusalDetail::UnselectedIdentifier { identifier: params.escalation_identifier }`).
//! - `BRANCH-RECONCILE-ZERO-START-TIMESTAMP@v2`: Condition: `params.escalation_identifier` resolves to a matching `member`, and `payload.execution_context.reconcile_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: rejects uninitialized zero caller clock timestamp ahead of acceptance or store invocation and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`). Dependency: none.
//!   Outcome: returns a ready future resolving to `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::ZeroStartTimestamp))`.
//! - `BRANCH-RECONCILE-STAGE-COMPOSITION-REFUSAL@v2`: Condition: member selection and start-timestamp checks pass, and either `SingleKey.stage_key.scope_kind()` conflicts with `payload.upstream_descriptors` (`key_scope_kind == Some(other_scope)`) or baseline `accept_operator_escalation` over `(member.declaration, params.escalation_plan_params, OperatorEscalationFinalityMode::Resumable, params.finality_order_context, params.repetition_policy)` and `(params.escalation_plan_params.expected_alert_form(), target_upstream_descriptors)` returns `Err(composition_refusal)`.
//!   Decision: fails closed on conflicting `KeyScope` descriptors or non-admitted `Resumable` ordering, unadmitted `MayRepeatAfterCrash` repetition, unsupported plan alert form, or incompatible upstream descriptors ahead of store I/O, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `StageIdempotencyKey::scope_kind`, `OperatorEscalationPlanParams::expected_alert_form`, and `accept_operator_escalation`.
//!   Outcome: returns a ready future resolving to `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors { field_name: EscalationDescriptorConflictField::KeyScope }))` or `Err(OperatorEscalationReconcileErrorReturn::Composition(composition_refusal))`.
//! - `BRANCH-RECONCILE-RETRY-ALERT-SLOT-FORM-REFUSAL@v2`: Condition: baseline stage acceptance returns `Ok(accepted_forms)`, `SingleKey.retry_alert` is `Some(alert_product)` (or `LapsedBatch.retry_alerts_by_key` holds `(alert_key, alert_product)` visited in ascending `BTreeMap` key order), and pre-decode `accept_operator_escalation` over `OperatorEscalationAcceptancePayload { incident_alert_form: alert_product.form_descriptor(), upstream_descriptors: None }` returns `Err(_)`.
//!   Decision: refuses the unaccepted or plan-mismatched `OperatorEscalationInputSlot::IncidentAlert` form descriptor before decoding canonical payload bytes or calling `call_idempotency_store`, seals `OperatorEscalationTypedFailure::ReceiptFormRefusal { expected_slot: OperatorEscalationInputSlot::IncidentAlert, received_form: alert_product.form_descriptor(), member_identifier: Some(params.escalation_identifier) }` via `OperatorEscalationError::new`, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `OperatorEscalationAlertProduct::form_descriptor`, `accept_operator_escalation`, and `OperatorEscalationError::new`.
//!   Outcome: returns a ready future resolving to `Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(error)))` (`OperatorEscalationDisposition::ValueRefusal`, `OperatorEscalationRefusalDetail::ReceiptFormRefusal`).
//! - `BRANCH-RECONCILE-RETRY-ALERT-DECODE-REFUSAL@v2`: Condition: pre-decode slot-form acceptance passes on a supplied `retry_alert`, and `alert_product.decode_receipt(OperatorEscalationAlertProductReceiptParams { accepted_form: accepted_forms.accepted_alert_form })` returns `Err(decode_error)`.
//!   Decision: preserves `decode_error` (`OperatorEscalationDeclarationError`) unchanged inside `OperatorEscalationTypedFailure::MemberSource` under `OperatorEscalationDisposition::ValueRefusal` via `OperatorEscalationError::new` ahead of store I/O, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `OperatorEscalationAlertProduct::decode_receipt` and `OperatorEscalationError::new`.
//!   Outcome: returns a ready future resolving to `Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(error)))` (`OperatorEscalationDisposition::ValueRefusal`, `MemberSource` downcastable to `OperatorEscalationDeclarationError`).
//! - `BRANCH-RECONCILE-UPSTREAM-DESCRIPTOR-CONFLICT-OR-REFUSAL@v2`: Condition: `alert_product.decode_receipt` returns `Ok(alert_view)` (or `LapsedBatch` projects key-scope and deduplication descriptors from `LapsedStageLeaseSummary`), and either merging projected `EscalationUpstreamDescriptorBindings` with `payload.upstream_descriptors` finds disagreeing `Some(_)` values on any `EscalationDescriptorConflictField` or `accept_operator_escalation` over `Some(merged_bindings)` returns `Err(composition_refusal)`.
//!   Decision: rejects contradictory upstream descriptor attachments (`ConflictingUpstreamDescriptors`) or post-projection composition refusals (`Composition`) prior to reclaiming or mutating the durable record, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `OperatorEscalationAlertView::diagnostic`, `MerkleRoot::scheme_id`, `Caip2ChainId::namespace`, `PrincipalId::form_descriptor`, `EntitlementId::form_descriptor`, `HandshakeKeyCommitment::form_descriptor`, and `accept_operator_escalation`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors { field_name }))` or `Err(OperatorEscalationReconcileErrorReturn::Composition(composition_refusal))`.
//! - `BRANCH-RECONCILE-RETRY-ALERT-KEY-OR-DIGEST-MISMATCH@v2`: Condition: a supplied `retry_alert` passes `decode_receipt` and upstream descriptor acceptance, and either `alert_view.diagnostic().idempotency_key != target_stage_key` or `payload.digest_witness` is `Some(witness)` where `alert_product.keyed_digest(ProductKeyedDigestParams { secret: &witness.key_secret, digest_key: &witness.digest_key, context: &witness.transcript_context })` / `InputFingerprint::try_new` fails or (`SingleKey.expected_fingerprint == Some(expected_fp)` and `computed_fingerprint != expected_fp`).
//!   Decision: refuses key-divergent or digest-mismatched retry alerts before touching the durable store without exposing raw secret bytes (mapping `AlertStageKeyMismatch`, `AlertDigestCalculation`, `IdempotencyPrimitive`, or `AlertDigestFingerprintMismatch { expected_fingerprint: expected_fp, computed_fingerprint }`), and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `OperatorEscalationAlertProduct::keyed_digest` and `InputFingerprint::try_new`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::Protocol(...))`.
//! - `BRANCH-RECONCILE-BATCH-SCAN-STORE-ERROR-OR-MISMATCH@v2`: Condition: pre-store checks pass on `OperatorEscalationReconcileRequest::LapsedBatch(batch_req)`, and `call_idempotency_store` invoked with `IdempotencyStoreOperationSlotForms::ListLapsedRecords { table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes, max_records: batch_req.batch_limit }` and `IdempotencyStoreInput::ListLapsedRecords` returns `Err(store_error)` or returns `Ok(other_output)` other than `IdempotencyStoreOutput::LapsedRecordsListed`.
//!   Decision: propagates `store_error` unchanged inside `OperatorEscalationReconcileErrorReturn::IdempotencyStore` or fails closed with `UnexpectedStoreOutput` on a non-`LapsedRecordsListed` store response, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `IdempotencyStoreOperationSlotForms::to_input_form` and `call_idempotency_store`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(Box::new(store_error)))` or `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput { expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords, actual_operation }))`.
//! - `BRANCH-RECONCILE-BATCH-ENTRY-INVARIANT-REFUSAL@v2`: Condition: `ListLapsedRecords` returns `Ok(IdempotencyStoreOutput::LapsedRecordsListed(listed))`, and an entry in `listed.entries` is `LapsedRecordEntry::SagaRun(saga_summary)`, is `LapsedRecordEntry::StageLease(stage_summary)` carrying non-empty `stage_summary.custodied_slot_summaries`, or has a pre-computed `retry_alerts_by_key` `computed_fingerprint != stage_summary.input_fingerprint`.
//!   Decision: refuses cross-table `SagaRun` entries (`UnexpectedSagaEntryInStageScan`), unexpected single-use custody slots (`UnexpectedSingleUseCustody`), or retry-alert digest mismatches against `stage_summary.input_fingerprint` (`AlertDigestFingerprintMismatch { expected_fingerprint: stage_summary.input_fingerprint, computed_fingerprint }`) ahead of `ResumeStageByKey`, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`). Dependency: none.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::UnexpectedSagaEntryInStageScan { run_key }))`, `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody { stage_key, slot_count }))`, or `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::AlertDigestFingerprintMismatch { expected_fingerprint, computed_fingerprint }))`.
//! - `BRANCH-RECONCILE-RESUME-STORE-ERROR-PROPAGATED@v2`: Condition: per-record pre-store checks pass for `stage_key`, and `call_idempotency_store` invoked with `IdempotencyStoreOperationSlotForms::ResumeStageByKey` (empty `custodied_input_slots` and slot-`0` `MultiUseOutputCustodyMode::PublicCanonical` `expected_outcome_form`) and `ResumeStageByKeyRequest { stage_key, expected_fingerprint: effective_expected_fingerprint, expected_outcome_form: None }` (`single_req.expected_fingerprint.or(computed_fingerprint)` on `SingleKey`, or `Some(stage_summary.input_fingerprint)` on `LapsedBatch`) returns `Err(store_error)` or returns `Ok(other_output)` other than `IdempotencyStoreOutput::StageResumedOrReplay`.
//!   Decision: propagates `store_error` (`LiveLeaseConflict`, `RecordNotFound`, `KeyPayloadMismatch`, `ReplayedFailure`, `ReceiptFormRefusal`, or store `MemberSource`) unchanged inside `OperatorEscalationReconcileErrorReturn::IdempotencyStore` without calling `IOperatorEscalationPort::reconcile_incident`, or fails closed with `UnexpectedStoreOutput` on a non-`StageResumedOrReplay` store output, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `OutcomeOutputSlotDeclaration::from_valid_slot`, `IdempotencyOutcomeRecordForm::from_single_output_slot`, `IdempotencyStoreOperationSlotForms::to_input_form`, and `call_idempotency_store`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(Box::new(store_error)))` or `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput { expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey, actual_operation }))`.
//! - `BRANCH-RECONCILE-SETTLED-REPLAY-OBSERVED-FAILURE@v2`: Condition: `ResumeStageByKey` returns `Ok(IdempotencyStoreOutput::StageResumedOrReplay(resumed_or_replay))` carrying `StageResumeDecision::SettledReplay(settled_replay)`, and `ObservedSettlementOutcomeRecord::classify(settled_replay.outcome_record)` yields `ClassifiedOutcomeRecord::ObservedSettlement(observed_record)`.
//!   Decision: narrows `observed_record.into_record().envelope().clone().into_narrowing()` into `SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome)`, constructs `OperatorEscalationError::new` over `OperatorEscalationTypedFailure::ReplayedFailure { disposition: OperatorEscalationReplayDisposition::ValueRefusal, outcome: observed_outcome, member_identifier: Some(params.escalation_identifier) }` with zero stored errors or error codes, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `ObservedSettlementOutcomeRecord::classify`, `ObservedSettlementOutcomeRecord::into_record`, `IdempotencyOutcomeRecord::envelope`, `SettlementOutcomeEnvelope::into_narrowing`, and `OperatorEscalationError::new`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(error)))` (`OperatorEscalationDisposition::ValueRefusal`, `OperatorEscalationRefusalDetail::ReplayedFailure`).
//! - `BRANCH-RECONCILE-SETTLED-REPLAY-INVALID-SLOT-OR-RECEIPT@v2`: Condition: `StageResumeDecision::SettledReplay(settled_replay)` classifies as `ClassifiedOutcomeRecord::OutputProducts(outcome_record)`, and `outcome_record.envelope().payload()` lacks a single `OutputSlotCustodyMode::PublicMultiUse` `SettledOutputSlot` at `slot_index == 0_u16`, its `OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES` (`193`-byte) `OperatorEscalationEncodingVersion::V1` frame fails wire-code/tag decoding, `OperatorEscalationReceiptProduct::try_new`, or `decode_receipt(accepted_forms.emitted_receipt_form)`, or the decoded `OperatorEscalationReceiptView` violates `idempotency_key == stage_key` or `alert_fingerprint == outcome_record.input_fingerprint()`.
//!   Decision: refuses corrupt or mismatched retained outcome payloads fail-closed (`SettledReplaySlotInvalid`, `IdempotencyPrimitive`, `SettledReceiptDecode`, or `ReconciledReceiptInvariantViolation`) without invoking `IOperatorEscalationPort::reconcile_incident`, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `SettlementOutcomeEnvelope::payload`, `SettledOutputSlot::slot_index`, `SettledOutputSlot::custody_mode`, `SettledOutputSlot::encoded_bytes`, `IdempotencyScopeKind::from_tag`, `StageIdempotencyKey::try_new`, `FencingToken::try_new`, `InputFingerprint::try_new`, `OperatorEscalationReceiptProduct::try_new`, and `OperatorEscalationReceiptProduct::decode_receipt`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::Protocol(...))`.
//! - `BRANCH-RECONCILE-SETTLED-REPLAY-SUCCESS@v2`: Condition: `StageResumeDecision::SettledReplay(settled_replay)` classifies as `ClassifiedOutcomeRecord::OutputProducts(outcome_record)` whose single `PublicMultiUse` slot `0` decodes into a valid `(accepted_forms.emitted_receipt_form, OperatorEscalationReceiptView)` matching `stage_key` and `outcome_record.input_fingerprint()`.
//!   Decision: normalizes `receipt_view.record_disposition` to `EscalationRecordDisposition::DeduplicatedReplay`, seals `acknowledgement_receipt` through `OperatorEscalationReceiptProduct::try_new` and `decode_receipt`, and constructs `EscalationRecordReconcileOutcome::SettledReplay(SettledEscalationReplayRecord)` without calling `IOperatorEscalationPort::reconcile_incident`, and emits the success outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `OperatorEscalationReceiptProduct::try_new`, `OperatorEscalationReceiptProduct::decode_receipt`, `IdempotencyOutcomeRecord::fencing_token`, and `IdempotencyOutcomeRecord::settled_at_unix_millis`.
//!   Outcome: yields `EscalationRecordReconcileOutcome::SettledReplay(SettledEscalationReplayRecord)` (resolving to `Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(Box::new(...)))` on `SingleKey`).
//! - `BRANCH-RECONCILE-RECLAIMED-UNEXPECTED-CUSTODY@v2`: Condition: `ResumeStageByKey` returns `StageResumeDecision::ReclaimedInFlight(resumed_stage)` carrying non-empty `resumed_stage.in_flight_custody_slots`.
//!   Decision: emits `"timing_policy.lease_duration_millis"` for the reclaimed lapsed lease, refuses unexpected single-use custody on an `operator-escalation-port` record before calling `IOperatorEscalationPort::reconcile_incident` or `SettleStageOutcome` (leaving durable store custody untouched), and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `RetentionAndLeasePolicy::lease_duration_millis`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody { stage_key, slot_count }))`.
//! - `BRANCH-RECONCILE-PORT-INCIDENT-ERROR-PROPAGATED@v2`: Condition: `StageResumeDecision::ReclaimedInFlight(resumed_stage)` has empty `in_flight_custody_slots`, and `member.port.reconcile_incident(ReconcileIncidentParams { plan_params: params.escalation_plan_params }, ReconcileIncidentPayload { idempotency_key: stage_key, fencing_token: resumed_stage.active_fencing_token, expected_alert_fingerprint: resumed_stage.recorded_fingerprint.composite_fingerprint(), retry_alert }).await` returns `Err(port_error)`.
//!   Decision: emits `"timing_policy.lease_duration_millis"` (and `"repetition_policy"` when `retry_alert` was `Some(_)`), preserves `port_error` (`OperatorEscalationError`) verbatim inside `OperatorEscalationReconcileErrorReturn::OperatorEscalation` without writing a store outcome record, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `InputFingerprintRecord::composite_fingerprint` and `IOperatorEscalationPort::reconcile_incident`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(port_error)))` unchanged.
//! - `BRANCH-RECONCILE-PORT-RECEIPT-CONFORMANCE-REFUSAL@v2`: Condition: `member.port.reconcile_incident(...).await` returns `Ok(ReconcileIncidentOutput { recorded_receipt: Some(receipt_product) })`, and `receipt_product.form_descriptor() != accepted_forms.emitted_receipt_form`, `receipt_product.decode_receipt(OperatorEscalationReceiptProductReceiptParams { accepted_form: accepted_forms.emitted_receipt_form })` returns `Err(decode_error)`, `receipt_view.idempotency_key != stage_key`, `receipt_view.alert_fingerprint != resumed_stage.recorded_fingerprint.composite_fingerprint()`, (`!had_retry_alert` and `receipt_view.record_disposition == EscalationRecordDisposition::NewlyRecorded`), or (`receipt_view.record_disposition == EscalationRecordDisposition::NewlyRecorded` and `receipt_view.fencing_token != resumed_stage.active_fencing_token`).
//!   Decision: refuses non-conformant adapter acknowledgement receipts fail-closed (`ReconciledReceiptInvariantViolation` or `SettledReceiptDecode`) ahead of `SettleStageOutcome`, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `OperatorEscalationReceiptProduct::form_descriptor` and `OperatorEscalationReceiptProduct::decode_receipt`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::Protocol(...))`.
//! - `BRANCH-RECONCILE-RECEIPT-SETTLE-STORE-ERROR@v2`: Condition: `reconcile_incident` returns a conformant `Some(receipt_product)` (`receipt_view`), and framing `SettledOutputSlot` / `SettlementOutcomeEnvelope` / `IdempotencyOutcomeRecord` fails or `call_idempotency_store` (`SettleStageOutcome` with `SettlementOutcomeRecordVersion::V1` and `OutputProducts` slot `0` `PublicCanonical` under `resumed_stage.active_fencing_token`) returns `Err(store_error)` or a non-`StageOutcomeSettled` `IdempotencyStoreOutput`.
//!   Decision: surfaces `IdempotencyPrimitive`, `StoreDeclaration`, `IdempotencyStore(Box::new(store_error))` unchanged (including `SupersededFencingToken` or store `MemberSource`), or `UnexpectedStoreOutput`, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `SettledOutputSlot::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(Box::new(store_error)))` or `Err(OperatorEscalationReconcileErrorReturn::Protocol(...))`.
//! - `BRANCH-RECONCILE-RECEIPT-COMMITTED-SUCCESS@v2`: Condition: `reconcile_incident` returns a conformant `Some(receipt_product)` (`receipt_view`), and `call_idempotency_store` (`SettleStageOutcome` with `SettlementOutcomePayload::OutputProducts` under `resumed_stage.active_fencing_token`) returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_response))`.
//!   Decision: assembles `EscalationRecordReconcileOutcome::ReceiptCommitted(CommittedEscalationReceiptRecord)` binding `stage_key`, `active_fencing_token`, `previous_lapsed_token`, `settled_response.settled_at_unix_millis`, `settled_response.retention_expires_at_unix_millis`, `acknowledgement_receipt: receipt_product`, and `receipt_view`, and emits the success outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `SettledOutputSlot::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: yields `EscalationRecordReconcileOutcome::ReceiptCommitted(CommittedEscalationReceiptRecord)` (resolving to `Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(Box::new(...)))` on `SingleKey`).
//! - `BRANCH-RECONCILE-MISSING-RECEIPT-AFTER-RETRY-REFUSAL@v2`: Condition: `had_retry_alert` is `true` (`retry_alert` was `Some(_)`), and `member.port.reconcile_incident(...).await` returns `Ok(ReconcileIncidentOutput { recorded_receipt: None })`.
//!   Decision: rejects the violated retry-delivery post-condition (`MissingReceiptAfterRetry`) without settling the store record, and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `IOperatorEscalationPort::reconcile_incident`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::MissingReceiptAfterRetry { identifier: params.escalation_identifier, stage_key, fencing_token: resumed_stage.active_fencing_token }))`.
//! - `BRANCH-RECONCILE-AWAIT-RETRY-PENDING-SUCCESS@v2`: Condition: `had_retry_alert` is `false` (`retry_alert` was `None`), `member.port.reconcile_incident(...).await` returns `Ok(ReconcileIncidentOutput { recorded_receipt: None })`, and `params.absent_sink_policy` is `OperatorEscalationAbsentSinkPolicy::AwaitRetry`.
//!   Decision: leaves the reclaimed `Resumable` stage lease active under `resumed_stage.active_fencing_token` awaiting `retry_alert: Some(_)` completion, constructs `EscalationRecordReconcileOutcome::RetryPending(PendingEscalationRetryRecord)` carrying `resumed_stage.lease_expires_at_unix_millis`, `resumed_stage.recorded_fingerprint.composite_fingerprint()`, and `member.declaration.crash_repetition()`, and emits the success outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `IOperatorEscalationPort::reconcile_incident` and `OperatorEscalationMemberDeclaration::crash_repetition`.
//!   Outcome: yields `EscalationRecordReconcileOutcome::RetryPending(PendingEscalationRetryRecord)` (resolving to `Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(Box::new(...)))` on `SingleKey`).
//! - `BRANCH-RECONCILE-CRASH-REPEATING-NO-EFFECT-REFUSAL@v2`: Condition: `had_retry_alert` is `false`, `member.port.reconcile_incident(...).await` returns `Ok(ReconcileIncidentOutput { recorded_receipt: None })`, `params.absent_sink_policy` is `OperatorEscalationAbsentSinkPolicy::SettleNoEffect`, and `member.declaration.crash_repetition()` is `EscalationCrashRepetition::MayRepeatAfterCrash`.
//!   Decision: refuses to settle `ObservedSettlementFactKind::NoEffectObserved` when the non-deduplicating external sink cannot prove no effect occurred (`CrashRepeatingNoEffectUnprovable`), and emits the error outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `OperatorEscalationMemberDeclaration::crash_repetition`.
//!   Outcome: resolves to `Err(OperatorEscalationReconcileErrorReturn::Protocol(OperatorEscalationReconcileProtocolError::CrashRepeatingNoEffectUnprovable { identifier: params.escalation_identifier, stage_key, fencing_token: resumed_stage.active_fencing_token }))`.
//! - `BRANCH-RECONCILE-NO-EFFECT-SETTLED-SUCCESS@v2`: Condition: `had_retry_alert` is `false`, `member.port.reconcile_incident(...).await` returns `Ok(ReconcileIncidentOutput { recorded_receipt: None })`, `params.absent_sink_policy` is `OperatorEscalationAbsentSinkPolicy::SettleNoEffect`, and `member.declaration.crash_repetition()` is `EscalationCrashRepetition::KeyDeduplicated`.
//!   Decision: constructs data-only `ObservedServiceSettlement` (`ObservedSettlementFactKind::NoEffectObserved`, zero stored errors or error codes), `SettlementOutcomeEnvelope`, and `IdempotencyOutcomeRecord` under `resumed_stage.active_fencing_token`, commits settlement via `call_idempotency_store` (`SettleStageOutcome` over `IdempotencyOutcomeRecordForm::from_observed_settlement_form` for `Some(ObservedSettlementFactKind::NoEffectObserved)`), surfacing any store error or mismatched output unchanged, constructs `EscalationRecordReconcileOutcome::NoEffectSettled(NoEffectEscalationSettledRecord)`, and emits the success outcome `tracing` event, or the error outcome `tracing` event on a settlement failure (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`).
//!   Dependency: `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, and `call_idempotency_store`.
//!   Outcome: yields `EscalationRecordReconcileOutcome::NoEffectSettled(NoEffectEscalationSettledRecord)` (resolving to `Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(Box::new(...)))` on `SingleKey`, or propagating `Err(OperatorEscalationReconcileErrorReturn)` on `SettleStageOutcome` failure).
//! - `BRANCH-RECONCILE-LAPSED-BATCH-COMPLETION-SUCCESS@v2`: Condition: `payload.request` is `OperatorEscalationReconcileRequest::LapsedBatch(batch_req)`, `ListLapsedRecords` returned `Ok(IdempotencyStoreOutput::LapsedRecordsListed(listed))`, and every `LapsedRecordEntry::StageLease` in `listed.entries` (including an empty `0`-entry batch) resolves cleanly to an `EscalationRecordReconcileOutcome`.
//!   Decision: emits `"declaration.max_scan_batch_records"` when `listed.entries.len() == usize::from(batch_req.batch_limit)`, emits the success outcome `tracing` event (every stated event verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`), and returns `LapsedEscalationBatchReconcileReport` preserving `listed.observed_at_unix_millis`, ascending `reconciled_records`, and `listed.next_cursor`.
//!   Dependency: `call_idempotency_store`.
//!   Outcome: resolves to `Ok(OperatorEscalationReconcileSuccessReturn::LapsedBatch(LapsedEscalationBatchReconcileReport))`.
//!
//! Branches (canonical closed-set and ordered-record ordering across `OperatorEscalationAbsentSinkPolicy`, `OperatorEscalationReconcileMode`, `EscalationReconcileResolutionKind`, `EscalationDescriptorConflictField`, `ReconciledReceiptViolationKind`, `OperatorEscalationReconcileParams`, and `EscalationReconcileExecutionContext`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `OperatorEscalationAbsentSinkPolicy::ALL`, `OperatorEscalationReconcileMode::ALL`, `EscalationReconcileResolutionKind::ALL`, `EscalationDescriptorConflictField::ALL`, `ReconciledReceiptViolationKind::ALL`, `OperatorEscalationReconcileParams`, and `EscalationReconcileExecutionContext` values are compared through `PartialOrd` or `Ord` or collected into `BTreeSet` / `BTreeMap`.
//!   Decision: derived `Ord` orders every closed-set `ALL` slice in strictly ascending declaration order and orders `OperatorEscalationReconcileParams` and `EscalationReconcileExecutionContext` deterministically across fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending and `BTreeSet` iteration reproducing each `ALL` slice.

mod descriptor_projection;
mod engine;
mod intake_validation;
mod interface;
mod interface_enums;
mod interface_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outcomes;
mod receipt_frame;
mod settlement;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_alert_validation;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_intake_and_projection;
#[cfg(test)]
mod test_lapsed_batch;
#[cfg(test)]
mod test_reclaimed_and_settlement;
#[cfg(test)]
mod test_replay_and_resume;
#[cfg(test)]
mod test_seed;
#[cfg(test)]
mod test_settlement_and_absent_sink;
mod types_impl;

use tracing::Instrument;

use self::engine::execute_reconcile;

pub use self::interface::{
    CommittedEscalationReceiptRecord, EscalationDescriptorConflictField,
    EscalationDigestKeyMaterial, EscalationReconcileExecutionContext,
    EscalationReconcileResolutionKind, EscalationRecordReconcileOutcome,
    LapsedEscalationBatchReconcileReport, LapsedEscalationBatchReconcileRequest,
    NoEffectEscalationSettledRecord, OperatorEscalationAbsentSinkPolicy,
    OperatorEscalationReconcileDeps, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileFuture, OperatorEscalationReconcileMember,
    OperatorEscalationReconcileMemberMap, OperatorEscalationReconcileMode,
    OperatorEscalationReconcileParams, OperatorEscalationReconcilePayload,
    OperatorEscalationReconcileProtocolError, OperatorEscalationReconcileRequest,
    OperatorEscalationReconcileReturn, OperatorEscalationReconcileSuccessReturn,
    PendingEscalationRetryRecord, ReconcileOperatorEscalationFn, ReconciledReceiptViolationKind,
    SettledEscalationReplayRecord, SharedOperatorEscalationPort, SingleEscalationReconcileRequest,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CommittedEscalationReceiptRecordOverrides, EscalationDigestKeyMaterialOverrides,
    EscalationReconcileExecutionContextOverrides, LapsedEscalationBatchReconcileReportOverrides,
    LapsedEscalationBatchReconcileRequestOverrides, NoEffectEscalationSettledRecordOverrides,
    OperatorEscalationReconcileDepsOverrides, OperatorEscalationReconcileMemberOverrides,
    OperatorEscalationReconcileParamsOverrides, OperatorEscalationReconcilePayloadOverrides,
    PendingEscalationRetryRecordOverrides, SettledEscalationReplayRecordOverrides,
    SingleEscalationReconcileRequestOverrides, build_committed_escalation_receipt_record,
    build_escalation_digest_key_material, build_escalation_reconcile_execution_context,
    build_escalation_record_reconcile_outcome, build_lapsed_escalation_batch_reconcile_report,
    build_lapsed_escalation_batch_reconcile_request, build_no_effect_escalation_settled_record,
    build_operator_escalation_reconcile_deps, build_operator_escalation_reconcile_error_return,
    build_operator_escalation_reconcile_member, build_operator_escalation_reconcile_params,
    build_operator_escalation_reconcile_payload,
    build_operator_escalation_reconcile_protocol_error,
    build_operator_escalation_reconcile_request,
    build_operator_escalation_reconcile_success_return, build_pending_escalation_retry_record,
    build_settled_escalation_replay_record, build_single_escalation_reconcile_request,
    mock_reconcile_operator_escalation,
};

/// Reconciles one targeted stage key or a bounded batch of lapsed `resumable` operator-escalation leases over [`idempotency_store_port::call::call_idempotency_store`] and [`crate::port::IOperatorEscalationPort::reconcile_incident`] (`XA-03@v2`, `XA-04@v3`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-UNSELECTED-ESCALATION-MEMBER, BRANCH-RECONCILE-ZERO-START-TIMESTAMP
/// // Contract: reconcile_operator_escalation refuses unselected escalation members with PreEffectFailure UnselectedIdentifier and rejects zero caller start timestamps with Protocol(ZeroStartTimestamp) ahead of store or port I/O.
/// // Arrange: empty escalation_members deps for unselected check, wired member deps with zero reconcile_started_at_unix_millis for timestamp check, and valid HostOnly UnresolvableLease params.
/// // Act: invoke reconcile_operator_escalation on both fixtures and poll the returned Send futures.
/// // Assert: unselected member returns OperatorEscalation(UnselectedIdentifier { Ipc }) and zero start timestamp returns Protocol(ZeroStartTimestamp).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use operator_escalation_port::acceptance::{
///     EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
/// };
/// use operator_escalation_port::declaration::{
///     DegradedDependencyKind, EscalationProtocolProfile, OperatorEscalationIdentifier,
///     OperatorEscalationIncidentKind, OperatorEscalationPlanParams, OperatorRecoveryAction,
/// };
/// use operator_escalation_port::error::{
///     OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
/// };
/// use operator_escalation_port::port::{
///     EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
///     IOperatorEscalationPort, ReconcileIncidentFuture, ReconcileIncidentOutput,
///     ReconcileIncidentParams, ReconcileIncidentPayload,
/// };
/// use operator_escalation_port::reconcile::{
///     EscalationReconcileExecutionContext, OperatorEscalationAbsentSinkPolicy,
///     OperatorEscalationReconcileDeps, OperatorEscalationReconcileErrorReturn,
///     OperatorEscalationReconcileFuture, OperatorEscalationReconcileMember,
///     OperatorEscalationReconcileMemberMap, OperatorEscalationReconcileParams,
///     OperatorEscalationReconcilePayload, OperatorEscalationReconcileProtocolError,
///     OperatorEscalationReconcileRequest, SingleEscalationReconcileRequest,
///     reconcile_operator_escalation,
/// };
///
/// struct ProbePort;
///
/// impl IOperatorEscalationPort for ProbePort {
///     fn escalate_incident<'a>(
///         &'a self,
///         _params: EscalateIncidentParams,
///         _payload: EscalateIncidentPayload,
///     ) -> EscalateIncidentFuture<'a> {
///         Box::pin(async { unreachable!("not called in pre-store check") })
///     }
///
///     fn reconcile_incident<'a>(
///         &'a self,
///         _params: ReconcileIncidentParams,
///         _payload: ReconcileIncidentPayload,
///     ) -> ReconcileIncidentFuture<'a> {
///         Box::pin(async {
///             Ok(ReconcileIncidentOutput {
///                 recorded_receipt: None,
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let store_plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "stage.escalation.doc".to_owned(),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(
///         RetentionAndLeasePolicyConstructorParams {
///             lease_duration_millis: 5_000,
///             retention_duration_millis: 60_000,
///         },
///     )?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///     additional_operations: BTreeSet::from([
///         IdempotencyStoreOperationKind::SettleStageOutcome,
///         IdempotencyStoreOperationKind::ListLapsedRecords,
///     ]),
/// });
/// let params = OperatorEscalationReconcileParams {
///     escalation_identifier: OperatorEscalationIdentifier::Ipc,
///     escalation_plan_params: OperatorEscalationPlanParams {
///         expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
///         expected_protocol_profile: EscalationProtocolProfile::HostOnly,
///     },
///     finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
///     repetition_policy: EscalationStageRepetitionPolicy::KeyDeduplicatedOnly,
///     absent_sink_policy: OperatorEscalationAbsentSinkPolicy::AwaitRetry,
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     store_identifier: IdempotencyStoreIdentifier::Redb,
///     store_plan_params,
/// };
/// let empty_deps = OperatorEscalationReconcileDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     escalation_members: OperatorEscalationReconcileMemberMap::new(),
/// };
/// let wired_deps = OperatorEscalationReconcileDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     escalation_members: BTreeMap::from([(
///         OperatorEscalationIdentifier::Ipc,
///         OperatorEscalationReconcileMember {
///             declaration: OperatorEscalationIdentifier::Ipc.canonical_declaration(),
///             port: Arc::new(ProbePort),
///         },
///     )]),
/// };
/// let poll_now = |mut fut: OperatorEscalationReconcileFuture<'_>| {
///     let mut cx = Context::from_waker(Waker::noop());
///     match fut.as_mut().poll(&mut cx) {
///         Poll::Ready(val) => val,
///         Poll::Pending => panic!("ready future"),
///     }
/// };
///
/// // Act
/// let unselected_res = poll_now(reconcile_operator_escalation(
///     &empty_deps,
///     params.clone(),
///     OperatorEscalationReconcilePayload {
///         execution_context: EscalationReconcileExecutionContext {
///             run_key,
///             reconcile_started_at_unix_millis: 1_700_000_005_000,
///         },
///         request: OperatorEscalationReconcileRequest::SingleKey(
///             SingleEscalationReconcileRequest {
///                 stage_key,
///                 expected_fingerprint: None,
///                 retry_alert: None,
///             },
///         ),
///         upstream_descriptors: None,
///         digest_witness: None,
///     },
/// ));
/// let zero_ts_res = poll_now(reconcile_operator_escalation(
///     &wired_deps,
///     params,
///     OperatorEscalationReconcilePayload {
///         execution_context: EscalationReconcileExecutionContext {
///             run_key,
///             reconcile_started_at_unix_millis: 0,
///         },
///         request: OperatorEscalationReconcileRequest::SingleKey(
///             SingleEscalationReconcileRequest {
///                 stage_key,
///                 expected_fingerprint: None,
///                 retry_alert: None,
///             },
///         ),
///         upstream_descriptors: None,
///         digest_witness: None,
///     },
/// ));
///
/// // Assert
/// let expected_unselected = OperatorEscalationError::new(OperatorEscalationErrorParams {
///     failure: OperatorEscalationTypedFailure::UnselectedIdentifier {
///         identifier: OperatorEscalationIdentifier::Ipc,
///     },
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     idempotency_key: Some(run_key),
///     escalated_capability: None,
/// });
/// assert_eq!(
///     unselected_res,
///     Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(
///         Box::new(expected_unselected)
///     ))
/// );
/// assert_eq!(
///     zero_ts_res,
///     Err(OperatorEscalationReconcileErrorReturn::Protocol(
///         OperatorEscalationReconcileProtocolError::ZeroStartTimestamp
///     ))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_operator_escalation<'a>(
    deps: &'a OperatorEscalationReconcileDeps,
    params: OperatorEscalationReconcileParams,
    payload: OperatorEscalationReconcilePayload,
) -> OperatorEscalationReconcileFuture<'a> {
    Box::pin(async move {
        let reconcile_mode = payload.request.mode();
        let expected_alert_form = params.escalation_plan_params.expected_alert_form();
        let span = tracing::info_span!(
            "operator_escalation_reconcile",
            run_key_scope = payload.execution_context.run_key.scope_kind().name(),
            run_key_issued_at_unix_millis =
                payload.execution_context.run_key.issued_at_unix_millis(),
            stage_namespace = params.store_plan_params.namespace().as_str(),
            expected_alert_form = expected_alert_form.name(),
            reconcile_mode = reconcile_mode.name(),
            escalation_member = params.escalation_identifier.name(),
            store_member = params.store_identifier.name(),
        );

        execute_reconcile(deps, params, payload)
            .instrument(span)
            .await
            .map_err(|boxed| *boxed)
    })
}
