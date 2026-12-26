//! Lapsed-lease payment lock, delivery-gated release, and expiry-refund reconciliation entrypoint over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//!
//! This reconciliation folder sits in `payment-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`idempotency_store_port::call`] with zero concrete, adapter, vendor, wallet, RPC, DEX, or exchange-rate oracle dependencies (`BS28`) and zero direct operating-system clock, entropy, or storage reads.
//! It exposes `reconcile_payment_lease` as the family's crash-safe lapsed-lease reconciliation entrypoint invoked by retries and background completers (`XA-03`) to reclaim a lapsed `FencingToken` lease via `call_idempotency_store` (`ResumeStageByKey`), inspect external lock state via `IPaymentPort::inspect_lock_status`, settle or re-run `CreateLock`, `ReleaseOnDelivery`, or `RefundOnExpiry` under the reclaimed `FencingToken` via `IPaymentPort::invoke` (`PaymentCallEnvelope::ResumeByKey`, never re-supplying moved single-use `SignedIntentProduct` inputs), persist strictly data-only `OutputProducts` or `ObservedServiceSettlement` records via `call_idempotency_store` (`SettleStageOutcome`), recover unconsumed single-use `SignedIntentProduct` custody once by move on `NoEffectObserved`, and return structured escalation reasons for unresolvable states without falsely closing unsettled leases (`LC-05`, `LC-10`, `BS28`, `XA-03`).
//! Every lock, release, and refund reconciliation enforces `CAIP-19` `bytes64` `PaymentAssetId` membership (`BS28`), checked positive `CheckedPaymentAmount` bounds and published `PublishedLockExpiryWindow` ceilings (`LC-10`), `DeliveryStatementFormDescriptor` / `DeliveryProofFormDescriptor` delivery-gated release and `DeadlineLapsed` / `B_freeze` `FreezeCutover` expiry auto-refund rules (`LC-05`), and form-descriptor-only diagnostics carrying zero raw secret bytes (`KeyedDigest` / `PublicSingleUseMaterialKind::SignedIntent` / `SingleUseCommitReceipt` discipline across [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]).
//!
//! Requirements:
//! - `XA-03@v2`
//! - `LC-05@v2`
//! - `LC-10@v2`
//! - `BS28@v2`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across every closed enum's variants, zero production `Default` implementations, and zero per-function return wrappers):
//! - Named collaborator, map, direct two-arm return, `Send` future, and function-pointer aliases:
//!   - `SharedPaymentPort = std::sync::Arc<dyn IPaymentPort>` over `IPaymentPort` from [`crate::port`] and `PaymentReconcileMemberMap = std::collections::BTreeMap<PaymentIdentifier, PaymentReconcileRegisteredMember>` over `PaymentIdentifier` from [`crate::declaration`] (ordered `BTreeMap` rather than `HashMap` for deterministic member lookup and diagnostics).
//!   - `PaymentReconcileIdentifierAdmissionReturn = Result<PaymentReconcileEscalationReason, PaymentReconcileError>`.
//!   - `PaymentReconcileReturn = Result<PaymentReconcileOutcome, PaymentReconcileError>`, `PaymentReconcileFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = PaymentReconcileReturn> + Send + 'a>>`, and `ReconcilePaymentLeaseFn = for<'a> fn(&'a PaymentReconcileDeps, PaymentReconcileParams, PaymentReconcilePayload) -> PaymentReconcileFuture<'a>`, implemented by `pub fn reconcile_payment_lease<'a>(deps: &'a PaymentReconcileDeps, params: PaymentReconcileParams, payload: PaymentReconcilePayload) -> PaymentReconcileFuture<'a>`.
//! - Closed unresolvable-reconciliation identifier `PaymentReconcileEscalationReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `ALL` in strictly ascending derived `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> PaymentReconcileIdentifierAdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> PaymentReconcileIdentifierAdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `LockAttributesContradictPlan` (`"lock_attributes_contradict_plan"`, `1_u8`): observed external lock disagrees with `params.payment_plan_params.payment_asset_id` (`BS28`), falls outside `[params.min_payment_amount, params.max_payment_amount]` or disagrees with `payload.declared_amount` (`LC-10`), or carries an `expiry_window.duration_seconds()` exceeding `params.payment_plan_params.max_lock_expiry_window_seconds` (`LC-10`).
//!   - `SettlementTierBelowMinimum` (`"settlement_tier_below_minimum"`, `2_u8`): observed external lock matches plan asset, amount, and expiry bounds, but its `settled_tier` fails `SettlementTierIdentifier::satisfies_minimum(params.payment_plan_params.minimum_settlement_tier)` (`LC-05`).
//!   - `ExternalStateAdvancedPastLock` (`"external_state_advanced_past_lock"`, `3_u8`): `CreateLock` observed a terminal external lock (`ReleasedToSeller` or `RefundedToBuyer`) ahead of store settlement (`LC-05`, `XA-03`).
//!   - `PreconditionLockAbsent` (`"precondition_lock_absent"`, `4_u8`): `ReleaseOnDelivery` or `RefundOnExpiry` observed `PaymentLockLifecycleState::Absent` externally (`LC-05`, `LC-10`, `XA-03`).
//! - Four-slot reconciliation input types:
//!   - `PaymentReconcileRegisteredMember` (`Clone`, `Send + Sync + 'static`, metadata-only `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn IPaymentPort` or leaking adapter state; `pub declaration: PaymentMemberDeclaration`, `pub port: SharedPaymentPort`).
//!   - `PaymentReconcileDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `pub payment_members: PaymentReconcileMemberMap`, `pub idempotency_store: IdempotencyStoreCallDeps` from [`idempotency_store_port::call`]), holding solely the constructed `IPaymentPort` member entries and the `idempotency-store-port/call` dependency table with zero unused collaborator handles.
//!   - `PaymentReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub payment_plan_params: PaymentPlanParams`, `pub min_payment_amount: CheckedPaymentAmount`, `pub max_payment_amount: CheckedPaymentAmount`, `pub finality_wiring: PaymentStageFinalityWiring`, `pub idempotency_store_params: IdempotencyStoreCallParams`, `pub expected_outcome_form: IdempotencyOutcomeRecordForm`), pairing the admitted `payment-port` plan parameters, positive checked-amount bounds, and finality wiring from [`crate::declaration`] and [`crate::acceptance`] with the holder-scoped `IdempotencyStoreCallParams` from [`idempotency_store_port::call`] and multi-use `OutputProducts` `IdempotencyOutcomeRecordForm` from [`idempotency_store_port::declaration`].
//!   - `PaymentReconcilePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub execution_key: ExecutionStageIdempotencyKey`, `pub run_key: StageIdempotencyKey`, `pub lock_id: PaymentLockId`, `pub input_form: PaymentInputFormDescriptor`, `pub declared_amount: Option<CheckedPaymentAmount>`, `pub expected_fingerprint: Option<InputFingerprint>`, `pub observed_at_unix_seconds: u64`, `pub reconciled_at_unix_millis: u64`):
//!     Accepts narrowed non-`SagaRun` `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] so passing a run-level `SagaRun` key into stage reconciliation is unrepresentable by type, carries `run_key` for `IdempotencyCallExecutionContext`, carries key-only identifiers with zero re-supplied single-use `SignedIntentProduct` bytes, and accepts caller-injected clock timestamps (`observed_at_unix_seconds >= 1`, `reconciled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and `reconciled_at_unix_millis >= execution_key.issued_at_unix_millis()`).
//! - Direct `Ok` outcome union `PaymentReconcileOutcome` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, boxing multi-field arm structs via uniquely owned `Box<...>` to prevent stack inflation):
//!   - `AlreadySettledReplay(Box<PaymentReconcileReplayOutcome>)` over `PaymentReconcileReplayOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub lock_id: PaymentLockId`, `pub operation_kind: PaymentOperationKind`, `pub outcome_record: IdempotencyOutcomeRecord`, `pub retention_expires_at_unix_millis: u64`, `pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>`), returned when `ResumeStageByKey` observes an already-settled `OutputProducts` record without invoking `IPaymentPort`.
//!   - `ReconciledOutput(Box<PaymentReconcileSettledOutput>)` over `PaymentReconcileSettledOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub settlement_output: PaymentSettlementOutput`, `pub observed_snapshot: PaymentLockStatusSnapshot`, `pub settled_fencing_token: FencingToken`, `pub previous_lapsed_token: FencingToken`, `pub settled_at_unix_millis: u64`, `pub retention_expires_at_unix_millis: u64`, `pub resumed_from_existing_external_state: bool`), returned when `IPaymentPort::invoke(ResumeByKey)` yields a conformant `PaymentSettlementOutput` settled into `idempotency-store-port/call` under `settled_fencing_token`.
//!   - `SettledObservedFailure(Box<PaymentReconcileObservedFailure>)` over `PaymentReconcileObservedFailure` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `PartialEq`, `Eq` comparing `recovered_inputs` via constant-time `UnconsumedPaymentInputs::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `UnconsumedPaymentInputs::signed_intent_form` otherwise; `pub lock_id: PaymentLockId`, `pub operation_kind: PaymentOperationKind`, `pub observed_snapshot: PaymentLockStatusSnapshot`, `pub observed_settlement: ObservedSettlementOutcome`, `pub previous_lapsed_token: FencingToken`, `pub retention_expires_at_unix_millis: u64`, `pub recovered_inputs: Option<UnconsumedPaymentInputs>`):
//!     Returned when reconciliation settles a strictly data-only `ObservedServiceSettlement` (`NoEffectObserved`, `DeadlineElapsedUnfulfilled`, `CounterpartyStateOccupied`, or `RevertedOnServiceState`) under the reclaimed `FencingToken`, moving the custodied single-use `SignedIntentProduct` out once inside `UnconsumedPaymentInputs` on `NoEffectObserved` when present.
//!   - `EscalationRequired(Box<PaymentReconcileEscalation>)` over `PaymentReconcileEscalation` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub lock_id: PaymentLockId`, `pub operation_kind: PaymentOperationKind`, `pub reason: PaymentReconcileEscalationReason`, `pub observed_snapshot: PaymentLockStatusSnapshot`, `pub active_fencing_token: FencingToken`, `pub previous_lapsed_token: FencingToken`, `pub lease_expires_at_unix_millis: u64`), returned when external lock state is unresolvable automatically so a background completer raises an operator alert without overwriting the unsettled store record.
//! - Direct `Err` union `PaymentReconcileError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display`, `PartialEq`, `Eq`, `std::error::Error` exposing each carried callee error via `Error::source` and returning `None` on owned variants):
//!   - Unchanged callee-error variants (boxing large errors via uniquely owned `Box<...>` and preserving opaque-source downcasting on both `PaymentError` and `IdempotencyStoreError`): `PaymentPort(Box<PaymentError>)`, `IdempotencyStore(Box<IdempotencyStoreError>)`, `CompositionRefusal(Box<PaymentCompositionRefusal>)`, `Declaration(PaymentDeclarationError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, and `IdempotencyDeclaration(IdempotencyStoreDeclarationError)`.
//!   - Owned identifier and precondition variants: `UnknownEscalationReasonName { unrecognized_name: String }`, `UnknownEscalationReasonWireCode { wire_code: u8 }`, `UnselectedMember { identifier: PaymentIdentifier }`, `InvalidReconcileTimestamp { observed_at_unix_seconds: u64, reconciled_at_unix_millis: u64, key_issued_at_unix_millis: u64 }`, and `InvalidExpectedOutcomeForm { expected_version: SettlementOutcomeRecordVersion }`.
//!   - Owned conformance and custody-recovery variants: `StoreOutputArmMismatch { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }` (fail-closed exhaustive-match variant on `IdempotencyStoreOutput` avoiding panics or wildcards; `call_idempotency_store` converts mismatched adapter output arms into `IdempotencyStoreError` on `EmittedOutputForm`), `MalformedLockSnapshot { lock_id: PaymentLockId, lifecycle_state: PaymentLockLifecycleState, rejected_slot: PaymentReceiptSlot }`, `NonConformantSettlementOutput { lock_id: PaymentLockId, rejected_slot: PaymentReceiptSlot }`, and `NonConformantReleasedCustody { lock_id: PaymentLockId, released_inputs: Box<RecoveredSingleUseInputs> }`.
//!     `NonConformantReleasedCustody` preserves move-only `RecoveredSingleUseInputs` intact without dropping single-use wrappers, comparing via `RecoveredSingleUseInputs::eq` under `#[cfg(any(test, feature = "test-support"))]` and via slot-count and `(slot_index, slot_form)` descriptor pairs otherwise.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (`PaymentReconcileRegisteredMember` taking handed `port: SharedPaymentPort` ahead of `overrides`, `PaymentReconcileDeps`, `PaymentReconcileParams`, `PaymentReconcilePayload`, `PaymentReconcileReplayOutcome`, `PaymentReconcileSettledOutput`, `PaymentReconcileObservedFailure`, and `PaymentReconcileEscalation`) and production-typed function mock `mock_reconcile_payment_lease` implementing `ReconcilePaymentLeaseFn` with zero extra parameters and zero call-recording state.
//!   - In-folder unit tests exercise `reconcile_payment_lease` against `IdempotencyStorePortSubstitute` from `idempotency_store_port::port_substitute` across every branch and requirement tag (`XA-03`, `LC-05`, `LC-10`, `BS28`).
//!
//! Branches (`PaymentReconcileEscalationReason` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `PaymentReconcileEscalationReason::ALL` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks `LockAttributesContradictPlan`, `SettlementTierBelowMinimum`, `ExternalStateAdvancedPastLock`, and `PreconditionLockAbsent` in strictly ascending `ALL` and `wire_code` order (`1_u8..=4_u8`).
//!   Dependency: `Ord::cmp` and `PaymentReconcileEscalationReason::wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes.
//!
//! Branches (`PaymentReconcileEscalationReason::name`):
//! - `BRANCH-ESCALATION-REASON-SPELLING`: Condition: any closed `PaymentReconcileEscalationReason` variant is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"lock_attributes_contradict_plan"`, `"settlement_tier_below_minimum"`, `"external_state_advanced_past_lock"`, or `"precondition_lock_absent"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//!
//! Branches (`PaymentReconcileEscalationReason::wire_code`):
//! - `BRANCH-ESCALATION-REASON-WIRE-CODE`: Condition: any closed `PaymentReconcileEscalationReason` variant is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8..=4_u8`, with `0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`PaymentReconcileEscalationReason::try_from_name`):
//! - `BRANCH-ESCALATION-REASON-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one declared spelling in `PaymentReconcileEscalationReason::ALL`.
//!   Decision: total spelling comparison locates the unique `PaymentReconcileEscalationReason` variant owning `name`.
//!   Dependency: `PaymentReconcileEscalationReason::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ESCALATION-REASON-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in `PaymentReconcileEscalationReason::ALL`.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `PaymentReconcileEscalationReason::name`.
//!   Outcome: returns `Err(PaymentReconcileError::UnknownEscalationReasonName { unrecognized_name: name.to_owned() })`.
//!
//! Branches (`PaymentReconcileEscalationReason::try_from_wire_code`):
//! - `BRANCH-ESCALATION-REASON-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals `1_u8..=4_u8`.
//!   Decision: exhaustive `match` maps `wire_code` to its owning `PaymentReconcileEscalationReason` variant.
//!   Dependency: none.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ESCALATION-REASON-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or greater than `4_u8`.
//!   Decision: boundary admission fails closed on unrecognized wire code.
//!   Dependency: none.
//!   Outcome: returns `Err(PaymentReconcileError::UnknownEscalationReasonWireCode { wire_code })`.
//!
//! Branches (`Debug`, `Display`, `PartialEq`/`Eq`, and `std::error::Error::source` across `PaymentReconcileRegisteredMember`, `PaymentReconcileObservedFailure`, `PaymentReconcileOutcome`, and `PaymentReconcileError`):
//! - `BRANCH-FORMAT-SECRET-FREE-AND-ERROR-SOURCE`: Condition: `PaymentReconcileRegisteredMember`, `PaymentReconcileObservedFailure`, `PaymentReconcileOutcome`, or `PaymentReconcileError` is formatted via `Debug` or `Display`, compared via `PartialEq`/`Eq`, or inspected via `std::error::Error::source`.
//!   Decision: formats `declaration` alone on `PaymentReconcileRegisteredMember` (omitting opaque `dyn IPaymentPort` state), renders closed identifiers, form descriptors (`UnconsumedPaymentInputs::signed_intent_form`), and carried callee errors without reading raw secret or signed-intent bytes, compares move-only single-use fields via constant-time equality under `#[cfg(any(test, feature = "test-support"))]` and via form-descriptor projections in production builds, and delegates `PaymentReconcileError::source` to the carried inner error on `PaymentPort`, `IdempotencyStore`, `CompositionRefusal`, `Declaration`, `IdempotencyPrimitive`, and `IdempotencyDeclaration` while returning `None` on all owned variants.
//!   Dependency: `std::fmt::Formatter`, closed identifier `name` methods, `UnconsumedPaymentInputs::signed_intent_form`, `PaymentError::fmt`, and `IdempotencyStoreError::fmt`.
//!   Outcome: writes secret-free diagnostic output, returns exact outer equality `bool`, and preserves the exact opaque and callee error source chain.
//!
//! Branches (`reconcile_payment_lease`):
//! - `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`: Condition: `deps.payment_members.get(&params.payment_plan_params.member_id)` returns `None`, or returns `Some(registered_member)` with `registered_member.declaration.member_id != params.payment_plan_params.member_id`.
//!   Decision: refuses reconciliation for an unregistered or miskeyed `PaymentIdentifier` ahead of acceptance, store resume, or payment-port calls.
//!   Dependency: `BTreeMap::get`.
//!   Outcome: returns a ready future resolving to `Err(PaymentReconcileError::UnselectedMember { identifier: params.payment_plan_params.member_id })`.
//! - `BRANCH-RECONCILE-INVALID-TIMESTAMPS@v2`: Condition: `params.payment_plan_params.member_id` resolves to a matching `registered_member`, and `payload.observed_at_unix_seconds == 0`, `payload.reconciled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, or `payload.reconciled_at_unix_millis < payload.execution_key.issued_at_unix_millis()`.
//!   Decision: refuses uninitialized zero or causally inverted caller clock timestamps ahead of acceptance or port calls (`XA-03`).
//!   Dependency: `ExecutionStageIdempotencyKey::issued_at_unix_millis` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns a ready future resolving to `Err(PaymentReconcileError::InvalidReconcileTimestamp { observed_at_unix_seconds: payload.observed_at_unix_seconds, reconciled_at_unix_millis: payload.reconciled_at_unix_millis, key_issued_at_unix_millis: payload.execution_key.issued_at_unix_millis() })`.
//! - `BRANCH-RECONCILE-INVALID-EXPECTED-OUTCOME-FORM`: Condition: member selection and timestamps succeed, and `params.expected_outcome_form.minimum_record_version() > params.payment_plan_params.outcome_record_version`, or `params.expected_outcome_form.arm_form()` is not `IdempotencyOutcomeArmForm::OutputProducts { output_slots }` with every slot satisfying `!slot.custody_mode().is_single_use()`.
//!   Decision: refuses non-`OutputProducts`, version-incompatible, or single-use-output outcome forms ahead of acceptance or store calls because `PaymentSettlementOutput` emits multi-use canonical receipts (`XA-03`).
//!   Dependency: `IdempotencyOutcomeRecordForm::minimum_record_version`, `IdempotencyOutcomeRecordForm::arm_form`, `OutcomeOutputSlotDeclaration::custody_mode` from [`idempotency_store_port::declaration`], and `OutputSlotCustodyMode::is_single_use` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns a ready future resolving to `Err(PaymentReconcileError::InvalidExpectedOutcomeForm { expected_version: params.payment_plan_params.outcome_record_version })`.
//! - `BRANCH-RECONCILE-ACCEPTANCE-REFUSED`: Condition: member selection, timestamps, and expected outcome form succeed, and `admit_payment_composition(&PaymentAcceptanceDeps {}, PaymentAcceptanceParams { declaration: registered_member.declaration.clone(), plan_params: params.payment_plan_params.clone(), min_payment_amount: params.min_payment_amount, max_payment_amount: params.max_payment_amount, finality_wiring: params.finality_wiring }, PaymentAcceptancePayload { input_form: payload.input_form, declared_amount: payload.declared_amount })` returns `Err(composition_refusal)`.
//!   Decision: enforces `CAIP-19` `bytes64` payment-asset membership (`BS28`), positive checked-amount bounds and expiry ceilings (`LC-10`), `DeliveryStatementFormDescriptor`/`DeliveryProofFormDescriptor` and `FreezeCutover` rules (`LC-05`), and `compensable`/`terminal` finality wiring ahead of store or payment-port calls, propagating `composition_refusal` unchanged.
//!   Dependency: `admit_payment_composition` from [`crate::acceptance`].
//!   Outcome: returns a ready future resolving to `Err(PaymentReconcileError::CompositionRefusal(Box::new(composition_refusal)))`.
//! - `BRANCH-RECONCILE-STORE-RESUME-ERROR@v2`: Condition: pre-dispatch acceptance returns `Ok(accepted_forms)`, and `call_idempotency_store(&deps.idempotency_store, params.idempotency_store_params.clone(), resume_payload).await` (targeting `IdempotencyStoreOperationKind::ResumeStageByKey` with `stage_key = payload.execution_key.into_stage_idempotency_key()`, `custodied_input_slots = vec![SingleUseCustodySlotForm::SignedIntent(payload.input_form.signed_intent_form())]`, `expected_fingerprint: payload.expected_fingerprint`, and `expected_outcome_form: Some(params.expected_outcome_form.clone())`) returns `Err(store_error)` (including `LiveLeaseConflict`, `KeyPayloadMismatch`, `RecordNotFound`, `ReplayedFailure`, `EmittedOutputForm` on mismatched adapter output arm, or member backend errors).
//!   Decision: preserves `store_error` verbatim (retaining its `IdempotencyStoreDisposition`, `IdempotencyStoreRefusalDetail`, and opaque member source) without invoking `IPaymentPort` (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `ExecutionStageIdempotencyKey::into_stage_idempotency_key`, and `PaymentInputFormDescriptor::signed_intent_form`.
//!   Outcome: resolves to `Err(PaymentReconcileError::IdempotencyStore(Box::new(store_error)))`.
//! - `BRANCH-RECONCILE-STORE-RESUME-UNEXPECTED-OUTPUT`: Condition: pre-dispatch acceptance returns `Ok(accepted_forms)`, and `call_idempotency_store` for `ResumeStageByKey` returns `Ok(output)` with `output` any `IdempotencyStoreOutput` member other than `StageResumedOrReplay`.
//!   Decision: the exhaustive `match` on `IdempotencyStoreOutput` refuses the mismatched member fail-closed without invoking `IPaymentPort` (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `IdempotencyStoreOutput` from [`idempotency_store_port::port`].
//!   Outcome: resolves to `Err(PaymentReconcileError::StoreOutputArmMismatch { expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey, actual_operation })`, where `actual_operation` is the received member's `IdempotencyStoreOperationKind`.
//! - `BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY`: Condition: `call_idempotency_store` for `ResumeStageByKey` returns `Ok(IdempotencyStoreOutput::StageResumedOrReplay(resumed_response))` with `StageResumeDecision::SettledReplay(settled_replay)`.
//!   Decision: returns the already-settled `OutputProducts` `IdempotencyOutcomeRecord`, retention expiry, and output slot statuses directly without calling `IPaymentPort::inspect_lock_status` or `IPaymentPort::invoke` (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::AlreadySettledReplay(Box::new(PaymentReconcileReplayOutcome { .. })))`.
//! - `BRANCH-RECONCILE-INSPECT-LOCK-ERROR@v2`: Condition: `ResumeStageByKey` returns `StageResumeDecision::ReclaimedInFlight(resumed)`, and `registered_member.port.inspect_lock_status(PaymentPortParams { plan_params: params.payment_plan_params.clone() }, PaymentLockStatusQuery { lock_id: payload.lock_id, observed_at_unix_seconds: payload.observed_at_unix_seconds }).await` returns `Err(payment_error)`.
//!   Decision: leaves the reclaimed lease unsettled in `idempotency-store-port` and propagates `payment_error` unchanged (`XA-03`, `LC-05`).
//!   Dependency: `IPaymentPort::inspect_lock_status` from [`crate::port`].
//!   Outcome: resolves to `Err(PaymentReconcileError::PaymentPort(Box::new(payment_error)))`.
//! - `BRANCH-RECONCILE-MALFORMED-LOCK-SNAPSHOT`: Condition: `IPaymentPort::inspect_lock_status` returns `Ok(snapshot)` with `snapshot.lock_id != payload.lock_id`, `snapshot.observed_at_unix_seconds == 0`, any `Some(_)` attribute on `PaymentLockLifecycleState::Absent`, any `None` attribute (`payment_asset_id`, `amount`, `expiry_window`, or `settled_tier`) on `ProvisionalLocked`, `ReleasedToSeller`, or `RefundedToBuyer`, or an observed `payment_asset_id` failing `decode_receipt(PaymentAssetIdReceiptParams { accepted_form: params.payment_plan_params.member_id.expected_payment_asset_form() })`.
//!   Decision: fails closed on structurally malformed or non-`CAIP-19` adapter snapshots without settling the store record (`BS28`, `LC-10`, `XA-03`).
//!   Dependency: `IPaymentPort::inspect_lock_status`, `PaymentIdentifier::expected_payment_asset_form`, and `PaymentAssetId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: resolves to `Err(PaymentReconcileError::MalformedLockSnapshot { lock_id: payload.lock_id, lifecycle_state: snapshot.lifecycle_state, rejected_slot })` (the first matching rule selects `rejected_slot`: `PaymentReceiptSlot::OutputForm` for `lock_id` mismatch or zero `observed_at_unix_seconds`; `PaymentReceiptSlot::PaymentAsset` when `payment_asset_id` is unexpected on `Absent`, missing on a non-`Absent` lock, or fails `decode_receipt`; `PaymentReceiptSlot::OutputForm` for other unexpected or missing snapshot attributes).
//! - `BRANCH-RECONCILE-ESCALATE-CONTRADICTORY-ATTRIBUTES@v2`: Condition: `snapshot` is structurally valid and non-`Absent`, and observed `payment_asset_id != params.payment_plan_params.payment_asset_id`, observed `amount` falls outside `[params.min_payment_amount, params.max_payment_amount]` (checked via `CheckedPaymentAmount::checked_remaining_after_debit`), `payload.declared_amount` is `Some(expected)` with `observed_amount != expected`, or `observed_expiry.duration_seconds() > params.payment_plan_params.max_lock_expiry_window_seconds`.
//!   Decision: leaves the store lease unsettled so no false settlement is persisted and classifies the record unresolvable for operator escalation (`BS28`, `LC-10`, `XA-03`).
//!   Dependency: `CheckedPaymentAmount::checked_remaining_after_debit` and `PublishedLockExpiryWindow::duration_seconds` from [`crate::declaration`].
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::EscalationRequired(Box::new(PaymentReconcileEscalation { reason: PaymentReconcileEscalationReason::LockAttributesContradictPlan, .. })))`.
//! - `BRANCH-RECONCILE-ESCALATE-TIER-BELOW-MINIMUM`: Condition: `snapshot` is structurally valid and non-`Absent` with matching plan asset, amount, and expiry bounds, and `!observed_tier.satisfies_minimum(params.payment_plan_params.minimum_settlement_tier)`.
//!   Decision: refuses to settle a lock whose observed finality depth falls below `params.payment_plan_params.minimum_settlement_tier`, leaving the store lease unsettled for operator escalation or later finality confirmation (`LC-05`, `XA-03`).
//!   Dependency: `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`].
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::EscalationRequired(Box::new(PaymentReconcileEscalation { reason: PaymentReconcileEscalationReason::SettlementTierBelowMinimum, .. })))`.
//! - `BRANCH-RECONCILE-ESCALATE-ADVANCED-PAST-LOCK`: Condition: `params.payment_plan_params.operation_kind` is `PaymentOperationKind::CreateLock`, and valid `snapshot.lifecycle_state` is `PaymentLockLifecycleState::ReleasedToSeller` or `PaymentLockLifecycleState::RefundedToBuyer`.
//!   Decision: refuses to synthesize a provisional `Locked` receipt for an already-terminal lock, leaving the store lease unsettled for operator escalation (`LC-05`, `XA-03`).
//!   Dependency: none.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::EscalationRequired(Box::new(PaymentReconcileEscalation { reason: PaymentReconcileEscalationReason::ExternalStateAdvancedPastLock, .. })))`.
//! - `BRANCH-RECONCILE-ESCALATE-PRECONDITION-LOCK-ABSENT`: Condition: `params.payment_plan_params.operation_kind` is `PaymentOperationKind::ReleaseOnDelivery` or `PaymentOperationKind::RefundOnExpiry`, and valid `snapshot.lifecycle_state` is `PaymentLockLifecycleState::Absent`.
//!   Decision: refuses to release or refund a missing precondition lock without erasing store custody, surfacing the discrepancy for operator escalation (`LC-05`, `LC-10`, `XA-03`).
//!   Dependency: none.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::EscalationRequired(Box::new(PaymentReconcileEscalation { reason: PaymentReconcileEscalationReason::PreconditionLockAbsent, .. })))`.
//! - `BRANCH-RECONCILE-OBSERVED-DEADLINE-ELAPSED@v2`: Condition: `params.payment_plan_params.operation_kind` is `PaymentOperationKind::ReleaseOnDelivery`, valid `snapshot.lifecycle_state` is `PaymentLockLifecycleState::ProvisionalLocked`, `observed_expiry.is_lapsed_at(snapshot.observed_at_unix_seconds)` is `true`, and `call_idempotency_store(SettleStageOutcome)` settles `ObservedServiceSettlement` (`ObservedSettlementFactKind::DeadlineElapsedUnfulfilled`) cleanly with empty `released_unconsumed_inputs`.
//!   Decision: enforces published lock expiry (`LC-05`, `LC-10`) by refusing delivery release after lapse, records a strictly data-only `DeadlineElapsedUnfulfilled` `ObservedServiceSettlement` under `resumed.active_fencing_token` (erasing durable custody with zero error text or codes), and returns the settled observed failure so the saga executes `RefundOnExpiry` compensation (`XA-03`).
//!   Dependency: `PublishedLockExpiryWindow::is_lapsed_at`, `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `SettlementOutcomeEnvelope::into_narrowing`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::SettledObservedFailure(Box::new(PaymentReconcileObservedFailure { recovered_inputs: None, .. })))`.
//! - `BRANCH-RECONCILE-OBSERVED-COUNTERPARTY-OCCUPIED`: Condition: `(params.payment_plan_params.operation_kind, snapshot.lifecycle_state)` is `(ReleaseOnDelivery, RefundedToBuyer)` or `(RefundOnExpiry, ReleasedToSeller)` on a valid matching snapshot, and `call_idempotency_store(SettleStageOutcome)` settles `ObservedServiceSettlement` (`ObservedSettlementFactKind::CounterpartyStateOccupied`) cleanly with empty `released_unconsumed_inputs`.
//!   Decision: records the conflicting terminal external lock state (`LC-05`, `LC-10`) as a strictly data-only `CounterpartyStateOccupied` `ObservedServiceSettlement` under `resumed.active_fencing_token` without invoking `IPaymentPort::invoke` (`XA-03`).
//!   Dependency: `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `SettlementOutcomeEnvelope::into_narrowing`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::SettledObservedFailure(Box::new(PaymentReconcileObservedFailure { recovered_inputs: None, .. })))`.
//! - `BRANCH-RECONCILE-OBSERVED-NO-EFFECT-PREMATURE-OR-REPLAY-ONLY`: Condition: on a valid snapshot, either (`RefundOnExpiry`, `ProvisionalLocked`) carries `ExpiryRefundTrigger::DeadlineLapsed` with `!observed_expiry.is_lapsed_at(snapshot.observed_at_unix_seconds)` (premature refund ahead of expiry, `LC-05`, `LC-10`), or `accepted_forms.crash_repetition_policy` is `PaymentCrashRepetitionPolicy::IdempotentReplayOnly` on an unapplied operation (`CreateLock` with `Absent`, `ReleaseOnDelivery` with unlapsed `ProvisionalLocked`, or `RefundOnExpiry` with eligible `ProvisionalLocked`), and `call_idempotency_store(SettleStageOutcome)` settles `ObservedServiceSettlement` (`ObservedSettlementFactKind::NoEffectObserved`) cleanly.
//!   Decision: avoids premature refund or disallowed crash re-execution, records strictly data-only `NoEffectObserved` `ObservedServiceSettlement` under `resumed.active_fencing_token`, and moves any single conformant `RecoveredSignedIntentSlot` released by `StageOutcomeSettledResponse::released_unconsumed_inputs` once into `UnconsumedPaymentInputs` (`XA-03`, `LC-05`, `LC-10`).
//!   Dependency: `PublishedLockExpiryWindow::is_lapsed_at`, `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `SettlementOutcomeEnvelope::into_narrowing`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, `IdempotencyOutcomeRecord::try_new`, `call_idempotency_store`, and `UnconsumedPaymentInputs::from_signed_intent`.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::SettledObservedFailure(Box::new(PaymentReconcileObservedFailure { recovered_inputs, .. })))`.
//! - `BRANCH-RECONCILE-INVOKE-VALUE-REFUSAL-NO-EFFECT`: Condition: external snapshot selects `IPaymentPort::invoke(PaymentPortParams { plan_params }, PaymentCallPayload { context, envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest { operation_kind, lock_id, expected_output_form: accepted_forms.output_form }) })` under `resumed.active_fencing_token` and `resumed.recorded_fingerprint.composite_fingerprint()`, `invoke` returns `Err(payment_error)` with `payment_error.disposition() == PaymentDisposition::ValueRefusal`, and `call_idempotency_store(SettleStageOutcome)` settles `ObservedServiceSettlement` (`ObservedSettlementFactKind::NoEffectObserved`) cleanly.
//!   Decision: treats definitive service value refusal with no irreversible effect performed as strictly data-only `NoEffectObserved` (storing zero error text or codes from `payment_error`) under `resumed.active_fencing_token` and moves the custodied `SignedIntentProduct` out once inside `UnconsumedPaymentInputs` (`XA-03`, `LC-05`, `LC-10`).
//!   Dependency: `IPaymentPort::invoke`, `PaymentError::disposition`, `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `SettlementOutcomeEnvelope::into_narrowing`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, `IdempotencyOutcomeRecord::try_new`, `call_idempotency_store`, and `UnconsumedPaymentInputs::from_signed_intent`.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::SettledObservedFailure(Box::new(PaymentReconcileObservedFailure { recovered_inputs, .. })))`.
//! - `BRANCH-RECONCILE-INVOKE-REPLAYED-FAILURE-SETTLED`: Condition: `IPaymentPort::invoke(ResumeByKey)` returns `Err(payment_error)` with `payment_error.disposition() == PaymentDisposition::SettledPostEffectFailure` carrying `Some(PaymentRefusalDetail::ReplayedFailure { outcome })`, and `call_idempotency_store(SettleStageOutcome)` settles `outcome.observation().clone()` at `payload.reconciled_at_unix_millis.max(outcome.observation().observed_at_unix_millis())` cleanly.
//!   Decision: persists the adapter-reported data-only `ObservedServiceSettlement` under `resumed.active_fencing_token` without reconstructing or storing errors, moving a single conformant `RecoveredSignedIntentSlot` into `UnconsumedPaymentInputs` only if `fact_kind == ObservedSettlementFactKind::NoEffectObserved` (`XA-03`, `LC-05`).
//!   Dependency: `IPaymentPort::invoke`, `PaymentError::disposition`, `PaymentError::refusal_detail`, `ObservedSettlementOutcome::observation`, `SettlementOutcomeEnvelope::try_new`, `SettlementOutcomeEnvelope::into_narrowing`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, `IdempotencyOutcomeRecord::try_new`, `call_idempotency_store`, and `UnconsumedPaymentInputs::from_signed_intent`.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::SettledObservedFailure(Box::new(PaymentReconcileObservedFailure { recovered_inputs, .. })))`.
//! - `BRANCH-RECONCILE-INVOKE-PAYMENT-ERROR-PROPAGATED@v2`: Condition: `IPaymentPort::invoke(ResumeByKey)` returns `Err(payment_error)` with `PaymentDisposition::PreEffectFailure`, `PaymentDisposition::AmbiguousInFlightFailure`, or `PaymentDisposition::SettledPostEffectFailure` lacking `PaymentRefusalDetail::ReplayedFailure`.
//!   Decision: leaves the store lease unsettled so transient or ambiguous failures do not synthesize fake outcome records and preserves `payment_error` and its opaque member source unchanged (`XA-03`, `LC-05`).
//!   Dependency: `IPaymentPort::invoke`, `PaymentError::disposition`, and `PaymentError::refusal_detail`.
//!   Outcome: resolves to `Err(PaymentReconcileError::PaymentPort(Box::new(payment_error)))`.
//! - `BRANCH-RECONCILE-NON-CONFORMANT-SETTLEMENT-OUTPUT`: Condition: `IPaymentPort::invoke(ResumeByKey)` returns `Ok(settlement_output)` whose `output_form() != accepted_forms.output_form`, `lock_id() != payload.lock_id`, `lifecycle_state() != accepted_forms.output_form.resulting_state()`, or whose `outcome_envelope()` fails `fencing_token() == resumed.active_fencing_token`, `record_version() == params.payment_plan_params.outcome_record_version`, `settled_at_unix_millis() >= stage_key.issued_at_unix_millis()`, `SettlementOutcomePayload::OutputProducts` arm check, `IdempotencyOutcomeRecord::try_new`, or `outcome_record.matches_form(&params.expected_outcome_form)`.
//!   Decision: refuses non-conformant adapter settlement output fail-closed ahead of `SettleStageOutcome` so corrupted or wrongly fenced receipts never enter durable store custody (`XA-03`, `LC-05`, `BS28`).
//!   Dependency: `PaymentSettlementOutput::output_form`, `PaymentSettlementOutput::lock_id`, `PaymentSettlementOutput::lifecycle_state`, `PaymentSettlementOutput::outcome_envelope`, `PaymentOutputFormDescriptor::resulting_state`, `IdempotencyOutcomeRecord::try_new`, and `IdempotencyOutcomeRecord::matches_form`.
//!   Outcome: resolves to `Err(PaymentReconcileError::NonConformantSettlementOutput { lock_id: payload.lock_id, rejected_slot })` (`PaymentReceiptSlot::OutputForm` or `PaymentReceiptSlot::OutcomeEnvelope`).
//! - `BRANCH-RECONCILE-STORE-SETTLE-ERROR`: Condition: `call_idempotency_store(SettleStageOutcome)` (for either `OutputProducts` or `ObservedServiceSettlement`) returns `Err(store_error)` (including `SupersededFencingToken`, `RecordAlreadySettled`, `EmittedOutputForm` on mismatched adapter output arm, or backend failure).
//!   Decision: propagates `store_error` verbatim (preserving its disposition, refusal detail, and opaque store member source) (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Err(PaymentReconcileError::IdempotencyStore(Box::new(store_error)))`.
//! - `BRANCH-RECONCILE-STORE-SETTLE-UNEXPECTED-OUTPUT`: Condition: `call_idempotency_store(SettleStageOutcome)` (for either `OutputProducts` or `ObservedServiceSettlement`) returns `Ok(output)` with `output` any `IdempotencyStoreOutput` member other than `StageOutcomeSettled`.
//!   Decision: the exhaustive `match` on `IdempotencyStoreOutput` refuses the mismatched member fail-closed (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `IdempotencyStoreOutput` from [`idempotency_store_port::port`].
//!   Outcome: resolves to `Err(PaymentReconcileError::StoreOutputArmMismatch { expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome, actual_operation })`, where `actual_operation` is the received member's `IdempotencyStoreOperationKind`.
//! - `BRANCH-RECONCILE-NON-CONFORMANT-RELEASED-CUSTODY`: Condition: `call_idempotency_store(SettleStageOutcome)` for `ObservedServiceSettlement` returns `IdempotencyStoreOutput::StageOutcomeSettled(settled)` whose `released_unconsumed_inputs` is non-empty on a non-`NoEffectObserved` fact, carries any non-`signed_intents` custody partition (`raw_wrappers`, `deployment_allocations`, `issuance_secrets`, `claim_vouchers`), carries more than one `RecoveredSignedIntentSlot`, or carries a `RecoveredSignedIntentSlot` whose `slot_form != payload.input_form.signed_intent_form()`.
//!   Decision: refuses the mismatched custody release fail-closed while moving `settled.released_unconsumed_inputs` intact into `PaymentReconcileError::NonConformantReleasedCustody` so zero move-only single-use wrappers are dropped (`XA-03`, `LC-05`).
//!   Dependency: `RecoveredSingleUseInputs::is_empty` from [`idempotency_store_port::error`] and `PaymentInputFormDescriptor::signed_intent_form` from [`crate::declaration`].
//!   Outcome: resolves to `Err(PaymentReconcileError::NonConformantReleasedCustody { lock_id: payload.lock_id, released_inputs: Box::new(settled.released_unconsumed_inputs) })`.
//! - `BRANCH-RECONCILE-EXISTING-EXTERNAL-STATE-SETTLED@v2`: Condition: valid matching external snapshot already reached the operation's target state (`CreateLock` with `ProvisionalLocked`, `ReleaseOnDelivery` with `ReleasedToSeller`, or `RefundOnExpiry` with `RefundedToBuyer`), `IPaymentPort::invoke(ResumeByKey)` returns a conformant `PaymentSettlementOutput`, and `call_idempotency_store(SettleStageOutcome)` persists the `OutputProducts` `IdempotencyOutcomeRecord` under `resumed.active_fencing_token`.
//!   Decision: settles the already-applied external payment outcome into `idempotency-store-port/call` without duplicating the on-chain effect and sets `resumed_from_existing_external_state = true` (`XA-03`, `LC-05`, `LC-10`, `BS28`).
//!   Dependency: `IPaymentPort::invoke`, `IdempotencyOutcomeRecord::try_new`, `IdempotencyOutcomeRecord::matches_form`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::ReconciledOutput(Box::new(PaymentReconcileSettledOutput { resumed_from_existing_external_state: true, .. })))`.
//! - `BRANCH-RECONCILE-REEXECUTION-SETTLED@v2`: Condition: valid external snapshot shows the target effect has not yet occurred (`CreateLock` with `Absent`, `ReleaseOnDelivery` with unlapsed `ProvisionalLocked`, or `RefundOnExpiry` with `ProvisionalLocked` under `DeadlineLapsed` lapsed or `FreezeCutover` on `Caip2ChainNamespace::Eip155`), `accepted_forms.crash_repetition_policy` is `PaymentCrashRepetitionPolicy::ReconcileByKey`, `IPaymentPort::invoke(ResumeByKey)` returns a conformant `PaymentSettlementOutput`, and `call_idempotency_store(SettleStageOutcome)` persists the `OutputProducts` `IdempotencyOutcomeRecord` under `resumed.active_fencing_token`.
//!   Decision: re-executes the deduplicated payment operation under the reclaimed `FencingToken` without re-supplying moved single-use inputs, settles the `OutputProducts` record in `idempotency-store-port/call`, and sets `resumed_from_existing_external_state = false` (`XA-03`, `LC-05`, `LC-10`, `BS28`).
//!   Dependency: `PublishedLockExpiryWindow::is_lapsed_at`, `IPaymentPort::invoke`, `IdempotencyOutcomeRecord::try_new`, `IdempotencyOutcomeRecord::matches_form`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(PaymentReconcileOutcome::ReconciledOutput(Box::new(PaymentReconcileSettledOutput { resumed_from_existing_external_state: false, .. })))`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]

mod diagnostics;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod settlement;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_inspect_and_escalation;
#[cfg(test)]
mod test_invoke_and_settlement;
#[cfg(test)]
mod test_observed_failures;
#[cfg(test)]
mod test_pre_dispatch_and_store;
#[cfg(test)]
mod test_reexecution_settled;
#[cfg(test)]
mod test_released_custody;
#[cfg(test)]
mod test_store_lifecycle;
#[cfg(test)]
mod test_support_ports;
mod validation;

pub use self::dispatch::reconcile_payment_lease;
pub use self::interface::{
    PaymentReconcileDeps, PaymentReconcileError, PaymentReconcileEscalation,
    PaymentReconcileEscalationReason, PaymentReconcileFuture,
    PaymentReconcileIdentifierAdmissionReturn, PaymentReconcileMemberMap,
    PaymentReconcileObservedFailure, PaymentReconcileOutcome, PaymentReconcileParams,
    PaymentReconcilePayload, PaymentReconcileRegisteredMember, PaymentReconcileReplayOutcome,
    PaymentReconcileReturn, PaymentReconcileSettledOutput, ReconcilePaymentLeaseFn,
    SharedPaymentPort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PaymentReconcileDepsOverrides, PaymentReconcileEscalationOverrides,
    PaymentReconcileObservedFailureOverrides, PaymentReconcileParamsOverrides,
    PaymentReconcilePayloadOverrides, PaymentReconcileRegisteredMemberOverrides,
    PaymentReconcileReplayOutcomeOverrides, PaymentReconcileSettledOutputOverrides,
    build_payment_reconcile_deps, build_payment_reconcile_escalation,
    build_payment_reconcile_observed_failure, build_payment_reconcile_params,
    build_payment_reconcile_payload, build_payment_reconcile_registered_member,
    build_payment_reconcile_replay_outcome, build_payment_reconcile_settled_output,
    mock_reconcile_payment_lease,
};
