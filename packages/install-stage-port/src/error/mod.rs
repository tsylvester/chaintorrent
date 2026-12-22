//! Concrete-independent `InstallStageDisposition`, `InstallStageRecoveryAction`, `InstallStageRefusalDetail`, move-only `UnconsumedInstallStageInputs`, and uniquely owned thread-safe `InstallStageError` over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-error folder of `install-stage-port` carries zero concrete or adapter dependencies, zero process-boundary dependencies, zero concrete-specific error variants, zero `Arc` or `Rc` shared ownership, zero wire error codes on error types, and zero `port_substitute` surface.
//! It classifies failures across clean-machine onboarding, platform and artifact verification, six-store-root layout and migration, daemon service lifecycle, explicit reversible redirect, adapter composition admission, consent, active-probe health, repair, signed atomic update, and state-preserving uninstall (`SI-01` to `SI-20`, `IC-01` to `IC-08`, `XA-04`).
//! It carries concrete member errors intact as uniquely owned opaque sources recoverable by reference via standard error-trait downcasting, carries data-only `ObservedSettlementOutcome` records on `ReplayedFailure`, returns unconsumed single-use onboarding inputs by move on `ValueRefusal` and `PreEffectFailure`, and identifies the failed capability and safe recovery action in diagnostics without exposing raw secret bytes or suggesting insecure bypasses.
//!
//! Requirements:
//! - `SI-01`
//! - `SI-02`
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-07`
//! - `SI-08`
//! - `SI-09`
//! - `SI-10`
//! - `SI-11`
//! - `SI-12`
//! - `SI-13`
//! - `SI-14`
//! - `SI-15`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `SI-19`
//! - `SI-20`
//! - `IC-01`
//! - `IC-02`
//! - `IC-03`
//! - `IC-04`
//! - `IC-05`
//! - `IC-06`
//! - `IC-07`
//! - `IC-08`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any enum's variants and zero production `Default` implementations):
//! - Closed-set failure classifications (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order and a total lowercase snake-case `const fn name(self) -> &'static str`, intentionally omitting wire error codes because durable settlement outcome records are strictly data-only and never serialize or reconstruct errors:
//!   - `InstallStageDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), exposing `const fn permits_single_use_recovery(self) -> bool` returning `true` solely for `ValueRefusal` and `PreEffectFailure` (`SI-01` to `SI-20`, `IC-01` to `IC-08`, `XA-04`).
//!   - `InstallStageRecoveryAction` (`CorrectPlanOrInputs`, `RetryWithRecoveredInputs`, `WaitOrReconcileActiveLease`, `InspectSettledOutcomeOrCompensate`, `InspectPriorClaimedOutput`; spellings `"correct_plan_or_inputs"`, `"retry_with_recovered_inputs"`, `"wait_or_reconcile_active_lease"`, `"inspect_settled_outcome_or_compensate"`, `"inspect_prior_claimed_output"`) providing concrete-independent `XA-04` safe recovery guidance with zero insecure bypass suggestions.
//! - Closed concrete-independent family refusal detail `InstallStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`) enumerating family-level refusals where no live member error exists, with total `const fn name(&self) -> &'static str`:
//!   - `ReceiptFormRefusal { expected_slot: InstallStageInputSlot }` (`"receipt_form_refusal"`, carrying the typed closed slot identifier from [`crate::declaration`] rather than raw text).
//!   - `UnselectedIdentifier { identifier: InstallStageIdentifier }` (`"unselected_identifier"`, carrying the typed closed member identifier from [`crate::declaration`]).
//!   - `ReplayedFailure { outcome: ObservedSettlementOutcome }` (`"replayed_failure"`, carrying the additive-versioned data-only settlement observation from [`boundary_wrappers::idempotency_primitives`] with zero stored error objects or codes).
//!   - `LiveLeaseConflict` (`"live_lease_conflict"`), `KeyPayloadMismatch` (`"key_payload_mismatch"`), and `AlreadyClaimedSingleUseOutput` (`"already_claimed_single_use_output"`).
//! - Move-only single-use onboarding input recovery containers (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug` and `Display` rendering `(InstallStageInputSlot::name, SingleUseFormDescriptor)` alone, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` delegating to `SingleUseWrapper`'s test-configuration constant-time equality):
//!   - `UnconsumedInstallStageInputEntry` holding `pub slot: InstallStageInputSlot` and `pub input: SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] (preserving secret-wrapper zeroize-on-drop custody from [`boundary_wrappers::secret_wrapper`]).
//!   - `UnconsumedInstallStageInputs` holding private `entries: BTreeMap<InstallStageInputSlot, SingleUseWrapper>` so at most one unconsumed single-use wrapper exists per declared `InstallStageInputSlot` in canonical ascending order, constructed via `empty()`, `single(entry: UnconsumedInstallStageInputEntry)`, and `from_entries(params: UnconsumedInstallStageInputsParams)`, and exposing `insert(&mut self, entry: UnconsumedInstallStageInputEntry) -> Option<SingleUseWrapper>`, `remove(&mut self, slot: InstallStageInputSlot) -> Option<SingleUseWrapper>`, `is_empty(&self) -> bool`, `len(&self) -> usize`, `contains_slot(&self, slot: InstallStageInputSlot) -> bool`, `form_descriptors(&self) -> BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor>`, and consuming `into_entries(self) -> BTreeMap<InstallStageInputSlot, SingleUseWrapper>`.
//! - Named constructor parameter structs (zero production `Default`, secret-free `Debug`):
//!   - `UnconsumedInstallStageInputsParams` (`Send + Sync + 'static`, `!Clone`, `!Copy`) holding `pub entries: BTreeMap<InstallStageInputSlot, SingleUseWrapper>` (rendering only `(InstallStageInputSlot::name, SingleUseFormDescriptor)` in `Debug`).
//!   - `InstallStageMemberRecoveryErrorParams` (`Send + Sync + 'static`, `!Clone`, `!Copy`) holding `pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>`, `pub operation: Option<InstallOperationKind>`, `pub checkpoint: Option<InstallCheckpointKind>`, and `pub unconsumed_inputs: UnconsumedInstallStageInputs`.
//!   - `InstallStagePostEffectMemberErrorParams` (`Send + Sync + 'static`, `!Clone`, `!Copy`) holding `pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>`, `pub operation: Option<InstallOperationKind>`, and `pub checkpoint: Option<InstallCheckpointKind>` (omitting `unconsumed_inputs` so post-effect and ambiguous errors cannot carry unconsumed inputs).
//!   - `InstallStageReceiptFormRefusalParams` (`Send + Sync + 'static`, `!Clone`, `!Copy`) holding `pub expected_slot: InstallStageInputSlot`, `pub operation: Option<InstallOperationKind>`, `pub checkpoint: Option<InstallCheckpointKind>`, and `pub unconsumed_inputs: UnconsumedInstallStageInputs`.
//!   - `InstallStageUnselectedIdentifierParams` (`Send + Sync + 'static`, `!Clone`, `!Copy`) holding `pub identifier: InstallStageIdentifier`, `pub operation: Option<InstallOperationKind>`, `pub checkpoint: Option<InstallCheckpointKind>`, and `pub unconsumed_inputs: UnconsumedInstallStageInputs`.
//!   - `InstallStagePreEffectRefusalParams` (`Send + Sync + 'static`, `!Clone`, `!Copy`) holding `pub operation: Option<InstallOperationKind>`, `pub checkpoint: Option<InstallCheckpointKind>`, and `pub unconsumed_inputs: UnconsumedInstallStageInputs`.
//!   - `InstallStageContextParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub operation: Option<InstallOperationKind>` and `pub checkpoint: Option<InstallCheckpointKind>`.
//!   - `InstallStageReplayedFailureParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub outcome: ObservedSettlementOutcome`, `pub operation: Option<InstallOperationKind>`, and `pub checkpoint: Option<InstallCheckpointKind>` (omitting `unconsumed_inputs` so `ReplayedFailure` can never yield a single-use wrapper).
//! - Uniquely owned family error `InstallStageError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `PartialEq`, `Eq`, `Debug`, `Display`, `std::error::Error`):
//!   - Holds private `disposition: InstallStageDisposition`, `operation: Option<InstallOperationKind>`, `checkpoint: Option<InstallCheckpointKind>`, private cause (`MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)` or `RefusalDetail(InstallStageRefusalDetail)`), and private `unconsumed_inputs: UnconsumedInstallStageInputs`.
//!   - Infallible constructors enforcing disposition, cause, and single-use recovery invariants by construction: `value_refusal_member`, `pre_effect_member`, `settled_post_effect_member`, `ambiguous_in_flight_member`, `receipt_form_refusal`, `unselected_identifier`, `key_payload_mismatch`, `live_lease_conflict_pre_effect`, `live_lease_conflict_in_flight`, `replayed_failure`, and `already_claimed_single_use_output`.
//!   - Accessors and recovery operations: `const fn disposition(&self) -> InstallStageDisposition`, `const fn operation(&self) -> Option<InstallOperationKind>`, `const fn checkpoint(&self) -> Option<InstallCheckpointKind>`, `fn refusal_detail(&self) -> Option<&InstallStageRefusalDetail>`, `fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`, `fn safe_recovery_action(&self) -> InstallStageRecoveryAction`, `fn has_unconsumed_inputs(&self) -> bool`, `fn unconsumed_input_forms(&self) -> BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor>`, and consuming `fn into_unconsumed_inputs(self) -> UnconsumedInstallStageInputs`.
//!   - Outer `PartialEq` and `Eq` compare `disposition`, `operation`, `checkpoint`, cause arm and `InstallStageRefusalDetail` (excluding opaque member source payloads, which tests verify via downcasting), and `unconsumed_input_forms()` identically across production and test builds; callers verify exact single-use wrapper bytes under test configuration after `into_unconsumed_inputs(self)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: test-only secret-free `TestInstallStageMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, never part of production error variants or `InstallStageIdentifier`) plus owned-object `<Type>Overrides` and `build_<type>` builders for `TestInstallStageMemberError`, `UnconsumedInstallStageInputEntry`, `UnconsumedInstallStageInputsParams`, `UnconsumedInstallStageInputs`, `InstallStageMemberRecoveryErrorParams`, `InstallStagePostEffectMemberErrorParams`, `InstallStageReceiptFormRefusalParams`, `InstallStageUnselectedIdentifierParams`, `InstallStagePreEffectRefusalParams`, `InstallStageContextParams`, `InstallStageReplayedFailureParams`, and `InstallStageError`, with zero `Default` bounds on generic parameters and zero `port_substitute`.
//!
//! Branches (closed-set `Ord` and `ALL` canonical ordering across `InstallStageDisposition` and `InstallStageRecoveryAction`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `InstallStageDisposition::ALL` and `InstallStageRecoveryAction::ALL` are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every variant of each parameterless closed set in strictly ascending `ALL` order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically.
//!
//! Branches (`InstallStageDisposition::name` and `InstallStageDisposition::permits_single_use_recovery`):
//! - `BRANCH-DISPOSITION-NAME`: Condition: `self` is any `InstallStageDisposition` variant.
//!   Decision: exhaustive `match` maps `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` to their distinct lowercase snake-case `&'static str` spellings.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical spelling for diagnostics and direct instrumentation events.
//! - `BRANCH-DISPOSITION-PERMITS-RECOVERY`: Condition: `self` is `InstallStageDisposition::ValueRefusal` or `InstallStageDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` permits move-only single-use onboarding input recovery before an irreversible effect enters custody.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-RECOVERY`: Condition: `self` is `InstallStageDisposition::SettledPostEffectFailure` or `InstallStageDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` forbids single-use onboarding input recovery once an irreversible effect has settled or remains unsettled in flight.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`InstallStageRecoveryAction::name`):
//! - `BRANCH-RECOVERY-ACTION-NAME`: Condition: `self` is any `InstallStageRecoveryAction` variant.
//!   Decision: exhaustive `match` maps each of the five safe recovery actions to its distinct lowercase snake-case `&'static str` spelling (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical safe recovery action spelling.
//!
//! Branches (`InstallStageRefusalDetail::name` and `Display`):
//! - `BRANCH-REFUSAL-DETAIL-NAME`: Condition: `self` is any `InstallStageRefusalDetail` variant.
//!   Decision: exhaustive `match` maps `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput` to their distinct lowercase snake-case `&'static str` spellings.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical spelling.
//! - `BRANCH-REFUSAL-DETAIL-DISPLAY`: Condition: `InstallStageRefusalDetail` is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders the refusal detail's canonical name alongside typed non-secret context (`expected_slot.name()`, `identifier.name()`, or `outcome.observation().fact_kind().name()` and `outcome.fencing_token()`) without exposing secret material or suggesting insecure bypasses (`XA-04`).
//!   Dependency: `InstallStageRefusalDetail::name`, `InstallStageInputSlot::name`, `InstallStageIdentifier::name`, `ObservedSettlementOutcome::observation`, `ObservedSettlementOutcome::fencing_token`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the canonical secret-free refusal detail summary and returns `std::fmt::Result`.
//!
//! Branches (`UnconsumedInstallStageInputs` construction, mutation, inspection, extraction, diagnostics, and test equality):
//! - `BRANCH-UNCONSUMED-INPUTS-EMPTY`: Condition: `UnconsumedInstallStageInputs::empty()` is called.
//!   Decision: creates an empty `BTreeMap<InstallStageInputSlot, SingleUseWrapper>`.
//!   Dependency: `BTreeMap::new`.
//!   Outcome: returns an empty `UnconsumedInstallStageInputs` (`is_empty() == true`, `len() == 0`).
//! - `BRANCH-UNCONSUMED-INPUTS-SINGLE`: Condition: `UnconsumedInstallStageInputs::single(entry)` is called with one `UnconsumedInstallStageInputEntry`.
//!   Decision: inserts `entry.input` under `entry.slot` into a new `BTreeMap` without cloning or reading raw secret bytes.
//!   Dependency: `BTreeMap::insert`.
//!   Outcome: returns `UnconsumedInstallStageInputs` holding that sole move-only `SingleUseWrapper`.
//! - `BRANCH-UNCONSUMED-INPUTS-FROM-ENTRIES`: Condition: `UnconsumedInstallStageInputs::from_entries(params)` is called with an `UnconsumedInstallStageInputsParams`.
//!   Decision: moves `params.entries` directly into private custody without cloning or reading raw secret bytes.
//!   Dependency: none.
//!   Outcome: returns `UnconsumedInstallStageInputs` owning `params.entries`.
//! - `BRANCH-UNCONSUMED-INPUTS-INSERT-AND-REMOVE`: Condition: `insert(entry)` places a wrapper at `entry.slot`, or `remove(slot)` removes a wrapper by `InstallStageInputSlot`.
//!   Decision: delegates to `BTreeMap::insert` or `BTreeMap::remove` so any displaced or removed move-only `SingleUseWrapper` is returned intact by move.
//!   Dependency: `BTreeMap::insert` and `BTreeMap::remove`.
//!   Outcome: returns `Some(SingleUseWrapper)` if `slot` was present or `None` if absent.
//! - `BRANCH-UNCONSUMED-INPUTS-INSPECT-AND-EXTRACT`: Condition: `is_empty`, `len`, `contains_slot`, `form_descriptors`, or `into_entries` is invoked on `UnconsumedInstallStageInputs`.
//!   Decision: inspects cardinality or slot presence, projects `(slot, wrapper.form_descriptor())` into a canonical `BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor>` without reading raw secret bytes, or moves out the owned `BTreeMap<InstallStageInputSlot, SingleUseWrapper>` by value.
//!   Dependency: `BTreeMap::is_empty`, `BTreeMap::len`, `BTreeMap::contains_key`, and `SingleUseWrapper::form_descriptor`.
//!   Outcome: returns the cardinality, presence flag, form-descriptor map, or moved `BTreeMap<InstallStageInputSlot, SingleUseWrapper>`.
//! - `BRANCH-UNCONSUMED-INPUTS-DIAGNOSTICS`: Condition: `UnconsumedInstallStageInputs` or `UnconsumedInstallStageInputEntry` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders only `InstallStageInputSlot::name` and `SingleUseWrapper::form_descriptor` in canonical ascending `BTreeMap` order, never reading or formatting raw secret bytes (`SI-11`, `IC-04`, `XA-04`).
//!   Dependency: `InstallStageInputSlot::name`, `SingleUseWrapper::form_descriptor`, and `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-UNCONSUMED-INPUTS-TEST-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `UnconsumedInstallStageInputs` or `UnconsumedInstallStageInputEntry` values are compared via `PartialEq::eq`.
//!   Decision: compares exact `InstallStageInputSlot` keys in canonical order and delegates each `SingleUseWrapper` comparison to its test-configuration constant-time `PartialEq`.
//!   Dependency: `BTreeMap::len`, `BTreeMap::iter`, and `SingleUseWrapper::eq`.
//!   Outcome: returns `true` iff both carry identical slots and constant-time-equal `SingleUseWrapper` values.
//!
//! Branches (`InstallStageError` member-source constructors):
//! - `BRANCH-ERROR-VALUE-REFUSAL-MEMBER`: Condition: `InstallStageError::value_refusal_member(params)` is invoked with a concrete member error after a payload, consent, composition, or outside-service refusal performing zero irreversible effect (`SI-01` to `SI-20`, `IC-01` to `IC-08`, `XA-04`).
//!   Decision: pairs `InstallStageDisposition::ValueRefusal` with the uniquely owned opaque `params.member_source`, stage context `(params.operation, params.checkpoint)`, and moved `params.unconsumed_inputs`.
//!   Dependency: none.
//!   Outcome: returns `InstallStageError` preserving opaque source downcasting and by-value single-use onboarding input recovery.
//! - `BRANCH-ERROR-PRE-EFFECT-MEMBER`: Condition: `InstallStageError::pre_effect_member(params)` is invoked with a concrete member error raised before an irreversible installation effect enters durable store custody.
//!   Decision: pairs `InstallStageDisposition::PreEffectFailure` with the uniquely owned opaque `params.member_source`, stage context `(params.operation, params.checkpoint)`, and moved `params.unconsumed_inputs`.
//!   Dependency: none.
//!   Outcome: returns `InstallStageError` preserving opaque source downcasting and by-value single-use onboarding input recovery.
//! - `BRANCH-ERROR-SETTLED-POST-EFFECT-MEMBER`: Condition: `InstallStageError::settled_post_effect_member(params)` is invoked with a concrete member error observed after an irreversible installation stage effect settled.
//!   Decision: pairs `InstallStageDisposition::SettledPostEffectFailure` with the uniquely owned opaque `params.member_source`, stage context `(params.operation, params.checkpoint)`, and `UnconsumedInstallStageInputs::empty()` so post-effect errors carry zero unconsumed single-use inputs.
//!   Dependency: `UnconsumedInstallStageInputs::empty`.
//!   Outcome: returns `InstallStageError` carrying the opaque member source and empty unconsumed inputs.
//! - `BRANCH-ERROR-AMBIGUOUS-IN-FLIGHT-MEMBER`: Condition: `InstallStageError::ambiguous_in_flight_member(params)` is invoked with a concrete member error raised while an irreversible installation stage effect is in flight and unsettled under a durable lease (`SI-15`, `IC-07`).
//!   Decision: pairs `InstallStageDisposition::AmbiguousInFlightFailure` with the uniquely owned opaque `params.member_source`, stage context `(params.operation, params.checkpoint)`, and `UnconsumedInstallStageInputs::empty()`.
//!   Dependency: `UnconsumedInstallStageInputs::empty`.
//!   Outcome: returns `InstallStageError` carrying the opaque member source and empty unconsumed inputs.
//!
//! Branches (`InstallStageError` family-refusal constructors):
//! - `BRANCH-ERROR-RECEIPT-FORM-REFUSAL`: Condition: `InstallStageError::receipt_form_refusal(params)` is invoked when receipt acceptance refuses a received slot form before decode (`IC-05`, `SI-10`).
//!   Decision: pairs `InstallStageDisposition::ValueRefusal`, `InstallStageRefusalDetail::ReceiptFormRefusal { expected_slot: params.expected_slot }`, stage context, and moved `params.unconsumed_inputs`.
//!   Dependency: none.
//!   Outcome: returns `InstallStageError` with `source() == None` and unconsumed single-use inputs recoverable by move.
//! - `BRANCH-ERROR-UNSELECTED-IDENTIFIER`: Condition: `InstallStageError::unselected_identifier(params)` is invoked when family call dispatch receives an unselected `InstallStageIdentifier` (`IC-01`, `IC-05`).
//!   Decision: pairs `InstallStageDisposition::ValueRefusal`, `InstallStageRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, stage context, and moved `params.unconsumed_inputs`.
//!   Dependency: none.
//!   Outcome: returns `InstallStageError` with `source() == None` and unconsumed single-use inputs recoverable by move.
//! - `BRANCH-ERROR-KEY-PAYLOAD-MISMATCH`: Condition: `InstallStageError::key_payload_mismatch(params)` is invoked when a `StageIdempotencyKey` is reused with a divergent `InputFingerprint` (`SI-14`, `SI-15`, `IC-07`).
//!   Decision: pairs `InstallStageDisposition::ValueRefusal`, `InstallStageRefusalDetail::KeyPayloadMismatch`, stage context, and moved `params.unconsumed_inputs`.
//!   Dependency: none.
//!   Outcome: returns `InstallStageError` with `source() == None` and unconsumed single-use inputs recoverable by move.
//! - `BRANCH-ERROR-LIVE-LEASE-CONFLICT-PRE-EFFECT`: Condition: `InstallStageError::live_lease_conflict_pre_effect(params)` is invoked when a fresh call's pre-effect lease acquisition conflicts with an active lease before taking custody of single-use inputs (`SI-15`, `IC-07`).
//!   Decision: pairs `InstallStageDisposition::PreEffectFailure`, `InstallStageRefusalDetail::LiveLeaseConflict`, stage context, and moved `params.unconsumed_inputs`.
//!   Dependency: none.
//!   Outcome: returns `InstallStageError` returning all unconsumed single-use inputs intact by move.
//! - `BRANCH-ERROR-LIVE-LEASE-CONFLICT-IN-FLIGHT`: Condition: `InstallStageError::live_lease_conflict_in_flight(params)` is invoked when key-only resumption or reconciliation encounters an active unsettled lease (`SI-15`, `IC-07`).
//!   Decision: pairs `InstallStageDisposition::AmbiguousInFlightFailure`, `InstallStageRefusalDetail::LiveLeaseConflict`, stage context, and `UnconsumedInstallStageInputs::empty()`.
//!   Dependency: `UnconsumedInstallStageInputs::empty`.
//!   Outcome: returns `InstallStageError` carrying zero unconsumed single-use inputs.
//! - `BRANCH-ERROR-REPLAYED-FAILURE`: Condition: `InstallStageError::replayed_failure(params)` is invoked when replaying a settled failure outcome record (`ObservedSettlementOutcome`) from durable store custody (`SI-14`, `SI-15`, `IC-07`).
//!   Decision: pairs `InstallStageDisposition::SettledPostEffectFailure`, `InstallStageRefusalDetail::ReplayedFailure { outcome: params.outcome }`, stage context, and `UnconsumedInstallStageInputs::empty()` so replay never yields a single-use wrapper.
//!   Dependency: `UnconsumedInstallStageInputs::empty`.
//!   Outcome: returns `InstallStageError` carrying the data-only `ObservedSettlementOutcome` and zero unconsumed single-use inputs.
//! - `BRANCH-ERROR-ALREADY-CLAIMED-OUTPUT`: Condition: `InstallStageError::already_claimed_single_use_output(params)` is invoked when a committed single-use output is claimed more than once under the same key (`SI-14`, `SI-15`, `IC-07`).
//!   Decision: pairs `InstallStageDisposition::SettledPostEffectFailure`, `InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput`, stage context, and `UnconsumedInstallStageInputs::empty()`.
//!   Dependency: `UnconsumedInstallStageInputs::empty`.
//!   Outcome: returns `InstallStageError` carrying zero unconsumed single-use inputs.
//!
//! Branches (`InstallStageError` accessors, opaque-source downcasting, safe recovery action, and by-value extraction):
//! - `BRANCH-ERROR-METADATA-ACCESSORS`: Condition: `disposition`, `operation`, `checkpoint`, `has_unconsumed_inputs`, or `unconsumed_input_forms` is invoked on `&InstallStageError`.
//!   Decision: returns the stored disposition, optional operation or checkpoint context, non-emptiness boolean, or canonical `BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor>` without consuming `self` or reading raw secret bytes.
//!   Dependency: `UnconsumedInstallStageInputs::is_empty` and `UnconsumedInstallStageInputs::form_descriptors`.
//!   Outcome: returns the requested secret-free error metadata.
//! - `BRANCH-ERROR-CAUSE-MEMBER-SOURCE`: Condition: `self.cause` holds an opaque `MemberSource(source)` when `refusal_detail`, `member_source`, `std::error::Error::source`, or `downcast_member_source_ref::<E>` is called.
//!   Decision: `refusal_detail` returns `None`; `member_source` and `std::error::Error::source` return `Some(source.as_ref())`; `downcast_member_source_ref::<E>` delegates to `source.downcast_ref::<E>()` returning `Some(&E)` when `E` matches the concrete member error type and `None` otherwise.
//!   Dependency: `std::error::Error::downcast_ref`.
//!   Outcome: recovers the concrete member error by reference without leaking concrete types into `install-stage-port`.
//! - `BRANCH-ERROR-CAUSE-REFUSAL-DETAIL`: Condition: `self.cause` holds `RefusalDetail(detail)` when `refusal_detail`, `member_source`, `std::error::Error::source`, or `downcast_member_source_ref::<E>` is called.
//!   Decision: `refusal_detail` returns `Some(detail)` while `member_source`, `std::error::Error::source`, and `downcast_member_source_ref::<E>` return `None`.
//!   Dependency: none.
//!   Outcome: exposes the closed family-level refusal detail with zero opaque source.
//! - `BRANCH-ERROR-SAFE-RECOVERY-ACTION`: Condition: `safe_recovery_action(&self)` is called on any `InstallStageError` (`XA-04`).
//!   Decision: exhaustive `match` over `&self.cause` and `self.disposition` maps `ReceiptFormRefusal`, `UnselectedIdentifier`, `KeyPayloadMismatch`, and `MemberSource` with `ValueRefusal` to `CorrectPlanOrInputs`; `MemberSource` with `PreEffectFailure` to `RetryWithRecoveredInputs`; `LiveLeaseConflict` and `MemberSource` with `AmbiguousInFlightFailure` to `WaitOrReconcileActiveLease`; `ReplayedFailure` and `MemberSource` with `SettledPostEffectFailure` to `InspectSettledOutcomeOrCompensate`; and `AlreadyClaimedSingleUseOutput` to `InspectPriorClaimedOutput`.
//!   Dependency: none.
//!   Outcome: returns the deterministic safe `InstallStageRecoveryAction` with zero insecure bypass suggestions.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-INPUTS`: Condition: `into_unconsumed_inputs(self)` is called by value on `InstallStageError`.
//!   Decision: moves `self.unconsumed_inputs` out of the error and drops any opaque source without reading or copying raw secret bytes.
//!   Dependency: none.
//!   Outcome: returns owned `UnconsumedInstallStageInputs` by move (guaranteed empty on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
//!
//! Branches (`InstallStageError` outer equality and secret-free diagnostics):
//! - `BRANCH-ERROR-EQUALITY-MATCH`: Condition: two `InstallStageError` values have equal `disposition`, `operation`, `checkpoint`, matching cause arm (both `MemberSource(_)` or equal `RefusalDetail`), and equal `unconsumed_input_forms()` maps.
//!   Decision: `PartialEq::eq` compares disposition, stage context, family refusal detail (excluding opaque member source payloads), and canonical `(InstallStageInputSlot, SingleUseFormDescriptor)` maps identically across production and test builds.
//!   Dependency: `InstallStageRefusalDetail::eq` and `UnconsumedInstallStageInputs::form_descriptors`.
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQUALITY-MISMATCH`: Condition: two `InstallStageError` values differ in `disposition`, `operation`, `checkpoint`, cause arm (`MemberSource` versus `RefusalDetail`), `InstallStageRefusalDetail` value, or `unconsumed_input_forms()`.
//!   Decision: `PartialEq::eq` detects the mismatch without comparing opaque sources or reading raw secret bytes.
//!   Dependency: `InstallStageRefusalDetail::eq` and `UnconsumedInstallStageInputs::form_descriptors`.
//!   Outcome: returns `false`.
//! - `BRANCH-ERROR-DIAGNOSTICS-SECRET-FREE`: Condition: `InstallStageError` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or any `*Params` struct holding `UnconsumedInstallStageInputs` or `BTreeMap<InstallStageInputSlot, SingleUseWrapper>` (`UnconsumedInstallStageInputsParams`, `InstallStageMemberRecoveryErrorParams`, `InstallStageReceiptFormRefusalParams`, `InstallStageUnselectedIdentifierParams`, `InstallStagePreEffectRefusalParams`) is formatted via `std::fmt::Debug`.
//!   Decision: `InstallStageError` renders the failed capability (`install-stage-port`, optional `operation.name()` and `checkpoint.name()`), `disposition.name()`, refusal detail or opaque member source summary, form-descriptor-only `unconsumed_input_forms()`, and `safe_recovery_action().name()`, while `*Params` structs render their typed non-secret fields and form-descriptor-only single-use slot metadata without reading or formatting raw secret bytes (`SI-11`, `IC-04`, `IC-08`, `XA-04`).
//!   Dependency: `InstallOperationKind::name`, `InstallCheckpointKind::name`, `InstallStageDisposition::name`, `InstallStageRecoveryAction::name`, `InstallStageError::safe_recovery_action`, `InstallStageRefusalDetail::fmt`, `UnconsumedInstallStageInputs::fmt`, `InstallStageInputSlot::name`, `SingleUseWrapper::form_descriptor`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free actionable diagnostic output with zero insecure bypass guidance and returns `std::fmt::Result`.

mod classifiers;
mod error_fmt;
mod family_error;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_constructors;
#[cfg(test)]
mod test_error_diagnostics;
#[cfg(test)]
mod test_error_equality;
#[cfg(test)]
mod test_error_inspection_and_fmt;
#[cfg(test)]
mod test_unconsumed_inputs;
mod unconsumed_inputs;

pub use self::interface::{
    InstallStageContextParams, InstallStageDisposition, InstallStageError,
    InstallStageMemberRecoveryErrorParams, InstallStagePostEffectMemberErrorParams,
    InstallStagePreEffectRefusalParams, InstallStageReceiptFormRefusalParams,
    InstallStageRecoveryAction, InstallStageRefusalDetail, InstallStageReplayedFailureParams,
    InstallStageUnselectedIdentifierParams, UnconsumedInstallStageInputEntry,
    UnconsumedInstallStageInputs, UnconsumedInstallStageInputsParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    InstallStageContextParamsOverrides, InstallStageErrorOverrides,
    InstallStageMemberRecoveryErrorParamsOverrides,
    InstallStagePostEffectMemberErrorParamsOverrides, InstallStagePreEffectRefusalParamsOverrides,
    InstallStageReceiptFormRefusalParamsOverrides, InstallStageReplayedFailureParamsOverrides,
    InstallStageUnselectedIdentifierParamsOverrides, TestInstallStageMemberError,
    TestInstallStageMemberErrorOverrides, UnconsumedInstallStageInputEntryOverrides,
    UnconsumedInstallStageInputsOverrides, UnconsumedInstallStageInputsParamsOverrides,
    build_install_stage_context_params, build_install_stage_error,
    build_install_stage_member_recovery_error_params,
    build_install_stage_post_effect_member_error_params,
    build_install_stage_pre_effect_refusal_params, build_install_stage_receipt_form_refusal_params,
    build_install_stage_replayed_failure_params, build_install_stage_unselected_identifier_params,
    build_test_install_stage_member_error, build_unconsumed_install_stage_input_entry,
    build_unconsumed_install_stage_inputs, build_unconsumed_install_stage_inputs_params,
};
