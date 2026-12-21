//! Concrete-independent failure dispositions (`CredentialStoreDisposition`), structured refusal details (`CredentialStoreRefusalDetail`), and thread-safe `CredentialStoreError` carrying opaque member error sources and returning unconsumed secret and single-use wrappers on pre-effect refusal over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This family-error folder sits immediately above [`crate::declaration`] in `credential-store-port` with zero concrete, adapter, vendor, or process-boundary dependencies and owns the single family error surface shared across `port`, `call`, `reconcile`, `port_substitute`, separate operating-system native keystore adapter packages (`macos_keychain`, `windows_dpapi`, `linux_secret_service`), inner-calling custody adapters, and the DAG saga orchestrator.
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//! - `XA-04@v2`
//!
//! Architectural surface and owned types:
//! - Closed failure-disposition and safe-recovery identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each unit closed set exposing `ALL` in strictly ascending `Ord` and `tag` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn tag(self) -> u8` (`1_u8..=N_u8` so zero-initialized framing or memory bytes never alias a valid discriminant):
//!   - `CredentialStoreDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL: [Self; 4]`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`; tags `1_u8..=4_u8`), exposing `const fn preserves_pre_effect_inputs(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`, `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`) and consuming narrowing `const fn into_narrowing(self) -> CredentialStoreDispositionNarrowing`.
//!   - `PreEffectCredentialStoreDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL: [Self; 2]`; spellings `"value_refusal"`, `"pre_effect_failure"`; tags `1_u8`, `2_u8`) and `PostCustodyCredentialStoreDisposition` (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL: [Self; 2]`; spellings `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`; tags `1_u8`, `2_u8`), each exposing total infallible widening `const fn into_disposition(self) -> CredentialStoreDisposition`, paired in `CredentialStoreDispositionNarrowing` (`PreEffect(PreEffectCredentialStoreDisposition)`, `PostCustody(PostCustodyCredentialStoreDisposition)`).
//!   - `SettledCredentialStoreDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`; `ALL: [Self; 3]`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`; tags `1_u8..=3_u8`, omitting `AmbiguousInFlightFailure` because a durable `ObservedSettlementOutcome` records an already-settled failure rather than an unsettled in-flight lease), exposing `const fn into_disposition(self) -> CredentialStoreDisposition`.
//!   - `CredentialStoreRecoveryAction` (`InspectInputsWithoutSideEffect`, `VerifyKeystoreAvailability`, `InspectSettlementOrCompensateSaga`, `ReconcileLapsedLease`; `ALL: [Self; 4]`; spellings `"inspect_inputs_without_side_effect"`, `"verify_keystore_availability"`, `"inspect_settlement_or_compensate_saga"`, `"reconcile_lapsed_lease"`; tags `1_u8..=4_u8`) identifying the safe operator or caller recovery action for `XA-04` diagnostics without suggesting plaintext fallbacks, holder-scope bypasses, or in-place slot overwrites (`IW-04`).
//! - Closed receipt-slot mismatch descriptors and structured family-level refusal details:
//!   - `CredentialStoreReceiptSlot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `Input(CredentialStoreInputSlot)` and `Output(CredentialStoreOutputSlot)` over [`crate::declaration`], exposing `const fn slot_name(self) -> &'static str` delegating to `CredentialStoreInputSlot::name` and `CredentialStoreOutputSlot::name` so boundary slot names are carried as typed identifiers rather than text.
//!   - `CredentialStoreReceiptFormMismatch` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) partitioning slot-specific descriptor mismatches without invalid cross-slot combinations:
//!     - `HolderPrincipalInput { received_form: PrincipalIdFormDescriptor }` over `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`].
//!     - `SingleUseWrappingKeyInput { expected_form: Option<SingleUseFormDescriptor>, received_form: Option<SingleUseFormDescriptor> }` over `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`].
//!     - `SlotReceiptOutput { expected_custody_mode: OutputSlotCustodyMode, received_custody_mode: OutputSlotCustodyMode }` over `OutputSlotCustodyMode` from [`boundary_wrappers::idempotency_primitives`].
//!     - `LoadedWrappingKeyOutput { expected_form: Option<SecretFormDescriptor>, received_form: Option<SecretFormDescriptor> }` over `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`].
//!     - Exposes `const fn expected_slot(self) -> CredentialStoreReceiptSlot` and secret-free `std::fmt::Display`.
//!   - `PreEffectCredentialStoreRefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating the pre-effect family-level refusal arms that precede durable effect custody (`ReceiptFormRefusal { mismatch: CredentialStoreReceiptFormMismatch }`, `UnselectedIdentifier { identifier: CredentialStoreIdentifier }` over [`crate::declaration`], `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`), exposing total infallible widening `const fn into_refusal_detail(self) -> CredentialStoreRefusalDetail`.
//!   - `CredentialStoreRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) enumerating all family-level refusal causes where no live member error exists (`ReceiptFormRefusal { mismatch: CredentialStoreReceiptFormMismatch }`, `UnselectedIdentifier { identifier: CredentialStoreIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` over data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`], `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`), exposing `const fn kind_name(&self) -> &'static str` (`"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`) and consuming narrowing `into_narrowing(self) -> CredentialStoreRefusalDetailNarrowing` (`Clone`, `Debug`, `PartialEq`, `Eq`; `PreEffect(PreEffectCredentialStoreRefusalDetail)`, `Replayed(ObservedSettlementOutcome)`).
//! - Move-only unconsumed wrapper bundle and opaque member-source cause types:
//!   - `CredentialStoreUnconsumedInputs` (omitting `Clone` and `Copy`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles) carrying `pub single_use_wrapping_key: Option<SingleUseWrapper>` from [`boundary_wrappers::single_use_wrapper`] and `pub secret_material: Option<SecretWrapper>` from [`boundary_wrappers::secret_wrapper`] (public fields so callers move both non-`Copy` wrappers out simultaneously on pre-effect recovery while `Drop` automatically scrubs unextracted buffers via `SingleUseWrapper::drop` and `SecretWrapper::drop`), exposing `const fn empty() -> Self`, `const fn is_empty(&self) -> bool`, `single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor>`, `secret_form_descriptor(&self) -> Option<SecretFormDescriptor>`, form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`, and `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq`.
//!   - Named opaque member-error aliases `OpaqueCredentialStoreMemberError = Box<dyn std::error::Error + Send + Sync + 'static>` and `BorrowedCredentialStoreMemberError<'a> = &'a (dyn std::error::Error + Send + Sync + 'static)` (preventing inline composed trait-object signatures and forbidding `Box<dyn Any>` and `Arc`/`Rc`), paired with move-only boundary constructor sum `CredentialStoreCauseInput` (`MemberSource { member_identifier: CredentialStoreIdentifier, source: OpaqueCredentialStoreMemberError }`, `RefusalDetail(CredentialStoreRefusalDetail)`) with secret-free `Debug` and borrowed inspection sum `CredentialStoreCauseView<'a>` (`Clone`, `Copy`, `Debug`; `MemberSource { member_identifier: CredentialStoreIdentifier, source: BorrowedCredentialStoreMemberError<'a> }`, `RefusalDetail(&'a CredentialStoreRefusalDetail)`).
//! - Uniquely owned thread-safe family error `CredentialStoreError` (omitting `Clone` and `Copy`, `Send + Sync + 'static`, `std::mem::size_of::<CredentialStoreError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, holding zero `Arc` or `Rc` handles and zero raw secret bytes):
//!   - Seals its private closed-sum `CredentialStoreErrorState` behind uniquely owned `Box<CredentialStoreErrorState>`, partitioning pre-effect member-source errors, post-custody member-source errors, pre-effect family-level refusals (storing widened `CredentialStoreRefusalDetail` for zero-copy `&CredentialStoreRefusalDetail` borrowing), and replayed settled failures (storing `CredentialStoreRefusalDetail::ReplayedFailure { outcome }` with zero unconsumed-input storage so post-custody and replayed arms cannot hold unconsumed wrappers in memory).
//!     Heap-allocating `CredentialStoreErrorState` inside uniquely owned `Box<CredentialStoreErrorState>` keeps `CredentialStoreError` pointer-sized (`< 128` bytes) so every direct two-arm `Result<_, CredentialStoreError>` return across `credential-store-port`, operating-system native keystore adapter packages, inner-calling custody adapters, and `plan-orchestrator` satisfies `clippy::result_large_err` without per-function return wrappers, outer `Box<CredentialStoreError>` wrapping, source-level lint suppressions, or `Arc`/`Rc` reference sharing (`XA-04@v2`).
//!     Built-in `Box` place dereferencing (`&*self.state` on shared borrows and `*self.state` on consuming moves) preserves every public type, constructor, `const fn` inspection signature (`disposition`, `operation_kind`, `member_identifier`, `refusal_detail`, `recovery_action`, `has_unconsumed_inputs`), by-value `CredentialStoreUnconsumedInputs` move recovery, and drop-time `SingleUseWrapper`/`SecretWrapper` scrubbing unchanged.
//!   - Constructed infallibly in production from typed state with zero runtime checks, zero field backfilling, and zero panics:
//!     - `CredentialStoreError::new_pre_effect_member_source(params: PreEffectMemberErrorParams) -> Self` (`PreEffectMemberErrorParams { pub disposition: PreEffectCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub member_identifier: CredentialStoreIdentifier, pub source: OpaqueCredentialStoreMemberError, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`).
//!     - `CredentialStoreError::new_post_custody_member_source(params: PostCustodyMemberErrorParams) -> Self` (`PostCustodyMemberErrorParams { pub disposition: PostCustodyCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub member_identifier: CredentialStoreIdentifier, pub source: OpaqueCredentialStoreMemberError }`).
//!     - `CredentialStoreError::new_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self` (`PreEffectRefusalErrorParams { pub disposition: PreEffectCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub detail: PreEffectCredentialStoreRefusalDetail, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`).
//!     - `CredentialStoreError::new_replayed_failure(params: ReplayedFailureErrorParams) -> Self` (`ReplayedFailureErrorParams { pub disposition: SettledCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub outcome: ObservedSettlementOutcome }`).
//!   - Constructed fallibly at an unvalidated boundary via `CredentialStoreError::try_new(params: CredentialStoreErrorConstructorParams) -> CredentialStoreErrorReturn` (`CredentialStoreErrorConstructorParams { pub disposition: CredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub cause: CredentialStoreCauseInput, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`, `CredentialStoreErrorReturn = Result<CredentialStoreError, CredentialStoreErrorValidationError>`).
//!   - Exposes `const fn disposition(&self) -> CredentialStoreDisposition`, `const fn operation_kind(&self) -> CredentialStoreOperationKind`, `const fn member_identifier(&self) -> Option<CredentialStoreIdentifier>`, `cause(&self) -> CredentialStoreCauseView<'_>`, `const fn refusal_detail(&self) -> Option<&CredentialStoreRefusalDetail>`, `member_source(&self) -> Option<BorrowedCredentialStoreMemberError<'_>>`, typed opaque-source downcasting `member_source_as<E: std::error::Error + 'static>(&self) -> Option<&E>` via `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref::<E>` (zero `as` casts), `const fn recovery_action(&self) -> CredentialStoreRecoveryAction`, `const fn has_unconsumed_inputs(&self) -> bool`, `unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>`, `unconsumed_secret_form(&self) -> Option<SecretFormDescriptor>`, and consuming pre-effect wrapper extractor `into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs`.
//!   - Implements form-descriptor-only `std::fmt::Debug`, actionable secret-free `std::fmt::Display` (`XA-04`, `CR-07`), `std::error::Error` (`source` via implicit trait upcasting coercion with zero `as` casts), and `#[cfg(any(test, feature = "test-support"))]` outer `PartialEq` and `Eq` over `disposition`, `operation_kind`, outer cause (`MemberSource` matching `member_identifier` while ignoring opaque `source` payloads, and `RefusalDetail` comparing `CredentialStoreRefusalDetail`), and constant-time `CredentialStoreUnconsumedInputs` (gated behind `#[cfg(any(test, feature = "test-support"))]` because `SecretWrapper` and `SingleUseWrapper` restrict constant-time equality to test configurations so production code never exposes secret-bearing wrappers to equality predicates).
//! - Secret-free uniquely owned boundary validation error `CredentialStoreErrorValidationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero secret bytes) enumerating `UnconsumedInputsOnPostCustodyDisposition { disposition: CredentialStoreDisposition }`, `UnconsumedInputsOnReplayedFailure`, `AmbiguousDispositionOnReplayedFailure`, and `PostCustodyDispositionOnPreEffectRefusal { disposition: CredentialStoreDisposition }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, deterministic synthetic member error `SyntheticCredentialStoreMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, carrying `pub label: &'static str`) alongside `#[derive(Default)]` `*Overrides` structs and `build_*` builders for every owned struct and constructor-params struct:
//!   - Unconsumed-wrapper and synthetic-source builders: `CredentialStoreUnconsumedInputsOverrides`, `build_credential_store_unconsumed_inputs`, `SyntheticCredentialStoreMemberErrorOverrides`, and `build_synthetic_credential_store_member_error`.
//!   - Infallible and fallible error constructor builders: `PreEffectMemberErrorParamsOverrides`, `build_pre_effect_member_error_params`, `build_pre_effect_member_credential_store_error`, `PostCustodyMemberErrorParamsOverrides`, `build_post_custody_member_error_params`, `build_post_custody_member_credential_store_error`, `PreEffectRefusalErrorParamsOverrides`, `build_pre_effect_refusal_error_params`, `build_pre_effect_refusal_credential_store_error`, `ReplayedFailureErrorParamsOverrides`, `build_replayed_failure_error_params`, `build_replayed_failure_credential_store_error`, `CredentialStoreErrorConstructorParamsOverrides`, `build_credential_store_error_constructor_params`, and `build_credential_store_error`.
//!
//! Branches (closed-set canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `CredentialStoreDisposition`, `PreEffectCredentialStoreDisposition`, `PostCustodyCredentialStoreDisposition`, `SettledCredentialStoreDisposition`, and `CredentialStoreRecoveryAction`, alongside parameterized closed sets `CredentialStoreDispositionNarrowing`, `CredentialStoreReceiptSlot`, `CredentialStoreReceiptFormMismatch`, and `PreEffectCredentialStoreRefusalDetail`, are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` and `tag` order (`1_u8..=N_u8`) and orders parameterized closed-set variants deterministically by declared variant order then carried closed-set fields.
//!   Dependency: `Ord::cmp` and each unit closed set's `tag`. Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags and deterministic closed-set ordering.
//!
//! Branches (closed-set `name`, `tag`, `kind_name`, `preserves_pre_effect_inputs`, `into_disposition`, and `into_narrowing` mappings):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: any closed variant of `CredentialStoreDisposition`, `PreEffectCredentialStoreDisposition`, `PostCustodyCredentialStoreDisposition`, `SettledCredentialStoreDisposition`, or `CredentialStoreRecoveryAction` is queried via `name(self)` and `tag(self)`, or any `CredentialStoreRefusalDetail` variant is queried via `kind_name(&self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct lowercase snake-case `&'static str` spelling and distinct nonzero `u8` tag (`1_u8..=N_u8`), preserving spelling agreement between narrowed disposition subsets and `CredentialStoreDisposition::name`.
//!   Dependency: none. Outcome: returns the variant's distinct canonical `&'static str` spelling or nonzero `u8` tag.
//! - `BRANCH-DISPOSITION-PRESERVES-PRE-EFFECT-TRUE`: Condition: `self` is `CredentialStoreDisposition::ValueRefusal` or `CredentialStoreDisposition::PreEffectFailure`. Decision: exhaustive `match` classifies pre-effect dispositions as eligible to carry unconsumed secret and single-use wrappers by move. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-PRESERVES-PRE-EFFECT-FALSE`: Condition: `self` is `CredentialStoreDisposition::SettledPostEffectFailure` or `CredentialStoreDisposition::AmbiguousInFlightFailure`. Decision: exhaustive `match` classifies post-custody and in-flight dispositions as forbidding unconsumed wrapper retention after custody transfer. Dependency: none. Outcome: returns `false`.
//! - `BRANCH-DISPOSITION-WIDENING`: Condition: any closed variant of `PreEffectCredentialStoreDisposition`, `PostCustodyCredentialStoreDisposition`, or `SettledCredentialStoreDisposition` is widened via `into_disposition(self)`. Decision: exhaustive `match` maps each narrowed variant onto its matching `CredentialStoreDisposition` variant with zero runtime checks. Dependency: none. Outcome: returns the matching `CredentialStoreDisposition` preserving canonical `name()` identity.
//! - `BRANCH-DISPOSITION-NARROW-PRE-EFFECT`: Condition: `self` is `CredentialStoreDisposition::ValueRefusal` or `CredentialStoreDisposition::PreEffectFailure` passed to `into_narrowing(self)`. Decision: exhaustive consuming `match` maps `self` onto `PreEffectCredentialStoreDisposition` checking nothing again. Dependency: none. Outcome: returns `CredentialStoreDispositionNarrowing::PreEffect(...)`.
//! - `BRANCH-DISPOSITION-NARROW-POST-CUSTODY`: Condition: `self` is `CredentialStoreDisposition::SettledPostEffectFailure` or `CredentialStoreDisposition::AmbiguousInFlightFailure` passed to `into_narrowing(self)`. Decision: exhaustive consuming `match` maps `self` onto `PostCustodyCredentialStoreDisposition` checking nothing again. Dependency: none. Outcome: returns `CredentialStoreDispositionNarrowing::PostCustody(...)`.
//!
//! Branches (`CredentialStoreReceiptSlot`, `CredentialStoreReceiptFormMismatch`, `PreEffectCredentialStoreRefusalDetail`, and `CredentialStoreRefusalDetail` projections, narrowing, and `std::fmt::Display`):
//! - `BRANCH-RECEIPT-MISMATCH-SLOT-PROJECTION`: Condition: any `CredentialStoreReceiptFormMismatch` variant is queried via `expected_slot(self)` and its returned `CredentialStoreReceiptSlot` is queried via `slot_name(self)`.
//!   Decision: exhaustive `match` maps `HolderPrincipalInput` to `Input(CredentialStoreInputSlot::HolderPrincipal)`, `SingleUseWrappingKeyInput` to `Input(CredentialStoreInputSlot::SingleUseWrappingKey)`, `SlotReceiptOutput` to `Output(CredentialStoreOutputSlot::SlotReceipt)`, and `LoadedWrappingKeyOutput` to `Output(CredentialStoreOutputSlot::LoadedWrappingKey)`, and delegates `slot_name` to `CredentialStoreInputSlot::name` or `CredentialStoreOutputSlot::name` from [`crate::declaration`].
//!   Dependency: `CredentialStoreInputSlot::name` and `CredentialStoreOutputSlot::name`. Outcome: returns the matching `CredentialStoreReceiptSlot` and its canonical `&'static str` slot spelling.
//! - `BRANCH-REFUSAL-DETAIL-WIDENING-AND-NARROWING`: Condition: any `PreEffectCredentialStoreRefusalDetail` variant is widened via `into_refusal_detail(self)` or any `CredentialStoreRefusalDetail` variant is narrowed via `into_narrowing(self)`.
//!   Decision: exhaustive `match` widens pre-effect variants infallibly into `CredentialStoreRefusalDetail` and partitions `CredentialStoreRefusalDetail` into `CredentialStoreRefusalDetailNarrowing::PreEffect(...)` on the pre-effect variants or `CredentialStoreRefusalDetailNarrowing::Replayed(outcome)` on `ReplayedFailure { outcome }` checking nothing again.
//!   Dependency: none. Outcome: returns the widened `CredentialStoreRefusalDetail` or partitioned `CredentialStoreRefusalDetailNarrowing`.
//! - `BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE`: Condition: any variant of `CredentialStoreReceiptFormMismatch`, `PreEffectCredentialStoreRefusalDetail`, or `CredentialStoreRefusalDetail` is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats slot spellings, `PrincipalIdFormDescriptor::name` from [`protocol_products::deployment_identity`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], `OutputSlotCustodyMode::name` and `ObservedSettlementFactKind::name` / `FencingToken::fmt` / `SettlementOutcomeRecordVersion::name` from [`boundary_wrappers::idempotency_primitives`], or `CredentialStoreIdentifier::name` from [`crate::declaration`] with zero raw payload or secret bytes.
//!   Dependency: `CredentialStoreReceiptSlot::slot_name`, `CredentialStoreIdentifier::name`, `PrincipalIdFormDescriptor::name`, `SingleUseFormDescriptor::fmt`, `SecretFormDescriptor::fmt`, `OutputSlotCustodyMode::name`, `SettlementOutcomeRecordVersion::name`, `FencingToken::fmt`, `ObservedSettlementFactKind::name`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free refusal-detail summary and returns `std::fmt::Result`.
//!
//! Branches (`CredentialStoreUnconsumedInputs` helpers, descriptor-only formatting, zeroizing drop, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-UNCONSUMED-INPUTS-EMPTY-AND-DESCRIPTORS`: Condition: `CredentialStoreUnconsumedInputs::empty()` or an arbitrary `CredentialStoreUnconsumedInputs` instance is inspected via `is_empty`, `single_use_form_descriptor`, and `secret_form_descriptor`.
//!   Decision: `empty()` constructs `{ single_use_wrapping_key: None, secret_material: None }`, `is_empty()` checks `single_use_wrapping_key.is_none() && secret_material.is_none()`, and descriptor accessors project `Option::as_ref` through `SingleUseWrapper::form_descriptor` and `SecretWrapper::form_descriptor` without consuming or exposing secret bytes.
//!   Dependency: `SingleUseWrapper::form_descriptor` and `SecretWrapper::form_descriptor`. Outcome: returns `true` iff both slots are `None`, and returns `Option<SingleUseFormDescriptor>` and `Option<SecretFormDescriptor>`.
//! - `BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY`: Condition: `CredentialStoreUnconsumedInputs` carrying `Some` or `None` wrappers is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats only `single_use_wrapping_key` and `secret_material` form-descriptor summaries via `SingleUseWrapper` and `SecretWrapper` descriptor-only `Debug`/`Display` implementations without reading or emitting wrapped secret bytes (`CR-07`, `XA-04`).
//!   Dependency: `SingleUseWrapper::fmt`, `SecretWrapper::fmt`, and `std::fmt::Formatter`. Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-UNCONSUMED-INPUTS-DROP-ZEROIZES@v2`: Condition: `CredentialStoreUnconsumedInputs` (or an unextracted `CredentialStoreError` holding it inside `Box<CredentialStoreErrorState>`) drops at scope exit or error unwind.
//!   Decision: automatic field and `Box<CredentialStoreErrorState>` drop invokes `SingleUseWrapper::drop` and `SecretWrapper::drop`, overwriting private secret byte buffers in place with `0_u8` prior to heap deallocation (`CR-07`, `XA-04@v2`).
//!   Dependency: `SingleUseWrapper::drop` and `SecretWrapper::drop`. Outcome: leaves zero residual secret bytes in dropped wrapper buffers.
//! - `BRANCH-UNCONSUMED-INPUTS-TEST-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry matching `Option<SingleUseWrapper>` and matching `Option<SecretWrapper>` values. Decision: delegates `self.single_use_wrapping_key == other.single_use_wrapping_key` to `SingleUseWrapper::eq` and `self.secret_material == other.secret_material` to `SecretWrapper::eq`. Dependency: `SingleUseWrapper::eq` and `SecretWrapper::eq`. Outcome: returns `true`.
//! - `BRANCH-UNCONSUMED-INPUTS-TEST-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in presence, form descriptor, or secret byte content of either `single_use_wrapping_key` or `secret_material`. Decision: compares both `Option` fields through constant-time `SingleUseWrapper::eq` and `SecretWrapper::eq`. Dependency: `SingleUseWrapper::eq` and `SecretWrapper::eq`. Outcome: returns `false`.
//!
//! Branches (`CredentialStoreError::new_pre_effect_member_source`, `new_post_custody_member_source`, `new_pre_effect_refusal`, `new_replayed_failure`, and `try_new`):
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-MEMBER-SOURCE@v2`: Condition: `PreEffectMemberErrorParams` supplied to `new_pre_effect_member_source`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, `params.member_identifier`, opaque `params.source`, and `params.unconsumed_inputs` inside uniquely owned `Box<CredentialStoreErrorState>` in the private pre-effect member-source arm (`std::mem::size_of::<CredentialStoreError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes) with zero runtime checks or field backfilling.
//!   Dependency: none. Outcome: returns pointer-sized `CredentialStoreError` preserving `unconsumed_inputs` for pre-effect move recovery.
//! - `BRANCH-ERROR-NEW-POST-CUSTODY-MEMBER-SOURCE@v2`: Condition: `PostCustodyMemberErrorParams` supplied to `new_post_custody_member_source`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, `params.member_identifier`, and opaque `params.source` inside uniquely owned `Box<CredentialStoreErrorState>` in the private post-custody member-source arm (`std::mem::size_of::<CredentialStoreError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes) carrying zero unconsumed-input storage.
//!   Dependency: none. Outcome: returns pointer-sized `CredentialStoreError` with `has_unconsumed_inputs() == false`.
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-REFUSAL@v2`: Condition: `PreEffectRefusalErrorParams` supplied to `new_pre_effect_refusal`.
//!   Decision: widens `params.detail` via `PreEffectCredentialStoreRefusalDetail::into_refusal_detail` and boxes `params.disposition`, `params.operation_kind`, widened `CredentialStoreRefusalDetail`, and `params.unconsumed_inputs` inside uniquely owned `Box<CredentialStoreErrorState>` in the private pre-effect refusal arm (`std::mem::size_of::<CredentialStoreError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes) with zero runtime checks.
//!   Dependency: `PreEffectCredentialStoreRefusalDetail::into_refusal_detail`. Outcome: returns pointer-sized `CredentialStoreError` borrowing `&CredentialStoreRefusalDetail` in place and preserving `unconsumed_inputs`.
//! - `BRANCH-ERROR-NEW-REPLAYED-FAILURE@v2`: Condition: `ReplayedFailureErrorParams` supplied to `new_replayed_failure`.
//!   Decision: wraps `params.outcome` in `CredentialStoreRefusalDetail::ReplayedFailure { outcome: params.outcome }` alongside `params.disposition` and `params.operation_kind` inside uniquely owned `Box<CredentialStoreErrorState>` in the private replayed-failure arm (`std::mem::size_of::<CredentialStoreError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes) carrying zero unconsumed-input storage.
//!   Dependency: none. Outcome: returns pointer-sized `CredentialStoreError` with `has_unconsumed_inputs() == false`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-REFUSED`: Condition: `params.disposition.into_narrowing()` is `PostCustody(_)` and `!params.unconsumed_inputs.is_empty()`. Decision: refuses unconsumed wrappers on a post-custody or in-flight disposition and drops `params.unconsumed_inputs` so wrapped secret buffers zeroize in place prior to error return (`CR-07`). Dependency: `CredentialStoreDisposition::into_narrowing`, `CredentialStoreUnconsumedInputs::is_empty`, `SingleUseWrapper::drop`, and `SecretWrapper::drop`. Outcome: scrubs `params.unconsumed_inputs` and returns `Err(CredentialStoreErrorValidationError::UnconsumedInputsOnPostCustodyDisposition { disposition: params.disposition })`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-WITH-UNCONSUMED-REFUSED`: Condition: `params.cause` is `RefusalDetail(CredentialStoreRefusalDetail::ReplayedFailure { .. })`, `params.disposition.into_narrowing()` is `PreEffect(_)`, and `!params.unconsumed_inputs.is_empty()`. Decision: refuses unconsumed wrappers on `ReplayedFailure` (whose initial refusal already returned any wrappers) and drops `params.unconsumed_inputs` so wrapped secret buffers zeroize in place. Dependency: `CredentialStoreUnconsumedInputs::is_empty`, `SingleUseWrapper::drop`, and `SecretWrapper::drop`. Outcome: scrubs `params.unconsumed_inputs` and returns `Err(CredentialStoreErrorValidationError::UnconsumedInputsOnReplayedFailure)`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-AMBIGUOUS-DISPOSITION-REFUSED`: Condition: `params.cause` is `RefusalDetail(CredentialStoreRefusalDetail::ReplayedFailure { .. })`, `params.unconsumed_inputs.is_empty()`, and `params.disposition == CredentialStoreDisposition::AmbiguousInFlightFailure`. Decision: rejects unsettled `AmbiguousInFlightFailure` disposition paired with a settled `ObservedSettlementOutcome` replay record. Dependency: `CredentialStoreUnconsumedInputs::is_empty`. Outcome: returns `Err(CredentialStoreErrorValidationError::AmbiguousDispositionOnReplayedFailure)`.
//! - `BRANCH-ERROR-TRY-NEW-PRE-EFFECT-REFUSAL-POST-CUSTODY-DISPOSITION-REFUSED`: Condition: `params.cause` is `RefusalDetail(detail)` narrowing to `CredentialStoreRefusalDetailNarrowing::PreEffect(_)`, `params.unconsumed_inputs.is_empty()`, and `params.disposition.into_narrowing()` is `PostCustody(_)`. Decision: rejects post-custody disposition paired with a pre-effect family-level refusal detail. Dependency: `CredentialStoreRefusalDetail::into_narrowing` and `CredentialStoreDisposition::into_narrowing`. Outcome: returns `Err(CredentialStoreErrorValidationError::PostCustodyDispositionOnPreEffectRefusal { disposition: params.disposition })`.
//! - `BRANCH-ERROR-TRY-NEW-VALID@v2`: Condition: `params` satisfies all disposition, cause, and unconsumed-input invariants across pre-effect member sources, post-custody member sources with empty `unconsumed_inputs`, pre-effect refusals, or settled replayed failures with empty `unconsumed_inputs`.
//!   Decision: delegates construction directly to the matching infallible constructor (`new_pre_effect_member_source`, `new_post_custody_member_source`, `new_pre_effect_refusal`, or `new_replayed_failure`) boxing `CredentialStoreErrorState` behind uniquely owned `Box<CredentialStoreErrorState>`.
//!   Dependency: `CredentialStoreDisposition::into_narrowing`, `CredentialStoreRefusalDetail::into_narrowing`, and `CredentialStoreError::new_*`. Outcome: returns `Ok(CredentialStoreError)` with pointer-sized stack footprint (`std::mem::size_of::<CredentialStoreError>() == std::mem::size_of::<usize>()`).
//!
//! Branches (`CredentialStoreError` inspection, `recovery_action`, opaque member-source downcasting, and consuming `into_unconsumed_inputs` recovery):
//! - `BRANCH-ERROR-INSPECT-CAUSE-AND-CONTEXT@v2`: Condition: `CredentialStoreError` borrowed by shared reference across every boxed private state arm.
//!   Decision: borrows `&*self.state` through `Box<CredentialStoreErrorState>` and projects `disposition` via `into_disposition`, `operation_kind`, `member_identifier` (`Some(member_identifier)` on member-source arms, `None` on refusal-detail arms), `cause` (`CredentialStoreCauseView::MemberSource` or `CredentialStoreCauseView::RefusalDetail`), `refusal_detail` (`Some(&detail)` on refusal-detail and replayed arms, `None` on member-source arms), `has_unconsumed_inputs`, `unconsumed_single_use_form`, and `unconsumed_secret_form` without cloning or exposing secret bytes.
//!   Dependency: `PreEffectCredentialStoreDisposition::into_disposition`, `PostCustodyCredentialStoreDisposition::into_disposition`, `SettledCredentialStoreDisposition::into_disposition`, and `CredentialStoreUnconsumedInputs` accessors. Outcome: returns the exact non-secret metadata and borrowed cause view.
//! - `BRANCH-ERROR-RECOVERY-ACTION-MAPPING`: Condition: `CredentialStoreError::recovery_action(&self)` evaluated across every private state arm.
//!   Decision: exhaustive `match` maps `PostCustodyMemberSource` with `AmbiguousInFlightFailure` to `CredentialStoreRecoveryAction::ReconcileLapsedLease`, maps `PostCustodyMemberSource` with `SettledPostEffectFailure` and every `ReplayedFailure` (for all `SettledCredentialStoreDisposition` variants) to `CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga`, maps `PreEffectMemberSource` with `PreEffectFailure` and `PreEffectRefusal` carrying `UnselectedIdentifier` or `LiveLeaseConflict` (for either `PreEffectCredentialStoreDisposition`) to `CredentialStoreRecoveryAction::VerifyKeystoreAvailability`, and maps `PreEffectMemberSource` with `ValueRefusal` and `PreEffectRefusal` carrying `ReceiptFormRefusal`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput` (for either `PreEffectCredentialStoreDisposition`) to `CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect` (`XA-04`).
//!   Dependency: none. Outcome: returns the deterministic closed `CredentialStoreRecoveryAction` with zero insecure bypass suggestions.
//! - `BRANCH-ERROR-MEMBER-SOURCE-DOWNCAST-HIT`: Condition: `CredentialStoreError` holds a `MemberSource` arm whose boxed opaque error is of concrete type `E: std::error::Error + 'static`, queried via `member_source`, `std::error::Error::source`, and `member_source_as::<E>`. Decision: `member_source` borrows `&**source`, `Error::source` coerces `&**source` to `&(dyn std::error::Error + 'static)` via implicit trait upcasting with zero `as` casts, and `member_source_as::<E>` invokes `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref::<E>`. Dependency: `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref`. Outcome: `member_source` and `Error::source` return `Some(...)`, and `member_source_as::<E>` returns `Some(&E)` equal to the member error.
//! - `BRANCH-ERROR-MEMBER-SOURCE-DOWNCAST-WRONG-TYPE`: Condition: `CredentialStoreError` holds a `MemberSource` arm whose boxed opaque error has concrete type distinct from `OtherError: std::error::Error + 'static`. Decision: `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref::<OtherError>` rejects the mismatched concrete type while `member_source` and `Error::source` still expose the trait object reference. Dependency: `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref`. Outcome: `member_source_as::<OtherError>` returns `None` while `member_source` and `Error::source` return `Some(...)`.
//! - `BRANCH-ERROR-MEMBER-SOURCE-NONE-ON-REFUSAL-DETAIL`: Condition: `CredentialStoreError` holds a `PreEffectRefusal` or `ReplayedFailure` arm, queried via `member_source`, `std::error::Error::source`, or `member_source_as::<E>`. Decision: exhaustive `match` reports zero live opaque member error source. Dependency: none. Outcome: `member_source`, `Error::source`, and `member_source_as::<E>` all return `None`.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT@v2`: Condition: `CredentialStoreError` holding a boxed `PreEffectMemberSource` or `PreEffectRefusal` arm is consumed via `into_unconsumed_inputs(self)`.
//!   Decision: consumes `self` by value, unboxes `*self.state` from `Box<CredentialStoreErrorState>`, and moves out `unconsumed_inputs` intact without copying, cloning, or exposing raw secret bytes (`IW-04`, `CR-07`).
//!   Dependency: none. Outcome: returns `CredentialStoreUnconsumedInputs` carrying the caller's unconsumed `Option<SingleUseWrapper>` and `Option<SecretWrapper>` by move.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-EMPTY-ON-POST-CUSTODY-OR-REPLAY@v2`: Condition: `CredentialStoreError` holding a boxed `PostCustodyMemberSource` or `ReplayedFailure` arm is consumed via `into_unconsumed_inputs(self)`.
//!   Decision: consumes `self` by value, unboxes and drops `*self.state` from `Box<CredentialStoreErrorState>`, and returns `CredentialStoreUnconsumedInputs::empty()`.
//!   Dependency: `CredentialStoreUnconsumedInputs::empty`. Outcome: returns `CredentialStoreUnconsumedInputs { single_use_wrapping_key: None, secret_material: None }`.
//!
//! Branches (`CredentialStoreError`, `CredentialStoreCauseInput`, and `CredentialStoreErrorValidationError` secret-free diagnostics and `#[cfg(any(test, feature = "test-support"))]` outer equality):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `CredentialStoreError` or `CredentialStoreCauseInput` formatted via `std::fmt::Debug` or `CredentialStoreError` formatted via `std::fmt::Display`.
//!   Decision: renders `"credential_store_port"`, `operation_kind.name()`, `disposition.name()`, `member_identifier.name()` and opaque member error message or `CredentialStoreRefusalDetail` `Display` output, `recovery_action().name()`, and `CredentialStoreUnconsumedInputs`'s form-descriptor-only summary without reading or exposing raw secret bytes (`CR-07`, `XA-04`).
//!   Dependency: `CredentialStoreOperationKind::name`, `CredentialStoreDisposition::name`, `CredentialStoreIdentifier::name`, `CredentialStoreRecoveryAction::name`, `CredentialStoreRefusalDetail::fmt`, `CredentialStoreUnconsumedInputs::fmt`, and `std::fmt::Formatter`. Outcome: writes actionable secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `CredentialStoreErrorValidationError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`. Decision: exhaustive `match` formats a secret-free invariant-refusal message using `CredentialStoreDisposition::name` where carried and returns `None` from `Error::source`. Dependency: `CredentialStoreDisposition::name` and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free validation error message and returns `None` from `Error::source`.
//! - `BRANCH-ERROR-TEST-OUTER-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry equal `disposition()`, equal `operation_kind()`, matching outer cause (`MemberSource` with equal `member_identifier` regardless of opaque `source` concrete type or message, or `RefusalDetail` with equal `CredentialStoreRefusalDetail`), and constant-time-equal unconsumed wrapper state (`CredentialStoreUnconsumedInputs::eq`, treating post-custody and replayed arms as empty). Decision: compares outer metadata, outer cause ignoring opaque sources, and constant-time wrapper equality. Dependency: `CredentialStoreRefusalDetail::eq` and `CredentialStoreUnconsumedInputs::eq`. Outcome: returns `true`.
//! - `BRANCH-ERROR-TEST-OUTER-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in `disposition()`, `operation_kind()`, cause arm (`MemberSource` versus `RefusalDetail`), `member_identifier` on `MemberSource`, `CredentialStoreRefusalDetail`, or unconsumed `SingleUseWrapper` / `SecretWrapper` presence, form descriptor, or secret byte content. Decision: compares outer metadata, outer cause, and constant-time wrapper equality across every private state arm. Dependency: `CredentialStoreRefusalDetail::eq` and `CredentialStoreUnconsumedInputs::eq`. Outcome: returns `false`.

mod error_traits;
mod identifiers;
mod interface;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{CredentialStoreIdentifier, CredentialStoreOperationKind};

use self::interface::CredentialStoreErrorState;

#[cfg(any(test, feature = "test-support"))]
pub use self::interface::SyntheticCredentialStoreMemberError;
pub use self::interface::{
    BorrowedCredentialStoreMemberError, CredentialStoreCauseInput, CredentialStoreCauseView,
    CredentialStoreDisposition, CredentialStoreDispositionNarrowing, CredentialStoreError,
    CredentialStoreErrorConstructorParams, CredentialStoreErrorReturn,
    CredentialStoreErrorValidationError, CredentialStoreReceiptFormMismatch,
    CredentialStoreReceiptSlot, CredentialStoreRecoveryAction, CredentialStoreRefusalDetail,
    CredentialStoreRefusalDetailNarrowing, CredentialStoreUnconsumedInputs,
    OpaqueCredentialStoreMemberError, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParams, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
    ReplayedFailureErrorParams, SettledCredentialStoreDisposition,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CredentialStoreErrorConstructorParamsOverrides, CredentialStoreUnconsumedInputsOverrides,
    PostCustodyMemberErrorParamsOverrides, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, ReplayedFailureErrorParamsOverrides,
    SyntheticCredentialStoreMemberErrorOverrides, build_credential_store_error,
    build_credential_store_error_constructor_params, build_credential_store_unconsumed_inputs,
    build_post_custody_member_credential_store_error, build_post_custody_member_error_params,
    build_pre_effect_member_credential_store_error, build_pre_effect_member_error_params,
    build_pre_effect_refusal_credential_store_error, build_pre_effect_refusal_error_params,
    build_replayed_failure_credential_store_error, build_replayed_failure_error_params,
    build_synthetic_credential_store_member_error,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_construction;
#[cfg(test)]
mod test_error_diagnostics_and_eq;
#[cfg(test)]
mod test_error_inspection_and_traits;
#[cfg(test)]
mod test_error_try_new;
#[cfg(test)]
mod test_refusal_detail;
#[cfg(test)]
mod test_unconsumed_inputs;

impl CredentialStoreError {
    /// Infallibly seals a pre-effect opaque member error alongside unconsumed wrappers for move recovery.
    #[must_use]
    pub fn new_pre_effect_member_source(params: PreEffectMemberErrorParams) -> Self {
        Self {
            state: Box::new(CredentialStoreErrorState::PreEffectMemberSource {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                member_identifier: params.member_identifier,
                source: params.source,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly seals a post-custody or unsettled in-flight opaque member error carrying zero unconsumed-wrapper storage.
    #[must_use]
    pub fn new_post_custody_member_source(params: PostCustodyMemberErrorParams) -> Self {
        Self {
            state: Box::new(CredentialStoreErrorState::PostCustodyMemberSource {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                member_identifier: params.member_identifier,
                source: params.source,
            }),
        }
    }

    /// Infallibly seals a pre-effect family-level refusal detail alongside unconsumed wrappers for move recovery.
    #[must_use]
    pub fn new_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self {
        Self {
            state: Box::new(CredentialStoreErrorState::PreEffectRefusal {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                detail: params.detail.into_refusal_detail(),
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly seals a replayed settled failure carrying a data-only [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`] and zero unconsumed-wrapper storage.
    #[must_use]
    pub fn new_replayed_failure(params: ReplayedFailureErrorParams) -> Self {
        Self {
            state: Box::new(CredentialStoreErrorState::ReplayedFailure {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                detail: CredentialStoreRefusalDetail::ReplayedFailure {
                    outcome: params.outcome,
                },
            }),
        }
    }

    /// Validates disposition, cause, and unconsumed-wrapper invariants at an unvalidated boundary and delegates to the matching infallible constructor.
    pub fn try_new(params: CredentialStoreErrorConstructorParams) -> CredentialStoreErrorReturn {
        let CredentialStoreErrorConstructorParams {
            disposition,
            operation_kind,
            cause,
            unconsumed_inputs,
        } = params;

        let narrowed_disposition = disposition.into_narrowing();
        if matches!(
            narrowed_disposition,
            CredentialStoreDispositionNarrowing::PostCustody(_)
        ) && !unconsumed_inputs.is_empty()
        {
            drop(unconsumed_inputs);
            return Err(
                CredentialStoreErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
                    disposition,
                },
            );
        }

        match cause {
            CredentialStoreCauseInput::MemberSource {
                member_identifier,
                source,
            } => match narrowed_disposition {
                CredentialStoreDispositionNarrowing::PreEffect(pre_disposition) => {
                    Ok(Self::new_pre_effect_member_source(PreEffectMemberErrorParams {
                        disposition: pre_disposition,
                        operation_kind,
                        member_identifier,
                        source,
                        unconsumed_inputs,
                    }))
                }
                CredentialStoreDispositionNarrowing::PostCustody(post_disposition) => {
                    Ok(Self::new_post_custody_member_source(PostCustodyMemberErrorParams {
                        disposition: post_disposition,
                        operation_kind,
                        member_identifier,
                        source,
                    }))
                }
            },
            CredentialStoreCauseInput::RefusalDetail(detail) => match detail.into_narrowing() {
                CredentialStoreRefusalDetailNarrowing::PreEffect(pre_detail) => {
                    match narrowed_disposition {
                        CredentialStoreDispositionNarrowing::PreEffect(pre_disposition) => {
                            Ok(Self::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                                disposition: pre_disposition,
                                operation_kind,
                                detail: pre_detail,
                                unconsumed_inputs,
                            }))
                        }
                        CredentialStoreDispositionNarrowing::PostCustody(_) => Err(
                            CredentialStoreErrorValidationError::PostCustodyDispositionOnPreEffectRefusal {
                                disposition,
                            },
                        ),
                    }
                }
                CredentialStoreRefusalDetailNarrowing::Replayed(outcome) => {
                    if !unconsumed_inputs.is_empty() {
                        drop(unconsumed_inputs);
                        return Err(
                            CredentialStoreErrorValidationError::UnconsumedInputsOnReplayedFailure,
                        );
                    }
                    let settled_disposition = match disposition {
                        CredentialStoreDisposition::ValueRefusal => {
                            SettledCredentialStoreDisposition::ValueRefusal
                        }
                        CredentialStoreDisposition::PreEffectFailure => {
                            SettledCredentialStoreDisposition::PreEffectFailure
                        }
                        CredentialStoreDisposition::SettledPostEffectFailure => {
                            SettledCredentialStoreDisposition::SettledPostEffectFailure
                        }
                        CredentialStoreDisposition::AmbiguousInFlightFailure => {
                            return Err(
                                CredentialStoreErrorValidationError::AmbiguousDispositionOnReplayedFailure,
                            );
                        }
                    };
                    Ok(Self::new_replayed_failure(ReplayedFailureErrorParams {
                        disposition: settled_disposition,
                        operation_kind,
                        outcome,
                    }))
                }
            },
        }
    }

    /// Returns this error's widened concrete-independent [`CredentialStoreDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> CredentialStoreDisposition {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource { disposition, .. }
            | CredentialStoreErrorState::PreEffectRefusal { disposition, .. } => {
                disposition.into_disposition()
            }
            CredentialStoreErrorState::PostCustodyMemberSource { disposition, .. } => {
                disposition.into_disposition()
            }
            CredentialStoreErrorState::ReplayedFailure { disposition, .. } => {
                disposition.into_disposition()
            }
        }
    }

    /// Returns the [`CredentialStoreOperationKind`] during which this error occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> CredentialStoreOperationKind {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource { operation_kind, .. }
            | CredentialStoreErrorState::PostCustodyMemberSource { operation_kind, .. }
            | CredentialStoreErrorState::PreEffectRefusal { operation_kind, .. }
            | CredentialStoreErrorState::ReplayedFailure { operation_kind, .. } => *operation_kind,
        }
    }

    /// Returns `Some(member_identifier)` on member-source errors, or `None` on family-level refusal details.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<CredentialStoreIdentifier> {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                member_identifier, ..
            }
            | CredentialStoreErrorState::PostCustodyMemberSource {
                member_identifier, ..
            } => Some(*member_identifier),
            CredentialStoreErrorState::PreEffectRefusal { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => None,
        }
    }

    /// Borrows this error's closed cause as a [`CredentialStoreCauseView`].
    #[must_use]
    pub fn cause(&self) -> CredentialStoreCauseView<'_> {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                member_identifier,
                source,
                ..
            }
            | CredentialStoreErrorState::PostCustodyMemberSource {
                member_identifier,
                source,
                ..
            } => CredentialStoreCauseView::MemberSource {
                member_identifier: *member_identifier,
                source: &**source,
            },
            CredentialStoreErrorState::PreEffectRefusal { detail, .. }
            | CredentialStoreErrorState::ReplayedFailure { detail, .. } => {
                CredentialStoreCauseView::RefusalDetail(detail)
            }
        }
    }

    /// Borrows the family-level [`CredentialStoreRefusalDetail`] in place on refusal-detail and replayed arms, or returns `None` on member-source arms.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&CredentialStoreRefusalDetail> {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource { .. }
            | CredentialStoreErrorState::PostCustodyMemberSource { .. } => None,
            CredentialStoreErrorState::PreEffectRefusal { detail, .. }
            | CredentialStoreErrorState::ReplayedFailure { detail, .. } => Some(detail),
        }
    }

    /// Borrows the opaque member error source on member-source arms, or returns `None` on refusal-detail and replayed arms.
    #[must_use]
    pub fn member_source(&self) -> Option<BorrowedCredentialStoreMemberError<'_>> {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource { source, .. }
            | CredentialStoreErrorState::PostCustodyMemberSource { source, .. } => Some(&**source),
            CredentialStoreErrorState::PreEffectRefusal { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => None,
        }
    }

    /// Downcasts the opaque member error source by reference to concrete error type `E` without cloning or `as` casts.
    #[must_use]
    pub fn member_source_as<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.member_source()
            .and_then(<dyn std::error::Error + Send + Sync + 'static>::downcast_ref::<E>)
    }

    /// Returns the deterministic safe [`CredentialStoreRecoveryAction`] for `XA-04` diagnostics.
    #[must_use]
    pub const fn recovery_action(&self) -> CredentialStoreRecoveryAction {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource { disposition, .. } => {
                match disposition {
                    PreEffectCredentialStoreDisposition::ValueRefusal => {
                        CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect
                    }
                    PreEffectCredentialStoreDisposition::PreEffectFailure => {
                        CredentialStoreRecoveryAction::VerifyKeystoreAvailability
                    }
                }
            }
            CredentialStoreErrorState::PostCustodyMemberSource { disposition, .. } => {
                match disposition {
                    PostCustodyCredentialStoreDisposition::SettledPostEffectFailure => {
                        CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga
                    }
                    PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure => {
                        CredentialStoreRecoveryAction::ReconcileLapsedLease
                    }
                }
            }
            CredentialStoreErrorState::PreEffectRefusal { detail, .. } => match detail {
                CredentialStoreRefusalDetail::UnselectedIdentifier { .. }
                | CredentialStoreRefusalDetail::LiveLeaseConflict => {
                    CredentialStoreRecoveryAction::VerifyKeystoreAvailability
                }
                CredentialStoreRefusalDetail::ReceiptFormRefusal { .. }
                | CredentialStoreRefusalDetail::KeyPayloadMismatch
                | CredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput => {
                    CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect
                }
                CredentialStoreRefusalDetail::ReplayedFailure { .. } => {
                    CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga
                }
            },
            CredentialStoreErrorState::ReplayedFailure { .. } => {
                CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga
            }
        }
    }

    /// Reports whether this error holds at least one unconsumed secret or single-use wrapper.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                unconsumed_inputs, ..
            }
            | CredentialStoreErrorState::PreEffectRefusal {
                unconsumed_inputs, ..
            } => !unconsumed_inputs.is_empty(),
            CredentialStoreErrorState::PostCustodyMemberSource { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => false,
        }
    }

    /// Projects the closed [`SingleUseFormDescriptor`] of any returned single-use wrapping key without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                unconsumed_inputs, ..
            }
            | CredentialStoreErrorState::PreEffectRefusal {
                unconsumed_inputs, ..
            } => unconsumed_inputs.single_use_form_descriptor(),
            CredentialStoreErrorState::PostCustodyMemberSource { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => None,
        }
    }

    /// Projects the closed [`SecretFormDescriptor`] of any returned secret material without consuming `self`.
    #[must_use]
    pub fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor> {
        match &*self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                unconsumed_inputs, ..
            }
            | CredentialStoreErrorState::PreEffectRefusal {
                unconsumed_inputs, ..
            } => unconsumed_inputs.secret_form_descriptor(),
            CredentialStoreErrorState::PostCustodyMemberSource { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => None,
        }
    }

    /// Consumes `self` by value and moves out any pre-effect unconsumed wrappers, or returns [`CredentialStoreUnconsumedInputs::empty`] on post-custody and replayed arms.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        match *self.state {
            CredentialStoreErrorState::PreEffectMemberSource {
                unconsumed_inputs, ..
            }
            | CredentialStoreErrorState::PreEffectRefusal {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            CredentialStoreErrorState::PostCustodyMemberSource { .. }
            | CredentialStoreErrorState::ReplayedFailure { .. } => {
                CredentialStoreUnconsumedInputs::empty()
            }
        }
    }
}
