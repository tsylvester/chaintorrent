//! Concrete-independent `CipherDisposition` failure dispositions, `CipherRefusalDetail` family-level refusal causes, and secret-safe thread-safe `CipherError` with opaque member sources and pre-effect single-use piece-group key and initialization-vector recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-error folder of `cipher-port` has zero concrete, adapter, algebraic-capability, or vendor dependencies and owns the single payload-cipher error surface consumed across `cipher-port` (`port`, `call`), `concrete-cipher-aes-256-ctr`, stage concretes, and `plan-orchestrator` saga error handling.
//! It binds `CipherIdentifier`, `CipherOperation`, `CipherInputSlot`, `CipherIvCustodyMode`, `CipherKeyCustodyMode`, `CipherSlicePayloadKind`, `CipherIvFormDescriptor`, `CipherIvSlotFormDescriptor`, `CipherKeySlotFormDescriptor`, `CipherSliceFormDescriptor`, move-only `SingleUseCipherIvProduct`, and `CipherDeclarationError` from [`crate::declaration`].
//! It binds `SecretMaterialKind`, `SecretCustodyClass`, and `SecretWrapperError` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor` and `SingleUseWrapperError` from [`boundary_wrappers::single_use_wrapper`], and additive-versioned data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`].
//! It further binds `DeploymentId` and `DeploymentIdentityError` from [`protocol_products::deployment_identity`], `CounterLayout`, `PieceGeometryForm`, `GroupIndex`, and `PieceGeometryError` from [`protocol_products::piece_geometry`], `PieceGroupKeyFormDescriptor`, move-only `SingleUsePieceGroupKeyProduct`, and `CapsuleAndKeyFormsError` from [`protocol_products::capsule_and_key_forms`], and `SuitePayloadCipherIdentifier` and `CompatibilitySuiteError` from [`protocol_products::compatibility_suite`].
//! Every error value is uniquely owned (`Send + Sync + 'static`, zero `Arc` or `Rc`), carries zero concrete-specific enum variants, zero numeric error codes, and zero raw secret or payload bytes, preserves concrete member errors unchanged behind an opaque downcastable source, and returns unconsumed move-only single-use piece-group key and initialization-vector wrappers by move on pre-effect refusal.
//!
//! Requirements:
//! - `CR-01@v2`
//! - `CR-07@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Named signature aliases in `interface.rs` (preventing inline trait-object or composed `Result` signatures):
//!   - `CipherMemberErrorSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`), uniquely owning a concrete or adapter member error without `Arc` or `Rc` reference sharing.
//!   - `CipherMemberErrorRef<'a>` (`&'a (dyn std::error::Error + Send + Sync + 'static)`) and `CipherStdErrorSourceRef<'a>` (`&'a (dyn std::error::Error + 'static)`), naming borrowed error-source return signatures.
//!   - `CipherErrorTryNewReturn` (`Result<CipherError, CipherErrorValidationError>`), naming the direct two-arm fallible constructor return of `CipherError::try_new`.
//! - Concrete-independent failure disposition `CipherDisposition` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Variants: `ValueRefusal` (payload, receipt-form, counter-overflow, alignment, or member validation refusal with zero irreversible effect performed), `PreEffectFailure` (failure ahead of any irreversible effect entering in-flight store custody), `SettledPostEffectFailure` (observed failure after an effect settled), and `AmbiguousInFlightFailure` (failure while an irreversible effect remains in flight and unsettled).
//!   - Owning all four closed family dispositions even though `CipherIdentifier::Aes256Ctr.declaration()` in [`crate::declaration`] declares `CipherEffectPosture::PureInProcessTransform` keeps `plan-orchestrator` saga handling, direct workspace instrumentation, and future out-of-process or hardware-backed cipher members uniform without modifying `cipher-port`.
//!   - Exposes `CipherDisposition::ALL` (`[Self; 4]`), total lowercase snake-case `const fn name(self) -> &'static str` (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), `const fn admits_single_use_recovery(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`; `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), and `std::fmt::Display` writing `self.name()`, declaring zero numeric error codes so outcome records never persist or reconstruct error codes.
//! - Closed family-level refusal classification and refusal-detail types (`Clone`, `Debug`, `PartialEq`, `Eq`, holding zero concrete-specific variants, zero numeric error codes, and zero raw secret or payload bytes):
//!   - `CipherRefusalKind` (`Copy`, `PartialOrd`, `Ord`, `Hash`; `ReceiptFormRefusal`, `CounterOverflow`, `AlignmentRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`), exposing `ALL` (`[Self; 8]`), `const fn name(self) -> &'static str` (`"receipt_form_refusal"`, `"counter_overflow"`, `"alignment_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`), and `std::fmt::Display` so direct workspace instrumentation renders refusal details as canonical identifiers without text parsing.
//!   - `CipherReceiptRefusalReason`, typing slot-form, suite, cross-slot, and receipt-decoder conformance refusals with closed identifiers and form descriptors rather than closed-set slot strings while carrying upstream product and wrapper errors unchanged:
//!     - Slot-form mismatches: `GeometryFormUnaccepted { received_form: PieceGeometryForm }`, `IvFormUnaccepted { expected_form: CipherIvFormDescriptor, received_form: CipherIvFormDescriptor }`, `IvSlotFormUnaccepted { expected_form: CipherIvSlotFormDescriptor, received_form: CipherIvSlotFormDescriptor }`, `KeySlotFormUnaccepted { expected_form: CipherKeySlotFormDescriptor, received_form: CipherKeySlotFormDescriptor }`, and `SliceFormUnaccepted { expected_form: CipherSliceFormDescriptor, received_form: CipherSliceFormDescriptor }`.
//!     - Operation, custody, and suite mismatches: `OperationSliceKindMismatch { operation: CipherOperation, expected_kind: CipherSlicePayloadKind, received_kind: CipherSlicePayloadKind }`, `OperationIvCustodyDisallowed { operation: CipherOperation, received_mode: CipherIvCustodyMode }`, `IvCustodyModeMismatch { expected_mode: CipherIvCustodyMode, received_mode: CipherIvCustodyMode }`, `KeyCustodyModeMismatch { expected_mode: CipherKeyCustodyMode, received_mode: CipherKeyCustodyMode }`, and `SuiteCipherMismatch { expected_cipher: SuitePayloadCipherIdentifier, received_cipher: SuitePayloadCipherIdentifier }`.
//!     - Cross-slot and wrapper-metadata mismatches: `CrossSlotDeploymentIdMismatch { reference_slot: CipherInputSlot, mismatched_slot: CipherInputSlot, expected_deployment_id: DeploymentId, received_deployment_id: DeploymentId }`, `CrossSlotGroupIndexMismatch { key_group_index: GroupIndex, slice_group_index: GroupIndex }`, `SingleUsePayloadIvFormMismatch { expected_form: SingleUseFormDescriptor, received_form: SingleUseFormDescriptor }`, and `PieceGroupKeySecretMetadataMismatch { expected_material_kind: SecretMaterialKind, received_material_kind: SecretMaterialKind, expected_custody_class: SecretCustodyClass, received_custody_class: SecretCustodyClass }`.
//!     - Intact upstream receipt-decoder and wrapper errors: `Declaration(CipherDeclarationError)` from [`crate::declaration`], `SecretWrapper(SecretWrapperError)` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper(SingleUseWrapperError)` from [`boundary_wrappers::single_use_wrapper`], `DeploymentIdentity(DeploymentIdentityError)` from [`protocol_products::deployment_identity`], `PieceGeometry(PieceGeometryError)` from [`protocol_products::piece_geometry`], `CapsuleAndKeyForms(CapsuleAndKeyFormsError)` from [`protocol_products::capsule_and_key_forms`], and `CompatibilitySuite(CompatibilitySuiteError)` from [`protocol_products::compatibility_suite`].
//!     - Exposes `source(&self) -> Option<CipherStdErrorSourceRef<'_>>` returning `Some(inner)` on the seven carried upstream error variants and `None` on the fourteen direct variants, plus secret-free `std::fmt::Display`.
//!   - `CipherCounterOverflowReason` (`Copy`, `Hash`), typing checked `64`-bit and `32`-bit counter-wraparound and `2^68` / `2^36` addressable-extent refusals (`CR-01`, failing closed before keystream reuse or carry into high-order IV bytes) with `std::fmt::Display`:
//!     - `BlockCounterWraparound { counter_layout: CounterLayout, starting_block_index: u64, block_count: u32 }`, `AddressableExtentExceeded { counter_layout: CounterLayout, max_addressable_bytes: u128, actual_end_byte: u128 }`, `BlockOffsetOutOfWindow { block_offset: u32, block_count: u32 }`, and `CheckedArithmeticOverflow`.
//!   - `CipherAlignmentRefusalReason` (`Copy`, `Hash`), typing `16`-byte AES block-alignment, single-key piece-group containment, layout agreement, slice byte-ceiling, and counter-window agreement refusals (`CR-01`) with `std::fmt::Display`:
//!     - `CounterLayoutDisagreement { expected_layout: CounterLayout, actual_layout: CounterLayout }`, `EmptySlicePayload`, `SliceExceedsMaxBytes { max_bytes: u32, actual_bytes: usize }`, `GroupIndexOutOfBounds { group_index: u64, group_count: u64 }`, `UnalignedGroupByteOffset { block_bytes: u32, group_byte_offset: u32 }`, `UnalignedNonTerminalSlice { block_bytes: u32, slice_byte_length: u32 }`, `SliceStraddlesGroupBoundary { group_index: u64, group_byte_length: u32, group_byte_offset: u32, slice_byte_length: u32 }`, `StartingBlockOffsetMismatch { group_index: u64, group_byte_offset: u32, starting_block_index: u64 }`, and `WindowDescriptorDisagreement { expected_starting_block_index: u64, actual_starting_block_index: u64, expected_byte_length: u32, actual_byte_length: u32, expected_is_final: bool, actual_is_final: bool }`.
//!   - `ClassifyDeclarationErrorParams` (`pub slot: CipherInputSlot`, `pub error: CipherDeclarationError`) and `CipherRefusalDetail`:
//!     - Variants: `ReceiptFormRefusal { slot: CipherInputSlot, reason: CipherReceiptRefusalReason }`, `CounterOverflow { reason: CipherCounterOverflowReason }`, `AlignmentRefusal { reason: CipherAlignmentRefusalReason }`, `UnselectedIdentifier { identifier: CipherIdentifier }`, `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` (carrying additive-versioned data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] with zero stored errors or error codes), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!     - Exposes `const fn kind(&self) -> CipherRefusalKind`, `const fn default_disposition(&self) -> CipherDisposition` (`ValueRefusal` on `ReceiptFormRefusal`, `CounterOverflow`, `AlignmentRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, and `KeyPayloadMismatch`; `PreEffectFailure` on `LiveLeaseConflict`; `SettledPostEffectFailure` on `AlreadyClaimedSingleUseOutput`), `const fn admits_disposition(&self, disposition: CipherDisposition) -> bool`, `const fn admits_single_use_recovery(&self, disposition: CipherDisposition) -> bool`, total classifier `from_declaration_error(params: ClassifyDeclarationErrorParams) -> Self`, `source(&self) -> Option<CipherStdErrorSourceRef<'_>>`, and secret-free `std::fmt::Display`.
//! - Closed family error cause `CipherCauseKind` and `CipherCause`:
//!   - `CipherCauseKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `MemberSource`, `FamilyRefusal`), exposing `ALL` (`[Self; 2]`), `const fn name(self) -> &'static str` (`"member_source"`, `"family_refusal"`), and `std::fmt::Display`.
//!   - `CipherCause` (`Debug`, uniquely owned `!Clone`, `!Copy`, `Send + Sync + 'static`), enumerating `MemberSource { member_identifier: CipherIdentifier, source: CipherMemberErrorSource }` and `FamilyRefusal(CipherRefusalDetail)`:
//!     - Exposes `const fn kind(&self) -> CipherCauseKind`, `const fn member_identifier(&self) -> Option<CipherIdentifier>`, `const fn refusal_detail(&self) -> Option<&CipherRefusalDetail>`, `member_source(&self) -> Option<CipherMemberErrorRef<'_>>`, `downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn admits_disposition(&self, disposition: CipherDisposition) -> bool`, and `const fn admits_single_use_recovery(&self, disposition: CipherDisposition) -> bool`.
//!     - Implements `PartialEq` and `Eq` comparing `member_identifier` while stopping at the opaque `CipherMemberErrorSource` boundary on `MemberSource`, comparing `CipherRefusalDetail` on `FamilyRefusal`, and returning `false` across distinct arms, alongside secret-free `std::fmt::Display`.
//! - Pre-effect move-only single-use recovery carrier `CipherRecoveredSingleUseInputs` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - Holds `pub piece_group_key: Option<SingleUsePieceGroupKeyProduct>` from [`protocol_products::capsule_and_key_forms`] (wrapping memory-only `SecretMaterialKind::PieceGroupKey` inside `SingleUseWrapper`) and `pub initialization_vector: Option<SingleUseCipherIvProduct>` from [`crate::declaration`] (wrapping `PublicSingleUseMaterialKind::PayloadCipherIv` inside `SingleUseWrapper`).
//!   - Grouping both move-only single-use `cipher-port` input slots in one recovery struct returns every unconsumed single-use wrapper submitted to an invocation in a single consuming move extraction on pre-effect refusal (`CR-07`) while admitting `(None, None)` when multi-use `PieceGroupKeyProduct` and `CipherIvProduct` inputs are used.
//!   - Exposes `const fn is_empty(&self) -> bool`, `const fn has_piece_group_key(&self) -> bool`, `const fn has_initialization_vector(&self) -> bool`, `piece_group_key_form(&self) -> Option<PieceGroupKeyFormDescriptor>`, `initialization_vector_form(&self) -> Option<CipherIvFormDescriptor>`, form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` rendering only `Option<PieceGroupKeyFormDescriptor>` and `Option<CipherIvFormDescriptor>`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//! - Constructor invariant errors `CipherErrorInvariantError` and `CipherErrorValidationError`:
//!   - `CipherErrorInvariantError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`), enumerating `DispositionIncompatibleWithRefusalDetail { disposition: CipherDisposition, refusal_kind: CipherRefusalKind }`, `SingleUseRecoveryDisallowedForDisposition { disposition: CipherDisposition }`, and `SingleUseRecoveryDisallowedOnReplayedFailure`.
//!   - `CipherErrorValidationError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, private `reason: CipherErrorInvariantError` and `unconsumed_inputs: CipherRecoveredSingleUseInputs`), preserving unconsumed move-only single-use inputs intact when `CipherError::try_new` rejects an invalid `(disposition, cause, unconsumed_inputs)` combination and exposing `const fn reason(&self) -> &CipherErrorInvariantError`, `const fn unconsumed_inputs(&self) -> &CipherRecoveredSingleUseInputs`, `into_unconsumed_single_use_inputs(self) -> CipherRecoveredSingleUseInputs`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//! - Narrow lifecycle-valid cause and constructor parameter types (`CipherReplayedDisposition`, `CipherValueRefusalCause`, `CipherPreEffectCause`, `CipherSettledPostEffectCause`, `CipherAmbiguousInFlightCause`, and `CipherValidErrorParams`), making illegal `(disposition, cause, unconsumed_inputs)` combinations unrepresentable at compile time:
//!   - `CipherReplayedDisposition` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, omitting unsettled `AmbiguousInFlightFailure`), exposing `ALL` (`[Self; 3]`), total lowercase snake-case `const fn name(self) -> &'static str` (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`), `const fn into_disposition(self) -> CipherDisposition` (and `From<CipherReplayedDisposition> for CipherDisposition`), and `std::fmt::Display` writing `self.name()`.
//!   - `CipherValueRefusalCause` (`Debug`, uniquely owned `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`; `MemberSource { member_identifier: CipherIdentifier, source: CipherMemberErrorSource }`, `ReceiptFormRefusal { slot: CipherInputSlot, reason: CipherReceiptRefusalReason }`, `CounterOverflow { reason: CipherCounterOverflowReason }`, `AlignmentRefusal { reason: CipherAlignmentRefusalReason }`, `UnselectedIdentifier { identifier: CipherIdentifier }`, and `KeyPayloadMismatch`) exposing `into_cause(self) -> CipherCause` and `From<CipherValueRefusalCause> for CipherCause`.
//!   - `CipherPreEffectCause` (`Debug`, uniquely owned `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`; `MemberSource { member_identifier: CipherIdentifier, source: CipherMemberErrorSource }`, `ReceiptFormRefusal { slot: CipherInputSlot, reason: CipherReceiptRefusalReason }`, `CounterOverflow { reason: CipherCounterOverflowReason }`, `AlignmentRefusal { reason: CipherAlignmentRefusalReason }`, `UnselectedIdentifier { identifier: CipherIdentifier }`, `KeyPayloadMismatch`, and `LiveLeaseConflict`) exposing `into_cause(self) -> CipherCause` and `From<CipherPreEffectCause> for CipherCause`.
//!   - `CipherSettledPostEffectCause` (`Debug`, uniquely owned `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`; `MemberSource { member_identifier: CipherIdentifier, source: CipherMemberErrorSource }` and `AlreadyClaimedSingleUseOutput`) and `CipherAmbiguousInFlightCause` (`Debug`, uniquely owned `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`; `MemberSource { member_identifier: CipherIdentifier, source: CipherMemberErrorSource }` and `LiveLeaseConflict`), each exposing `into_cause(self) -> CipherCause` and `From<...> for CipherCause`.
//!   - Closed lifecycle sum `CipherValidErrorParams` (`Debug`, uniquely owned `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`), enumerating `ValueRefusal { cause: CipherValueRefusalCause, unconsumed_inputs: CipherRecoveredSingleUseInputs }`, `PreEffectFailure { cause: CipherPreEffectCause, unconsumed_inputs: CipherRecoveredSingleUseInputs }`, `ReplayedFailure { disposition: CipherReplayedDisposition, outcome: SettlementOutcomeEnvelope }`, `SettledPostEffectFailure { cause: CipherSettledPostEffectCause }`, and `AmbiguousInFlightFailure { cause: CipherAmbiguousInFlightCause }`, omitting `unconsumed_inputs` on `ReplayedFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` at the type level.
//! - Uniquely owned thread-safe secret-safe family error `CipherError`, `CipherErrorConstructorParams`, and `CipherErrorParts` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - `CipherErrorConstructorParams` (`Debug`; `pub disposition: CipherDisposition`, `pub cause: CipherCause`, `pub unconsumed_inputs: CipherRecoveredSingleUseInputs`) and `CipherErrorParts` (`Debug`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`; `pub disposition: CipherDisposition`, `pub cause: CipherCause`, `pub unconsumed_inputs: CipherRecoveredSingleUseInputs`).
//!   - `CipherError` holds private `disposition: CipherDisposition`, `cause: CipherCause`, and `unconsumed_inputs: CipherRecoveredSingleUseInputs`, constructed through total infallible `CipherError::from_valid(params: CipherValidErrorParams) -> CipherError` (and `From<CipherValidErrorParams> for CipherError`) or fallible `CipherError::try_new(params: CipherErrorConstructorParams) -> CipherErrorTryNewReturn` validating unconstrained `CipherErrorConstructorParams` triples into the same private `CipherError` representation.
//!   - Exposing total infallible `CipherError::from_valid` (`From<CipherValidErrorParams>`) over compile-time-admitted `CipherValidErrorParams` alongside `CipherError::try_new` enables `cipher-port/call`, `ICipherPort::invoke` concretes, and stage callers to return direct `Result<CipherOutput, CipherError>` refusal arms in total panic-free Rust (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`) with zero `CipherErrorValidationError` arm while preserving runtime validation of unconstrained `(CipherDisposition, CipherCause, CipherRecoveredSingleUseInputs)` triples.
//!   - Exposes `const fn disposition(&self) -> CipherDisposition`, `const fn cause(&self) -> &CipherCause`, `const fn cause_kind(&self) -> CipherCauseKind`, `const fn member_identifier(&self) -> Option<CipherIdentifier>`, `const fn refusal_detail(&self) -> Option<&CipherRefusalDetail>`, `const fn refusal_kind(&self) -> Option<CipherRefusalKind>`, `member_source(&self) -> Option<CipherMemberErrorRef<'_>>`, `downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn unconsumed_inputs(&self) -> &CipherRecoveredSingleUseInputs`, `const fn has_unconsumed_single_use_inputs(&self) -> bool`, consuming `into_unconsumed_single_use_inputs(self) -> CipherRecoveredSingleUseInputs`, and consuming `into_parts(self) -> CipherErrorParts`.
//!   - Implements form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`, `std::error::Error` (`source(&self)` returning `Some(&**source)` on `CipherCause::MemberSource` for standard error-trait reference downcasting and delegating to `CipherRefusalDetail::source` on `CipherCause::FamilyRefusal`), and unconditional `PartialEq` and `Eq` over `disposition`, `cause`, `unconsumed_inputs.piece_group_key_form()`, and `unconsumed_inputs.initialization_vector_form()`.
//!   - Comparing `unconsumed_inputs` by slot presence and closed form descriptors (`Option<PieceGroupKeyFormDescriptor>` and `Option<CipherIvFormDescriptor>`) on `CipherError` keeps outer `PartialEq` and `Eq` available in production builds (so concrete member errors carrying an inner `CipherError` implement `PartialEq` and `Eq` without comparing raw secret bytes outside tests) and invariant across feature flags, while tests assert exact wrapped key and IV contents in constant time after consuming extraction through `CipherError::into_unconsumed_single_use_inputs`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned test-support sample member error `SampleCipherMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `pub failure_sequence: u32`) with `SampleCipherMemberErrorOverrides` and `build_sample_cipher_member_error` for concrete-free `CipherCause::MemberSource` downcasting fixtures.
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders for every owned struct and error struct: `ClassifyDeclarationErrorParamsOverrides` and `build_classify_declaration_error_params`, `CipherRecoveredSingleUseInputsOverrides` and `build_cipher_recovered_single_use_inputs`, `CipherErrorConstructorParamsOverrides`, `build_cipher_error_constructor_params`, and `build_cipher_error`, `CipherErrorPartsOverrides` and `build_cipher_error_parts`, and `CipherErrorValidationErrorOverrides` and `build_cipher_error_validation_error`.
//!   - Declares zero builders for closed enums (`CipherDisposition`, `CipherReplayedDisposition`, `CipherRefusalKind`, `CipherReceiptRefusalReason`, `CipherCounterOverflowReason`, `CipherAlignmentRefusalReason`, `CipherRefusalDetail`, `CipherCauseKind`, `CipherCause`, `CipherValueRefusalCause`, `CipherPreEffectCause`, `CipherSettledPostEffectCause`, `CipherAmbiguousInFlightCause`, `CipherValidErrorParams`, and `CipherErrorInvariantError`).
//!
//! Branches (`CipherDisposition::name`, `CipherDisposition::admits_single_use_recovery`, and `CipherDisposition::fmt`):
//! - `BRANCH-DISPOSITION-SPELLING-AND-DISPLAY`: Condition: any closed `CipherDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), and `Display::fmt` writes `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's canonical `&'static str` spelling or `std::fmt::Result`.
//! - `BRANCH-DISPOSITION-ADMITS-PRE-EFFECT-SINGLE-USE-RECOVERY`: Condition: `self` is `CipherDisposition::ValueRefusal` or `CipherDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` classifies pre-effect dispositions where zero irreversible effect entered in-flight durable store custody or settled as eligible to return unconsumed single-use inputs by move.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-REFUSES-POST-CUSTODY-SINGLE-USE-RECOVERY`: Condition: `self` is `CipherDisposition::SettledPostEffectFailure` or `CipherDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` refuses returning unconsumed single-use inputs once an effect has entered in-flight durable store custody or settled.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`CipherRefusalKind::name`, `CipherCauseKind::name`, and `std::fmt::Display`):
//! - `BRANCH-REFUSAL-AND-CAUSE-KIND-SPELLING`: Condition: any closed variant of `CipherRefusalKind` (`ReceiptFormRefusal`..=`AlreadyClaimedSingleUseOutput`) or `CipherCauseKind` (`MemberSource`, `FamilyRefusal`) is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical snake-case `&'static str` spelling with zero numeric error codes, and `Display::fmt` writes `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or `std::fmt::Result`.
//!
//! Branches (`CipherRefusalDetail::kind`, `CipherRefusalDetail::default_disposition`, `CipherRefusalDetail::admits_disposition`, and `CipherRefusalDetail::admits_single_use_recovery`):
//! - `BRANCH-REFUSAL-DETAIL-KIND-AND-DEFAULT-DISPOSITION`: Condition: any closed `CipherRefusalDetail` variant is queried via `kind(&self)` or `default_disposition(&self)`.
//!   Decision: exhaustive `match` projects each variant onto its matching `CipherRefusalKind` and canonical `CipherDisposition` (`ValueRefusal` on `ReceiptFormRefusal`, `CounterOverflow`, `AlignmentRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, and `KeyPayloadMismatch`; `PreEffectFailure` on `LiveLeaseConflict`; `SettledPostEffectFailure` on `AlreadyClaimedSingleUseOutput`).
//!   Dependency: none.
//!   Outcome: returns the exact `CipherRefusalKind` or `CipherDisposition`.
//! - `BRANCH-REFUSAL-DETAIL-DISPOSITION-ADMITTED`: Condition: `admits_disposition(&self, disposition)` pairs `ReceiptFormRefusal`, `CounterOverflow`, `AlignmentRefusal`, `UnselectedIdentifier`, or `KeyPayloadMismatch` with `ValueRefusal` or `PreEffectFailure`; `LiveLeaseConflict` with `PreEffectFailure` or `AmbiguousInFlightFailure`; `ReplayedFailure` with `ValueRefusal`, `PreEffectFailure`, or `SettledPostEffectFailure`; or `AlreadyClaimedSingleUseOutput` with `ValueRefusal` or `SettledPostEffectFailure`.
//!   Decision: exhaustive `match` confirms `disposition` agrees with the refusal detail's custody and settlement lifecycle stage.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSAL-DETAIL-DISPOSITION-REFUSED`: Condition: `admits_disposition(&self, disposition)` pairs a pre-effect validation refusal (`ReceiptFormRefusal`, `CounterOverflow`, `AlignmentRefusal`, `UnselectedIdentifier`, or `KeyPayloadMismatch`) with `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, pairs `LiveLeaseConflict` with `ValueRefusal` or `SettledPostEffectFailure`, pairs settled `ReplayedFailure` with unsettled `AmbiguousInFlightFailure`, or pairs settled `AlreadyClaimedSingleUseOutput` with `PreEffectFailure` or `AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` rejects lifecycle-contradictory `(CipherDisposition, CipherRefusalDetail)` pairings.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-REFUSAL-DETAIL-SINGLE-USE-RECOVERY-ELIGIBILITY`: Condition: `admits_single_use_recovery(&self, disposition)` is evaluated across any `CipherRefusalDetail` and `CipherDisposition`.
//!   Decision: checks `disposition.admits_single_use_recovery()` and via exhaustive `match` forces `false` on `CipherRefusalDetail::ReplayedFailure { .. }` because any unconsumed single-use inputs were already returned on the initial refusal.
//!   Dependency: `CipherDisposition::admits_single_use_recovery`.
//!   Outcome: returns `true` solely when `disposition` is `ValueRefusal` or `PreEffectFailure` and `self` is not `ReplayedFailure`, and `false` otherwise.
//!
//! Branches (`CipherRefusalDetail::from_declaration_error`):
//! - `BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW`: Condition: `params.error` is `CipherDeclarationError::CounterBlockOverflow`, `ExtentExceedsMaxAddressableBytes`, `BlockOffsetOutOfRange`, or `ArithmeticOverflow`.
//!   Decision: exhaustive `match` maps checked `64`-bit and `32`-bit counter wraparound, `2^68` and `2^36` addressable-extent ceiling breaches, out-of-window block offsets, and checked integer overflows onto `CipherRefusalDetail::CounterOverflow`.
//!   Dependency: none.
//!   Outcome: returns `CipherRefusalDetail::CounterOverflow { reason }` preserving the exact `CounterLayout`, block indices, block counts, or byte bounds.
//! - `BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL`: Condition: `params.error` is `CipherDeclarationError::CounterLayoutMismatch`, `EmptySlicePayload`, `SliceLengthExceedsMaximum`, `GroupIndexOutOfRange`, `GroupOffsetNotBlockAligned`, `NonTerminalSliceNotBlockAligned`, `GroupCounterOffsetMismatch`, `SliceExceedsGroupBounds`, or `SliceWindowMismatch`.
//!   Decision: exhaustive `match` maps `16`-byte block-alignment violations, single-key piece-group boundary overruns, layout disagreements, slice byte-bound violations, and counter-window mismatches onto `CipherRefusalDetail::AlignmentRefusal`.
//!   Dependency: none.
//!   Outcome: returns `CipherRefusalDetail::AlignmentRefusal { reason }` preserving every geometric bound and offset field.
//! - `BRANCH-CLASSIFY-DECLARATION-RECEIPT-FORM-AND-UPSTREAM-ERRORS`: Condition: `params.error` is `IvFormMismatch`, `IvSlotFormMismatch`, `KeySlotFormMismatch`, `SliceFormMismatch`, `SlicePayloadKindMismatch`, `IvCustodyModeMismatch`, `OperationDisallowsIvCustodyMode`, `KeyCustodyModeMismatch`, any of the carried upstream product or wrapper errors (`SecretWrapper`, `SingleUseWrapper`, `DeploymentIdentity`, `PieceGeometry`, `CapsuleAndKeyForms`, `CompatibilitySuite`), or a versioned-framing, identifier, member-declaration, or digest-bound `CipherDeclarationError` variant.
//!   Decision: exhaustive `match` maps slot form mismatches to their typed `*FormUnaccepted` reason, maps `IvCustodyModeMismatch`, `OperationDisallowsIvCustodyMode`, and `KeyCustodyModeMismatch` to `IvCustodyModeMismatch`, `OperationIvCustodyDisallowed`, and `KeyCustodyModeMismatch`, moves upstream product and wrapper errors unchanged into their matching typed `CipherReceiptRefusalReason` arm, and preserves remaining `CipherDeclarationError` variants intact under `CipherReceiptRefusalReason::Declaration`, tagged with `params.slot`.
//!   Dependency: none.
//!   Outcome: returns `CipherRefusalDetail::ReceiptFormRefusal { slot: params.slot, reason }`.
//!
//! Branches (`CipherReceiptRefusalReason::source`, `CipherRefusalDetail::source`, `CipherCause` projections, and `std::fmt::Display`):
//! - `BRANCH-REFUSAL-SOURCE-UPSTREAM-OR-NONE`: Condition: `CipherReceiptRefusalReason::source(&self)` or `CipherRefusalDetail::source(&self)` is queried across carried upstream error arms (`Declaration`, `SecretWrapper`, `SingleUseWrapper`, `DeploymentIdentity`, `PieceGeometry`, `CapsuleAndKeyForms`, `CompatibilitySuite`) versus direct refusal arms, or refusal types are formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` borrows `Some(inner)` on the carried upstream error variants, returns `None` on all direct refusal variants without reconstructing errors from `ReplayedFailure` outcome records, and formats canonical identifier spellings, form descriptors, geometric bounds, or non-secret settlement metadata with zero raw secret or payload bytes.
//!   Dependency: `CipherInputSlot::name` from [`crate::declaration`], `CounterLayout::name` from [`protocol_products::piece_geometry`], and inner error `Display` implementations.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))` for carried upstream errors, `None` for direct family refusals, or secret-free `std::fmt::Result`.
//! - `BRANCH-CAUSE-INSPECT-AND-DOWNCAST-MEMBER-SOURCE`: Condition: `CipherCause` is `CipherCause::MemberSource { member_identifier, source }` and is queried via `kind`, `member_identifier`, `refusal_detail`, `member_source`, `downcast_member_source_ref::<E>()`, `admits_disposition`, `admits_single_use_recovery`, or `std::fmt::Display`.
//!   Decision: projects `CipherCauseKind::MemberSource`, `Some(member_identifier)`, and `None` for `refusal_detail`, borrows `&**source` via `member_source`, delegates typed downcasting to `<(dyn std::error::Error + 'static)>::downcast_ref::<E>()` (yielding `Some(&E)` when `E` matches the concrete member error type and `None` on type mismatch), admits every `CipherDisposition`, delegates single-use recovery eligibility to `CipherDisposition::admits_single_use_recovery`, and formats `member_identifier.name()` with `source`.
//!   Dependency: `CipherIdentifier::name` from [`crate::declaration`], `<(dyn std::error::Error + 'static)>::downcast_ref`, and `CipherDisposition::admits_single_use_recovery`.
//!   Outcome: returns `CipherCauseKind::MemberSource`, `Some(member_identifier)`, `None` for `refusal_detail`, `Some(&**source)`, `Some(&E)` or `None`, `bool`, or secret-free `std::fmt::Result`.
//! - `BRANCH-CAUSE-INSPECT-FAMILY-REFUSAL`: Condition: `CipherCause` is `CipherCause::FamilyRefusal(detail)` and is queried via `kind`, `member_identifier`, `refusal_detail`, `member_source`, `downcast_member_source_ref::<E>()`, `admits_disposition`, `admits_single_use_recovery`, or `std::fmt::Display`.
//!   Decision: projects `CipherCauseKind::FamilyRefusal`, `None` for `member_identifier`, `Some(detail)` for `refusal_detail`, and `None` for `member_source` and `downcast_member_source_ref::<E>()` (preventing upstream receipt errors from masquerading as concrete member errors), delegates disposition and single-use recovery checks to `CipherRefusalDetail`, and formats `detail`.
//!   Dependency: `CipherRefusalDetail::admits_disposition`, `CipherRefusalDetail::admits_single_use_recovery`, and `CipherRefusalDetail::fmt`.
//!   Outcome: returns `CipherCauseKind::FamilyRefusal`, `None` for member queries, `Some(detail)`, the delegated `bool`, or secret-free `std::fmt::Result`.
//!
//! Branches (`CipherRecoveredSingleUseInputs` projections, diagnostics, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-RECOVERED-INPUTS-PRESENCE-AND-FORM-PROJECTIONS`: Condition: `CipherRecoveredSingleUseInputs` holds any of the four `(Option<SingleUsePieceGroupKeyProduct>, Option<SingleUseCipherIvProduct>)` presence combinations and is queried via `is_empty`, `has_piece_group_key`, `has_initialization_vector`, `piece_group_key_form`, or `initialization_vector_form`.
//!   Decision: inspects `Option` presence and borrows present wrappers via `SingleUsePieceGroupKeyProduct::form_descriptor` and `SingleUseCipherIvProduct::form_descriptor` without consuming wrappers or exposing secret bytes.
//!   Dependency: `SingleUsePieceGroupKeyProduct::form_descriptor` from [`protocol_products::capsule_and_key_forms`] and `SingleUseCipherIvProduct::form_descriptor` from [`crate::declaration`].
//!   Outcome: returns `bool` presence flags, `Option<PieceGroupKeyFormDescriptor>`, and `Option<CipherIvFormDescriptor>`.
//! - `BRANCH-RECOVERED-INPUTS-DESCRIPTOR-ONLY-DIAGNOSTICS`: Condition: `CipherRecoveredSingleUseInputs` is formatted through `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders only `Option<PieceGroupKeyFormDescriptor>` (`PieceGroupKeyFormDescriptor::name`) and `Option<CipherIvFormDescriptor>` (`CipherIvFormDescriptor::name`) and never reads, copies, or formats wrapped key or IV bytes.
//!   Dependency: `PieceGroupKeyFormDescriptor::name` from [`protocol_products::capsule_and_key_forms`], `CipherIvFormDescriptor::name` from [`crate::declaration`], and `std::fmt::Formatter`.
//!   Outcome: writes secret-free form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-RECOVERED-INPUTS-TEST-CONSTANT-TIME-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `CipherRecoveredSingleUseInputs` values are compared via `subtle::ConstantTimeEq::ct_eq` or `PartialEq::eq`.
//!   Decision: compares `Option` presence across `piece_group_key` and `initialization_vector`, delegates present pairs to `SingleUsePieceGroupKeyProduct::ct_eq` and `SingleUseCipherIvProduct::ct_eq`, and combines both slots via bitwise `&` on `subtle::Choice` without early data-dependent secret branching.
//!   Dependency: `SingleUsePieceGroupKeyProduct::ct_eq` from [`protocol_products::capsule_and_key_forms`], `SingleUseCipherIvProduct::ct_eq` from [`crate::declaration`], and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `subtle::Choice` (`1_u8` iff both optional single-use slots match in presence, form descriptor, and wrapped bytes; `0_u8` otherwise) and `bool::from` in `PartialEq::eq`.
//!
//! Branches (`CipherError::from_valid`, `From<CipherValidErrorParams> for CipherError`, narrow lifecycle cause conversions, and `CipherReplayedDisposition`):
//! - `BRANCH-FROM-VALID-LIFECYCLE-CONSTRUCTION`: Condition: any closed `CipherValidErrorParams` variant (`ValueRefusal`, `PreEffectFailure`, `ReplayedFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) is converted into `CipherError` via `CipherError::from_valid` or `CipherError::from`, a narrow lifecycle cause is converted via `into_cause` or `CipherCause::from`, or `CipherReplayedDisposition` is queried via `name(self)`, `into_disposition(self)`, `Display`, or `Ord` across `ALL`.
//!   Decision: exhaustive `match` maps the compile-time-admitted disposition, narrow cause (`MemberSource` or lifecycle-admitted `CipherRefusalDetail`), and optional `CipherRecoveredSingleUseInputs` directly into the shared private `CipherError` representation with zero runtime validation failure arm, zero cloning, zero `Arc` or `Rc` sharing, zero secret copies, and empty `CipherRecoveredSingleUseInputs` on `ReplayedFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`, while `CipherReplayedDisposition` maps `ALL` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`) in strictly ascending `Ord` order to distinct canonical snake-case `&'static str` spellings and matching `CipherDisposition` variants.
//!   Dependency: none (exhaustive in-module projections; `std::fmt::Formatter::write_str` on `CipherReplayedDisposition::fmt`).
//!   Outcome: returns `CipherError` directly (or the projected `CipherCause`, distinct `&'static str` spelling, `CipherDisposition`, or `std::fmt::Result`, with `CipherReplayedDisposition::ALL` strictly ascending under `Ord`).
//!
//! Branches (`CipherError::try_new` and `CipherErrorValidationError`):
//! - `BRANCH-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION`: Condition: `params.cause` is `CipherCause::FamilyRefusal(detail)` and `!detail.admits_disposition(params.disposition)`.
//!   Decision: rejects the lifecycle-contradictory `(disposition, detail)` pairing before constructing `CipherError` and moves `params.unconsumed_inputs` intact into `CipherErrorValidationError`.
//!   Dependency: `CipherCause::admits_disposition`, `CipherRefusalDetail::admits_disposition`, and `CipherRefusalDetail::kind`.
//!   Outcome: returns `Err(CipherErrorValidationError)` carrying `CipherErrorInvariantError::DispositionIncompatibleWithRefusalDetail { disposition: params.disposition, refusal_kind: detail.kind() }` and unconsumed `params.unconsumed_inputs`.
//! - `BRANCH-TRY-NEW-POST-CUSTODY-SINGLE-USE-DISALLOWED`: Condition: `params.cause.admits_disposition(params.disposition)` holds, `!params.disposition.admits_single_use_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`), and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: refuses attaching unconsumed single-use wrappers to a post-custody or post-settlement failure and preserves `params.unconsumed_inputs` intact by move inside `CipherErrorValidationError`.
//!   Dependency: `CipherDisposition::admits_single_use_recovery` and `CipherRecoveredSingleUseInputs::is_empty`.
//!   Outcome: returns `Err(CipherErrorValidationError)` carrying `CipherErrorInvariantError::SingleUseRecoveryDisallowedForDisposition { disposition: params.disposition }` and unconsumed `params.unconsumed_inputs`.
//! - `BRANCH-TRY-NEW-REPLAYED-FAILURE-SINGLE-USE-DISALLOWED`: Condition: `params.cause` is `CipherCause::FamilyRefusal(CipherRefusalDetail::ReplayedFailure { .. })`, `params.disposition` is admitted for `ReplayedFailure`, and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: enforces that a replayed settled failure yields zero single-use wrappers (having returned them on the initial refusal) and preserves `params.unconsumed_inputs` intact by move inside `CipherErrorValidationError`.
//!   Dependency: `CipherCause::admits_single_use_recovery` and `CipherRecoveredSingleUseInputs::is_empty`.
//!   Outcome: returns `Err(CipherErrorValidationError)` carrying `CipherErrorInvariantError::SingleUseRecoveryDisallowedOnReplayedFailure` and unconsumed `params.unconsumed_inputs`.
//! - `BRANCH-TRY-NEW-VALID@v2`: Condition: `params.cause.admits_disposition(params.disposition)` holds and either `params.unconsumed_inputs.is_empty()` or `params.cause.admits_single_use_recovery(params.disposition)` holds (`ValueRefusal` or `PreEffectFailure` on `MemberSource` or any non-`ReplayedFailure` `CipherRefusalDetail`).
//!   Decision: delegates the validated `(params.disposition, params.cause, params.unconsumed_inputs)` triple into the shared private `CipherError` representation used by `CipherError::from_valid` with zero cloning, zero `Arc` or `Rc` sharing, and zero raw secret exposure.
//!   Dependency: `CipherCause::admits_disposition`, `CipherCause::admits_single_use_recovery`, and `CipherRecoveredSingleUseInputs::is_empty`.
//!   Outcome: returns `Ok(CipherError)`.
//! - `BRANCH-VALIDATION-ERROR-RECOVERY-AND-DIAGNOSTICS`: Condition: `CipherErrorValidationError` or `CipherErrorInvariantError` is inspected via `reason`, `unconsumed_inputs`, `into_unconsumed_single_use_inputs`, `std::error::Error::source`, `Debug`, `Display`, or `#[cfg(any(test, feature = "test-support"))]` `PartialEq::eq`.
//!   Decision: borrows `&self.reason` (and returns `Some(&self.reason)` from `Error::source`), moves out `self.unconsumed_inputs` on `into_unconsumed_single_use_inputs`, renders descriptor-only diagnostics with zero secret bytes, and compares `reason` plus constant-time `unconsumed_inputs` under test configurations.
//!   Dependency: `CipherDisposition::name`, `CipherRefusalKind::name`, and `CipherRecoveredSingleUseInputs` formatting and test-configuration equality.
//!   Outcome: returns `&CipherErrorInvariantError`, unconsumed `CipherRecoveredSingleUseInputs`, `Some(&self.reason)`, secret-free `std::fmt::Result`, or `bool`.
//!
//! Branches (`CipherError` inspection, opaque-source downcasting, single-use move recovery, outer equality, `std::error::Error::source`, and diagnostics):
//! - `BRANCH-ERROR-INSPECT-AND-OPAQUE-MEMBER-DOWNCAST`: Condition: `CipherError` is borrowed via `disposition`, `cause`, `cause_kind`, `member_identifier`, `refusal_detail`, `refusal_kind`, `member_source`, `downcast_member_source_ref::<E>()`, `unconsumed_inputs`, or `has_unconsumed_single_use_inputs`.
//!   Decision: projects closed identifiers and refusal details without copying or consuming single-use inputs, and delegates `downcast_member_source_ref::<E>()` to `CipherCause::downcast_member_source_ref::<E>()` so callers naming concrete member error type `E` recover `Some(&E)` by reference (including nested inner-family errors carried inside `E`) while callers naming a different type or inspecting a `FamilyRefusal` receive `None`.
//!   Dependency: `CipherCause::downcast_member_source_ref`, `CipherRefusalDetail::kind`, and `CipherRecoveredSingleUseInputs::is_empty`.
//!   Outcome: returns the exact `CipherDisposition`, `&CipherCause`, `CipherCauseKind`, `Option<CipherIdentifier>`, `Option<&CipherRefusalDetail>`, `Option<CipherRefusalKind>`, `Option<CipherMemberErrorRef<'_>>`, `Option<&E>`, `&CipherRecoveredSingleUseInputs`, or `bool`.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-SINGLE-USE-AND-PARTS`: Condition: `CipherError` is consumed by value via `into_unconsumed_single_use_inputs(self)` or `into_parts(self)`.
//!   Decision: moves `self.unconsumed_inputs` (`Option<SingleUsePieceGroupKeyProduct>` and `Option<SingleUseCipherIvProduct>`) out by value—dropping any boxed opaque member source or refusal detail on `into_unconsumed_single_use_inputs` or returning `CipherErrorParts { disposition, cause, unconsumed_inputs }` on `into_parts`—with zero secret byte copies.
//!   Dependency: none.
//!   Outcome: returns `CipherRecoveredSingleUseInputs` or `CipherErrorParts` transferring unconsumed move-only single-use wrappers intact to the caller.
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `CipherError` values (and two `CipherCause` values) are compared via `PartialEq::eq` in any build configuration (or two `CipherErrorParts` values under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: compares `disposition`, `cause` (exact `CipherRefusalDetail` equality on `FamilyRefusal`, `member_identifier` equality stopping at the opaque `CipherMemberErrorSource` boundary on `MemberSource`, and `false` across distinct arms), `unconsumed_inputs.piece_group_key_form()`, and `unconsumed_inputs.initialization_vector_form()` without reading raw secret bytes (while `CipherErrorParts::eq` under `#[cfg(any(test, feature = "test-support"))]` compares constant-time `unconsumed_inputs`).
//!   Dependency: `CipherCause::eq`, `CipherRefusalDetail::eq`, `CipherRecoveredSingleUseInputs::piece_group_key_form`, and `CipherRecoveredSingleUseInputs::initialization_vector_form`.
//!   Outcome: returns `true` iff disposition, non-opaque cause fields, and unconsumed single-use slot presence and form descriptors all match, and `false` otherwise.
//! - `BRANCH-ERROR-STD-SOURCE-AND-SECRET-SAFE-DIAGNOSTICS`: Condition: `CipherError` is inspected via `std::error::Error::source` or formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: returns `Some(&**source)` on `CipherCause::MemberSource` (enabling standard `std::error::Error::source` reference downcasting) and delegates to `CipherRefusalDetail::source` on `CipherCause::FamilyRefusal`, while `Debug` and `Display` render only `disposition.name()`, `cause` diagnostics, and `unconsumed_inputs` closed form descriptors with zero raw secret key or payload bytes.
//!   Dependency: `CipherDisposition::name`, `CipherRefusalDetail::source`, and `CipherRecoveredSingleUseInputs` formatting.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>` or secret-free `std::fmt::Result`.
//!
//! Branches (canonical closed-set ordering across `CipherDisposition`, `CipherRefusalKind`, and `CipherCauseKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `CipherDisposition`, `CipherRefusalKind`, or `CipherCauseKind` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod cause_and_recovery;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
mod refusal_detail;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cipher_error;
#[cfg(test)]
mod test_declaration_classification;
#[cfg(test)]
mod test_from_valid;
#[cfg(test)]
mod test_recovery_and_error;
#[cfg(test)]
mod test_refusal_and_cause;
#[cfg(test)]
mod test_valid_lifecycle;
mod valid_lifecycle;

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::CipherIdentifier;

pub use self::interface::{
    CipherAlignmentRefusalReason, CipherAmbiguousInFlightCause, CipherCause, CipherCauseKind,
    CipherCounterOverflowReason, CipherDisposition, CipherError, CipherErrorConstructorParams,
    CipherErrorInvariantError, CipherErrorParts, CipherErrorTryNewReturn,
    CipherErrorValidationError, CipherMemberErrorRef, CipherMemberErrorSource,
    CipherPreEffectCause, CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs,
    CipherRefusalDetail, CipherRefusalKind, CipherReplayedDisposition,
    CipherSettledPostEffectCause, CipherStdErrorSourceRef, CipherValidErrorParams,
    CipherValueRefusalCause, ClassifyDeclarationErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CipherErrorConstructorParamsOverrides, CipherErrorPartsOverrides,
    CipherErrorValidationErrorOverrides, CipherRecoveredSingleUseInputsOverrides,
    ClassifyDeclarationErrorParamsOverrides, SampleCipherMemberError,
    SampleCipherMemberErrorOverrides, build_cipher_error, build_cipher_error_constructor_params,
    build_cipher_error_parts, build_cipher_error_validation_error,
    build_cipher_recovered_single_use_inputs, build_classify_declaration_error_params,
    build_sample_cipher_member_error,
};

impl Display for CipherErrorInvariantError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DispositionIncompatibleWithRefusalDetail {
                disposition,
                refusal_kind,
            } => write!(
                f,
                "cipher disposition {} is incompatible with refusal detail {}",
                disposition.name(),
                refusal_kind.name()
            ),
            Self::SingleUseRecoveryDisallowedForDisposition { disposition } => write!(
                f,
                "unconsumed single-use recovery is disallowed for cipher disposition {}",
                disposition.name()
            ),
            Self::SingleUseRecoveryDisallowedOnReplayedFailure => {
                f.write_str("unconsumed single-use recovery is disallowed on replayed_failure")
            }
        }
    }
}

impl Error for CipherErrorInvariantError {}

impl CipherErrorValidationError {
    /// Borrows the closed [`CipherErrorInvariantError`] invariant violation reason.
    #[must_use]
    pub const fn reason(&self) -> &CipherErrorInvariantError {
        &self.reason
    }

    /// Borrows the preserved unconsumed [`CipherRecoveredSingleUseInputs`].
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &CipherRecoveredSingleUseInputs {
        &self.unconsumed_inputs
    }

    /// Consumes `self` and moves out the preserved [`CipherRecoveredSingleUseInputs`] intact.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> CipherRecoveredSingleUseInputs {
        *self.unconsumed_inputs
    }
}

impl Debug for CipherErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherErrorValidationError")
            .field("reason", &self.reason)
            .field("unconsumed_inputs", &*self.unconsumed_inputs)
            .finish()
    }
}

impl Display for CipherErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cipher error invariant violation: {} (unconsumed_inputs={})",
            self.reason, self.unconsumed_inputs
        )
    }
}

impl Error for CipherErrorValidationError {
    fn source(&self) -> Option<CipherStdErrorSourceRef<'_>> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CipherErrorValidationError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && *self.unconsumed_inputs == *other.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CipherErrorValidationError {}

impl CipherError {
    pub(super) fn from_unchecked(
        disposition: CipherDisposition,
        cause: CipherCause,
        unconsumed_inputs: CipherRecoveredSingleUseInputs,
    ) -> Self {
        Self {
            disposition,
            cause: Box::new(cause),
            unconsumed_inputs: Box::new(unconsumed_inputs),
        }
    }

    /// Validates `(disposition, cause, unconsumed_inputs)` lifecycle invariants and constructs [`CipherError`], preserving unconsumed single-use inputs by move inside [`CipherErrorValidationError`] on invariant failure.
    pub fn try_new(params: CipherErrorConstructorParams) -> CipherErrorTryNewReturn {
        if !params.cause.admits_disposition(params.disposition)
            && let CipherCause::FamilyRefusal(detail) = &params.cause
        {
            return Err(CipherErrorValidationError {
                reason: CipherErrorInvariantError::DispositionIncompatibleWithRefusalDetail {
                    disposition: params.disposition,
                    refusal_kind: detail.kind(),
                },
                unconsumed_inputs: Box::new(params.unconsumed_inputs),
            });
        }
        if !params.unconsumed_inputs.is_empty() {
            if !params.disposition.admits_single_use_recovery() {
                return Err(CipherErrorValidationError {
                    reason: CipherErrorInvariantError::SingleUseRecoveryDisallowedForDisposition {
                        disposition: params.disposition,
                    },
                    unconsumed_inputs: Box::new(params.unconsumed_inputs),
                });
            }
            if !params.cause.admits_single_use_recovery(params.disposition) {
                return Err(CipherErrorValidationError {
                    reason: CipherErrorInvariantError::SingleUseRecoveryDisallowedOnReplayedFailure,
                    unconsumed_inputs: Box::new(params.unconsumed_inputs),
                });
            }
        }
        Ok(Self::from_unchecked(
            params.disposition,
            params.cause,
            params.unconsumed_inputs,
        ))
    }

    /// Returns the concrete-independent [`CipherDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> CipherDisposition {
        self.disposition
    }

    /// Borrows the closed [`CipherCause`].
    #[must_use]
    pub const fn cause(&self) -> &CipherCause {
        &self.cause
    }

    /// Projects the closed [`CipherCauseKind`].
    #[must_use]
    pub const fn cause_kind(&self) -> CipherCauseKind {
        self.cause.kind()
    }

    /// Projects the concrete or adapter [`CipherIdentifier`] when caused by [`CipherCause::MemberSource`].
    #[must_use]
    pub const fn member_identifier(&self) -> Option<CipherIdentifier> {
        self.cause.member_identifier()
    }

    /// Borrows the [`CipherRefusalDetail`] when caused by [`CipherCause::FamilyRefusal`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&CipherRefusalDetail> {
        self.cause.refusal_detail()
    }

    /// Projects the closed [`CipherRefusalKind`] when caused by [`CipherCause::FamilyRefusal`].
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<CipherRefusalKind> {
        match self.cause.refusal_detail() {
            Some(detail) => Some(detail.kind()),
            None => None,
        }
    }

    /// Borrows the opaque [`CipherMemberErrorRef`] when caused by [`CipherCause::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<CipherMemberErrorRef<'_>> {
        self.cause.member_source()
    }

    /// Reference-downcasts the opaque member error source to concrete member error type `E` when caused by [`CipherCause::MemberSource`].
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.cause.downcast_member_source_ref::<E>()
    }

    /// Borrows the unconsumed [`CipherRecoveredSingleUseInputs`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &CipherRecoveredSingleUseInputs {
        &self.unconsumed_inputs
    }

    /// Returns `true` when at least one unconsumed single-use wrapper is carried for pre-effect recovery.
    #[must_use]
    pub const fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.unconsumed_inputs.is_empty()
    }

    /// Consumes `self` and moves out [`CipherRecoveredSingleUseInputs`] intact with zero secret byte copies.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> CipherRecoveredSingleUseInputs {
        *self.unconsumed_inputs
    }

    /// Consumes `self` and returns its owned [`CipherErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> CipherErrorParts {
        CipherErrorParts {
            disposition: self.disposition,
            cause: *self.cause,
            unconsumed_inputs: *self.unconsumed_inputs,
        }
    }
}

impl Debug for CipherError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherError")
            .field("disposition", &self.disposition.name())
            .field("cause", &format_args!("{}", self.cause))
            .field("unconsumed_inputs", &*self.unconsumed_inputs)
            .finish()
    }
}

impl Display for CipherError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cipher error ({}): {} [{}]",
            self.disposition.name(),
            self.cause,
            self.unconsumed_inputs
        )
    }
}

impl Error for CipherError {
    fn source(&self) -> Option<CipherStdErrorSourceRef<'_>> {
        match &*self.cause {
            CipherCause::MemberSource { source, .. } => {
                let err_ref: CipherStdErrorSourceRef<'_> = &**source;
                Some(err_ref)
            }
            CipherCause::FamilyRefusal(detail) => detail.source(),
        }
    }
}

impl PartialEq for CipherError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.unconsumed_inputs.piece_group_key_form()
                == other.unconsumed_inputs.piece_group_key_form()
            && self.unconsumed_inputs.initialization_vector_form()
                == other.unconsumed_inputs.initialization_vector_form()
    }
}

impl Eq for CipherError {}
