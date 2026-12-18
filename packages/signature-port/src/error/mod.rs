//! Concrete-independent signature failure disposition, closed refusal detail, and thread-safe signature family error carrying uniquely owned opaque member sources and returning unconsumed single-use signing-material inputs on pre-effect refusal over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-error folder sits immediately above [`crate::declaration`] with zero concrete, algebraic-capability, process-boundary, or vendor cryptographic dependencies, owning the concrete-independent failure classification, opaque member-source custody, closed family-level refusal detail, safe recovery-action projection, and pre-effect single-use signing-material recovery contracts shared by `signature-port`, `plan-orchestrator`, and all eight thin `concrete-signature-*` packages.
//! `SignatureDisposition` retains all four canonical family dispositions (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) even though pure in-process signature concretes declare `SignatureEffectProfile::PureInProcessTransform` in [`crate::declaration`], so `plan-orchestrator` handles every family error through one concrete-independent disposition model and so a future out-of-process signing adapter joins `signature-port` without altering `SignatureDisposition` or `SignatureError`.
//! Address-derivation and subset-only public-key-recovery error variants are excluded because address derivation belongs to `chain-forms-port` over `PrincipalId` from [`protocol_products::deployment_identity`] and public-key recovery is absent from the cohesive `signature-port` surface across all eight `u16` `SignatureSchemeId` schemes from [`protocol_products::key_commitment`] (`CR-03@v2`).
//! Raw secret bytes never enter any error value: unconsumed `SingleUseSigningMaterial` from [`crate::declaration`] stays inside move-only `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] and zeroize-on-drop `SecretWrapper` from [`boundary_wrappers::secret_wrapper`], renders strictly by form descriptor in `Debug` and `Display`, and is recoverable by move solely on `SignatureOperationKind::Sign` `ValueRefusal` and `PreEffectFailure` refusals (including explicit-nonce and per-scheme signature-bound refusals over [`protocol_products::intent_and_voucher_forms`]), whereas `ReplayedFailure` carries only additive-versioned data-only `ObservedSettlementOutcome` observations from [`boundary_wrappers::idempotency_primitives`] with zero stored error codes and zero single-use wrappers remaining.
//!
//! Requirements:
//! - `CR-03@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across error enum variants):
//! - Closed error-domain, failure-disposition, refusal-kind, cause-kind, and safe-recovery-action identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (with `0_u8` reserved and refused so zero-initialized memory and scrubbed buffers never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `*AdmissionReturn` alias (`Result<<Identifier>, SignatureErrorValidationReason>`):
//!   - `SignatureErrorDomain` (`SignatureErrorDomainAdmissionReturn`; `Domain`, `FailureDisposition`, `RefusalKind`, `CauseKind`, `SafeRecoveryAction`, spellings `"domain"`, `"failure_disposition"`, `"refusal_kind"`, `"cause_kind"`, `"safe_recovery_action"`, `u8` wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `SignatureDisposition` (`SignatureDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, `u8` wire codes `1_u8..=4_u8`), exposing `const fn admits_single_use_recovery(self) -> bool` returning `true` for `ValueRefusal` and `PreEffectFailure` and `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`, and `pub const fn into_narrowing(self) -> SignatureDispositionNarrowing` partitioning `self` via one exhaustive consuming `match` checking nothing again (`CR-03@v2`):
//!     Paired with narrowed pre-effect closed set `SignaturePreEffectDisposition` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ValueRefusal`, `PreEffectFailure`; `ALL: [Self; 2]` in strictly ascending `Ord` order, `const fn name(self) -> &'static str` returning `"value_refusal"` or `"pre_effect_failure"`, and total widening `const fn into_disposition(self) -> SignatureDisposition`) and consuming narrowing sum `SignatureDispositionNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AdmittedForSingleUseRecovery(SignaturePreEffectDisposition)`, `ForbidsSingleUseRecovery(SignatureDisposition)`).
//!   - `SignatureRefusalKind` (`SignatureRefusalKindAdmissionReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`, `u8` wire codes `1_u8..=6_u8`).
//!   - `SignatureCauseKind` (`SignatureCauseKindAdmissionReturn`; `MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`, `u8` wire codes `1_u8`, `2_u8`).
//!   - `SignatureSafeRecoveryAction` (`SignatureSafeRecoveryActionAdmissionReturn`; `RejectInputAndInspectCause`, `RetryBeforeEffectWithRecoveredInput`, `CorrectWiringOrPlanSelection`, `AwaitOrReconcileInFlightLease`, `InspectSettledOutcomeWithoutReplay`, spellings `"reject_input_and_inspect_cause"`, `"retry_before_effect_with_recovered_input"`, `"correct_wiring_or_plan_selection"`, `"await_or_reconcile_in_flight_lease"`, `"inspect_settled_outcome_without_replay"`, `u8` wire codes `1_u8..=5_u8`), projecting fail-closed recovery actions without suggesting verification bypasses, nonce reuse, or classical `secp256k1` fallback.
//! - Closed family-level refusal detail and opaque member-source cause types:
//!   - `SignatureRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`), exposing `const fn kind(&self) -> SignatureRefusalKind` and enumerating:
//!     - `ReceiptFormRefusal { expected_slot: SignatureInputSlot }`, typing `expected_slot` as `SignatureInputSlot` from [`crate::declaration`] rather than `&'static str` so failed input slots (`SigningKey`, `VerifyingKey`, `MessageTranscript`, `DigitalSignature`) compare as closed identifiers rather than text;
//!     - `UnselectedIdentifier { identifier: SignatureIdentifier }`, naming a `SignatureIdentifier` from [`crate::declaration`] absent from the constructed `signature-port` member table;
//!     - `ReplayedFailure { outcome: ObservedSettlementOutcome }`, carrying a narrowed data-only `ObservedSettlementOutcome` record from [`boundary_wrappers::idempotency_primitives`] without reconstructing member errors (`CR-03@v2`);
//!     - `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput` for unsettled lease contention, `StageIdempotencyKey` versus `InputFingerprint` disagreement, and duplicate single-use output claims.
//!   - Named opaque member-error aliases `OpaqueSignatureMemberError = Box<dyn std::error::Error + Send + Sync + 'static>` and `BorrowedSignatureMemberError<'a> = &'a (dyn std::error::Error + Send + Sync + 'static)` (keeping trait-object compositions named in `interface.rs` while enforcing unique thread-safe ownership with zero `Arc` or `Rc`).
//!   - Owned cause `SignatureErrorCause` (`Debug`, `Send + Sync + 'static`; `MemberSource(OpaqueSignatureMemberError)`, `RefusalDetail(SignatureRefusalDetail)`, exposing `const fn kind(&self) -> SignatureCauseKind`) paired with borrowed cause view `SignatureErrorCauseRef<'a>` (`Clone`, `Copy`, `Debug`; `MemberSource(BorrowedSignatureMemberError<'a>)`, `RefusalDetail(&'a SignatureRefusalDetail)`).
//!   - Narrowed infallible-constructor cause sums, operation classification, and typed parameter object making illegal `SignatureError` combinations unrepresentable (`CR-03@v2`):
//!     - `SignatureRecoverableSignCause` (`Debug`, `Send + Sync + 'static`; `MemberSource(OpaqueSignatureMemberError)`, `ReceiptFormRefusal { expected_slot: SignatureSignInputSlot }`, `UnselectedIdentifier`, `LiveLeaseConflict`, `KeyPayloadMismatch`), scoping pre-effect `Sign` refusals that admit `Option<SingleUseSigningMaterial>` recovery to `SignatureSignInputSlot` from [`crate::declaration`] while binding `UnselectedIdentifier` directly to outer `member_identifier` and excluding `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`.
//!     - `SignatureSignCause` (`Debug`, `Send + Sync + 'static`; `MemberSource(OpaqueSignatureMemberError)`, `ReceiptFormRefusal { expected_slot: SignatureSignInputSlot }`, `UnselectedIdentifier`, `ReplayedFailure { outcome: ObservedSettlementOutcome }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`), admitting every `Sign`-valid cause without single-use recovery.
//!     - `SignatureVerifyCause` (`Debug`, `Send + Sync + 'static`; `MemberSource(OpaqueSignatureMemberError)`, `ReceiptFormRefusal { expected_slot: SignatureVerifyInputSlot }`, `UnselectedIdentifier`, `ReplayedFailure { outcome: ObservedSettlementOutcome }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`), scoping `Verify` receipt refusals strictly to `SignatureVerifyInputSlot` from [`crate::declaration`].
//!     - `SignatureErrorClassification` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`; `SignPreEffect { disposition: SignaturePreEffectDisposition, cause: SignatureRecoverableSignCause, unconsumed_signing_material: Option<SingleUseSigningMaterial> }`, `SignWithoutRecovery { disposition: SignatureDisposition, cause: SignatureSignCause }`, `Verify { disposition: SignatureDisposition, cause: SignatureVerifyCause }`) and `SignatureErrorParams` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`; `{ pub member_identifier: SignatureIdentifier, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub classification: SignatureErrorClassification }`).
//! - Thread-safe family error, constructor validation reason, and move-preserving constructor refusal error (holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - `SignatureError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `std::error::Error`, unconditional `PartialEq` and `Eq`, form-descriptor-only `Debug`, secret-free `Display`):
//!     Holds private `disposition: SignatureDisposition`, `member_identifier: SignatureIdentifier`, `operation: SignatureOperationKind`, `stage_idempotency_key: Option<StageIdempotencyKey>`, `cause: SignatureErrorCause`, and `unconsumed_signing_material: Option<SingleUseSigningMaterial>`, constructed infallibly from typed state via `pub fn SignatureError::new(params: SignatureErrorParams) -> Self` (with zero runtime checks, `unwrap`, `expect`, or `panic!`, `CR-03@v2`) or at an unvalidated boundary via `SignatureError::try_new(params: SignatureErrorConstructorParams) -> SignatureErrorTryNewReturn` (`Result<SignatureError, SignatureErrorBuildError>`).
//!     Exposes `const fn disposition(&self) -> SignatureDisposition`, `const fn member_identifier(&self) -> SignatureIdentifier`, `const fn operation(&self) -> SignatureOperationKind`, `const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey>`, `const fn cause_kind(&self) -> SignatureCauseKind`, `fn safe_recovery_action(&self) -> SignatureSafeRecoveryAction`, `fn cause(&self) -> SignatureErrorCauseRef<'_>`, `fn refusal_detail(&self) -> Option<&SignatureRefusalDetail>`, `fn member_source(&self) -> Option<BorrowedSignatureMemberError<'_>>`, and `fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, plus `std::error::Error::source` delegating solely on `MemberSource`.
//!     Exposes `const fn has_unconsumed_signing_material(&self) -> bool`, `fn unconsumed_signing_key_form(&self) -> Option<SigningKeyFormDescriptor>`, `fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>`, `fn unconsumed_signing_scheme_id(&self) -> Option<SignatureSchemeId>`, in-place move extractor `fn take_unconsumed_signing_material(&mut self) -> Option<SingleUseSigningMaterial>` (so `plan-orchestrator` or an outer concrete making an inner call can hoist unconsumed single-use inputs while retaining the exact `SignatureError` instance as an opaque source), and consuming by-value extractor `fn into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial>`.
//!     Implements `PartialEq` and `Eq` unconditionally across all build configurations so outer concrete member errors carrying `SignatureError` unchanged on inner calls derive `PartialEq` and `Eq` under default features, comparing `unconsumed_signing_material` by `Option<SigningKeyFormDescriptor>` in non-test builds (preventing secret-byte equality comparison in production) and by constant-time `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`, while stopping at the opaque `MemberSource` boundary.
//!   - `SignatureErrorValidationReason` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) enumerating `UnknownIdentifierName { domain: SignatureErrorDomain, unrecognized_name: String }`, `UnknownU8WireCode { domain: SignatureErrorDomain, wire_code: u8 }`, `UnselectedIdentifierMismatch { member_identifier: SignatureIdentifier, refusal_identifier: SignatureIdentifier }`, `SlotDisallowedForOperation { operation: SignatureOperationKind, expected_slot: SignatureInputSlot }`, `VerifyOperationRejectsSigningMaterial`, `DispositionForbidsSingleUseRecovery { disposition: SignatureDisposition }`, and `RefusalKindForbidsSingleUseRecovery { refusal_kind: SignatureRefusalKind }`.
//!   - `SignatureErrorBuildError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `std::error::Error`, unconditional `PartialEq` and `Eq`, form-descriptor-only `Debug`, secret-free `Display`) holding private `reason: SignatureErrorValidationReason` and `unconsumed_signing_material: Option<SingleUseSigningMaterial>` so a rejected `SignatureError::try_new` call returns any supplied `SingleUseSigningMaterial` unconsumed via `into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial>` alongside `const fn reason(&self) -> &SignatureErrorValidationReason`, `const fn has_unconsumed_signing_material(&self) -> bool`, `fn unconsumed_signing_key_form(&self) -> Option<SigningKeyFormDescriptor>`, and `std::error::Error::source` returning `Some(&self.reason)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `SignatureErrorParamsOverrides` (`#[derive(Default)]` with `member_identifier: Option<SignatureIdentifier>`, `stage_idempotency_key: Option<Option<StageIdempotencyKey>>`, and `classification: Option<SignatureErrorClassification>`) and `build_signature_error_params(overrides: SignatureErrorParamsOverrides) -> SignatureErrorParams` constructing valid typed `SignatureError::new` parameters.
//!   - `SignatureErrorConstructorParamsOverrides` (`#[derive(Default)]` with one `Option` per `SignatureErrorConstructorParams` field, typing `stage_idempotency_key` as `Option<Option<StageIdempotencyKey>>` and `unconsumed_signing_material` as `Option<Option<SingleUseSigningMaterial>>`), `build_signature_error_constructor_params`, and `build_signature_error` constructing a real `SignatureError`.
//!   - `SignatureErrorBuildErrorOverrides` (`#[derive(Default)]` with `reason: Option<SignatureErrorValidationReason>` and `unconsumed_signing_material: Option<Option<SingleUseSigningMaterial>>`) and `build_signature_error_build_error`.
//!
//! Branches (`SignatureErrorDomain::name`, `SignatureDisposition::name`, `SignatureRefusalKind::name`, `SignatureCauseKind::name`, `SignatureSafeRecoveryAction::name`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING`: Condition: any closed variant of `SignatureErrorDomain`, `SignatureDisposition`, `SignatureRefusalKind`, `SignatureCauseKind`, or `SignatureSafeRecoveryAction` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's distinct `&'static str`.
//!
//! Branches (`SignatureErrorDomain::try_from_name`, `SignatureDisposition::try_from_name`, `SignatureRefusalKind::try_from_name`, `SignatureCauseKind::try_from_name`, `SignatureSafeRecoveryAction::try_from_name`):
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` (also delegated by `TryFrom<&str>`) matches one spelling in the target identifier's `ALL` slice. Decision: total spelling scan over `ALL` locates the unique identifier variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice. Decision: boundary admission fails closed under the target identifier's `SignatureErrorDomain` without fallback defaults. Dependency: `<Identifier>::name`. Outcome: returns `Err(SignatureErrorValidationReason::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`SignatureErrorDomain::wire_code`, `SignatureDisposition::wire_code`, `SignatureRefusalKind::wire_code`, `SignatureCauseKind::wire_code`, `SignatureSafeRecoveryAction::wire_code`):
//! - `BRANCH-ERROR-IDENTIFIER-U8-WIRE-CODE`: Condition: any closed variant of `SignatureErrorDomain`, `SignatureDisposition`, `SignatureRefusalKind`, `SignatureCauseKind`, or `SignatureSafeRecoveryAction` is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` code (`0_u8` reserved against zeroed memory and scrubbed buffers). Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//!
//! Branches (`SignatureErrorDomain::try_from_wire_code`, `SignatureDisposition::try_from_wire_code`, `SignatureRefusalKind::try_from_wire_code`, `SignatureCauseKind::try_from_wire_code`, `SignatureSafeRecoveryAction::try_from_wire_code`):
//! - `BRANCH-ERROR-U8-WIRE-CODE-ADMIT-KNOWN`: Condition: boundary `wire_code` (also delegated by `TryFrom<u8>`) equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice. Decision: total wire-code scan over `ALL` maps `wire_code` to its owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-U8-WIRE-CODE-REFUSE-UNKNOWN`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: boundary admission fails closed under the target identifier's `SignatureErrorDomain`. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(SignatureErrorValidationReason::UnknownU8WireCode { domain, wire_code })`.
//!
//! Branches (`SignatureDisposition::admits_single_use_recovery`, `SignatureDisposition::into_narrowing`, `SignaturePreEffectDisposition::name`, `SignaturePreEffectDisposition::into_disposition`):
//! - `BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY`: Condition: `self` is `SignatureDisposition::ValueRefusal` or `SignatureDisposition::PreEffectFailure`. Decision: exhaustive `match` classifies pre-effect payload, verification, receipt, and collaborator failures as eligible to return unconsumed `SingleUseSigningMaterial` by move. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY`: Condition: `self` is `SignatureDisposition::SettledPostEffectFailure` or `SignatureDisposition::AmbiguousInFlightFailure`. Decision: exhaustive `match` forbids single-use input recovery once an effect has entered unsettled in-flight custody or settled. Dependency: none. Outcome: returns `false`.
//! - `BRANCH-DISPOSITION-NARROWING-AND-PROJECTIONS`: Condition: `SignatureDisposition::into_narrowing(self)` is evaluated on any closed `SignatureDisposition` variant, or `name(self)` / `into_disposition(self)` is evaluated on `SignaturePreEffectDisposition`.
//!   Decision: exhaustive consuming `match` maps `ValueRefusal` and `PreEffectFailure` into `SignatureDispositionNarrowing::AdmittedForSingleUseRecovery(SignaturePreEffectDisposition::{ValueRefusal, PreEffectFailure})` and returns `SettledPostEffectFailure` and `AmbiguousInFlightFailure` unchanged in `SignatureDispositionNarrowing::ForbidsSingleUseRecovery(self)` with zero re-checking; `SignaturePreEffectDisposition::into_disposition` widens back to `SignatureDisposition` and `SignaturePreEffectDisposition::name` projects `"value_refusal"` or `"pre_effect_failure"`.
//!   Dependency: `SignatureDisposition::name`. Outcome: returns the exact `SignatureDispositionNarrowing`, `&'static str` spelling, or widened `SignatureDisposition`.
//!
//! Branches (`SignatureRefusalDetail::kind`, `SignatureErrorCause::kind`):
//! - `BRANCH-REFUSAL-DETAIL-KIND@v2`: Condition: `self` is any closed `SignatureRefusalDetail` variant (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`). Decision: exhaustive `match` projects the variant's `SignatureRefusalKind` without cloning `ObservedSettlementOutcome`. Dependency: none. Outcome: returns the matching `SignatureRefusalKind`.
//! - `BRANCH-CAUSE-KIND`: Condition: `self` is `SignatureErrorCause::MemberSource(_)` or `SignatureErrorCause::RefusalDetail(_)`. Decision: exhaustive `match` maps `MemberSource` to `SignatureCauseKind::MemberSource` and `RefusalDetail` to `SignatureCauseKind::RefusalDetail` without touching the boxed member error. Dependency: none. Outcome: returns the matching `SignatureCauseKind`.
//!
//! Branches (`SignatureError::new`):
//! - `BRANCH-NEW-SIGN-PRE-EFFECT`: Condition: `params.classification` is `SignatureErrorClassification::SignPreEffect { disposition, cause, unconsumed_signing_material }`.
//!   Decision: exhaustive consuming `match` widens `disposition.into_disposition()`, sets `operation` to `SignatureOperationKind::Sign`, maps `cause` (`MemberSource`, `ReceiptFormRefusal { expected_slot }` via `SignatureSignInputSlot::into_input_slot`, `UnselectedIdentifier` bound to `params.member_identifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch`) into `SignatureErrorCause`, and moves `unconsumed_signing_material` directly into `SignatureError` with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   Dependency: `SignaturePreEffectDisposition::into_disposition` and `SignatureSignInputSlot::into_input_slot`.
//!   Outcome: returns `SignatureError` with `operation() == SignatureOperationKind::Sign`, `disposition() == disposition.into_disposition()`, and `unconsumed_signing_material` preserved by move.
//! - `BRANCH-NEW-SIGN-WITHOUT-RECOVERY`: Condition: `params.classification` is `SignatureErrorClassification::SignWithoutRecovery { disposition, cause }`.
//!   Decision: exhaustive consuming `match` stores `disposition`, sets `operation` to `SignatureOperationKind::Sign` and `unconsumed_signing_material` to `None`, and maps `cause` (`MemberSource`, `ReceiptFormRefusal { expected_slot }` via `SignatureSignInputSlot::into_input_slot`, `UnselectedIdentifier` bound to `params.member_identifier`, `ReplayedFailure { outcome }` carrying `ObservedSettlementOutcome`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`) into `SignatureErrorCause` with zero runtime checks.
//!   Dependency: `SignatureSignInputSlot::into_input_slot`.
//!   Outcome: returns `SignatureError` with `operation() == SignatureOperationKind::Sign`, `disposition() == disposition`, and `has_unconsumed_signing_material() == false`.
//! - `BRANCH-NEW-VERIFY`: Condition: `params.classification` is `SignatureErrorClassification::Verify { disposition, cause }`.
//!   Decision: exhaustive consuming `match` stores `disposition`, sets `operation` to `SignatureOperationKind::Verify` and `unconsumed_signing_material` to `None`, and maps `cause` (`MemberSource`, `ReceiptFormRefusal { expected_slot }` via `SignatureVerifyInputSlot::into_input_slot`, `UnselectedIdentifier` bound to `params.member_identifier`, `ReplayedFailure { outcome }` carrying `ObservedSettlementOutcome`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`) into `SignatureErrorCause` with zero runtime checks.
//!   Dependency: `SignatureVerifyInputSlot::into_input_slot`.
//!   Outcome: returns `SignatureError` with `operation() == SignatureOperationKind::Verify`, `disposition() == disposition`, and `has_unconsumed_signing_material() == false`.
//!
//! Branches (`SignatureError::try_new`):
//! - `BRANCH-TRY-NEW-UNSELECTED-IDENTIFIER-MISMATCH`: Condition: `params.cause` is `SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::UnselectedIdentifier { identifier })` with `identifier != params.member_identifier`.
//!   Decision: refuses contradictory outer `member_identifier` and inner `UnselectedIdentifier` payload and moves `params.unconsumed_signing_material` intact into `SignatureErrorBuildError`. Dependency: none.
//!   Outcome: returns `Err(SignatureErrorBuildError)` with `reason` equal to `SignatureErrorValidationReason::UnselectedIdentifierMismatch { member_identifier: params.member_identifier, refusal_identifier: identifier }` and unconsumed signing material preserved.
//! - `BRANCH-TRY-NEW-SLOT-DISALLOWED-FOR-OPERATION@v2`: Condition: `params.cause` is `SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::ReceiptFormRefusal { expected_slot })` and `(params.operation, expected_slot)` narrows to `SignatureSignInputSlotNarrowing::Disallowed(expected_slot)` under `SignatureOperationKind::Sign` (`VerifyingKey` or `DigitalSignature`) or `SignatureVerifyInputSlotNarrowing::Disallowed(expected_slot)` under `SignatureOperationKind::Verify` (`SigningKey`).
//!   Decision: exhaustive `match` over `SignatureInputSlot::narrow_for_sign` and `SignatureInputSlot::narrow_for_verify` refuses receipt-form refusal naming an input slot absent from `params.operation` and moves `params.unconsumed_signing_material` intact into `SignatureErrorBuildError`. Dependency: `SignatureInputSlot::narrow_for_sign` and `SignatureInputSlot::narrow_for_verify`.
//!   Outcome: returns `Err(SignatureErrorBuildError)` with `reason` equal to `SignatureErrorValidationReason::SlotDisallowedForOperation { operation: params.operation, expected_slot }` and unconsumed signing material preserved.
//! - `BRANCH-TRY-NEW-VERIFY-REJECTS-SIGNING-MATERIAL@v2`: Condition: `params.cause` passes identifier and operation-slot validation, `params.unconsumed_signing_material.is_some()`, and `params.operation == SignatureOperationKind::Verify`.
//!   Decision: refuses single-use signing-material attachment on `SignatureOperationKind::Verify` (which consumes only multi-use public products) and moves the supplied `SingleUseSigningMaterial` intact into `SignatureErrorBuildError`. Dependency: none.
//!   Outcome: returns `Err(SignatureErrorBuildError)` with `reason` equal to `SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial` and `Some(SingleUseSigningMaterial)` preserved for move recovery.
//! - `BRANCH-TRY-NEW-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY@v2`: Condition: `params.cause` passes identifier and operation-slot validation, `params.operation == SignatureOperationKind::Sign`, `params.unconsumed_signing_material.is_some()`, and `params.disposition.into_narrowing()` is `SignatureDispositionNarrowing::ForbidsSingleUseRecovery(disposition)` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: enforces pre-effect single-use recovery gating so post-effect or ambiguous in-flight failures never carry unconsumed single-use signing material, moving the supplied `SingleUseSigningMaterial` intact into `SignatureErrorBuildError`. Dependency: `SignatureDisposition::into_narrowing`.
//!   Outcome: returns `Err(SignatureErrorBuildError)` with `reason` equal to `SignatureErrorValidationReason::DispositionForbidsSingleUseRecovery { disposition }` and `Some(SingleUseSigningMaterial)` preserved.
//! - `BRANCH-TRY-NEW-REFUSAL-KIND-FORBIDS-SINGLE-USE-RECOVERY@v2`: Condition: `params.cause` is `SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::ReplayedFailure { .. })` (carrying `ObservedSettlementOutcome`) or `SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::AlreadyClaimedSingleUseOutput)`, `params.operation == SignatureOperationKind::Sign`, `params.disposition.admits_single_use_recovery()`, and `params.unconsumed_signing_material.is_some()`.
//!   Decision: refuses unconsumed single-use signing material on `ReplayedFailure` (having returned any unconsumed single-use input on the initial live refusal) and `AlreadyClaimedSingleUseOutput`, moving the supplied `SingleUseSigningMaterial` intact into `SignatureErrorBuildError`. Dependency: `SignatureRefusalDetail::kind` and `SignatureDisposition::into_narrowing`.
//!   Outcome: returns `Err(SignatureErrorBuildError)` with `reason` equal to `SignatureErrorValidationReason::RefusalKindForbidsSingleUseRecovery { refusal_kind }` and `Some(SingleUseSigningMaterial)` preserved.
//! - `BRANCH-TRY-NEW-VALID@v2`: Condition: `params` satisfies unselected-identifier agreement, operation-to-slot membership (`SignatureInputSlot::narrow_for_sign` or `SignatureInputSlot::narrow_for_verify`), and single-use recovery eligibility (`unconsumed_signing_material` is `None`, or `operation == SignatureOperationKind::Sign`, `disposition.into_narrowing()` is `AdmittedForSingleUseRecovery(_)`, and `cause` is neither `ReplayedFailure` nor `AlreadyClaimedSingleUseOutput`).
//!   Decision: admits `disposition`, `member_identifier`, `operation`, `stage_idempotency_key`, uniquely owned `cause` (`OpaqueSignatureMemberError` or `SignatureRefusalDetail` over `ObservedSettlementOutcome`), and `unconsumed_signing_material` into private fields with zero `Arc`/`Rc` sharing and zero secret-byte copy. Dependency: `SignatureInputSlot::narrow_for_sign`, `SignatureInputSlot::narrow_for_verify`, and `SignatureDisposition::into_narrowing`.
//!   Outcome: returns `Ok(SignatureError)`.
//!
//! Branches (`SignatureError::disposition`, `SignatureError::member_identifier`, `SignatureError::operation`, `SignatureError::stage_idempotency_key`, `SignatureError::cause_kind`, `SignatureError::safe_recovery_action`):
//! - `BRANCH-ERROR-METADATA-AND-RECOVERY-ACTION-PROJECTIONS`: Condition: a constructed `SignatureError` is queried via `disposition`, `member_identifier`, `operation`, `stage_idempotency_key`, `cause_kind`, or `safe_recovery_action`.
//!   Decision: projects the stored metadata directly and maps `safe_recovery_action` exhaustively without wildcard arms (`UnselectedIdentifier` to `CorrectWiringOrPlanSelection`; `LiveLeaseConflict` to `AwaitOrReconcileInFlightLease`; `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` to `InspectSettledOutcomeWithoutReplay`; and `MemberSource`, `ReceiptFormRefusal`, or `KeyPayloadMismatch` by `self.disposition`: `ValueRefusal` to `RejectInputAndInspectCause`, `PreEffectFailure` to `RetryBeforeEffectWithRecoveredInput`, `AmbiguousInFlightFailure` to `AwaitOrReconcileInFlightLease`, and `SettledPostEffectFailure` to `InspectSettledOutcomeWithoutReplay`).
//!   Dependency: `SignatureErrorCause::kind`. Outcome: returns the exact stored `SignatureDisposition`, `SignatureIdentifier`, `SignatureOperationKind`, `Option<&StageIdempotencyKey>`, `SignatureCauseKind`, or `SignatureSafeRecoveryAction`.
//!
//! Branches (`SignatureError::cause`, `SignatureError::refusal_detail`, `SignatureError::member_source`, `SignatureError::downcast_member_source`, `SignatureError::source` for `std::error::Error`):
//! - `BRANCH-CAUSE-MEMBER-SOURCE-AND-DOWNCAST-MATCH`: Condition: `self` holds `SignatureErrorCause::MemberSource(source)` and `downcast_member_source::<E>()` is evaluated with `E` matching the concrete's dynamic member error type (or `cause`, `refusal_detail`, `member_source`, or `std::error::Error::source` is evaluated).
//!   Decision: `cause` yields `SignatureErrorCauseRef::MemberSource(&*source)`, `refusal_detail` yields `None`, `member_source` and `Error::source` borrow `&*source` intact without alteration, and `downcast_member_source::<E>()` delegates to `<dyn std::error::Error + 'static>::downcast_ref::<E>()`.
//!   Dependency: `<dyn std::error::Error + 'static>::downcast_ref`. Outcome: `downcast_member_source::<E>()` returns `Some(&E)`, `member_source` and `Error::source` return `Some(...)`, `refusal_detail` returns `None`, and `cause` returns `SignatureErrorCauseRef::MemberSource(...)`.
//! - `BRANCH-CAUSE-MEMBER-SOURCE-DOWNCAST-MISMATCH`: Condition: `self` holds `SignatureErrorCause::MemberSource(source)` and `downcast_member_source::<E>()` is evaluated with an error type `E` distinct from the boxed member error's runtime type.
//!   Decision: `<dyn std::error::Error + 'static>::downcast_ref::<E>()` rejects the mismatched `TypeId` without altering `source`. Dependency: `<dyn std::error::Error + 'static>::downcast_ref`. Outcome: returns `None`.
//! - `BRANCH-CAUSE-REFUSAL-DETAIL`: Condition: `self` holds `SignatureErrorCause::RefusalDetail(detail)`.
//!   Decision: `cause` yields `SignatureErrorCauseRef::RefusalDetail(detail)`, `refusal_detail` borrows `Some(detail)`, and `member_source`, `downcast_member_source::<E>()`, and `std::error::Error::source` return `None` because no live member error exists.
//!   Dependency: none. Outcome: `refusal_detail` returns `Some(&SignatureRefusalDetail)`, `cause` returns `SignatureErrorCauseRef::RefusalDetail(&SignatureRefusalDetail)`, and `member_source`, `downcast_member_source::<E>()`, and `Error::source` return `None`.
//!
//! Branches (`SignatureError::has_unconsumed_signing_material`, `SignatureError::unconsumed_signing_key_form`, `SignatureError::unconsumed_single_use_form`, `SignatureError::unconsumed_signing_scheme_id`, `SignatureError::take_unconsumed_signing_material`, `SignatureError::into_unconsumed_signing_material`):
//! - `BRANCH-SINGLE-USE-RECOVERY-PRESENT`: Condition: `self` holds `Some(SingleUseSigningMaterial)` on an admitted `Sign` `ValueRefusal` or `PreEffectFailure`.
//!   Decision: shared-reference inspectors project `SingleUseSigningMaterial::form_descriptor`, `SingleUseSigningMaterial::single_use_form_descriptor`, and `SigningKeyFormDescriptor::scheme_id` without exposing secret bytes or consuming `self`; `take_unconsumed_signing_material(&mut self)` moves out `Some(SingleUseSigningMaterial)` once via `Option::take` while keeping `self` intact; and `into_unconsumed_signing_material(self)` consumes `self` and moves out `Some(SingleUseSigningMaterial)`.
//!   Dependency: `SingleUseSigningMaterial::form_descriptor`, `SingleUseSigningMaterial::single_use_form_descriptor`, and `SigningKeyFormDescriptor::scheme_id`.
//!   Outcome: `has_unconsumed_signing_material` returns `true`, descriptor and scheme inspectors return `Some(...)`, and `take_unconsumed_signing_material` or `into_unconsumed_signing_material` returns `Some(SingleUseSigningMaterial)` by move.
//! - `BRANCH-SINGLE-USE-RECOVERY-ABSENT`: Condition: `self` holds `None` in `unconsumed_signing_material` (persistent-key `sign` failure, `verify` failure, `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, post-effect or ambiguous in-flight failure, or after a prior `take_unconsumed_signing_material`).
//!   Decision: shared-reference inspectors report absence without touching `self.cause`, and `take_unconsumed_signing_material` or `into_unconsumed_signing_material` returns `None`. Dependency: none.
//!   Outcome: `has_unconsumed_signing_material` returns `false`, and descriptor and scheme inspectors, `take_unconsumed_signing_material`, and `into_unconsumed_signing_material` return `None`.
//!
//! Branches (`SignatureError::eq` for `PartialEq`):
//! - `BRANCH-OUTER-EQUALITY-MATCH@v2`: Condition: `self` and `other` (whether constructed via `SignatureError::new` or `SignatureError::try_new`) carry equal `disposition`, `member_identifier`, `operation`, `stage_idempotency_key`, matching `cause` (`RefusalDetail(a)` and `RefusalDetail(b)` with `a == b` including `ObservedSettlementOutcome` on `ReplayedFailure`, or both `MemberSource(_)` stopping at the opaque member-source boundary), and matching `unconsumed_signing_material` (constant-time `SingleUseSigningMaterial::eq` over form descriptor and secret content under `#[cfg(any(test, feature = "test-support"))]`; `Option<SigningKeyFormDescriptor>` equality in non-test builds).
//!   Decision: compares every owned outer field and refusal detail while stopping at the opaque `MemberSource` boundary.
//!   Dependency: `SignatureRefusalDetail::eq`, `ObservedSettlementOutcome::eq`, and `SingleUseSigningMaterial::form_descriptor` (plus `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`). Outcome: returns `true`.
//! - `BRANCH-OUTER-EQUALITY-MISMATCH@v2`: Condition: `self` and `other` differ in `disposition`, `member_identifier`, `operation`, `stage_idempotency_key`, `cause_kind` (`MemberSource` versus `RefusalDetail`), `SignatureRefusalDetail` value (including `ObservedSettlementOutcome` fields on `ReplayedFailure`), or `unconsumed_signing_material` (presence or `SigningKeyFormDescriptor` in all builds, or secret content under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: detects mismatch across outer metadata, refusal detail, or constant-time test-configuration wrapper comparison.
//!   Dependency: `SignatureRefusalDetail::eq`, `ObservedSettlementOutcome::eq`, and `SingleUseSigningMaterial::form_descriptor` (plus `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`). Outcome: returns `false`.
//!
//! Branches (`SignatureError::fmt` for `std::fmt::Debug` and `std::fmt::Display`):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE@v2`: Condition: `SignatureError` (or `SignatureRecoverableSignCause`, `SignatureSignCause`, `SignatureVerifyCause`, `SignatureErrorClassification`, or `SignatureErrorParams`) is formatted via `std::fmt::Debug` or `std::fmt::Display` (including when carrying `Some(SingleUseSigningMaterial)` or `SignatureRefusalDetail::ReplayedFailure { outcome: ObservedSettlementOutcome }`).
//!   Decision: renders `disposition.name()`, `member_identifier.name()`, `operation.name()`, optional `stage_idempotency_key`, `cause` (`SignatureRefusalDetail` fields via identifier `.name()` spellings and secret-free `ObservedSettlementOutcome` data or `OpaqueSignatureMemberError` formatting), `unconsumed_signing_material` strictly via form-descriptor-only `SingleUseSigningMaterial` `Debug` or `SigningKeyFormDescriptor::name`, and `safe_recovery_action().name()`, never reading or emitting raw secret signing-key bytes and never using `Debug` text as an identifier spelling.
//!   Dependency: `SignatureDisposition::name`, `SignatureIdentifier::name`, `SignatureOperationKind::name`, `SignatureInputSlot::name`, `SignatureRefusalKind::name`, `SignatureSafeRecoveryAction::name`, `SigningKeyFormDescriptor::name`, and `SingleUseSigningMaterial::fmt`.
//!   Outcome: writes secret-free diagnostic or recovery output and returns `std::fmt::Result`.
//!
//! Branches (`SignatureErrorValidationReason::fmt` for `std::fmt::Display`, `SignatureErrorBuildError::reason`, `SignatureErrorBuildError::has_unconsumed_signing_material`, `SignatureErrorBuildError::unconsumed_signing_key_form`, `SignatureErrorBuildError::into_unconsumed_signing_material`, `SignatureErrorBuildError::fmt`, `SignatureErrorBuildError::source`, `SignatureErrorBuildError::eq`):
//! - `BRANCH-BUILD-ERROR-INSPECT-RECOVER-AND-FORMAT@v2`: Condition: any of the seven closed `SignatureErrorValidationReason` variants is formatted via `Display`, or `SignatureErrorBuildError` is queried via `reason`, `has_unconsumed_signing_material`, `unconsumed_signing_key_form`, `std::error::Error::source`, `Debug`, `Display`, or `PartialEq::eq`, or consumed via `into_unconsumed_signing_material`.
//!   Decision: formats `SignatureErrorValidationReason` exhaustively from closed identifier `.name()` spellings and non-secret wire codes; borrows `&self.reason` on `reason` and `Error::source`; returns `Option<SingleUseSigningMaterial>` by move on `into_unconsumed_signing_material`; renders `unconsumed_signing_material` strictly by form descriptor in `Debug` and `Display`; and compares `reason` plus `unconsumed_signing_material` (`Option<SigningKeyFormDescriptor>` in non-test builds; constant-time `Option<SingleUseSigningMaterial>` under `#[cfg(any(test, feature = "test-support"))]`).
//!   Dependency: `SignatureErrorDomain::name`, `SignatureIdentifier::name`, `SignatureOperationKind::name`, `SignatureInputSlot::name`, `SignatureDisposition::name`, `SignatureRefusalKind::name`, `SigningKeyFormDescriptor::name`, and `SingleUseSigningMaterial::fmt` (plus `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//!   Outcome: returns `&SignatureErrorValidationReason`, `bool`, `Option<SigningKeyFormDescriptor>`, moved `Option<SingleUseSigningMaterial>`, `Some(&self.reason)`, `std::fmt::Result`, or equality `bool` with zero secret exposure.
//!
//! Branches (canonical closed-set ordering across `SignatureErrorDomain`, `SignatureDisposition`, `SignaturePreEffectDisposition`, `SignatureDispositionNarrowing`, `SignatureRefusalKind`, `SignatureCauseKind`, and `SignatureSafeRecoveryAction`):
//! - `BRANCH-CLOSED-SET-ORDER@v2`: Condition: closed-set and narrowing-sum values in `error` are compared through `PartialOrd` or `Ord` across adjacent variants and same-arm field variations or collected into `BTreeSet`. Decision: derived `Ord` orders every unit closed set strictly in declaration, widened-counterpart, and ascending `wire_code` order matching its `ALL` slice, and orders `SignatureDispositionNarrowing::AdmittedForSingleUseRecovery` ahead of `SignatureDispositionNarrowing::ForbidsSingleUseRecovery` while ordering same-arm values by their inner disposition. Dependency: none. Outcome: returns `std::cmp::Ordering` with every `ALL` slice and `BTreeSet` iteration strictly ascending.

mod error_fmt;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod projections;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_classifications_and_order;
#[cfg(test)]
mod test_diagnostics_and_build_error;
#[cfg(test)]
mod test_equality_and_diagnostics;
#[cfg(test)]
mod test_infallible_new;
#[cfg(test)]
mod test_projections_and_downcast;
#[cfg(test)]
mod test_try_new_and_recovery;

use crate::declaration::{
    SignatureOperationKind, SignatureSignInputSlotNarrowing, SignatureVerifyInputSlotNarrowing,
};

pub use self::interface::{
    BorrowedSignatureMemberError, OpaqueSignatureMemberError, SignatureCauseKind,
    SignatureCauseKindAdmissionReturn, SignatureDisposition, SignatureDispositionAdmissionReturn,
    SignatureDispositionNarrowing, SignatureError, SignatureErrorBuildError, SignatureErrorCause,
    SignatureErrorCauseRef, SignatureErrorClassification, SignatureErrorConstructorParams,
    SignatureErrorDomain, SignatureErrorDomainAdmissionReturn, SignatureErrorParams,
    SignatureErrorTryNewReturn, SignatureErrorValidationReason, SignaturePreEffectDisposition,
    SignatureRecoverableSignCause, SignatureRefusalDetail, SignatureRefusalKind,
    SignatureRefusalKindAdmissionReturn, SignatureSafeRecoveryAction,
    SignatureSafeRecoveryActionAdmissionReturn, SignatureSignCause, SignatureVerifyCause,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SignatureErrorBuildErrorOverrides, SignatureErrorConstructorParamsOverrides,
    SignatureErrorParamsOverrides, build_signature_error, build_signature_error_build_error,
    build_signature_error_constructor_params, build_signature_error_params,
};

impl SignatureError {
    /// Constructs a [`SignatureError`] infallibly from narrowed [`SignatureErrorParams`] with zero runtime checks (`CR-03@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-03@v2, BRANCH-NEW-SIGN-PRE-EFFECT, BRANCH-NEW-SIGN-WITHOUT-RECOVERY, BRANCH-NEW-VERIFY
    /// // Contract: SignatureError::new constructs pre-effect Sign errors with SingleUseSigningMaterial recovery, Sign errors without recovery (including ObservedSettlementOutcome ReplayedFailure), and Verify errors scoped to SignatureVerifyInputSlot infallibly.
    /// // Arrange: SingleUseSigningMaterial, ObservedSettlementOutcome, and typed SignatureErrorParams for SignPreEffect, SignWithoutRecovery, and Verify.
    /// // Act: construct three SignatureError values via SignatureError::new.
    /// // Assert: SignPreEffect preserves SingleUseSigningMaterial under ValueRefusal, SignWithoutRecovery stores ReplayedFailure with no single-use material, and Verify widens DigitalSignature to SignatureInputSlot::DigitalSignature under Verify.
    /// use boundary_wrappers::idempotency_primitives::{
    ///     FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ///     ObservedSettlementFactKind, ObservedSettlementOutcome,
    ///     ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
    /// };
    /// use boundary_wrappers::secret_wrapper::{
    ///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
    /// };
    /// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
    /// use protocol_products::key_commitment::SignatureSchemeId;
    /// use signature_port::declaration::{
    ///     ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureIdentifier, SignatureInputSlot,
    ///     SignatureKeyUsageIsolation, SignatureOperationKind, SignatureSignInputSlot,
    ///     SignatureVerifyInputSlot, SigningKeyConstructorParams, SigningKeyFormDescriptor,
    ///     SigningKeyView, SingleUseSigningMaterial,
    /// };
    /// use signature_port::error::{
    ///     SignatureDisposition, SignatureError, SignatureErrorClassification,
    ///     SignatureErrorParams, SignaturePreEffectDisposition, SignatureRecoverableSignCause,
    ///     SignatureRefusalDetail, SignatureSignCause, SignatureVerifyCause,
    /// };
    ///
    /// // Arrange
    /// let raw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
    ///     form_descriptor: SecretFormDescriptor::IdentitySigningKey {
    ///         declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
    ///     },
    ///     secret_bytes: vec![0x51_u8; ML_DSA_SEED_SIGNING_KEY_BYTES],
    /// })?;
    /// let material = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
    ///     form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
    ///     view: SigningKeyView {
    ///         scheme_id: SignatureSchemeId::MlDsa87,
    ///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
    ///         public_key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
    ///         composite_component_commitments: None,
    ///         signing_key_material: raw_secret,
    ///     },
    /// })?;
    /// let observation = ObservedServiceSettlement::try_new(
    ///     ObservedServiceSettlementConstructorParams {
    ///         fact_kind: ObservedSettlementFactKind::NoEffectObserved,
    ///         observed_at_unix_millis: 1_700_000_001_000,
    ///         observed_fact_bytes: b"no-remote-effect".to_vec(),
    ///     },
    /// )?;
    /// let replay_outcome = ObservedSettlementOutcome::try_new(
    ///     ObservedSettlementOutcomeConstructorParams {
    ///         record_version: SettlementOutcomeRecordVersion::V1,
    ///         fencing_token: FencingToken::initial(),
    ///         settled_at_unix_millis: 1_700_000_002_000,
    ///         observation,
    ///     },
    /// )?;
    ///
    /// // Act
    /// let sign_pre_effect = SignatureError::new(SignatureErrorParams {
    ///     member_identifier: SignatureIdentifier::MlDsa87,
    ///     stage_idempotency_key: None,
    ///     classification: SignatureErrorClassification::SignPreEffect {
    ///         disposition: SignaturePreEffectDisposition::ValueRefusal,
    ///         cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
    ///             expected_slot: SignatureSignInputSlot::SigningKey,
    ///         },
    ///         unconsumed_signing_material: Some(material),
    ///     },
    /// });
    /// let sign_replay = SignatureError::new(SignatureErrorParams {
    ///     member_identifier: SignatureIdentifier::Secp256k1,
    ///     stage_idempotency_key: None,
    ///     classification: SignatureErrorClassification::SignWithoutRecovery {
    ///         disposition: SignatureDisposition::SettledPostEffectFailure,
    ///         cause: SignatureSignCause::ReplayedFailure {
    ///             outcome: replay_outcome.clone(),
    ///         },
    ///     },
    /// });
    /// let verify_refusal = SignatureError::new(SignatureErrorParams {
    ///     member_identifier: SignatureIdentifier::Ed25519,
    ///     stage_idempotency_key: None,
    ///     classification: SignatureErrorClassification::Verify {
    ///         disposition: SignatureDisposition::ValueRefusal,
    ///         cause: SignatureVerifyCause::ReceiptFormRefusal {
    ///             expected_slot: SignatureVerifyInputSlot::DigitalSignature,
    ///         },
    ///     },
    /// });
    ///
    /// // Assert
    /// assert_eq!(sign_pre_effect.operation(), SignatureOperationKind::Sign);
    /// assert_eq!(sign_pre_effect.disposition(), SignatureDisposition::ValueRefusal);
    /// assert!(sign_pre_effect.has_unconsumed_signing_material());
    /// assert_eq!(sign_replay.operation(), SignatureOperationKind::Sign);
    /// assert_eq!(
    ///     sign_replay.refusal_detail(),
    ///     Some(&SignatureRefusalDetail::ReplayedFailure {
    ///         outcome: replay_outcome,
    ///     })
    /// );
    /// assert!(!sign_replay.has_unconsumed_signing_material());
    /// assert_eq!(verify_refusal.operation(), SignatureOperationKind::Verify);
    /// assert_eq!(
    ///     verify_refusal.refusal_detail(),
    ///     Some(&SignatureRefusalDetail::ReceiptFormRefusal {
    ///         expected_slot: SignatureInputSlot::DigitalSignature,
    ///     })
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn new(params: SignatureErrorParams) -> Self {
        let member_identifier = params.member_identifier;
        let stage_idempotency_key = params.stage_idempotency_key;
        match params.classification {
            SignatureErrorClassification::SignPreEffect {
                disposition,
                cause,
                unconsumed_signing_material,
            } => {
                let mapped_cause = match cause {
                    SignatureRecoverableSignCause::MemberSource(source) => {
                        SignatureErrorCause::MemberSource(source)
                    }
                    SignatureRecoverableSignCause::ReceiptFormRefusal { expected_slot } => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::ReceiptFormRefusal {
                                expected_slot: expected_slot.into_input_slot(),
                            },
                        )
                    }
                    SignatureRecoverableSignCause::UnselectedIdentifier => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::UnselectedIdentifier {
                                identifier: member_identifier,
                            },
                        )
                    }
                    SignatureRecoverableSignCause::LiveLeaseConflict => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::LiveLeaseConflict,
                        )
                    }
                    SignatureRecoverableSignCause::KeyPayloadMismatch => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::KeyPayloadMismatch,
                        )
                    }
                };
                Self {
                    disposition: disposition.into_disposition(),
                    member_identifier,
                    operation: SignatureOperationKind::Sign,
                    stage_idempotency_key,
                    cause: mapped_cause,
                    unconsumed_signing_material,
                }
            }
            SignatureErrorClassification::SignWithoutRecovery { disposition, cause } => {
                let mapped_cause = match cause {
                    SignatureSignCause::MemberSource(source) => {
                        SignatureErrorCause::MemberSource(source)
                    }
                    SignatureSignCause::ReceiptFormRefusal { expected_slot } => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::ReceiptFormRefusal {
                                expected_slot: expected_slot.into_input_slot(),
                            },
                        )
                    }
                    SignatureSignCause::UnselectedIdentifier => SignatureErrorCause::RefusalDetail(
                        SignatureRefusalDetail::UnselectedIdentifier {
                            identifier: member_identifier,
                        },
                    ),
                    SignatureSignCause::ReplayedFailure { outcome } => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::ReplayedFailure { outcome },
                        )
                    }
                    SignatureSignCause::LiveLeaseConflict => SignatureErrorCause::RefusalDetail(
                        SignatureRefusalDetail::LiveLeaseConflict,
                    ),
                    SignatureSignCause::KeyPayloadMismatch => SignatureErrorCause::RefusalDetail(
                        SignatureRefusalDetail::KeyPayloadMismatch,
                    ),
                    SignatureSignCause::AlreadyClaimedSingleUseOutput => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
                        )
                    }
                };
                Self {
                    disposition,
                    member_identifier,
                    operation: SignatureOperationKind::Sign,
                    stage_idempotency_key,
                    cause: mapped_cause,
                    unconsumed_signing_material: None,
                }
            }
            SignatureErrorClassification::Verify { disposition, cause } => {
                let mapped_cause = match cause {
                    SignatureVerifyCause::MemberSource(source) => {
                        SignatureErrorCause::MemberSource(source)
                    }
                    SignatureVerifyCause::ReceiptFormRefusal { expected_slot } => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::ReceiptFormRefusal {
                                expected_slot: expected_slot.into_input_slot(),
                            },
                        )
                    }
                    SignatureVerifyCause::UnselectedIdentifier => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::UnselectedIdentifier {
                                identifier: member_identifier,
                            },
                        )
                    }
                    SignatureVerifyCause::ReplayedFailure { outcome } => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::ReplayedFailure { outcome },
                        )
                    }
                    SignatureVerifyCause::LiveLeaseConflict => SignatureErrorCause::RefusalDetail(
                        SignatureRefusalDetail::LiveLeaseConflict,
                    ),
                    SignatureVerifyCause::KeyPayloadMismatch => SignatureErrorCause::RefusalDetail(
                        SignatureRefusalDetail::KeyPayloadMismatch,
                    ),
                    SignatureVerifyCause::AlreadyClaimedSingleUseOutput => {
                        SignatureErrorCause::RefusalDetail(
                            SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
                        )
                    }
                };
                Self {
                    disposition,
                    member_identifier,
                    operation: SignatureOperationKind::Verify,
                    stage_idempotency_key,
                    cause: mapped_cause,
                    unconsumed_signing_material: None,
                }
            }
        }
    }

    /// Validates identifier agreement, operation-to-slot membership via [`crate::declaration::SignatureInputSlot::narrow_for_sign`] and [`crate::declaration::SignatureInputSlot::narrow_for_verify`], and pre-effect single-use recovery gating via [`SignatureDisposition::into_narrowing`], returning [`SignatureErrorBuildError`] with any unconsumed signing material intact on refusal (`CR-03@v2`).
    pub fn try_new(params: SignatureErrorConstructorParams) -> SignatureErrorTryNewReturn {
        match &params.cause {
            SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::UnselectedIdentifier {
                identifier,
            }) => {
                if *identifier != params.member_identifier {
                    return Err(SignatureErrorBuildError {
                        reason: SignatureErrorValidationReason::UnselectedIdentifierMismatch {
                            member_identifier: params.member_identifier,
                            refusal_identifier: *identifier,
                        },
                        unconsumed_signing_material: params.unconsumed_signing_material,
                    });
                }
            }
            SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot,
            }) => match params.operation {
                SignatureOperationKind::Sign => match expected_slot.narrow_for_sign() {
                    SignatureSignInputSlotNarrowing::Admitted(_) => {}
                    SignatureSignInputSlotNarrowing::Disallowed(disallowed_slot) => {
                        return Err(SignatureErrorBuildError {
                            reason: SignatureErrorValidationReason::SlotDisallowedForOperation {
                                operation: params.operation,
                                expected_slot: disallowed_slot,
                            },
                            unconsumed_signing_material: params.unconsumed_signing_material,
                        });
                    }
                },
                SignatureOperationKind::Verify => match expected_slot.narrow_for_verify() {
                    SignatureVerifyInputSlotNarrowing::Admitted(_) => {}
                    SignatureVerifyInputSlotNarrowing::Disallowed(disallowed_slot) => {
                        return Err(SignatureErrorBuildError {
                            reason: SignatureErrorValidationReason::SlotDisallowedForOperation {
                                operation: params.operation,
                                expected_slot: disallowed_slot,
                            },
                            unconsumed_signing_material: params.unconsumed_signing_material,
                        });
                    }
                },
            },
            SignatureErrorCause::MemberSource(_)
            | SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReplayedFailure { .. }
                | SignatureRefusalDetail::LiveLeaseConflict
                | SignatureRefusalDetail::KeyPayloadMismatch
                | SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
            ) => {}
        }

        if params.unconsumed_signing_material.is_some() {
            match params.operation {
                SignatureOperationKind::Verify => {
                    return Err(SignatureErrorBuildError {
                        reason:
                            SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial,
                        unconsumed_signing_material: params.unconsumed_signing_material,
                    });
                }
                SignatureOperationKind::Sign => {}
            }
            match params.disposition.into_narrowing() {
                SignatureDispositionNarrowing::AdmittedForSingleUseRecovery(_) => {}
                SignatureDispositionNarrowing::ForbidsSingleUseRecovery(disposition) => {
                    return Err(SignatureErrorBuildError {
                        reason:
                            SignatureErrorValidationReason::DispositionForbidsSingleUseRecovery {
                                disposition,
                            },
                        unconsumed_signing_material: params.unconsumed_signing_material,
                    });
                }
            }
            if let SignatureErrorCause::RefusalDetail(detail) = &params.cause {
                let refusal_kind = detail.kind();
                match refusal_kind {
                    SignatureRefusalKind::ReplayedFailure
                    | SignatureRefusalKind::AlreadyClaimedSingleUseOutput => {
                        return Err(SignatureErrorBuildError {
                            reason:
                                SignatureErrorValidationReason::RefusalKindForbidsSingleUseRecovery {
                                    refusal_kind,
                                },
                            unconsumed_signing_material: params.unconsumed_signing_material,
                        });
                    }
                    SignatureRefusalKind::ReceiptFormRefusal
                    | SignatureRefusalKind::UnselectedIdentifier
                    | SignatureRefusalKind::LiveLeaseConflict
                    | SignatureRefusalKind::KeyPayloadMismatch => {}
                }
            }
        }

        Ok(Self {
            disposition: params.disposition,
            member_identifier: params.member_identifier,
            operation: params.operation,
            stage_idempotency_key: params.stage_idempotency_key,
            cause: params.cause,
            unconsumed_signing_material: params.unconsumed_signing_material,
        })
    }
}
