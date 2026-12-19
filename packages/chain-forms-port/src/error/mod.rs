//! Concrete-independent failure dispositions, closed family refusal details, and thread-safe chain-forms family error with opaque member sources and pre-effect single-use input recovery over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-port error folder owns the concrete-independent failure surface shared across classical-launch `Base` `evm` and post-quantum `Chain_PQ` `pq` transcript, principal-derivation, and explicit-`IntentNonce` signed-intent transforms, with zero concrete-specific variants, zero vendor or algebraic-capability types, and zero `Arc` or `Rc` reference sharing.
//! Pairing `ChainFormsDisposition` with either a uniquely owned opaque member source (`Box<dyn std::error::Error + Send + Sync + 'static>`) or a closed `ChainFormsRefusalDetail` keeps `chain-forms-port` independent of concrete chain-forms packages while preserving intact reference downcasting for callers that name a concrete member error.
//! Keeping unconsumed move-only single-use inputs (`SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] and `SignedIntentProduct` / `ClaimVoucherProduct` from [`protocol_products::intent_and_voucher_forms`]) wrapped inside `ChainFormsSingleUseInput` preserves `X33` single-nonce and single-use custody across pre-effect refusals while delegating diagnostics strictly to form-descriptor-only `Debug` and `Display` rendering (`CR-07` over [`boundary_wrappers::secret_wrapper`]).
//!
//! Requirements:
//! - `CR-09@v2`
//! - `LC-13@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed domain, failure-disposition, input-slot, and single-use-input-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized memory and ABI zero-padding never alias a valid variant), boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named two-arm `*AdmissionReturn` (`Result<Self, ChainFormsErrorIdentifierError>`):
//!   - `ChainFormsErrorDomain` (`ChainFormsErrorDomainAdmissionReturn`; `ErrorDomain`, `Disposition`, `PreEffectDisposition`, `InputSlot`, `SingleUseInputKind`, spellings `"error_domain"`, `"chain_forms_disposition"`, `"chain_forms_pre_effect_disposition"`, `"chain_forms_input_slot"`, `"chain_forms_single_use_input_kind"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and invalid-wire-code refusals without holding closed-set domain names as text.
//!   - `ChainFormsDisposition` (`ChainFormsDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`), exposing `const fn admits_single_use_recovery(self) -> bool` (`true` on `ValueRefusal | PreEffectFailure`; `false` on `SettledPostEffectFailure | AmbiguousInFlightFailure`) and `const fn as_pre_effect(self) -> Option<ChainFormsPreEffectDisposition>`.
//!   - `ChainFormsPreEffectDisposition` (`ChainFormsPreEffectDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, spellings `"value_refusal"` and `"pre_effect_failure"`, wire codes `1_u8` and `2_u8`), exposing `const fn into_disposition(self) -> ChainFormsDisposition` so single-use recovery attachment is restricted by type to pre-effect dispositions.
//!   - `ChainFormsInputSlot` (`ChainFormsInputSlotAdmissionReturn`; `HandshakeKeyCommitment`, `PqKeyCommitment`, `DidDocumentAnchor`, `DeliveryStatement`, `PopStatement`, `DeploymentHashCard`, `ContentTerms`, `PaymentAssetId`, `DeploymentAllocation`, `TargetContract`, `ActingIdentity`, `Caip2ChainId`, `IntentNonce`, `IntentCallPayload`, `UnsignedIntentTranscript`, `SignerKeyCommitment`, `IntentSignature`, `SignedIntent`, `ClaimVoucher`, `StatementTranscript`, `CompatibilitySuite`, spellings `"handshake_key_commitment"` through `"compatibility_suite"`, wire codes `1_u8..=21_u8`), typing `ReceiptFormRefusal` slot attribution across all `ChainFormsOperationKind` operations and `ChainFormsPlanParams` expectations from [`crate::declaration`] without carrying closed-set slot names as text.
//!   - `ChainFormsSingleUseInputKind` (`ChainFormsSingleUseInputKindAdmissionReturn`; `BoundaryWrapper`, `SignedIntent`, `ClaimVoucher`, spellings `"boundary_single_use_wrapper"`, `"signed_intent_product"`, `"claim_voucher_product"`, wire codes `1_u8..=3_u8`).
//! - Secret-free uniquely owned boundary identifier error `ChainFormsErrorIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles) enumerating `UnrecognizedIdentifierName { domain: ChainFormsErrorDomain, unrecognized_name: String }` and `InvalidWireCode { domain: ChainFormsErrorDomain, wire_code: u8 }`.
//! - Closed member, stage-key, and operation context descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) avoiding nested `Option<Option<T>>` builder states while recording exact stage and operation attribution:
//!   - `ChainFormsMemberContext` (`Unbound`, `Selected(ChainFormsIdentifier)` over `ChainFormsIdentifier` from [`crate::declaration`], exposing `const fn identifier(self) -> Option<ChainFormsIdentifier>`).
//!   - `ChainFormsStageKeyContext` (`Absent`, `Bound(StageIdempotencyKey)` over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], exposing `const fn stage_key(&self) -> Option<&StageIdempotencyKey>`).
//!   - `ChainFormsErrorContext { pub member: ChainFormsMemberContext, pub operation: ChainFormsOperationKind, pub stage_key: ChainFormsStageKeyContext }` over `ChainFormsOperationKind` from [`crate::declaration`].
//! - Closed family-level refusal detail `ChainFormsRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) covering every family refusal where no live concrete member error exists:
//!   - Variants: `ReceiptFormRefusal { expected_slot: ChainFormsInputSlot }`, `UnselectedIdentifier { identifier: ChainFormsIdentifier }`, `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` (carrying the data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] with zero stored error objects, error codes, or reconstructed member errors), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!   - Exposes `const fn admits_single_use_recovery(&self) -> bool` returning `true` for `ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, and `KeyPayloadMismatch` and `false` for `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`, because a replayed settled failure already returned its single-use inputs on the initial refusal and an already-claimed output follows committed settlement after custodied input erasure.
//! - Move-only unconsumed single-use input container `ChainFormsSingleUseInput` (omitting `Clone` and `Copy`, never reference-shared via `Arc` or `Rc`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`):
//!   - Variants: `BoundaryWrapper(SingleUseWrapper)` over [`boundary_wrappers::single_use_wrapper`], `SignedIntent(SignedIntentProduct)` over [`protocol_products::intent_and_voucher_forms`], and `ClaimVoucher(ClaimVoucherProduct)` over [`protocol_products::intent_and_voucher_forms`].
//!   - Non-consuming metadata projections: `const fn kind(&self) -> ChainFormsSingleUseInputKind`, `fn single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor>`, `fn secret_form_descriptor(&self) -> Option<SecretFormDescriptor>`, `fn secret_custody_class(&self) -> Option<SecretCustodyClass>` (over `SecretFormDescriptor` and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`]), `const fn signed_intent_form_descriptor(&self) -> Option<SignedIntentFormDescriptor>`, and `const fn claim_voucher_form_descriptor(&self) -> Option<ClaimVoucherFormDescriptor>`.
//! - Closed family cause and compile-time pre-effect recovery classifications (omitting `Clone` and `Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, `Debug`):
//!   - `ChainFormsErrorCause` enumerating `MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)` and `RefusalDetail(ChainFormsRefusalDetail)`, with `ChainFormsErrorCause::from_member_error<E: std::error::Error + Send + Sync + 'static>(error: E) -> Self`.
//!   - `ChainFormsPreEffectCause` enumerating `MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)`, `ReceiptFormRefusal { expected_slot: ChainFormsInputSlot }`, `UnselectedIdentifier { identifier: ChainFormsIdentifier }`, `LiveLeaseConflict`, and `KeyPayloadMismatch` (excluding `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`), with `ChainFormsPreEffectCause::from_member_error<E: std::error::Error + Send + Sync + 'static>(error: E) -> Self` and `into_error_cause(self) -> ChainFormsErrorCause`.
//!   - `ChainFormsFailureClassification` enumerating `WithoutInputRecovery { disposition: ChainFormsDisposition, cause: ChainFormsErrorCause }` (zero unconsumed single-use inputs across all dispositions and causes) and `PreEffectRecovered { disposition: ChainFormsPreEffectDisposition, cause: ChainFormsPreEffectCause, unconsumed_inputs: Vec<ChainFormsSingleUseInput> }`, partitioning single-use recovery eligibility at compile time so post-effect, ambiguous in-flight, replayed-failure, and already-claimed-output states carrying single-use inputs are unrepresentable and `ChainFormsError::new` constructs error values totally without fallible `Result` unwrapping or dropping unconsumed move-only inputs.
//! - Uniquely owned thread-safe family error `ChainFormsError` (omitting `Clone` and `Copy`, zero `Arc` or `Rc`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!   - Boxes its four private fields (`disposition: ChainFormsDisposition`, `context: ChainFormsErrorContext`, `cause: ChainFormsErrorCause`, and `unconsumed_inputs: Vec<ChainFormsSingleUseInput>`) inside a uniquely owned private `Box<ChainFormsErrorInner>` (`inner: Box<ChainFormsErrorInner>`, `std::mem::size_of::<ChainFormsError>() == std::mem::size_of::<usize>()`), keeping `ChainFormsError` pointer-sized (`8` bytes on `64`-bit targets, strictly `< 128` bytes) with unique ownership (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) so synchronous `Result<<Method>Output, ChainFormsError>` and `ChainFormsPortReturn` signatures across `IChainFormsPort` (`chain-forms-port/port`), `call_chain_forms` (`chain-forms-port/call`), and `ChainFormsProducerContractError` / `ChainFormsConsumerContractError` satisfy `-D clippy::result-large-err`.
//!   - Constructed exclusively via `ChainFormsError::new(params: ChainFormsErrorParams) -> Self` over `ChainFormsErrorParams { pub context: ChainFormsErrorContext, pub classification: ChainFormsFailureClassification }`.
//!   - Non-consuming inspection and reference downcasting: `const fn disposition(&self) -> ChainFormsDisposition`, `const fn context(&self) -> ChainFormsErrorContext`, `const fn member(&self) -> ChainFormsMemberContext`, `const fn operation(&self) -> ChainFormsOperationKind`, `const fn stage_key(&self) -> ChainFormsStageKeyContext`, `const fn refusal_detail(&self) -> Option<&ChainFormsRefusalDetail>`, `fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, and `fn unconsumed_single_use_inputs(&self) -> &[ChainFormsSingleUseInput]`.
//!   - Consuming by-value extractors: `fn into_unconsumed_single_use_inputs(self) -> Vec<ChainFormsSingleUseInput>` and `fn into_parts(self) -> ChainFormsErrorParts` (`ChainFormsErrorParts { pub disposition: ChainFormsDisposition, pub context: ChainFormsErrorContext, pub cause: ChainFormsErrorCause, pub unconsumed_inputs: Vec<ChainFormsSingleUseInput> }`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Constant-time `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` on `ChainFormsSingleUseInput` delegating matching variants to `SingleUseWrapper`, `SignedIntentProduct`, and `ClaimVoucherProduct` test-configuration constant-time equality.
//!   - Outer `PartialEq` and `Eq` on `ChainFormsErrorCause`, `ChainFormsPreEffectCause`, `ChainFormsFailureClassification`, `ChainFormsErrorParams`, `ChainFormsErrorParts`, and `ChainFormsError` comparing disposition, context, `ChainFormsRefusalDetail` equality (or matching `MemberSource` arm presence while ignoring the opaque boxed source payload itself), and owned `unconsumed_inputs`.
//!   - Concrete-independent test member error `SampleChainFormsMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding `pub code: u16` and `pub detail: &'static str`) plus `<Type>Overrides` and `build_<type>` builders (`SampleChainFormsMemberErrorOverrides`, `build_sample_chain_forms_member_error`, `ChainFormsErrorContextOverrides`, `build_chain_forms_error_context`, `ChainFormsErrorParamsOverrides`, `build_chain_forms_error_params`, `build_chain_forms_error`, `ChainFormsErrorPartsOverrides`, and `build_chain_forms_error_parts`).
//!
//! Branches (`name`, `wire_code`, `Display::fmt`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across `ChainFormsErrorDomain`, `ChainFormsDisposition`, `ChainFormsPreEffectDisposition`, `ChainFormsInputSlot`, and `ChainFormsSingleUseInputKind`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any closed variant of `ChainFormsErrorDomain`, `ChainFormsDisposition`, `ChainFormsPreEffectDisposition`, `ChainFormsInputSlot`, or `ChainFormsSingleUseInputKind` is queried via `name(self)`, `wire_code(self)`, or `std::fmt::Display::fmt`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct lowercase snake-case `&'static str` spelling or distinct nonzero `u8` wire code (`1_u8..=5_u8` on `ChainFormsErrorDomain`, `1_u8..=4_u8` on `ChainFormsDisposition`, `1_u8..=2_u8` on `ChainFormsPreEffectDisposition`, `1_u8..=21_u8` on `ChainFormsInputSlot`, `1_u8..=3_u8` on `ChainFormsSingleUseInputKind`), and `Display::fmt` writes `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the exact `&'static str` spelling, nonzero `u8` wire code, or `std::fmt::Result`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name: &str` matches a declared variant's `name()` spelling in the target closed identifier's `ALL` slice.
//!   Decision: compares `name` against every member in `<Identifier>::ALL` via `<Identifier>::name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name: &str` matches no member in `<Identifier>::ALL` (including empty, uppercase, whitespace-padded, or unknown spellings).
//!   Decision: fails closed at the text intake boundary with the target identifier's `ChainFormsErrorDomain` tag.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ChainFormsErrorIdentifierError::UnrecognizedIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` matches a declared variant's nonzero `wire_code()` in the target closed identifier's `ALL` slice.
//!   Decision: compares `wire_code` against every member in `<Identifier>::ALL` via `<Identifier>::wire_code`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-INVALID-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` matches no member in `<Identifier>::ALL` (including reserved `0_u8` and out-of-range codes).
//!   Decision: fails closed at the wire intake boundary with the target identifier's `ChainFormsErrorDomain` tag.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ChainFormsErrorIdentifierError::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`ChainFormsDisposition`, `ChainFormsPreEffectDisposition`, `ChainFormsMemberContext`, `ChainFormsStageKeyContext`, and `ChainFormsRefusalDetail` recovery and context projections):
//! - `BRANCH-DISPOSITION-PRE-EFFECT-RECOVERY-ADMITTED`:
//!   Condition: `ChainFormsDisposition::ValueRefusal` or `ChainFormsDisposition::PreEffectFailure` is queried via `admits_single_use_recovery(self)` or `as_pre_effect(self)`.
//!   Decision: exhaustive `match` classifies pre-custody and pure-transform refusals as eligible for returning unconsumed move-only single-use inputs and maps `ValueRefusal` to `Some(ChainFormsPreEffectDisposition::ValueRefusal)` and `PreEffectFailure` to `Some(ChainFormsPreEffectDisposition::PreEffectFailure)`.
//!   Dependency: none.
//!   Outcome: `admits_single_use_recovery` returns `true` and `as_pre_effect` returns `Some(ChainFormsPreEffectDisposition)`.
//! - `BRANCH-DISPOSITION-POST-CUSTODY-RECOVERY-FORBIDDEN`:
//!   Condition: `ChainFormsDisposition::SettledPostEffectFailure` or `ChainFormsDisposition::AmbiguousInFlightFailure` is queried via `admits_single_use_recovery(self)` or `as_pre_effect(self)`.
//!   Decision: exhaustive `match` classifies settled post-effect and ambiguous in-flight failures as ineligible for unconsumed single-use input attachment.
//!   Dependency: none.
//!   Outcome: `admits_single_use_recovery` returns `false` and `as_pre_effect` returns `None`.
//! - `BRANCH-PRE-EFFECT-DISPOSITION-INTO-DISPOSITION`:
//!   Condition: `ChainFormsPreEffectDisposition::ValueRefusal` or `ChainFormsPreEffectDisposition::PreEffectFailure` is projected via `into_disposition(self)`.
//!   Decision: exhaustive `match` embeds `ValueRefusal` into `ChainFormsDisposition::ValueRefusal` and `PreEffectFailure` into `ChainFormsDisposition::PreEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns the matching `ChainFormsDisposition`.
//! - `BRANCH-CONTEXT-OPTIONAL-PROJECTIONS`:
//!   Condition: `ChainFormsMemberContext::identifier(self)` or `ChainFormsStageKeyContext::stage_key(&self)` is queried on `Unbound` / `Selected(identifier)` or `Absent` / `Bound(key)`.
//!   Decision: exhaustive `match` projects `Unbound` and `Absent` to `None`, `Selected(identifier)` to `Some(identifier)`, and `Bound(key)` to `Some(key)`.
//!   Dependency: `ChainFormsIdentifier` from [`crate::declaration`] and `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Option<ChainFormsIdentifier>` by copy or `Option<&StageIdempotencyKey>` by shared reference.
//! - `BRANCH-REFUSAL-DETAIL-SINGLE-USE-RECOVERY-ADMITTED`:
//!   Condition: `ChainFormsRefusalDetail::admits_single_use_recovery(&self)` is evaluated on `ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch`.
//!   Decision: exhaustive `match` admits returning freshly supplied unconsumed single-use inputs that never entered durable store custody.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSAL-DETAIL-SINGLE-USE-RECOVERY-FORBIDDEN`:
//!   Condition: `ChainFormsRefusalDetail::admits_single_use_recovery(&self)` is evaluated on `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`.
//!   Decision: exhaustive `match` forbids returning single-use inputs because a replayed settled failure returned them on its initial refusal and an already-claimed output follows committed settlement after custodied input erasure.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`ChainFormsErrorCause::from_member_error`, `ChainFormsPreEffectCause::from_member_error`, and `ChainFormsPreEffectCause::into_error_cause`):
//! - `BRANCH-CAUSE-FROM-MEMBER-ERROR`:
//!   Condition: `ChainFormsErrorCause::from_member_error(error)` or `ChainFormsPreEffectCause::from_member_error(error)` is called with any concrete member error `E: std::error::Error + Send + Sync + 'static`.
//!   Decision: places `error` directly into a uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>` without `Arc` or `Rc` sharing and without lossy string or code conversion, preserving concrete type identity for reference downcasting.
//!   Dependency: `Box::new`.
//!   Outcome: returns `ChainFormsErrorCause::MemberSource(boxed_error)` or `ChainFormsPreEffectCause::MemberSource(boxed_error)`.
//! - `BRANCH-PRE-EFFECT-CAUSE-INTO-ERROR-CAUSE`:
//!   Condition: any `ChainFormsPreEffectCause` variant is converted via `into_error_cause(self)`.
//!   Decision: exhaustive `match` moves `MemberSource(source)` into `ChainFormsErrorCause::MemberSource(source)` and maps `ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, and `KeyPayloadMismatch` into their matching `ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::*)` arms.
//!   Dependency: none.
//!   Outcome: returns the equivalent `ChainFormsErrorCause` owning the moved source or refusal detail.
//!
//! Branches (`ChainFormsSingleUseInput` metadata projections, `Debug`, `Display`, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-SINGLE-USE-INPUT-BOUNDARY-WRAPPER-METADATA`:
//!   Condition: `ChainFormsSingleUseInput::BoundaryWrapper(wrapper)` is inspected via `kind`, `single_use_form_descriptor`, `secret_form_descriptor`, `secret_custody_class`, `signed_intent_form_descriptor`, or `claim_voucher_form_descriptor`.
//!   Decision: borrows `wrapper` without consuming it and reads `wrapper.form_descriptor()`, `wrapper.form_descriptor().secret_form()`, and `wrapper.form_descriptor().custody_class()` without touching private secret or public payload bytes.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::secret_form`, and `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`] over `SecretFormDescriptor` and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `ChainFormsSingleUseInputKind::BoundaryWrapper`, `Some(SingleUseFormDescriptor)`, `Option<SecretFormDescriptor>`, `Option<SecretCustodyClass>`, and `None` for signed-intent and claim-voucher descriptors.
//! - `BRANCH-SINGLE-USE-INPUT-SIGNED-INTENT-METADATA`:
//!   Condition: `ChainFormsSingleUseInput::SignedIntent(product)` is inspected via `kind`, `single_use_form_descriptor`, `secret_form_descriptor`, `secret_custody_class`, `signed_intent_form_descriptor`, or `claim_voucher_form_descriptor`.
//!   Decision: borrows `product` without consuming it and reads `product.form_descriptor()` while reporting `None` for raw boundary, secret, custody-class, and claim-voucher descriptors (`LC-13`).
//!   Dependency: `SignedIntentProduct::form_descriptor` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `ChainFormsSingleUseInputKind::SignedIntent`, `Some(SignedIntentFormDescriptor)`, and `None` for all other descriptor projections.
//! - `BRANCH-SINGLE-USE-INPUT-CLAIM-VOUCHER-METADATA`:
//!   Condition: `ChainFormsSingleUseInput::ClaimVoucher(product)` is inspected via `kind`, `single_use_form_descriptor`, `secret_form_descriptor`, `secret_custody_class`, `signed_intent_form_descriptor`, or `claim_voucher_form_descriptor`.
//!   Decision: borrows `product` without consuming it and reads `product.form_descriptor()` while reporting `None` for raw boundary, secret, custody-class, and signed-intent descriptors.
//!   Dependency: `ClaimVoucherProduct::form_descriptor` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `ChainFormsSingleUseInputKind::ClaimVoucher`, `Some(ClaimVoucherFormDescriptor)`, and `None` for all other descriptor projections.
//! - `BRANCH-SINGLE-USE-INPUT-METADATA-ONLY-DEBUG-AND-DISPLAY`:
//!   Condition: any `ChainFormsSingleUseInput` variant is formatted through `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates strictly to `ChainFormsSingleUseInputKind::name` and the inner `SingleUseWrapper`, `SignedIntentProduct`, or `ClaimVoucherProduct` form-descriptor-only `Debug` or `Display` implementation without reading or emitting any private payload byte.
//!   Dependency: `ChainFormsSingleUseInputKind::name`, `SingleUseWrapper` `Debug`/`Display` from [`boundary_wrappers::single_use_wrapper`], `SignedIntentProduct` and `ClaimVoucherProduct` `Debug`/`Display` from [`protocol_products::intent_and_voucher_forms`], and `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-SINGLE-USE-INPUT-TEST-CT-EQ-MATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` hold the same `ChainFormsSingleUseInput` variant whose inner wrappers have equal form descriptors and identical payload bytes.
//!   Decision: delegates constant-time comparison to `SingleUseWrapper::ct_eq`, `SignedIntentProduct::ct_eq`, or `ClaimVoucherProduct::ct_eq`, and `PartialEq::eq` converts the resulting `subtle::Choice` via `bool::from`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` across [`boundary_wrappers::single_use_wrapper`] and [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-SINGLE-USE-INPUT-TEST-CT-EQ-MISMATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` hold different `ChainFormsSingleUseInput` variants, or hold the same variant with differing form descriptors or differing payload bytes.
//!   Decision: returns `subtle::Choice::from(0_u8)` across mismatched variants or propagates the inner wrapper's `0_u8` constant-time inequality choice, and `PartialEq::eq` converts that choice via `bool::from`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` across [`boundary_wrappers::single_use_wrapper`] and [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns `false`.
//!
//! Branches (`ChainFormsError::new`, non-consuming inspection, `downcast_member_source`, `into_unconsumed_single_use_inputs`, and `into_parts`):
//! - `BRANCH-ERROR-NEW-WITHOUT-INPUT-RECOVERY@v2`:
//!   Condition: `ChainFormsError::new(params)` is called with `params.classification` set to `ChainFormsFailureClassification::WithoutInputRecovery { disposition, cause }`.
//!   Decision: boxes `ChainFormsErrorInner { disposition, context: params.context, cause, unconsumed_inputs: Vec::new() }` inside `inner: Box<ChainFormsErrorInner>` (`std::mem::size_of::<ChainFormsError>() == std::mem::size_of::<usize>()`) without altering or copying any boxed member source.
//!   Dependency: `Box::new` and `Vec::new`.
//!   Outcome: returns pointer-sized `ChainFormsError` holding `disposition`, `params.context`, `cause`, and zero unconsumed single-use inputs inside `Box<ChainFormsErrorInner>`.
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-RECOVERED@v2`:
//!   Condition: `ChainFormsError::new(params)` is called with `params.classification` set to `ChainFormsFailureClassification::PreEffectRecovered { disposition, cause, unconsumed_inputs }`.
//!   Decision: projects `disposition.into_disposition()` (`ValueRefusal` or `PreEffectFailure`), converts `cause.into_error_cause()`, and boxes `ChainFormsErrorInner` owning `params.context` and moved `unconsumed_inputs` unchanged inside `inner: Box<ChainFormsErrorInner>` (`std::mem::size_of::<ChainFormsError>() == std::mem::size_of::<usize>()`) so every unconsumed move-only input remains recoverable by value.
//!   Dependency: `ChainFormsPreEffectDisposition::into_disposition`, `ChainFormsPreEffectCause::into_error_cause`, and `Box::new`.
//!   Outcome: returns pointer-sized `ChainFormsError` holding the projected pre-effect `ChainFormsDisposition`, `params.context`, `ChainFormsErrorCause`, and moved `unconsumed_inputs` inside `Box<ChainFormsErrorInner>`.
//! - `BRANCH-ERROR-INSPECT-CONTEXT-AND-INPUTS@v2`:
//!   Condition: `ChainFormsError` is borrowed by shared reference and queried via `disposition`, `context`, `member`, `operation`, `stage_key`, or `unconsumed_single_use_inputs`.
//!   Decision: reads `self.inner.disposition`, `self.inner.context`, `self.inner.context.member`, `self.inner.context.operation`, or `self.inner.context.stage_key` by copy through `Box<ChainFormsErrorInner>`, or borrows `&self.inner.unconsumed_inputs` in place without consuming or cloning any single-use input.
//!   Dependency: none.
//!   Outcome: returns `ChainFormsDisposition`, `ChainFormsErrorContext`, `ChainFormsMemberContext`, `ChainFormsOperationKind`, `ChainFormsStageKeyContext`, or `&[ChainFormsSingleUseInput]`.
//! - `BRANCH-ERROR-CAUSE-INSPECT-MEMBER-SOURCE@v2`:
//!   Condition: `self.inner.cause` is `ChainFormsErrorCause::MemberSource(source)` when queried via `member_source(&self)` or `refusal_detail(&self)`.
//!   Decision: exhaustive `match` on `&self.inner.cause` borrows `&**source` for `member_source` and returns `None` for `refusal_detail`.
//!   Dependency: none.
//!   Outcome: `member_source` returns `Some(&(dyn std::error::Error + Send + Sync + 'static))` and `refusal_detail` returns `None`.
//! - `BRANCH-ERROR-CAUSE-INSPECT-REFUSAL-DETAIL@v2`:
//!   Condition: `self.inner.cause` is `ChainFormsErrorCause::RefusalDetail(detail)` when queried via `member_source(&self)` or `refusal_detail(&self)`.
//!   Decision: exhaustive `match` on `&self.inner.cause` returns `None` for `member_source` and `Some(detail)` for `refusal_detail`.
//!   Dependency: none.
//!   Outcome: `member_source` returns `None` and `refusal_detail` returns `Some(&ChainFormsRefusalDetail)`.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH@v2`:
//!   Condition: `downcast_member_source::<E>(&self)` is called when `self.inner.cause` is `ChainFormsErrorCause::MemberSource(source)` and the boxed member error's concrete runtime type is `E`.
//!   Decision: delegates reference type recovery through `&self.inner.cause` to `<(dyn std::error::Error + 'static)>::downcast_ref::<E>()` over the uniquely owned boxed member error without altering or moving it.
//!   Dependency: `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: returns `Some(&E)` referencing the intact concrete member error.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL@v2`:
//!   Condition: `downcast_member_source::<E>(&self)` is called when `self.inner.cause` is `ChainFormsErrorCause::RefusalDetail(_)` or when the boxed member error's concrete runtime type differs from `E`.
//!   Decision: exhaustive `match` on `&self.inner.cause` returns `None` on `RefusalDetail` or propagates `None` from `downcast_ref::<E>()`.
//!   Dependency: `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-EXTRACT-UNCONSUMED-INPUTS-BY-MOVE@v2`:
//!   Condition: `ChainFormsError::into_unconsumed_single_use_inputs(self)` is called by value.
//!   Decision: unboxes `*self.inner` by move and returns `unconsumed_inputs` directly to the caller while dropping the remaining non-single-use fields cleanly.
//!   Dependency: none.
//!   Outcome: returns `Vec<ChainFormsSingleUseInput>` by move preserving every unconsumed `SingleUseWrapper`, `SignedIntentProduct`, and `ClaimVoucherProduct` unchanged.
//! - `BRANCH-ERROR-INTO-PARTS-BY-MOVE@v2`:
//!   Condition: `ChainFormsError::into_parts(self)` is called by value.
//!   Decision: unboxes `*self.inner` by move into `ChainFormsErrorParts`, preserving `disposition`, `context`, uniquely owned `cause` (`MemberSource` or `RefusalDetail`), and `unconsumed_inputs` together.
//!   Dependency: none.
//!   Outcome: returns `ChainFormsErrorParts` owning all moved error components.
//!
//! Branches (`Debug`, `Display`, and `std::error::Error::source` across `ChainFormsError`, `ChainFormsRefusalDetail`, `ChainFormsErrorIdentifierError`, and `#[cfg(any(test, feature = "test-support"))]` `SampleChainFormsMemberError`):
//! - `BRANCH-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY`:
//!   Condition: `ChainFormsError`, `ChainFormsRefusalDetail`, `ChainFormsErrorIdentifierError`, or (`#[cfg(any(test, feature = "test-support"))]`) `SampleChainFormsMemberError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` formats closed identifier spellings (`name()`), non-secret scalar bounds, data-only `SettlementOutcomeEnvelope` metadata (`record_version`, `fencing_token`, `settled_at_unix_millis`), member-error `Display`/`Debug`, and `ChainFormsSingleUseInput` form-descriptor-only summaries without reading or emitting any private secret or single-use payload byte.
//!   Dependency: closed identifier `name()` methods, `ChainFormsIdentifier::name` and `ChainFormsOperationKind::name` from [`crate::declaration`], `SettlementOutcomeRecordVersion::name` and `FencingToken::sequence` from [`boundary_wrappers::idempotency_primitives`], `ChainFormsSingleUseInput` `Debug`/`Display`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-TRAIT-SOURCE-MEMBER`:
//!   Condition: `std::error::Error::source(&self)` is called on `ChainFormsError` whose `cause` is `ChainFormsErrorCause::MemberSource(source)`.
//!   Decision: surfaces `&**source` as `Some(&(dyn std::error::Error + 'static))` so standard Rust error-chain traversal and downcasting reach the concrete member error intact.
//!   Dependency: none.
//!   Outcome: returns `Some(source)` referencing the concrete member error.
//! - `BRANCH-ERROR-TRAIT-SOURCE-NONE`:
//!   Condition: `std::error::Error::source(&self)` is called on `ChainFormsError` whose `cause` is `ChainFormsErrorCause::RefusalDetail(_)`, on `ChainFormsErrorIdentifierError`, or (`#[cfg(any(test, feature = "test-support"))]`) on `SampleChainFormsMemberError`.
//!   Decision: reports no underlying `std::error::Error` source when failure originated in a family-level refusal detail, a boundary identifier check, or a leaf test member error.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`PartialEq::eq` across `ChainFormsErrorCause`, `ChainFormsPreEffectCause`, `ChainFormsFailureClassification`, `ChainFormsErrorParams`, `ChainFormsErrorParts`, and `ChainFormsError`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-ERROR-TEST-OUTER-EQ-MATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry equal `disposition`, equal `context`, matching cause structure (both `MemberSource(_)` regardless of opaque boxed payload, or both the same `RefusalDetail` / pre-effect refusal variant with equal fields), and element-wise equal `unconsumed_inputs` under `ChainFormsSingleUseInput`'s constant-time equality.
//!   Decision: compares every owned field other than opaque boxed member sources while delegating `unconsumed_inputs` comparison to `ChainFormsSingleUseInput::eq`.
//!   Dependency: `ChainFormsRefusalDetail::eq`, `ChainFormsErrorContext::eq`, and `ChainFormsSingleUseInput::eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-TEST-OUTER-EQ-MISMATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in `disposition`, `context`, cause arm (`MemberSource` versus `RefusalDetail`, or unequal `ChainFormsRefusalDetail` values), `unconsumed_inputs` length, or any element of `unconsumed_inputs`.
//!   Decision: detects the mismatch across non-opaque fields or `unconsumed_inputs` constant-time wrapper equality.
//!   Dependency: `ChainFormsRefusalDetail::eq`, `ChainFormsErrorContext::eq`, and `ChainFormsSingleUseInput::eq`.
//!   Outcome: returns `false`.
//!
//! Branches (canonical closed-set ordering across `ChainFormsErrorDomain`, `ChainFormsDisposition`, `ChainFormsPreEffectDisposition`, `ChainFormsInputSlot`, `ChainFormsSingleUseInputKind`, `ChainFormsMemberContext`, `ChainFormsStageKeyContext`, and `ChainFormsErrorContext`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members in `error` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration and `wire_code` order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod diagnostics_and_equality;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_and_recovery;
#[cfg(test)]
mod test_single_use_and_causes;

use std::error::Error;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};

use self::interface::ChainFormsErrorInner;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::SampleChainFormsMemberError;
pub use self::interface::{
    ChainFormsDisposition, ChainFormsDispositionAdmissionReturn, ChainFormsError,
    ChainFormsErrorCause, ChainFormsErrorContext, ChainFormsErrorDomain,
    ChainFormsErrorDomainAdmissionReturn, ChainFormsErrorIdentifierError, ChainFormsErrorParams,
    ChainFormsErrorParts, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsInputSlotAdmissionReturn, ChainFormsMemberContext, ChainFormsPreEffectCause,
    ChainFormsPreEffectDisposition, ChainFormsPreEffectDispositionAdmissionReturn,
    ChainFormsRefusalDetail, ChainFormsSingleUseInput, ChainFormsSingleUseInputKind,
    ChainFormsSingleUseInputKindAdmissionReturn, ChainFormsStageKeyContext,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ChainFormsErrorContextOverrides, ChainFormsErrorParamsOverrides, ChainFormsErrorPartsOverrides,
    SampleChainFormsMemberErrorOverrides, build_chain_forms_error, build_chain_forms_error_context,
    build_chain_forms_error_params, build_chain_forms_error_parts,
    build_sample_chain_forms_member_error,
};

impl ChainFormsMemberContext {
    /// Projects the selected [`ChainFormsIdentifier`] when bound, or `None` for [`Self::Unbound`].
    #[must_use]
    pub const fn identifier(self) -> Option<ChainFormsIdentifier> {
        match self {
            Self::Unbound => None,
            Self::Selected(identifier) => Some(identifier),
        }
    }
}

impl ChainFormsStageKeyContext {
    /// Borrows the bound [`StageIdempotencyKey`] when present, or `None` for [`Self::Absent`].
    #[must_use]
    pub const fn stage_key(&self) -> Option<&StageIdempotencyKey> {
        match self {
            Self::Absent => None,
            Self::Bound(key) => Some(key),
        }
    }
}

impl ChainFormsRefusalDetail {
    /// Evaluates whether this family refusal detail occurred prior to durable input custody and therefore admits single-use input recovery.
    #[must_use]
    pub const fn admits_single_use_recovery(&self) -> bool {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch => true,
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => false,
        }
    }
}

impl ChainFormsSingleUseInput {
    /// Classifies which single-use input container variant `self` holds without consuming `self`.
    #[must_use]
    pub const fn kind(&self) -> ChainFormsSingleUseInputKind {
        match self {
            Self::BoundaryWrapper(_) => ChainFormsSingleUseInputKind::BoundaryWrapper,
            Self::SignedIntent(_) => ChainFormsSingleUseInputKind::SignedIntent,
            Self::ClaimVoucher(_) => ChainFormsSingleUseInputKind::ClaimVoucher,
        }
    }

    /// Projects the raw boundary [`SingleUseFormDescriptor`] on [`Self::BoundaryWrapper`], or `None` on product variants.
    #[must_use]
    pub fn single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::BoundaryWrapper(wrapper) => Some(wrapper.form_descriptor()),
            Self::SignedIntent(_) | Self::ClaimVoucher(_) => None,
        }
    }

    /// Projects the underlying [`SecretFormDescriptor`] on a secret-backed [`Self::BoundaryWrapper`], or `None` otherwise.
    #[must_use]
    pub fn secret_form_descriptor(&self) -> Option<SecretFormDescriptor> {
        match self {
            Self::BoundaryWrapper(wrapper) => wrapper.form_descriptor().secret_form(),
            Self::SignedIntent(_) | Self::ClaimVoucher(_) => None,
        }
    }

    /// Projects the [`SecretCustodyClass`] on a secret-backed [`Self::BoundaryWrapper`], or `None` otherwise.
    #[must_use]
    pub fn secret_custody_class(&self) -> Option<SecretCustodyClass> {
        match self {
            Self::BoundaryWrapper(wrapper) => wrapper.form_descriptor().custody_class(),
            Self::SignedIntent(_) | Self::ClaimVoucher(_) => None,
        }
    }

    /// Projects the [`SignedIntentFormDescriptor`] on [`Self::SignedIntent`], or `None` on other variants.
    #[must_use]
    pub const fn signed_intent_form_descriptor(&self) -> Option<SignedIntentFormDescriptor> {
        match self {
            Self::SignedIntent(product) => Some(product.form_descriptor()),
            Self::BoundaryWrapper(_) | Self::ClaimVoucher(_) => None,
        }
    }

    /// Projects the [`ClaimVoucherFormDescriptor`] on [`Self::ClaimVoucher`], or `None` on other variants.
    #[must_use]
    pub const fn claim_voucher_form_descriptor(&self) -> Option<ClaimVoucherFormDescriptor> {
        match self {
            Self::ClaimVoucher(product) => Some(product.form_descriptor()),
            Self::BoundaryWrapper(_) | Self::SignedIntent(_) => None,
        }
    }
}

impl ChainFormsErrorCause {
    /// Boxes any thread-safe concrete member error intact without lossy conversion or `Arc`/`Rc` reference sharing.
    #[must_use]
    pub fn from_member_error<E: Error + Send + Sync + 'static>(error: E) -> Self {
        Self::MemberSource(Box::new(error))
    }
}

impl ChainFormsPreEffectCause {
    /// Boxes any thread-safe concrete pre-effect member error intact without lossy conversion or `Arc`/`Rc` reference sharing.
    #[must_use]
    pub fn from_member_error<E: Error + Send + Sync + 'static>(error: E) -> Self {
        Self::MemberSource(Box::new(error))
    }

    /// Converts this compile-time pre-effect cause into its equivalent [`ChainFormsErrorCause`].
    #[must_use]
    pub fn into_error_cause(self) -> ChainFormsErrorCause {
        match self {
            Self::MemberSource(source) => ChainFormsErrorCause::MemberSource(source),
            Self::ReceiptFormRefusal { expected_slot } => {
                ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::ReceiptFormRefusal {
                    expected_slot,
                })
            }
            Self::UnselectedIdentifier { identifier } => {
                ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::UnselectedIdentifier {
                    identifier,
                })
            }
            Self::LiveLeaseConflict => {
                ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::LiveLeaseConflict)
            }
            Self::KeyPayloadMismatch => {
                ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch)
            }
        }
    }
}

impl ChainFormsError {
    /// Constructs a [`ChainFormsError`] totally from compile-time partitioned [`ChainFormsErrorParams`].
    #[must_use]
    pub fn new(params: ChainFormsErrorParams) -> Self {
        match params.classification {
            ChainFormsFailureClassification::WithoutInputRecovery { disposition, cause } => Self {
                inner: Box::new(ChainFormsErrorInner {
                    disposition,
                    context: params.context,
                    cause,
                    unconsumed_inputs: Vec::new(),
                }),
            },
            ChainFormsFailureClassification::PreEffectRecovered {
                disposition,
                cause,
                unconsumed_inputs,
            } => Self {
                inner: Box::new(ChainFormsErrorInner {
                    disposition: disposition.into_disposition(),
                    context: params.context,
                    cause: cause.into_error_cause(),
                    unconsumed_inputs,
                }),
            },
        }
    }

    /// Returns the concrete-independent [`ChainFormsDisposition`] classifying this failure.
    #[must_use]
    pub const fn disposition(&self) -> ChainFormsDisposition {
        self.inner.disposition
    }

    /// Returns the complete [`ChainFormsErrorContext`] attributing member, operation, and stage key.
    #[must_use]
    pub const fn context(&self) -> ChainFormsErrorContext {
        self.inner.context
    }

    /// Returns the [`ChainFormsMemberContext`] attributing member selection (`Unbound` or `Selected`).
    #[must_use]
    pub const fn member(&self) -> ChainFormsMemberContext {
        self.inner.context.member
    }

    /// Returns the [`ChainFormsOperationKind`] during which this failure occurred.
    #[must_use]
    pub const fn operation(&self) -> ChainFormsOperationKind {
        self.inner.context.operation
    }

    /// Returns the [`ChainFormsStageKeyContext`] (`Absent` or `Bound`) attached to this failure.
    #[must_use]
    pub const fn stage_key(&self) -> ChainFormsStageKeyContext {
        self.inner.context.stage_key
    }

    /// Borrows the [`ChainFormsRefusalDetail`] when this failure originated in a family-level refusal, or `None` when backed by a member error source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&ChainFormsRefusalDetail> {
        match &self.inner.cause {
            ChainFormsErrorCause::MemberSource(_) => None,
            ChainFormsErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the opaque concrete member error when present, or `None` when backed by a [`ChainFormsRefusalDetail`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.inner.cause {
            ChainFormsErrorCause::MemberSource(source) => Some(&**source),
            ChainFormsErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers the concrete member error `&E` by shared reference when `self` carries a [`ChainFormsErrorCause::MemberSource`] of runtime type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.inner.cause {
            ChainFormsErrorCause::MemberSource(source) => {
                <dyn Error + 'static>::downcast_ref::<E>(&**source)
            }
            ChainFormsErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the slice of unconsumed move-only single-use inputs preserved across pre-effect refusals without consuming them.
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[ChainFormsSingleUseInput] {
        &self.inner.unconsumed_inputs
    }

    /// Consumes `self` by value and returns all unconsumed move-only single-use inputs intact.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<ChainFormsSingleUseInput> {
        let inner = *self.inner;
        inner.unconsumed_inputs
    }

    /// Decomposes `self` by value into [`ChainFormsErrorParts`] preserving disposition, context, cause, and unconsumed single-use inputs together.
    #[must_use]
    pub fn into_parts(self) -> ChainFormsErrorParts {
        let inner = *self.inner;
        ChainFormsErrorParts {
            disposition: inner.disposition,
            context: inner.context,
            cause: inner.cause,
            unconsumed_inputs: inner.unconsumed_inputs,
        }
    }
}
