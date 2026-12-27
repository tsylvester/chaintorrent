//! Member error folder for `adapter-submission-relayer` (`RelayerSubmissionError` confining HTTP/`rustls` transport handles locally, preserving inner `ClockError`, `IdempotencyStoreError`, `SignatureError`, `ChainFormsError`, `ChainError`, and `RelayerDeclarationError` causes unchanged, returning unconsumed `SignedIntentProduct` by move on pre-effect refusal, and converting infallibly into `SubmissionError`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`signature_port::declaration`], [`signature_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_port::declaration`], [`chain_port::error`], [`submission_port::declaration`], and [`submission_port::error`].
//!
//! This folder has zero process-boundary dependencies, zero HTTP or TLS client crate types (`rustls`, `reqwest`, `hyper`, or `http`) on its public surface, and zero production edges to sibling concretes or adapters.
//! It owns the uniquely owned, thread-safe, move-only member error `RelayerSubmissionError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, pointer-sized via private boxed storage) returned internally by `adapter-submission-relayer` and boxed unchanged as `OpaqueSubmissionMemberError` inside `SubmissionError` from [`submission_port::error`] so callers naming `adapter-submission-relayer` can recover `&RelayerSubmissionError` via `SubmissionError::downcast_member_source` and inspect preserved inner family errors unchanged.
//! Raw secret bytes and raw signed-intent payload or signature bytes never enter diagnostics: every `Debug` and `Display` implementation renders closed identifiers, bounded transport metadata, and closed form descriptors alone per [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], while unconsumed move-only `SignedIntentProduct` values from [`protocol_products::intent_and_voucher_forms`] are preserved by move solely on `ValueRefusal` and `PreEffectFailure` outcomes and never on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!
//! Requirements:
//! - `LC-13`
//! - `LC07`
//! - `RO-01`
//! - `RO-02`
//! - `XA-04`
//! - `XA-11`
//! - `X33`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, zero HTTP/TLS crate types on the public surface, zero `Arc` or `Rc`, and zero shared prefix or suffix across any closed enum's variants):
//! - Closed error-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused so zero-initialized or scrubbed buffers never alias a valid variant), total lowercase snake-case `const fn name(self) -> &'static str` (delegated by `Display::fmt` without relying on `Debug` text), distinct nonzero `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `*AdmissionReturn` alias (`Result<Self, RelayerErrorIdentifierRefusal>`):
//!   - `RelayerErrorDomain` (`RelayerErrorDomainAdmissionReturn`; `Domain`, `FailureCategory`, `TransportStage`, `WireResponseRejection`, `InnerPortFamily`; spellings `"domain"`, `"failure_category"`, `"transport_stage"`, `"wire_response_rejection"`, `"inner_port_family"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `RelayerFailureCategory` (`RelayerFailureCategoryAdmissionReturn`; `TlsChannelViolation`, `TransportExchange`, `WireResponseMalformed`, `SponsorshipPolicyRefusal`, `LiabilityCeilingExceeded`, `NonceReplayConflict`, `InnerPortFailure`, `DeclarationMismatch`; spellings `"tls_channel_violation"`, `"transport_exchange"`, `"wire_response_malformed"`, `"sponsorship_policy_refusal"`, `"liability_ceiling_exceeded"`, `"nonce_replay_conflict"`, `"inner_port_failure"`, `"declaration_mismatch"`, wire codes `1_u8..=8_u8`) providing a copyable closed classification for adapter diagnostics and structured telemetry events without cloning error payloads.
//!   - `RelayerTransportStage` (`RelayerTransportStageAdmissionReturn`; `TlsHandshake`, `PinnedMlDsa87Verify`, `ZeroRttProbe`, `HttpRequestWrite`, `HttpResponseRead`, `ResponseBodyCeiling`, `RetryBudgetExhausted`; spellings `"tls_handshake"`, `"pinned_ml_dsa_87_verify"`, `"zero_rtt_probe"`, `"http_request_write"`, `"http_response_read"`, `"response_body_ceiling"`, `"retry_budget_exhausted"`, wire codes `1_u8..=7_u8`) confining private HTTP/`rustls` transport failure points locally with zero vendor types (`XA-11`, `RO-01`).
//!   - `RelayerWireResponseRejection` (`RelayerWireResponseRejectionAdmissionReturn`; `EmptyBody`, `BodyExceedsLimit`, `InvalidJsonSyntax`, `UnexpectedEnvelopeShape`, `MissingRequiredField`, `UnknownFieldCode`, `ReceiptCommitmentMismatch`, `HttpStatusFailure`; spellings `"empty_body"`, `"body_exceeds_limit"`, `"invalid_json_syntax"`, `"unexpected_envelope_shape"`, `"missing_required_field"`, `"unknown_field_code"`, `"receipt_commitment_mismatch"`, `"http_status_failure"`, wire codes `1_u8..=8_u8`) classifying untrusted relayer HTTP/JSON wire-response rejections without exposing raw wire bytes (`LC-13`, `LC07`, `XA-04`).
//!   - `RelayerInnerPortFamily` (`RelayerInnerPortFamilyAdmissionReturn`; `Clock`, `IdempotencyStore`, `Signature`, `ChainForms`, `Chain`; spellings `"clock"`, `"idempotency_store"`, `"signature"`, `"chain_forms"`, `"chain"`, wire codes `1_u8..=5_u8`) identifying which declared inner family port raised a preserved inner family error.
//! - Secret-free uniquely owned boundary identifier refusal `RelayerErrorIdentifierRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` and returning `None` from `std::error::Error::source`):
//!   - `UnrecognizedName { domain: RelayerErrorDomain, unrecognized_name: String }`
//!   - `InvalidWireCode { domain: RelayerErrorDomain, wire_code: u8 }`
//! - Closed relayer cause sum `RelayerSubmissionCause` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero vendor HTTP/`rustls` types):
//!   - Local TLS, transport, and wire-response causes:
//!     - `TlsChannelRejected { stage: RelayerTransportStage, profile_form: TlsProfileDescriptorFormDescriptor }` (`XA-11` `0-RTT`-rejecting TLS 1.3 or pinned pure `ML-DSA-87` server authentication failure over [`protocol_products::key_commitment`]).
//!     - `TransportFault { stage: RelayerTransportStage, http_status_code: Option<u16>, retry_after_seconds: Option<u64>, attempts_made: u8 }` (`RO-01`, `XA-11` confining HTTP/`rustls` transport errors locally with bounded diagnostic metadata).
//!     - `WireResponseRejected { rejection: RelayerWireResponseRejection, http_status_code: Option<u16>, observed_body_bytes: usize }` (`LC-13`, `LC07`, `XA-04` rejecting malformed, oversized, or commitment-mismatched untrusted relayer wire responses).
//!   - Relayer sponsorship-policy, liability-ceiling, replay, and declaration causes:
//!     - `NonzeroPaidIntentRefused { payment_class: NonzeroPaidPaymentClassForm }` (`RO-02` over `NonzeroPaidPaymentClassForm` from [`submission_port::error`], making `ZeroPricedFreePath` unrepresentable in this refusal).
//!     - `UnsponsorableActionRefused { action_kind: UnsponsorableIntentAction }` (`RO-02`, `LC07` over `UnsponsorableIntentAction` from [`submission_port::error`], making free-path sponsorable actions unrepresentable).
//!     - `LiabilityCeilingBreached { requested_sponsor_units: u64, ceiling_sponsor_units: u64, quota_form: Option<QuotaAllowanceFormDescriptor> }` (`RO-01`, `LC07` over `QuotaAllowanceFormDescriptor` from [`submission_port::declaration`]).
//!     - `NonceReplayRejected { replay_mode: ReplayKeyingModeIdentifier, chain_namespace: Caip2ChainNamespace, intent_nonce: Option<IntentNonce> }` (`X33`, `LC-13` over [`protocol_products::key_commitment`] and [`protocol_products::intent_and_voucher_forms`]).
//!     - `SponsorshipFormRejected { envelope_form: Option<SponsorshipEnvelopeFormDescriptor>, quota_form: Option<QuotaAllowanceFormDescriptor>, chain_namespace: Caip2ChainNamespace }` (`LC07`, `RO-01` over [`submission_port::declaration`] and [`protocol_products::intent_and_voucher_forms`]).
//!     - `DeclarationMismatch(RelayerDeclarationError)` (preserving `RelayerDeclarationError` from [`crate::declaration`] unchanged).
//!   - Preserved inner family-port error causes (boxed to keep `RelayerSubmissionCause` uniform and pointer-sized per inner arm, preserving every inner family error unchanged with zero lossy string conversion):
//!     - `ClockPort { operation: ClockOperationKind, source: Box<ClockError> }` over [`clock_port::declaration`] and [`clock_port::error`].
//!     - `IdempotencyStorePort { operation: IdempotencyStoreOperationKind, source: Box<IdempotencyStoreError> }` over [`idempotency_store_port::declaration`] and [`idempotency_store_port::error`].
//!     - `SignaturePort { operation: SignatureOperationKind, source: Box<SignatureError> }` over [`signature_port::declaration`] and [`signature_port::error`].
//!     - `ChainFormsPort { operation: ChainFormsOperationKind, source: Box<ChainFormsError> }` over [`chain_forms_port::declaration`] and [`chain_forms_port::error`].
//!     - `ChainPort { operation: ChainOperation, source: Box<ChainError> }` over [`chain_port::declaration`] and [`chain_port::error`].
//!   - Methods on `RelayerSubmissionCause`:
//!     - `const fn category(&self) -> RelayerFailureCategory` (total classification mapping each variant to its `RelayerFailureCategory`).
//!     - `const fn inner_port_family(&self) -> Option<RelayerInnerPortFamily>` (mapping the five `*Port` variants to `Some(RelayerInnerPortFamily)` and all other variants to `None`).
//!     - `const fn required_payment_asset_form(&self) -> Option<PaymentAssetIdFormDescriptor>` (projecting `NonzeroPaidIntentRefused { payment_class }` through `payment_class.into_payment_class().payment_asset_form()` onto [`protocol_products::deployment_identity`], and `None` otherwise).
//! - Compile-time-valid outcome classification, constructor parameters, and consuming recovery split (all move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, metadata-only `Debug` rendering `unconsumed_signed_intent` solely as `Option<SignedIntentFormDescriptor>`, unconditional `PartialEq` and `Eq`):
//!   - `RelayerSubmissionErrorOutcome` enforcing pre-effect single-use recovery eligibility and valid `(SubmissionDisposition, SubmissionRecoveryAction)` pairings by construction via the narrowed recovery-action subsets from [`submission_port::error`]:
//!     - `ValueRefusal { recovery_action: ValueRefusalRecoveryAction, unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!     - `PreEffectFailure { recovery_action: PreEffectRecoveryAction, unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!     - `SettledPostEffectFailure { recovery_action: SettledPostEffectRecoveryAction }`
//!     - `AmbiguousInFlightFailure { recovery_action: AmbiguousInFlightRecoveryAction }`
//!   - `RelayerSubmissionErrorParams { pub operation: SubmissionOperationKind, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub cause: RelayerSubmissionCause, pub outcome: RelayerSubmissionErrorOutcome }` over `SubmissionOperationKind` from [`submission_port::declaration`] and `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`].
//!   - `RelayerSubmissionErrorRecoverySplit { pub error_without_input: RelayerSubmissionError, pub unconsumed_signed_intent: Option<SignedIntentProduct> }`.
//! - Uniquely owned thread-safe member error `RelayerSubmissionError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, `PartialEq`, `Eq`, metadata-only `Debug`, `XA-04` secret-free `Display`, `std::error::Error`):
//!   - Boxes its private payload inside `Box<RelayerSubmissionErrorInner>` (`std::mem::size_of::<RelayerSubmissionError>() == std::mem::size_of::<usize>()`), keeping `Result<T, RelayerSubmissionError>` pointer-sized under `-D clippy::result-large-err`.
//!   - Stores private narrowed outcome disposition-and-action tag (pairing each `SubmissionDisposition` arm with its narrowed recovery-action subset from [`submission_port::error`]) alongside `operation`, `stage_idempotency_key`, `cause`, and `unconsumed_signed_intent: Option<Box<SignedIntentProduct>>`.
//!     Rationale: keeping the narrowed disposition-and-action tag privately inside `RelayerSubmissionErrorInner` makes `RelayerSubmissionError::new` and `RelayerSubmissionError::into_submission_error` single exhaustive matches with zero runtime re-checking, zero `unwrap`/`expect`/`panic!`, and zero illegal `(disposition, recovery_action, unconsumed_signed_intent)` combinations.
//!   - Total infallible constructor `RelayerSubmissionError::new(params: RelayerSubmissionErrorParams) -> RelayerSubmissionError`.
//!   - Non-consuming metadata and cause inspectors:
//!     - `const fn operation(&self) -> SubmissionOperationKind`
//!     - `const fn disposition(&self) -> SubmissionDisposition`
//!     - `const fn recovery_action(&self) -> SubmissionRecoveryAction`
//!     - `const fn category(&self) -> RelayerFailureCategory`
//!     - `const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey>`
//!     - `const fn cause(&self) -> &RelayerSubmissionCause`
//!     - `const fn inner_port_family(&self) -> Option<RelayerInnerPortFamily>`
//!     - `const fn required_payment_asset_form(&self) -> Option<PaymentAssetIdFormDescriptor>`
//!     - Typed preserved-cause reference accessors: `fn declaration_error(&self) -> Option<&RelayerDeclarationError>`, `fn clock_error(&self) -> Option<&ClockError>`, `fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `fn signature_error(&self) -> Option<&SignatureError>`, `fn chain_forms_error(&self) -> Option<&ChainFormsError>`, and `fn chain_error(&self) -> Option<&ChainError>`.
//!     - Form-descriptor-only single-use inspectors: `const fn has_unconsumed_signed_intent(&self) -> bool`, `fn unconsumed_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor>`, and `fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>` (projecting through `signed_intent_single_use_form_descriptor` in [`submission_port::declaration`] onto [`boundary_wrappers::single_use_wrapper`]).
//!   - Consuming by-value single-use recovery extractors and family-error conversion:
//!     - `fn into_unconsumed_signed_intent(self) -> Option<SignedIntentProduct>`
//!     - `fn into_recovery_split(self) -> RelayerSubmissionErrorRecoverySplit`
//!     - `fn into_submission_error(self) -> SubmissionError` (splits any unconsumed `SignedIntentProduct` by move, boxes `error_without_input` unchanged as `OpaqueSubmissionMemberError`, and constructs `SubmissionError` infallibly via `SubmissionError::from_typed_member_source` with `identifier: RELAYER_SUBMISSION_IDENTIFIER` from [`crate::declaration`]).
//!   - Trait implementations:
//!     - `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>` returning `Some(error)` for `DeclarationMismatch` and all five preserved `*Port` inner family errors, and `None` for local TLS, transport, wire-response, sponsorship-policy, ceiling, and replay causes.
//!     - Unconditional `PartialEq` and `Eq` across all build configurations comparing `operation`, `stage_idempotency_key`, `disposition`, `recovery_action`, and `cause` (delegating `ClockError`, `IdempotencyStoreError`, `SignatureError`, `ChainError`, and `RelayerDeclarationError` to `PartialEq`; delegating `ChainFormsError` to `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and to `(err.disposition(), err.context(), err.refusal_detail())` under `#[cfg(not(any(test, feature = "test-support")))]`), plus `unconsumed_signed_intent_form` under `#[cfg(not(any(test, feature = "test-support")))]` or constant-time `SignedIntentProduct` equality under `#[cfg(any(test, feature = "test-support"))]`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `RelayerSubmissionErrorParams` (`RelayerSubmissionErrorParamsOverrides`, `build_relayer_submission_error_params`), `RelayerSubmissionError` (`build_relayer_submission_error`), and `RelayerSubmissionErrorRecoverySplit` (`RelayerSubmissionErrorRecoverySplitOverrides`, `build_relayer_submission_error_recovery_split`), with zero enum builders on closed-set or sum enums.
//!
//! Branches (`RelayerErrorDomain`, `RelayerFailureCategory`, `RelayerTransportStage`, `RelayerWireResponseRejection`, and `RelayerInnerPortFamily` `ALL`, `Ord`, `name`, `wire_code`, `Display::fmt`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>`):
//! - `BRANCH-RELAYER-ERROR-IDENTIFIER-ORDER-SPELLING-AND-CODE`: Condition: `ALL`, `Ord::cmp`, `name(self)`, `wire_code(self)`, or `Display::fmt` is evaluated on `RelayerErrorDomain`, `RelayerFailureCategory`, `RelayerTransportStage`, `RelayerWireResponseRejection`, or `RelayerInnerPortFamily`.
//!   Decision: derived `Ord` matches strictly ascending `ALL` and nonzero `u8` `wire_code` order (`1_u8..=N_u8`, `0_u8` reserved), exhaustive `match` maps each closed variant to its distinct lowercase snake-case `&'static str` spelling and nonzero `u8` wire code, and `Display::fmt` delegates to `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the canonical `&'static str`, nonzero `u8`, ascending ordering, or `std::fmt::Result`.
//! - `BRANCH-RELAYER-ERROR-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name: &str` or `wire_code: u8` matches a declared variant in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` selects the unique variant owning `name` or `wire_code`.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-RELAYER-ERROR-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name: &str` or `wire_code: u8` (including reserved `0_u8`, empty, uppercase, or whitespace-padded text) matches no variant in `ALL`.
//!   Decision: fails closed under the target identifier's `RelayerErrorDomain` tag.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Err(RelayerErrorIdentifierRefusal::UnrecognizedName { domain, unrecognized_name })` or `Err(RelayerErrorIdentifierRefusal::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`RelayerSubmissionCause::category`, `inner_port_family`, and `required_payment_asset_form`):
//! - `BRANCH-RELAYER-CAUSE-CLASSIFICATION`: Condition: `category(&self)` or `inner_port_family(&self)` is evaluated on any closed `RelayerSubmissionCause` variant.
//!   Decision: exhaustive `match` maps `TlsChannelRejected` to `TlsChannelViolation`, `TransportFault` to `TransportExchange`, `WireResponseRejected` to `WireResponseMalformed`, `NonzeroPaidIntentRefused`, `UnsponsorableActionRefused`, and `SponsorshipFormRejected` to `SponsorshipPolicyRefusal`, `LiabilityCeilingBreached` to `LiabilityCeilingExceeded`, `NonceReplayRejected` to `NonceReplayConflict`, `DeclarationMismatch` to `DeclarationMismatch`, and all five `*Port` variants to `InnerPortFailure`; `inner_port_family` returns `Some(RelayerInnerPortFamily::{Clock, IdempotencyStore, Signature, ChainForms, Chain})` solely on the matching `*Port` variant and `None` otherwise.
//!   Dependency: none.
//!   Outcome: returns the exact `RelayerFailureCategory` or `Option<RelayerInnerPortFamily>`.
//! - `BRANCH-RELAYER-CAUSE-PAYMENT-ASSET-FORM`: Condition: `required_payment_asset_form(&self)` is evaluated on any closed `RelayerSubmissionCause` variant.
//!   Decision: exhaustive `match` delegates `NonzeroPaidIntentRefused { payment_class }` to `payment_class.into_payment_class().payment_asset_form()` (`RO-02`) and maps all other variants to `None`.
//!   Dependency: `NonzeroPaidPaymentClassForm::into_payment_class` from [`submission_port::error`] and `SubmissionPaymentClassForm::payment_asset_form` from [`submission_port::declaration`].
//!   Outcome: returns `Some(PaymentAssetIdFormDescriptor)` on `NonzeroPaidIntentRefused`, or `None` otherwise.
//!
//! Branches (`RelayerSubmissionError::new`):
//! - `BRANCH-RELAYER-ERROR-NEW-PRE-EFFECT`: Condition: `params.outcome` is `RelayerSubmissionErrorOutcome::ValueRefusal { recovery_action, unconsumed_signed_intent }` or `RelayerSubmissionErrorOutcome::PreEffectFailure { recovery_action, unconsumed_signed_intent }`.
//!   Decision: single exhaustive `match` with zero runtime checks stores the narrowed pre-effect disposition-and-action tag, moves `params.operation`, `params.stage_idempotency_key`, and `params.cause`, and boxes `unconsumed_signed_intent` if present inside `Box<RelayerSubmissionErrorInner>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns uniquely owned pointer-sized `RelayerSubmissionError` preserving any unconsumed `SignedIntentProduct` by move (`XA-04`, `X33`).
//! - `BRANCH-RELAYER-ERROR-NEW-POST-EFFECT-OR-AMBIGUOUS`: Condition: `params.outcome` is `RelayerSubmissionErrorOutcome::SettledPostEffectFailure { recovery_action }` or `RelayerSubmissionErrorOutcome::AmbiguousInFlightFailure { recovery_action }`.
//!   Decision: single exhaustive `match` with zero runtime checks stores the narrowed post-effect or ambiguous disposition-and-action tag, moves `params.operation`, `params.stage_idempotency_key`, and `params.cause`, and sets `unconsumed_signed_intent` to `None` inside `Box<RelayerSubmissionErrorInner>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns uniquely owned pointer-sized `RelayerSubmissionError` with `has_unconsumed_signed_intent() == false`.
//!
//! Branches (`RelayerSubmissionError` metadata, preserved-cause, and single-use form inspectors):
//! - `BRANCH-RELAYER-ERROR-METADATA-ACCESSORS`: Condition: `operation`, `disposition`, `recovery_action`, `category`, `stage_idempotency_key`, `cause`, `inner_port_family`, or `required_payment_asset_form` is called on `&RelayerSubmissionError`.
//!   Decision: reads private boxed fields by copy or shared borrow, widening the private disposition-and-action tag via `ValueRefusalRecoveryAction::into_recovery_action`, `PreEffectRecoveryAction::into_recovery_action`, `SettledPostEffectRecoveryAction::into_recovery_action`, or `AmbiguousInFlightRecoveryAction::into_recovery_action` from [`submission_port::error`].
//!   Dependency: `RelayerSubmissionCause::{category, inner_port_family, required_payment_asset_form}` and narrowed recovery-action `into_recovery_action` helpers from [`submission_port::error`].
//!   Outcome: returns the exact metadata value or borrow.
//! - `BRANCH-RELAYER-ERROR-PRESERVED-INNER-ACCESSORS`: Condition: `declaration_error`, `clock_error`, `idempotency_store_error`, `signature_error`, `chain_forms_error`, or `chain_error` is called on `&RelayerSubmissionError`.
//!   Decision: matches `self.inner.cause` against the corresponding variant (`DeclarationMismatch`, `ClockPort`, `IdempotencyStorePort`, `SignaturePort`, `ChainFormsPort`, or `ChainPort`) and borrows the preserved inner error unchanged; all other causes yield `None`.
//!   Dependency: none.
//!   Outcome: returns `Some(&InnerError)` on a matching cause or `None` otherwise.
//! - `BRANCH-RELAYER-ERROR-SINGLE-USE-FORM-INSPECTION`: Condition: `has_unconsumed_signed_intent`, `unconsumed_signed_intent_form`, or `unconsumed_single_use_form` is called on `&RelayerSubmissionError`.
//!   Decision: inspects `self.inner.unconsumed_signed_intent` without consuming or exposing payload bytes; `unconsumed_signed_intent_form` delegates to `SignedIntentProduct::form_descriptor` and `unconsumed_single_use_form` projects that descriptor via `signed_intent_single_use_form_descriptor` from [`submission_port::declaration`] onto `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: `SignedIntentProduct::form_descriptor` from [`protocol_products::intent_and_voucher_forms`] and `signed_intent_single_use_form_descriptor` from [`submission_port::declaration`].
//!   Outcome: returns `bool`, `Option<SignedIntentFormDescriptor>`, or `Option<SingleUseFormDescriptor>`.
//!
//! Branches (`RelayerSubmissionError::into_unconsumed_signed_intent`, `into_recovery_split`, and `into_submission_error`):
//! - `BRANCH-RELAYER-ERROR-SINGLE-USE-EXTRACTION`: Condition: `into_unconsumed_signed_intent(self)` or `into_recovery_split(self)` is called by value on `RelayerSubmissionError`.
//!   Decision: moves any held `Box<SignedIntentProduct>` out without cloning; `into_unconsumed_signed_intent` unboxes and returns `Option<SignedIntentProduct>`, while `into_recovery_split` returns `RelayerSubmissionErrorRecoverySplit { error_without_input, unconsumed_signed_intent }` preserving `operation`, `stage_idempotency_key`, disposition, recovery action, and `cause` on `error_without_input` with `unconsumed_signed_intent: None`.
//!   Dependency: none.
//!   Outcome: returns `Option<SignedIntentProduct>` or `RelayerSubmissionErrorRecoverySplit` with move-only single-use custody intact (`XA-04`, `X33`).
//! - `BRANCH-RELAYER-ERROR-INTO-SUBMISSION-ERROR`: Condition: `into_submission_error(self)` is called by value on `RelayerSubmissionError`.
//!   Decision: splits `unconsumed_signed_intent` from `self` via `into_recovery_split`, maps the private narrowed disposition-and-action tag plus `unconsumed_signed_intent` exhaustively into `SubmissionMemberErrorOutcome` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) with zero runtime checks, boxes `error_without_input` unchanged as `OpaqueSubmissionMemberError`, and invokes `SubmissionError::from_typed_member_source` with `identifier: RELAYER_SUBMISSION_IDENTIFIER` (`SubmissionIdentifier::Relayer`, `RO-01`).
//!   Dependency: `RELAYER_SUBMISSION_IDENTIFIER` from [`crate::declaration`], `SubmissionError::from_typed_member_source` from [`submission_port::error`], and `Box::new`.
//!   Outcome: returns `SubmissionError` infallibly with `downcast_member_source::<RelayerSubmissionError>()` returning `Some(&error_without_input)` and any pre-effect `SignedIntentProduct` preserved by move (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-04`, `XA-11`, `X33`).
//!
//! Branches (`RelayerSubmissionError`, `RelayerSubmissionCause`, `RelayerSubmissionErrorOutcome`, `RelayerSubmissionErrorParams`, `RelayerSubmissionErrorRecoverySplit`, and `RelayerErrorIdentifierRefusal` trait implementations):
//! - `BRANCH-RELAYER-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `Debug::fmt` or `Display::fmt` is evaluated on `RelayerSubmissionError`, `RelayerSubmissionCause`, `RelayerSubmissionErrorOutcome`, `RelayerSubmissionErrorParams`, `RelayerSubmissionErrorRecoverySplit`, or `RelayerErrorIdentifierRefusal`.
//!   Decision: renders only closed identifier `name()` spellings, bounded numeric metadata, preserved inner error `Debug`/`Display`, and `Option<SignedIntentFormDescriptor>` (never reading raw secret, intent payload, or signature bytes, and never naming insecure bypasses per `XA-04`).
//!   Dependency: closed identifier `name()` accessors, `SignedIntentProduct::form_descriptor`, and inner error `Debug`/`Display` implementations.
//!   Outcome: writes secret-free diagnostic text to the formatter.
//! - `BRANCH-RELAYER-ERROR-SOURCE-CHAIN`: Condition: `std::error::Error::source(&self)` is evaluated on `RelayerSubmissionError` or `RelayerErrorIdentifierRefusal`.
//!   Decision: on `RelayerSubmissionError`, returns `Some(error)` for `DeclarationMismatch`, `ClockPort`, `IdempotencyStorePort`, `SignaturePort`, `ChainFormsPort`, and `ChainPort`, and `None` for local TLS, transport, wire-response, sponsorship-policy, ceiling, and replay causes; on `RelayerErrorIdentifierRefusal`, always returns `None`.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>` preserving the exact inner family error chain unchanged.
//! - `BRANCH-RELAYER-ERROR-EQUALITY`: Condition: `PartialEq::eq` is evaluated on `RelayerSubmissionError`, `RelayerSubmissionCause`, `RelayerSubmissionErrorOutcome`, `RelayerSubmissionErrorParams`, or `RelayerSubmissionErrorRecoverySplit`.
//!   Decision: compares `operation`, `stage_idempotency_key`, disposition, recovery action, and `cause` structurally (comparing `ChainFormsError` by `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and by `(disposition, context, refusal_detail)` in production builds), and compares `unconsumed_signed_intent` by `Option<SignedIntentFormDescriptor>` in production builds or constant-time `SignedIntentProduct` equality under `#[cfg(any(test, feature = "test-support"))]`.
//!   Dependency: `SignedIntentProduct::form_descriptor` (or `SignedIntentProduct::eq` under `test-support`) and inner error equality/inspectors.
//!   Outcome: returns `true` when all compared fields match and `false` otherwise.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
mod traits_cause;
mod traits_error;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use chain_forms_port::error::ChainFormsError;
use chain_port::error::ChainError;
use clock_port::error::ClockError;
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};
use signature_port::error::SignatureError;
use submission_port::declaration::{
    SubmissionOperationKind, signed_intent_single_use_form_descriptor,
};
use submission_port::error::{
    SubmissionDisposition, SubmissionError, SubmissionMemberErrorOutcome, SubmissionRecoveryAction,
    TypedSubmissionMemberErrorParams,
};

use crate::declaration::{RELAYER_SUBMISSION_IDENTIFIER, RelayerDeclarationError};

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

impl RelayerSubmissionCause {
    /// Returns the closed copyable [`RelayerFailureCategory`] for this cause.
    #[must_use]
    pub const fn category(&self) -> RelayerFailureCategory {
        match self {
            Self::TlsChannelRejected { .. } => RelayerFailureCategory::TlsChannelViolation,
            Self::TransportFault { .. } => RelayerFailureCategory::TransportExchange,
            Self::WireResponseRejected { .. } => RelayerFailureCategory::WireResponseMalformed,
            Self::NonzeroPaidIntentRefused { .. }
            | Self::UnsponsorableActionRefused { .. }
            | Self::SponsorshipFormRejected { .. } => {
                RelayerFailureCategory::SponsorshipPolicyRefusal
            }
            Self::LiabilityCeilingBreached { .. } => {
                RelayerFailureCategory::LiabilityCeilingExceeded
            }
            Self::NonceReplayRejected { .. } => RelayerFailureCategory::NonceReplayConflict,
            Self::DeclarationMismatch(_) => RelayerFailureCategory::DeclarationMismatch,
            Self::ClockPort { .. }
            | Self::IdempotencyStorePort { .. }
            | Self::SignaturePort { .. }
            | Self::ChainFormsPort { .. }
            | Self::ChainPort { .. } => RelayerFailureCategory::InnerPortFailure,
        }
    }

    /// Returns the declared [`RelayerInnerPortFamily`] when this cause wraps an inner family port error, or `None` otherwise.
    #[must_use]
    pub const fn inner_port_family(&self) -> Option<RelayerInnerPortFamily> {
        match self {
            Self::ClockPort { .. } => Some(RelayerInnerPortFamily::Clock),
            Self::IdempotencyStorePort { .. } => Some(RelayerInnerPortFamily::IdempotencyStore),
            Self::SignaturePort { .. } => Some(RelayerInnerPortFamily::Signature),
            Self::ChainFormsPort { .. } => Some(RelayerInnerPortFamily::ChainForms),
            Self::ChainPort { .. } => Some(RelayerInnerPortFamily::Chain),
            Self::TlsChannelRejected { .. }
            | Self::TransportFault { .. }
            | Self::WireResponseRejected { .. }
            | Self::NonzeroPaidIntentRefused { .. }
            | Self::UnsponsorableActionRefused { .. }
            | Self::LiabilityCeilingBreached { .. }
            | Self::NonceReplayRejected { .. }
            | Self::SponsorshipFormRejected { .. }
            | Self::DeclarationMismatch(_) => None,
        }
    }

    /// Projects `NonzeroPaidIntentRefused` onto its required [`PaymentAssetIdFormDescriptor`] (`RO-02`), or returns `None` otherwise.
    #[must_use]
    pub const fn required_payment_asset_form(&self) -> Option<PaymentAssetIdFormDescriptor> {
        match self {
            Self::NonzeroPaidIntentRefused { payment_class } => {
                payment_class.into_payment_class().payment_asset_form()
            }
            Self::TlsChannelRejected { .. }
            | Self::TransportFault { .. }
            | Self::WireResponseRejected { .. }
            | Self::UnsponsorableActionRefused { .. }
            | Self::LiabilityCeilingBreached { .. }
            | Self::NonceReplayRejected { .. }
            | Self::SponsorshipFormRejected { .. }
            | Self::DeclarationMismatch(_)
            | Self::ClockPort { .. }
            | Self::IdempotencyStorePort { .. }
            | Self::SignaturePort { .. }
            | Self::ChainFormsPort { .. }
            | Self::ChainPort { .. } => None,
        }
    }
}

impl RelayerSubmissionError {
    /// Constructs a uniquely owned, pointer-sized [`RelayerSubmissionError`] infallibly from compile-time-valid [`RelayerSubmissionErrorParams`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-RELAYER-ERROR-NEW-PRE-EFFECT, BRANCH-RELAYER-ERROR-NEW-POST-EFFECT-OR-AMBIGUOUS, BRANCH-RELAYER-ERROR-METADATA-ACCESSORS, BRANCH-RELAYER-ERROR-INTO-SUBMISSION-ERROR
    /// // Contract: RelayerSubmissionError::new constructs pointer-sized member errors for pre-effect and post-effect outcomes and converts infallibly into SubmissionError with typed downcast recovery.
    /// // Arrange: construct a pre-effect NonzeroPaidIntentRefused error and a settled WireResponseRejected error.
    /// // Act: inspect metadata accessors and convert both into SubmissionError via into_submission_error.
    /// // Assert: size equals usize, required_payment_asset_form is Some(Caip19Native), and downcast_member_source recovers RelayerSubmissionError.
    /// use adapter_submission_relayer::error::{
    ///     RelayerFailureCategory, RelayerSubmissionCause, RelayerSubmissionError,
    ///     RelayerSubmissionErrorOutcome, RelayerSubmissionErrorParams,
    ///     RelayerWireResponseRejection,
    /// };
    /// use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
    /// use submission_port::declaration::{SubmissionIdentifier, SubmissionOperationKind};
    /// use submission_port::error::{
    ///     NonzeroPaidPaymentClassForm, SettledPostEffectRecoveryAction, SubmissionDisposition,
    ///     ValueRefusalRecoveryAction,
    /// };
    ///
    /// // Arrange
    /// let pre_effect = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
    ///     operation: SubmissionOperationKind::SubmitIntent,
    ///     stage_idempotency_key: None,
    ///     cause: RelayerSubmissionCause::NonzeroPaidIntentRefused {
    ///         payment_class: NonzeroPaidPaymentClassForm::Native,
    ///     },
    ///     outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
    ///         recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
    ///         unconsumed_signed_intent: None,
    ///     },
    /// });
    /// let settled = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
    ///     operation: SubmissionOperationKind::FinalizeProvisional,
    ///     stage_idempotency_key: None,
    ///     cause: RelayerSubmissionCause::WireResponseRejected {
    ///         rejection: RelayerWireResponseRejection::ReceiptCommitmentMismatch,
    ///         http_status_code: Some(200_u16),
    ///         observed_body_bytes: 128,
    ///     },
    ///     outcome: RelayerSubmissionErrorOutcome::SettledPostEffectFailure {
    ///         recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
    ///     },
    /// });
    ///
    /// // Act
    /// assert_eq!(
    ///     pre_effect.required_payment_asset_form(),
    ///     Some(PaymentAssetIdFormDescriptor::Caip19Native)
    /// );
    /// assert_eq!(
    ///     pre_effect.category(),
    ///     RelayerFailureCategory::SponsorshipPolicyRefusal
    /// );
    /// let submission_pre = pre_effect.into_submission_error();
    /// let submission_settled = settled.into_submission_error();
    ///
    /// // Assert
    /// assert_eq!(std::mem::size_of::<RelayerSubmissionError>(), std::mem::size_of::<usize>());
    /// assert_eq!(submission_pre.identifier(), Some(SubmissionIdentifier::Relayer));
    /// assert_eq!(submission_pre.disposition(), SubmissionDisposition::ValueRefusal);
    /// assert!(submission_pre.downcast_member_source::<RelayerSubmissionError>().is_some());
    /// assert_eq!(
    ///     submission_settled.disposition(),
    ///     SubmissionDisposition::SettledPostEffectFailure
    /// );
    /// assert!(submission_settled.downcast_member_source::<RelayerSubmissionError>().is_some());
    /// ```
    #[must_use]
    pub fn new(params: RelayerSubmissionErrorParams) -> Self {
        let (disposition_and_action, unconsumed_signed_intent) = match params.outcome {
            RelayerSubmissionErrorOutcome::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent,
            } => (
                RelayerSubmissionDispositionAndAction::ValueRefusal(recovery_action),
                unconsumed_signed_intent.map(Box::new),
            ),
            RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent,
            } => (
                RelayerSubmissionDispositionAndAction::PreEffectFailure(recovery_action),
                unconsumed_signed_intent.map(Box::new),
            ),
            RelayerSubmissionErrorOutcome::SettledPostEffectFailure { recovery_action } => (
                RelayerSubmissionDispositionAndAction::SettledPostEffectFailure(recovery_action),
                None,
            ),
            RelayerSubmissionErrorOutcome::AmbiguousInFlightFailure { recovery_action } => (
                RelayerSubmissionDispositionAndAction::AmbiguousInFlightFailure(recovery_action),
                None,
            ),
        };

        Self {
            inner: Box::new(RelayerSubmissionErrorInner {
                operation: params.operation,
                stage_idempotency_key: params.stage_idempotency_key,
                disposition_and_action,
                cause: params.cause,
                unconsumed_signed_intent,
            }),
        }
    }

    /// Returns the [`SubmissionOperationKind`] during which this error occurred.
    #[must_use]
    pub const fn operation(&self) -> SubmissionOperationKind {
        self.inner.operation
    }

    /// Returns the concrete-independent [`SubmissionDisposition`] for this error.
    #[must_use]
    pub const fn disposition(&self) -> SubmissionDisposition {
        match self.inner.disposition_and_action {
            RelayerSubmissionDispositionAndAction::ValueRefusal(_) => {
                SubmissionDisposition::ValueRefusal
            }
            RelayerSubmissionDispositionAndAction::PreEffectFailure(_) => {
                SubmissionDisposition::PreEffectFailure
            }
            RelayerSubmissionDispositionAndAction::SettledPostEffectFailure(_) => {
                SubmissionDisposition::SettledPostEffectFailure
            }
            RelayerSubmissionDispositionAndAction::AmbiguousInFlightFailure(_) => {
                SubmissionDisposition::AmbiguousInFlightFailure
            }
        }
    }

    /// Returns the actionable `XA-04` [`SubmissionRecoveryAction`] for this error.
    #[must_use]
    pub const fn recovery_action(&self) -> SubmissionRecoveryAction {
        match self.inner.disposition_and_action {
            RelayerSubmissionDispositionAndAction::ValueRefusal(action) => {
                action.into_recovery_action()
            }
            RelayerSubmissionDispositionAndAction::PreEffectFailure(action) => {
                action.into_recovery_action()
            }
            RelayerSubmissionDispositionAndAction::SettledPostEffectFailure(action) => {
                action.into_recovery_action()
            }
            RelayerSubmissionDispositionAndAction::AmbiguousInFlightFailure(action) => {
                action.into_recovery_action()
            }
        }
    }

    /// Returns the closed copyable [`RelayerFailureCategory`] for this error.
    #[must_use]
    pub const fn category(&self) -> RelayerFailureCategory {
        self.inner.cause.category()
    }

    /// Returns a shared borrow of the bound [`StageIdempotencyKey`], if present.
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey> {
        self.inner.stage_idempotency_key.as_ref()
    }

    /// Returns a shared borrow of the underlying [`RelayerSubmissionCause`].
    #[must_use]
    pub const fn cause(&self) -> &RelayerSubmissionCause {
        &self.inner.cause
    }

    /// Returns the [`RelayerInnerPortFamily`] when this error wraps an inner family port error, or `None` otherwise.
    #[must_use]
    pub const fn inner_port_family(&self) -> Option<RelayerInnerPortFamily> {
        self.inner.cause.inner_port_family()
    }

    /// Projects `NonzeroPaidIntentRefused` onto its required [`PaymentAssetIdFormDescriptor`], or returns `None` otherwise.
    #[must_use]
    pub const fn required_payment_asset_form(&self) -> Option<PaymentAssetIdFormDescriptor> {
        self.inner.cause.required_payment_asset_form()
    }

    /// Borrows the preserved [`RelayerDeclarationError`] when the cause is `DeclarationMismatch`.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&RelayerDeclarationError> {
        if let RelayerSubmissionCause::DeclarationMismatch(error) = &self.inner.cause {
            Some(error)
        } else {
            None
        }
    }

    /// Borrows the preserved [`ClockError`] when the cause is `ClockPort`.
    #[must_use]
    pub fn clock_error(&self) -> Option<&ClockError> {
        if let RelayerSubmissionCause::ClockPort { source, .. } = &self.inner.cause {
            Some(source.as_ref())
        } else {
            None
        }
    }

    /// Borrows the preserved [`IdempotencyStoreError`] when the cause is `IdempotencyStorePort`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        if let RelayerSubmissionCause::IdempotencyStorePort { source, .. } = &self.inner.cause {
            Some(source.as_ref())
        } else {
            None
        }
    }

    /// Borrows the preserved [`SignatureError`] when the cause is `SignaturePort`.
    #[must_use]
    pub fn signature_error(&self) -> Option<&SignatureError> {
        if let RelayerSubmissionCause::SignaturePort { source, .. } = &self.inner.cause {
            Some(source.as_ref())
        } else {
            None
        }
    }

    /// Borrows the preserved [`ChainFormsError`] when the cause is `ChainFormsPort`.
    #[must_use]
    pub fn chain_forms_error(&self) -> Option<&ChainFormsError> {
        if let RelayerSubmissionCause::ChainFormsPort { source, .. } = &self.inner.cause {
            Some(source.as_ref())
        } else {
            None
        }
    }

    /// Borrows the preserved [`ChainError`] when the cause is `ChainPort`.
    #[must_use]
    pub fn chain_error(&self) -> Option<&ChainError> {
        if let RelayerSubmissionCause::ChainPort { source, .. } = &self.inner.cause {
            Some(source.as_ref())
        } else {
            None
        }
    }

    /// Returns `true` when this error holds an unconsumed move-only [`SignedIntentProduct`].
    #[must_use]
    pub const fn has_unconsumed_signed_intent(&self) -> bool {
        self.inner.unconsumed_signed_intent.is_some()
    }

    /// Returns the [`SignedIntentFormDescriptor`] of any held unconsumed signed intent without exposing payload bytes.
    #[must_use]
    pub fn unconsumed_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor> {
        self.inner
            .unconsumed_signed_intent
            .as_deref()
            .map(SignedIntentProduct::form_descriptor)
    }

    /// Projects any held unconsumed signed intent onto its [`SingleUseFormDescriptor`] without exposing payload bytes.
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_signed_intent_form()
            .map(signed_intent_single_use_form_descriptor)
    }

    /// Consumes this error and moves out any held unconsumed [`SignedIntentProduct`].
    #[must_use]
    pub fn into_unconsumed_signed_intent(self) -> Option<SignedIntentProduct> {
        self.inner.unconsumed_signed_intent.map(|boxed| *boxed)
    }

    /// Consumes this error and splits out any held unconsumed [`SignedIntentProduct`] while preserving all error diagnostics.
    #[must_use]
    pub fn into_recovery_split(mut self) -> RelayerSubmissionErrorRecoverySplit {
        let unconsumed_signed_intent = self
            .inner
            .unconsumed_signed_intent
            .take()
            .map(|boxed| *boxed);
        RelayerSubmissionErrorRecoverySplit {
            error_without_input: self,
            unconsumed_signed_intent,
        }
    }

    /// Splits any unconsumed [`SignedIntentProduct`] by move and boxes `self` unchanged into a concrete-independent [`SubmissionError`].
    #[must_use]
    pub fn into_submission_error(self) -> SubmissionError {
        let disposition_and_action = self.inner.disposition_and_action;
        let RelayerSubmissionErrorRecoverySplit {
            error_without_input,
            unconsumed_signed_intent,
        } = self.into_recovery_split();

        let outcome = match disposition_and_action {
            RelayerSubmissionDispositionAndAction::ValueRefusal(recovery_action) => {
                SubmissionMemberErrorOutcome::ValueRefusal {
                    recovery_action,
                    unconsumed_signed_intent,
                }
            }
            RelayerSubmissionDispositionAndAction::PreEffectFailure(recovery_action) => {
                SubmissionMemberErrorOutcome::PreEffectFailure {
                    recovery_action,
                    unconsumed_signed_intent,
                }
            }
            RelayerSubmissionDispositionAndAction::SettledPostEffectFailure(recovery_action) => {
                SubmissionMemberErrorOutcome::SettledPostEffectFailure { recovery_action }
            }
            RelayerSubmissionDispositionAndAction::AmbiguousInFlightFailure(recovery_action) => {
                SubmissionMemberErrorOutcome::AmbiguousInFlightFailure { recovery_action }
            }
        };

        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: RELAYER_SUBMISSION_IDENTIFIER,
            member_source: Box::new(error_without_input),
            outcome,
        })
    }
}
