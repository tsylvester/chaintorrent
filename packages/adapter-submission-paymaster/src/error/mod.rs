//! Secret-free uniquely owned thread-safe `PaymasterSubmissionError` hierarchy, inner family error preservation, move-only `SignedIntentProduct` pre-effect recovery, and infallible lifting into `SubmissionError` (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-04`, `XA-11`, `X33`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`signature_port::declaration`], [`signature_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_port::declaration`], [`chain_port::error`], [`submission_port::declaration`], and [`submission_port::error`].
//!
//! This adapter error folder owns the concrete member error surface for `adapter-submission-paymaster` with zero process-boundary side effects, zero HTTP or `rustls` crate types on its public surface, zero production edges to sibling concretes or adapters, and zero `Arc` or `Rc` reference sharing.
//! Every error type owned by this folder is uniquely owned (`Send + Sync + 'static`), renders strictly closed identifiers and form descriptors in `Debug` and `Display` without emitting raw secret bytes or intent payloads (matching [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]), and never persists error objects into data-only outcome records from [`boundary_wrappers::idempotency_primitives`].
//! It preserves inner `ClockError`, `IdempotencyStoreError`, `SignatureError`, `ChainFormsError`, and `ChainError` values unchanged for typed `std::error::Error::source` traversal and reference downcasting, carries unconsumed move-only `SignedIntentProduct` inputs by move solely on `ValueRefusal` and `PreEffectFailure` outcomes, and lifts infallibly into `SubmissionError` from [`submission_port::error`] under `PAYMASTER_SUBMISSION_IDENTIFIER` from [`crate::declaration`].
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
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, zero HTTP or TLS crate types on the public surface, zero `Arc` or `Rc`, and zero shared prefix or suffix across any closed enum's variants):
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each declaring `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str` (delegated by `Display::fmt`), and boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`) returning its named `<Identifier>AdmissionReturn` alias (`Result<<Identifier>, PaymasterErrorBuildReason>`):
//!   - `PaymasterErrorDomain` (`PaymasterErrorDomainAdmissionReturn`; `Domain`, `FailureCategory`, `WireFault`, `SponsorshipPolicyFault`, `InnerFamily`; spellings `"domain"`, `"failure_category"`, `"wire_fault"`, `"sponsorship_policy_fault"`, `"inner_family"`) typing unknown-spelling refusals without holding closed-set domain names as text.
//!   - `PaymasterFailureCategory` (`PaymasterFailureCategoryAdmissionReturn`; `Declaration`, `SponsorshipPolicy`, `TlsChannel`, `WireTransport`, `InnerFamily`; spellings `"declaration"`, `"sponsorship_policy"`, `"tls_channel"`, `"wire_transport"`, `"inner_family"`) classifying the top-level paymaster error cause for structured diagnostics without matching on opaque inner error text.
//!   - `PaymasterWireFaultKind` (`PaymasterWireFaultKindAdmissionReturn`; `ConnectionRefused`, `TlsHandshakeFailed`, `ZeroRttAttempted`, `ResponseExceedsByteLimit`, `MalformedWireFrame`, `HttpStatusRejected`, `RequestTimedOut`, `AmbiguousBroadcastOutcome`; spellings `"connection_refused"`, `"tls_handshake_failed"`, `"zero_rtt_attempted"`, `"response_exceeds_byte_limit"`, `"malformed_wire_frame"`, `"http_status_rejected"`, `"request_timed_out"`, `"ambiguous_broadcast_outcome"`):
//!     Confines every private HTTP and `rustls` transport, handshake, `0-RTT` (`XA-11`), framing, status, timeout, and broadcast-ambiguity fault into a closed secret-free descriptor so vendor client error types never cross the adapter's public boundary.
//!   - `PaymasterSponsorshipPolicyFault` (`PaymasterSponsorshipPolicyFaultAdmissionReturn`; `NonzeroPaidIntent`, `UnsponsorableLockAction`, `SponsorBudgetExceeded`, `QuotaAllowanceExhausted`, `SponsorSignatureInvalid`, `IntentNonceReplayed`, `ChainNamespaceUnsupported`; spellings `"nonzero_paid_intent"`, `"unsponsorable_lock_action"`, `"sponsor_budget_exceeded"`, `"quota_allowance_exhausted"`, `"sponsor_signature_invalid"`, `"intent_nonce_replayed"`, `"chain_namespace_unsupported"`):
//!     Types `RO-01`, `RO-02`, `LC07`, `LC-13`, and `X33` paymaster sponsorship and replay policy refusals as a closed set.
//!   - `PaymasterInnerFamily` (`PaymasterInnerFamilyAdmissionReturn`; `Clock`, `IdempotencyStore`, `Signature`, `ChainForms`, `Chain`; spellings `"clock"`, `"idempotency_store"`, `"signature"`, `"chain_forms"`, `"chain"`):
//!     Identifies which declared inner family port (`clock-port`, `idempotency-store-port`, `signature-port`, `chain-forms-port`, or `chain-port`) produced a preserved inner error.
//! - Closed member-error cause `PaymasterSubmissionErrorKind` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug` and `Display`, unconditional `PartialEq` and `Eq`):
//!   - `Declaration(PaymasterDeclarationError)` — preserves [`crate::declaration`] static member declaration validation errors unchanged.
//!   - `SponsorshipPolicy { fault: PaymasterSponsorshipPolicyFault, funding_mode: SubmissionFundingMode, payment_class: Option<SubmissionPaymentClassForm>, action_kind: Option<IntentActionKind>, chain_namespace: Option<Caip2ChainNamespace> }` — captures `RO-01`, `RO-02`, `LC07`, `LC-13`, and `X33` sponsorship policy refusals over [`submission_port::declaration`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::deployment_identity`].
//!   - `TlsChannelRejected { expected_profile_form: TlsProfileDescriptorFormDescriptor, zero_rtt_detected: bool }` — captures `0-RTT`-rejecting `XA-11` TLS 1.3 channel refusals over [`protocol_products::key_commitment`].
//!   - `WireTransport { fault: PaymasterWireFaultKind, http_status: Option<u16>, response_bytes: Option<usize> }` — captures HTTP/`rustls` transport and wire-framing failures strictly as closed metadata with zero vendor handles and zero raw response body bytes.
//!   - `Clock(Box<ClockError>)` — preserves [`clock_port::error`] `ClockError` unchanged (aligned with [`clock_port::declaration`]).
//!   - `IdempotencyStore(Box<IdempotencyStoreError>)` — preserves [`idempotency_store_port::error`] `IdempotencyStoreError` unchanged (aligned with [`idempotency_store_port::declaration`]).
//!   - `Signature(Box<SignatureError>)` — preserves [`signature_port::error`] `SignatureError` unchanged (aligned with [`signature_port::declaration`]).
//!   - `ChainForms(Box<ChainFormsError>)` — preserves [`chain_forms_port::error`] `ChainFormsError` unchanged (aligned with [`chain_forms_port::declaration`]).
//!   - `Chain(Box<ChainError>)` — preserves [`chain_port::error`] `ChainError` unchanged (aligned with [`chain_port::declaration`]).
//!   - Rationale for boxing the five inner family errors: keeps `PaymasterSubmissionErrorKind` and `PaymasterSubmissionError` compact on the stack beside `PaymasterDeclarationError` and closed metadata variants while preserving unique ownership (`Send + Sync + 'static`, zero `Arc` or `Rc`).
//!   - Rationale for conditional `ChainForms` arm equality: `ChainFormsError` implements `PartialEq`/`Eq` solely under `#[cfg(any(test, feature = "test-support"))]`, so `PaymasterSubmissionErrorKind::eq` compares `ChainForms(lhs)` against `ChainForms(rhs)` via `lhs == rhs` under `#[cfg(any(test, feature = "test-support"))]` and via `(lhs.disposition(), lhs.context(), lhs.refusal_detail(), lhs.member_source().is_some())` under `#[cfg(not(any(test, feature = "test-support")))]`, keeping `PaymasterSubmissionError` unconditionally `PartialEq` and `Eq` across default and `--all-features` builds.
//!   - Exposes `const fn category(&self) -> PaymasterFailureCategory` and `const fn inner_family(&self) -> Option<PaymasterInnerFamily>`.
//! - Compile-time narrowed outcome sum, constructor parameter structs, inner-family lift parameter structs, recovery split, and construction-error types (zero production `Default`, zero tuples):
//!   - `PaymasterErrorOutcome` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, metadata-only `Debug` rendering any `unconsumed_signed_intent` as `Option<SignedIntentFormDescriptor>` alone, unconditional `PartialEq` and `Eq` matching `SubmissionError` single-use equality semantics):
//!     - `ValueRefusal { recovery_action: ValueRefusalRecoveryAction, unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!     - `PreEffectFailure { recovery_action: PreEffectRecoveryAction, unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!     - `SettledPostEffectFailure { recovery_action: SettledPostEffectRecoveryAction }`
//!     - `AmbiguousInFlightFailure { recovery_action: AmbiguousInFlightRecoveryAction }`
//!     - Mirrors `SubmissionMemberErrorOutcome` from [`submission_port::error`] in 1-to-1 correspondence so illegal `(disposition, recovery_action, unconsumed_signed_intent)` states are unrepresentable and lifting into `SubmissionError` requires zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   - `TypedPaymasterSubmissionErrorParams { pub operation: SubmissionOperationKind, pub kind: PaymasterSubmissionErrorKind, pub outcome: PaymasterErrorOutcome }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, metadata-only `Debug`, unconditional `PartialEq` and `Eq`).
//!   - `PaymasterSubmissionErrorParams { pub operation: SubmissionOperationKind, pub disposition: SubmissionDisposition, pub recovery_action: SubmissionRecoveryAction, pub kind: PaymasterSubmissionErrorKind, pub unconsumed_signed_intent: Option<SignedIntentProduct> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, metadata-only `Debug`, unconditional `PartialEq` and `Eq`) for boundary fallible construction via `PaymasterSubmissionError::try_new`.
//!   - Inner-family lift parameter structs (each move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, metadata-only `Debug`, unconditional `PartialEq` and `Eq`):
//!     - `PaymasterFromClockErrorParams { pub operation: SubmissionOperationKind, pub source: ClockError, pub unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!     - `PaymasterFromIdempotencyStoreErrorParams { pub operation: SubmissionOperationKind, pub source: IdempotencyStoreError, pub unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!     - `PaymasterFromSignatureErrorParams { pub operation: SubmissionOperationKind, pub source: SignatureError, pub unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!     - `PaymasterFromChainFormsErrorParams { pub operation: SubmissionOperationKind, pub source: ChainFormsError, pub unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!     - `PaymasterFromChainErrorParams { pub operation: SubmissionOperationKind, pub source: ChainError, pub unconsumed_signed_intent: Option<SignedIntentProduct> }`
//!   - `PaymasterErrorRecoverySplit { pub error_without_input: PaymasterSubmissionError, pub unconsumed_signed_intent: Option<SignedIntentProduct> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, metadata-only `Debug`, unconditional `PartialEq` and `Eq`).
//!   - `PaymasterErrorBuildReason` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `Error::source` returning `None`) enumerating:
//!     - `UnknownIdentifierName { domain: PaymasterErrorDomain, unrecognized_name: String }`
//!     - `SingleUseInputDisallowedForDisposition { disposition: SubmissionDisposition }`
//!     - `RecoveryActionDispositionMismatch { recovery_action: SubmissionRecoveryAction, disposition: SubmissionDisposition }`
//!   - Move-only `PaymasterErrorBuildError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, metadata-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, unconditional `PartialEq` and `Eq`) holding private `reason: PaymasterErrorBuildReason` and `unconsumed_signed_intent: Option<Box<SignedIntentProduct>>`, exposing `const fn reason(&self) -> &PaymasterErrorBuildReason`, `fn unconsumed_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor>`, and consuming `fn into_unconsumed_signed_intent(self) -> Option<SignedIntentProduct>` so rejected constructions never strand move-only single-use wrappers.
//!   - Named return aliases: `PaymasterErrorDomainAdmissionReturn`, `PaymasterFailureCategoryAdmissionReturn`, `PaymasterWireFaultKindAdmissionReturn`, `PaymasterSponsorshipPolicyFaultAdmissionReturn`, `PaymasterInnerFamilyAdmissionReturn`, and `PaymasterSubmissionErrorTryNewReturn` (`Result<PaymasterSubmissionError, PaymasterErrorBuildError>`).
//! - Uniquely owned thread-safe adapter error `PaymasterSubmissionError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free metadata-only `Debug` and `Display`, `std::error::Error`, unconditional `PartialEq` and `Eq`):
//!   - Holds private `operation: SubmissionOperationKind`, `kind: PaymasterSubmissionErrorKind`, and `outcome: PaymasterErrorOutcome` (with `unconsumed_signed_intent` boxed internally where present to bound stack size).
//!   - Constructors and explicit inner-family lifts:
//!     - Infallible typed-state constructor `PaymasterSubmissionError::from_typed(params: TypedPaymasterSubmissionErrorParams) -> PaymasterSubmissionError`.
//!     - Boundary fallible constructor `PaymasterSubmissionError::try_new(params: PaymasterSubmissionErrorParams) -> PaymasterSubmissionErrorTryNewReturn`.
//!     - Explicit inner-family lifts `PaymasterSubmissionError::from_clock_error`, `from_idempotency_store_error`, `from_signature_error`, `from_chain_forms_error`, and `from_chain_error` returning `PaymasterSubmissionErrorTryNewReturn`, mapping each inner family disposition 1-to-1 onto `SubmissionDisposition` and a disposition-admitted `XA-04` `SubmissionRecoveryAction`, preserving the inner error unchanged, and returning any supplied `SignedIntentProduct` by move inside `PaymasterErrorBuildError` if the inner disposition forbids single-use recovery (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   - Explicit lift into `SubmissionError` from [`submission_port::error`]:
//!     - `PaymasterSubmissionError::into_submission_error(self) -> SubmissionError` (and `From<PaymasterSubmissionError> for SubmissionError` delegating directly to it): splits out any `Option<SignedIntentProduct>`, wraps the input-free `PaymasterSubmissionError` unchanged as `Box::new(error_without_input)`, and calls `SubmissionError::from_typed_member_source` with `PAYMASTER_SUBMISSION_IDENTIFIER` and the exact matching `SubmissionMemberErrorOutcome` arm without panicking or losing typed downcasting.
//!   - Read-only accessors and inner-error borrows: `const fn operation(&self) -> SubmissionOperationKind`, `const fn disposition(&self) -> SubmissionDisposition`, `const fn recovery_action(&self) -> SubmissionRecoveryAction`, `const fn category(&self) -> PaymasterFailureCategory`, `const fn inner_family(&self) -> Option<PaymasterInnerFamily>`, and `const fn kind(&self) -> &PaymasterSubmissionErrorKind`.
//!   - Typed inner-error borrows and single-use inspectors: `fn declaration_error(&self) -> Option<&PaymasterDeclarationError>`, `fn clock_error(&self) -> Option<&ClockError>`, `fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `fn signature_error(&self) -> Option<&SignatureError>`, `fn chain_forms_error(&self) -> Option<&ChainFormsError>`, `fn chain_error(&self) -> Option<&ChainError>`, `const fn has_unconsumed_signed_intent(&self) -> bool`, `fn unconsumed_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor>`, and `fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>` (projecting through `signed_intent_single_use_form_descriptor` from [`submission_port::declaration`] onto [`boundary_wrappers::single_use_wrapper`]).
//!   - Consuming pre-effect single-use recovery extractors: `fn into_unconsumed_signed_intent(self) -> Option<SignedIntentProduct>` and `fn into_recovery_split(self) -> PaymasterErrorRecoverySplit`.
//!   - Trait implementations: secret-free `Debug` (rendering `unconsumed_signed_intent` strictly as `Option<SignedIntentFormDescriptor>`), secret-free `XA-04` `Display` (rendering `"paymaster"`, `operation.name()`, `disposition.name()`, `recovery_action.name()`, `kind`, and optional `SignedIntentFormDescriptor`), and `std::error::Error::source` (delegating to `PaymasterDeclarationError`, `ClockError`, `IdempotencyStoreError`, `SignatureError`, `ChainFormsError`, or `ChainError`, and returning `None` on `SponsorshipPolicy`, `TlsChannelRejected`, and `WireTransport`).
//!   - Unconditional `PartialEq` and `Eq` on `PaymasterSubmissionError`, comparing `unconsumed_signed_intent` by `Option<SignedIntentFormDescriptor>` in production and constant-time `SignedIntentProduct::eq` under `#[cfg(any(test, feature = "test-support"))]`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `TypedPaymasterSubmissionErrorParams`, `PaymasterSubmissionErrorParams`, `PaymasterFromClockErrorParams`, `PaymasterFromIdempotencyStoreErrorParams`, `PaymasterFromSignatureErrorParams`, `PaymasterFromChainFormsErrorParams`, `PaymasterFromChainErrorParams`, `PaymasterSubmissionError`, `PaymasterErrorRecoverySplit`, and `PaymasterErrorBuildError` (with zero enum builders on closed-set or sum enums).
//!
//! Branches (closed-set `ALL` and canonical `Ord` ordering across `PaymasterErrorDomain`, `PaymasterFailureCategory`, `PaymasterWireFaultKind`, `PaymasterSponsorshipPolicyFault`, and `PaymasterInnerFamily`):
//! - `BRANCH-PAYMASTER-ERROR-CLOSED-SET-ORDER`: Condition: `ALL` on `PaymasterErrorDomain`, `PaymasterFailureCategory`, `PaymasterWireFaultKind`, `PaymasterSponsorshipPolicyFault`, or `PaymasterInnerFamily` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending declaration order matching its `ALL` slice.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (closed-set `name`, `Display`, `try_from_name`, and `TryFrom<&str>` across `PaymasterErrorDomain`, `PaymasterFailureCategory`, `PaymasterWireFaultKind`, `PaymasterSponsorshipPolicyFault`, and `PaymasterInnerFamily`):
//! - `BRANCH-PAYMASTER-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY`: Condition: any closed variant of `PaymasterErrorDomain`, `PaymasterFailureCategory`, `PaymasterWireFaultKind`, `PaymasterSponsorshipPolicyFault`, or `PaymasterInnerFamily` is queried via `name(self)` or formatted via `Display::fmt`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling, and `Display::fmt` delegates to `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's canonical `&'static str` spelling or writes it to the formatter.
//! - `BRANCH-PAYMASTER-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary text `name` matches one declared spelling in the target closed set's `ALL` slice.
//!   Decision: total scan across `ALL` locates the unique variant whose `name()` equals `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-PAYMASTER-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary text `name` matches no spelling in the target closed set's `ALL` slice (including empty, uppercase, whitespace-padded, or unknown spellings).
//!   Decision: fails closed under the target identifier's `PaymasterErrorDomain` tag.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(PaymasterErrorBuildReason::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`PaymasterSubmissionErrorKind::category` and `inner_family`):
//! - `BRANCH-PAYMASTER-ERROR-KIND-CATEGORY-AND-INNER-FAMILY`: Condition: `category(&self)` or `inner_family(&self)` is evaluated on any closed `PaymasterSubmissionErrorKind` variant.
//!   Decision: exhaustive `match` maps `Declaration` to `(Declaration, None)`, `SponsorshipPolicy` to `(SponsorshipPolicy, None)`, `TlsChannelRejected` to `(TlsChannel, None)`, `WireTransport` to `(WireTransport, None)`, and `Clock`, `IdempotencyStore`, `Signature`, `ChainForms`, `Chain` to `(InnerFamily, Some(PaymasterInnerFamily::{Clock, IdempotencyStore, Signature, ChainForms, Chain}))`.
//!   Dependency: none.
//!   Outcome: returns the exact `PaymasterFailureCategory` or `Option<PaymasterInnerFamily>`.
//!
//! Branches (`PaymasterSubmissionError::from_typed` and `PaymasterSubmissionError::try_new`):
//! - `BRANCH-PAYMASTER-ERROR-FROM-TYPED-INFALLIBLE`: Condition: `PaymasterSubmissionError::from_typed(params)` receives `TypedPaymasterSubmissionErrorParams { operation, kind, outcome }`.
//!   Decision: moves `operation`, `kind`, and narrowed `outcome` directly into private fields of `PaymasterSubmissionError` with zero runtime checks, defaults, `unwrap`, `expect`, or `panic!`.
//!   Dependency: none.
//!   Outcome: returns uniquely owned `PaymasterSubmissionError` infallibly.
//! - `BRANCH-PAYMASTER-ERROR-TRY-NEW-SINGLE-USE-DISALLOWED`: Condition: `params.unconsumed_signed_intent.is_some()` and `!params.disposition.permits_single_use_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: refuses carrying an unconsumed move-only `SignedIntentProduct` after settlement or ambiguous in-flight broadcast, returning the moved `SignedIntentProduct` intact inside `PaymasterErrorBuildError`.
//!   Dependency: `SubmissionDisposition::permits_single_use_recovery`.
//!   Outcome: returns `Err(PaymasterErrorBuildError)` with `PaymasterErrorBuildReason::SingleUseInputDisallowedForDisposition { disposition }` and `params.unconsumed_signed_intent`.
//! - `BRANCH-PAYMASTER-ERROR-TRY-NEW-RECOVERY-ACTION-MISMATCH`: Condition: single-use recovery eligibility passes and `!params.recovery_action.admits_disposition(params.disposition)`.
//!   Decision: refuses an `XA-04` recovery action incompatible with `params.disposition`, returning any moved `SignedIntentProduct` intact inside `PaymasterErrorBuildError`.
//!   Dependency: `SubmissionRecoveryAction::admits_disposition`.
//!   Outcome: returns `Err(PaymasterErrorBuildError)` with `PaymasterErrorBuildReason::RecoveryActionDispositionMismatch { recovery_action, disposition }` and `params.unconsumed_signed_intent`.
//! - `BRANCH-PAYMASTER-ERROR-TRY-NEW-VALID`: Condition: single-use recovery eligibility passes and `params.recovery_action.admits_disposition(params.disposition)` holds.
//!   Decision: narrows `(params.disposition, params.recovery_action, params.unconsumed_signed_intent)` exhaustively into the matching `PaymasterErrorOutcome` arm and constructs `PaymasterSubmissionError`.
//!   Dependency: `SubmissionDisposition::permits_single_use_recovery` and `SubmissionRecoveryAction::admits_disposition`.
//!   Outcome: returns `Ok(PaymasterSubmissionError)`.
//!
//! Branches (`PaymasterSubmissionError::from_clock_error`, `from_idempotency_store_error`, `from_signature_error`, `from_chain_forms_error`, and `from_chain_error`):
//! - `BRANCH-PAYMASTER-ERROR-LIFT-INNER-PRE-EFFECT`: Condition: the inner family error's disposition (`ClockDisposition`, `IdempotencyStoreDisposition`, `SignatureDisposition`, `ChainFormsDisposition`, or `ChainDisposition`) is `ValueRefusal` or `PreEffectFailure`.
//!   Decision: maps the inner disposition 1-to-1 onto `SubmissionDisposition::{ValueRefusal, PreEffectFailure}` and its deterministic disposition-admitted `XA-04` recovery action (`CorrectInputAndRetry`, `UseFreshIdempotencyKey`, `AwaitActiveLeaseResolution`, or `InspectMemberDiagnostics`), boxes the inner family error unchanged into its matching `PaymasterSubmissionErrorKind` arm, and moves any `params.unconsumed_signed_intent` into `PaymasterErrorOutcome`.
//!   Dependency: `ClockError::disposition`, `IdempotencyStoreError::disposition`, `SignatureError::disposition`, `ChainFormsError::disposition`, or `ChainError::disposition`.
//!   Outcome: returns `Ok(PaymasterSubmissionError)` preserving the inner family error unchanged and carrying any unconsumed `SignedIntentProduct` by move.
//! - `BRANCH-PAYMASTER-ERROR-LIFT-INNER-POST-EFFECT-WITHOUT-INPUT`: Condition: the inner family error's disposition is `SettledPostEffectFailure` or `AmbiguousInFlightFailure` and `params.unconsumed_signed_intent.is_none()`.
//!   Decision: maps the inner disposition 1-to-1 onto `SubmissionDisposition::{SettledPostEffectFailure, AmbiguousInFlightFailure}` and its deterministic disposition-admitted `XA-04` recovery action (`InspectObservedSettlement`, `InspectMemberDiagnostics`, or `ReconcileInFlightSubmission`), and boxes the inner family error unchanged into `PaymasterSubmissionErrorKind`.
//!   Dependency: `ClockError::disposition`, `IdempotencyStoreError::disposition`, `SignatureError::disposition`, `ChainFormsError::disposition`, or `ChainError::disposition`.
//!   Outcome: returns `Ok(PaymasterSubmissionError)` with `has_unconsumed_signed_intent() == false`.
//! - `BRANCH-PAYMASTER-ERROR-LIFT-INNER-POST-EFFECT-REFUSES-INPUT`: Condition: the inner family error's disposition is `SettledPostEffectFailure` or `AmbiguousInFlightFailure` and `params.unconsumed_signed_intent.is_some()`.
//!   Decision: refuses carrying an unconsumed single-use `SignedIntentProduct` across a settled or ambiguous-in-flight inner failure and returns the moved `SignedIntentProduct` intact inside `PaymasterErrorBuildError`.
//!   Dependency: `ClockError::disposition`, `IdempotencyStoreError::disposition`, `SignatureError::disposition`, `ChainFormsError::disposition`, or `ChainError::disposition`.
//!   Outcome: returns `Err(PaymasterErrorBuildError)` with `PaymasterErrorBuildReason::SingleUseInputDisallowedForDisposition { disposition }` and `Some(SignedIntentProduct)`.
//!
//! Branches (`PaymasterSubmissionError::into_submission_error` and `From<PaymasterSubmissionError> for SubmissionError`):
//! - `BRANCH-PAYMASTER-ERROR-LIFT-TO-SUBMISSION-ERROR`: Condition: `into_submission_error(self)` or `SubmissionError::from(error)` is called on any `PaymasterSubmissionError` across all four `PaymasterErrorOutcome` arms.
//!   Decision: splits out any `Option<SignedIntentProduct>` via `into_recovery_split`, maps the narrowed outcome arm exhaustively onto `SubmissionMemberErrorOutcome::{ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure}` carrying the moved `Option<SignedIntentProduct>` on pre-effect arms, boxes `error_without_input` unchanged as `OpaqueSubmissionMemberError`, and constructs `SubmissionError` via `SubmissionError::from_typed_member_source` with `PAYMASTER_SUBMISSION_IDENTIFIER` (`SubmissionIdentifier::Paymaster`).
//!   Dependency: `PaymasterSubmissionError::into_recovery_split`, `PAYMASTER_SUBMISSION_IDENTIFIER` from [`crate::declaration`], and `SubmissionError::from_typed_member_source` from [`submission_port::error`].
//!   Outcome: returns `SubmissionError` infallibly with `identifier() == Some(SubmissionIdentifier::Paymaster)`, intact `downcast_member_source::<PaymasterSubmissionError>()` recovery, intact inner-family `Error::source()` chain, and intact single-use `SignedIntentProduct` move recovery on pre-effect dispositions.
//!
//! Branches (`PaymasterSubmissionError` accessors, inner-error borrows, and consuming single-use extractors):
//! - `BRANCH-PAYMASTER-ERROR-ACCESSORS-AND-INNER-BORROWS`: Condition: `operation`, `disposition`, `recovery_action`, `category`, `inner_family`, `kind`, `declaration_error`, `clock_error`, `idempotency_store_error`, `signature_error`, `chain_forms_error`, or `chain_error` is called on `&PaymasterSubmissionError`.
//!   Decision: returns the stored metadata or borrows the matching inner error variant (`Some(&inner)` on the matching arm and `None` on every other arm).
//!   Dependency: `PaymasterSubmissionErrorKind::category`, `PaymasterSubmissionErrorKind::inner_family`, `ValueRefusalRecoveryAction::into_recovery_action`, `PreEffectRecoveryAction::into_recovery_action`, `SettledPostEffectRecoveryAction::into_recovery_action`, and `AmbiguousInFlightRecoveryAction::into_recovery_action`.
//!   Outcome: returns the exact field value or `Option<&InnerError>`.
//! - `BRANCH-PAYMASTER-ERROR-SINGLE-USE-INSPECTION-AND-EXTRACTION`: Condition: `has_unconsumed_signed_intent`, `unconsumed_signed_intent_form`, `unconsumed_single_use_form`, `into_unconsumed_signed_intent`, or `into_recovery_split` is called on `PaymasterSubmissionError`.
//!   Decision: non-consuming inspectors read only `SignedIntentProduct::form_descriptor` and project it via `signed_intent_single_use_form_descriptor` from [`submission_port::declaration`] onto `SingleUseFormDescriptor` in [`boundary_wrappers::single_use_wrapper`]; consuming extractors move any held `SignedIntentProduct` out without cloning, leaving `error_without_input` with `unconsumed_signed_intent: None` on `into_recovery_split`.
//!   Dependency: `SignedIntentProduct::form_descriptor` and `signed_intent_single_use_form_descriptor`.
//!   Outcome: returns `bool`, `Option<SignedIntentFormDescriptor>`, `Option<SingleUseFormDescriptor>`, `Option<SignedIntentProduct>`, or `PaymasterErrorRecoverySplit`.
//!
//! Branches (`PaymasterSubmissionError`, `PaymasterSubmissionErrorKind`, `PaymasterErrorBuildReason`, `PaymasterErrorBuildError`, params, and split trait implementations):
//! - `BRANCH-PAYMASTER-ERROR-DEBUG-DISPLAY-AND-SOURCE`: Condition: `Debug::fmt`, `Display::fmt`, or `std::error::Error::source` is evaluated on `PaymasterSubmissionError`, `PaymasterSubmissionErrorKind`, `PaymasterErrorBuildReason`, `PaymasterErrorBuildError`, or any parameter or split struct.
//!   Decision: `Debug::fmt` and `Display::fmt` emit strictly secret-free structured diagnostics rendering `unconsumed_signed_intent` solely as `Option<SignedIntentFormDescriptor>` without reading raw secret or intent payload bytes.
//!   `PaymasterSubmissionError::source` returns `Some(err)` for `Declaration`, `Clock`, `IdempotencyStore`, `Signature`, `ChainForms`, and `Chain` and `None` for `SponsorshipPolicy`, `TlsChannelRejected`, and `WireTransport`; `PaymasterErrorBuildError::source` returns `Some(&self.reason)`; and `PaymasterErrorBuildReason::source` returns `None`.
//!   Dependency: `SubmissionOperationKind::name`, `SubmissionDisposition::name`, `SubmissionRecoveryAction::name`, `SignedIntentProduct::form_descriptor`, `SignedIntentFormDescriptor::name`, and each preserved inner error's `Display`.
//!   Outcome: writes secret-free diagnostics or returns the exact `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-PAYMASTER-ERROR-EQUALITY-SEMANTICS`: Condition: `PartialEq::eq` is evaluated on `PaymasterSubmissionError`, `PaymasterSubmissionErrorKind`, `PaymasterErrorOutcome`, `PaymasterErrorBuildError`, or any parameter or split struct.
//!   Decision: compares `operation`, `kind` (delegating `ChainForms` to `lhs == rhs` under `#[cfg(any(test, feature = "test-support"))]` and to `(disposition, context, refusal_detail, member_source.is_some())` otherwise), and `outcome` (comparing `unconsumed_signed_intent` via `Option<SignedIntentFormDescriptor>` in production and constant-time `SignedIntentProduct::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//!   Dependency: inner error `PartialEq` implementations and `SignedIntentProduct::form_descriptor` / `SignedIntentProduct::eq`.
//!   Outcome: returns `true` when outer error fields match and `false` otherwise.

mod error_accessors;
mod error_impl;
mod error_traits;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_identifiers;
#[cfg(test)]
mod test_lifts_and_traits;
#[cfg(test)]
mod test_traits;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
