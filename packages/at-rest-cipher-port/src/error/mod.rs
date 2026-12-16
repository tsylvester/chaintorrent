//! Concrete-independent `AtRestCipherDisposition` and `AtRestCipherRefusalDetail` failure classifications and thread-safe `AtRestCipherError` carrying opaque member failure sources and returning unconsumed secret and single-use custody wrappers.
//!
//! Cross-references [`crate::declaration`], upstream custody wrappers and idempotency context primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], and secret or single-use custody product forms in [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-port error folder owns the single concrete-independent failure surface shared across `at-rest-cipher-port` (`port`, `call`, and `port_substitute`), `adapter-at-rest-cipher-aes-gcm`, durable lease-fenced saga custody (`idempotency-store-port`), persistent holder keyrings (`custody-port`), and `Q17g` pairwise reader `envelope_secrets` synchronization (`pairing-stage-port`), with zero concrete or vendor error variants and zero numeric error codes.
//! Every failure pairs a closed `AtRestCipherDisposition` with a closed `AtRestCipherCause` — either a concrete's or adapter's own member error carried unchanged as a uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>` recoverable by shared reference via standard error-trait downcasting, or a closed `AtRestCipherRefusalDetail` where no live member error exists — while keeping any unconsumed secret or move-only single-use custody inputs inside `AtRestRecoverableInput` from [`crate::declaration`] so raw secret bytes never enter diagnostic logs, telemetry, or outcome records and scrub in place on drop if unextracted.
//!
//! Requirements:
//! - `CR-07`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero numeric error codes):
//! - Closed error-domain, failure-disposition, cause-kind, refusal-kind, and receipt-slot identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str` for structured instrumentation rendering without `Debug` formatting, and boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`) returning its named `*AdmissionReturn` alias (`Result<<Identifier>, AtRestCipherErrorValidationReason>`), while declaring zero wire codes because errors are never persisted in outcome records or wire frames:
//!   - `AtRestCipherErrorDomain` (`AtRestCipherErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `CauseKind`, `RefusalKind`, `ReceiptSlot`, spellings `"domain"`, `"disposition"`, `"cause_kind"`, `"refusal_kind"`, `"receipt_slot"`) typing unknown-spelling boundary refusals without carrying closed-set names as raw strings.
//!   - `AtRestCipherDisposition` (`AtRestCipherDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), exposing `const fn admits_recoverable_input(self) -> bool` returning `true` for `ValueRefusal` and `PreEffectFailure` and `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure` because pre-effect inputs cannot remain unconsumed once an effect has entered in-flight custody or settled.
//!   - `AtRestCipherCauseKind` (`AtRestCipherCauseKindAdmissionReturn`; `MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`) distinguishing live opaque member sources from family-level refusal details for structured span event emission.
//!   - `AtRestCipherRefusalKind` (`AtRestCipherRefusalKindAdmissionReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`).
//!   - `AtRestReceiptSlot` (`AtRestReceiptSlotAdmissionReturn`; `PlaintextSubject`, `AssociatedDataContext`, `PairwiseSessionKey`, `Ciphertext`, `ErasureReason`, `ErasureReceipt`, spellings `"plaintext_subject"`, `"associated_data_context"`, `"pairwise_session_key"`, `"ciphertext"`, `"erasure_reason"`, `"erasure_receipt"`), typing `ReceiptFormRefusal` over the closed input and output slots of [`crate::declaration`] instead of holding slot names as text.
//! - Named opaque-source aliases, family-level refusal details, and closed two-arm failure cause:
//!   - `OpaqueAtRestMemberSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`) and `BorrowedThreadSafeErrorSource<'a>` (`Option<&'a (dyn std::error::Error + Send + Sync + 'static)>`), keeping trait-object bounds named in `interface.rs` rather than written inline in signatures.
//!   - `AtRestCipherRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), exposing `const fn kind(&self) -> AtRestCipherRefusalKind` across `ReceiptFormRefusal { expected_slot: AtRestReceiptSlot }`, `UnselectedIdentifier { identifier: AtRestCipherIdentifier }` over `AtRestCipherIdentifier` from [`crate::declaration`], `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` over additive-versioned data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`], `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!   - `AtRestCipherCause` (uniquely owned `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`), enumerating `MemberSource { member_identifier: AtRestCipherIdentifier, source: OpaqueAtRestMemberSource }` and `RefusalDetail(AtRestCipherRefusalDetail)`, exposing `const fn kind(&self) -> AtRestCipherCauseKind`, secret-free `Debug` and `Display`, and outer `PartialEq` and `Eq` comparing `member_identifier` while omitting opaque `source` on `MemberSource` and comparing `AtRestCipherRefusalDetail` by value on `RefusalDetail`.
//! - Descriptor projections, validation reasons, move-preserving constructor refusal, split recovery record, and `AtRestCipherError`:
//!   - `AtRestRecoverableInputDescriptors { pub subject_form: Option<AtRestPlaintextFormDescriptor>, pub pairwise_session_key_form: Option<SecretFormDescriptor> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `from_recoverable_input(input: &AtRestRecoverableInput) -> Self` over `AtRestPlaintextFormDescriptor` from [`crate::declaration`] and `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] so diagnostics, telemetry, and non-test outer equality inspect closed form descriptors alone without reading raw secret bytes (`CR-07`).
//!   - `AtRestCipherErrorValidationReason` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero secret bytes): `UnknownIdentifierName { domain: AtRestCipherErrorDomain, unrecognized_name: String }`, `EmptyRecoverableInput`, `RecoverableInputForbiddenForDisposition { disposition: AtRestCipherDisposition }`, `ReplayedFailureCannotCarryRecoverableInput`, and `ReplayedFailureCarriesOutputProducts`.
//!   - `AtRestCipherErrorConstructorParams { pub disposition: AtRestCipherDisposition, pub operation: AtRestCipherOperation, pub cause: AtRestCipherCause, pub recoverable_input: Option<AtRestRecoverableInput> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`) and `AtRestCipherErrorTryNewReturn` (`Result<AtRestCipherError, AtRestCipherErrorConstructorError>`).
//!   - `AtRestCipherErrorConstructorError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, private `reason: AtRestCipherErrorValidationReason` and `unconsumed_input: Option<AtRestRecoverableInput>`), exposing `const fn reason(&self) -> &AtRestCipherErrorValidationReason`, `unconsumed_input_descriptors(&self) -> Option<AtRestRecoverableInputDescriptors>`, `into_unconsumed_input(self) -> Option<AtRestRecoverableInput>`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, non-test outer `PartialEq`/`Eq` over `reason` and descriptor projection, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` over `reason` and `unconsumed_input` so a rejected `try_new` call never silently drops a caller's move-only single-use wrapper.
//!   - `AtRestCipherErrorSplit { pub error: AtRestCipherError, pub unconsumed_input: Option<AtRestRecoverableInput> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, non-test outer `PartialEq`/`Eq` and `#[cfg(any(test, feature = "test-support"))]` constant-time wrapper `PartialEq`/`Eq`).
//!   - `AtRestCipherError` (uniquely owned move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, private `disposition: AtRestCipherDisposition`, `operation: AtRestCipherOperation`, `cause: AtRestCipherCause`, and `recoverable_input: Option<AtRestRecoverableInput>`), constructed solely through `AtRestCipherError::try_new(params: AtRestCipherErrorConstructorParams) -> AtRestCipherErrorTryNewReturn`:
//!     - Non-consuming inspectors: `const fn disposition(&self) -> AtRestCipherDisposition`, `const fn operation(&self) -> AtRestCipherOperation`, `const fn cause(&self) -> &AtRestCipherCause`, `const fn cause_kind(&self) -> AtRestCipherCauseKind`, `const fn source_member_identifier(&self) -> Option<AtRestCipherIdentifier>`, `const fn refusal_detail(&self) -> Option<&AtRestCipherRefusalDetail>`, `member_source(&self) -> BorrowedThreadSafeErrorSource<'_>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn has_recoverable_input(&self) -> bool`, `has_single_use_recoverable_subject(&self) -> bool`, and `recoverable_input_descriptors(&self) -> Option<AtRestRecoverableInputDescriptors>`.
//!     - Consuming by-value recovery extractors: `into_unconsumed_input(self) -> Option<AtRestRecoverableInput>` (recovering unconsumed custody wrappers across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`] alongside associated-data context bindings over [`protocol_products::key_commitment`]) and `split_unconsumed_input(self) -> AtRestCipherErrorSplit` (extracting `unconsumed_input` by move while preserving the stripped `AtRestCipherError` and its opaque `MemberSource` intact so outer stages making inner calls to `at-rest-cipher-port` recover single-use inputs without losing inner error downcasting).
//!     - Standard traits: form-descriptor-only `Debug` and `Display` rendering zero raw secret bytes (`CR-07`), `std::error::Error` returning `Some(&**source)` on `MemberSource` and `None` on `RefusalDetail`, zeroize-on-drop scrubbing via `Option<AtRestRecoverableInput>` when dropped unextracted, non-test outer `PartialEq`/`Eq` over `disposition`, `operation`, `cause`, and `recoverable_input_descriptors()` (avoiding non-constant-time secret byte comparisons in production), and `#[cfg(any(test, feature = "test-support"))]` outer-plus-constant-time-wrapper `PartialEq`/`Eq` comparing `self.recoverable_input == other.recoverable_input` so whole-error test assertions verify intact secret and single-use wrapper recovery.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Vendor-free `SampleAtRestMemberError { pub member_identifier: AtRestCipherIdentifier, pub operation: AtRestCipherOperation, pub offending_slot: AtRestReceiptSlot }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding closed identifiers with zero numeric error codes or secrets) with `SampleAtRestMemberErrorOverrides`, `build_sample_at_rest_member_error`, and `build_opaque_at_rest_member_source` so tests prove reference-downcast opaque member-source fidelity without coupling `at-rest-cipher-port` to any concrete or adapter package.
//!   - Builders for every owned struct: `AtRestRecoverableInputDescriptorsOverrides`, `build_at_rest_recoverable_input_descriptors`, `AtRestCipherErrorConstructorParamsOverrides`, `build_at_rest_cipher_error_constructor_params`, `build_at_rest_cipher_error`, `AtRestCipherErrorConstructorErrorOverrides`, `build_at_rest_cipher_error_constructor_error`, `AtRestCipherErrorSplitOverrides`, and `build_at_rest_cipher_error_split`.
//!
//! Branches (closed error-domain, disposition, cause-kind, refusal-kind, and receipt-slot identifier `name` and `try_from_name`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING`: Condition: `name(self)` is queried on any closed variant of `AtRestCipherErrorDomain` (`Domain`, `Disposition`, `CauseKind`, `RefusalKind`, `ReceiptSlot`), `AtRestCipherDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`), `AtRestCipherCauseKind` (`MemberSource`, `RefusalDetail`), `AtRestCipherRefusalKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`), or `AtRestReceiptSlot` (`PlaintextSubject`, `AssociatedDataContext`, `PairwiseSessionKey`, `Ciphertext`, `ErasureReason`, `ErasureReceipt`).
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one variant's canonical spelling in the target closed identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` locates the unique variant owning `name` (delegated by `TryFrom<&str>`).
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)` in the target identifier's `*AdmissionReturn`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant's spelling in the target closed identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed without defaulting.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(AtRestCipherErrorValidationReason::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`AtRestCipherDisposition::admits_recoverable_input`, `AtRestCipherRefusalDetail::kind`, `AtRestCipherCause::kind`, and `AtRestRecoverableInputDescriptors::from_recoverable_input`):
//! - `BRANCH-DISPOSITION-ADMITS-RECOVERABLE-INPUT`: Condition: `AtRestCipherDisposition::admits_recoverable_input(self)` is evaluated on `ValueRefusal` or `PreEffectFailure`.
//!   Decision: exhaustive `match` classifies no-effect and pre-custody failure dispositions as eligible to return unconsumed secret and single-use inputs by move.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-RECOVERABLE-INPUT`: Condition: `AtRestCipherDisposition::admits_recoverable_input(self)` is evaluated on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies post-effect and unsettled in-flight dispositions as ineligible to carry pre-effect recoverable inputs.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-CAUSE-AND-REFUSAL-KIND-PROJECTIONS`: Condition: `AtRestCipherRefusalDetail::kind(&self)` is called on any of the six closed refusal-detail variants, `AtRestCipherCause::kind(&self)` is called on `MemberSource` or `RefusalDetail`, or `AtRestRecoverableInputDescriptors::from_recoverable_input(input)` projects `&AtRestRecoverableInput`.
//!   Decision: exhaustive `match` maps each `AtRestCipherRefusalDetail` variant to its `AtRestCipherRefusalKind` and each `AtRestCipherCause` arm to `AtRestCipherCauseKind`, and borrows `input.subject` and `input.pairwise_session_key` to read their closed form descriptors alone without copying or exposing secret bytes (`CR-07`).
//!   Dependency: `AtRestCustodySubject::form_descriptor` in [`crate::declaration`] and `SecretWrapper::form_descriptor` in [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `AtRestCipherRefusalKind`, `AtRestCipherCauseKind`, or `AtRestRecoverableInputDescriptors`.
//!
//! Branches (`AtRestCipherError::try_new` and `AtRestCipherErrorConstructorError` `reason`, `unconsumed_input_descriptors`, and `into_unconsumed_input`):
//! - `BRANCH-ERROR-TRY-NEW-EMPTY-RECOVERABLE-INPUT`: Condition: `params.recoverable_input` is `Some(AtRestRecoverableInput { subject: None, pairwise_session_key: None })`.
//!   Decision: refuses degenerate all-`None` recovery envelopes ahead of cause and disposition checks so `Option<AtRestRecoverableInput>` carries `Some` exclusively when at least one unconsumed secret or single-use wrapper is present.
//!   Dependency: none.
//!   Outcome: returns `Err(AtRestCipherErrorConstructorError)` with `reason() == &AtRestCipherErrorValidationReason::EmptyRecoverableInput`, `unconsumed_input_descriptors() == None`, and `into_unconsumed_input() == None`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-OUTPUT-PRODUCTS`: Condition: `params.recoverable_input` is `None` or non-empty `Some(_)`, and `params.cause` is `AtRestCipherCause::RefusalDetail(AtRestCipherRefusalDetail::ReplayedFailure { ref outcome })` where `outcome.outcome_kind() == SettlementOutcomeKind::OutputProducts`.
//!   Decision: rejects committed output-product settlement envelopes inside `ReplayedFailure` so recorded success outputs never masquerade as replayed failure details, preserving any supplied `params.recoverable_input` unconsumed inside `AtRestCipherErrorConstructorError`.
//!   Dependency: `SettlementOutcomeEnvelope::outcome_kind` in [`boundary_wrappers::idempotency_primitives`] and `AtRestRecoverableInputDescriptors::from_recoverable_input`.
//!   Outcome: returns `Err(AtRestCipherErrorConstructorError)` with `reason() == &AtRestCipherErrorValidationReason::ReplayedFailureCarriesOutputProducts` and `into_unconsumed_input()` returning `params.recoverable_input` intact by move.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-WITH-RECOVERABLE-INPUT`: Condition: `params.cause` is `AtRestCipherCause::RefusalDetail(AtRestCipherRefusalDetail::ReplayedFailure { ref outcome })` with `outcome.outcome_kind() == SettlementOutcomeKind::ObservedServiceSettlement`, and `params.recoverable_input` is non-empty `Some(recoverable)`.
//!   Decision: refuses recoverable wrappers on `ReplayedFailure` because unconsumed single-use inputs are returned once on the initial live refusal and absent on later replays, moving `Some(recoverable)` into `AtRestCipherErrorConstructorError` so caller wrappers remain recoverable.
//!   Dependency: `SettlementOutcomeEnvelope::outcome_kind` in [`boundary_wrappers::idempotency_primitives`] and `AtRestRecoverableInputDescriptors::from_recoverable_input`.
//!   Outcome: returns `Err(AtRestCipherErrorConstructorError)` with `reason() == &AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput` and `into_unconsumed_input()` returning `Some(recoverable)` by move.
//! - `BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-RECOVERABLE-INPUT`: Condition: `!params.disposition.admits_recoverable_input()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`), `params.cause` is not an invalid `ReplayedFailure`, and `params.recoverable_input` is non-empty `Some(recoverable)`.
//!   Decision: refuses pre-effect recoverable wrappers on post-effect and unsettled in-flight dispositions while moving `Some(recoverable)` intact into `AtRestCipherErrorConstructorError`.
//!   Dependency: `AtRestCipherDisposition::admits_recoverable_input` and `AtRestRecoverableInputDescriptors::from_recoverable_input`.
//!   Outcome: returns `Err(AtRestCipherErrorConstructorError)` with `reason() == &AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition { disposition: params.disposition }` and `into_unconsumed_input()` returning `Some(recoverable)` by move.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: `params.recoverable_input` is `None` or (non-empty `Some(_)` under `ValueRefusal` or `PreEffectFailure` with a non-`ReplayedFailure` cause), and any `ReplayedFailure` outcome carries `SettlementOutcomeKind::ObservedServiceSettlement`.
//!   Decision: admits `disposition`, `operation`, `cause` (`MemberSource` carrying `OpaqueAtRestMemberSource` or `RefusalDetail`), and `recoverable_input` into private uniquely owned fields of `AtRestCipherError`.
//!   Dependency: `AtRestCipherDisposition::admits_recoverable_input` and `SettlementOutcomeEnvelope::outcome_kind` in [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(AtRestCipherError)`.
//!
//! Branches (`AtRestCipherError` non-consuming inspection, opaque member-source downcasting, and consuming secret/single-use recovery):
//! - `BRANCH-ERROR-INSPECT-MEMBER-SOURCE-AND-DOWNCAST-HIT`: Condition: `self.cause` is `AtRestCipherCause::MemberSource { member_identifier, ref source }` and `disposition()`, `operation()`, `cause()`, `cause_kind()`, `source_member_identifier()`, `refusal_detail()`, `member_source()`, `std::error::Error::source(&self)`, or `downcast_member_source::<E>()` is called for type `E` matching the concrete's or adapter's boxed member error type.
//!   Decision: projects `disposition`, `operation`, `cause`, `AtRestCipherCauseKind::MemberSource`, `Some(member_identifier)`, and `None` for `refusal_detail()`, borrows `Some(&**source)` on `member_source()` and `Error::source()`, and recovers `Some(&E)` by shared reference via `(dyn std::error::Error + 'static)::downcast_ref::<E>()` without cloning or unwrapping `source`.
//!   Dependency: `(dyn std::error::Error + 'static)::downcast_ref`.
//!   Outcome: returns the outer metadata, `Some(member_identifier)`, `None` for `refusal_detail()`, `Some(&**source)`, and `Some(&E)`.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-TYPE-MISMATCH`: Condition: `self.cause` is `AtRestCipherCause::MemberSource { ref source, .. }` and `downcast_member_source::<E>()` is called for an error type `E` distinct from the dynamic type held inside `source`.
//!   Decision: `(dyn std::error::Error + 'static)::downcast_ref::<E>()` compares `TypeId` against the boxed member error and fails closed without altering `source`.
//!   Dependency: `(dyn std::error::Error + 'static)::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-INSPECT-REFUSAL-DETAIL-WITHOUT-SOURCE`: Condition: `self.cause` is `AtRestCipherCause::RefusalDetail(ref detail)` and `cause_kind()`, `refusal_detail()`, `source_member_identifier()`, `member_source()`, `downcast_member_source::<E>()`, or `std::error::Error::source(&self)` is called.
//!   Decision: projects `AtRestCipherCauseKind::RefusalDetail` and borrows `Some(detail)` while reporting no live member identifier and no underlying opaque `Error` source.
//!   Dependency: none.
//!   Outcome: returns `AtRestCipherCauseKind::RefusalDetail`, `Some(detail)` from `refusal_detail()`, and `None` from `source_member_identifier()`, `member_source()`, `downcast_member_source::<E>()`, and `Error::source()`.
//! - `BRANCH-ERROR-RECOVERABLE-INPUT-PRESENT-INSPECT-AND-EXTRACT`: Condition: `self.recoverable_input` is `Some(recoverable)` (carrying an unconsumed `AtRestCustodySubject` across secret or single-use wrappers from [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], or [`protocol_products::intent_and_voucher_forms`], and/or an unconsumed `pairwise_session_key` `SecretWrapper`), and `has_recoverable_input()`, `has_single_use_recoverable_subject()`, `recoverable_input_descriptors()`, `into_unconsumed_input(self)`, or `split_unconsumed_input(self)` is called.
//!   Decision: non-consuming inspectors return `true`, evaluate `subject.form_descriptor().is_single_use()`, and project `Some(AtRestRecoverableInputDescriptors)` without reading raw secret bytes (`CR-07`); `into_unconsumed_input(self)` moves `Some(recoverable)` out and drops remaining fields; `split_unconsumed_input(self)` moves `Some(recoverable)` into `unconsumed_input` and returns `error` with `recoverable_input: None` and its `disposition`, `operation`, and `cause` (including any opaque `MemberSource`) intact.
//!   Dependency: `AtRestCustodySubject::form_descriptor` and `AtRestPlaintextFormDescriptor::is_single_use` in [`crate::declaration`], plus `AtRestRecoverableInputDescriptors::from_recoverable_input`.
//!   Outcome: returns `true`, the single-use `bool`, `Some(AtRestRecoverableInputDescriptors)`, `Some(AtRestRecoverableInput)`, or `AtRestCipherErrorSplit { error, unconsumed_input: Some(recoverable) }`.
//! - `BRANCH-ERROR-RECOVERABLE-INPUT-ABSENT-INSPECT-AND-EXTRACT`: Condition: `self.recoverable_input` is `None` (including `Erase` failures, `HolderManagedSlot` `Open` failures, `ReplayedFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, or an `AtRestCipherError` after `split_unconsumed_input`).
//!   Decision: non-consuming inspectors return `false` and `None`, `into_unconsumed_input(self)` returns `None`, and `split_unconsumed_input(self)` returns `AtRestCipherErrorSplit { error: self, unconsumed_input: None }`.
//!   Dependency: none.
//!   Outcome: returns `false`, `None`, or `AtRestCipherErrorSplit { error, unconsumed_input: None }`.
//!
//! Branches (`Debug`, `Display`, `std::error::Error::source`, `Drop` zeroization, outer `PartialEq`/`Eq`, and `#[cfg(any(test, feature = "test-support"))]` constant-time wrapper equality):
//! - `BRANCH-ERROR-DEBUG-DISPLAY-SECRET-FREE-AND-DROP-ZEROIZE`: Condition: `AtRestCipherError`, `AtRestCipherCause`, `AtRestCipherRefusalDetail`, `AtRestCipherErrorConstructorParams`, `AtRestCipherErrorConstructorError`, `AtRestCipherErrorSplit`, `AtRestCipherErrorValidationReason`, or (`test-support`) `SampleAtRestMemberError` is formatted via `std::fmt::Debug` or `std::fmt::Display` (or queried via `Error::source` on `AtRestCipherErrorConstructorError`, `AtRestCipherErrorValidationReason`, or `SampleAtRestMemberError`), or an `AtRestCipherError` / `AtRestCipherErrorConstructorError` holding unextracted secret or single-use wrappers is dropped without extraction.
//!   Decision: renders canonical identifier spellings (`name()`), non-secret refusal metadata, and closed form descriptors (`AtRestRecoverableInputDescriptors`) alone with zero raw secret or single-use payload bytes (`CR-07`), returns `Some(&self.reason)` on `AtRestCipherErrorConstructorError::source` and `None` on `AtRestCipherErrorValidationReason::source` and `SampleAtRestMemberError::source`, and delegates drop cleanup to `AtRestRecoverableInput` so inner `SecretWrapper` and `SingleUseWrapper` buffers zeroize in place on every unextracted exit path.
//!   Dependency: form-descriptor-only `Debug`/`Display` and zeroize-on-drop `Drop` in [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result`, returns `Option<&(dyn std::error::Error + 'static)>`, or scrubs secret buffers in place on drop.
//! - `BRANCH-ERROR-OUTER-EQ-MATCH`: Condition: `PartialEq::eq` (or `subtle::ConstantTimeEq::ct_eq` on `AtRestCipherErrorConstructorError` under `test-support`) compares two `AtRestCipherCause`, `AtRestCipherError`, `AtRestCipherErrorConstructorError`, or `AtRestCipherErrorSplit` values with equal `disposition`, `operation`, `reason`, and `cause` (`MemberSource` with equal `member_identifier` regardless of distinct boxed opaque `source` instances, or `RefusalDetail` with equal `AtRestCipherRefusalDetail`), and equal recoverable-input state (matching `AtRestRecoverableInputDescriptors` under `#[cfg(not(any(test, feature = "test-support")))]`, and matching constant-time `AtRestRecoverableInput` descriptor-and-content equality under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: compares every owned outer field while omitting `OpaqueAtRestMemberSource` trait-object comparisons, and under test configuration compares carried secret and single-use custody wrappers via `subtle::ConstantTimeEq`.
//!   Dependency: `AtRestRecoverableInputDescriptors::from_recoverable_input` (non-test builds) and `subtle::ConstantTimeEq` / `PartialEq` on `AtRestRecoverableInput` in [`crate::declaration`] (test configuration).
//!   Outcome: returns `true` (and `subtle::Choice::from(1_u8)` on `ct_eq`).
//! - `BRANCH-ERROR-OUTER-EQ-MISMATCH`: Condition: `PartialEq::eq` (or `subtle::ConstantTimeEq::ct_eq` on `AtRestCipherErrorConstructorError` under `test-support`) compares two `AtRestCipherCause`, `AtRestCipherError`, `AtRestCipherErrorConstructorError`, or `AtRestCipherErrorSplit` values differing in `disposition`, `operation`, `cause` arm (`MemberSource` vs `RefusalDetail`), `member_identifier`, `AtRestCipherRefusalDetail`, `reason`, or recoverable-input presence/descriptors (or differing in secret or single-use wrapper byte content under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: detects outer field inequality or test-configuration constant-time wrapper mismatch without reading opaque member sources.
//!   Dependency: `AtRestRecoverableInputDescriptors::from_recoverable_input` (non-test builds) and `subtle::ConstantTimeEq` / `PartialEq` on `AtRestRecoverableInput` in [`crate::declaration`] (test configuration).
//!   Outcome: returns `false` (and `subtle::Choice::from(0_u8)` on `ct_eq`).
//!
//! Branches (canonical closed-set ordering across `AtRestCipherErrorDomain`, `AtRestCipherDisposition`, `AtRestCipherCauseKind`, `AtRestCipherRefusalKind`, `AtRestReceiptSlot`, and `AtRestRecoverableInputDescriptors`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `AtRestCipherErrorDomain`, `AtRestCipherDisposition`, `AtRestCipherCauseKind`, `AtRestCipherRefusalKind`, or `AtRestReceiptSlot` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod error_traits;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_traits;
#[cfg(test)]
mod test_recovery_and_traits;
#[cfg(test)]
mod test_try_new;

#[cfg(any(test, feature = "test-support"))]
pub use self::interface::SampleAtRestMemberError;
pub use self::interface::{
    AtRestCipherCause, AtRestCipherCauseKind, AtRestCipherCauseKindAdmissionReturn,
    AtRestCipherDisposition, AtRestCipherDispositionAdmissionReturn, AtRestCipherError,
    AtRestCipherErrorConstructorError, AtRestCipherErrorConstructorParams, AtRestCipherErrorDomain,
    AtRestCipherErrorDomainAdmissionReturn, AtRestCipherErrorSplit, AtRestCipherErrorTryNewReturn,
    AtRestCipherErrorValidationReason, AtRestCipherRefusalDetail, AtRestCipherRefusalKind,
    AtRestCipherRefusalKindAdmissionReturn, AtRestReceiptSlot, AtRestReceiptSlotAdmissionReturn,
    AtRestRecoverableInputDescriptors, BorrowedThreadSafeErrorSource, OpaqueAtRestMemberSource,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AtRestCipherErrorConstructorErrorOverrides, AtRestCipherErrorConstructorParamsOverrides,
    AtRestCipherErrorSplitOverrides, AtRestRecoverableInputDescriptorsOverrides,
    SampleAtRestMemberErrorOverrides, build_at_rest_cipher_error,
    build_at_rest_cipher_error_constructor_error, build_at_rest_cipher_error_constructor_params,
    build_at_rest_cipher_error_split, build_at_rest_recoverable_input_descriptors,
    build_opaque_at_rest_member_source, build_sample_at_rest_member_error,
};

use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeKind;
use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodySubject, AtRestRecoverableInput,
};

use self::interface::InternalErrorIdentifierAdmissionReturn;

fn admit_error_identifier_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: AtRestCipherErrorDomain,
    candidate: &str,
) -> InternalErrorIdentifierAdmissionReturn<T> {
    for variant in all {
        if name_fn(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(AtRestCipherErrorValidationReason::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

macro_rules! impl_closed_error_identifier {
    (
        $ty:ident,
        $domain:expr,
        $ret:ty,
        $count:expr,
        [ $( $variant:ident => $name:literal ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for structured instrumentation rendering.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits boundary text matching one canonical variant spelling in [`Self::ALL`], failing closed otherwise.
            pub fn try_from_name(name: &str) -> $ret {
                admit_error_identifier_by_name(&Self::ALL, Self::name, $domain, name)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = AtRestCipherErrorValidationReason;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }
    };
}

impl_closed_error_identifier!(
    AtRestCipherErrorDomain,
    AtRestCipherErrorDomain::Domain,
    AtRestCipherErrorDomainAdmissionReturn,
    5,
    [
        Domain => "domain",
        Disposition => "disposition",
        CauseKind => "cause_kind",
        RefusalKind => "refusal_kind",
        ReceiptSlot => "receipt_slot",
    ]
);

impl_closed_error_identifier!(
    AtRestCipherDisposition,
    AtRestCipherErrorDomain::Disposition,
    AtRestCipherDispositionAdmissionReturn,
    4,
    [
        ValueRefusal => "value_refusal",
        PreEffectFailure => "pre_effect_failure",
        SettledPostEffectFailure => "settled_post_effect_failure",
        AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
    ]
);

impl_closed_error_identifier!(
    AtRestCipherCauseKind,
    AtRestCipherErrorDomain::CauseKind,
    AtRestCipherCauseKindAdmissionReturn,
    2,
    [
        MemberSource => "member_source",
        RefusalDetail => "refusal_detail",
    ]
);

impl_closed_error_identifier!(
    AtRestCipherRefusalKind,
    AtRestCipherErrorDomain::RefusalKind,
    AtRestCipherRefusalKindAdmissionReturn,
    6,
    [
        ReceiptFormRefusal => "receipt_form_refusal",
        UnselectedIdentifier => "unselected_identifier",
        ReplayedFailure => "replayed_failure",
        LiveLeaseConflict => "live_lease_conflict",
        KeyPayloadMismatch => "key_payload_mismatch",
        AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
    ]
);

impl_closed_error_identifier!(
    AtRestReceiptSlot,
    AtRestCipherErrorDomain::ReceiptSlot,
    AtRestReceiptSlotAdmissionReturn,
    6,
    [
        PlaintextSubject => "plaintext_subject",
        AssociatedDataContext => "associated_data_context",
        PairwiseSessionKey => "pairwise_session_key",
        Ciphertext => "ciphertext",
        ErasureReason => "erasure_reason",
        ErasureReceipt => "erasure_receipt",
    ]
);

impl AtRestCipherDisposition {
    /// Reports whether this disposition admits returning unconsumed pre-effect secret and single-use custody wrappers.
    #[must_use]
    pub const fn admits_recoverable_input(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl AtRestCipherRefusalDetail {
    /// Projects the closed [`AtRestCipherRefusalKind`] without borrowing carried payload values.
    #[must_use]
    pub const fn kind(&self) -> AtRestCipherRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => AtRestCipherRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => AtRestCipherRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => AtRestCipherRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => AtRestCipherRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => AtRestCipherRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                AtRestCipherRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl AtRestCipherCause {
    /// Projects the closed [`AtRestCipherCauseKind`] distinguishing opaque member sources from family refusal details.
    #[must_use]
    pub const fn kind(&self) -> AtRestCipherCauseKind {
        match self {
            Self::MemberSource { .. } => AtRestCipherCauseKind::MemberSource,
            Self::RefusalDetail(_) => AtRestCipherCauseKind::RefusalDetail,
        }
    }
}

impl AtRestRecoverableInputDescriptors {
    /// Projects closed form descriptors from `input` without reading, copying, or exposing secret bytes (`CR-07`).
    #[must_use]
    pub fn from_recoverable_input(input: &AtRestRecoverableInput) -> Self {
        Self {
            subject_form: input
                .subject
                .as_ref()
                .map(AtRestCustodySubject::form_descriptor),
            pairwise_session_key_form: input
                .pairwise_session_key
                .as_ref()
                .map(SecretWrapper::form_descriptor),
        }
    }
}

impl AtRestCipherErrorConstructorError {
    /// Borrows the secret-free [`AtRestCipherErrorValidationReason`] explaining why [`AtRestCipherError::try_new`] rejected construction.
    #[must_use]
    pub const fn reason(&self) -> &AtRestCipherErrorValidationReason {
        &self.reason
    }

    /// Projects closed form descriptors of any preserved unconsumed custody wrappers without reading secret bytes (`CR-07`).
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> Option<AtRestRecoverableInputDescriptors> {
        self.unconsumed_input
            .as_deref()
            .map(AtRestRecoverableInputDescriptors::from_recoverable_input)
    }

    /// Consumes this constructor refusal by value and extracts any preserved unconsumed custody wrappers by move.
    #[must_use]
    pub fn into_unconsumed_input(self) -> Option<AtRestRecoverableInput> {
        self.unconsumed_input.map(|boxed| *boxed)
    }
}

impl AtRestCipherError {
    /// Validates recoverable-input invariants and `ReplayedFailure` data-only settlement arms, returning [`AtRestCipherError`] or preserving unconsumed inputs inside [`AtRestCipherErrorConstructorError`].
    pub fn try_new(params: AtRestCipherErrorConstructorParams) -> AtRestCipherErrorTryNewReturn {
        let AtRestCipherErrorConstructorParams {
            disposition,
            operation,
            cause,
            recoverable_input,
        } = params;

        if let Some(AtRestRecoverableInput {
            subject: None,
            pairwise_session_key: None,
        }) = recoverable_input.as_ref()
        {
            return Err(AtRestCipherErrorConstructorError {
                reason: AtRestCipherErrorValidationReason::EmptyRecoverableInput,
                unconsumed_input: None,
            });
        }

        let boxed_recoverable = recoverable_input.map(Box::new);

        match &cause {
            AtRestCipherCause::RefusalDetail(AtRestCipherRefusalDetail::ReplayedFailure {
                outcome,
            }) => match outcome.outcome_kind() {
                SettlementOutcomeKind::OutputProducts => {
                    return Err(AtRestCipherErrorConstructorError {
                        reason:
                            AtRestCipherErrorValidationReason::ReplayedFailureCarriesOutputProducts,
                        unconsumed_input: boxed_recoverable,
                    });
                }
                SettlementOutcomeKind::ObservedServiceSettlement => {
                    if boxed_recoverable.is_some() {
                        return Err(AtRestCipherErrorConstructorError {
                            reason: AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput,
                            unconsumed_input: boxed_recoverable,
                        });
                    }
                }
            },
            AtRestCipherCause::MemberSource { .. }
            | AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReceiptFormRefusal { .. }
                | AtRestCipherRefusalDetail::UnselectedIdentifier { .. }
                | AtRestCipherRefusalDetail::LiveLeaseConflict
                | AtRestCipherRefusalDetail::KeyPayloadMismatch
                | AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
            ) => {}
        }

        if !disposition.admits_recoverable_input() && boxed_recoverable.is_some() {
            return Err(AtRestCipherErrorConstructorError {
                reason:
                    AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition {
                        disposition,
                    },
                unconsumed_input: boxed_recoverable,
            });
        }

        Ok(Self {
            disposition,
            operation,
            cause,
            recoverable_input: boxed_recoverable,
        })
    }

    /// Returns the concrete-independent [`AtRestCipherDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> AtRestCipherDisposition {
        self.disposition
    }

    /// Returns the cohesive [`AtRestCipherOperation`] (`Seal`, `Open`, or `Erase`).
    #[must_use]
    pub const fn operation(&self) -> AtRestCipherOperation {
        self.operation
    }

    /// Borrows the closed two-arm [`AtRestCipherCause`].
    #[must_use]
    pub const fn cause(&self) -> &AtRestCipherCause {
        &self.cause
    }

    /// Projects the closed [`AtRestCipherCauseKind`] (`MemberSource` or `RefusalDetail`).
    #[must_use]
    pub const fn cause_kind(&self) -> AtRestCipherCauseKind {
        self.cause.kind()
    }

    /// Returns `Some(member_identifier)` on [`AtRestCipherCause::MemberSource`] and `None` on [`AtRestCipherCause::RefusalDetail`].
    #[must_use]
    pub const fn source_member_identifier(&self) -> Option<AtRestCipherIdentifier> {
        match &self.cause {
            AtRestCipherCause::MemberSource {
                member_identifier, ..
            } => Some(*member_identifier),
            AtRestCipherCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows `Some(&AtRestCipherRefusalDetail)` on [`AtRestCipherCause::RefusalDetail`] and `None` on [`AtRestCipherCause::MemberSource`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&AtRestCipherRefusalDetail> {
        match &self.cause {
            AtRestCipherCause::MemberSource { .. } => None,
            AtRestCipherCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the thread-safe opaque member error source on [`AtRestCipherCause::MemberSource`], or `None` on [`AtRestCipherCause::RefusalDetail`].
    #[must_use]
    pub fn member_source(&self) -> BorrowedThreadSafeErrorSource<'_> {
        match &self.cause {
            AtRestCipherCause::MemberSource { source, .. } => Some(&**source),
            AtRestCipherCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts an opaque [`AtRestCipherCause::MemberSource`] by shared reference to concrete or adapter error type `E`, failing closed with `None` on type mismatch or `RefusalDetail`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            AtRestCipherCause::MemberSource { source, .. } => {
                let erased: &(dyn Error + 'static) = &**source;
                erased.downcast_ref::<E>()
            }
            AtRestCipherCause::RefusalDetail(_) => None,
        }
    }

    /// Reports whether an unconsumed [`AtRestRecoverableInput`] is carried inside this error.
    #[must_use]
    pub const fn has_recoverable_input(&self) -> bool {
        self.recoverable_input.is_some()
    }

    /// Reports whether this error carries an unconsumed move-only single-use [`AtRestCustodySubject`].
    #[must_use]
    pub fn has_single_use_recoverable_subject(&self) -> bool {
        match self.recoverable_input.as_deref() {
            Some(recoverable) => recoverable
                .subject
                .as_ref()
                .is_some_and(|subject| subject.form_descriptor().is_single_use()),
            None => false,
        }
    }

    /// Projects closed form descriptors of any carried [`AtRestRecoverableInput`] without reading secret bytes (`CR-07`).
    #[must_use]
    pub fn recoverable_input_descriptors(&self) -> Option<AtRestRecoverableInputDescriptors> {
        self.recoverable_input
            .as_deref()
            .map(AtRestRecoverableInputDescriptors::from_recoverable_input)
    }

    /// Consumes this error by value and extracts any unconsumed secret and/or single-use custody wrappers by move.
    #[must_use]
    pub fn into_unconsumed_input(self) -> Option<AtRestRecoverableInput> {
        self.recoverable_input.map(|boxed| *boxed)
    }

    /// Extracts any unconsumed [`AtRestRecoverableInput`] by move while preserving the stripped [`AtRestCipherError`] and its opaque [`AtRestCipherCause::MemberSource`] intact.
    #[must_use]
    pub fn split_unconsumed_input(self) -> AtRestCipherErrorSplit {
        let Self {
            disposition,
            operation,
            cause,
            recoverable_input,
        } = self;
        AtRestCipherErrorSplit {
            error: Self {
                disposition,
                operation,
                cause,
                recoverable_input: None,
            },
            unconsumed_input: recoverable_input.map(|boxed| *boxed),
        }
    }
}
