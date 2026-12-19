//! Concrete-independent `AtRestCipherDisposition` and `AtRestCipherRefusalDetail` failure classifications and thread-safe `AtRestCipherError` carrying opaque member failure sources and returning unconsumed secret and single-use custody wrappers.
//!
//! Cross-references [`crate::declaration`], upstream custody wrappers and idempotency context primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], and secret or single-use custody product forms in [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-port error folder owns the single concrete-independent failure surface shared across `at-rest-cipher-port` (`port`, `call`, and `port_substitute`), `adapter-at-rest-cipher-aes-gcm`, durable lease-fenced saga custody (`idempotency-store-port`), persistent holder keyrings (`custody-port`), and `Q17g` pairwise reader `envelope_secrets` synchronization (`pairing-stage-port`), with zero concrete or vendor error variants and zero numeric error codes.
//! Every failure pairs a closed `AtRestCipherDisposition` with a closed `AtRestCipherCause` — either a concrete's or adapter's own member error carried unchanged as a uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>` recoverable by shared reference via standard error-trait downcasting, or a closed `AtRestCipherRefusalDetail` where no live member error exists — while keeping any unconsumed secret or move-only single-use custody inputs inside `AtRestRecoverableInput` from [`crate::declaration`] so raw secret bytes never enter diagnostic logs, telemetry, or outcome records and scrub in place on drop if unextracted.
//!
//! Requirements:
//! - `CR-07@v2`
//!
//! Coupled: [`crate::declaration`], [`crate::port`], [`crate::acceptance`]
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero numeric error codes):
//! - Closed error-domain, failure-disposition, cause-kind, refusal-kind, and receipt-slot identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str` for structured instrumentation rendering without `Debug` formatting, and boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`) returning its named `*AdmissionReturn` alias (`Result<<Identifier>, AtRestCipherErrorValidationReason>`), while declaring zero wire codes because errors are never persisted in outcome records or wire frames:
//!   - `AtRestCipherErrorDomain` (`AtRestCipherErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `CauseKind`, `RefusalKind`, `ReceiptSlot`, spellings `"domain"`, `"disposition"`, `"cause_kind"`, `"refusal_kind"`, `"receipt_slot"`) typing unknown-spelling boundary refusals without carrying closed-set names as raw strings.
//!   - `AtRestCipherDisposition` (`AtRestCipherDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), exposing `const fn admits_recoverable_input(self) -> bool` returning `true` for `ValueRefusal` and `PreEffectFailure` and `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure` because pre-effect inputs cannot remain unconsumed once an effect has entered in-flight custody or settled.
//!   - Narrowed pre-effect and post-effect disposition subsets (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, exposing `ALL: [Self; 2]`, `const fn name(self) -> &'static str`, and total infallible widening `const fn into_disposition(self) -> AtRestCipherDisposition`): `AtRestPreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`, `"value_refusal"`, `"pre_effect_failure"`) and `AtRestPostEffectDisposition` (`SettledPostEffect`, `AmbiguousInFlight`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"` widening to `SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
//!   - `AtRestCipherCauseKind` (`AtRestCipherCauseKindAdmissionReturn`; `MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`) distinguishing live opaque member sources from family-level refusal details for structured span event emission.
//!   - `AtRestCipherRefusalKind` (`AtRestCipherRefusalKindAdmissionReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`).
//!   - `AtRestReceiptSlot` (`AtRestReceiptSlotAdmissionReturn`, `ALL: [Self; 7]`; `PlaintextSubject`, `AssociatedDataContext`, `PairwiseSessionKey`, `Ciphertext`, `ErasureReason`, `ErasureReceipt`, `ClockTimestamp`, spellings `"plaintext_subject"`, `"associated_data_context"`, `"pairwise_session_key"`, `"ciphertext"`, `"erasure_reason"`, `"erasure_receipt"`, `"clock_timestamp"`), typing `ReceiptFormRefusal` over the closed input, output, and `clock-port` timestamp slots of [`crate::declaration`] and `port` instead of holding slot names as text.
//! - Named opaque-source aliases, family-level and live narrowed refusal details, and closed two-arm failure cause:
//!   - `OpaqueAtRestMemberSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`) and `BorrowedThreadSafeErrorSource<'a>` (`Option<&'a (dyn std::error::Error + Send + Sync + 'static)>`), keeping trait-object bounds named in `interface.rs` rather than written inline in signatures.
//!   - `AtRestCipherRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), exposing `const fn kind(&self) -> AtRestCipherRefusalKind` across `ReceiptFormRefusal { expected_slot: AtRestReceiptSlot }`, `UnselectedIdentifier { identifier: AtRestCipherIdentifier }` over `AtRestCipherIdentifier` from [`crate::declaration`], `ReplayedFailure { outcome: ObservedSettlementOutcome }` over narrowed data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`], `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!   - Narrowed live non-replay refusal subset `AtRestLiveRefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; `ReceiptFormRefusal { expected_slot: AtRestReceiptSlot }`, `UnselectedIdentifier { identifier: AtRestCipherIdentifier }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`), exposing `const fn kind(self) -> AtRestCipherRefusalKind` and total infallible widening `const fn into_refusal_detail(self) -> AtRestCipherRefusalDetail`.
//!   - `AtRestCipherCause` (uniquely owned `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`), enumerating `MemberSource { member_identifier: AtRestCipherIdentifier, source: OpaqueAtRestMemberSource }` and `RefusalDetail(AtRestCipherRefusalDetail)`, exposing `const fn kind(&self) -> AtRestCipherCauseKind`, secret-free `Debug` and `Display`, and outer `PartialEq` and `Eq` comparing `member_identifier` while omitting opaque `source` on `MemberSource` and comparing `AtRestCipherRefusalDetail` by value on `RefusalDetail`.
//! - Descriptor projections, validation reasons, infallible typed failure sum, move-preserving boundary constructor refusal, split recovery record, and `AtRestCipherError`:
//!   - Closed 3-arm non-empty `AtRestRecoverableInputDescriptors` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `CustodySubject(AtRestPlaintextFormDescriptor)`, `PairwiseSessionKey(SecretFormDescriptor)`, `SubjectWithPairwise { subject_form: AtRestPlaintextFormDescriptor, pairwise_session_key_form: SecretFormDescriptor }`), exposing `const fn subject_form(self) -> Option<AtRestPlaintextFormDescriptor>`, `const fn pairwise_session_key_form(self) -> Option<SecretFormDescriptor>`, and `from_recoverable_input(input: &AtRestRecoverableInput) -> Self` over `AtRestPlaintextFormDescriptor` from [`crate::declaration`] and `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] without reading raw secret bytes (`CR-07@v2`).
//!   - `AtRestCipherErrorValidationReason` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero secret bytes): `UnknownIdentifierName { domain: AtRestCipherErrorDomain, unrecognized_name: String }`, `RecoverableInputForbiddenForDisposition { disposition: AtRestCipherDisposition }`, and `ReplayedFailureCannotCarryRecoverableInput`.
//!   - Closed 5-arm typed failure sum `AtRestCipherTypedFailure` (`PreEffectMember { disposition: AtRestPreEffectDisposition, member_identifier: AtRestCipherIdentifier, source: OpaqueAtRestMemberSource, recoverable_input: Option<AtRestRecoverableInput> }`, `PostEffectMember { disposition: AtRestPostEffectDisposition, member_identifier: AtRestCipherIdentifier, source: OpaqueAtRestMemberSource }`, `PreEffectRefusal { disposition: AtRestPreEffectDisposition, detail: AtRestLiveRefusalDetail, recoverable_input: Option<AtRestRecoverableInput> }`, `PostEffectRefusal { disposition: AtRestPostEffectDisposition, detail: AtRestLiveRefusalDetail }`, `ReplayedSettlement { disposition: AtRestCipherDisposition, outcome: ObservedSettlementOutcome }`)
//!     and `AtRestCipherErrorNewParams { pub operation: AtRestCipherOperation, pub failure: AtRestCipherTypedFailure }` (both move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, non-test outer `PartialEq`/`Eq`, and `#[cfg(any(test, feature = "test-support"))]` constant-time wrapper `PartialEq`/`Eq`).
//!   - `AtRestCipherErrorConstructorParams { pub disposition: AtRestCipherDisposition, pub operation: AtRestCipherOperation, pub cause: AtRestCipherCause, pub recoverable_input: Option<AtRestRecoverableInput> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`) and `AtRestCipherErrorTryNewReturn` (`Result<AtRestCipherError, AtRestCipherErrorConstructorError>`).
//!   - `AtRestCipherErrorConstructorError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, private `reason: AtRestCipherErrorValidationReason` and non-nullable `unconsumed_input: Box<AtRestRecoverableInput>`), exposing `const fn reason(&self) -> &AtRestCipherErrorValidationReason`, `unconsumed_input_descriptors(&self) -> AtRestRecoverableInputDescriptors`, `into_unconsumed_input(self) -> AtRestRecoverableInput`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, non-test outer `PartialEq`/`Eq` over `reason` and descriptor projection, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` over `reason` and `unconsumed_input` so a rejected `try_new` call always returns the caller's move-only custody wrapper intact.
//!   - `AtRestCipherErrorSplit { pub error: AtRestCipherError, pub unconsumed_input: Option<AtRestRecoverableInput> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, non-test outer `PartialEq`/`Eq` and `#[cfg(any(test, feature = "test-support"))]` constant-time wrapper `PartialEq`/`Eq`).
//!   - `AtRestCipherError` (uniquely owned move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, private `disposition: AtRestCipherDisposition`, `operation: AtRestCipherOperation`, `cause: AtRestCipherCause`, and `recoverable_input: Option<Box<AtRestRecoverableInput>>`), constructed in typed production code via infallible `AtRestCipherError::new(params: AtRestCipherErrorNewParams) -> AtRestCipherError` and at untrusted boundaries via fallible `AtRestCipherError::try_new(params: AtRestCipherErrorConstructorParams) -> AtRestCipherErrorTryNewReturn`:
//!     - Non-consuming inspectors: `const fn disposition(&self) -> AtRestCipherDisposition`, `const fn operation(&self) -> AtRestCipherOperation`, `const fn cause(&self) -> &AtRestCipherCause`, `const fn cause_kind(&self) -> AtRestCipherCauseKind`, `const fn source_member_identifier(&self) -> Option<AtRestCipherIdentifier>`, `const fn refusal_detail(&self) -> Option<&AtRestCipherRefusalDetail>`, `member_source(&self) -> BorrowedThreadSafeErrorSource<'_>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn has_recoverable_input(&self) -> bool`, `has_single_use_recoverable_subject(&self) -> bool`, and `recoverable_input_descriptors(&self) -> Option<AtRestRecoverableInputDescriptors>`.
//!     - Consuming by-value recovery extractors: `into_unconsumed_input(self) -> Option<AtRestRecoverableInput>` (recovering unconsumed custody wrappers across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`] alongside associated-data context bindings over [`protocol_products::key_commitment`]) and `split_unconsumed_input(self) -> AtRestCipherErrorSplit` (extracting `unconsumed_input` by move while preserving the stripped `AtRestCipherError` and its opaque `MemberSource` intact so outer stages making inner calls to `at-rest-cipher-port` recover single-use inputs without losing inner error downcasting).
//!     - Standard traits: form-descriptor-only `Debug` and `Display` rendering zero raw secret bytes (`CR-07@v2`), `std::error::Error` returning `Some(&**source)` on `MemberSource` and `None` on `RefusalDetail`, zeroize-on-drop scrubbing via `Option<Box<AtRestRecoverableInput>>` when dropped unextracted, non-test outer `PartialEq`/`Eq` over `disposition`, `operation`, `cause`, and `recoverable_input_descriptors()`, and `#[cfg(any(test, feature = "test-support"))]` outer-plus-constant-time-wrapper `PartialEq`/`Eq` comparing `self.recoverable_input == other.recoverable_input` so whole-error test assertions verify intact secret and single-use wrapper recovery.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Vendor-free `SampleAtRestMemberError { pub member_identifier: AtRestCipherIdentifier, pub operation: AtRestCipherOperation, pub offending_slot: AtRestReceiptSlot }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding closed identifiers with zero numeric error codes or secrets) with `SampleAtRestMemberErrorOverrides`, `build_sample_at_rest_member_error`, and `build_opaque_at_rest_member_source` so tests prove reference-downcast opaque member-source fidelity without coupling `at-rest-cipher-port` to any concrete or adapter package.
//!   - Builders for every owned struct and closed descriptor sum: `build_at_rest_recoverable_input_descriptors`, `AtRestCipherErrorNewParamsOverrides`, `build_at_rest_cipher_error_new_params`, `AtRestCipherErrorConstructorParamsOverrides`, `build_at_rest_cipher_error_constructor_params`, `build_at_rest_cipher_error`, `AtRestCipherErrorConstructorErrorOverrides`, `build_at_rest_cipher_error_constructor_error`, `AtRestCipherErrorSplitOverrides`, and `build_at_rest_cipher_error_split`.
//!
//! Branches (closed error-domain, disposition, narrowed disposition, cause-kind, refusal-kind, and receipt-slot identifier `name` and `try_from_name`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING@v2`: Condition: `name(self)` is queried on any closed variant of `AtRestCipherErrorDomain` (`Domain`, `Disposition`, `CauseKind`, `RefusalKind`, `ReceiptSlot`), `AtRestCipherDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`), `AtRestPreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`), `AtRestPostEffectDisposition` (`SettledPostEffect`, `AmbiguousInFlight`), `AtRestCipherCauseKind` (`MemberSource`, `RefusalDetail`), `AtRestCipherRefusalKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`), or `AtRestReceiptSlot` (`PlaintextSubject`, `AssociatedDataContext`, `PairwiseSessionKey`, `Ciphertext`, `ErasureReason`, `ErasureReceipt`, `ClockTimestamp`).
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling (matching widened `AtRestCipherDisposition::name` on narrowed disposition subsets and `"clock_timestamp"` on `AtRestReceiptSlot::ClockTimestamp`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME@v2`: Condition: boundary `name` matches one variant's canonical spelling in the target closed boundary identifier's `ALL` slice (`AtRestCipherErrorDomain`, `AtRestCipherDisposition`, `AtRestCipherCauseKind`, `AtRestCipherRefusalKind`, or 7-variant `AtRestReceiptSlot` including `"clock_timestamp"`).
//!   Decision: total spelling scan across `ALL` locates the unique variant owning `name` (delegated by `TryFrom<&str>`).
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)` in the target identifier's `*AdmissionReturn`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2`: Condition: boundary `name` matches no variant's spelling in the target closed boundary identifier's `ALL` slice (`AtRestCipherErrorDomain`, `AtRestCipherDisposition`, `AtRestCipherCauseKind`, `AtRestCipherRefusalKind`, or 7-variant `AtRestReceiptSlot`).
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed without defaulting.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(AtRestCipherErrorValidationReason::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`AtRestCipherDisposition::admits_recoverable_input`, narrowed disposition and live-refusal widening, `AtRestCipherRefusalDetail::kind`, `AtRestCipherCause::kind`, and `AtRestRecoverableInputDescriptors` projections):
//! - `BRANCH-DISPOSITION-ADMITS-RECOVERABLE-INPUT`: Condition: `AtRestCipherDisposition::admits_recoverable_input(self)` is evaluated on `ValueRefusal` or `PreEffectFailure`.
//!   Decision: exhaustive `match` classifies no-effect and pre-custody failure dispositions as eligible to return unconsumed secret and single-use inputs by move.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-RECOVERABLE-INPUT`: Condition: `AtRestCipherDisposition::admits_recoverable_input(self)` is evaluated on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies post-effect and unsettled in-flight dispositions as ineligible to carry pre-effect recoverable inputs.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-NARROWED-DISPOSITION-AND-REFUSAL-WIDENING`: Condition: `AtRestPreEffectDisposition::into_disposition(self)` (`ValueRefusal`, `PreEffectFailure`), `AtRestPostEffectDisposition::into_disposition(self)` (`SettledPostEffect`, `AmbiguousInFlight`), or `AtRestLiveRefusalDetail::kind(self)` / `AtRestLiveRefusalDetail::into_refusal_detail(self)` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`) is evaluated.
//!   Decision: total exhaustive `match` widens each narrowed pre-effect or post-effect disposition to its `AtRestCipherDisposition` variant (`SettledPostEffect` to `SettledPostEffectFailure`, `AmbiguousInFlight` to `AmbiguousInFlightFailure`) and projects or widens each live non-replay refusal detail to `AtRestCipherRefusalKind` or `AtRestCipherRefusalDetail` with zero runtime check.
//!   Dependency: none.
//!   Outcome: returns `AtRestCipherDisposition`, `AtRestCipherRefusalKind`, or `AtRestCipherRefusalDetail`.
//! - `BRANCH-CAUSE-AND-REFUSAL-KIND-PROJECTIONS@v2`: Condition: `AtRestCipherRefusalDetail::kind(&self)` is called on any of the six closed refusal-detail variants (including `ReplayedFailure { outcome: ObservedSettlementOutcome }`), `AtRestCipherCause::kind(&self)` is called on `MemberSource` or `RefusalDetail`, or `AtRestRecoverableInputDescriptors::from_recoverable_input(input)` / `subject_form(self)` / `pairwise_session_key_form(self)` is evaluated across the three closed arms (`CustodySubject`, `PairwiseSessionKey`, `SubjectWithPairwise`).
//!   Decision: exhaustive `match` maps each `AtRestCipherRefusalDetail` variant to its `AtRestCipherRefusalKind` and each `AtRestCipherCause` arm to `AtRestCipherCauseKind`, and projects closed form descriptors from 3-arm `&AtRestRecoverableInput` without copying or exposing secret bytes (`CR-07@v2`).
//!   Dependency: `AtRestCustodySubject::form_descriptor` in [`crate::declaration`] and `SecretWrapper::form_descriptor` in [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `AtRestCipherRefusalKind`, `AtRestCipherCauseKind`, `AtRestRecoverableInputDescriptors`, `Option<AtRestPlaintextFormDescriptor>`, or `Option<SecretFormDescriptor>`.
//!
//! Branches (`AtRestCipherError::new`, `AtRestCipherError::try_new`, and `AtRestCipherErrorConstructorError` `reason`, `unconsumed_input_descriptors`, and `into_unconsumed_input`):
//! - `BRANCH-ERROR-NEW-INFALLIBLE`: Condition: `AtRestCipherError::new(params)` is called with `AtRestCipherErrorNewParams { operation, failure }` carrying any of the five closed `AtRestCipherTypedFailure` arms (`PreEffectMember`, `PostEffectMember`, `PreEffectRefusal`, `PostEffectRefusal`, or `ReplayedSettlement`).
//!   Decision: single exhaustive consuming `match` on `failure` maps narrowed dispositions (`into_disposition()`), live refusal details (`into_refusal_detail()`), replayed `ObservedSettlementOutcome` (`AtRestCipherRefusalDetail::ReplayedFailure { outcome }`), opaque `MemberSource`, and `Option<AtRestRecoverableInput>` (on pre-effect arms) or `None` (on post-effect and `ReplayedSettlement` arms) directly into `AtRestCipherError` with zero run-time check, `try_new` delegation, `unwrap`, `expect`, or `panic!`.
//!   Dependency: `AtRestPreEffectDisposition::into_disposition`, `AtRestPostEffectDisposition::into_disposition`, and `AtRestLiveRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `AtRestCipherError`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-WITH-RECOVERABLE-INPUT@v2`: Condition: `params.cause` is `AtRestCipherCause::RefusalDetail(AtRestCipherRefusalDetail::ReplayedFailure { .. })` over narrowed `ObservedSettlementOutcome` and `params.recoverable_input` is `Some(recoverable)`.
//!   Decision: refuses recoverable wrappers on `ReplayedFailure` because unconsumed single-use inputs are returned once on the initial live refusal and absent on later replays, moving non-nullable `recoverable` intact into `AtRestCipherErrorConstructorError`.
//!   Dependency: `AtRestRecoverableInputDescriptors::from_recoverable_input`.
//!   Outcome: returns `Err(AtRestCipherErrorConstructorError)` with `reason() == &AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput`, `unconsumed_input_descriptors()` matching `recoverable`, and `into_unconsumed_input()` returning `recoverable` intact by move.
//! - `BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-RECOVERABLE-INPUT@v2`: Condition: `!params.disposition.admits_recoverable_input()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`), `params.cause` is not `ReplayedFailure`, and `params.recoverable_input` is `Some(recoverable)`.
//!   Decision: refuses pre-effect recoverable wrappers on post-effect and unsettled in-flight dispositions while moving non-nullable `recoverable` intact into `AtRestCipherErrorConstructorError`.
//!   Dependency: `AtRestCipherDisposition::admits_recoverable_input` and `AtRestRecoverableInputDescriptors::from_recoverable_input`.
//!   Outcome: returns `Err(AtRestCipherErrorConstructorError)` with `reason() == &AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition { disposition: params.disposition }`, `unconsumed_input_descriptors()` matching `recoverable`, and `into_unconsumed_input()` returning `recoverable` intact by move.
//! - `BRANCH-ERROR-TRY-NEW-VALID@v2`: Condition: `params.recoverable_input` is `None` (under any `AtRestCipherDisposition` and `AtRestCipherCause`, including `ReplayedFailure { outcome: ObservedSettlementOutcome }`) or `Some(_)` under `ValueRefusal` or `PreEffectFailure` with a non-`ReplayedFailure` cause.
//!   Decision: admits `disposition`, `operation`, `cause` (`MemberSource` carrying `OpaqueAtRestMemberSource` or `RefusalDetail`), and `recoverable_input` into private uniquely owned fields of `AtRestCipherError`.
//!   Dependency: `AtRestCipherDisposition::admits_recoverable_input`.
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
//! - `BRANCH-ERROR-RECOVERABLE-INPUT-PRESENT-INSPECT-AND-EXTRACT@v2`: Condition: `self.recoverable_input` is `Some(recoverable)` (3-arm `AtRestRecoverableInput` carrying an unconsumed `AtRestCustodySubject` across secret or single-use wrappers from [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], or [`protocol_products::intent_and_voucher_forms`], and/or an unconsumed `pairwise_session_key` `SecretWrapper`), and `has_recoverable_input()`, `has_single_use_recoverable_subject()`, `recoverable_input_descriptors()`, `into_unconsumed_input(self)`, or `split_unconsumed_input(self)` is called.
//!   Decision: non-consuming inspectors return `true`, delegate `has_single_use_recoverable_subject()` to `AtRestRecoverableInput::has_single_use_subject()`, and project 3-arm `Some(AtRestRecoverableInputDescriptors)` without reading raw secret bytes (`CR-07@v2`); `into_unconsumed_input(self)` moves `Some(recoverable)` out and drops remaining fields; `split_unconsumed_input(self)` moves `Some(recoverable)` into `unconsumed_input` and returns `error` with `recoverable_input: None` and its `disposition`, `operation`, and `cause` (including any opaque `MemberSource`) intact.
//!   Dependency: `AtRestRecoverableInput::has_single_use_subject` in [`crate::declaration`] and `AtRestRecoverableInputDescriptors::from_recoverable_input`.
//!   Outcome: returns `true`, the single-use `bool`, `Some(AtRestRecoverableInputDescriptors)`, `Some(AtRestRecoverableInput)`, or `AtRestCipherErrorSplit { error, unconsumed_input: Some(recoverable) }`.
//! - `BRANCH-ERROR-RECOVERABLE-INPUT-ABSENT-INSPECT-AND-EXTRACT`: Condition: `self.recoverable_input` is `None` (including `Erase` failures, `HolderManagedSlot` `Open` failures, `ReplayedFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, or an `AtRestCipherError` after `split_unconsumed_input`).
//!   Decision: non-consuming inspectors return `false` and `None`, `into_unconsumed_input(self)` returns `None`, and `split_unconsumed_input(self)` returns `AtRestCipherErrorSplit { error: self, unconsumed_input: None }`.
//!   Dependency: none.
//!   Outcome: returns `false`, `None`, or `AtRestCipherErrorSplit { error, unconsumed_input: None }`.
//!
//! Branches (`Debug`, `Display`, `std::error::Error::source`, `Drop` zeroization, outer `PartialEq`/`Eq`, and `#[cfg(any(test, feature = "test-support"))]` constant-time wrapper equality):
//! - `BRANCH-ERROR-DEBUG-DISPLAY-SECRET-FREE-AND-DROP-ZEROIZE@v2`: Condition: `AtRestCipherError`, `AtRestCipherCause`, `AtRestCipherRefusalDetail`, `AtRestLiveRefusalDetail`, `AtRestCipherTypedFailure`, `AtRestCipherErrorNewParams`, `AtRestCipherErrorConstructorParams`, `AtRestCipherErrorConstructorError`, `AtRestCipherErrorSplit`, `AtRestCipherErrorValidationReason`, or (`test-support`) `SampleAtRestMemberError` is formatted via `std::fmt::Debug` or `std::fmt::Display` (or queried via `Error::source` on `AtRestCipherErrorConstructorError`, `AtRestCipherErrorValidationReason`, or `SampleAtRestMemberError`), or an `AtRestCipherError`, `AtRestCipherTypedFailure`, `AtRestCipherErrorNewParams`, or `AtRestCipherErrorConstructorError` holding unextracted secret or single-use wrappers is dropped without extraction.
//!   Decision: renders canonical identifier spellings (`name()`), non-secret refusal metadata, and closed 3-arm form descriptors (`AtRestRecoverableInputDescriptors`) alone with zero raw secret or single-use payload bytes (`CR-07@v2`), returns `Some(&self.reason)` on `AtRestCipherErrorConstructorError::source` and `None` on `AtRestCipherErrorValidationReason::source` and `SampleAtRestMemberError::source`, and delegates drop cleanup to `AtRestRecoverableInput` so inner `SecretWrapper` and `SingleUseWrapper` buffers zeroize in place on every unextracted exit path.
//!   Dependency: form-descriptor-only `Debug`/`Display` and zeroize-on-drop `Drop` in [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result`, returns `Option<&(dyn std::error::Error + 'static)>`, or scrubs secret buffers in place on drop.
//! - `BRANCH-ERROR-OUTER-EQ-MATCH@v2`: Condition: `PartialEq::eq` (or `subtle::ConstantTimeEq::ct_eq` on `AtRestCipherErrorConstructorError` under `test-support`) compares two `AtRestCipherCause`, `AtRestCipherTypedFailure`, `AtRestCipherErrorNewParams`, `AtRestCipherError`, `AtRestCipherErrorConstructorError`, or `AtRestCipherErrorSplit` values with equal `disposition`, `operation`, `reason`, and cause/detail (`MemberSource` with equal `member_identifier` regardless of distinct boxed opaque `source` instances, or `RefusalDetail` / `AtRestLiveRefusalDetail` / `ReplayedSettlement` with equal narrowed `ObservedSettlementOutcome` or live detail), and equal recoverable-input state (matching 3-arm `AtRestRecoverableInputDescriptors` under `#[cfg(not(any(test, feature = "test-support")))]`, and matching constant-time 3-arm `AtRestRecoverableInput` descriptor-and-content equality under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: compares every owned outer field while omitting `OpaqueAtRestMemberSource` trait-object comparisons, and under test configuration compares carried secret and single-use custody wrappers via `subtle::ConstantTimeEq`.
//!   Dependency: `AtRestRecoverableInputDescriptors::from_recoverable_input` (non-test builds) and `subtle::ConstantTimeEq` / `PartialEq` on `AtRestRecoverableInput` in [`crate::declaration`] (test configuration).
//!   Outcome: returns `true` (and `subtle::Choice::from(1_u8)` on `ct_eq`).
//! - `BRANCH-ERROR-OUTER-EQ-MISMATCH@v2`: Condition: `PartialEq::eq` (or `subtle::ConstantTimeEq::ct_eq` on `AtRestCipherErrorConstructorError` under `test-support`) compares two `AtRestCipherCause`, `AtRestCipherTypedFailure`, `AtRestCipherErrorNewParams`, `AtRestCipherError`, `AtRestCipherErrorConstructorError`, or `AtRestCipherErrorSplit` values differing in `disposition`, `operation`, arm (`MemberSource` vs `RefusalDetail` or `AtRestCipherTypedFailure` variant), `member_identifier`, `AtRestCipherRefusalDetail` / `AtRestLiveRefusalDetail` / `ObservedSettlementOutcome`, `reason`, or recoverable-input presence/3-arm descriptors (or differing in secret or single-use wrapper byte content under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: detects outer field inequality or test-configuration constant-time wrapper mismatch without reading opaque member sources.
//!   Dependency: `AtRestRecoverableInputDescriptors::from_recoverable_input` (non-test builds) and `subtle::ConstantTimeEq` / `PartialEq` on `AtRestRecoverableInput` in [`crate::declaration`] (test configuration).
//!   Outcome: returns `false` (and `subtle::Choice::from(0_u8)` on `ct_eq`).
//!
//! Branches (canonical closed-set ordering across `AtRestCipherErrorDomain`, `AtRestCipherDisposition`, `AtRestPreEffectDisposition`, `AtRestPostEffectDisposition`, `AtRestCipherCauseKind`, `AtRestCipherRefusalKind`, `AtRestReceiptSlot`, `AtRestLiveRefusalDetail`, and `AtRestRecoverableInputDescriptors`):
//! - `BRANCH-CLOSED-SET-ORDER@v2`: Condition: closed-set members of `AtRestCipherErrorDomain`, `AtRestCipherDisposition`, `AtRestPreEffectDisposition`, `AtRestPostEffectDisposition`, `AtRestCipherCauseKind`, `AtRestCipherRefusalKind`, 7-variant `AtRestReceiptSlot` (including `ClockTimestamp`), `AtRestLiveRefusalDetail`, or 3-arm `AtRestRecoverableInputDescriptors` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every unit closed set strictly in ascending declaration order matching its `ALL` slice and orders parameterized `AtRestLiveRefusalDetail` and `AtRestRecoverableInputDescriptors` variants by variant order then field order.
//!   Dependency: none.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and parameterized variants order canonically by discriminant then payload fields.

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
