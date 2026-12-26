//! Uniquely owned thread-safe `Aes256GcmAtRestError` confining `aes-gcm` failures while preserving inner `EntropyError` and `ClockError` causes and unconsumed `AtRestRecoverableInput` wrappers.
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`entropy_port::declaration`], [`entropy_port::error`], [`clock_port::declaration`], [`clock_port::error`], [`at_rest_cipher_port::declaration`], and [`at_rest_cipher_port::error`].
//!
//! This adapter error folder owns the uniquely owned, thread-safe (`Send + Sync + 'static`, zero `Arc` or `Rc`), secret-free member error surface for `adapter-at-rest-cipher-aes-gcm`, confining private RustCrypto `aes-gcm` AEAD failures, holder-managed key-slot faults, and `tokio` blocking-task or deadline faults with zero vendor or runtime type leakage onto the public surface (`CR-07`, `IW-05`).
//! It preserves inner family errors (`EntropyError` from [`entropy_port::error`] and `ClockError` from [`clock_port::error`]) and upstream validation/custody errors unchanged via `std::error::Error::source` and typed borrow inspectors, carries unconsumed secret and move-only single-use custody wrappers inside `AtRestRecoverableInput` from [`at_rest_cipher_port::declaration`] on pre-effect `ValueRefusal` and `PreEffectFailure` dispositions so raw secret bytes never enter diagnostics or data-only outcome records (`CR-07`, [`boundary_wrappers::idempotency_primitives`]), scrubs unextracted wrappers in place on drop via [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], and converts infallibly into `AtRestCipherError` from [`at_rest_cipher_port::error`] while preserving both by-move wrapper recovery and reference-downcast member-error recovery.
//!
//! Requirements:
//! - `CR-07@v3`
//! - `IW-05@v3`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero numeric error codes, and zero production `Default` impls):
//! - Closed failure-kind identifier `Aes256GcmAtRestErrorKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `ALL: [Self; 19]` in strictly ascending declaration and `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` across:
//!   - Upstream-error kinds: `Entropy` (`"entropy"`), `Clock` (`"clock"`), `EntropyDeclaration` (`"entropy_declaration"`), `ClockDeclaration` (`"clock_declaration"`), `AdapterDeclaration` (`"adapter_declaration"`), `PortDeclaration` (`"port_declaration"`), `SecretCustody` (`"secret_custody"`), and `SingleUseCustody` (`"single_use_custody"`).
//!   - Confined local adapter failure kinds: `AeadEncryptionRejected` (`"aead_encryption_rejected"`), `AeadAuthenticationFailed` (`"aead_authentication_failed"`), `ManagedKeySlotCapacityExhausted` (`"managed_key_slot_capacity_exhausted"`), `ManagedKeySlotUnavailable` (`"managed_key_slot_unavailable"`), `KeySlotBindingMismatch` (`"key_slot_binding_mismatch"`), `CiphertextPayloadSizeMismatch` (`"ciphertext_payload_size_mismatch"`), `CallDeadlineExceeded` (`"call_deadline_exceeded"`), `BlockingCryptoTaskAborted` (`"blocking_crypto_task_aborted"`), `UnexpectedEntropyDrawLength` (`"unexpected_entropy_draw_length"`), `AllZeroEntropyOutput` (`"all_zero_entropy_output"`), and `NonMonotonicClockSample` (`"non_monotonic_clock_sample"`).
//!   - Rationale: omits `std::fmt::Display` and declares zero wire codes because adapter errors are never parsed from configuration or wire text and are never persisted inside data-only outcome records ([`boundary_wrappers::idempotency_primitives`]), while `name(self)` feeds structured `tracing` instrumentation fields without `Debug` formatting.
//! - Closed uniquely owned member error cause `Aes256GcmAtRestErrorCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `Debug`, `Display`, `PartialEq`, `Eq`), exposing `const fn kind(&self) -> Aes256GcmAtRestErrorKind`, `const fn inner_entropy_error(&self) -> Option<&EntropyError>`, and `const fn inner_clock_error(&self) -> Option<&ClockError>`:
//!   - Upstream error-preserving variants surfaced intact via `std::error::Error::source` on `Aes256GcmAtRestError`:
//!     - `Entropy(EntropyError)` from [`entropy_port::error`] and `Clock(ClockError)` from [`clock_port::error`], carrying inner family errors unchanged so callers inspect inner dispositions and downcast inner opaque member sources.
//!     - `EntropyDeclaration(EntropyDeclarationError)` from [`entropy_port::declaration`], `ClockDeclaration(ClockDeclarationError)` from [`clock_port::declaration`], `AdapterDeclaration(Aes256GcmAtRestDeclarationError)` from [`crate::declaration`], `PortDeclaration(AtRestCipherDeclarationError)` from [`at_rest_cipher_port::declaration`], `SecretCustody(SecretWrapperError)` from [`boundary_wrappers::secret_wrapper`], and `SingleUseCustody(SingleUseWrapperError)` from [`boundary_wrappers::single_use_wrapper`].
//!     - Rationale: when `AtRestCustodySubject::commit_after_seal` returns move-only `AtRestCustodySubjectCommitError`, the adapter splits `reason` into `PortDeclaration` and moves `into_unconsumed()` into `AtRestRecoverableInput` so `Aes256GcmAtRestErrorCause` stays secret-free and implements `PartialEq` and `Eq` uniformly across production and test builds.
//!   - Confined local adapter failure variants (`std::error::Error::source` returning `None`, confining private `aes-gcm` and `tokio` errors with zero vendor or runtime types exposed and zero raw secret bytes):
//!     - `AeadEncryptionRejected { context_form: AtRestContextFormDescriptor, plaintext_byte_length: usize }` and `AeadAuthenticationFailed { context_form: AtRestContextFormDescriptor, ciphertext_and_tag_byte_length: usize }` confining private `aes-gcm` encryption and tag/AAD verification failures (`CR-07`).
//!     - `ManagedKeySlotCapacityExhausted { active_slots: usize, max_managed_key_slots: usize }`, `ManagedKeySlotUnavailable { context_form: AtRestContextFormDescriptor }`, `KeySlotBindingMismatch { expected_context_form: AtRestContextFormDescriptor, actual_context_form: AtRestContextFormDescriptor }`, and `CiphertextPayloadSizeMismatch { expected_plaintext_bytes: usize, decrypted_plaintext_bytes: usize }` enforcing holder-managed key-slot bounds, deterministic erasure semantics, and cross-context / `Root`-versus-`Reader` binding confinement (`CR-07`, `IW-05`).
//!     - `CallDeadlineExceeded { call_deadline_millis: u64, elapsed_millis: u64 }` and `BlockingCryptoTaskAborted` confining operational call-deadline expiry and cancelled `tokio` blocking crypto tasks without leaking runtime error types.
//!     - `UnexpectedEntropyDrawLength { expected_bytes: usize, actual_bytes: usize }`, `AllZeroEntropyOutput { draw_bytes: usize }`, and `NonMonotonicClockSample { started_monotonic_millis: u64, observed_monotonic_millis: u64 }` failing closed on non-conforming inner entropy or monotonic clock outputs (`CR-07`).
//! - Typed failure payload, constructor parameters, split recovery record, and `Aes256GcmAtRestError` (all move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero production `Default`, form-descriptor-only `Debug`, non-test outer `PartialEq`/`Eq`, and `#[cfg(any(test, feature = "test-support"))]` constant-time wrapper `PartialEq`/`Eq`):
//!   - `Aes256GcmAtRestFailure` enumerating `PreEffect { disposition: AtRestPreEffectDisposition, cause: Aes256GcmAtRestErrorCause, recoverable_input: Option<AtRestRecoverableInput> }` and `SettledOrAmbiguous { disposition: AtRestPostEffectDisposition, cause: Aes256GcmAtRestErrorCause }`.
//!     - Rationale: partitioning narrowed `AtRestPreEffectDisposition` and `AtRestPostEffectDisposition` from [`at_rest_cipher_port::error`] makes attaching `AtRestRecoverableInput` to `SettledPostEffectFailure` or `AmbiguousInFlightFailure` unrepresentable at compile time and keeps `Aes256GcmAtRestError::new` and `into_family_error` total and infallible with zero `unwrap`, `expect`, or `panic!`.
//!   - `Aes256GcmAtRestErrorNewParams { pub operation: AtRestCipherOperation, pub failure: Aes256GcmAtRestFailure }` and `Aes256GcmAtRestErrorSplit { pub error: Aes256GcmAtRestError, pub unconsumed_input: Option<AtRestRecoverableInput> }`.
//!   - `Aes256GcmAtRestError` holding private `operation: AtRestCipherOperation`, private `cause: Aes256GcmAtRestErrorCause`, and private `PreEffect`/`SettledOrAmbiguous` disposition-and-recovery state carrying `Option<Box<AtRestRecoverableInput>>` solely on pre-effect dispositions, constructed exclusively via infallible `Aes256GcmAtRestError::new(params: Aes256GcmAtRestErrorNewParams) -> Aes256GcmAtRestError`:
//!     - Non-consuming inspectors: `const fn operation(&self) -> AtRestCipherOperation`, `const fn disposition(&self) -> AtRestCipherDisposition`, `const fn cause(&self) -> &Aes256GcmAtRestErrorCause`, `const fn cause_kind(&self) -> Aes256GcmAtRestErrorKind`, `const fn inner_entropy_error(&self) -> Option<&EntropyError>`, `const fn inner_clock_error(&self) -> Option<&ClockError>`, `const fn has_recoverable_input(&self) -> bool`, `fn has_single_use_recoverable_subject(&self) -> bool`, and `fn recoverable_input_descriptors(&self) -> Option<AtRestRecoverableInputDescriptors>`.
//!     - Consuming recovery and family-error conversion: `fn into_unconsumed_input(self) -> Option<AtRestRecoverableInput>`, `fn split_unconsumed_input(self) -> Aes256GcmAtRestErrorSplit`, and `fn into_family_error(self) -> AtRestCipherError`.
//!       Rationale: because `AtRestRecoverableInput` is move-only and `AtRestCipherError` in [`at_rest_cipher_port::error`] carries recoverable inputs at the family-error boundary alongside an `OpaqueAtRestMemberSource`, `into_family_error` moves any held `AtRestRecoverableInput` onto `AtRestCipherError` before boxing the stripped `Aes256GcmAtRestError` under `AtRestCipherIdentifier::Aes256Gcm`, so callers simultaneously recover unconsumed secret or single-use wrappers by move from `AtRestCipherError` and downcast `AtRestCipherError::downcast_member_source::<Aes256GcmAtRestError>()` to inspect the adapter error and its intact `EntropyError` or `ClockError` chain.
//!     - Standard traits: form-descriptor-only `Debug` and `Display` rendering `operation.name()`, `disposition().name()`, `cause_kind().name()`, secret-free cause facts, and `AtRestRecoverableInputDescriptors` with zero raw secret bytes (`CR-07`), `std::error::Error::source` returning `Some(...)` on the `8` upstream-error variants and `None` on the `11` local variants, zeroize-on-drop scrubbing via `Option<Box<AtRestRecoverableInput>>` when dropped unextracted (`CR-07`), non-test outer `PartialEq`/`Eq` over `operation`, `disposition()`, `cause`, and `recoverable_input_descriptors()`, and `#[cfg(any(test, feature = "test-support"))]` constant-time wrapper `PartialEq`/`Eq` comparing recoverable wrappers via `AtRestRecoverableInput`'s `PartialEq` / `ConstantTimeEq`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `Option`-override builders (`Default`-derived overrides structs + `build_*` functions) for every owned struct: `Aes256GcmAtRestErrorNewParamsOverrides`, `build_aes_256_gcm_at_rest_error_new_params`, `build_aes_256_gcm_at_rest_error`, `Aes256GcmAtRestErrorSplitOverrides`, and `build_aes_256_gcm_at_rest_error_split`.
//!
//! Branches (`Aes256GcmAtRestErrorKind` canonical ordering and `name`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `Aes256GcmAtRestErrorKind::ALL` (`19` variants) are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every variant strictly in ascending declaration order matching `Aes256GcmAtRestErrorKind::ALL`.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//! - `BRANCH-ERROR-KIND-SPELLING`: Condition: `Aes256GcmAtRestErrorKind::name(self)` is called on any of the `19` closed variants.
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling (`"entropy"` through `"non_monotonic_clock_sample"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//!
//! Branches (`Aes256GcmAtRestErrorCause::kind`, `inner_entropy_error`, and `inner_clock_error`):
//! - `BRANCH-CAUSE-KIND-PROJECTION`: Condition: `Aes256GcmAtRestErrorCause::kind(&self)` is called on any of the `19` closed variants.
//!   Decision: exhaustive `match` maps each `Aes256GcmAtRestErrorCause` variant to its matching `Aes256GcmAtRestErrorKind` identifier.
//!   Dependency: none.
//!   Outcome: returns the matching `Aes256GcmAtRestErrorKind`.
//! - `BRANCH-CAUSE-INNER-ENTROPY-SOME`: Condition: `self` matches `Aes256GcmAtRestErrorCause::Entropy(ref error)`.
//!   Decision: borrows the preserved inner `EntropyError` unchanged without downcasting or cloning and reports no inner `ClockError`.
//!   Dependency: none.
//!   Outcome: `inner_entropy_error` returns `Some(&EntropyError)` and `inner_clock_error` returns `None`.
//! - `BRANCH-CAUSE-INNER-CLOCK-SOME`: Condition: `self` matches `Aes256GcmAtRestErrorCause::Clock(ref error)`.
//!   Decision: borrows the preserved inner `ClockError` unchanged without downcasting or cloning and reports no inner `EntropyError`.
//!   Dependency: none.
//!   Outcome: `inner_clock_error` returns `Some(&ClockError)` and `inner_entropy_error` returns `None`.
//! - `BRANCH-CAUSE-INNER-FAMILY-NONE`: Condition: `self` matches any of the other `17` variants (`EntropyDeclaration`, `ClockDeclaration`, `AdapterDeclaration`, `PortDeclaration`, `SecretCustody`, `SingleUseCustody`, or any confined local variant).
//!   Decision: identifies that the cause holds neither an inner `EntropyError` nor an inner `ClockError`.
//!   Dependency: none.
//!   Outcome: both `inner_entropy_error` and `inner_clock_error` return `None`.
//!
//! Branches (`Aes256GcmAtRestError::new`):
//! - `BRANCH-ERROR-NEW-PRE-EFFECT`: Condition: `params.failure` matches `Aes256GcmAtRestFailure::PreEffect { disposition, cause, recoverable_input }` carrying `AtRestPreEffectDisposition` (`ValueRefusal` or `PreEffectFailure`), `Aes256GcmAtRestErrorCause`, and `Option<AtRestRecoverableInput>`.
//!   Decision: moves `params.operation`, `disposition`, `cause`, and `recoverable_input.map(Box::new)` directly into private uniquely owned fields of `Aes256GcmAtRestError` with zero runtime check, `unwrap`, `expect`, or `panic!`.
//!   Dependency: `Box::new`.
//!   Outcome: returns `Aes256GcmAtRestError` in pre-effect state preserving any unconsumed `AtRestRecoverableInput` wrapper.
//! - `BRANCH-ERROR-NEW-POST-EFFECT`: Condition: `params.failure` matches `Aes256GcmAtRestFailure::SettledOrAmbiguous { disposition, cause }` carrying `AtRestPostEffectDisposition` (`SettledPostEffect` or `AmbiguousInFlight`) and `Aes256GcmAtRestErrorCause`.
//!   Decision: moves `params.operation`, `disposition`, and `cause` directly into private uniquely owned fields of `Aes256GcmAtRestError` with zero recoverable input and zero runtime check, `unwrap`, `expect`, or `panic!`.
//!   Dependency: none.
//!   Outcome: returns `Aes256GcmAtRestError` in post-effect state carrying no recoverable input.
//!
//! Branches (`Aes256GcmAtRestError` non-consuming inspectors):
//! - `BRANCH-ERROR-INSPECT-METADATA-AND-INNER-CAUSES`: Condition: `operation()`, `disposition()`, `cause()`, `cause_kind()`, `inner_entropy_error()`, or `inner_clock_error()` is called on any `Aes256GcmAtRestError`.
//!   Decision: projects `self.operation`, widens private pre-effect or post-effect disposition to `AtRestCipherDisposition` via `into_disposition()`, borrows `&self.cause`, and delegates `cause_kind()`, `inner_entropy_error()`, and `inner_clock_error()` to `Aes256GcmAtRestErrorCause`.
//!   Dependency: `AtRestPreEffectDisposition::into_disposition` and `AtRestPostEffectDisposition::into_disposition` in [`at_rest_cipher_port::error`], and `Aes256GcmAtRestErrorCause` inspectors.
//!   Outcome: returns `AtRestCipherOperation`, `AtRestCipherDisposition`, `&Aes256GcmAtRestErrorCause`, `Aes256GcmAtRestErrorKind`, `Option<&EntropyError>`, or `Option<&ClockError>`.
//! - `BRANCH-ERROR-INSPECT-RECOVERABLE-PRESENT`: Condition: `self` is in pre-effect state holding `Some(recoverable)` (`AtRestRecoverableInput` from [`at_rest_cipher_port::declaration`]), and `has_recoverable_input()`, `has_single_use_recoverable_subject()`, or `recoverable_input_descriptors()` is called.
//!   Decision: reports recoverable-input presence, delegates single-use detection to `AtRestRecoverableInput::has_single_use_subject()`, and projects closed 3-arm `AtRestRecoverableInputDescriptors` without reading raw secret bytes (`CR-07`).
//!   Dependency: `AtRestRecoverableInput::has_single_use_subject` in [`at_rest_cipher_port::declaration`] and `AtRestRecoverableInputDescriptors::from_recoverable_input` in [`at_rest_cipher_port::error`].
//!   Outcome: returns `true`, the single-use `bool`, or `Some(AtRestRecoverableInputDescriptors)`.
//! - `BRANCH-ERROR-INSPECT-RECOVERABLE-ABSENT`: Condition: `self` is in pre-effect state holding `None` or in post-effect state, and `has_recoverable_input()`, `has_single_use_recoverable_subject()`, or `recoverable_input_descriptors()` is called.
//!   Decision: reports no unconsumed recoverable input is held.
//!   Dependency: none.
//!   Outcome: returns `false`, `false`, or `None`.
//!
//! Branches (`Aes256GcmAtRestError::into_unconsumed_input`, `split_unconsumed_input`, and `into_family_error`):
//! - `BRANCH-ERROR-RECOVER-PRESENT`: Condition: `self` is in pre-effect state holding `Some(recoverable)` and `into_unconsumed_input(self)` or `split_unconsumed_input(self)` is called.
//!   Decision: `into_unconsumed_input(self)` unboxes and moves `Some(*recoverable)` out while dropping remaining fields; `split_unconsumed_input(self)` unboxes and moves `Some(*recoverable)` into `unconsumed_input` and returns `error` with `recoverable_input: None` and `operation`, `disposition`, and `cause` (including any inner `EntropyError` or `ClockError`) intact.
//!   Dependency: none.
//!   Outcome: returns `Some(AtRestRecoverableInput)` or `Aes256GcmAtRestErrorSplit { error, unconsumed_input: Some(recoverable) }`.
//! - `BRANCH-ERROR-RECOVER-ABSENT`: Condition: `self` is in pre-effect state holding `None` or in post-effect state and `into_unconsumed_input(self)` or `split_unconsumed_input(self)` is called.
//!   Decision: returns absent recoverable input without altering `operation`, `disposition`, or `cause`.
//!   Dependency: none.
//!   Outcome: returns `None` or `Aes256GcmAtRestErrorSplit { error: self, unconsumed_input: None }`.
//! - `BRANCH-ERROR-INTO-FAMILY-PRE-EFFECT`: Condition: `self` is in pre-effect state (`AtRestPreEffectDisposition::ValueRefusal` or `PreEffectFailure`, with `Some(recoverable)` or `None`) and `into_family_error(self)` is called.
//!   Decision: extracts `unconsumed = recoverable_input.map(|boxed| *boxed)`, boxes the stripped `Aes256GcmAtRestError` (`recoverable_input: None`, preserving `operation`, `disposition`, and `cause` including any inner `EntropyError` or `ClockError`) as `OpaqueAtRestMemberSource`, and builds `AtRestCipherError` via `AtRestCipherError::new` with `AtRestCipherTypedFailure::PreEffectMember` under `AtRestCipherIdentifier::Aes256Gcm`.
//!   Dependency: `Box::new` and `AtRestCipherError::new` in [`at_rest_cipher_port::error`].
//!   Outcome: returns `AtRestCipherError` preserving both by-move `AtRestRecoverableInput` recovery and reference-downcast recovery of `&Aes256GcmAtRestError` (and its nested `EntropyError` / `ClockError` source chain).
//! - `BRANCH-ERROR-INTO-FAMILY-POST-EFFECT`: Condition: `self` is in post-effect state (`AtRestPostEffectDisposition::SettledPostEffect` or `AmbiguousInFlight`) and `into_family_error(self)` is called.
//!   Decision: boxes `self` unchanged as `OpaqueAtRestMemberSource` and builds `AtRestCipherError` via `AtRestCipherError::new` with `AtRestCipherTypedFailure::PostEffectMember` under `AtRestCipherIdentifier::Aes256Gcm`.
//!   Dependency: `Box::new` and `AtRestCipherError::new` in [`at_rest_cipher_port::error`].
//!   Outcome: returns `AtRestCipherError` carrying no recoverable input and preserving reference-downcast recovery of `&Aes256GcmAtRestError`.
//!
//! Branches (`std::error::Error::source`, `Debug`, `Display`, `Drop` zeroization, and outer/test-configuration `PartialEq`/`Eq`):
//! - `BRANCH-ERROR-STD-SOURCE-UPSTREAM`: Condition: `std::error::Error::source(&self)` is called on `Aes256GcmAtRestError` whose `cause` is one of the `8` upstream-error-preserving variants (`Entropy`, `Clock`, `EntropyDeclaration`, `ClockDeclaration`, `AdapterDeclaration`, `PortDeclaration`, `SecretCustody`, or `SingleUseCustody`).
//!   Decision: exhaustive `match` borrows the preserved inner error unchanged as `&(dyn std::error::Error + 'static)` via implicit unsized coercion without `as` casts, keeping nested `EntropyError` and `ClockError` member-source chains intact.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-ERROR-STD-SOURCE-LOCAL-NONE`: Condition: `std::error::Error::source(&self)` is called on `Aes256GcmAtRestError` whose `cause` is one of the `11` confined local adapter variants.
//!   Decision: exhaustive `match` reports no lower `std::error::Error` source so confined `aes-gcm` and `tokio` errors never leak across the error chain.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-DEBUG-DISPLAY-SECRET-FREE-AND-DROP-ZEROIZE`: Condition: `Aes256GcmAtRestError`, `Aes256GcmAtRestErrorCause`, `Aes256GcmAtRestFailure`, `Aes256GcmAtRestErrorNewParams`, or `Aes256GcmAtRestErrorSplit` is formatted via `std::fmt::Debug` (or `Aes256GcmAtRestError` or `Aes256GcmAtRestErrorCause` via `std::fmt::Display`), or an instance holding unextracted `AtRestRecoverableInput` is dropped without extraction.
//!   Decision: `Debug` and `Display` render canonical closed identifier `name()` spellings (`AtRestCipherOperation::name`, `AtRestCipherDisposition::name`, `Aes256GcmAtRestErrorKind::name`, `AtRestContextFormDescriptor::name`), non-secret numeric bounds, secret-free inner error diagnostics, and `AtRestRecoverableInputDescriptors` alone with zero raw secret bytes (`CR-07`), and `Drop` delegates cleanup to `AtRestRecoverableInput` so inner `SecretWrapper` and `SingleUseWrapper` buffers zeroize in place on every unextracted exit path (`CR-07`).
//!   Dependency: `AtRestCipherOperation::name` and `AtRestContextFormDescriptor::name` in [`at_rest_cipher_port::declaration`], `AtRestCipherDisposition::name` and `AtRestRecoverableInputDescriptors::from_recoverable_input` in [`at_rest_cipher_port::error`], and zeroize-on-drop `Drop` in [`at_rest_cipher_port::declaration`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free diagnostic output returning `std::fmt::Result`, or scrubs unextracted secret and single-use buffers in place on drop.
//! - `BRANCH-ERROR-EQ-MATCH`: Condition: `PartialEq::eq` compares two `Aes256GcmAtRestErrorCause`, `Aes256GcmAtRestFailure`, `Aes256GcmAtRestErrorNewParams`, `Aes256GcmAtRestError`, or `Aes256GcmAtRestErrorSplit` values with equal `operation`, `disposition`, `cause` (outer equality on inner `EntropyError` and `ClockError`, structural equality on all other variants), and equal recoverable-input state (matching `AtRestRecoverableInputDescriptors` under `#[cfg(not(any(test, feature = "test-support")))]`, and matching constant-time `AtRestRecoverableInput` equality under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: compares every owned outer field, delegates inner family-error comparison to `EntropyError::eq` and `ClockError::eq`, and compares recoverable wrappers via descriptor projection (production) or constant-time wrapper equality (test configuration).
//!   Dependency: `EntropyError::eq` in [`entropy_port::error`], `ClockError::eq` in [`clock_port::error`], `AtRestRecoverableInputDescriptors::from_recoverable_input` in [`at_rest_cipher_port::error`] (non-test builds), and `AtRestRecoverableInput::eq` in [`at_rest_cipher_port::declaration`] (test configuration).
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQ-MISMATCH`: Condition: `PartialEq::eq` compares two values differing in `operation`, `disposition`, `cause` variant or payload (including inner `EntropyError` or `ClockError` outer inequality), or recoverable-input presence/descriptors (or differing in secret or single-use wrapper bytes under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: detects inequality across outer metadata, cause arm/payload, or recoverable-input state.
//!   Dependency: `EntropyError::eq` in [`entropy_port::error`], `ClockError::eq` in [`clock_port::error`], `AtRestRecoverableInputDescriptors::from_recoverable_input` in [`at_rest_cipher_port::error`] (non-test builds), and `AtRestRecoverableInput::eq` in [`at_rest_cipher_port::declaration`] (test configuration).
//!   Outcome: returns `false`.

mod error_traits;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_equality;
#[cfg(test)]
mod test_error_lifecycle;
#[cfg(test)]
mod test_error_recovery;
#[cfg(test)]
mod test_error_traits;

use at_rest_cipher_port::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestRecoverableInput,
};
use at_rest_cipher_port::error::{
    AtRestCipherDisposition, AtRestCipherError, AtRestCipherErrorNewParams,
    AtRestCipherTypedFailure, AtRestRecoverableInputDescriptors,
};
use clock_port::error::ClockError;
use entropy_port::error::EntropyError;

use self::interface::Aes256GcmAtRestErrorState;
pub use self::interface::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorKind,
    Aes256GcmAtRestErrorNewParams, Aes256GcmAtRestErrorSplit, Aes256GcmAtRestFailure,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Aes256GcmAtRestErrorNewParamsOverrides, Aes256GcmAtRestErrorSplitOverrides,
    build_aes_256_gcm_at_rest_error, build_aes_256_gcm_at_rest_error_new_params,
    build_aes_256_gcm_at_rest_error_split,
};

impl Aes256GcmAtRestErrorKind {
    /// Complete ordered array of all 19 closed [`Aes256GcmAtRestErrorKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 19] = [
        Self::Entropy,
        Self::Clock,
        Self::EntropyDeclaration,
        Self::ClockDeclaration,
        Self::AdapterDeclaration,
        Self::PortDeclaration,
        Self::SecretCustody,
        Self::SingleUseCustody,
        Self::AeadEncryptionRejected,
        Self::AeadAuthenticationFailed,
        Self::ManagedKeySlotCapacityExhausted,
        Self::ManagedKeySlotUnavailable,
        Self::KeySlotBindingMismatch,
        Self::CiphertextPayloadSizeMismatch,
        Self::CallDeadlineExceeded,
        Self::BlockingCryptoTaskAborted,
        Self::UnexpectedEntropyDrawLength,
        Self::AllZeroEntropyOutput,
        Self::NonMonotonicClockSample,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this adapter error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Entropy => "entropy",
            Self::Clock => "clock",
            Self::EntropyDeclaration => "entropy_declaration",
            Self::ClockDeclaration => "clock_declaration",
            Self::AdapterDeclaration => "adapter_declaration",
            Self::PortDeclaration => "port_declaration",
            Self::SecretCustody => "secret_custody",
            Self::SingleUseCustody => "single_use_custody",
            Self::AeadEncryptionRejected => "aead_encryption_rejected",
            Self::AeadAuthenticationFailed => "aead_authentication_failed",
            Self::ManagedKeySlotCapacityExhausted => "managed_key_slot_capacity_exhausted",
            Self::ManagedKeySlotUnavailable => "managed_key_slot_unavailable",
            Self::KeySlotBindingMismatch => "key_slot_binding_mismatch",
            Self::CiphertextPayloadSizeMismatch => "ciphertext_payload_size_mismatch",
            Self::CallDeadlineExceeded => "call_deadline_exceeded",
            Self::BlockingCryptoTaskAborted => "blocking_crypto_task_aborted",
            Self::UnexpectedEntropyDrawLength => "unexpected_entropy_draw_length",
            Self::AllZeroEntropyOutput => "all_zero_entropy_output",
            Self::NonMonotonicClockSample => "non_monotonic_clock_sample",
        }
    }
}

impl Aes256GcmAtRestErrorCause {
    /// Projects this closed error cause onto its matching [`Aes256GcmAtRestErrorKind`].
    #[must_use]
    pub const fn kind(&self) -> Aes256GcmAtRestErrorKind {
        match self {
            Self::Entropy(_) => Aes256GcmAtRestErrorKind::Entropy,
            Self::Clock(_) => Aes256GcmAtRestErrorKind::Clock,
            Self::EntropyDeclaration(_) => Aes256GcmAtRestErrorKind::EntropyDeclaration,
            Self::ClockDeclaration(_) => Aes256GcmAtRestErrorKind::ClockDeclaration,
            Self::AdapterDeclaration(_) => Aes256GcmAtRestErrorKind::AdapterDeclaration,
            Self::PortDeclaration(_) => Aes256GcmAtRestErrorKind::PortDeclaration,
            Self::SecretCustody(_) => Aes256GcmAtRestErrorKind::SecretCustody,
            Self::SingleUseCustody(_) => Aes256GcmAtRestErrorKind::SingleUseCustody,
            Self::AeadEncryptionRejected { .. } => Aes256GcmAtRestErrorKind::AeadEncryptionRejected,
            Self::AeadAuthenticationFailed { .. } => {
                Aes256GcmAtRestErrorKind::AeadAuthenticationFailed
            }
            Self::ManagedKeySlotCapacityExhausted { .. } => {
                Aes256GcmAtRestErrorKind::ManagedKeySlotCapacityExhausted
            }
            Self::ManagedKeySlotUnavailable { .. } => {
                Aes256GcmAtRestErrorKind::ManagedKeySlotUnavailable
            }
            Self::KeySlotBindingMismatch { .. } => Aes256GcmAtRestErrorKind::KeySlotBindingMismatch,
            Self::CiphertextPayloadSizeMismatch { .. } => {
                Aes256GcmAtRestErrorKind::CiphertextPayloadSizeMismatch
            }
            Self::CallDeadlineExceeded { .. } => Aes256GcmAtRestErrorKind::CallDeadlineExceeded,
            Self::BlockingCryptoTaskAborted => Aes256GcmAtRestErrorKind::BlockingCryptoTaskAborted,
            Self::UnexpectedEntropyDrawLength { .. } => {
                Aes256GcmAtRestErrorKind::UnexpectedEntropyDrawLength
            }
            Self::AllZeroEntropyOutput { .. } => Aes256GcmAtRestErrorKind::AllZeroEntropyOutput,
            Self::NonMonotonicClockSample { .. } => {
                Aes256GcmAtRestErrorKind::NonMonotonicClockSample
            }
        }
    }

    /// Borrows the preserved inner [`EntropyError`] unchanged on [`Self::Entropy`], or `None` on all other variants.
    #[must_use]
    pub const fn inner_entropy_error(&self) -> Option<&EntropyError> {
        match self {
            Self::Entropy(error) => Some(error),
            Self::Clock(_)
            | Self::EntropyDeclaration(_)
            | Self::ClockDeclaration(_)
            | Self::AdapterDeclaration(_)
            | Self::PortDeclaration(_)
            | Self::SecretCustody(_)
            | Self::SingleUseCustody(_)
            | Self::AeadEncryptionRejected { .. }
            | Self::AeadAuthenticationFailed { .. }
            | Self::ManagedKeySlotCapacityExhausted { .. }
            | Self::ManagedKeySlotUnavailable { .. }
            | Self::KeySlotBindingMismatch { .. }
            | Self::CiphertextPayloadSizeMismatch { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::BlockingCryptoTaskAborted
            | Self::UnexpectedEntropyDrawLength { .. }
            | Self::AllZeroEntropyOutput { .. }
            | Self::NonMonotonicClockSample { .. } => None,
        }
    }

    /// Borrows the preserved inner [`ClockError`] unchanged on [`Self::Clock`], or `None` on all other variants.
    #[must_use]
    pub const fn inner_clock_error(&self) -> Option<&ClockError> {
        match self {
            Self::Clock(error) => Some(error),
            Self::Entropy(_)
            | Self::EntropyDeclaration(_)
            | Self::ClockDeclaration(_)
            | Self::AdapterDeclaration(_)
            | Self::PortDeclaration(_)
            | Self::SecretCustody(_)
            | Self::SingleUseCustody(_)
            | Self::AeadEncryptionRejected { .. }
            | Self::AeadAuthenticationFailed { .. }
            | Self::ManagedKeySlotCapacityExhausted { .. }
            | Self::ManagedKeySlotUnavailable { .. }
            | Self::KeySlotBindingMismatch { .. }
            | Self::CiphertextPayloadSizeMismatch { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::BlockingCryptoTaskAborted
            | Self::UnexpectedEntropyDrawLength { .. }
            | Self::AllZeroEntropyOutput { .. }
            | Self::NonMonotonicClockSample { .. } => None,
        }
    }
}

impl Aes256GcmAtRestError {
    /// Infallibly constructs a uniquely owned [`Aes256GcmAtRestError`] from partitioned pre-effect or post-effect failure parameters.
    #[must_use]
    pub fn new(params: Aes256GcmAtRestErrorNewParams) -> Self {
        let Aes256GcmAtRestErrorNewParams { operation, failure } = params;
        match failure {
            Aes256GcmAtRestFailure::PreEffect {
                disposition,
                cause,
                recoverable_input,
            } => Self {
                operation,
                cause,
                state: Aes256GcmAtRestErrorState::PreEffect {
                    disposition,
                    recoverable_input: recoverable_input.map(Box::new),
                },
            },
            Aes256GcmAtRestFailure::SettledOrAmbiguous { disposition, cause } => Self {
                operation,
                cause,
                state: Aes256GcmAtRestErrorState::SettledOrAmbiguous { disposition },
            },
        }
    }

    /// Returns the cohesive [`AtRestCipherOperation`] (`Seal`, `Open`, or `Erase`).
    #[must_use]
    pub const fn operation(&self) -> AtRestCipherOperation {
        self.operation
    }

    /// Widens the private pre-effect or post-effect failure disposition onto [`AtRestCipherDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> AtRestCipherDisposition {
        match &self.state {
            Aes256GcmAtRestErrorState::PreEffect { disposition, .. } => {
                disposition.into_disposition()
            }
            Aes256GcmAtRestErrorState::SettledOrAmbiguous { disposition } => {
                disposition.into_disposition()
            }
        }
    }

    /// Borrows the closed uniquely owned [`Aes256GcmAtRestErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &Aes256GcmAtRestErrorCause {
        &self.cause
    }

    /// Projects the closed [`Aes256GcmAtRestErrorKind`].
    #[must_use]
    pub const fn cause_kind(&self) -> Aes256GcmAtRestErrorKind {
        self.cause.kind()
    }

    /// Borrows the preserved inner [`EntropyError`] unchanged when the cause is [`Aes256GcmAtRestErrorCause::Entropy`].
    #[must_use]
    pub const fn inner_entropy_error(&self) -> Option<&EntropyError> {
        self.cause.inner_entropy_error()
    }

    /// Borrows the preserved inner [`ClockError`] unchanged when the cause is [`Aes256GcmAtRestErrorCause::Clock`].
    #[must_use]
    pub const fn inner_clock_error(&self) -> Option<&ClockError> {
        self.cause.inner_clock_error()
    }

    pub(super) fn recoverable_input_ref(&self) -> Option<&AtRestRecoverableInput> {
        match &self.state {
            Aes256GcmAtRestErrorState::PreEffect {
                recoverable_input, ..
            } => recoverable_input.as_deref(),
            Aes256GcmAtRestErrorState::SettledOrAmbiguous { .. } => None,
        }
    }

    /// Reports whether an unconsumed [`AtRestRecoverableInput`] is carried inside this error.
    #[must_use]
    pub const fn has_recoverable_input(&self) -> bool {
        match &self.state {
            Aes256GcmAtRestErrorState::PreEffect {
                recoverable_input, ..
            } => recoverable_input.is_some(),
            Aes256GcmAtRestErrorState::SettledOrAmbiguous { .. } => false,
        }
    }

    /// Reports whether this error carries an unconsumed move-only single-use custody subject.
    #[must_use]
    pub fn has_single_use_recoverable_subject(&self) -> bool {
        self.recoverable_input_ref()
            .is_some_and(AtRestRecoverableInput::has_single_use_subject)
    }

    /// Projects closed 3-arm form descriptors of any carried [`AtRestRecoverableInput`] without reading raw secret bytes (`CR-07`).
    #[must_use]
    pub fn recoverable_input_descriptors(&self) -> Option<AtRestRecoverableInputDescriptors> {
        self.recoverable_input_ref()
            .map(AtRestRecoverableInputDescriptors::from_recoverable_input)
    }

    /// Consumes this error by value and moves out any carried [`AtRestRecoverableInput`].
    #[must_use]
    pub fn into_unconsumed_input(self) -> Option<AtRestRecoverableInput> {
        match self.state {
            Aes256GcmAtRestErrorState::PreEffect {
                recoverable_input, ..
            } => recoverable_input.map(|boxed| *boxed),
            Aes256GcmAtRestErrorState::SettledOrAmbiguous { .. } => None,
        }
    }

    /// Moves out any carried [`AtRestRecoverableInput`] while preserving the stripped [`Aes256GcmAtRestError`] and its cause intact.
    #[must_use]
    pub fn split_unconsumed_input(self) -> Aes256GcmAtRestErrorSplit {
        let Self {
            operation,
            cause,
            state,
        } = self;
        match state {
            Aes256GcmAtRestErrorState::PreEffect {
                disposition,
                recoverable_input,
            } => Aes256GcmAtRestErrorSplit {
                error: Self {
                    operation,
                    cause,
                    state: Aes256GcmAtRestErrorState::PreEffect {
                        disposition,
                        recoverable_input: None,
                    },
                },
                unconsumed_input: recoverable_input.map(|boxed| *boxed),
            },
            Aes256GcmAtRestErrorState::SettledOrAmbiguous { disposition } => {
                Aes256GcmAtRestErrorSplit {
                    error: Self {
                        operation,
                        cause,
                        state: Aes256GcmAtRestErrorState::SettledOrAmbiguous { disposition },
                    },
                    unconsumed_input: None,
                }
            }
        }
    }

    /// Infallibly converts this member error into [`AtRestCipherError`] under `AtRestCipherIdentifier::Aes256Gcm`, moving any unconsumed [`AtRestRecoverableInput`] onto the family error while preserving `&Aes256GcmAtRestError` reference downcasting.
    #[must_use]
    pub fn into_family_error(self) -> AtRestCipherError {
        let Self {
            operation,
            cause,
            state,
        } = self;
        let failure = match state {
            Aes256GcmAtRestErrorState::PreEffect {
                disposition,
                recoverable_input,
            } => {
                let unconsumed = recoverable_input.map(|boxed| *boxed);
                let stripped = Self {
                    operation,
                    cause,
                    state: Aes256GcmAtRestErrorState::PreEffect {
                        disposition,
                        recoverable_input: None,
                    },
                };
                AtRestCipherTypedFailure::PreEffectMember {
                    disposition,
                    member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                    source: Box::new(stripped),
                    recoverable_input: unconsumed,
                }
            }
            Aes256GcmAtRestErrorState::SettledOrAmbiguous { disposition } => {
                let preserved = Self {
                    operation,
                    cause,
                    state: Aes256GcmAtRestErrorState::SettledOrAmbiguous { disposition },
                };
                AtRestCipherTypedFailure::PostEffectMember {
                    disposition,
                    member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                    source: Box::new(preserved),
                }
            }
        };
        AtRestCipherError::new(AtRestCipherErrorNewParams { operation, failure })
    }
}
