//! Uniquely owned thread-safe `AuthenticodeVerifierError` confining Win32 `WinVerifyTrust`, `CryptoAPI`, and PKCS#7 / RFC 3161 errors locally with pre-effect `SingleUseWrapper` ticket recovery and infallible lift into `ArtifactVerifierError` over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`artifact_verifier_port::declaration`], and [`artifact_verifier_port::error`].
//!
//! This folder sits directly above [`crate::declaration`] inside `adapter-artifact-verifier-authenticode` with zero Win32 `WinVerifyTrust` handles, `CryptoAPI` context pointers, PKCS#7 vendor error types, runtime I/O, `tracing`, `Arc`/`Rc`, `Default`, or `unsafe` code.
//! It owns the member-local error hierarchy surfaced by `adapter-artifact-verifier-authenticode/adapter` and carried opaquely inside `ArtifactVerifierErrorCause::MemberSource` from [`artifact_verifier_port::error`] (`S30@v2`), recovering by reference exclusively via `ArtifactVerifierError::downcast_member_source_ref::<AuthenticodeVerifierError>`.
//! Because `AuthenticodeVerifierDeclaration` declares `ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck` (`performs_irreversible_effect() == false`, `refusal_can_follow_own_effect() == false`, `ZeroInnerFamilies`), every `AuthenticodeVerifierError` classifies deterministically into `PreEffectArtifactVerifierDisposition` (`ValueRefusal` or `PreEffectFailure`), never produces `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, and admits optional move-only `SingleUseWrapper` ticket recovery on every failure path.
//! Secret-backed verification tickets from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`] are formatted strictly by `SingleUseFormDescriptor` metadata (`SecretFormDescriptor` without raw secret bytes), while stage-execution key and settlement-outcome error alignment with [`boundary_wrappers::idempotency_primitives`] flows through `ArtifactVerifierDeclarationError` and [`artifact_verifier_port::error`].
//!
//! Requirements:
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-04`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero `Default` implementations):
//! - Closed Authenticode diagnostic detail enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved against zeroed memory):
//!   - `AuthenticodeCryptoDetail` (`MalformedPkcs7Container`, `UnsupportedDigestAlgorithm`, `InvalidCryptographicSignature`, `CertificateChainUntrusted`, `CodeSigningEkuAbsent`, spellings `"malformed_pkcs7_container"`, `"unsupported_digest_algorithm"`, `"invalid_cryptographic_signature"`, `"certificate_chain_untrusted"`, `"code_signing_eku_absent"`, wire codes `1_u8..=5_u8`) classifying PKCS#7 `SignedData` and `SpcIndirectDataContent` cryptographic refusals (`SI-04@v2`, `S30@v2`).
//!   - `AuthenticodeTimestampDetail` (`MissingCountersignature`, `MalformedRfc3161Token`, `ImprintDigestMismatch`, `UntrustedTimestampAuthority`, spellings `"missing_countersignature"`, `"malformed_rfc3161_token"`, `"imprint_digest_mismatch"`, `"untrusted_timestamp_authority"`, wire codes `1_u8..=4_u8`) classifying RFC 3161 / Authenticode countersignature refusals (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
//!   - `AuthenticodeTrustDetail` (`NoSignaturePresent`, `SubjectNotTrusted`, `CertificateExpiredOrNotYetValid`, `CertificateRevoked`, `BadDigest`, spellings `"no_signature_present"`, `"subject_not_trusted"`, `"certificate_expired_or_not_yet_valid"`, `"certificate_revoked"`, `"bad_digest"`, wire codes `1_u8..=5_u8`) classifying definitive `WinVerifyTrust` refusal categories without leaking Win32 vendor types (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
//! - Secret-free uniquely owned failure cause sum `AuthenticodeVerifierFailure` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, zero `Default`, zero `Arc`/`Rc`, zero raw untrusted text or secret bytes):
//!   - Pre-execution `ValueRefusal` variants (`PreEffectArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact`):
//!     - `DeclarationPolicyViolation(AuthenticodeDeclarationPolicyViolation)` — plan parameters violate `AuthenticodeVerifierDeclaration::check_plan_params` from [`crate::declaration`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!     - `DeclarationReceiptInvalid(ArtifactVerifierDeclarationError)` — bundle, provenance, attestation, or execution-context receipt decode or framing (including `IdempotencyPrimitiveError` from [`boundary_wrappers::idempotency_primitives`]) failed in [`artifact_verifier_port::declaration`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!     - `SingleUseTicketRefused(SingleUseWrapperError)` — single-use verification ticket failed receipt inspection or commit validation in [`boundary_wrappers::single_use_wrapper`] (`SI-04@v2`, `XA-04`).
//!     - `TargetPlatformMismatch { expected_os: ArtifactTargetOs, actual_os: ArtifactTargetOs, expected_arch: ArtifactTargetArchitecture, actual_arch: ArtifactTargetArchitecture }` — signed PE/installer target OS or CPU architecture disagrees with `ArtifactVerifierPlanParams` (`IC-02`, `S30@v2`).
//!     - `ArtifactRoleOrChannelMismatch { expected_role: NativeArtifactRole, actual_role: NativeArtifactRole, expected_channel: ArtifactUpdateChannel, actual_channel: ArtifactUpdateChannel }` — signed bundle role or update channel disagrees with `ArtifactVerifierPlanParams` (`SI-04@v2`, `IC-02`, `XA-08@v2`).
//!     - `DowngradeRefused { candidate_version: ArtifactReleaseVersion, floor_version: ArtifactReleaseVersion, policy: DowngradeComparisonPolicy }` — candidate release version violates the monotonic downgrade floor under `policy` (`IC-02`).
//!     - `ArtifactPayloadCeilingExceeded { declared_bytes: u64, max_allowed_bytes: u64 }` — candidate artifact byte length exceeds the active plan or settings ceiling (`SI-04@v2`).
//!     - `SignatureOrProvenanceCeilingExceeded { slot: ArtifactVerifierInputSlot, actual_bytes: usize, max_allowed_bytes: usize }` — PKCS#7 signature bundle or RFC 3161 countersignature payload exceeds its active byte ceiling (`SI-04@v2`).
//!     - `ArtifactDigestMismatch` — computed `SHA-512` digest of the Windows PE/installer payload disagrees with the signed Authenticode bundle digest (`SI-04@v2`).
//!     - `CrossSlotBindingMismatch { relation: ArtifactVerifierCrossSlotRelation }` — cross-slot provenance-to-bundle, signer-commitment, compatibility-suite, or plan-matrix binding failed (`SI-04@v2`, `IC-02`, `XA-08@v2`).
//!     - `UntrustedOrRevokedSigner { lifecycle_state: Option<SigningKeyLifecycleState>, timestamp_decision: Option<SignerTimestampDecision> }` — signer commitment is untrusted, unconditionally `Revoked`, or signed outside its valid active/retired historical window (`XA-08@v2`).
//!     - `Pkcs7StructureInvalid { detail: AuthenticodeCryptoDetail }` — PKCS#7 / Authenticode `SignedData` structure, digest algorithm, certificate chain, or signature check failed fail-closed (`SI-04@v2`, `S30@v2`).
//!     - `CountersignatureTimestampInvalid { detail: AuthenticodeTimestampDetail }` — RFC 3161 / Authenticode timestamp countersignature failed fail-closed (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
//!     - `WinVerifyTrustRefused { trust_status_code: u32, detail: AuthenticodeTrustDetail }` — Win32 `WinVerifyTrust` returned a definitive refusal status code (`u32`) confined without vendor types (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
//!   - Pre-execution `PreEffectFailure` variants (`PreEffectArtifactVerifierDisposition::PreEffectFailure`, `ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry`):
//!     - `HostPlatformNotWindows` — Authenticode verification was invoked on a non-Windows host where `WinVerifyTrust` is unavailable (`IC-02`, `S30@v2`).
//!     - `TrustProviderUnavailable { os_error_code: u32 }` — Windows `WinVerifyTrust` / `CryptoAPI` trust provider or store subsystem failed to initialize, confining the OS error code as `u32` (`XA-04`, `S30@v2`).
//!     - `VerificationDeadlineExceeded { deadline_millis: u64 }` — bounded Authenticode verification or revocation call exceeded its configured `call_deadline_millis` budget (`XA-04`, `S30@v2`).
//!     - `RevocationCheckUnavailable { os_error_code: u32 }` — fail-closed certificate revocation check could not query the configured authority within policy bounds (`XA-08@v2`, `XA-04`, `S30@v2`).
//!   - Total classification methods: `const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition`, `const fn disposition(&self) -> ArtifactVerifierDisposition`, and `const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction`.
//! - Uniquely owned move-only member error `AuthenticodeVerifierError` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Default`, zero `Arc`/`Rc`, zero raw secret bytes):
//!   - Holds private `failure: AuthenticodeVerifierFailure` and private `unconsumed_single_use_ticket: Option<SingleUseWrapper>` (from [`boundary_wrappers::single_use_wrapper`]).
//!   - Move-only constructor payload `AuthenticodeVerifierErrorParams { pub failure: AuthenticodeVerifierFailure, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, zero `Default`), paired with infallible constructors `AuthenticodeVerifierError::new(params: AuthenticodeVerifierErrorParams) -> Self` and `AuthenticodeVerifierError::without_ticket(failure: AuthenticodeVerifierFailure) -> Self`.
//!   - Non-consuming inspection accessors: `const fn failure(&self) -> &AuthenticodeVerifierFailure`, `const fn verifier(&self) -> ArtifactVerifierIdentifier` (returning `ArtifactVerifierIdentifier::Authenticode`), `const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition`, `const fn disposition(&self) -> ArtifactVerifierDisposition`, `const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction`, `const fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper>`, and `fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>`.
//!   - Consuming single-use ticket recovery: `fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>` and `fn split_unconsumed_single_use_ticket(self) -> AuthenticodeVerifierErrorTicketSplit` (`AuthenticodeVerifierErrorTicketSplit { pub error_without_ticket: AuthenticodeVerifierError, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`, move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`).
//!   - Explicit infallible lift into the family port error from [`artifact_verifier_port::error`]: `fn into_port_error(self) -> ArtifactVerifierError` and `impl From<AuthenticodeVerifierError> for ArtifactVerifierError` delegating to `into_port_error`.
//!     Splits any `unconsumed_single_use_ticket` via `split_unconsumed_single_use_ticket`, boxes the ticket-free `AuthenticodeVerifierError` as `Box<dyn std::error::Error + Send + Sync + 'static>` under `ArtifactVerifierIdentifier::Authenticode`, and constructs `ArtifactVerifierError::from_validated` with `ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource` so `downcast_member_source_ref::<AuthenticodeVerifierError>()` recovers `&error_without_ticket` while `ArtifactVerifierError::into_unconsumed_single_use_ticket()` recovers the moved `SingleUseWrapper`.
//!   - Outer `PartialEq` and `Eq`: compares `self.failure == other.failure` and compares `unconsumed_single_use_ticket` via `SingleUseWrapper`'s constant-time form-and-content `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<SingleUseFormDescriptor>` otherwise so production builds never compare raw secret or single-use bytes.
//!   - Secret-free `Debug`, `Display`, and `std::error::Error`: formats `adapter-artifact-verifier-authenticode`, `ArtifactVerifierIdentifier::Authenticode.name()`, `disposition().name()`, `recovery_action().name()`, the secret-free `failure` diagnostic, and `SingleUseFormDescriptor` metadata alone without raw secret bytes or bypass suggestions (`XA-04`), while `std::error::Error::source` returns `Some` exclusively on `DeclarationPolicyViolation`, `DeclarationReceiptInvalid`, and `SingleUseTicketRefused` and `None` on every direct variant.
//! - `#[cfg(any(test, feature = "test-support"))]` builders (`src/error/mock.rs`, zero enum builders on closed sets, zero `Default` bounds):
//!   - Owned-object `Overrides` structs and `build_*` builders for `AuthenticodeVerifierErrorParams` (`AuthenticodeVerifierErrorParamsOverrides`, `build_authenticode_verifier_error_params`), `AuthenticodeVerifierError` (`build_authenticode_verifier_error`), and `AuthenticodeVerifierErrorTicketSplit` (`AuthenticodeVerifierErrorTicketSplitOverrides`, `build_authenticode_verifier_error_ticket_split`) reusing `build_single_use_wrapper` and `build_public_single_use_wrapper` from [`boundary_wrappers::single_use_wrapper`] and `build_secret_wrapper` from [`boundary_wrappers::secret_wrapper`].
//! - Implementation files for this unit include `src/error/interface.rs`, `src/error/mock.rs`, `src/error/test.rs`, and `src/error/mod.rs`.
//!
//! Branches (canonical `Ord`, `ALL`, `name`, and `wire_code` across `AuthenticodeCryptoDetail`, `AuthenticodeTimestampDetail`, and `AuthenticodeTrustDetail`):
//! - `BRANCH-CLOSED-DETAIL-ORDER-AND-METADATA`: Condition: `ALL`, derived `Ord`, `BTreeSet` insertion, `name(self)`, and `wire_code(self)` are evaluated across every variant of `AuthenticodeCryptoDetail`, `AuthenticodeTimestampDetail`, and `AuthenticodeTrustDetail`.
//!   Decision: derived `Ord` ranks every variant in strictly ascending `ALL` and nonzero `wire_code` (`1_u8..=N_u8`) order, and exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and nonzero `u8` wire code.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes and distinct canonical spellings.
//!
//! Branches (`AuthenticodeVerifierFailure::pre_effect_disposition`, `AuthenticodeVerifierFailure::disposition`, and `AuthenticodeVerifierFailure::recovery_action`):
//! - `BRANCH-FAILURE-CLASSIFY-VALUE-REFUSAL`: Condition: `self` is `DeclarationPolicyViolation`, `DeclarationReceiptInvalid`, `SingleUseTicketRefused`, `TargetPlatformMismatch`, `ArtifactRoleOrChannelMismatch`, `DowngradeRefused`, `ArtifactPayloadCeilingExceeded`, `SignatureOrProvenanceCeilingExceeded`, `ArtifactDigestMismatch`, `CrossSlotBindingMismatch`, `UntrustedOrRevokedSigner`, `Pkcs7StructureInvalid`, `CountersignatureTimestampInvalid`, or `WinVerifyTrustRefused`.
//!   Decision: exhaustive `match` classifies pre-execution signature, digest, platform-matrix, ceiling, downgrade, or key-lifecycle refusal as `PreEffectArtifactVerifierDisposition::ValueRefusal`, widens to `ArtifactVerifierDisposition::ValueRefusal`, and selects `ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact` without suggesting verification bypasses (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `PreEffectArtifactVerifierDisposition::into_disposition` from [`artifact_verifier_port::error`].
//!   Outcome: returns `PreEffectArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierDisposition::ValueRefusal`, and `ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact`.
//! - `BRANCH-FAILURE-CLASSIFY-PRE-EFFECT-FAILURE`: Condition: `self` is `HostPlatformNotWindows`, `TrustProviderUnavailable`, `VerificationDeadlineExceeded`, or `RevocationCheckUnavailable`.
//!   Decision: exhaustive `match` classifies host unavailability, Win32 trust-provider initialization failure, verification deadline expiry, or fail-closed revocation-check unavailability as `PreEffectArtifactVerifierDisposition::PreEffectFailure`, widens to `ArtifactVerifierDisposition::PreEffectFailure`, and selects `ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry` (`IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `PreEffectArtifactVerifierDisposition::into_disposition` from [`artifact_verifier_port::error`].
//!   Outcome: returns `PreEffectArtifactVerifierDisposition::PreEffectFailure`, `ArtifactVerifierDisposition::PreEffectFailure`, and `ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry`.
//!
//! Branches (`AuthenticodeVerifierError::new`, `AuthenticodeVerifierError::without_ticket`, and non-consuming inspection accessors):
//! - `BRANCH-ERROR-CONSTRUCT-AND-INSPECT-WITH-TICKET`: Condition: `AuthenticodeVerifierError::new(params)` receives `params.unconsumed_single_use_ticket` equal to `Some(ticket)` (public or secret-backed `SingleUseWrapper`) alongside any `AuthenticodeVerifierFailure`, and inspection accessors are queried.
//!   Decision: seals `params.failure` and `Some(ticket)` infallibly into uniquely owned private fields without cloning or exposing raw bytes, and projects `failure()`, `ArtifactVerifierIdentifier::Authenticode`, `pre_effect_disposition()`, `disposition()`, `recovery_action()`, `Some(&ticket)`, and `Some(ticket.form_descriptor())`.
//!   Dependency: `AuthenticodeVerifierFailure::pre_effect_disposition`, `AuthenticodeVerifierFailure::disposition`, `AuthenticodeVerifierFailure::recovery_action`, and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `AuthenticodeVerifierError` holding `Some(ticket)` with matching inspection results.
//! - `BRANCH-ERROR-CONSTRUCT-AND-INSPECT-WITHOUT-TICKET`: Condition: `AuthenticodeVerifierError::new(params)` receives `params.unconsumed_single_use_ticket` equal to `None`, or `AuthenticodeVerifierError::without_ticket(failure)` is called, and inspection accessors are queried.
//!   Decision: seals `failure` and `None` infallibly into private fields without synthesizing or defaulting any single-use wrapper, and projects `failure()`, `ArtifactVerifierIdentifier::Authenticode`, `pre_effect_disposition()`, `disposition()`, `recovery_action()`, `None` from `unconsumed_single_use_ticket()`, and `None` from `unconsumed_single_use_ticket_form()`.
//!   Dependency: `AuthenticodeVerifierFailure::pre_effect_disposition`, `AuthenticodeVerifierFailure::disposition`, and `AuthenticodeVerifierFailure::recovery_action`.
//!   Outcome: returns `AuthenticodeVerifierError` with `unconsumed_single_use_ticket() == None`.
//!
//! Branches (`AuthenticodeVerifierError::into_unconsumed_single_use_ticket` and `AuthenticodeVerifierError::split_unconsumed_single_use_ticket`):
//! - `BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT`: Condition: `self` carries `Some(ticket)` in `unconsumed_single_use_ticket`.
//!   Decision: moves `SingleUseWrapper` out by value and, on `split_unconsumed_single_use_ticket`, retains `failure` inside `error_without_ticket` with `unconsumed_single_use_ticket: None`.
//!   Dependency: none.
//!   Outcome: returns `Some(ticket)` from `into_unconsumed_single_use_ticket` and `AuthenticodeVerifierErrorTicketSplit { error_without_ticket, unconsumed_single_use_ticket: Some(ticket) }` from `split_unconsumed_single_use_ticket`.
//! - `BRANCH-EXTRACT-UNCONSUMED-TICKET-ABSENT`: Condition: `self` carries `unconsumed_single_use_ticket: None`.
//!   Decision: consumes `self` cleanly without synthesizing or defaulting any single-use wrapper.
//!   Dependency: none.
//!   Outcome: returns `None` from `into_unconsumed_single_use_ticket` and `AuthenticodeVerifierErrorTicketSplit { error_without_ticket, unconsumed_single_use_ticket: None }` from `split_unconsumed_single_use_ticket`.
//!
//! Branches (`AuthenticodeVerifierError::into_port_error` and `From<AuthenticodeVerifierError> for ArtifactVerifierError`):
//! - `BRANCH-LIFT-TO-PORT-ERROR-WITH-TICKET`: Condition: `self` carries `Some(ticket)` and any `AuthenticodeVerifierFailure` (`ValueRefusal` or `PreEffectFailure`) when `into_port_error(self)` or `ArtifactVerifierError::from(self)` is called.
//!   Decision: splits `ticket` via `split_unconsumed_single_use_ticket`, reads `pre_effect_disposition()`, and delegates infallibly to `ArtifactVerifierError::from_validated` with `ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource`, boxing `error_without_ticket` under `ArtifactVerifierIdentifier::Authenticode` and moving `Some(ticket)` into `PreEffectMemberSourceErrorParams::unconsumed_single_use_ticket` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `AuthenticodeVerifierError::split_unconsumed_single_use_ticket`, `AuthenticodeVerifierError::pre_effect_disposition`, and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`].
//!   Outcome: returns `ArtifactVerifierError` with `verifier() == Some(ArtifactVerifierIdentifier::Authenticode)`, matching `disposition()` and `recovery_action()`, `downcast_member_source_ref::<AuthenticodeVerifierError>()` recovering `&error_without_ticket`, and `into_unconsumed_single_use_ticket()` recovering `Some(ticket)`.
//! - `BRANCH-LIFT-TO-PORT-ERROR-WITHOUT-TICKET`: Condition: `self` carries `unconsumed_single_use_ticket: None` and any `AuthenticodeVerifierFailure` (`ValueRefusal` or `PreEffectFailure`) when `into_port_error(self)` or `ArtifactVerifierError::from(self)` is called.
//!   Decision: splits `None` via `split_unconsumed_single_use_ticket`, reads `pre_effect_disposition()`, and delegates infallibly to `ArtifactVerifierError::from_validated` with `ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource`, boxing `error_without_ticket` under `ArtifactVerifierIdentifier::Authenticode` with `unconsumed_single_use_ticket: None` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `AuthenticodeVerifierError::split_unconsumed_single_use_ticket`, `AuthenticodeVerifierError::pre_effect_disposition`, and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`].
//!   Outcome: returns `ArtifactVerifierError` with `verifier() == Some(ArtifactVerifierIdentifier::Authenticode)`, matching `disposition()` and `recovery_action()`, `downcast_member_source_ref::<AuthenticodeVerifierError>()` recovering `&error_without_ticket`, and `unconsumed_single_use_ticket() == None`.
//!
//! Branches (`AuthenticodeVerifierError::eq` for `PartialEq` and `Eq`):
//! - `BRANCH-ERROR-EQUALITY-MATCH-AND-MISMATCH`: Condition: two `AuthenticodeVerifierError` values are compared via `==` across matching or differing `failure` and `unconsumed_single_use_ticket` values.
//!   Decision: compares `self.failure == other.failure` and compares `unconsumed_single_use_ticket` via `SingleUseWrapper::eq` (constant-time form-and-content equality) under `#[cfg(any(test, feature = "test-support"))]` and via `Option<SingleUseFormDescriptor>` (`self.unconsumed_single_use_ticket_form() == other.unconsumed_single_use_ticket_form()`) otherwise so production code never compares raw secret or single-use bytes.
//!   Dependency: `AuthenticodeVerifierFailure::eq` and `SingleUseWrapper::eq` / `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true` if and only if both `failure` and `unconsumed_single_use_ticket` match under the active build configuration.
//!
//! Branches (`Debug`, `Display`, and `std::error::Error::source` across `AuthenticodeVerifierFailure` and `AuthenticodeVerifierError`):
//! - `BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-WRAPPED`: Condition: `AuthenticodeVerifierError` holds `DeclarationPolicyViolation(violation)`, `DeclarationReceiptInvalid(inner)`, or `SingleUseTicketRefused(inner)` (with optional `SingleUseWrapper`) and is formatted via `Debug`/`Display` or inspected via `std::error::Error::source`.
//!   Decision: renders `adapter-artifact-verifier-authenticode`, `ArtifactVerifierIdentifier::Authenticode.name()`, `disposition().name()`, `recovery_action().name()`, the wrapped error's secret-free `Display`, and `SingleUseFormDescriptor` metadata alone (never raw secret or public single-use bytes, never bypass suggestions, `XA-04`), and returns `Some` referencing the wrapped error from `std::error::Error::source`.
//!   Dependency: `ArtifactVerifierIdentifier::name` from [`artifact_verifier_port::declaration`], `ArtifactVerifierDisposition::name` and `ArtifactVerifierRecoveryAction::name` from [`artifact_verifier_port::error`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], `AuthenticodeDeclarationPolicyViolation::fmt` from [`crate::declaration`], `ArtifactVerifierDeclarationError::fmt`, and `SingleUseWrapperError::fmt`.
//!   Outcome: writes secret-free `Debug`/`Display` output and returns `Some` referencing the wrapped error from `std::error::Error::source`.
//! - `BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-DIRECT`: Condition: `AuthenticodeVerifierError` holds any direct Authenticode failure variant (`TargetPlatformMismatch`, `ArtifactRoleOrChannelMismatch`, `DowngradeRefused`, `ArtifactPayloadCeilingExceeded`, `SignatureOrProvenanceCeilingExceeded`, `ArtifactDigestMismatch`, `CrossSlotBindingMismatch`, `UntrustedOrRevokedSigner`, `Pkcs7StructureInvalid`, `CountersignatureTimestampInvalid`, `WinVerifyTrustRefused`, `HostPlatformNotWindows`, `TrustProviderUnavailable`, `VerificationDeadlineExceeded`, or `RevocationCheckUnavailable`) and is formatted via `Debug`/`Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders closed identifier `name()` spellings, numeric bounds or Win32/OS `u32` status codes, `Authenticode{Crypto,Timestamp,Trust}Detail::name()`, `disposition().name()`, `recovery_action().name()`, and `SingleUseFormDescriptor` metadata alone (never raw secret bytes, Win32 handles, or bypass suggestions, `XA-04`), and returns `None` from `std::error::Error::source`.
//!   Dependency: closed identifier `name()` helpers from [`artifact_verifier_port::declaration`] and [`artifact_verifier_port::error`], `Authenticode{Crypto,Timestamp,Trust}Detail::name`, `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Debug`/`Display` output and returns `None` from `std::error::Error::source`.

mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_diagnostics;

pub use self::interface::{
    AuthenticodeCryptoDetail, AuthenticodeTimestampDetail, AuthenticodeTrustDetail,
    AuthenticodeVerifierError, AuthenticodeVerifierErrorParams,
    AuthenticodeVerifierErrorTicketSplit, AuthenticodeVerifierFailure,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AuthenticodeVerifierErrorParamsOverrides, AuthenticodeVerifierErrorTicketSplitOverrides,
    build_authenticode_verifier_error, build_authenticode_verifier_error_params,
    build_authenticode_verifier_error_ticket_split,
};

use artifact_verifier_port::declaration::ArtifactVerifierIdentifier;
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
    PreEffectArtifactVerifierDisposition, PreEffectMemberSourceErrorParams,
    ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

impl AuthenticodeCryptoDetail {
    /// All [`AuthenticodeCryptoDetail`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::MalformedPkcs7Container,
        Self::UnsupportedDigestAlgorithm,
        Self::InvalidCryptographicSignature,
        Self::CertificateChainUntrusted,
        Self::CodeSigningEkuAbsent,
    ];

    /// Returns the canonical lowercase snake-case spelling for this PKCS#7 diagnostic detail.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04@v2, S30@v2, BRANCH-CLOSED-DETAIL-ORDER-AND-METADATA
    /// // Contract: AuthenticodeCryptoDetail exposes canonical snake-case name and nonzero wire_code in ascending ALL order.
    /// // Arrange: AuthenticodeCryptoDetail::InvalidCryptographicSignature.
    /// // Act: inspect name() and wire_code().
    /// // Assert: name equals "invalid_cryptographic_signature" and wire_code equals 3_u8.
    /// use adapter_artifact_verifier_authenticode::error::AuthenticodeCryptoDetail;
    ///
    /// // Arrange
    /// let detail = AuthenticodeCryptoDetail::InvalidCryptographicSignature;
    ///
    /// // Act
    /// let name = detail.name();
    /// let wire_code = detail.wire_code();
    ///
    /// // Assert
    /// assert_eq!(name, "invalid_cryptographic_signature");
    /// assert_eq!(wire_code, 3_u8);
    /// ```
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MalformedPkcs7Container => "malformed_pkcs7_container",
            Self::UnsupportedDigestAlgorithm => "unsupported_digest_algorithm",
            Self::InvalidCryptographicSignature => "invalid_cryptographic_signature",
            Self::CertificateChainUntrusted => "certificate_chain_untrusted",
            Self::CodeSigningEkuAbsent => "code_signing_eku_absent",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this PKCS#7 diagnostic detail (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MalformedPkcs7Container => 1_u8,
            Self::UnsupportedDigestAlgorithm => 2_u8,
            Self::InvalidCryptographicSignature => 3_u8,
            Self::CertificateChainUntrusted => 4_u8,
            Self::CodeSigningEkuAbsent => 5_u8,
        }
    }
}

impl AuthenticodeTimestampDetail {
    /// All [`AuthenticodeTimestampDetail`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::MissingCountersignature,
        Self::MalformedRfc3161Token,
        Self::ImprintDigestMismatch,
        Self::UntrustedTimestampAuthority,
    ];

    /// Returns the canonical lowercase snake-case spelling for this RFC 3161 timestamp diagnostic detail.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MissingCountersignature => "missing_countersignature",
            Self::MalformedRfc3161Token => "malformed_rfc3161_token",
            Self::ImprintDigestMismatch => "imprint_digest_mismatch",
            Self::UntrustedTimestampAuthority => "untrusted_timestamp_authority",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this RFC 3161 timestamp diagnostic detail (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MissingCountersignature => 1_u8,
            Self::MalformedRfc3161Token => 2_u8,
            Self::ImprintDigestMismatch => 3_u8,
            Self::UntrustedTimestampAuthority => 4_u8,
        }
    }
}

impl AuthenticodeTrustDetail {
    /// All [`AuthenticodeTrustDetail`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::NoSignaturePresent,
        Self::SubjectNotTrusted,
        Self::CertificateExpiredOrNotYetValid,
        Self::CertificateRevoked,
        Self::BadDigest,
    ];

    /// Returns the canonical lowercase snake-case spelling for this `WinVerifyTrust` diagnostic detail.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoSignaturePresent => "no_signature_present",
            Self::SubjectNotTrusted => "subject_not_trusted",
            Self::CertificateExpiredOrNotYetValid => "certificate_expired_or_not_yet_valid",
            Self::CertificateRevoked => "certificate_revoked",
            Self::BadDigest => "bad_digest",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this `WinVerifyTrust` diagnostic detail (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NoSignaturePresent => 1_u8,
            Self::SubjectNotTrusted => 2_u8,
            Self::CertificateExpiredOrNotYetValid => 3_u8,
            Self::CertificateRevoked => 4_u8,
            Self::BadDigest => 5_u8,
        }
    }
}

impl AuthenticodeVerifierFailure {
    /// Classifies `self` into its closed pre-effect [`PreEffectArtifactVerifierDisposition`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-FAILURE-CLASSIFY-VALUE-REFUSAL, BRANCH-FAILURE-CLASSIFY-PRE-EFFECT-FAILURE
    /// // Contract: AuthenticodeVerifierFailure classifies digest refusals as ValueRefusal/FetchAuthenticCompatibleArtifact and deadline expirations as PreEffectFailure/VerifyConfigurationAndRetry.
    /// // Arrange: ArtifactDigestMismatch and VerificationDeadlineExceeded variants.
    /// // Act: evaluate pre_effect_disposition(), disposition(), and recovery_action() on both.
    /// // Assert: ArtifactDigestMismatch maps to ValueRefusal/FetchAuthenticCompatibleArtifact and VerificationDeadlineExceeded maps to PreEffectFailure/VerifyConfigurationAndRetry.
    /// use adapter_artifact_verifier_authenticode::error::AuthenticodeVerifierFailure;
    /// use artifact_verifier_port::error::{
    ///     ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction,
    ///     PreEffectArtifactVerifierDisposition,
    /// };
    ///
    /// // Arrange
    /// let refusal = AuthenticodeVerifierFailure::ArtifactDigestMismatch;
    /// let operational = AuthenticodeVerifierFailure::VerificationDeadlineExceeded {
    ///     deadline_millis: 5_000,
    /// };
    ///
    /// // Act
    /// let refusal_class = (
    ///     refusal.pre_effect_disposition(),
    ///     refusal.disposition(),
    ///     refusal.recovery_action(),
    /// );
    /// let operational_class = (
    ///     operational.pre_effect_disposition(),
    ///     operational.disposition(),
    ///     operational.recovery_action(),
    /// );
    ///
    /// // Assert
    /// assert_eq!(
    ///     refusal_class,
    ///     (
    ///         PreEffectArtifactVerifierDisposition::ValueRefusal,
    ///         ArtifactVerifierDisposition::ValueRefusal,
    ///         ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
    ///     )
    /// );
    /// assert_eq!(
    ///     operational_class,
    ///     (
    ///         PreEffectArtifactVerifierDisposition::PreEffectFailure,
    ///         ArtifactVerifierDisposition::PreEffectFailure,
    ///         ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry,
    ///     )
    /// );
    /// ```
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition {
        match self {
            Self::DeclarationPolicyViolation(_)
            | Self::DeclarationReceiptInvalid(_)
            | Self::SingleUseTicketRefused(_)
            | Self::TargetPlatformMismatch { .. }
            | Self::ArtifactRoleOrChannelMismatch { .. }
            | Self::DowngradeRefused { .. }
            | Self::ArtifactPayloadCeilingExceeded { .. }
            | Self::SignatureOrProvenanceCeilingExceeded { .. }
            | Self::ArtifactDigestMismatch
            | Self::CrossSlotBindingMismatch { .. }
            | Self::UntrustedOrRevokedSigner { .. }
            | Self::Pkcs7StructureInvalid { .. }
            | Self::CountersignatureTimestampInvalid { .. }
            | Self::WinVerifyTrustRefused { .. } => {
                PreEffectArtifactVerifierDisposition::ValueRefusal
            }
            Self::HostPlatformNotWindows
            | Self::TrustProviderUnavailable { .. }
            | Self::VerificationDeadlineExceeded { .. }
            | Self::RevocationCheckUnavailable { .. } => {
                PreEffectArtifactVerifierDisposition::PreEffectFailure
            }
        }
    }

    /// Widens `self.pre_effect_disposition()` into [`ArtifactVerifierDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> ArtifactVerifierDisposition {
        self.pre_effect_disposition().into_disposition()
    }

    /// Classifies `self` into its closed fail-closed [`ArtifactVerifierRecoveryAction`] (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction {
        match self.pre_effect_disposition() {
            PreEffectArtifactVerifierDisposition::ValueRefusal => {
                ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
            }
            PreEffectArtifactVerifierDisposition::PreEffectFailure => {
                ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
            }
        }
    }
}

impl AuthenticodeVerifierError {
    /// Infallibly constructs an [`AuthenticodeVerifierError`] from move-only [`AuthenticodeVerifierErrorParams`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-ERROR-CONSTRUCT-AND-INSPECT-WITH-TICKET, BRANCH-LIFT-TO-PORT-ERROR-WITH-TICKET, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-DIRECT
    /// // Contract: AuthenticodeVerifierError::new seals failure and an unconsumed secret ticket, formats secret-free Display, and lifts into ArtifactVerifierError preserving downcastable member source and ticket recovery.
    /// // Arrange: a VerificationSecret SingleUseWrapper and AuthenticodeVerifierFailure::WinVerifyTrustRefused.
    /// // Act: construct AuthenticodeVerifierError::new, format Display, lift via into_port_error, downcast member source, and extract the ticket.
    /// // Assert: Display omits secret bytes, downcast recovers the ticket-free AuthenticodeVerifierError, and into_unconsumed_single_use_ticket recovers Some(ticket).
    /// use adapter_artifact_verifier_authenticode::error::{
    ///     AuthenticodeTrustDetail, AuthenticodeVerifierError, AuthenticodeVerifierErrorParams,
    ///     AuthenticodeVerifierFailure,
    /// };
    /// use artifact_verifier_port::declaration::ArtifactVerifierIdentifier;
    /// use artifact_verifier_port::error::{
    ///     ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction,
    /// };
    /// use boundary_wrappers::secret_wrapper::{
    ///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
    /// };
    /// use boundary_wrappers::single_use_wrapper::{
    ///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    ///     SingleUseWrapperConstructorParams,
    /// };
    ///
    /// // Arrange
    /// let secret_form = SecretFormDescriptor::VerificationSecret {
    ///     declared_byte_length: 16,
    /// };
    /// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
    ///     form_descriptor: secret_form,
    ///     secret_bytes: b"DOC_SECRET_00001".to_vec(),
    /// })?;
    /// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
    ///     form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
    ///     material: SingleUseMaterial::Secret(secret),
    /// })?;
    /// let failure = AuthenticodeVerifierFailure::WinVerifyTrustRefused {
    ///     trust_status_code: 0x800B_010C,
    ///     detail: AuthenticodeTrustDetail::CertificateRevoked,
    /// };
    /// let expected_member = AuthenticodeVerifierError::without_ticket(failure.clone());
    ///
    /// // Act
    /// let error = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
    ///     failure,
    ///     unconsumed_single_use_ticket: Some(ticket),
    /// });
    /// let display = format!("{error}");
    /// let port_error = error.into_port_error();
    /// let downcast = port_error.downcast_member_source_ref::<AuthenticodeVerifierError>();
    ///
    /// // Assert
    /// assert!(!display.contains("DOC_SECRET_00001"));
    /// assert_eq!(
    ///     port_error.verifier(),
    ///     Some(ArtifactVerifierIdentifier::Authenticode)
    /// );
    /// assert_eq!(
    ///     port_error.disposition(),
    ///     ArtifactVerifierDisposition::ValueRefusal
    /// );
    /// assert_eq!(
    ///     port_error.recovery_action(),
    ///     ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    /// );
    /// assert_eq!(downcast, Some(&expected_member));
    /// assert!(port_error.into_unconsumed_single_use_ticket().is_some());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn new(params: AuthenticodeVerifierErrorParams) -> Self {
        Self {
            failure: params.failure,
            unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
        }
    }

    /// Infallibly constructs a ticket-free [`AuthenticodeVerifierError`].
    #[must_use]
    pub const fn without_ticket(failure: AuthenticodeVerifierFailure) -> Self {
        Self {
            failure,
            unconsumed_single_use_ticket: None,
        }
    }

    /// Borrows the secret-free [`AuthenticodeVerifierFailure`] cause.
    #[must_use]
    pub const fn failure(&self) -> &AuthenticodeVerifierFailure {
        &self.failure
    }

    /// Returns the fixed member identifier (`ArtifactVerifierIdentifier::Authenticode`).
    #[must_use]
    pub const fn verifier(&self) -> ArtifactVerifierIdentifier {
        ArtifactVerifierIdentifier::Authenticode
    }

    /// Returns the narrowed pre-effect failure disposition.
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition {
        self.failure.pre_effect_disposition()
    }

    /// Returns the widened [`ArtifactVerifierDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> ArtifactVerifierDisposition {
        self.failure.disposition()
    }

    /// Returns the closed fail-closed [`ArtifactVerifierRecoveryAction`] (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction {
        self.failure.recovery_action()
    }

    /// Borrows any unconsumed [`SingleUseWrapper`] ticket retained for pre-effect recovery.
    #[must_use]
    pub const fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
        self.unconsumed_single_use_ticket.as_ref()
    }

    /// Projects the secret-free [`SingleUseFormDescriptor`] of any unconsumed ticket.
    #[must_use]
    pub fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_single_use_ticket
            .as_ref()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Consumes `self` and moves out any unconsumed [`SingleUseWrapper`] ticket by value.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        self.unconsumed_single_use_ticket
    }

    /// Consumes `self` and splits out any unconsumed [`SingleUseWrapper`] while retaining the intact ticket-free [`AuthenticodeVerifierError`].
    #[must_use]
    pub fn split_unconsumed_single_use_ticket(self) -> AuthenticodeVerifierErrorTicketSplit {
        let Self {
            failure,
            unconsumed_single_use_ticket,
        } = self;
        AuthenticodeVerifierErrorTicketSplit {
            error_without_ticket: Self {
                failure,
                unconsumed_single_use_ticket: None,
            },
            unconsumed_single_use_ticket,
        }
    }

    /// Infallibly lifts `self` into the family [`ArtifactVerifierError`] under `ArtifactVerifierIdentifier::Authenticode`, preserving opaque member-source downcasting and by-move single-use ticket recovery (`S30@v2`).
    #[must_use]
    pub fn into_port_error(self) -> ArtifactVerifierError {
        let disposition = self.pre_effect_disposition();
        let AuthenticodeVerifierErrorTicketSplit {
            error_without_ticket,
            unconsumed_single_use_ticket,
        } = self.split_unconsumed_single_use_ticket();
        ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
            spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                PreEffectMemberSourceErrorParams {
                    disposition,
                    verifier: ArtifactVerifierIdentifier::Authenticode,
                    source: Box::new(error_without_ticket),
                    unconsumed_single_use_ticket,
                },
            ),
        })
    }
}

impl From<AuthenticodeVerifierError> for ArtifactVerifierError {
    fn from(error: AuthenticodeVerifierError) -> Self {
        error.into_port_error()
    }
}
