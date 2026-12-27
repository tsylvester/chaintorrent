//! Thread-safe, uniquely owned `AppleNotarizationVerifierError` confining macOS `Security.framework` and Apple Developer ID notarization errors locally with pre-effect single-use ticket recovery and total lifting into `ArtifactVerifierError` over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`artifact_verifier_port::declaration`], and [`artifact_verifier_port::error`].
//!
//! This folder of `adapter-artifact-verifier-apple-notarization` owns the adapter-local error hierarchy for `ArtifactVerifierIdentifier::AppleNotarization` (`APPLE_NOTARIZATION_VERIFIER_IDENTIFIER` from [`crate::declaration`]), keeping all macOS `Security.framework`, code-signature, and stapled notarization ticket failure details behind repo-owned closed identifiers and numeric bounds without leaking OS or vendor error types across the package boundary (`S30@v2`).
//! Because `APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION` from [`crate::declaration`] is `ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck` (`performs_irreversible_effect() == false`, `refusal_can_follow_own_effect() == false`) with `ZeroInnerFamilies`, every failure raised by this adapter maps deterministically to a `PreEffectArtifactVerifierDisposition` (`ValueRefusal` or `PreEffectFailure` from [`artifact_verifier_port::error`]), admits optional move-only `SingleUseWrapper` recovery from [`boundary_wrappers::single_use_wrapper`], formats secret-free diagnostics rendering only closed identifiers and form descriptors without suggesting verification bypasses (`XA-04`), and lifts infallibly into `ArtifactVerifierError` with intact reference downcasting.
//! All production types and functions in this folder omit `Default`, `Arc`, `Rc`, `tracing`, and `unsafe` and perform zero process-boundary or inner-family calls.
//!
//! Requirements:
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-04`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed domain, failure-category, and `Security.framework` runtime-reason identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, AppleNotarizationErrorAdmissionError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized memory and scrubbed buffers never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `AppleNotarizationErrorDomain` (`AppleNotarizationErrorDomainAdmissionReturn`; `Domain`, `FailureCategory`, `SecurityFrameworkFailureReason`, spellings `"domain"`, `"failure_category"`, `"security_framework_failure_reason"`, wire codes `1_u8..=3_u8`) typing unrecognized-name and invalid-wire-code refusals without holding closed-set names as text.
//!   - `AppleNotarizationFailureCategory` (`AppleNotarizationFailureCategoryAdmissionReturn`; `ArtifactIntegrity`, `PlatformCompatibility`, `SignerLifecycle`, `NotarizationTrust`, `BoundaryContract`, `HostSecurityFramework`, spellings `"artifact_integrity"`, `"platform_compatibility"`, `"signer_lifecycle"`, `"notarization_trust"`, `"boundary_contract"`, `"host_security_framework"`, wire codes `1_u8..=6_u8`), exposing `const fn pre_effect_disposition(self) -> PreEffectArtifactVerifierDisposition` (`ValueRefusal` on `ArtifactIntegrity`, `PlatformCompatibility`, `SignerLifecycle`, `NotarizationTrust`, and `BoundaryContract`; `PreEffectFailure` on `HostSecurityFramework`), `const fn disposition(self) -> ArtifactVerifierDisposition`, and `const fn recovery_action(self) -> ArtifactVerifierRecoveryAction` (`FetchAuthenticCompatibleArtifact` on `ValueRefusal`; `VerifyConfigurationAndRetry` on `PreEffectFailure`).
//!   - `SecurityFrameworkFailureReason` (`SecurityFrameworkFailureReasonAdmissionReturn`; `CodeSignatureApiRejected`, `NotarizationTicketApiRejected`, `TrustEvaluationUnavailable`, `VerificationDeadlineExceeded`, spellings `"code_signature_api_rejected"`, `"notarization_ticket_api_rejected"`, `"trust_evaluation_unavailable"`, `"verification_deadline_exceeded"`, wire codes `1_u8..=4_u8`) confining macOS `Security.framework` and notarization runtime boundary failures to closed repo-owned classifications (`S30@v2`, `XA-04`).
//!   - Rationale: deriving `PreEffectArtifactVerifierDisposition` and `ArtifactVerifierRecoveryAction` strictly from `AppleNotarizationFailureCategory` makes inconsistent `(detail, disposition)` pairs and unreachable `SettledPostEffectFailure` / `AmbiguousInFlightFailure` arms unrepresentable on a `NonIrreversiblePreExecutionCheck` adapter.
//! - Closed failure-detail sum `AppleNotarizationFailureDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, zero production `Default`, holding zero Apple SDK handles, zero raw secret bytes, and zero untrusted free-form strings):
//!   - Artifact integrity and pre-execution ceiling refusals (`SI-04@v2`, `AppleNotarizationFailureCategory::ArtifactIntegrity`, `ValueRefusal`): `ArtifactSha512DigestMismatch`, `ArtifactByteLengthExceedsCeiling { max_bytes: u64, actual_bytes: u64 }`, `SignatureBundleExceedsCeiling { max_bytes: usize, actual_bytes: usize }`, `NotarizationTicketExceedsCeiling { max_bytes: usize, actual_bytes: usize }`, `MalformedAppleNotarizedTicket`, `MalformedStapledNotarizationReceipt`, and `ProvenanceBundleDigestMismatch`.
//!   - Host platform compatibility and release-floor refusals (`IC-02`, `AppleNotarizationFailureCategory::PlatformCompatibility`, `ValueRefusal`): `UnsupportedTargetOs { target_os: ArtifactTargetOs }`, `UnsupportedTargetArchitecture { target_arch: ArtifactTargetArchitecture }`, `ArtifactRoleMismatch { expected_role: NativeArtifactRole, actual_role: NativeArtifactRole }`, `UpdateChannelMismatch { expected_channel: ArtifactUpdateChannel, actual_channel: ArtifactUpdateChannel }`, `ReleaseVersionDowngradeRefused { installed_floor: ArtifactReleaseVersion, candidate_version: ArtifactReleaseVersion, policy: DowngradeComparisonPolicy }`, and `CompatibilitySuiteDigestMismatch` over [`artifact_verifier_port::declaration`].
//!   - Signing-key lifecycle and rotation-anchor refusals (`XA-08@v2`, `AppleNotarizationFailureCategory::SignerLifecycle`, `ValueRefusal`): `UntrustedSignerKey`, `SignerKeyRevoked`, `SignerTimestampRejected { decision: SignerTimestampDecision }`, `SignerCommitmentMismatch`, and `RotationAnchorPolicyUnsatisfied { required_policy: RotationAnchorRequirement }` over [`artifact_verifier_port::declaration`].
//!   - Apple Developer ID and stapled notarization trust refusals (`S30@v2`, `AppleNotarizationFailureCategory::NotarizationTrust`, `ValueRefusal`): `UnexpectedSignedBundleForm { actual_form: SignedArtifactBundleFormDescriptor }`, `UnexpectedProvenanceForm { actual_form: ArtifactProvenanceFormDescriptor }`, `DeveloperIdSignatureInvalid`, `StapledNotarizationTicketInvalid`, and `SingleUseTicketPolicyUnsatisfied { required_policy: SingleUseTicketRequirement }`.
//!   - Boundary and wrapper contract refusals (`XA-04`, `S30@v2`, `AppleNotarizationFailureCategory::BoundaryContract`, `ValueRefusal`): `DeclarationBoundary(ArtifactVerifierDeclarationError)` from [`artifact_verifier_port::declaration`], `IdempotencyPrimitive(IdempotencyPrimitiveError)` from [`boundary_wrappers::idempotency_primitives`], `SecretWrapper(SecretWrapperError)` from [`boundary_wrappers::secret_wrapper`], and `SingleUseWrapper(SingleUseWrapperError)` from [`boundary_wrappers::single_use_wrapper`].
//!   - Local `Security.framework` runtime boundary failures (`S30@v2`, `XA-04`, `AppleNotarizationFailureCategory::HostSecurityFramework`, `PreEffectFailure`): `SecurityFrameworkBoundary { reason: SecurityFrameworkFailureReason, os_status: Option<i32> }` carrying only the closed local classification and optional numeric `OSStatus` code.
//!   - Exposes `pub const fn category(&self) -> AppleNotarizationFailureCategory`, `pub const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition`, `pub const fn disposition(&self) -> ArtifactVerifierDisposition`, `pub const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction`, and `pub fn inner_source(&self) -> Option<&(dyn std::error::Error + 'static)>` (returning `Some` exclusively on `DeclarationBoundary`, `IdempotencyPrimitive`, `SecretWrapper`, and `SingleUseWrapper`, and `None` on all other variants).
//! - Uniquely owned move-only adapter member error `AppleNotarizationVerifierError` (`!Clone`, `!Copy`, `PartialEq`, `Eq`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero production `Default`, zero `Arc`/`Rc`, zero raw secret bytes):
//!   - Holds private `detail: AppleNotarizationFailureDetail` and private `unconsumed_single_use_ticket: Option<SingleUseWrapper>` from [`boundary_wrappers::single_use_wrapper`].
//!   - Parameter struct `AppleNotarizationVerifierErrorParams` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, zero production `Default`; `pub detail: AppleNotarizationFailureDetail`, `pub unconsumed_single_use_ticket: Option<SingleUseWrapper>`).
//!   - Infallible constructors `pub fn from_detail(params: AppleNotarizationVerifierErrorParams) -> Self` and `pub fn without_ticket(detail: AppleNotarizationFailureDetail) -> Self` (infallible because every `AppleNotarizationFailureDetail` carries a `PreEffectArtifactVerifierDisposition`, so optional `SingleUseWrapper` attachment has zero invalid combinations).
//!   - Non-consuming inspection accessors: `pub const fn verifier(&self) -> ArtifactVerifierIdentifier` (`APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`), `pub const fn target_os(&self) -> ArtifactTargetOs` (`APPLE_NOTARIZATION_TARGET_OS`), `pub const fn detail(&self) -> &AppleNotarizationFailureDetail`, `pub const fn category(&self) -> AppleNotarizationFailureCategory`, `pub const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition`, `pub const fn disposition(&self) -> ArtifactVerifierDisposition`, `pub const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction`, `pub fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper>`, and `pub fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>`.
//!   - Consuming single-use move recovery and total family-error lifting:
//!     - `AppleNotarizationVerifierErrorTicketSplit` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero production `Default`; `pub error_without_ticket: AppleNotarizationVerifierError`, `pub unconsumed_single_use_ticket: Option<SingleUseWrapper>`).
//!     - `pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>` and `pub fn split_unconsumed_single_use_ticket(self) -> AppleNotarizationVerifierErrorTicketSplit`.
//!     - `pub fn into_artifact_verifier_error(self) -> ArtifactVerifierError` and `impl From<AppleNotarizationVerifierError> for ArtifactVerifierError`: splits out any `unconsumed_single_use_ticket`, boxes the ticket-free `AppleNotarizationVerifierError` as the opaque `source`, and delegates infallibly to `ArtifactVerifierError::from_validated` with `ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource` from [`artifact_verifier_port::error`], preserving `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`, exact `PreEffectArtifactVerifierDisposition`, reference downcasting via `ArtifactVerifierError::downcast_member_source_ref::<AppleNotarizationVerifierError>()`, and by-value move recovery of `SingleUseWrapper`.
//!   - Outer `PartialEq` and `Eq`: compares `detail` by value and `unconsumed_single_use_ticket` via `SingleUseWrapper`'s constant-time form-and-content `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<SingleUseFormDescriptor>` otherwise so production builds never compare raw secret or single-use payload bytes.
//!   - Secret-free `Debug`, `Display`, and `std::error::Error`: renders `adapter-artifact-verifier-apple-notarization`, `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER.name()`, `category().name()`, `disposition().name()`, `recovery_action().name()`, closed `detail` diagnostics, and `SingleUseFormDescriptor` metadata alone (including `SecretFormDescriptor` metadata from [`boundary_wrappers::secret_wrapper`] on secret-backed verification tickets without ever reading or emitting raw secret or public single-use payload bytes, `XA-04`), while `std::error::Error::source` delegates to `self.detail.inner_source()`.
//! - Boundary identifier-admission error `AppleNotarizationErrorAdmissionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero production `Default`; `UnrecognizedIdentifierName { domain: AppleNotarizationErrorDomain, unrecognized_name: String }`, `InvalidWireCode { domain: AppleNotarizationErrorDomain, wire_code: u8 }`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and `build_*` builders reusing `build_single_use_wrapper` and `build_public_single_use_wrapper` from [`boundary_wrappers::single_use_wrapper`] and `build_secret_wrapper` from [`boundary_wrappers::secret_wrapper`]: `AppleNotarizationVerifierErrorParamsOverrides`, `build_apple_notarization_verifier_error_params`, `AppleNotarizationVerifierErrorOverrides`, `build_apple_notarization_verifier_error`, `AppleNotarizationVerifierErrorTicketSplitOverrides`, and `build_apple_notarization_verifier_error_ticket_split`.
//!
//! Branches (canonical `Ord`, `ALL`, and `BTreeSet` ordering across `AppleNotarizationErrorDomain`, `AppleNotarizationFailureCategory`, and `SecurityFrameworkFailureReason`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `AppleNotarizationErrorDomain`, `AppleNotarizationFailureCategory`, and `SecurityFrameworkFailureReason` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` and `wire_code` (`1_u8..=N_u8`) order. Dependency: `Ord::cmp` and `<ClosedSet>::wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes.
//!
//! Branches (`name` across `AppleNotarizationErrorDomain`, `AppleNotarizationFailureCategory`, and `SecurityFrameworkFailureReason`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed identifier variant is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across `AppleNotarizationErrorDomain`, `AppleNotarizationFailureCategory`, and `SecurityFrameworkFailureReason`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target closed set's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` locates the unique variant owning `name`. Dependency: `<ClosedSet>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed set's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed. Dependency: `<ClosedSet>::name`.
//!   Outcome: returns `Err(AppleNotarizationErrorAdmissionError::UnrecognizedIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code` across `AppleNotarizationErrorDomain`, `AppleNotarizationFailureCategory`, and `SecurityFrameworkFailureReason`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed identifier variant is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved against zeroed memory and scrubbed buffers). Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`try_from_wire_code` and `TryFrom<u8>` across `AppleNotarizationErrorDomain`, `AppleNotarizationFailureCategory`, and `SecurityFrameworkFailureReason`):
//! - `BRANCH-WIRE-CODE-ADMIT-KNOWN`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target closed set's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: `<ClosedSet>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-WIRE-CODE-REFUSE-UNKNOWN`: Condition: boundary `wire_code` matches no variant in the target closed set's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary admission fails closed on unrecognized `u8` wire code. Dependency: `<ClosedSet>::wire_code`.
//!   Outcome: returns `Err(AppleNotarizationErrorAdmissionError::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`AppleNotarizationFailureCategory::pre_effect_disposition`, `AppleNotarizationFailureCategory::disposition`, and `AppleNotarizationFailureCategory::recovery_action`):
//! - `BRANCH-CATEGORY-VALUE-REFUSAL`: Condition: `self` is `ArtifactIntegrity`, `PlatformCompatibility`, `SignerLifecycle`, `NotarizationTrust`, or `BoundaryContract`.
//!   Decision: exhaustive `match` classifies deterministic artifact, platform, key-lifecycle, notarization-trust, and boundary-contract refusals as `PreEffectArtifactVerifierDisposition::ValueRefusal`, widening via `into_disposition()` to `ArtifactVerifierDisposition::ValueRefusal` and mapping to `ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `PreEffectArtifactVerifierDisposition::into_disposition` from [`artifact_verifier_port::error`].
//!   Outcome: returns `PreEffectArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierDisposition::ValueRefusal`, and `ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact`.
//! - `BRANCH-CATEGORY-PRE-EFFECT-FAILURE`: Condition: `self` is `HostSecurityFramework`.
//!   Decision: exhaustive `match` classifies local macOS `Security.framework` or notarization runtime boundary failures as `PreEffectArtifactVerifierDisposition::PreEffectFailure`, widening via `into_disposition()` to `ArtifactVerifierDisposition::PreEffectFailure` and mapping to `ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry` (`XA-04`, `S30@v2`).
//!   Dependency: `PreEffectArtifactVerifierDisposition::into_disposition` from [`artifact_verifier_port::error`].
//!   Outcome: returns `PreEffectArtifactVerifierDisposition::PreEffectFailure`, `ArtifactVerifierDisposition::PreEffectFailure`, and `ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry`.
//!
//! Branches (`AppleNotarizationFailureDetail::category`, `pre_effect_disposition`, `disposition`, `recovery_action`, and `inner_source`):
//! - `BRANCH-DETAIL-INTEGRITY-PLATFORM-LIFECYCLE-TRUST`: Condition: `self` is any `ArtifactIntegrity` (`SI-04@v2`), `PlatformCompatibility` (`IC-02`), `SignerLifecycle` (`XA-08@v2`), or `NotarizationTrust` (`S30@v2`) variant.
//!   Decision: exhaustive `match` maps the variant to its owning `AppleNotarizationFailureCategory`, delegates disposition and recovery action through `category()`, and returns `None` from `inner_source()` because no wrapped inner error exists.
//!   Dependency: `AppleNotarizationFailureCategory::pre_effect_disposition`, `AppleNotarizationFailureCategory::disposition`, and `AppleNotarizationFailureCategory::recovery_action`.
//!   Outcome: returns the owning category, `ValueRefusal`, `FetchAuthenticCompatibleArtifact`, and `None` for `inner_source()`.
//! - `BRANCH-DETAIL-BOUNDARY-CONTRACT-WITH-SOURCE`: Condition: `self` is `DeclarationBoundary(err)`, `IdempotencyPrimitive(err)`, `SecretWrapper(err)`, or `SingleUseWrapper(err)`.
//!   Decision: exhaustive `match` classifies the variant under `AppleNotarizationFailureCategory::BoundaryContract` (`ValueRefusal`, `FetchAuthenticCompatibleArtifact`) and exposes `Some(err)` from `inner_source()` for standard error-chain traversal (`XA-04`, `S30@v2`).
//!   Dependency: `AppleNotarizationFailureCategory::pre_effect_disposition`, `AppleNotarizationFailureCategory::disposition`, and `AppleNotarizationFailureCategory::recovery_action`.
//!   Outcome: returns `BoundaryContract`, `ValueRefusal`, `FetchAuthenticCompatibleArtifact`, and `Some(err)` from `inner_source()`.
//! - `BRANCH-DETAIL-SECURITY-FRAMEWORK-BOUNDARY`: Condition: `self` is `SecurityFrameworkBoundary { reason, os_status }`.
//!   Decision: exhaustive `match` classifies the local OS runtime boundary failure under `AppleNotarizationFailureCategory::HostSecurityFramework` (`PreEffectFailure`, `VerifyConfigurationAndRetry`) without leaking any Apple SDK handle and returns `None` from `inner_source()` (`XA-04`, `S30@v2`).
//!   Dependency: `AppleNotarizationFailureCategory::pre_effect_disposition`, `AppleNotarizationFailureCategory::disposition`, and `AppleNotarizationFailureCategory::recovery_action`.
//!   Outcome: returns `HostSecurityFramework`, `PreEffectFailure`, `VerifyConfigurationAndRetry`, and `None` for `inner_source()`.
//!
//! Branches (`AppleNotarizationVerifierError::from_detail`, `AppleNotarizationVerifierError::without_ticket`, and non-consuming inspection accessors):
//! - `BRANCH-ERROR-CONSTRUCT-WITH-TICKET`: Condition: `from_detail(params)` is invoked with `params.unconsumed_single_use_ticket` equal to `Some(ticket)`.
//!   Decision: moves `params.detail` and `Some(ticket)` into uniquely owned private fields with zero runtime validation or cloning, exposing `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER` (`verifier()`), `APPLE_NOTARIZATION_TARGET_OS` (`target_os()`), `detail()`, `category()`, `pre_effect_disposition()`, `disposition()`, `recovery_action()`, `Some(&ticket)` from `unconsumed_single_use_ticket()`, and `Some(ticket.form_descriptor())` from `unconsumed_single_use_ticket_form()`.
//!   Dependency: `AppleNotarizationFailureDetail::category`, `pre_effect_disposition`, `disposition`, `recovery_action`, and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `AppleNotarizationVerifierError` holding the moved `SingleUseWrapper` and exact derived disposition and recovery action.
//! - `BRANCH-ERROR-CONSTRUCT-WITHOUT-TICKET`: Condition: `from_detail(params)` is invoked with `params.unconsumed_single_use_ticket` equal to `None`, or `without_ticket(detail)` is invoked.
//!   Decision: seals `detail` with `unconsumed_single_use_ticket: None` and delegates all inspection accessors to `detail` and static constants from [`crate::declaration`].
//!   Dependency: `AppleNotarizationFailureDetail::category`, `pre_effect_disposition`, `disposition`, and `recovery_action`.
//!   Outcome: returns `AppleNotarizationVerifierError` reporting `None` from `unconsumed_single_use_ticket()` and `unconsumed_single_use_ticket_form()`.
//!
//! Branches (`AppleNotarizationVerifierError::into_unconsumed_single_use_ticket` and `AppleNotarizationVerifierError::split_unconsumed_single_use_ticket`):
//! - `BRANCH-EXTRACT-TICKET-PRESENT`: Condition: `self` carries `unconsumed_single_use_ticket: Some(ticket)`.
//!   Decision: moves `ticket` out by value (and on `split_unconsumed_single_use_ticket`, retains `error_without_ticket` with unchanged `detail` and `unconsumed_single_use_ticket: None`, `XA-04`). Dependency: none.
//!   Outcome: returns `Some(SingleUseWrapper)` from `into_unconsumed_single_use_ticket` and `AppleNotarizationVerifierErrorTicketSplit { error_without_ticket, unconsumed_single_use_ticket: Some(ticket) }` from `split_unconsumed_single_use_ticket`.
//! - `BRANCH-EXTRACT-TICKET-ABSENT`: Condition: `self` carries `unconsumed_single_use_ticket: None`.
//!   Decision: consumes `self` without synthesizing or defaulting any single-use wrapper. Dependency: none.
//!   Outcome: returns `None` from `into_unconsumed_single_use_ticket` and `AppleNotarizationVerifierErrorTicketSplit { error_without_ticket, unconsumed_single_use_ticket: None }` from `split_unconsumed_single_use_ticket`.
//!
//! Branches (`AppleNotarizationVerifierError::into_artifact_verifier_error` and `From<AppleNotarizationVerifierError> for ArtifactVerifierError`):
//! - `BRANCH-LIFT-TO-FAMILY-ERROR-WITH-TICKET`: Condition: `self` carries `Some(ticket)` and any `AppleNotarizationFailureDetail` (`ValueRefusal` or `PreEffectFailure`).
//!   Decision: splits `self` via `split_unconsumed_single_use_ticket`, reads `error_without_ticket.pre_effect_disposition()`, boxes `error_without_ticket` as the uniquely owned opaque `source`, and delegates infallibly to `ArtifactVerifierError::from_validated` with `ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource` bound to `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `AppleNotarizationVerifierError::split_unconsumed_single_use_ticket`, `AppleNotarizationVerifierError::pre_effect_disposition`, and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`].
//!   Outcome: returns `ArtifactVerifierError` whose `verifier() == Some(APPLE_NOTARIZATION_VERIFIER_IDENTIFIER)`, `disposition()` and `recovery_action()` match `self`, `downcast_member_source_ref::<AppleNotarizationVerifierError>()` returns `Some(&error_without_ticket)`, and `into_unconsumed_single_use_ticket()` recovers `Some(ticket)` by move.
//! - `BRANCH-LIFT-TO-FAMILY-ERROR-WITHOUT-TICKET`: Condition: `self` carries `unconsumed_single_use_ticket: None` and any `AppleNotarizationFailureDetail` (`ValueRefusal` or `PreEffectFailure`).
//!   Decision: splits `self` via `split_unconsumed_single_use_ticket`, boxes `error_without_ticket` as the opaque `source`, and delegates infallibly to `ArtifactVerifierError::from_validated` with `unconsumed_single_use_ticket: None` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `AppleNotarizationVerifierError::split_unconsumed_single_use_ticket`, `AppleNotarizationVerifierError::pre_effect_disposition`, and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`].
//!   Outcome: returns `ArtifactVerifierError` with `unconsumed_single_use_ticket() == None` and intact `downcast_member_source_ref::<AppleNotarizationVerifierError>()`.
//!
//! Branches (`AppleNotarizationVerifierError::eq` for `PartialEq` and `Eq`):
//! - `BRANCH-ERROR-EQUALITY-DETAIL-AND-TICKET`: Condition: two `AppleNotarizationVerifierError` values are compared via `==`.
//!   Decision: compares `self.detail == other.detail` and compares `self.unconsumed_single_use_ticket` against `other.unconsumed_single_use_ticket` via `SingleUseWrapper::eq` (constant-time form-and-content equality) under `#[cfg(any(test, feature = "test-support"))]` or via `SingleUseWrapper::form_descriptor` equality otherwise so production code never compares raw secret or single-use bytes.
//!   Dependency: `AppleNotarizationFailureDetail::eq` and `SingleUseWrapper` equality / `form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true` if and only if both `detail` and `unconsumed_single_use_ticket` match under the active build configuration's comparison rule.
//!
//! Branches (`Debug`, `Display`, and `std::error::Error::source` across `AppleNotarizationVerifierError`, `AppleNotarizationFailureDetail`, and `AppleNotarizationErrorAdmissionError`):
//! - `BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-WITH-INNER`: Condition: `AppleNotarizationVerifierError` holding a `BoundaryContract` detail (`DeclarationBoundary`, `IdempotencyPrimitive`, `SecretWrapper`, or `SingleUseWrapper`, with or without a `SingleUseWrapper` ticket) is formatted via `Debug` or `Display` or queried via `std::error::Error::source`.
//!   Decision: emits secret-free diagnostic text carrying `adapter-artifact-verifier-apple-notarization`, `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER.name()`, `category().name()`, `disposition().name()`, `recovery_action().name()`, the wrapped boundary error's diagnostic display, and `SingleUseFormDescriptor` metadata alone (never reading or emitting raw secret or public single-use payload bytes, `XA-04`), and returns `Some(inner)` from `std::error::Error::source`.
//!   Dependency: `ArtifactVerifierIdentifier::name` from [`artifact_verifier_port::declaration`], `ArtifactVerifierDisposition::name` and `ArtifactVerifierRecoveryAction::name` from [`artifact_verifier_port::error`], `AppleNotarizationFailureCategory::name`, `AppleNotarizationFailureDetail::inner_source`, and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free `Debug`/`Display` output with zero verification-bypass suggestions and returns `Some(inner)` from `std::error::Error::source`.
//! - `BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-LOCAL-AND-ADMISSION`: Condition: `AppleNotarizationVerifierError` holding any non-`BoundaryContract` detail (`ArtifactIntegrity`, `PlatformCompatibility`, `SignerLifecycle`, `NotarizationTrust`, or `HostSecurityFramework`, with or without a `SingleUseWrapper` ticket), `AppleNotarizationFailureDetail`, or `AppleNotarizationErrorAdmissionError` is formatted via `Debug` or `Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats closed identifiers, numeric ceilings/versions, optional `os_status` integer, safe `ArtifactVerifierRecoveryAction::name`, and `SingleUseFormDescriptor` metadata alone (rendering `SecretFormDescriptor` metadata via [`boundary_wrappers::secret_wrapper`] without raw bytes, `XA-04`), returning `None` from `std::error::Error::source`.
//!   Dependency: `<ClosedSet>::name`, `ArtifactVerifierDisposition::name` and `ArtifactVerifierRecoveryAction::name` from [`artifact_verifier_port::error`], and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free `Debug`/`Display` output with zero Apple SDK type leakage and returns `None` from `std::error::Error::source`.

mod error_fmt;
mod error_ops;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_details_and_error;
#[cfg(test)]
mod test_diagnostics_and_lifting;

pub use self::interface::{
    AppleNotarizationErrorAdmissionError, AppleNotarizationErrorDomain,
    AppleNotarizationErrorDomainAdmissionReturn, AppleNotarizationFailureCategory,
    AppleNotarizationFailureCategoryAdmissionReturn, AppleNotarizationFailureDetail,
    AppleNotarizationVerifierError, AppleNotarizationVerifierErrorParams,
    AppleNotarizationVerifierErrorTicketSplit, SecurityFrameworkFailureReason,
    SecurityFrameworkFailureReasonAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AppleNotarizationVerifierErrorOverrides, AppleNotarizationVerifierErrorParamsOverrides,
    AppleNotarizationVerifierErrorTicketSplitOverrides, build_apple_notarization_verifier_error,
    build_apple_notarization_verifier_error_params,
    build_apple_notarization_verifier_error_ticket_split,
};
