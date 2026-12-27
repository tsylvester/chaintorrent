//! Apple Developer ID and stapled notarization `IArtifactVerifierPort` process-boundary adapter verifying macOS native executable, system-installer, and atomic-update signatures, stapled notarization tickets, `SHA-512` digests, monotonic release-version downgrade floors, and signing-key lifecycle rules fail-closed over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`artifact_verifier_port::declaration`], [`artifact_verifier_port::error`], [`artifact_verifier_port::port`], [`artifact_verifier_port::acceptance`], and [`artifact_verifier_port::call`] (verified in `#[cfg(test)]` against `artifact_verifier_port::port_substitute` and `telemetry_capture::capture`).
//!
//! This folder of `adapter-artifact-verifier-apple-notarization` owns the concrete runtime adapter implementing `IArtifactVerifierPort` from [`artifact_verifier_port::port`] for `ArtifactVerifierIdentifier::AppleNotarization` (`APPLE_NOTARIZATION_VERIFIER_IDENTIFIER` from [`crate::declaration`], macOS-only `ArtifactTargetOs::Macos`, `ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`).
//! All macOS `Security.framework` / notarization boundary handles, `serde_json` ticket parsers, `p256` ECDSA and `fips204` `ML-DSA-87` cryptographic verifier types, `sha2` digest state, and `tokio` timeout/retry tasks stay strictly private inside this folder so zero vendor or OS handle crosses the package boundary (`S30@v2`).
//! Every `verify_artifact` invocation runs inside a secret-free direct `tracing` span carrying correlation and closed-set identifiers, emits structured outcome and setting-named deadline/retry/bound events with zero measured durations or timers (`RO-04`, `RO-05@v2`; zero `Instant::now()`, `.elapsed()`, `duration_micros`, `duration_millis`, or `MonotonicSample`), holds zero lock guard or borrowed cell across `.await`, remains cancel-safe, and returns any optional `SingleUseWrapper` ticket from [`boundary_wrappers::single_use_wrapper`] unconsumed by move on every pre-effect refusal or failure (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//! All production types in this folder omit `Default`, `Arc`-shared mutable state across `.await`, `Rc`, and `unsafe`, and take only already-validated `AppleNotarizationMemberDeclaration` values with zero infallible constructors over raw integers.
//!
//! Requirements:
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-04`
//! - `XA-08@v2`
//! - `S30@v2`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Public tracing target constant:
//!   - `APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET: &str` (`"adapter_artifact_verifier_apple_notarization::adapter"`), used by every span and event emitted by this folder and targeted in `#[cfg(test)]` exclusively through `telemetry_capture::capture`.
//! - Adapter construction parameter, four-slot standalone constructor, and owned adapter object (`Send + Sync + 'static`, omitting production `Default`):
//!   - `AppleNotarizationVerifierAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`), carrying `pub member_declaration: AppleNotarizationMemberDeclaration` from [`crate::declaration`].
//!   - `AppleNotarizationVerifierConstructionDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless with `pub const fn empty() -> Self` and zero production `Default` — `APPLE_NOTARIZATION_INNER_SELECTION_POLICY` is `ZeroInnerFamilies`).
//!   - `AppleNotarizationVerifierConstructionParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless with `pub const fn empty() -> Self` and zero production `Default`).
//!   - `AppleNotarizationVerifierConstructionPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`), carrying `pub member_declaration: AppleNotarizationMemberDeclaration`.
//!   - `AppleNotarizationVerifierConstructionReturn` (`AppleNotarizationVerifierAdapter`, infallible because `AppleNotarizationMemberDeclaration` already seals validated `AppleNotarizationVerifierSettings` from [`crate::settings`] beside the canonical static macOS-only `ArtifactVerifierDeclaration`).
//!   - `AppleNotarizationVerifierConstructionFn` (`fn(&AppleNotarizationVerifierConstructionDeps, AppleNotarizationVerifierConstructionParams, AppleNotarizationVerifierConstructionPayload) -> AppleNotarizationVerifierConstructionReturn`) and `pub fn build_apple_notarization_verifier_adapter(deps: &AppleNotarizationVerifierConstructionDeps, params: AppleNotarizationVerifierConstructionParams, payload: AppleNotarizationVerifierConstructionPayload) -> AppleNotarizationVerifierConstructionReturn`.
//!   - `AppleNotarizationVerifierAdapter` (`!Clone`, `!Copy`, manual secret-free `Debug`, `Send + Sync + 'static`, zero production `Default`, implementing `IArtifactVerifierPort` from [`artifact_verifier_port::port`]):
//!     - Holds private `member_declaration: AppleNotarizationMemberDeclaration` and a private `Send + Sync` Apple Developer ID / `Security.framework` verification backend (never exposed publicly, keeping all OS and cryptographic library types strictly private).
//!     - Infallible validated constructor `pub fn from_member_declaration(params: AppleNotarizationVerifierAdapterParams) -> Self`, binding the validated member declaration to the production cryptographic and process-boundary verification backend with zero raw-integer parameters and zero unreachable error paths.
//!     - Read-only inspection accessors: `pub const fn identifier(&self) -> ArtifactVerifierIdentifier` (`APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`), `pub const fn target_os(&self) -> ArtifactTargetOs` (`APPLE_NOTARIZATION_TARGET_OS`), `pub const fn member_declaration(&self) -> &AppleNotarizationMemberDeclaration`, `pub const fn declaration(&self) -> &ArtifactVerifierDeclaration`, and `pub const fn settings(&self) -> &AppleNotarizationVerifierSettings`.
//!     - Manual `Debug` formats `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER.name()`, `APPLE_NOTARIZATION_TARGET_OS.name()`, and non-secret `AppleNotarizationVerifierSettings` / `ArtifactVerifierDeclaration` metadata without exposing backend internals or raw secret bytes (`XA-04`).
//! - Private Apple Developer ID ticket, stapled notarization receipt, cryptographic verification, and bounded deadline/retry execution model (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`):
//!   - Pre-parse byte ceilings enforce the stricter of `params.plan_params` and `self.settings()` (`min(plan.max_artifact_bytes(), settings.max_artifact_bytes())`, `min(plan.max_signature_bundle_bytes(), settings.max_signature_bundle_bytes())`, and `min(plan.max_provenance_payload_bytes(), settings.max_notarization_receipt_bytes())`) ahead of parsing `signature_bundle_bytes` or `provenance_payload_bytes`.
//!   - Private ticket and stapled-receipt decoding enforces `settings.trusted_root_id()`, `settings.stapled_ticket_policy()` (`StapledOnly` or `HardenedRuntime`), `settings.min_notarization_ticket_version()`, and `settings.max_certificate_chain_depth()`, verifies `SHA-512` artifact and provenance bundle-digest bindings in constant time via `sha2` and `subtle::ConstantTimeEq`, verifies Apple Developer ID signatures (`p256` ECDSA / `fips204` `ML-DSA-87`) and optional `RotationGuardedMlDsa87` `PqKeyCommitment` self-signatures (`fips204`), and zeroizes transient cryptographic scratch buffers via `zeroize`.
//!   - Process-boundary verification runs off async worker threads via `tokio::task::spawn_blocking` bounded by `tokio::time::timeout` at `settings.call_deadline_millis()`, holding zero lock guard or borrowed cell across `.await`.
//!   - Transient `SecurityFrameworkFailureReason` failures (`TrustEvaluationUnavailable` and `VerificationDeadlineExceeded`) retry up to `settings.max_retry_attempts()` with deterministic exponential backoff clamped to `settings.retry_initial_backoff_millis()..=settings.retry_max_backoff_millis()` and deterministic jitter within `settings.retry_jitter_ratio_bps()` seeded from non-secret `execution_context.input_fingerprint().as_bytes()` (zero wall-clock or `Instant::now()` calls). Non-transient `CodeSignatureApiRejected` and `NotarizationTicketApiRejected` failures fail immediately without retrying.
//!   - Rationale: seeding retry jitter from `InputFingerprint` bytes and computing `verified_at_unix_millis` deterministically from `max(provenance_view.signed_at_unix_millis, execution_key.issued_at_unix_millis())` keeps verification and retry schedules deterministic across replays while obeying the zero-duration and zero-wall-clock adapter invariant (`RO-04`, `RO-05@v2`).
//! - Required adapter instrumentation (`RO-04`, `RO-05@v2`, zero measured durations):
//!   - Every `IArtifactVerifierPort::verify_artifact` invocation runs inside a `tracing::info_span!` (target `APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET`) carrying non-secret `verifier`, `execution_scope`, `target_os`, `target_arch`, `artifact_role`, `update_channel`, `bundle_form`, `provenance_form`, and optional `single_use_ticket_form` (rendering `SecretWrapper` / `SingleUseWrapper` strictly by closed `SingleUseFormDescriptor` / `SecretFormDescriptor` metadata, never raw bytes).
//!   - Every outcome emits a structured `tracing` event inside that span carrying `outcome`, and on refusal/failure carrying `disposition`, `refusal_detail` (or closed `failure_category`), and `recovery_action` as canonical `.name()` spellings.
//!   - Every reached setting bound (`max_artifact_bytes`, `max_signature_bundle_bytes`, `max_notarization_receipt_bytes`, `max_trusted_signer_keys`, `max_certificate_chain_depth`, `min_notarization_ticket_version`, `stapled_ticket_policy`, `historical_signer_policy`), elapsed deadline (`call_deadline_millis`), and retry (`max_retry_attempts`, `retry_initial_backoff_millis`, `retry_max_backoff_millis`, `retry_jitter_ratio_bps`) emits a structured `tracing` event naming the governing setting.
//!   - Zero `Instant::now()`, `.elapsed()`, `duration_micros`, `duration_millis`, or `MonotonicSample` exists anywhere in this folder; the collector timestamps spans and events and readers compute durations.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Closed test-backend fault-injection configuration `AppleNotarizationTestBackendMode` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Operational`, `TransientThenOperational { fail_attempts: u8, reason: SecurityFrameworkFailureReason }`, `PermanentSecurityFrameworkFailure { reason: SecurityFrameworkFailureReason, os_status: Option<i32> }`) and deterministic signed-artifact/notarization-ticket fixture minting helpers (`AppleNotarizationTestFixtureParams`, `AppleNotarizationTestFixture`, `build_apple_notarization_test_fixture`) over private `p256`/`fips204`/`sha2` signing so unit tests and upstream contract runners exercise real cryptographic verification, retries, deadlines, and outer-edge `PreEffectFailure` deterministically on Linux, macOS, and Windows.
//!   - Owned-object `Overrides` structs and `build_*` builders reusing `build_apple_notarization_member_declaration` from [`crate::declaration`]: `AppleNotarizationVerifierAdapterParamsOverrides`, `build_apple_notarization_verifier_adapter_params`, `AppleNotarizationVerifierConstructionDepsOverrides`, `build_apple_notarization_verifier_construction_deps`, `AppleNotarizationVerifierConstructionParamsOverrides`, `build_apple_notarization_verifier_construction_params`, `AppleNotarizationVerifierConstructionPayloadOverrides`, `build_apple_notarization_verifier_construction_payload`, `AppleNotarizationVerifierAdapterOverrides`, `build_apple_notarization_verifier_adapter_instance`, and standalone function mock `mock_build_apple_notarization_verifier_adapter` (`AppleNotarizationVerifierConstructionFn`).
//!   - In `#[cfg(test)]`, unit and contract test suites execute `run_artifact_verifier_producer_contract` and `run_artifact_verifier_consumer_contract` from [`artifact_verifier_port::call`], `run_artifact_verifier_port_contract` from `artifact_verifier_port::port_substitute` (with `KeyFingerprintTrackingExpectation::StatelessAcrossCalls`), and required instrumentation assertions exclusively through `telemetry_capture::capture` (`arm` / `CaptureGuard`) with zero local `tracing::Subscriber` or capture harness.
//!
//! Branches (`AppleNotarizationVerifierAdapter::from_member_declaration`, `build_apple_notarization_verifier_adapter`, accessors, and `Debug`):
//! - `BRANCH-ADAPTER-CONSTRUCT-AND-INSPECT`: Condition: caller constructs `AppleNotarizationVerifierAdapter` via `from_member_declaration(params)` or the four-slot entrypoint `build_apple_notarization_verifier_adapter(&deps, params, payload)` with a validated `AppleNotarizationMemberDeclaration`, queries its read-only accessors, or formats it via `std::fmt::Debug`.
//!   Decision: binds `member_declaration` beside the private verification backend with zero re-validation, zero raw-integer inputs, and zero secret-byte exposure (`IC-02`, `XA-04`, `S30@v2`).
//!   Dependency: `AppleNotarizationMemberDeclaration::declaration` and `AppleNotarizationMemberDeclaration::settings` from [`crate::declaration`].
//!   Outcome: returns `AppleNotarizationVerifierAdapter` exposing `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`, `APPLE_NOTARIZATION_TARGET_OS`, the exact `AppleNotarizationMemberDeclaration`, `ArtifactVerifierDeclaration`, and `AppleNotarizationVerifierSettings`, and secret-free `Debug` output.
//!
//! Branches (`IArtifactVerifierPort::verify_artifact` on `AppleNotarizationVerifierAdapter`):
//! - `BRANCH-VERIFY-REFUSE-UNACCEPTED-SLOT-FORM`: Condition: pre-decode family acceptance `admit_artifact_verifier_composition` over `self.declaration()`, `params.plan_params`, `payload.input.input_forms()`, `payload.execution_context.execution_idempotency_key().scope_kind()`, and `declared_provenance: None` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == Some(offending_slot)`.
//!   Decision: refuses unaccepted slot form descriptor ahead of product receipt decoding, projects `ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot)`, emits a secret-free structured outcome event (`disposition = "value_refusal"`, `refusal_detail = "receipt_form"`, `offending_slot`, `recovery_action`) inside the operation span, and preserves `payload.input.single_use_ticket` unconsumed by move (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `admit_artifact_verifier_composition` from [`artifact_verifier_port::acceptance`], `ArtifactVerifierSlotForm::from_input_forms` and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ValueRefusal`, `ReceiptFormRefusal { verifier: Some(AppleNotarization), slot_form }`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-UNACCEPTED-STAGE-POLICY`: Condition: pre-decode family acceptance `admit_artifact_verifier_composition` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == None` (stage scope, host OS/architecture/role/channel matrix, missing cross-slot relation, or unemitted output attestation mismatch).
//!   Decision: refuses stage-level composition mismatch ahead of product receipt decoding without attributing it to an input slot, emits a secret-free structured outcome event inside the operation span, boxes `composition_refusal` intact as `PreEffectMemberSource` under `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`, and preserves `payload.input.single_use_ticket` unconsumed by move (`IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `admit_artifact_verifier_composition` from [`artifact_verifier_port::acceptance`], `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ValueRefusal`, intact `ArtifactVerifierCompositionRefusal` member source recoverable via `downcast_member_source_ref`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-RECEIPT-DECODE`: Condition: pre-decode acceptance passes, and receipt decoding fails on `SignedArtifactBundle::decode_receipt`, `ArtifactProvenanceBundle::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `HandshakeKeyCommitment::decode_receipt`, `PqKeyCommitment::decode_receipt`, or borrow-only `SingleUseWrapper::inspect_for_receipt`.
//!   Decision: maps the failed receipt decode into its closed `AppleNotarizationFailureDetail` (`DeclarationBoundary`, `CompatibilitySuiteDigestMismatch`, `SignerCommitmentMismatch`, `RotationAnchorPolicyUnsatisfied`, or `SingleUseWrapper`), emits a secret-free structured outcome event inside the operation span, and lifts `AppleNotarizationVerifierError::from_detail` into `ArtifactVerifierError` with `payload.input.single_use_ticket` returned unconsumed by move (`SI-04@v2`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SignedArtifactBundle::decode_receipt` and `ArtifactProvenanceBundle::decode_receipt` from [`artifact_verifier_port::declaration`], `CompatibilitySuiteId::decode_receipt` from [`protocol_products::deployment_identity`], `HandshakeKeyCommitment::decode_receipt` and `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], `AppleNotarizationVerifierError::from_detail` and `into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ValueRefusal`, opaque `AppleNotarizationVerifierError` member source, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-PRE-PARSE-CEILING`: Condition: all input slot receipts decode cleanly, and `bundle_view.artifact_byte_length > min(plan.max_artifact_bytes(), settings.max_artifact_bytes())`, `bundle_view.signature_bundle_bytes.len() > min(plan.max_signature_bundle_bytes(), settings.max_signature_bundle_bytes())`, or `provenance_view.provenance_payload_bytes.len() > min(plan.max_provenance_payload_bytes(), settings.max_notarization_receipt_bytes())`.
//!   Decision: enforces the stricter pre-parse byte ceiling ahead of Apple Developer ID ticket or stapled-receipt parsing, emits a setting-named reached-bound event (`max_artifact_bytes`, `max_signature_bundle_bytes`, or `max_notarization_receipt_bytes`) and outcome event inside the operation span, and lifts `ArtifactByteLengthExceedsCeiling`, `SignatureBundleExceedsCeiling`, or `NotarizationTicketExceedsCeiling` into `ArtifactVerifierError` with unconsumed ticket recovery (`SI-04@v2`, `XA-04`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `AppleNotarizationVerifierSettings` getters from [`crate::settings`], `ArtifactVerifierPlanParams` getters from [`artifact_verifier_port::declaration`], `AppleNotarizationVerifierError::from_detail` and `into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ValueRefusal`, opaque `AppleNotarizationVerifierError` member source, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-PLATFORM-DOWNGRADE-OR-CROSS-SLOT`: Condition: pre-parse byte ceilings hold, and decoded `bundle_view` disagrees with `params.plan_params` (`target_os != Macos` or `!= plan.target_os()`, `target_arch`, `artifact_role`, or `update_channel`), violates `ArtifactReleaseVersion::satisfies_floor` against `installed_version_floor` under `downgrade_policy`, disagrees in constant time (`subtle::ConstantTimeEq`) with `HandshakeKeyCommitmentView` (`signer_scheme` / `signer_key_commitment`), or `provenance_view.compatibility_suite_digest` disagrees in constant time with `CompatibilitySuiteIdView::bytes`.
//!   Decision: fails closed ahead of cryptographic signature verification, emits a secret-free outcome event inside the operation span, and lifts `UnsupportedTargetOs`, `UnsupportedTargetArchitecture`, `ArtifactRoleMismatch`, `UpdateChannelMismatch`, `ReleaseVersionDowngradeRefused`, `SignerCommitmentMismatch`, or `CompatibilitySuiteDigestMismatch` into `ArtifactVerifierError` with unconsumed ticket recovery (`SI-04@v2`, `IC-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `ArtifactReleaseVersion::satisfies_floor` from [`artifact_verifier_port::declaration`], `subtle::ConstantTimeEq`, `AppleNotarizationVerifierError::from_detail` and `into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ValueRefusal`, opaque `AppleNotarizationVerifierError` member source, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-SIGNER-LIFECYCLE-OR-ROTATION`: Condition: platform, downgrade, and cross-slot checks pass, and `params.plan_params.trusted_signers().len() > settings.max_trusted_signer_keys()`, the signer `TrustedSignerKeyId` is absent from `params.plan_params.trusted_signers()`, `SignerKeyTrustRule::evaluate_signing_time(provenance_view.signed_at_unix_millis)` returns `SignerRevoked` (unconditionally refused regardless of `HistoricalSignerPolicy`), returns `PrecedesKeyValidity` / `ExceedsKeyRetirement` / `ZeroSigningTimestamp`, returns `HistoricalWindowAdmitted` while `settings.historical_signer_policy() == HistoricalSignerPolicy::ActiveOnly`, or a present `RotationGuardedMlDsa87` `PqKeyCommitment` fails `ML-DSA-87` self-signature verification (`fips204`).
//!   Decision: enforces signing-key trust, unconditional revocation refusal, historical validity-window policy (emitting setting-named events for `max_trusted_signer_keys` or `historical_signer_policy` when triggered), and post-quantum rotation-anchor verification ahead of attestation emission, lifting `UntrustedSignerKey`, `SignerKeyRevoked`, `SignerTimestampRejected`, or `RotationAnchorPolicyUnsatisfied` into `ArtifactVerifierError` with unconsumed ticket recovery (`XA-08@v2`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `TrustedSignerKeyId::try_new` and `SignerKeyTrustRule::evaluate_signing_time` from [`artifact_verifier_port::declaration`], `AppleNotarizationVerifierSettings::max_trusted_signer_keys` and `historical_signer_policy` from [`crate::settings`], `fips204`, `AppleNotarizationVerifierError::from_detail` and `into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ValueRefusal`, opaque `AppleNotarizationVerifierError` member source, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-TICKET-SIGNATURE-OR-DIGEST`: Condition: signer lifecycle checks pass, and parsing or verifying the private Apple Developer ID signature bundle or stapled notarization receipt fails structure checks, violates `trusted_root_id`, `stapled_ticket_policy` (`HardenedRuntime` / `StapledOnly`), `min_notarization_ticket_version`, or `max_certificate_chain_depth`, fails constant-time `SHA-512` artifact or provenance bundle-digest binding (`sha2` + `subtle::ConstantTimeEq`), or fails Developer ID cryptographic signature or stapled notarization ticket verification (`p256` / `fips204`).
//!   Decision: emits any applicable setting-named bound event (`stapled_ticket_policy`, `min_notarization_ticket_version`, `max_certificate_chain_depth`) and structured outcome event inside the operation span, zeroizes transient scratch buffers (`zeroize`), and lifts `MalformedAppleNotarizedTicket`, `MalformedStapledNotarizationReceipt`, `ArtifactSha512DigestMismatch`, `ProvenanceBundleDigestMismatch`, `DeveloperIdSignatureInvalid`, or `StapledNotarizationTicketInvalid` into `ArtifactVerifierError` with unconsumed ticket recovery (`SI-04@v2`, `XA-04`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `AppleNotarizationVerifierSettings` getters from [`crate::settings`], private Apple notarization backend (`serde_json`, `sha2`, `p256`, `fips204`, `subtle`, `zeroize`), `AppleNotarizationVerifierError::from_detail` and `into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ValueRefusal`, opaque `AppleNotarizationVerifierError` member source, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-HOST-SECURITY-FRAMEWORK`: Condition: process-boundary verification inside `tokio::time::timeout(settings.call_deadline_millis())` over `tokio::task::spawn_blocking` returns a non-transient `HostSecurityFramework` error (`CodeSignatureApiRejected` or `NotarizationTicketApiRejected`), or returns transient `TrustEvaluationUnavailable` / `VerificationDeadlineExceeded` across the initial attempt and all `settings.max_retry_attempts()` deterministic backoff-with-jitter retries.
//!   Decision: emits setting-named deadline (`call_deadline_millis`) and retry (`max_retry_attempts`, `retry_initial_backoff_millis`, `retry_max_backoff_millis`, `retry_jitter_ratio_bps`) events on each elapsed deadline and retry attempt (zero measured durations), holds zero lock guard across `.await`, emits a structured `pre_effect_failure` outcome event inside the operation span, and lifts `AppleNotarizationFailureDetail::SecurityFrameworkBoundary { reason, os_status }` into `ArtifactVerifierError` with unconsumed ticket recovery (`XA-04`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `AppleNotarizationVerifierSettings` deadline/retry getters from [`crate::settings`], `tokio::time::timeout`, `tokio::time::sleep`, `tokio::task::spawn_blocking`, private Apple notarization backend, `AppleNotarizationVerifierError::from_detail` and `into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`PreEffectFailure`, `VerifyConfigurationAndRetry`, opaque `AppleNotarizationVerifierError` member source, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-EMIT-ATTESTATION-AND-COMMIT-TICKET`: Condition: pre-decode acceptance, receipt decoding, pre-parse byte ceilings, platform/downgrade/cross-slot checks, non-revoked signer-lifecycle checks (`Active` or `RetiredHistorical` under `HistoricalSignerPolicy::ValidityWindow`), optional `ML-DSA-87` rotation-anchor verification, and Apple Developer ID signature and stapled notarization ticket verification all succeed (either on the initial attempt or after a bounded transient retry succeeds).
//!   Decision: encodes `VerifiedArtifactAttestation::try_new` under `params.plan_params.expected_output_attestation_form()` (`FreshInstallActivation` or `AtomicUpgradeCutover`) with deterministic `verified_at_unix_millis = max(provenance_view.signed_at_unix_millis, execution_key.issued_at_unix_millis())`; if attestation encoding fails, returns `DeclarationBoundary` with any ticket unconsumed; otherwise commits any `Some(ticket)` once via `SingleUseWrapper::commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })` (returning `SingleUseWrapper` with unconsumed ticket if commit fails), emits a secret-free structured verified outcome event inside the operation span, and returns `Ok(ArtifactVerifierOutput)` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `VerifiedArtifactAttestation::try_new` from [`artifact_verifier_port::declaration`], `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`], `AppleNotarizationVerifierError::from_detail` and `into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Ok(ArtifactVerifierOutput { verified_attestation, single_use_commit_receipt })` (or `Err(ArtifactVerifierError)` with unconsumed ticket recovery if encoding or commit fails).

mod crypto;
mod crypto_ticket;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_policy_and_lifecycle;
#[cfg(test)]
mod test_verify_and_telemetry;
mod verify;
mod verify_checks;

use std::fmt::{Debug, Formatter};

use artifact_verifier_port::declaration::{
    ArtifactTargetOs, ArtifactVerifierDeclaration, ArtifactVerifierIdentifier,
};
use artifact_verifier_port::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    IArtifactVerifierPort,
};

use crate::declaration::{
    APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
    AppleNotarizationMemberDeclaration,
};
use crate::settings::AppleNotarizationVerifierSettings;

pub use self::interface::{
    APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET, AppleNotarizationVerifierAdapter,
    AppleNotarizationVerifierAdapterParams, AppleNotarizationVerifierConstructionDeps,
    AppleNotarizationVerifierConstructionFn, AppleNotarizationVerifierConstructionParams,
    AppleNotarizationVerifierConstructionPayload, AppleNotarizationVerifierConstructionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    AppleNotarizationTestBackendMode, AppleNotarizationTestFixture,
    AppleNotarizationTestFixtureParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AppleNotarizationVerifierAdapterOverrides, AppleNotarizationVerifierAdapterParamsOverrides,
    AppleNotarizationVerifierConstructionDepsOverrides,
    AppleNotarizationVerifierConstructionParamsOverrides,
    AppleNotarizationVerifierConstructionPayloadOverrides, build_apple_notarization_test_fixture,
    build_apple_notarization_verifier_adapter_instance,
    build_apple_notarization_verifier_adapter_params,
    build_apple_notarization_verifier_construction_deps,
    build_apple_notarization_verifier_construction_params,
    build_apple_notarization_verifier_construction_payload,
    mock_build_apple_notarization_verifier_adapter,
};

use self::interface::AppleNotarizationBackend;
use self::verify::verify_artifact_impl;

impl AppleNotarizationVerifierConstructionDeps {
    /// Constructs the fieldless dependencies slot for [`build_apple_notarization_verifier_adapter`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

impl AppleNotarizationVerifierConstructionParams {
    /// Constructs the fieldless parameters slot for [`build_apple_notarization_verifier_adapter`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

impl AppleNotarizationVerifierAdapter {
    /// Infallibly binds an already-validated [`AppleNotarizationMemberDeclaration`] to the private production verification backend (`IC-02`, `S30@v2`).
    #[must_use]
    pub fn from_member_declaration(params: AppleNotarizationVerifierAdapterParams) -> Self {
        Self {
            member_declaration: params.member_declaration,
            backend: AppleNotarizationBackend::Production,
        }
    }

    /// Closed verifier member identifier bound to [`APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`].
    #[must_use]
    pub const fn identifier(&self) -> ArtifactVerifierIdentifier {
        APPLE_NOTARIZATION_VERIFIER_IDENTIFIER
    }

    /// MacOS-only target operating system bound to [`APPLE_NOTARIZATION_TARGET_OS`].
    #[must_use]
    pub const fn target_os(&self) -> ArtifactTargetOs {
        APPLE_NOTARIZATION_TARGET_OS
    }

    /// Read-only borrow of the bound [`AppleNotarizationMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &AppleNotarizationMemberDeclaration {
        &self.member_declaration
    }

    /// Read-only borrow of the canonical static [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &ArtifactVerifierDeclaration {
        self.member_declaration.declaration()
    }

    /// Read-only borrow of the validated [`AppleNotarizationVerifierSettings`].
    #[must_use]
    pub const fn settings(&self) -> &AppleNotarizationVerifierSettings {
        self.member_declaration.settings()
    }
}

impl Debug for AppleNotarizationVerifierAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppleNotarizationVerifierAdapter")
            .field("identifier", &APPLE_NOTARIZATION_VERIFIER_IDENTIFIER.name())
            .field("target_os", &APPLE_NOTARIZATION_TARGET_OS.name())
            .field("declaration", self.declaration())
            .field("settings", self.settings())
            .finish()
    }
}

/// Strict four-slot standalone adapter constructor binding a validated [`AppleNotarizationMemberDeclaration`] to the production Apple Developer ID and stapled notarization backend (`IC-02`, `XA-04`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IC-02, XA-04, S30@v2, BRANCH-ADAPTER-CONSTRUCT-AND-INSPECT
/// // Contract: build_apple_notarization_verifier_adapter constructs an AppleNotarizationVerifierAdapter bound to AppleNotarization and Macos.
/// // Arrange: fieldless deps/params via empty() and a validated AppleNotarizationMemberDeclaration in payload.
/// // Act: call build_apple_notarization_verifier_adapter(&deps, params, payload).
/// // Assert: returned adapter reports AppleNotarization, Macos, and the exact handed settings.
/// use adapter_artifact_verifier_apple_notarization::adapter::{
///     AppleNotarizationVerifierConstructionDeps, AppleNotarizationVerifierConstructionParams,
///     AppleNotarizationVerifierConstructionPayload, build_apple_notarization_verifier_adapter,
/// };
/// use adapter_artifact_verifier_apple_notarization::declaration::{
///     APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
///     AppleNotarizationMemberDeclaration, AppleNotarizationMemberDeclarationParams,
/// };
/// use adapter_artifact_verifier_apple_notarization::settings::AppleNotarizationVerifierSettings;
///
/// // Arrange
/// let settings = AppleNotarizationVerifierSettings::shipped_defaults();
/// let member_declaration = AppleNotarizationMemberDeclaration::from_validated_settings(
///     AppleNotarizationMemberDeclarationParams {
///         settings: settings.clone(),
///     },
/// );
/// let deps = AppleNotarizationVerifierConstructionDeps::empty();
/// let params = AppleNotarizationVerifierConstructionParams::empty();
/// let payload = AppleNotarizationVerifierConstructionPayload { member_declaration };
///
/// // Act
/// let adapter = build_apple_notarization_verifier_adapter(&deps, params, payload);
///
/// // Assert
/// assert_eq!(adapter.identifier(), APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
/// assert_eq!(adapter.target_os(), APPLE_NOTARIZATION_TARGET_OS);
/// assert_eq!(adapter.settings(), &settings);
/// ```
#[must_use]
pub fn build_apple_notarization_verifier_adapter(
    _deps: &AppleNotarizationVerifierConstructionDeps,
    _params: AppleNotarizationVerifierConstructionParams,
    payload: AppleNotarizationVerifierConstructionPayload,
) -> AppleNotarizationVerifierConstructionReturn {
    AppleNotarizationVerifierAdapter::from_member_declaration(
        AppleNotarizationVerifierAdapterParams {
            member_declaration: payload.member_declaration,
        },
    )
}

impl IArtifactVerifierPort for AppleNotarizationVerifierAdapter {
    fn verify_artifact<'a>(
        &'a self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a> {
        verify_artifact_impl(self, params, payload)
    }
}
