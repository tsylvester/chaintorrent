//! Microsoft Authenticode PKCS#7 and `WinVerifyTrust` `IArtifactVerifierPort` process-boundary adapter verifying Windows native executables, installers, and atomic update packages fail-closed over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`artifact_verifier_port::declaration`], [`artifact_verifier_port::error`], [`artifact_verifier_port::port`], [`artifact_verifier_port::acceptance`], and [`artifact_verifier_port::call`] (verified in `#[cfg(test)]` against `artifact_verifier_port::port_substitute` and `telemetry_capture::capture`).
//!
//! This folder sits at the top of `adapter-artifact-verifier-authenticode` and exposes `AuthenticodeArtifactVerifierAdapter` implementing the dynamically dispatchable `Send`-future `IArtifactVerifierPort` trait from [`artifact_verifier_port::port`] for `ArtifactVerifierIdentifier::Authenticode` (`AuthenticodeSignedBinary`, `TimestampedCounterSignature`, Windows-only, `ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`).
//! External Win32 `WinVerifyTrust`, `CryptoAPI`, PKCS#7 `SignedData`, and RFC 3161 countersignature structures stay strictly private inside this folder (`S30@v2`), while every member failure lifts through `AuthenticodeVerifierError::into_port_error` from [`crate::error`] into `ArtifactVerifierError` from [`artifact_verifier_port::error`] with opaque member-source downcasting and pre-effect by-move `SingleUseWrapper` ticket recovery (`XA-04`).
//! Every `verify_artifact` invocation runs inside a secret-free direct `tracing` span carrying closed identifiers and emits structured `tracing` outcome events (naming governing settings on reached ceilings, retries, and elapsed deadlines) with zero measured, stored, or reported durations (`RO-04`, `RO-05@v2`).
//! Production code imports `adapter-artifact-verifier-authenticode` solely from composition roots; `#[cfg(test)]` verifies conformance through `run_artifact_verifier_producer_contract` and `run_artifact_verifier_consumer_contract` from [`artifact_verifier_port::call`], `run_artifact_verifier_port_contract` from `artifact_verifier_port::port_substitute`, and `telemetry_capture::capture` with zero local `tracing::Subscriber` or ad-hoc capture harness.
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
//! - Telemetry target constant:
//!   - `AUTHENTICODE_VERIFIER_TELEMETRY_TARGET: &str = "adapter_artifact_verifier_authenticode::adapter"` — canonical `tracing` target for all spans and structured outcome events emitted by `AuthenticodeArtifactVerifierAdapter`, allowing `telemetry_capture::capture` in tests and composition-root collectors in production to filter Authenticode verification telemetry deterministically without exposing secret bytes (`RO-04`, `RO-05@v2`).
//! - Adapter constructor payload and process-boundary adapter type (zero `Default`, zero `unsafe`, zero leaked Win32 or PKCS#7 vendor types):
//!   - `AuthenticodeArtifactVerifierAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), holding `pub declaration: AuthenticodeVerifierDeclaration` from [`crate::declaration`] (which already seals validated `AuthenticodeVerifierSettings` from [`crate::settings`] alongside the canonical Windows-only `ArtifactVerifierDeclaration` from [`artifact_verifier_port::declaration`]).
//!   - `AuthenticodeArtifactVerifierAdapter` (manual secret-free `Debug`, `Send + Sync + 'static`, omitting `Default`, implementing `IArtifactVerifierPort` from [`artifact_verifier_port::port`]):
//!     - Holds private `declaration: AuthenticodeVerifierDeclaration` and a private Authenticode verification engine encapsulating PKCS#7 `SignedData` parsing, `SHA-512` digest verification (`sha2` + constant-time `subtle::ConstantTimeEq`), `ECDSA P-256` (`p256`) and `ML-DSA-87` (`fips204`) signature checks, RFC 3161 countersignature timestamp checks, certificate chain-depth and `id-kp-codeSigning` EKU checks, fail-closed revocation checks, and `zeroize` buffer scrubbing.
//!     - Rationale: keeping the Authenticode cryptographic and `WinVerifyTrust` verification backend private behind `AuthenticodeArtifactVerifierAdapter` satisfies `S30@v2` vendor isolation and allows `#[cfg(any(test, feature = "test-support"))]` contract runners to exercise deterministic signed fixtures and outer-edge `PreEffectFailure` operational modes across Linux, macOS, and Windows without adding any mock variant to `ArtifactVerifierIdentifier`.
//!     - Constructed infallibly via `AuthenticodeArtifactVerifierAdapter::new(params: AuthenticodeArtifactVerifierAdapterParams) -> Self` because `AuthenticodeVerifierDeclaration` is already validated at construction, leaving zero unreachable constructor error paths.
//!     - Exposes read-only accessors `pub const fn declaration(&self) -> &AuthenticodeVerifierDeclaration`, `pub const fn settings(&self) -> &AuthenticodeVerifierSettings`, and `pub const fn member_id(&self) -> ArtifactVerifierIdentifier` (returning `ArtifactVerifierIdentifier::Authenticode`).
//!     - Implements `IArtifactVerifierPort::verify_artifact<'a>(&'a self, params: ArtifactVerifierPortParams, payload: ArtifactVerifierPortPayload) -> ArtifactVerifierCallFuture<'a>`:
//!       - Executes bounded verification and optional bounded retries (`0..=settings.max_retry_attempts()` with backoff `retry_base_backoff_millis..=retry_max_backoff_millis`) strictly within `settings.call_deadline_millis()` via `tokio::time::timeout` and `tokio::time::sleep`, holding zero lock guard or borrowed cell across any `.await` point and remaining cancel-safe with zero persisted side effects (`SI-04@v2`, `S30@v2`).
//!       - Emits one `tracing` span per `verify_artifact` call carrying `verifier`, `target_os`, `target_arch`, `artifact_role`, `update_channel`, `bundle_form`, `provenance_form`, `execution_scope`, and secret-free `ticket_form` metadata, plus structured `tracing` events for every retry, reached bound, elapsed deadline, refusal (with `disposition`, `recovery_action`, and refusal detail or member failure identifier), and verified attestation outcome, with zero `Instant::now()`, `.elapsed()`, or stored/reported durations (`RO-04`, `RO-05@v2`).
//!       - Preserves any `payload.input.single_use_ticket` (`Option<SingleUseWrapper>` from [`boundary_wrappers::single_use_wrapper`] wrapping `SecretFormDescriptor` / `SecretMaterialKind::VerificationSecret` from [`boundary_wrappers::secret_wrapper`] or `PublicSingleUseMaterialKind::PresenceConfirmationNonce`) unconsumed by move on every `ValueRefusal` and `PreEffectFailure`, committing it once under `SingleUseCommitMode::OutputEmission` only after `VerifiedArtifactAttestation::try_new` succeeds.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`src/adapter/mock.rs`, zero mock variant in `ArtifactVerifierIdentifier`, zero `Default` bounds on domain types):
//!   - Owned-object `Overrides` and `build_*` builders for `AuthenticodeArtifactVerifierAdapterParams` (`AuthenticodeArtifactVerifierAdapterParamsOverrides`, `build_authenticode_verifier_adapter_params`) and `AuthenticodeArtifactVerifierAdapter` (`build_authenticode_verifier_adapter`) reusing `build_authenticode_verifier_declaration` from [`crate::declaration`].
//!   - Test-support operational-fault constructors and deterministic Authenticode fixture minters constructing valid `AuthenticodeSignedBinary` + `TimestampedCounterSignature` pairs (for `Active` and `RetiredHistorical` keys, fresh install and atomic upgrade roles, optional `PqKeyCommitment` rotation anchors, and optional `SingleUseWrapper` tickets) alongside outer-edge `PreEffectFailure` adapter instances (`HostPlatformNotWindows`, `TrustProviderUnavailable`, `VerificationDeadlineExceeded`, `RevocationCheckUnavailable`) for `run_artifact_verifier_producer_contract`, `run_artifact_verifier_consumer_contract`, and `run_artifact_verifier_port_contract`.
//! - Implementation files for this unit include `src/adapter/interface.rs`, `src/adapter/mock.rs`, `src/adapter/test.rs`, and `src/adapter/mod.rs`.
//!
//! Branches (`AuthenticodeArtifactVerifierAdapter::new`, read-only accessors, and `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-NEW-AND-ACCESSORS`: Condition: `AuthenticodeArtifactVerifierAdapter::new(params)` receives validated `AuthenticodeArtifactVerifierAdapterParams { declaration }` and `declaration()`, `settings()`, and `member_id()` are queried.
//!   Decision: seals `params.declaration` alongside the private Authenticode verification engine infallibly with zero runtime checks or panics and projects `&AuthenticodeVerifierDeclaration`, `&AuthenticodeVerifierSettings`, and `ArtifactVerifierIdentifier::Authenticode` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `AuthenticodeVerifierDeclaration::settings` and `AuthenticodeVerifierDeclaration::member_id` from [`crate::declaration`].
//!   Outcome: returns `AuthenticodeArtifactVerifierAdapter` exposing exact bound declaration, settings, and `ArtifactVerifierIdentifier::Authenticode`.
//! - `BRANCH-ADAPTER-DEBUG-SECRET-FREE`: Condition: `AuthenticodeArtifactVerifierAdapter` is formatted via `std::fmt::Debug`.
//!   Decision: formats `adapter-artifact-verifier-authenticode`, `ArtifactVerifierIdentifier::Authenticode.name()`, `ArtifactTargetOs::Windows.name()`, and non-secret `AuthenticodeVerifierSettings` bounds without exposing private verification-engine internals or secret bytes (`XA-04`, `RO-05@v2`).
//!   Dependency: `ArtifactVerifierIdentifier::name` and `ArtifactTargetOs::name` from [`artifact_verifier_port::declaration`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free `Debug` output and returns `Ok(())`.
//!
//! Branches (`IArtifactVerifierPort::verify_artifact` on `AuthenticodeArtifactVerifierAdapter`):
//! - `BRANCH-VERIFY-RECEIPT-SLOT-FORM-REFUSED`: Condition: pre-decode `admit_artifact_verifier_composition` over `self.declaration.port_declaration().clone()`, `params.plan_params.clone()`, `payload.input.input_forms()`, `payload.execution_context.execution_idempotency_key().scope_kind()`, and `declared_provenance: None` returns `Err(refusal)` with `refusal.failed_slot() == Some(offending_slot)`.
//!   Decision: refuses unaccepted input slot form descriptor, incompatible bundle-and-provenance descriptor pairing, untrusted signer commitment scheme, missing or weaker `ML-DSA-87` rotation anchor, or single-use ticket policy/bound violation ahead of any product receipt decoding; emits a structured `tracing` outcome event inside the call span carrying `disposition = "value_refusal"`, `refusal_detail = "receipt_form"`, and `offending_slot.name()`, projects `ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot)`, and returns `payload.input.single_use_ticket` unconsumed by move (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `admit_artifact_verifier_composition` and `ArtifactVerifierCompositionRefusal::failed_slot` from [`artifact_verifier_port::acceptance`], `ArtifactVerifierInput::input_forms` and `ArtifactVerifierExecutionContext::execution_idempotency_key` from [`artifact_verifier_port::declaration`], `ExecutionStageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `ArtifactVerifierSlotForm::from_input_forms` and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierRefusalDetail::ReceiptFormRefusal { verifier: Some(ArtifactVerifierIdentifier::Authenticode), slot_form }`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-RECEIPT-STAGE-POLICY-REFUSED`: Condition: pre-decode `admit_artifact_verifier_composition` returns `Err(refusal)` with `refusal.failed_slot() == None` (`DisallowedExecutionScope`, `UnsupportedTargetOs`, `UnsupportedTargetArchitecture`, `UnsupportedArtifactRole`, `UnsupportedUpdateChannel`, `MissingRequiredCrossSlotRelation`, or `UnemittedOutputAttestationForm`).
//!   Decision: refuses stage-scope, host platform/role/channel matrix, missing required relation, or unemitted output attestation mismatch ahead of product receipt decoding without falsely attributing it to an input slot; emits a structured `tracing` outcome event inside the call span and wraps `Box::new(refusal)` under `PreEffectArtifactVerifierDisposition::ValueRefusal` preserving `payload.input.single_use_ticket` unconsumed by move (`IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `admit_artifact_verifier_composition` and `ArtifactVerifierCompositionRefusal::failed_slot` from [`artifact_verifier_port::acceptance`], `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, intact `ArtifactVerifierCompositionRefusal` opaque member source under `ArtifactVerifierIdentifier::Authenticode`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-DECLARATION-PLAN-POLICY-REFUSED`: Condition: family `admit_artifact_verifier_composition` succeeds, and `self.declaration.check_plan_params(&params.plan_params)` returns `Err(violation)` (operator-narrowed Windows architecture, artifact role, update channel, payload byte ceiling, or trusted-signer count exceeded).
//!   Decision: enforces operator-narrowed `AuthenticodeVerifierSettings` bounds ahead of product receipt decoding; emits a structured `tracing` outcome event naming the violated bound and `disposition = "value_refusal"`, constructs `AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams { failure: AuthenticodeVerifierFailure::DeclarationPolicyViolation(violation), unconsumed_single_use_ticket: single_use_ticket })`, and lifts via `into_port_error()` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `AuthenticodeVerifierDeclaration::check_plan_params` from [`crate::declaration`], `AuthenticodeVerifierErrorParams`, `AuthenticodeVerifierError::new`, and `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact`, downcastable `AuthenticodeVerifierError` carrying `DeclarationPolicyViolation(violation)`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-SLOT-RECEIPT-DECODE-REFUSED`: Condition: acceptance and declaration plan-policy checks pass, and receipt decoding fails on any required or present optional slot (`SignedArtifactBundle::decode_receipt`, `ArtifactProvenanceBundle::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `HandshakeKeyCommitment::decode_receipt`, `PqKeyCommitment::decode_receipt`, or borrow-only `SingleUseWrapper::inspect_for_receipt`).
//!   Decision: rejects malformed canonical wire frames or corrupted slot encodings ahead of Authenticode parsing; emits a structured `tracing` outcome event (`disposition = "value_refusal"`), maps product decode failures to `AuthenticodeVerifierFailure::DeclarationReceiptInvalid` (and ticket inspection failures to `SingleUseTicketRefused`), and lifts via `AuthenticodeVerifierError::into_port_error()` preserving `payload.input.single_use_ticket` unconsumed by move (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SignedArtifactBundle::decode_receipt` and `ArtifactProvenanceBundle::decode_receipt` from [`artifact_verifier_port::declaration`], `CompatibilitySuiteId::decode_receipt` from [`protocol_products::deployment_identity`], `HandshakeKeyCommitment::decode_receipt` and `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, downcastable `AuthenticodeVerifierError` carrying `DeclarationReceiptInvalid` or `SingleUseTicketRefused`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-PRE-PARSE-CEILING-REFUSED`: Condition: all slot receipt decoders succeed, and `bundle_view.artifact_byte_length` exceeds `min(params.plan_params.max_artifact_bytes(), settings.max_artifact_bytes())`, `bundle_view.signature_bundle_bytes.len()` exceeds `min(params.plan_params.max_signature_bundle_bytes(), settings.max_signature_bundle_bytes())`, or `provenance_view.provenance_payload_bytes.len()` exceeds `min(params.plan_params.max_provenance_payload_bytes(), settings.max_provenance_payload_bytes())`.
//!   Decision: enforces active pre-parse byte ceilings strictly before PKCS#7 or RFC 3161 parsing; emits a structured `tracing` event naming the governing ceiling setting (`max_artifact_bytes`, `max_signature_bundle_bytes`, or `max_provenance_payload_bytes`) and `disposition = "value_refusal"`, and lifts `ArtifactPayloadCeilingExceeded` or `SignatureOrProvenanceCeilingExceeded` via `AuthenticodeVerifierError::into_port_error()` preserving `single_use_ticket` unconsumed by move (`SI-04@v2`, `XA-04`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `AuthenticodeVerifierSettings` ceiling accessors from [`crate::settings`], `ArtifactVerifierPlanParams` ceiling accessors from [`artifact_verifier_port::declaration`], `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, downcastable `AuthenticodeVerifierError`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-PLATFORM-ROLE-CHANNEL-OR-DOWNGRADE-REFUSED`: Condition: pre-parse ceilings pass, and `(bundle_view.target_os, bundle_view.target_arch)` disagrees with `params.plan_params`, `(bundle_view.artifact_role, bundle_view.update_channel)` disagrees with `params.plan_params`, or `params.plan_params.installed_version_floor()` is `Some(floor)` with `!bundle_view.release_version.satisfies_floor(floor, params.plan_params.downgrade_policy())`.
//!   Decision: refuses wrong-platform, wrong-architecture, wrong-role, wrong-channel, or downgraded Windows executables, installers, and atomic update packages fail-closed; emits a structured `tracing` outcome event (`disposition = "value_refusal"`), and lifts `TargetPlatformMismatch`, `ArtifactRoleOrChannelMismatch`, or `DowngradeRefused` via `AuthenticodeVerifierError::into_port_error()` preserving `single_use_ticket` unconsumed by move (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `ArtifactReleaseVersion::satisfies_floor` and `ArtifactVerifierPlanParams` accessors from [`artifact_verifier_port::declaration`], `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, downcastable `AuthenticodeVerifierError`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-CROSS-SLOT-BINDING-REFUSED`: Condition: platform, role, channel, and downgrade checks pass, and `(bundle_view.signer_scheme, bundle_view.signer_key_commitment)` disagrees with `(signer_commitment_view.scheme_id, signer_commitment_view.commitment)` (checked via `subtle::ConstantTimeEq`), `provenance_view.compatibility_suite_digest` disagrees with `compatibility_suite_view.bytes` (checked via `subtle::ConstantTimeEq`), or `provenance_view.bundle_digest` disagrees with the canonical `SHA-512` digest of `bundle_view`.
//!   Decision: enforces `BundleSignerMatchesHandshakeCommitment`, `ProvenanceSuiteMatchesCompatibilitySuite`, and `ProvenanceMatchesBundleDigestAndForm` fail-closed ahead of signature acceptance; emits a structured `tracing` outcome event (`disposition = "value_refusal"`) and lifts `CrossSlotBindingMismatch { relation }` via `AuthenticodeVerifierError::into_port_error()` preserving `single_use_ticket` unconsumed by move (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `subtle::ConstantTimeEq`, `sha2::Sha512`, `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, downcastable `AuthenticodeVerifierError` carrying `CrossSlotBindingMismatch { relation }`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-SIGNER-TRUST-OR-REVOCATION-REFUSED`: Condition: cross-slot bindings pass, and `TrustedSignerKeyId` `(bundle_view.signer_scheme, bundle_view.signer_key_commitment)` is absent from `params.plan_params.trusted_signers()`, carries `SigningKeyLifecycleState::Revoked` (`SignerTimestampDecision::SignerRevoked`), or fails `SignerKeyTrustRule::evaluate_signing_time(provenance_view.signed_at_unix_millis)` outside the bounded `settings.max_countersignature_clock_skew_seconds()` window (`ZeroSigningTimestamp`, `PrecedesKeyValidity`, or `ExceedsKeyRetirement`).
//!   Decision: unconditionally refuses untrusted, revoked (`AUTHENTICODE_REJECT_REVOKED_SIGNERS == true`), pre-validity, or post-retirement signers while keeping historical rotated keys verifiable strictly within their validity window; emits a structured `tracing` outcome event (`disposition = "value_refusal"`) and lifts `UntrustedOrRevokedSigner { lifecycle_state, timestamp_decision }` via `AuthenticodeVerifierError::into_port_error()` preserving `single_use_ticket` unconsumed by move (`XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `TrustedSignerKeyId::try_new` and `SignerKeyTrustRule::evaluate_signing_time` from [`artifact_verifier_port::declaration`], `AuthenticodeVerifierSettings::max_countersignature_clock_skew_seconds` from [`crate::settings`], `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, downcastable `AuthenticodeVerifierError` carrying `UntrustedOrRevokedSigner`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-CRYPTO-TIMESTAMP-OR-DIGEST-REFUSED`: Condition: signer trust and lifecycle window pass, and the bounded Authenticode PKCS#7 / `WinVerifyTrust` check detects malformed PKCS#7 structure, unsupported digest algorithm, invalid signature, untrusted certificate chain or depth exceeding `settings.max_certificate_chain_depth()`, absent `id-kp-codeSigning` EKU (`AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU == true`), missing or invalid RFC 3161 countersignature (`AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE == true`), tampered `SHA-512` artifact digest, or definitive `WinVerifyTrust` refusal (including certificate revocation under `settings.revocation_check_mode()`).
//!   Decision: refuses forged, tampered, improperly countersigned, or revoked Authenticode artifacts fail-closed without retrying definitive value refusals; emits a structured `tracing` outcome event (`disposition = "value_refusal"` and diagnostic detail `.name()`) and lifts `Pkcs7StructureInvalid`, `CountersignatureTimestampInvalid`, `ArtifactDigestMismatch`, or `WinVerifyTrustRefused` via `AuthenticodeVerifierError::into_port_error()` preserving `single_use_ticket` unconsumed by move (`SI-04@v2`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `sha2::Sha512`, `p256`, `fips204`, `subtle::ConstantTimeEq`, `AuthenticodeVerifierSettings` trust and revocation accessors from [`crate::settings`], `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, downcastable `AuthenticodeVerifierError`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-TRANSIENT-RETRY-BOUNDED`: Condition: `settings.max_retry_attempts() > 0` and an initial Authenticode trust-provider or revocation-authority check fails transiently (`TrustProviderUnavailable` or `RevocationCheckUnavailable`) while remaining call deadline budget permits another attempt.
//!   Decision: emits a structured `tracing` retry event naming `max_retry_attempts` and `retry_base_backoff_millis` (with zero measured duration), sleeps bounded exponential backoff clamped to `retry_max_backoff_millis` via `tokio::time::sleep` holding zero lock guard across `.await`, and re-executes the verification check up to `settings.max_retry_attempts()` retries within the outer `call_deadline_millis` timeout (`XA-04`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `tokio::time::sleep`, `tokio::time::timeout`, `AuthenticodeVerifierSettings` retry accessors from [`crate::settings`], and `tracing`.
//!   Outcome: succeeds into `BRANCH-VERIFY-VERIFIED-ATTESTATION-AND-TICKET-COMMIT` if a retry verifies the artifact, or transitions to `BRANCH-VERIFY-OUTER-EDGE-PRE-EFFECT-OR-DEADLINE-FAILURE` once attempts or `call_deadline_millis` are exhausted.
//! - `BRANCH-VERIFY-OUTER-EDGE-PRE-EFFECT-OR-DEADLINE-FAILURE`: Condition: Authenticode verification runs on a non-Windows host (`HostPlatformNotWindows`), the trust provider or fail-closed revocation authority remains unavailable after exhausting `0..=settings.max_retry_attempts()` (`TrustProviderUnavailable` or `RevocationCheckUnavailable`), or the outer `tokio::time::timeout` expires at `settings.call_deadline_millis()` (`VerificationDeadlineExceeded`).
//!   Decision: fails closed with zero side effects; emits a structured `tracing` event naming the governing setting (`call_deadline_millis`, `max_retry_attempts`, or `revocation_check_mode`) and `disposition = "pre_effect_failure"`, and lifts `HostPlatformNotWindows`, `TrustProviderUnavailable`, `VerificationDeadlineExceeded`, or `RevocationCheckUnavailable` via `AuthenticodeVerifierError::into_port_error()` preserving `payload.input.single_use_ticket` unconsumed by move (`IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `tokio::time::timeout`, `AuthenticodeVerifierSettings::call_deadline_millis` from [`crate::settings`], `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::PreEffectFailure`, `ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry`, downcastable `AuthenticodeVerifierError`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-VERIFIED-ATTESTATION-AND-TICKET-COMMIT`: Condition: pre-decode acceptance, declaration plan-policy, slot receipt decoding, pre-parse ceilings, target platform/role/channel/downgrade, cross-slot bindings, non-revoked signer trust (`Active` or `RetiredHistorical`), PKCS#7 signature, RFC 3161 countersignature, `SHA-512` digest, and fail-closed revocation checks all succeed within `settings.call_deadline_millis()`.
//!   Decision: encodes `VerifiedArtifactAttestation` via `VerifiedArtifactAttestation::try_new` under `params.plan_params.expected_output_attestation_form()` (`FreshInstallActivation` or `AtomicUpgradeCutover`), commits any present `SingleUseWrapper` once via `SingleUseWrapper::commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })` (returning `SingleUseTicketRefused` with the unconsumed ticket moved out of `SingleUseCommitError::into_unconsumed` if commit fails), and emits a structured secret-free `tracing` success event inside the call span with zero measured duration (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `VerifiedArtifactAttestation::try_new` and `ArtifactVerifierPlanParams::expected_output_attestation_form` from [`artifact_verifier_port::declaration`], `SingleUseWrapper::commit` and `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], `AuthenticodeVerifierError::into_port_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Ok(ArtifactVerifierOutput { verified_attestation, single_use_commit_receipt })`.

mod checks;
mod engine;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_retry;
mod wire;

pub use self::interface::{
    AUTHENTICODE_VERIFIER_TELEMETRY_TARGET, AuthenticodeArtifactVerifierAdapter,
    AuthenticodeArtifactVerifierAdapterParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AuthenticodeArtifactVerifierAdapterParamsOverrides, AuthenticodeFixtureMintOverrides,
    AuthenticodeFixtureMintParams, AuthenticodeMintedFixture, AuthenticodeTestSigner,
    build_authenticode_fixture_mint_params, build_authenticode_verifier_adapter,
    build_authenticode_verifier_adapter_params, build_deadline_exceeded_authenticode_adapter,
    build_non_windows_authenticode_verifier_adapter,
    build_revocation_unavailable_authenticode_adapter,
    build_trust_provider_unavailable_authenticode_adapter, mint_authenticode_fixture,
};

use std::fmt::{Debug, Formatter};

use artifact_verifier_port::acceptance::{
    ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, admit_artifact_verifier_composition,
};
use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundleReceiptParams, ArtifactTargetOs, ArtifactVerifierDeclarationError,
    ArtifactVerifierIdentifier, ArtifactVerifierOutput, SignedArtifactBundleReceiptParams,
    VerifiedArtifactAttestation, VerifiedArtifactAttestationConstructorParams,
    VerifiedArtifactAttestationView,
};
use artifact_verifier_port::error::{
    ArtifactVerifierError, ArtifactVerifierSlotForm, PreEffectArtifactVerifierDisposition,
    PreEffectMemberSourceErrorParams, PreEffectRefusalDetailErrorParams,
    RecoverableArtifactVerifierRefusalDetail, ValidatedArtifactVerifierErrorParams,
    ValidatedArtifactVerifierErrorSpec,
};
use artifact_verifier_port::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    IArtifactVerifierPort,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};
use protocol_products::deployment_identity::CompatibilitySuiteIdReceiptParams;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams,
};
use tracing::Instrument;

use crate::declaration::AuthenticodeVerifierDeclaration;
use crate::error::{
    AuthenticodeVerifierError, AuthenticodeVerifierErrorParams, AuthenticodeVerifierFailure,
};
use crate::settings::AuthenticodeVerifierSettings;

use self::checks::{
    check_cross_slot_bindings, check_platform_role_channel_and_downgrade, check_pre_parse_ceilings,
    evaluate_signer_trust,
};
use self::interface::AuthenticodeVerificationEngine;

impl AuthenticodeArtifactVerifierAdapter {
    /// Infallibly constructs an [`AuthenticodeArtifactVerifierAdapter`] from validated [`AuthenticodeArtifactVerifierAdapterParams`].
    #[must_use]
    pub fn new(params: AuthenticodeArtifactVerifierAdapterParams) -> Self {
        Self {
            declaration: params.declaration,
            engine: AuthenticodeVerificationEngine::operational(),
        }
    }

    /// Borrows the validated settings-bound [`AuthenticodeVerifierDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &AuthenticodeVerifierDeclaration {
        &self.declaration
    }

    /// Borrows the validated [`AuthenticodeVerifierSettings`].
    #[must_use]
    pub const fn settings(&self) -> &AuthenticodeVerifierSettings {
        self.declaration.settings()
    }

    /// Returns the fixed member identifier (`ArtifactVerifierIdentifier::Authenticode`).
    #[must_use]
    pub const fn member_id(&self) -> ArtifactVerifierIdentifier {
        self.declaration.member_id()
    }

    async fn verify_artifact_inner(
        &self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> Result<ArtifactVerifierOutput, Box<ArtifactVerifierError>> {
        let input = payload.input;
        let input_forms = input.input_forms();
        let execution_scope = payload
            .execution_context
            .execution_idempotency_key()
            .scope_kind();
        let mut single_use_ticket = input.single_use_ticket;

        // 1. Pre-decode family acceptance check
        if let Err(refusal) = admit_artifact_verifier_composition(
            &ArtifactVerifierAcceptanceDeps {},
            ArtifactVerifierAcceptanceParams {
                declaration: self.declaration.port_declaration().clone(),
                plan_params: params.plan_params.clone(),
            },
            ArtifactVerifierAcceptancePayload {
                input_forms,
                execution_scope,
                declared_provenance: None,
            },
        ) {
            if let Some(offending_slot) = refusal.failed_slot() {
                tracing::warn!(
                    target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
                    disposition = "value_refusal",
                    refusal_detail = "receipt_form",
                    offending_slot = offending_slot.name(),
                    "authenticode pre-decode receipt slot form refused"
                );
                let slot_form =
                    ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot);
                return Err(Box::new(ArtifactVerifierError::from_validated(
                    ValidatedArtifactVerifierErrorParams {
                        spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                            PreEffectRefusalDetailErrorParams {
                                disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                                detail:
                                    RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                                        verifier: Some(ArtifactVerifierIdentifier::Authenticode),
                                        slot_form,
                                    },
                                unconsumed_single_use_ticket: single_use_ticket,
                            },
                        ),
                    },
                )));
            }
            tracing::warn!(
                target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
                disposition = "value_refusal",
                refusal_detail = "stage_policy",
                "authenticode pre-decode stage policy refused"
            );
            return Err(Box::new(ArtifactVerifierError::from_validated(
                ValidatedArtifactVerifierErrorParams {
                    spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                        PreEffectMemberSourceErrorParams {
                            disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                            verifier: ArtifactVerifierIdentifier::Authenticode,
                            source: Box::new(refusal),
                            unconsumed_single_use_ticket: single_use_ticket,
                        },
                    ),
                },
            )));
        }

        // 2. Operator-narrowed declaration plan-policy check
        if let Err(violation) = self.declaration.check_plan_params(&params.plan_params) {
            tracing::warn!(
                target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
                disposition = "value_refusal",
                recovery_action = "fetch_authentic_compatible_artifact",
                "authenticode declaration plan policy refused"
            );
            return Err(lift_member_failure(
                AuthenticodeVerifierFailure::DeclarationPolicyViolation(violation),
                single_use_ticket,
            ));
        }

        // 3. Slot receipt decoding (all inputs before any commit)
        let bundle_view =
            match input
                .signed_bundle
                .decode_receipt(SignedArtifactBundleReceiptParams {
                    accepted_form: input_forms.bundle_form,
                }) {
                Ok(view) => view,
                Err(err) => {
                    return Err(log_and_lift_failure(
                        AuthenticodeVerifierFailure::DeclarationReceiptInvalid(err),
                        single_use_ticket,
                    ));
                }
            };
        let provenance_view =
            match input
                .provenance_bundle
                .decode_receipt(ArtifactProvenanceBundleReceiptParams {
                    accepted_form: input_forms.provenance_form,
                }) {
                Ok(view) => view,
                Err(err) => {
                    return Err(log_and_lift_failure(
                        AuthenticodeVerifierFailure::DeclarationReceiptInvalid(err),
                        single_use_ticket,
                    ));
                }
            };
        let compatibility_suite_view =
            match input
                .compatibility_suite
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: input_forms.compatibility_suite_form,
                }) {
                Ok(view) => view,
                Err(err) => {
                    return Err(log_and_lift_failure(
                        AuthenticodeVerifierFailure::DeclarationReceiptInvalid(
                            ArtifactVerifierDeclarationError::DeploymentIdentity(err),
                        ),
                        single_use_ticket,
                    ));
                }
            };
        let signer_commitment_view =
            match input
                .signer_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: input_forms.signer_commitment_form,
                }) {
                Ok(view) => view,
                Err(err) => {
                    return Err(log_and_lift_failure(
                        AuthenticodeVerifierFailure::DeclarationReceiptInvalid(
                            ArtifactVerifierDeclarationError::KeyCommitment(err),
                        ),
                        single_use_ticket,
                    ));
                }
            };
        if let Some(anchor) = &input.rotation_anchor
            && let Err(err) = anchor.decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: anchor.form_descriptor(),
            })
        {
            return Err(log_and_lift_failure(
                AuthenticodeVerifierFailure::DeclarationReceiptInvalid(
                    ArtifactVerifierDeclarationError::KeyCommitment(err),
                ),
                single_use_ticket,
            ));
        }
        if let Some(ticket) = &single_use_ticket
            && let Err(err) = ticket.inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: ticket.form_descriptor(),
            })
        {
            return Err(log_and_lift_failure(
                AuthenticodeVerifierFailure::SingleUseTicketRefused(err),
                single_use_ticket,
            ));
        }

        // 4. Active pre-parse byte ceilings
        if let Err(failure) = check_pre_parse_ceilings(
            self.settings(),
            &params.plan_params,
            &bundle_view,
            &provenance_view,
        ) {
            return Err(lift_member_failure(failure, single_use_ticket));
        }

        // 5. Platform, role, channel, and downgrade floor
        if let Err(failure) =
            check_platform_role_channel_and_downgrade(&params.plan_params, &bundle_view)
        {
            return Err(log_and_lift_failure(failure, single_use_ticket));
        }

        // 6. Cross-slot bindings
        if let Err(failure) = check_cross_slot_bindings(
            &bundle_view,
            &provenance_view,
            &compatibility_suite_view.bytes,
            signer_commitment_view.scheme_id,
            &signer_commitment_view.commitment,
        ) {
            return Err(log_and_lift_failure(failure, single_use_ticket));
        }

        // 7. Signer trust and lifecycle window
        let lifecycle_state = match evaluate_signer_trust(
            &params.plan_params,
            &bundle_view,
            provenance_view.signed_at_unix_millis,
        ) {
            Ok(state) => state,
            Err(failure) => return Err(log_and_lift_failure(failure, single_use_ticket)),
        };

        // 8. Bounded Authenticode PKCS#7 / RFC 3161 / WinVerifyTrust verification
        if let Err(failure) = self
            .engine
            .verify_bounded(self.settings(), &bundle_view, &provenance_view)
            .await
        {
            return Err(log_and_lift_failure(failure, single_use_ticket));
        }

        // 9. Encode VerifiedArtifactAttestation and commit single-use ticket once
        let verified_attestation = match VerifiedArtifactAttestation::try_new(
            VerifiedArtifactAttestationConstructorParams {
                form_descriptor: params.plan_params.expected_output_attestation_form(),
                view: VerifiedArtifactAttestationView {
                    verifier: ArtifactVerifierIdentifier::Authenticode,
                    target_os: bundle_view.target_os,
                    target_arch: bundle_view.target_arch,
                    artifact_role: bundle_view.artifact_role,
                    update_channel: bundle_view.update_channel,
                    release_version: bundle_view.release_version,
                    artifact_byte_length: bundle_view.artifact_byte_length,
                    artifact_sha512_digest: bundle_view.artifact_sha512_digest,
                    verified_signer_scheme: bundle_view.signer_scheme,
                    verified_signer_key_commitment: bundle_view.signer_key_commitment,
                    signer_lifecycle_state: lifecycle_state,
                    compatibility_suite_digest: compatibility_suite_view.bytes,
                    verified_at_unix_millis: provenance_view.signed_at_unix_millis,
                },
            },
        ) {
            Ok(att) => att,
            Err(err) => {
                return Err(log_and_lift_failure(
                    AuthenticodeVerifierFailure::DeclarationReceiptInvalid(err),
                    single_use_ticket,
                ));
            }
        };

        let single_use_commit_receipt = match single_use_ticket.take() {
            Some(ticket) => match ticket.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            }) {
                Ok(receipt) => Some(receipt),
                Err(commit_err) => {
                    let reason = commit_err.reason;
                    let recovered = commit_err.into_unconsumed();
                    return Err(log_and_lift_failure(
                        AuthenticodeVerifierFailure::SingleUseTicketRefused(reason),
                        Some(recovered),
                    ));
                }
            },
            None => None,
        };

        tracing::info!(
            target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
            verifier = ArtifactVerifierIdentifier::Authenticode.name(),
            signer_lifecycle = lifecycle_state.name(),
            attestation_form = params.plan_params.expected_output_attestation_form().name(),
            "authenticode artifact verification succeeded"
        );
        Ok(ArtifactVerifierOutput {
            verified_attestation,
            single_use_commit_receipt,
        })
    }
}

impl Debug for AuthenticodeArtifactVerifierAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let settings = self.settings();
        f.debug_struct("AuthenticodeArtifactVerifierAdapter")
            .field("package", &"adapter-artifact-verifier-authenticode")
            .field("verifier", &ArtifactVerifierIdentifier::Authenticode.name())
            .field("target_os", &ArtifactTargetOs::Windows.name())
            .field("max_artifact_bytes", &settings.max_artifact_bytes())
            .field(
                "max_signature_bundle_bytes",
                &settings.max_signature_bundle_bytes(),
            )
            .field(
                "max_provenance_payload_bytes",
                &settings.max_provenance_payload_bytes(),
            )
            .field("call_deadline_millis", &settings.call_deadline_millis())
            .field("max_retry_attempts", &settings.max_retry_attempts())
            .field(
                "revocation_check_mode",
                &settings.revocation_check_mode().name(),
            )
            .finish()
    }
}

impl IArtifactVerifierPort for AuthenticodeArtifactVerifierAdapter {
    fn verify_artifact<'a>(
        &'a self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a> {
        let input_forms = payload.input.input_forms();
        let execution_scope = payload
            .execution_context
            .execution_idempotency_key()
            .scope_kind();
        let ticket_form_label = match input_forms.single_use_ticket_form {
            Some(form) => form.payload_kind().name(),
            None => "none",
        };
        let span = tracing::info_span!(
            target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
            "verify_artifact",
            verifier = ArtifactVerifierIdentifier::Authenticode.name(),
            target_os = params.plan_params.target_os().name(),
            target_arch = params.plan_params.target_arch().name(),
            artifact_role = params.plan_params.expected_artifact_role().name(),
            update_channel = params.plan_params.required_update_channel().name(),
            bundle_form = input_forms.bundle_form.name(),
            provenance_form = input_forms.provenance_form.name(),
            execution_scope = execution_scope.name(),
            ticket_form = ticket_form_label,
        );
        Box::pin(
            async move {
                self.verify_artifact_inner(params, payload)
                    .await
                    .map_err(|err| *err)
            }
            .instrument(span),
        )
    }
}

fn lift_member_failure(
    failure: AuthenticodeVerifierFailure,
    unconsumed_single_use_ticket: Option<SingleUseWrapper>,
) -> Box<ArtifactVerifierError> {
    Box::new(
        AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
            failure,
            unconsumed_single_use_ticket,
        })
        .into_port_error(),
    )
}

fn log_and_lift_failure(
    failure: AuthenticodeVerifierFailure,
    unconsumed_single_use_ticket: Option<SingleUseWrapper>,
) -> Box<ArtifactVerifierError> {
    let disposition = failure.disposition().name();
    let recovery_action = failure.recovery_action().name();
    tracing::warn!(
        target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
        verifier = ArtifactVerifierIdentifier::Authenticode.name(),
        disposition = disposition,
        recovery_action = recovery_action,
        "authenticode artifact verification refused or failed"
    );
    lift_member_failure(failure, unconsumed_single_use_ticket)
}
