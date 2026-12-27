//! Sigstore `cosign` and Rekor transparency-log `IArtifactVerifierPort` process-boundary adapter verifying Sigstore bundles, Rekor inclusion proofs, `SHA-512` artifact digests, monotonic release-version downgrade floors, and active, historical-rotated, and revoked signing-key lifecycles fail-closed over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`artifact_verifier_port::declaration`], [`artifact_verifier_port::error`], [`artifact_verifier_port::port`], [`artifact_verifier_port::acceptance`], and [`artifact_verifier_port::call`].
//!
//! This folder of `adapter-artifact-verifier-sigstore` owns the concrete `Send`-future `IArtifactVerifierPort` adapter (`SigstoreArtifactVerifierAdapter`) for `SIGSTORE_VERIFIER_IDENTIFIER` (`ArtifactVerifierIdentifier::Sigstore` from [`crate::declaration`]) across `Linux`, `Macos`, and `Windows` release archives, confining `cosign` bundle JSON parsing, Rekor transparency-log Merkle inclusion and checkpoint verification, `p256` `ECDSA` and `fips204` `ML-DSA-87` signature verification, `sha2` `SHA-512` digest checks, `subtle` constant-time comparisons, and bounded `tokio::time` deadline enforcement privately inside this package (`S30@v2`).
//! Every port invocation runs inside a secret-free direct `tracing` span on `SIGSTORE_VERIFIER_TELEMETRY_TARGET` emitting structured outcome, ceiling, and deadline events rendered strictly as closed identifiers and form descriptors with zero measured durations or timers (`RO-04`, `RO-05@v2`), verified in `#[cfg(test)]` against `artifact_verifier_port::call` producer and consumer contract runners, `artifact_verifier_port::port_substitute` port-contract runner, and `telemetry_capture::capture`.
//! Because `SIGSTORE_SIDE_EFFECT_DECLARATION` is `NonIrreversiblePreExecutionCheck` (`StatelessIdempotentVerification`) and `SIGSTORE_INNER_SELECTION_POLICY` is `ZeroInnerFamilies`, `SigstoreArtifactVerifierAdapter` holds zero mutable cross-call state, zero lock guards across `.await`, and zero inner family collaborators, remains strictly `Send + Sync + 'static` and cancel-safe, and returns any `SingleUseWrapper` ticket unconsumed by move on every `ValueRefusal` or `PreEffectFailure` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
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
//! Architectural surface and owned types (with zero production `Default`, `unsafe`, `HashMap`, `HashSet`, vendor error leakage, or duration measurement):
//! - Telemetry target constant (`RO-04`, `RO-05@v2`):
//!   - `SIGSTORE_VERIFIER_TELEMETRY_TARGET: &str` (`"adapter_artifact_verifier_sigstore::adapter"`), identifying the direct `tracing` span and event target emitted by `SigstoreArtifactVerifierAdapter` and filtered by `telemetry_capture::capture` in `#[cfg(test)]`.
//! - Adapter parameter and owned adapter struct (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`):
//!   - `SigstoreArtifactVerifierAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying `pub declaration: SigstoreVerifierDeclaration` from [`crate::declaration`] (sealing validated `SigstoreVerifierSettings` from [`crate::settings`] alongside the canonical `ArtifactVerifierDeclaration` from [`artifact_verifier_port::declaration`]).
//!   - `SigstoreArtifactVerifierAdapter` (manual secret-free `Debug`, `Send + Sync + 'static`, omitting `Default`, implementing `IArtifactVerifierPort` from [`artifact_verifier_port::port`]):
//!     - Holds private `declaration: SigstoreVerifierDeclaration` with zero mutable shared state and zero lock guards or borrowed cells across `.await`.
//!     - Constructed infallibly via `SigstoreArtifactVerifierAdapter::from_validated(params: SigstoreArtifactVerifierAdapterParams) -> Self` because `SigstoreVerifierDeclaration` is already validated pre-fold by [`crate::settings`] and [`crate::declaration`], eliminating unreachable construction errors and panics.
//!     - Exposes read-only accessors `const fn sigstore_declaration(&self) -> &SigstoreVerifierDeclaration`, `const fn artifact_verifier_declaration(&self) -> &ArtifactVerifierDeclaration`, `const fn settings(&self) -> &SigstoreVerifierSettings`, `const fn identifier(&self) -> ArtifactVerifierIdentifier`, and composition-root wiring helper `fn into_registered_member(self) -> RegisteredArtifactVerifierMember` (constructing `RegisteredArtifactVerifierMember::new` from [`artifact_verifier_port::call`] over `self.artifact_verifier_declaration().clone()` and `Arc::new(self)`).
//! - Primary four-slot standalone adapter constructor (`deps`, fieldless `params`, validated `payload`, returning `SigstoreAdapterConstructionReturn`):
//!   - `SigstoreAdapterConstructionDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless — zero inner families under `ZeroInnerFamilies`).
//!   - `SigstoreAdapterConstructionParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless — validated declaration enters exclusively through `payload`).
//!   - `SigstoreAdapterConstructionPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying `pub declaration: SigstoreVerifierDeclaration`.
//!   - `SigstoreAdapterConstructionReturn` (`SigstoreArtifactVerifierAdapter`).
//!   - `ConstructSigstoreArtifactVerifierAdapterFn` (`fn(&SigstoreAdapterConstructionDeps, SigstoreAdapterConstructionParams, SigstoreAdapterConstructionPayload) -> SigstoreAdapterConstructionReturn`) and `pub fn construct_sigstore_artifact_verifier_adapter(deps: &SigstoreAdapterConstructionDeps, params: SigstoreAdapterConstructionParams, payload: SigstoreAdapterConstructionPayload) -> SigstoreAdapterConstructionReturn`.
//! - Private adapter-confined verification internals (`S30@v2`, `SI-04@v2`, `XA-08@v2`, `RO-04`, `RO-05@v2`):
//!   - Private `cosign` bundle JSON parser and Rekor transparency-log Merkle inclusion and checkpoint quorum verifier confining `serde_json`, `p256::ecdsa`, `fips204::ml_dsa_87`, `sha2::Sha512`, `subtle::ConstantTimeEq`, and `zeroize` locally with zero vendor types on the public surface.
//!   - Bounded `tokio::time::timeout` deadline wrapper enforcing `self.settings().call_deadline_millis()` over verification execution without measuring, storing, or reporting durations and without holding any `!Send` span guard across `.await`.
//!   - Rationale: sourcing `verified_at_unix_millis` from `payload.execution_context.execution_idempotency_key().issued_at_unix_millis()` (guaranteed `>= 1` by [`boundary_wrappers::idempotency_primitives`]) keeps verification deterministic under `ZeroInnerFamilies` with zero wall-clock or duration reads while preserving strict `SignerKeyTrustRule::evaluate_signing_time(provenance_view.signed_at_unix_millis)` enforcement.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` (`#[derive(Default)]`) and `build_*` builders: `SigstoreArtifactVerifierAdapterParamsOverrides`, `build_sigstore_artifact_verifier_adapter_params`, `build_sigstore_artifact_verifier_adapter`, `SigstoreAdapterConstructionDepsOverrides`, `build_sigstore_adapter_construction_deps`, `SigstoreAdapterConstructionParamsOverrides`, `build_sigstore_adapter_construction_params`, `SigstoreAdapterConstructionPayloadOverrides`, and `build_sigstore_adapter_construction_payload`.
//!   - Deterministic Sigstore `cosign` bundle and Rekor transparency-log fixture builders generating valid, rotated-historical, revoked, tampered-digest, bad-signature, malformed-bundle, and malformed-Rekor test artifacts over `p256`, `fips204`, and `sha2` for producer, consumer, and port contract runners, plus standalone function mock `mock_construct_sigstore_artifact_verifier_adapter` conforming to `ConstructSigstoreArtifactVerifierAdapterFn`.
//!
//! Branches (`SigstoreArtifactVerifierAdapter::from_validated`, accessors, `into_registered_member`, `Debug`, and `construct_sigstore_artifact_verifier_adapter`):
//! - `BRANCH-CONSTRUCT-ADAPTER-AND-REGISTER`: Condition: caller supplies validated `SigstoreVerifierDeclaration` via `SigstoreArtifactVerifierAdapter::from_validated` or `construct_sigstore_artifact_verifier_adapter`.
//!   Decision: seals `declaration` into private immutable state with zero process-boundary calls, formats secret-free `Debug` metadata (`SIGSTORE_VERIFIER_IDENTIFIER.name()` and `settings.trusted_root_id()`), and wires `RegisteredArtifactVerifierMember::new` via `into_registered_member` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `SigstoreVerifierDeclaration` accessors from [`crate::declaration`] and `RegisteredArtifactVerifierMember::new` from [`artifact_verifier_port::call`].
//!   Outcome: returns `SigstoreArtifactVerifierAdapter` (or `RegisteredArtifactVerifierMember`) exposing exact `sigstore_declaration()`, `artifact_verifier_declaration()`, `settings()`, and `identifier() == ArtifactVerifierIdentifier::Sigstore`.
//!
//! Branches (`IArtifactVerifierPort::verify_artifact` on `SigstoreArtifactVerifierAdapter`):
//! - `BRANCH-VERIFY-REFUSE-UNACCEPTED-SLOT-FORM`: Condition: pre-decode `admit_artifact_verifier_composition` over `self.artifact_verifier_declaration()`, `params.plan_params`, `payload.input.input_forms()`, `payload.execution_context.execution_idempotency_key().scope_kind()`, and `declared_provenance: None` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == Some(offending_slot)`.
//!   Decision: fails closed ahead of any product receipt decoding or single-use ticket commit, projects `ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot)`, emits a secret-free structured `tracing` refusal event in the verification span carrying closed verifier, disposition, and offending slot identifiers (`RO-04`, `RO-05@v2`), and preserves `payload.input.single_use_ticket` unconsumed by move (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `admit_artifact_verifier_composition` from [`artifact_verifier_port::acceptance`], `ArtifactVerifierSlotForm::from_input_forms` and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierRefusalDetail::ReceiptFormRefusal { verifier: Some(ArtifactVerifierIdentifier::Sigstore), slot_form }`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-STAGE-POLICY`: Condition: pre-decode `admit_artifact_verifier_composition` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == None` (stage execution scope, unsupported OS/architecture/role/channel matrix, missing cross-slot relation, or unemitted output attestation form).
//!   Decision: fails closed ahead of receipt decoding without misattributing a stage-level refusal to an input slot, carries `Box::new(composition_refusal)` inside `PreEffectMemberSourceErrorParams` under `PreEffectArtifactVerifierDisposition::ValueRefusal`, emits a secret-free structured `tracing` refusal event (`RO-04`, `RO-05@v2`), and preserves `payload.input.single_use_ticket` unconsumed by move (`IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `admit_artifact_verifier_composition` from [`artifact_verifier_port::acceptance`], `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, intact `ArtifactVerifierCompositionRefusal` member source recoverable via `downcast_member_source_ref`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-SETTINGS-TARGET-OS`: Condition: pre-decode family acceptance passes, and `self.declaration.admits_target_os(params.plan_params.target_os())` returns `false` because operator `SigstoreVerifierSettings::allowed_target_oses()` excludes `params.plan_params.target_os()`.
//!   Decision: fails closed before receipt decoding, emits a structured `tracing` refusal event naming `allowed_target_oses` and `target_os.name()` (`RO-04`, `RO-05@v2`), constructs `SigstoreVerifierError::from_kind` with `SigstoreVerifierErrorKind::UnsupportedTargetOs { target_os }`, and lifts infallibly into `ArtifactVerifierError` with unconsumed ticket recovery (`IC-02`, `XA-04`, `S30@v2`).
//!   Dependency: `SigstoreVerifierDeclaration::admits_target_os` from [`crate::declaration`], `SigstoreVerifierError::from_kind` and `SigstoreVerifierError::into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, opaque `SigstoreVerifierError` member source, `FetchAuthenticCompatibleArtifact`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-PLAN-BOUNDS-EXCEEDED`: Condition: pre-decode family acceptance and target-OS admission pass, and `self.declaration.admits_plan_bounds(&params.plan_params)` returns `false` because `params.plan_params` exceeds operator `SigstoreVerifierSettings` signer-key or pre-parse byte ceilings.
//!   Decision: refuses misconfigured stage bounds before verification, emits a structured `tracing` event naming the exceeded configuration ceiling (`RO-04`, `RO-05@v2`), constructs `SigstoreVerifierError::from_kind` with `SigstoreVerifierErrorKind::PlanBoundsExceeded`, and lifts into `ArtifactVerifierError` with unconsumed ticket recovery (`SI-04@v2`, `XA-04`, `S30@v2`).
//!   Dependency: `SigstoreVerifierDeclaration::admits_plan_bounds` from [`crate::declaration`], `SigstoreVerifierError::from_kind` and `SigstoreVerifierError::into_artifact_verifier_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::PreEffectFailure`, opaque `SigstoreVerifierError` member source, `VerifyConfigurationAndRetry`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-DEADLINE-EXCEEDED`: Condition: bounded `tokio::time::timeout` governed by `self.settings().call_deadline_millis()` elapses before Sigstore verification completes.
//!   Decision: cancels in-flight verification cleanly with zero side effects, emits a structured `tracing` event naming `call_deadline_millis` with zero measured duration fields (`RO-04`, `RO-05@v2`), constructs `SigstoreVerifierError::from_kind` with `SigstoreVerifierErrorKind::VerificationDeadlineExceeded { deadline_millis }`, and lifts into `ArtifactVerifierError` with unconsumed ticket recovery (`XA-04`, `S30@v2`).
//!   Dependency: `SigstoreVerifierSettings::call_deadline_millis` from [`crate::settings`], `SigstoreVerifierError::from_kind` and `SigstoreVerifierError::into_artifact_verifier_error` from [`crate::error`], `tokio::time::timeout`, and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::PreEffectFailure`, opaque `SigstoreVerifierError` member source, `VerifyConfigurationAndRetry`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-RECEIPT-DECODE-OR-CEILING`: Condition: within deadline, any slot receipt decoder fails (`SignedArtifactBundle::decode_receipt`, `ArtifactProvenanceBundle::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `HandshakeKeyCommitment::decode_receipt`, `PqKeyCommitment::decode_receipt`, or borrow-only `SingleUseWrapper::inspect_for_receipt`), or decoded artifact, bundle, or provenance byte lengths exceed `params.plan_params` ceilings (`max_artifact_bytes`, `max_signature_bundle_bytes`, `max_provenance_payload_bytes`).
//!   Decision: fails closed ahead of untrusted `cosign` or Rekor JSON parsing, emits a structured `tracing` refusal event naming closed disposition, detail, and any reached ceiling setting (`RO-04`, `RO-05@v2`), constructs `SigstoreVerifierError::from_kind` (`PortDeclarationRefusal`, `SingleUseWrapperFailure`, `ArtifactSizeCeilingExceeded`, `BundleSizeCeilingExceeded`, `ProvenanceSizeCeilingExceeded`, `UntrustedSignerCommitment`, or `RotationAnchorPolicyRefused`), and lifts into `ArtifactVerifierError` with unconsumed ticket recovery (`SI-04@v2`, `XA-04`, `S30@v2`).
//!   Dependency: product `decode_receipt` functions from [`artifact_verifier_port::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`], `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], `SigstoreVerifierError` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal` on declaration/ceiling/slot decode refusal or `PreEffectFailure` on `SingleUseWrapperFailure`, opaque `SigstoreVerifierError` member source, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-PLATFORM-MATRIX-OR-DOWNGRADE`: Condition: receipt decoding and pre-parse ceilings pass, and decoded `SignedArtifactBundleView` disagrees with `params.plan_params` (`target_os`, `target_arch`, `expected_artifact_role`, `required_update_channel`) or fails `ArtifactReleaseVersion::satisfies_floor(floor, params.plan_params.downgrade_policy())` against `installed_version_floor`.
//!   Decision: refuses cross-platform binary mismatches and monotonic release-version downgrades fail-closed before cryptographic activation (`IC-02`), emits a structured `tracing` refusal event (`RO-04`, `RO-05@v2`), constructs `SigstoreVerifierError::from_kind` (`UnsupportedTargetOs`, `TargetArchitectureMismatch`, `ArtifactRoleMismatch`, `UpdateChannelMismatch`, or `ReleaseVersionDowngradeRefused`), and lifts into `ArtifactVerifierError` with unconsumed ticket recovery (`IC-02`, `XA-04`, `S30@v2`).
//!   Dependency: `ArtifactReleaseVersion::satisfies_floor` from [`artifact_verifier_port::declaration`], `SigstoreVerifierError` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, opaque `SigstoreVerifierError` member source, `FetchAuthenticCompatibleArtifact`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-CROSS-SLOT-DIGEST-OR-SIGNER-MISMATCH`: Condition: platform matrix and downgrade checks pass, and `bundle_view` signer scheme or commitment disagrees with `HandshakeKeyCommitmentView`, `provenance_view.compatibility_suite_digest` disagrees with `CompatibilitySuiteIdView.bytes`, or `SHA-512(bundle_view.signature_bundle_bytes)` disagrees with `provenance_view.bundle_digest`.
//!   Decision: enforces constant-time `subtle::ConstantTimeEq` cross-slot digest and commitment matching (`SI-04@v2`), emits a structured `tracing` refusal event (`RO-04`, `RO-05@v2`), constructs `SigstoreVerifierError::from_kind` (`UntrustedSignerCommitment`, `CompatibilitySuiteDigestMismatch`, or `BundleDigestMismatch`), and lifts into `ArtifactVerifierError` with unconsumed ticket recovery (`SI-04@v2`, `XA-04`, `S30@v2`).
//!   Dependency: `SigstoreVerifierError` from [`crate::error`], `sha2`, `subtle`, and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, opaque `SigstoreVerifierError` member source, `FetchAuthenticCompatibleArtifact`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-SIGNER-LIFECYCLE-OR-ROTATION-ANCHOR`: Condition: cross-slot digest checks pass, and `(signer_scheme, signer_key_commitment)` is absent from `params.plan_params.trusted_signers()`, `SignerKeyTrustRule::evaluate_signing_time(provenance_view.signed_at_unix_millis)` returns `SignerRevoked`, `PrecedesKeyValidity`, `ExceedsKeyRetirement`, or `ZeroSigningTimestamp`, `self.declaration.admits_signer_lifecycle(rule.lifecycle_state())` returns `false` (`RetiredHistorical` under `ActiveOnly` or `Revoked` unconditionally), or `rotation_anchor` violates `params.plan_params.rotation_anchor_policy()` or fails `ML-DSA-87` anchor verification.
//!   Decision: enforces fail-closed trusted-signer, historical validity-window, unconditional revocation, and `ML-DSA-87` rotation-anchor governance (`XA-08@v2`), emits a structured `tracing` refusal event (`RO-04`, `RO-05@v2`), constructs `SigstoreVerifierError::from_kind` (`UntrustedSignerCommitment`, `SignerLifecycleRefused`, or `RotationAnchorPolicyRefused`), and lifts into `ArtifactVerifierError` with unconsumed ticket recovery (`XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `TrustedSignerKeyId::try_new` and `SignerKeyTrustRule::evaluate_signing_time` from [`artifact_verifier_port::declaration`], `SigstoreVerifierDeclaration::admits_signer_lifecycle` from [`crate::declaration`], `SigstoreVerifierError` from [`crate::error`], `fips204`, and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, opaque `SigstoreVerifierError` member source, `FetchAuthenticCompatibleArtifact`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-REFUSE-MALFORMED-OR-FORGED-COSIGN-OR-REKOR`: Condition: cross-slot bindings and signer lifecycle pass, and private `cosign` bundle parsing or signature/artifact-digest verification fails (`MalformedCosignBundle { detail: CosignBundleDefect }`, `ArtifactDigestMismatch`, `UntrustedSignerCommitment`, or `CosignSignatureVerificationFailed`), or private Rekor transparency-log attestation parsing, log-index binding, `SHA-512` Merkle inclusion proof, or `min_rekor_checkpoint_quorum` verification fails (`MalformedRekorAttestation { detail: RekorAttestationDefect }`).
//!   Decision: confines every `serde_json`, `p256`, `fips204`, and `sha2` verification defect locally inside `SigstoreVerifierError` without leaking vendor error types (`S30@v2`), emits a structured `tracing` refusal event carrying closed defect identifiers and zero secret bytes (`RO-04`, `RO-05@v2`), and lifts into `ArtifactVerifierError` with unconsumed ticket recovery (`SI-04@v2`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `SigstoreVerifierSettings` accessors from [`crate::settings`], `SigstoreVerifierError` from [`crate::error`], `serde_json`, `p256`, `fips204`, `sha2`, `subtle`, and `tracing`.
//!   Outcome: returns `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, opaque `SigstoreVerifierError` member source, `FetchAuthenticCompatibleArtifact`, unconsumed `Option<SingleUseWrapper>` preserved).
//! - `BRANCH-VERIFY-ATTESTATION-VERIFIED-AND-EMITTED`: Condition: pre-decode acceptance, operator bounds, bounded deadline, receipt decoding, platform matrix, downgrade floor, cross-slot digest binding, active or historical-validity-window signing-key lifecycle (`XA-08@v2`), rotation-anchor check, `cosign` signature and `SHA-512` artifact digest verification, Rekor transparency-log inclusion and checkpoint quorum verification, `VerifiedArtifactAttestation::try_new`, and optional `SingleUseWrapper::commit` (`SingleUseCommitMode::OutputEmission`) all succeed.
//!   Decision: encodes `VerifiedArtifactAttestation` under `params.plan_params.expected_output_attestation_form()` with `verified_at_unix_millis` sourced deterministically from `payload.execution_context.execution_idempotency_key().issued_at_unix_millis()`, commits any present `SingleUseWrapper` once, and emits a secret-free structured `tracing` verified-outcome event with zero duration fields (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `VerifiedArtifactAttestation::try_new` from [`artifact_verifier_port::declaration`], `ExecutionStageIdempotencyKey::issued_at_unix_millis` from [`boundary_wrappers::idempotency_primitives`], `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`], and `tracing`.
//!   Outcome: returns `Ok(ArtifactVerifierOutput { verified_attestation, single_use_commit_receipt })`.

mod cosign_rekor;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_crypto;
#[cfg(any(test, feature = "test-support"))]
mod mock_fixtures;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_telemetry;
#[cfg(test)]
mod test_verify;
mod verify;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::fmt;
use std::sync::Arc;

use artifact_verifier_port::call::{
    RegisteredArtifactVerifierMember, RegisteredArtifactVerifierMemberParams,
};
use artifact_verifier_port::declaration::{
    ArtifactVerifierDeclaration, ArtifactVerifierIdentifier,
};
use artifact_verifier_port::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    IArtifactVerifierPort,
};

use crate::declaration::{SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration};
use crate::settings::SigstoreVerifierSettings;

impl SigstoreArtifactVerifierAdapter {
    /// Infallibly seals an already-validated [`SigstoreVerifierDeclaration`] into an immutable, stateless [`SigstoreArtifactVerifierAdapter`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    #[must_use]
    pub fn from_validated(params: SigstoreArtifactVerifierAdapterParams) -> Self {
        Self {
            declaration: params.declaration,
        }
    }

    /// Borrows the sealed [`SigstoreVerifierDeclaration`].
    #[must_use]
    pub const fn sigstore_declaration(&self) -> &SigstoreVerifierDeclaration {
        &self.declaration
    }

    /// Borrows the canonical [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub const fn artifact_verifier_declaration(&self) -> &ArtifactVerifierDeclaration {
        self.declaration.artifact_verifier_declaration()
    }

    /// Borrows the validated [`SigstoreVerifierSettings`].
    #[must_use]
    pub const fn settings(&self) -> &SigstoreVerifierSettings {
        self.declaration.settings()
    }

    /// Returns the closed verifier member identifier ([`SIGSTORE_VERIFIER_IDENTIFIER`]).
    #[must_use]
    pub const fn identifier(&self) -> ArtifactVerifierIdentifier {
        self.declaration.identifier()
    }

    /// Consumes `self` and wraps it with its canonical [`ArtifactVerifierDeclaration`] into a [`RegisteredArtifactVerifierMember`] for composition-root wiring (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    #[must_use]
    pub fn into_registered_member(self) -> RegisteredArtifactVerifierMember {
        let declaration = self.artifact_verifier_declaration().clone();
        RegisteredArtifactVerifierMember::new(RegisteredArtifactVerifierMemberParams {
            declaration,
            port: Arc::new(self),
        })
    }
}

impl fmt::Debug for SigstoreArtifactVerifierAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SigstoreArtifactVerifierAdapter")
            .field("identifier", &SIGSTORE_VERIFIER_IDENTIFIER.name())
            .field("trusted_root_id", &self.settings().trusted_root_id())
            .finish()
    }
}

impl IArtifactVerifierPort for SigstoreArtifactVerifierAdapter {
    fn verify_artifact<'a>(
        &'a self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a> {
        verify::execute_verify_artifact(self, params, payload)
    }
}

/// Primary four-slot standalone adapter constructor delegating infallibly to [`SigstoreArtifactVerifierAdapter::from_validated`] with zero inner families (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CONSTRUCT-ADAPTER-AND-REGISTER
/// // Contract: construct_sigstore_artifact_verifier_adapter constructs SigstoreArtifactVerifierAdapter from a validated SigstoreVerifierDeclaration under ZeroInnerFamilies.
/// // Arrange: fieldless deps and params paired with a validated SigstoreVerifierDeclaration in payload.
/// // Act: invoke construct_sigstore_artifact_verifier_adapter(&deps, params, payload).
/// // Assert: returned adapter exposes ArtifactVerifierIdentifier::Sigstore and matching settings.
/// use adapter_artifact_verifier_sigstore::adapter::{
///     SigstoreAdapterConstructionDeps, SigstoreAdapterConstructionParams,
///     SigstoreAdapterConstructionPayload, construct_sigstore_artifact_verifier_adapter,
/// };
/// use adapter_artifact_verifier_sigstore::declaration::{
///     SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration,
///     ValidatedSigstoreDeclarationParams,
/// };
/// use adapter_artifact_verifier_sigstore::settings::SigstoreVerifierSettings;
///
/// // Arrange
/// let deps = SigstoreAdapterConstructionDeps {};
/// let params = SigstoreAdapterConstructionParams {};
/// let declaration = SigstoreVerifierDeclaration::from_validated(
///     ValidatedSigstoreDeclarationParams {
///         settings: SigstoreVerifierSettings::shipped_defaults(),
///     },
/// );
/// let payload = SigstoreAdapterConstructionPayload {
///     declaration: declaration.clone(),
/// };
///
/// // Act
/// let adapter = construct_sigstore_artifact_verifier_adapter(&deps, params, payload);
///
/// // Assert
/// assert_eq!(adapter.identifier(), SIGSTORE_VERIFIER_IDENTIFIER);
/// assert_eq!(adapter.sigstore_declaration(), &declaration);
/// ```
#[must_use]
pub fn construct_sigstore_artifact_verifier_adapter(
    _deps: &SigstoreAdapterConstructionDeps,
    _params: SigstoreAdapterConstructionParams,
    payload: SigstoreAdapterConstructionPayload,
) -> SigstoreAdapterConstructionReturn {
    SigstoreArtifactVerifierAdapter::from_validated(SigstoreArtifactVerifierAdapterParams {
        declaration: payload.declaration,
    })
}
