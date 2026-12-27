//! Thread-safe uniquely owned `SigstoreVerifierError` confining `cosign`/Rekor vendor errors locally, enforcing secret-free `XA-04` diagnostics, lifting infallibly into `ArtifactVerifierError` with opaque member-source downcasting, and recovering unconsumed `SingleUseWrapper` tickets by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`artifact_verifier_port::declaration`], and [`artifact_verifier_port::error`].
//!
//! This folder of `adapter-artifact-verifier-sigstore` owns the member error hierarchy for `SIGSTORE_VERIFIER_IDENTIFIER` (`ArtifactVerifierIdentifier::Sigstore` from [`crate::declaration`]), keeping every third-party `cosign`, Rekor, JSON, and cryptographic verifier error strictly private inside the adapter package (`S30@v2`).
//! Because `SIGSTORE_SIDE_EFFECT_DECLARATION` is `NonIrreversiblePreExecutionCheck` and `SIGSTORE_INNER_SELECTION_POLICY` is `ZeroInnerFamilies`, every live `SigstoreVerifierError` narrows statically to `PreEffectArtifactVerifierDisposition` (`ValueRefusal` or `PreEffectFailure` from [`artifact_verifier_port::error`]), making `SettledPostEffectFailure` and `AmbiguousInFlightFailure` unrepresentable at the member level.
//! Pre-execution artifact, bundle, provenance, digest, and size-ceiling refusals (`SI-04@v2`), OS/architecture/role/channel and monotonic release-version downgrade refusals (`IC-02`), signing-key trust, historical validity-window, rotation-anchor, and unconditional revocation refusals (`XA-08@v2`), and pre-effect deadline, plan-bound, and wrapper failures surface with secret-free form-descriptor-only diagnostics and safe `ArtifactVerifierRecoveryAction` guidance (`XA-04`), lifting into `ArtifactVerifierError` while preserving by-move `SingleUseWrapper` recovery and by-reference `downcast_member_source_ref::<SigstoreVerifierError>()` downcasting.
//!
//! Requirements:
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-04`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types (with zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`, and zero shared prefix or suffix across closed enum variants):
//! - Closed vendor-confining parse and proof defect identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending `Ord` and nonzero `wire_code` (`1_u8..=5_u8`) order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn wire_code(self) -> u8`:
//!   - `CosignBundleDefect` (`EmptyPayload`, `InvalidJsonStructure`, `MissingSignatureField`, `UnsupportedMediaType`, `InvalidCertificateChain`; spellings `"empty_payload"`, `"invalid_json_structure"`, `"missing_signature_field"`, `"unsupported_media_type"`, `"invalid_certificate_chain"`; wire codes `1_u8..=5_u8`) confining untrusted `cosign` bundle parsing and structural failures locally without exposing vendor error types (`SI-04@v2`, `S30@v2`).
//!   - `RekorAttestationDefect` (`EmptyLogProof`, `MalformedCheckpoint`, `InvalidInclusionPath`, `CheckpointSignatureMismatch`, `LogIndexMismatch`; spellings `"empty_log_proof"`, `"malformed_checkpoint"`, `"invalid_inclusion_path"`, `"checkpoint_signature_mismatch"`, `"log_index_mismatch"`; wire codes `1_u8..=5_u8`) confining untrusted Rekor transparency-log attestation and Merkle inclusion failures locally without exposing vendor error types (`SI-04@v2`, `S30@v2`).
//! - Closed member error detail enum `SigstoreVerifierErrorKind` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`), carrying zero raw secret bytes, zero raw artifact bytes, and zero vendor crate error handles:
//!   - `SI-04@v2` pre-execution payload, bundle, provenance, digest, and signature refusals (`PreEffectArtifactVerifierDisposition::ValueRefusal`): `ArtifactSizeCeilingExceeded { actual_bytes: u64, max_bytes: u64 }`, `BundleSizeCeilingExceeded { actual_bytes: usize, max_bytes: usize }`, `ProvenanceSizeCeilingExceeded { actual_bytes: usize, max_bytes: usize }`, `ArtifactDigestMismatch`, `BundleDigestMismatch`, `CompatibilitySuiteDigestMismatch`, `MalformedCosignBundle { detail: CosignBundleDefect }`, `MalformedRekorAttestation { detail: RekorAttestationDefect }`, and `CosignSignatureVerificationFailed`.
//!   - `IC-02` platform-matrix and monotonic version-floor refusals (`PreEffectArtifactVerifierDisposition::ValueRefusal`): `UnsupportedTargetOs { target_os: ArtifactTargetOs }`, `TargetArchitectureMismatch { expected_arch: ArtifactTargetArchitecture, actual_arch: ArtifactTargetArchitecture }`, `ArtifactRoleMismatch { expected_role: NativeArtifactRole, actual_role: NativeArtifactRole }`, `UpdateChannelMismatch { expected_channel: ArtifactUpdateChannel, actual_channel: ArtifactUpdateChannel }`, and `ReleaseVersionDowngradeRefused { installed_floor: ArtifactReleaseVersion, candidate_version: ArtifactReleaseVersion }` over [`artifact_verifier_port::declaration`].
//!   - `XA-08@v2` signing-key trust, lifecycle, and rotation-anchor refusals (`PreEffectArtifactVerifierDisposition::ValueRefusal`): `UntrustedSignerCommitment`, `SignerLifecycleRefused { lifecycle_state: SigningKeyLifecycleState, timestamp_decision: SignerTimestampDecision }`, and `RotationAnchorPolicyRefused`.
//!   - Single-use ticket policy and port-declaration refusals (`PreEffectArtifactVerifierDisposition::ValueRefusal`): `SingleUseTicketPolicyRefused { received_form: Option<SingleUseFormDescriptor> }` over [`boundary_wrappers::single_use_wrapper`] (carrying `SecretFormDescriptor` metadata from [`boundary_wrappers::secret_wrapper`] without secret bytes) and `PortDeclarationRefusal(ArtifactVerifierDeclarationError)` over [`artifact_verifier_port::declaration`].
//!   - Pre-effect operational, deadline, and boundary-wrapper failures (`PreEffectArtifactVerifierDisposition::PreEffectFailure`): `PlanBoundsExceeded`, `VerificationDeadlineExceeded { deadline_millis: u64 }`, `SingleUseWrapperFailure(SingleUseWrapperError)` over [`boundary_wrappers::single_use_wrapper`], `IdempotencyPrimitiveFailure(IdempotencyPrimitiveError)` over [`boundary_wrappers::idempotency_primitives`], and `SecretWrapperFailure(SecretWrapperError)` over [`boundary_wrappers::secret_wrapper`].
//!   - Exposes total `const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition` mapping every variant deterministically to `ValueRefusal` or `PreEffectFailure`.
//!   - Rationale: deriving `PreEffectArtifactVerifierDisposition` totally from `SigstoreVerifierErrorKind` prevents any caller from pairing a cryptographic or downgrade value refusal with `PreEffectFailure` or a deadline failure with `ValueRefusal`, and makes post-effect or in-flight dispositions unrepresentable for a `NonIrreversiblePreExecutionCheck` adapter.
//! - Uniquely owned move-only member error `SigstoreVerifierError` (`!Clone`, `!Copy`, `PartialEq`, `Eq`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`), holding private `kind: SigstoreVerifierErrorKind` and private `unconsumed_single_use_ticket: Option<SingleUseWrapper>` from [`boundary_wrappers::single_use_wrapper`]:
//!   - Infallible constructors: `SigstoreVerifierError::from_kind(params: SigstoreVerifierErrorParams) -> Self` (`SigstoreVerifierErrorParams { pub kind: SigstoreVerifierErrorKind, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`) and `SigstoreVerifierError::from_single_use_commit_error(error: SingleUseCommitError) -> Self` (extracting `error.reason` into `SingleUseWrapperFailure` and moving `error.into_unconsumed()` into `Some(unconsumed)`).
//!   - Non-consuming inspection: `const fn verifier(&self) -> ArtifactVerifierIdentifier` (returning `SIGSTORE_VERIFIER_IDENTIFIER` from [`crate::declaration`]), `const fn kind(&self) -> &SigstoreVerifierErrorKind`, `const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition`, `const fn disposition(&self) -> ArtifactVerifierDisposition`, `const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction` (`FetchAuthenticCompatibleArtifact` on `ValueRefusal`, `VerifyConfigurationAndRetry` on `PreEffectFailure`, `XA-04`), `fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper>`, and `fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>`.
//!   - Consuming single-use ticket recovery: `fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>` and `fn split_unconsumed_single_use_ticket(self) -> SigstoreVerifierErrorTicketSplit` (`SigstoreVerifierErrorTicketSplit { pub error_without_ticket: SigstoreVerifierError, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`).
//!   - Explicit infallible lift into [`artifact_verifier_port::error`]: `fn into_artifact_verifier_error(self) -> ArtifactVerifierError` and `impl From<SigstoreVerifierError> for ArtifactVerifierError` delegating to `into_artifact_verifier_error`.
//!     Splits `unconsumed_single_use_ticket` out of `self` via `split_unconsumed_single_use_ticket`, boxes `error_without_ticket` as `Box<dyn std::error::Error + Send + Sync + 'static>`, and constructs `ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams { spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(PreEffectMemberSourceErrorParams { disposition, verifier: SIGSTORE_VERIFIER_IDENTIFIER, source: Box::new(error_without_ticket), unconsumed_single_use_ticket }) })` so `ArtifactVerifierError::downcast_member_source_ref::<SigstoreVerifierError>()` recovers `&SigstoreVerifierError` by reference while `ArtifactVerifierError::into_unconsumed_single_use_ticket()` recovers the exact moved `SingleUseWrapper` (`S30@v2`, `XA-04`).
//!   - Outer `PartialEq` and `Eq`: compares `self.kind == other.kind` and compares `unconsumed_single_use_ticket` via `SingleUseWrapper`'s constant-time form-and-content `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and via `Option<SingleUseFormDescriptor>` otherwise so production code never compares raw secret or single-use bytes.
//!   - Secret-free `Debug`, `Display`, and `std::error::Error::source`: `Debug` and `Display` render `adapter-artifact-verifier-sigstore`, `SIGSTORE_VERIFIER_IDENTIFIER.name()`, `disposition().name()`, `kind`, `SingleUseFormDescriptor` metadata alone (never reading or emitting raw secret or public single-use bytes), and safe `recovery_action().name()` with zero verification-bypass suggestions (`XA-04`); `std::error::Error::source` returns `Some(inner)` on `PortDeclarationRefusal`, `SingleUseWrapperFailure`, `IdempotencyPrimitiveFailure`, and `SecretWrapperFailure`, and `None` on every direct Sigstore verification variant.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders: `SigstoreVerifierErrorParamsOverrides`, `build_sigstore_verifier_error_params`, `build_sigstore_verifier_error`, `SigstoreVerifierErrorTicketSplitOverrides`, and `build_sigstore_verifier_error_ticket_split` (reusing `build_single_use_wrapper` and `build_public_single_use_wrapper` from [`boundary_wrappers::single_use_wrapper`], and `build_artifact_release_version` from [`artifact_verifier_port::declaration`]).
//!
//! Branches (canonical `Ord`, `ALL`, and `BTreeSet` ordering across `CosignBundleDefect` and `RekorAttestationDefect`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `CosignBundleDefect::ALL` and `RekorAttestationDefect::ALL` are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` and nonzero `wire_code` (`1_u8..=5_u8`) order.
//!   Dependency: `Ord::cmp`, `CosignBundleDefect::wire_code`, and `RekorAttestationDefect::wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes.
//!
//! Branches (`CosignBundleDefect::name`, `CosignBundleDefect::wire_code`, `RekorAttestationDefect::name`, and `RekorAttestationDefect::wire_code`):
//! - `BRANCH-DEFECT-SPELLING-AND-WIRE-CODE`: Condition: any closed `CosignBundleDefect` or `RekorAttestationDefect` variant is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`1_u8..=5_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`SigstoreVerifierErrorKind::pre_effect_disposition`):
//! - `BRANCH-KIND-DISPOSITION-VALUE-REFUSAL`: Condition: `self` is any `SI-04@v2` payload/bundle/provenance/digest/signature refusal, `IC-02` platform-matrix/downgrade refusal, `XA-08@v2` signer-trust/lifecycle/rotation-anchor refusal, `SingleUseTicketPolicyRefused`, or `PortDeclarationRefusal`.
//!   Decision: exhaustive `match` classifies cryptographic, structural, compatibility, downgrade, key-lifecycle, ticket-policy, and port-declaration refusals as value refusals with zero irreversible effect performed (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: none.
//!   Outcome: returns `PreEffectArtifactVerifierDisposition::ValueRefusal`.
//! - `BRANCH-KIND-DISPOSITION-PRE-EFFECT-FAILURE`: Condition: `self` is `PlanBoundsExceeded`, `VerificationDeadlineExceeded`, `SingleUseWrapperFailure`, `IdempotencyPrimitiveFailure`, or `SecretWrapperFailure`.
//!   Decision: exhaustive `match` classifies plan-bound mismatches, bounded verification deadline expirations, and boundary-wrapper failures as pre-effect operational failures before any artifact activation (`XA-04`, `S30@v2`).
//!   Dependency: none.
//!   Outcome: returns `PreEffectArtifactVerifierDisposition::PreEffectFailure`.
//!
//! Branches (`SigstoreVerifierError::from_kind` and `SigstoreVerifierError::from_single_use_commit_error`):
//! - `BRANCH-FROM-KIND-CONSTRUCT`: Condition: caller supplies `SigstoreVerifierErrorParams { kind, unconsumed_single_use_ticket }` (with `unconsumed_single_use_ticket` either `None` or `Some(SingleUseWrapper)`).
//!   Decision: seals `kind` and `unconsumed_single_use_ticket` directly into private uniquely owned fields with zero runtime checks, zero cloning, and zero panics.
//!   Dependency: none.
//!   Outcome: returns `SigstoreVerifierError` carrying `kind` and `unconsumed_single_use_ticket`.
//! - `BRANCH-FROM-SINGLE-USE-COMMIT-ERROR`: Condition: caller supplies `SingleUseCommitError` from a refused `SingleUseWrapper::commit` transition in [`boundary_wrappers::single_use_wrapper`].
//!   Decision: reads `error.reason` into `SigstoreVerifierErrorKind::SingleUseWrapperFailure` and moves out `error.into_unconsumed()` into `Some(unconsumed)` without cloning or exposing raw ticket bytes.
//!   Dependency: `SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `SigstoreVerifierError` with `PreEffectArtifactVerifierDisposition::PreEffectFailure`, `SingleUseWrapperFailure(reason)`, and `Some(unconsumed)`.
//!
//! Branches (`SigstoreVerifierError` inspection accessors: `verifier`, `kind`, `pre_effect_disposition`, `disposition`, `recovery_action`, `unconsumed_single_use_ticket`, and `unconsumed_single_use_ticket_form`):
//! - `BRANCH-INSPECT-VALUE-REFUSAL`: Condition: `self.kind.pre_effect_disposition()` equals `PreEffectArtifactVerifierDisposition::ValueRefusal` (with `unconsumed_single_use_ticket` either `None` or `Some`).
//!   Decision: returns `SIGSTORE_VERIFIER_IDENTIFIER`, `&self.kind`, `PreEffectArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact` (never suggesting verification bypasses, `XA-04`), and borrowed ticket / `SingleUseFormDescriptor` metadata.
//!   Dependency: `SigstoreVerifierErrorKind::pre_effect_disposition`, `PreEffectArtifactVerifierDisposition::into_disposition` from [`artifact_verifier_port::error`], and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns exact member identifier, kind, value-refusal disposition, safe recovery action, and optional borrowed ticket or form descriptor.
//! - `BRANCH-INSPECT-PRE-EFFECT-FAILURE`: Condition: `self.kind.pre_effect_disposition()` equals `PreEffectArtifactVerifierDisposition::PreEffectFailure` (with `unconsumed_single_use_ticket` either `None` or `Some`).
//!   Decision: returns `SIGSTORE_VERIFIER_IDENTIFIER`, `&self.kind`, `PreEffectArtifactVerifierDisposition::PreEffectFailure`, `ArtifactVerifierDisposition::PreEffectFailure`, `ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry` (`XA-04`), and borrowed ticket / `SingleUseFormDescriptor` metadata.
//!   Dependency: `SigstoreVerifierErrorKind::pre_effect_disposition`, `PreEffectArtifactVerifierDisposition::into_disposition` from [`artifact_verifier_port::error`], and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns exact member identifier, kind, pre-effect failure disposition, safe recovery action, and optional borrowed ticket or form descriptor.
//!
//! Branches (`SigstoreVerifierError::into_unconsumed_single_use_ticket` and `SigstoreVerifierError::split_unconsumed_single_use_ticket`):
//! - `BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT`: Condition: `self` holds `unconsumed_single_use_ticket: Some(ticket)`.
//!   Decision: moves `ticket` out by value (and on `split_unconsumed_single_use_ticket`, retains `error_without_ticket` with unchanged `kind` and `unconsumed_single_use_ticket: None`).
//!   Dependency: none.
//!   Outcome: returns `Some(SingleUseWrapper)` from `into_unconsumed_single_use_ticket`, or `SigstoreVerifierErrorTicketSplit { error_without_ticket, unconsumed_single_use_ticket: Some(ticket) }` from `split_unconsumed_single_use_ticket`.
//! - `BRANCH-EXTRACT-UNCONSUMED-TICKET-ABSENT`: Condition: `self` holds `unconsumed_single_use_ticket: None`.
//!   Decision: consumes `self` cleanly without synthesizing or defaulting any single-use wrapper.
//!   Dependency: none.
//!   Outcome: returns `None` from `into_unconsumed_single_use_ticket`, or `SigstoreVerifierErrorTicketSplit { error_without_ticket, unconsumed_single_use_ticket: None }` from `split_unconsumed_single_use_ticket`.
//!
//! Branches (`SigstoreVerifierError::into_artifact_verifier_error` and `From<SigstoreVerifierError> for ArtifactVerifierError`):
//! - `BRANCH-LIFT-VALUE-REFUSAL-WITH-OR-WITHOUT-TICKET`: Condition: `self.pre_effect_disposition()` equals `PreEffectArtifactVerifierDisposition::ValueRefusal` (with `unconsumed_single_use_ticket` either `None` or `Some(ticket)`).
//!   Decision: splits `unconsumed_single_use_ticket` via `split_unconsumed_single_use_ticket`, boxes `error_without_ticket` as `Box<dyn std::error::Error + Send + Sync + 'static>`, and lifts infallibly into `ArtifactVerifierError::from_validated` under `ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource` with `verifier: SIGSTORE_VERIFIER_IDENTIFIER` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `SigstoreVerifierError::split_unconsumed_single_use_ticket` and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`].
//!   Outcome: returns `ArtifactVerifierError` with `ArtifactVerifierDisposition::ValueRefusal`, `verifier() == Some(ArtifactVerifierIdentifier::Sigstore)`, `downcast_member_source_ref::<SigstoreVerifierError>() == Some(&error_without_ticket)`, `recovery_action() == FetchAuthenticCompatibleArtifact`, and the exact moved `Option<SingleUseWrapper>`.
//! - `BRANCH-LIFT-PRE-EFFECT-FAILURE-WITH-OR-WITHOUT-TICKET`: Condition: `self.pre_effect_disposition()` equals `PreEffectArtifactVerifierDisposition::PreEffectFailure` (with `unconsumed_single_use_ticket` either `None` or `Some(ticket)`).
//!   Decision: splits `unconsumed_single_use_ticket` via `split_unconsumed_single_use_ticket`, boxes `error_without_ticket` as `Box<dyn std::error::Error + Send + Sync + 'static>`, and lifts infallibly into `ArtifactVerifierError::from_validated` under `ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource` with `verifier: SIGSTORE_VERIFIER_IDENTIFIER` (`XA-04`, `S30@v2`).
//!   Dependency: `SigstoreVerifierError::split_unconsumed_single_use_ticket` and `ArtifactVerifierError::from_validated` from [`artifact_verifier_port::error`].
//!   Outcome: returns `ArtifactVerifierError` with `ArtifactVerifierDisposition::PreEffectFailure`, `verifier() == Some(ArtifactVerifierIdentifier::Sigstore)`, `downcast_member_source_ref::<SigstoreVerifierError>() == Some(&error_without_ticket)`, `recovery_action() == VerifyConfigurationAndRetry`, and the exact moved `Option<SingleUseWrapper>`.
//!
//! Branches (`SigstoreVerifierError::eq` for `PartialEq` and `Eq`):
//! - `BRANCH-ERROR-EQUALITY-MATCH`: Condition: two `SigstoreVerifierError` values carry equal `kind` values and equal `unconsumed_single_use_ticket` values (`SingleUseWrapper::eq` under `#[cfg(any(test, feature = "test-support"))]`, or `Option<SingleUseFormDescriptor>` equality otherwise).
//!   Decision: compares `self.kind == other.kind` and delegates optional ticket comparison to constant-time test equality or production form-descriptor equality without reading raw secret bytes in production.
//!   Dependency: `SigstoreVerifierErrorKind::eq` and `SingleUseWrapper::eq` / `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQUALITY-MISMATCH`: Condition: two `SigstoreVerifierError` values differ in `kind` or in `unconsumed_single_use_ticket` (presence, form descriptor, or test-mode constant-time payload bytes).
//!   Decision: compares `self.kind == other.kind` and optional ticket equality, rejecting any mismatch.
//!   Dependency: `SigstoreVerifierErrorKind::eq` and `SingleUseWrapper::eq` / `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `false`.
//!
//! Branches (`Debug`, `Display`, and `std::error::Error::source` across `SigstoreVerifierError`, `SigstoreVerifierErrorKind`, `CosignBundleDefect`, and `RekorAttestationDefect`):
//! - `BRANCH-DIAGNOSTICS-AND-SOURCE-WRAPPED-CALLEE`: Condition: `SigstoreVerifierError` holding `PortDeclarationRefusal(inner)`, `SingleUseWrapperFailure(inner)`, `IdempotencyPrimitiveFailure(inner)`, or `SecretWrapperFailure(inner)` (with optional `SingleUseWrapper`) is formatted via `Debug` or `Display` or queried via `std::error::Error::source`.
//!   Decision: renders `adapter-artifact-verifier-sigstore`, `SIGSTORE_VERIFIER_IDENTIFIER.name()`, `disposition().name()`, the wrapped secret-free callee diagnostic, `SingleUseFormDescriptor` metadata alone (never reading or formatting raw secret or public single-use bytes), and `recovery_action().name()` (`XA-04`), and returns `Some(inner)` from `std::error::Error::source`.
//!   Dependency: `ArtifactVerifierIdentifier::name` from [`artifact_verifier_port::declaration`], `ArtifactVerifierDisposition::name` and `ArtifactVerifierRecoveryAction::name` from [`artifact_verifier_port::error`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and inner error `Display` implementations.
//!   Outcome: writes secret-free `Debug`/`Display` output with zero bypass suggestions and returns `Some(inner)`.
//! - `BRANCH-DIAGNOSTICS-AND-SOURCE-DIRECT-SIGSTORE`: Condition: `SigstoreVerifierError` holding any direct `SI-04@v2`, `IC-02`, `XA-08@v2`, ticket-policy, plan-bound, or deadline `SigstoreVerifierErrorKind` variant (or `CosignBundleDefect` / `RekorAttestationDefect` directly) is formatted via `Debug` or `Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats closed identifiers, numeric bounds, `ArtifactReleaseVersion` / `ArtifactTargetOs` / `SigningKeyLifecycleState` / `SignerTimestampDecision` / `CosignBundleDefect` / `RekorAttestationDefect` names, `SingleUseFormDescriptor` metadata alone, and safe `recovery_action().name()` (`XA-04`), returning `None` from `std::error::Error::source`.
//!   Dependency: `<ClosedSet>::name` across [`artifact_verifier_port::declaration`] and [`artifact_verifier_port::error`], `CosignBundleDefect::name`, `RekorAttestationDefect::name`, and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free `Debug`/`Display` output with zero bypass suggestions and returns `None`.

mod fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_diagnostics;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use artifact_verifier_port::declaration::ArtifactVerifierIdentifier;
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
    PreEffectArtifactVerifierDisposition, PreEffectMemberSourceErrorParams,
    ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitError, SingleUseFormDescriptor, SingleUseWrapper,
};

use crate::declaration::SIGSTORE_VERIFIER_IDENTIFIER;

impl CosignBundleDefect {
    /// All closed `cosign` bundle defects in strictly ascending [`Ord`] and nonzero `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::EmptyPayload,
        Self::InvalidJsonStructure,
        Self::MissingSignatureField,
        Self::UnsupportedMediaType,
        Self::InvalidCertificateChain,
    ];

    /// Returns the canonical lowercase snake-case spelling for this defect.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EmptyPayload => "empty_payload",
            Self::InvalidJsonStructure => "invalid_json_structure",
            Self::MissingSignatureField => "missing_signature_field",
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::InvalidCertificateChain => "invalid_certificate_chain",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this defect.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EmptyPayload => 1,
            Self::InvalidJsonStructure => 2,
            Self::MissingSignatureField => 3,
            Self::UnsupportedMediaType => 4,
            Self::InvalidCertificateChain => 5,
        }
    }
}

impl RekorAttestationDefect {
    /// All closed Rekor transparency-log attestation defects in strictly ascending [`Ord`] and nonzero `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::EmptyLogProof,
        Self::MalformedCheckpoint,
        Self::InvalidInclusionPath,
        Self::CheckpointSignatureMismatch,
        Self::LogIndexMismatch,
    ];

    /// Returns the canonical lowercase snake-case spelling for this defect.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EmptyLogProof => "empty_log_proof",
            Self::MalformedCheckpoint => "malformed_checkpoint",
            Self::InvalidInclusionPath => "invalid_inclusion_path",
            Self::CheckpointSignatureMismatch => "checkpoint_signature_mismatch",
            Self::LogIndexMismatch => "log_index_mismatch",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this defect.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EmptyLogProof => 1,
            Self::MalformedCheckpoint => 2,
            Self::InvalidInclusionPath => 3,
            Self::CheckpointSignatureMismatch => 4,
            Self::LogIndexMismatch => 5,
        }
    }
}

impl SigstoreVerifierErrorKind {
    /// Deterministically maps every member error detail variant to its narrowed [`PreEffectArtifactVerifierDisposition`].
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition {
        match self {
            Self::ArtifactSizeCeilingExceeded { .. }
            | Self::BundleSizeCeilingExceeded { .. }
            | Self::ProvenanceSizeCeilingExceeded { .. }
            | Self::ArtifactDigestMismatch
            | Self::BundleDigestMismatch
            | Self::CompatibilitySuiteDigestMismatch
            | Self::MalformedCosignBundle { .. }
            | Self::MalformedRekorAttestation { .. }
            | Self::CosignSignatureVerificationFailed
            | Self::UnsupportedTargetOs { .. }
            | Self::TargetArchitectureMismatch { .. }
            | Self::ArtifactRoleMismatch { .. }
            | Self::UpdateChannelMismatch { .. }
            | Self::ReleaseVersionDowngradeRefused { .. }
            | Self::UntrustedSignerCommitment
            | Self::SignerLifecycleRefused { .. }
            | Self::RotationAnchorPolicyRefused
            | Self::SingleUseTicketPolicyRefused { .. }
            | Self::PortDeclarationRefusal(_) => PreEffectArtifactVerifierDisposition::ValueRefusal,
            Self::PlanBoundsExceeded
            | Self::VerificationDeadlineExceeded { .. }
            | Self::SingleUseWrapperFailure(_)
            | Self::IdempotencyPrimitiveFailure(_)
            | Self::SecretWrapperFailure(_) => {
                PreEffectArtifactVerifierDisposition::PreEffectFailure
            }
        }
    }
}

impl SigstoreVerifierError {
    /// Infallibly seals `kind` and optional `unconsumed_single_use_ticket` into uniquely owned private fields.
    #[must_use]
    pub fn from_kind(params: SigstoreVerifierErrorParams) -> Self {
        Self {
            kind: params.kind,
            unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
        }
    }

    /// Infallibly converts a refused [`SingleUseCommitError`] into a [`PreEffectArtifactVerifierDisposition::PreEffectFailure`] member error preserving the unconsumed ticket by move.
    #[must_use]
    pub fn from_single_use_commit_error(error: SingleUseCommitError) -> Self {
        let reason = error.reason;
        let unconsumed = error.into_unconsumed();
        Self {
            kind: SigstoreVerifierErrorKind::SingleUseWrapperFailure(reason),
            unconsumed_single_use_ticket: Some(unconsumed),
        }
    }

    /// Returns the closed verifier member identifier ([`SIGSTORE_VERIFIER_IDENTIFIER`]).
    #[must_use]
    pub const fn verifier(&self) -> ArtifactVerifierIdentifier {
        SIGSTORE_VERIFIER_IDENTIFIER
    }

    /// Borrows the closed secret-free [`SigstoreVerifierErrorKind`].
    #[must_use]
    pub const fn kind(&self) -> &SigstoreVerifierErrorKind {
        &self.kind
    }

    /// Returns the narrowed [`PreEffectArtifactVerifierDisposition`] derived totally from `self.kind`.
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition {
        self.kind.pre_effect_disposition()
    }

    /// Returns the concrete-independent [`ArtifactVerifierDisposition`] widened from [`Self::pre_effect_disposition`].
    #[must_use]
    pub const fn disposition(&self) -> ArtifactVerifierDisposition {
        self.pre_effect_disposition().into_disposition()
    }

    /// Returns the closed fail-closed [`ArtifactVerifierRecoveryAction`] (`XA-04`).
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

    /// Borrows any unconsumed [`SingleUseWrapper`] ticket retained for pre-effect recovery.
    #[must_use]
    pub fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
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

    /// Consumes `self` and splits out any unconsumed [`SingleUseWrapper`] while retaining the intact [`SigstoreVerifierError`].
    #[must_use]
    pub fn split_unconsumed_single_use_ticket(self) -> SigstoreVerifierErrorTicketSplit {
        let Self {
            kind,
            unconsumed_single_use_ticket,
        } = self;
        SigstoreVerifierErrorTicketSplit {
            error_without_ticket: Self {
                kind,
                unconsumed_single_use_ticket: None,
            },
            unconsumed_single_use_ticket,
        }
    }

    /// Lifts `self` infallibly into [`ArtifactVerifierError`] while preserving by-reference `downcast_member_source_ref::<SigstoreVerifierError>()` downcasting and by-move [`SingleUseWrapper`] recovery (`S30@v2`, `XA-04`).
    #[must_use]
    pub fn into_artifact_verifier_error(self) -> ArtifactVerifierError {
        let disposition = self.pre_effect_disposition();
        let SigstoreVerifierErrorTicketSplit {
            error_without_ticket,
            unconsumed_single_use_ticket,
        } = self.split_unconsumed_single_use_ticket();
        ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
            spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                PreEffectMemberSourceErrorParams {
                    disposition,
                    verifier: SIGSTORE_VERIFIER_IDENTIFIER,
                    source: Box::new(error_without_ticket),
                    unconsumed_single_use_ticket,
                },
            ),
        })
    }
}

impl From<SigstoreVerifierError> for ArtifactVerifierError {
    fn from(value: SigstoreVerifierError) -> Self {
        value.into_artifact_verifier_error()
    }
}
