//! Single `artifact-verifier-port` family call entrypoint (`call_artifact_verifier`) and `test-support` producer-contract and consumer-contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`].
//!
//! This folder owns the sole invocation entrypoint into `artifact-verifier-port` so installation and atomic-update stage concretes, driving shells, and composition-root plans route native executable, system-installer, and atomic-update verification exclusively by `ArtifactVerifierIdentifier` (`sigstore`, `authenticode`, `apple_notarization`) over an injected `BTreeMap`-backed `ArtifactVerifierCallDeps` table without ever receiving or naming a platform verifier adapter or vendor runtime (`S30`).
//! Before dispatching across `dyn IArtifactVerifierPort` from [`crate::port`], `call_artifact_verifier` resolves the selected member registration in deterministic `BTreeMap` lookup, evaluates pre-decode receipt acceptance through `admit_artifact_verifier_composition` from [`crate::acceptance`] over the member's `ArtifactVerifierDeclaration` and stage `ArtifactVerifierPlanParams` from [`crate::declaration`] without touching raw payload bytes, preserves any optional `SingleUseWrapper` ticket from [`boundary_wrappers::single_use_wrapper`] (wrapping memory-only `VerificationSecret` material from [`boundary_wrappers::secret_wrapper`] or public `PresenceConfirmationNonce`) unconsumed by move inside `ArtifactVerifierError` from [`crate::error`] on every pre-effect refusal or failure, and instruments every family call through direct `tracing` spans and secret-free structured outcome events (`SI-04`, `IC-02`, `XA-08`, `S30`).
//! Behind `#[cfg(any(test, feature = "test-support"))]`, this folder also exports reusable async producer-contract and consumer-contract runners (`run_artifact_verifier_producer_contract` and `run_artifact_verifier_consumer_contract`) exercised by `artifact-verifier-port/port_substitute` and each platform signature-verification adapter package in its own test target over multi-sample product form builders and malformed-encoding generators from [`crate::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`] alongside execution-key and fingerprint primitives from [`boundary_wrappers::idempotency_primitives`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `SI-04@v2`
//! - `IC-02@v2`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned production types (with zero shared prefix or suffix across every closed enum's variants and zero per-function return wrapper on `call_artifact_verifier`):
//! - Registered member binding and `BTreeMap`-backed `ArtifactVerifierCallDeps` (`SI-04`, `IC-02`, `XA-08`, `S30`):
//!   - `RegisteredArtifactVerifierMemberParams` (`Clone`, manual `Debug`, `Send + Sync + 'static`; `pub declaration: ArtifactVerifierDeclaration`, `pub port: Arc<dyn IArtifactVerifierPort>`) and `RegisteredArtifactVerifierMember` (`Clone`, manual `Debug`, `Send + Sync + 'static`):
//!     - Holds private `declaration: ArtifactVerifierDeclaration` (from [`crate::declaration`]) and private `port: Arc<dyn IArtifactVerifierPort>` (from [`crate::port`]), constructed infallibly via `pub fn new(params: RegisteredArtifactVerifierMemberParams) -> Self` because `ArtifactVerifierDeclaration` already enforces verifier, bundle-form, provenance-form, target-OS, and canonical output-inheritance coherence at construction.
//!     - Pairs `ArtifactVerifierDeclaration` beside `Arc<dyn IArtifactVerifierPort>` because `IArtifactVerifierPort` exposes only `verify_artifact` as a single cohesive `dyn`-compatible capability, letting `call_artifact_verifier` run pre-decode receipt acceptance via `admit_artifact_verifier_composition` from [`crate::acceptance`] ahead of port dispatch; exposes `pub fn identifier(&self) -> ArtifactVerifierIdentifier`, `pub const fn declaration(&self) -> &ArtifactVerifierDeclaration`, and `pub const fn port(&self) -> &Arc<dyn IArtifactVerifierPort>`.
//!   - `EmptyArtifactVerifierCallDepsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub struct EmptyArtifactVerifierCallDepsParams {}`), `SingleArtifactVerifierMemberDepsParams` (`Clone`, `Debug`, `Send + Sync + 'static`; `pub member: RegisteredArtifactVerifierMember`), `ArtifactVerifierCallDepsConstructorParams` (`Clone`, manual `Debug`, `Send + Sync + 'static`; `pub members: BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember>`), `ArtifactVerifierCallDepsError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`), `ArtifactVerifierCallDepsReturn` (`Result<ArtifactVerifierCallDeps, ArtifactVerifierCallDepsError>`), and `ArtifactVerifierCallDeps` (`Clone`, manual `Debug`, `Send + Sync + 'static`, omitting production `Default`):
//!     - `ArtifactVerifierCallDepsError` (`ArtifactVerifierCallDepsErrorConstructorParams` with `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub map_key: ArtifactVerifierIdentifier`, `pub declared_identifier: ArtifactVerifierIdentifier`) holds private `map_key: ArtifactVerifierIdentifier` and private `declared_identifier: ArtifactVerifierIdentifier`, constructed infallibly via `pub const fn new(params: ArtifactVerifierCallDepsErrorConstructorParams) -> Self`, exposing `pub const fn map_key(self) -> ArtifactVerifierIdentifier` and `pub const fn declared_identifier(self) -> ArtifactVerifierIdentifier`, formatting canonical `.name()` spellings without `Debug` `{:?}`, and returning `None` from `std::error::Error::source`.
//!     - `ArtifactVerifierCallDeps` holds private `members: BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember>` (deterministic `BTreeMap`, never `HashMap`):
//!       - Constructed infallibly via `pub const fn empty(params: EmptyArtifactVerifierCallDepsParams) -> Self` or `pub fn from_single_member(params: SingleArtifactVerifierMemberDepsParams) -> Self` (keyed by `params.member.identifier()`), or via `pub fn try_new(params: ArtifactVerifierCallDepsConstructorParams) -> ArtifactVerifierCallDepsReturn` verifying once at composition-root wiring time that every `(map_key, member)` entry satisfies `map_key == member.identifier()` so key-to-declaration mismatches are unrepresentable inside `ArtifactVerifierCallDeps` and `call_artifact_verifier` trusts `&ArtifactVerifierCallDeps` without runtime `deps` guarding.
//!       - Exposes `pub const fn members(&self) -> &BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember>`, `pub fn get(&self, identifier: ArtifactVerifierIdentifier) -> Option<&RegisteredArtifactVerifierMember>`, `pub fn len(&self) -> usize`, and `pub fn is_empty(&self) -> bool`.
//!     - Manual `Debug` on `RegisteredArtifactVerifierMemberParams`, `RegisteredArtifactVerifierMember`, `ArtifactVerifierCallDepsConstructorParams`, and `ArtifactVerifierCallDeps` (and derived `Debug` on `SingleArtifactVerifierMemberDepsParams`) formats `ArtifactVerifierIdentifier::name` and `ArtifactVerifierDeclaration` metadata without requiring `Debug` on `dyn IArtifactVerifierPort`.
//! - Family call parameter, move-only fresh payload, direct return, and function-pointer types (`SI-04`, `IC-02`, `XA-08`, `S30`):
//!   - `ArtifactVerifierCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), holding `pub identifier: ArtifactVerifierIdentifier` and `pub plan_params: ArtifactVerifierPlanParams` from [`crate::declaration`].
//!   - `ArtifactVerifierCallPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), holding `pub execution_context: ArtifactVerifierExecutionContext` and `pub input: ArtifactVerifierInput` from [`crate::declaration`]:
//!     - Carries narrowed `ExecutionStageIdempotencyKey` and `InputFingerprint` (from [`boundary_wrappers::idempotency_primitives`]) alongside fresh move-only `ArtifactVerifierInput` (`SignedArtifactBundle`, `ArtifactProvenanceBundle`, `CompatibilitySuiteId` from [`protocol_products::deployment_identity`], `HandshakeKeyCommitment` and optional `PqKeyCommitment` from [`protocol_products::key_commitment`], and optional `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] over `SecretFormDescriptor` / `SecretMaterialKind::VerificationSecret` from [`boundary_wrappers::secret_wrapper`] or `PublicSingleUseMaterialKind::PresenceConfirmationNonce`).
//!     - Declares zero `ResumeByKey` invocation-envelope variant because every `artifact-verifier-port` member declares `ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck` (`performs_irreversible_effect() == false`) with zero durable idempotency-store custody and zero `reconcile` entrypoint, keeping illegal key-only resume states unrepresentable while derived `Debug` renders `SingleUseFormDescriptor` metadata alone.
//!   - `ArtifactVerifierCallReturn` (`pub type ArtifactVerifierCallReturn = ArtifactVerifierPortReturn;`, `Result<ArtifactVerifierOutput, ArtifactVerifierError>` returning `ArtifactVerifierOutput` from [`crate::declaration`] or `ArtifactVerifierError` from [`crate::error`] directly with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper) and `CallArtifactVerifierFn` (`pub type CallArtifactVerifierFn = for<'a> fn(&'a ArtifactVerifierCallDeps, ArtifactVerifierCallParams, ArtifactVerifierCallPayload) -> ArtifactVerifierCallFuture<'a>;` reusing `ArtifactVerifierCallFuture<'a>` from [`crate::port`]), implemented by `pub fn call_artifact_verifier<'a>(deps: &'a ArtifactVerifierCallDeps, params: ArtifactVerifierCallParams, payload: ArtifactVerifierCallPayload) -> ArtifactVerifierCallFuture<'a>`.
//! - Direct observability and async safety on `call_artifact_verifier`:
//!   - Runs every family call inside a direct `tracing` span (workspace instrumentation facade, never an injected logger or metrics wrapper) attached across `.await` via `tracing::Instrument::instrument` with zero non-`Send` span guard, lock guard, or borrowed cell held across `.await`.
//!   - Records `ExecutionIdempotencyScopeKind::name` and `ExecutionStageIdempotencyKey` fields from [`boundary_wrappers::idempotency_primitives`] alongside `params.identifier.name()`, and emits a secret-free structured outcome event on every exit branch carrying monotonic write-only `duration_micros: u64` (`#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant` with `0_u64` on `wasm32`) alongside closed identifier and form-descriptor summaries (`ArtifactVerifierDisposition::name`, optional `ArtifactVerifierRefusalDetailKind::name` or `"member_source"`, optional `ArtifactVerifierRefusalDetail` summary of a family-level refusal, `ArtifactVerifierRecoveryAction::name`, optional `SingleUseFormDescriptor` summary, or emitted `VerifiedArtifactAttestationFormDescriptor::name`) with zero raw secret or single-use payload bytes.
//!   - Rationale: `ArtifactVerifierCallDeps` holds zero `clock-port` collaborator, so `duration_micros` is write-only operational telemetry that never influences any branch decision, output product, or error payload.
//!   - The outcome event of a member-source error carries the closed identifier `"member_source"` as its refusal detail kind and no refusal detail summary, and never the member source's own `Display` or `Debug` text.
//!   - `#[cfg(test)]` verification of the family-call span and outcome events is exclusively via `telemetry_capture::capture::arm`, with zero local subscriber, warm-up loop, or harness.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Closed contract-runner identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`:
//!     - `ArtifactVerifierAttestationViolation` (`VerifierIdentity`, `TargetMatrix`, `ReleaseVersion`, `ArtifactDigestOrLength`, `SignerBinding`, `SignerLifecycle`, `CompatibilitySuite`, spellings `"verifier_identity"`, `"target_matrix"`, `"release_version"`, `"artifact_digest_or_length"`, `"signer_binding"`, `"signer_lifecycle"`, `"compatibility_suite"`), typing producer-contract attestation-view mismatches without holding closed-set names as text.
//!     - `ArtifactVerifierConsumerCaseGroup` (`Accepted`, `UnacceptedForm`, `BoundaryRefusal`, `MalformedOrInvalidValue`, spellings `"accepted"`, `"unaccepted_form"`, `"boundary_refusal"`, `"malformed_or_invalid_value"`), typing the four mandatory consumer-contract obligation groups.
//!   - Move-only contract-case records (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!     - `ArtifactVerifierAcceptedContractCase` (`pub plan_params: ArtifactVerifierPlanParams`, `pub execution_context: ArtifactVerifierExecutionContext`, `pub input: ArtifactVerifierInput`), carrying valid multi-sample product form-builder instances and related cross-slot tuples across inclusive declared bounds, `Active` and `RetiredHistorical` signing keys within their validity windows (`XA-08`), optional `PqKeyCommitment` rotation anchors, and optional `PresenceConfirmationNonce` or `VerificationSecret` `SingleUseWrapper` tickets.
//!     - `ArtifactVerifierUnacceptedFormContractCase` (`pub plan_params: ArtifactVerifierPlanParams`, `pub execution_context: ArtifactVerifierExecutionContext`, `pub input: ArtifactVerifierInput`, `pub expected_offending_slot: Option<ArtifactVerifierInputSlot>`), carrying unaccepted closed form-descriptor variants and stage-policy mismatches refused ahead of receipt decoding.
//!     - `ArtifactVerifierValueRefusalContractCase` (`pub plan_params: ArtifactVerifierPlanParams`, `pub execution_context: ArtifactVerifierExecutionContext`, `pub input: ArtifactVerifierInput`), carrying just-outside-bound cases and malformed canonical encodings (`arb_malformed_*` from [`crate::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`]) or invalid runtime payload values (tampered digests, OS/CPU/role/channel mismatches, downgrades, unrecognized or `Revoked` signers, and reused-key `InputFingerprint` conflicts) under accepted form descriptors.
//!   - Reusable async producer-contract runner `pub fn run_artifact_verifier_producer_contract<'a>(deps: &'a ArtifactVerifierProducerContractDeps, params: ArtifactVerifierProducerContractParams, payload: ArtifactVerifierProducerContractPayload) -> ArtifactVerifierProducerContractFuture<'a>`:
//!     - `ArtifactVerifierProducerContractDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `pub call_deps: ArtifactVerifierCallDeps`), `ArtifactVerifierProducerContractParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub verifier: ArtifactVerifierIdentifier`), `ArtifactVerifierProducerContractPayload` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `pub cases: Vec<ArtifactVerifierAcceptedContractCase>`), and `ArtifactVerifierProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub verified_case_count: usize`, `pub committed_single_use_ticket_count: usize`).
//!     - `ArtifactVerifierInputDecodeFailure` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `SignedBundle(ArtifactVerifierDeclarationError)`, `ProvenanceBundle(ArtifactVerifierDeclarationError)`, `CompatibilitySuite(DeploymentIdentityError)`, `SignerKeyCommitment(KeyCommitmentError)`, `RotationAnchor(KeyCommitmentError)`, `SingleUseTicket(SingleUseWrapperError)` delegating `std::error::Error::source` to each carried upstream error).
//!     - `ArtifactVerifierProducerContractError` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, formatting secret-free diagnostics and delegating `std::error::Error::source` on `CaseRejectedByAcceptance`, `InvalidAcceptedInput`, `UnexpectedCallFailure`, and `OutputAttestationDecode`):
//!       - Arrangement and call variants: `EmptyCaseList`, `UnregisteredVerifier { verifier: ArtifactVerifierIdentifier }`, `CaseRejectedByAcceptance { case_index: usize, refusal: ArtifactVerifierCompositionRefusal }`, `InvalidAcceptedInput { case_index: usize, detail: ArtifactVerifierInputDecodeFailure }`, and `UnexpectedCallFailure { case_index: usize, error: ArtifactVerifierError }`.
//!       - Output conformance and counter variants: `OutputFormMismatch { case_index: usize, expected_forms: ArtifactVerifierOutputForms, actual_forms: ArtifactVerifierOutputForms }`, `OutputAttestationDecode { case_index: usize, source: ArtifactVerifierDeclarationError }`, `AttestationViewViolation { case_index: usize, violation: ArtifactVerifierAttestationViolation }`, `SingleUseCommitMismatch { case_index: usize, expected_ticket_form: Option<SingleUseFormDescriptor>, actual_receipt: Option<SingleUseCommitReceipt> }`, and `CaseCounterOverflow`.
//!     - Named aliases `ArtifactVerifierProducerContractReturn` (`Result<ArtifactVerifierProducerContractSuccessReturn, ArtifactVerifierProducerContractError>`), `ArtifactVerifierProducerContractFuture<'a>` (`Pin<Box<dyn Future<Output = ArtifactVerifierProducerContractReturn> + Send + 'a>>`), and `RunArtifactVerifierProducerContractFn` (`for<'a> fn(&'a ArtifactVerifierProducerContractDeps, ArtifactVerifierProducerContractParams, ArtifactVerifierProducerContractPayload) -> ArtifactVerifierProducerContractFuture<'a>`).
//!   - Reusable async consumer-contract runner `pub fn run_artifact_verifier_consumer_contract<'a>(deps: &'a ArtifactVerifierConsumerContractDeps, params: ArtifactVerifierConsumerContractParams, payload: ArtifactVerifierConsumerContractPayload) -> ArtifactVerifierConsumerContractFuture<'a>`:
//!     - `ArtifactVerifierConsumerContractDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `pub call_deps: ArtifactVerifierCallDeps`) and `ArtifactVerifierConsumerContractParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub verifier: ArtifactVerifierIdentifier`).
//!     - `ArtifactVerifierConsumerContractPayload` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `pub accepted_cases: Vec<ArtifactVerifierAcceptedContractCase>`, `pub unaccepted_form_cases: Vec<ArtifactVerifierUnacceptedFormContractCase>`, `pub boundary_refusal_cases: Vec<ArtifactVerifierValueRefusalContractCase>`, `pub malformed_or_invalid_value_cases: Vec<ArtifactVerifierValueRefusalContractCase>`) and `ArtifactVerifierConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub accepted_case_count: usize`, `pub unaccepted_form_case_count: usize`, `pub boundary_refusal_case_count: usize`, `pub malformed_or_invalid_case_count: usize`, `pub recovered_single_use_ticket_count: usize`).
//!     - `ArtifactVerifierConsumerContractError` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, formatting secret-free diagnostics and delegating `std::error::Error::source` on `ProducerObligation`, `UnacceptedFormWrongError`, and `RefusalCaseWrongDisposition`):
//!       - Group, producer, and unaccepted-form variants: `EmptyCaseGroup { group: ArtifactVerifierConsumerCaseGroup }`, `ProducerObligation(ArtifactVerifierProducerContractError)`, `UnacceptedFormUnexpectedlySucceeded { case_index: usize, output: ArtifactVerifierOutput }`, and `UnacceptedFormWrongError { case_index: usize, expected_slot: Option<ArtifactVerifierInputSlot>, error: ArtifactVerifierError }`.
//!       - Boundary/value refusal, single-use recovery, and counter variants: `RefusalCaseUnexpectedlySucceeded { group: ArtifactVerifierConsumerCaseGroup, case_index: usize, output: ArtifactVerifierOutput }`, `RefusalCaseWrongDisposition { group: ArtifactVerifierConsumerCaseGroup, case_index: usize, error: ArtifactVerifierError }`, `SingleUseRecoveryViolation { group: ArtifactVerifierConsumerCaseGroup, case_index: usize, expected_ticket_form: Option<SingleUseFormDescriptor>, recovered_ticket_form: Option<SingleUseFormDescriptor> }`, and `CounterOverflow`.
//!     - Named aliases `ArtifactVerifierConsumerContractReturn` (`Result<ArtifactVerifierConsumerContractSuccessReturn, ArtifactVerifierConsumerContractError>`), `ArtifactVerifierConsumerContractFuture<'a>` (`Pin<Box<dyn Future<Output = ArtifactVerifierConsumerContractReturn> + Send + 'a>>`), and `RunArtifactVerifierConsumerContractFn` (`for<'a> fn(&'a ArtifactVerifierConsumerContractDeps, ArtifactVerifierConsumerContractParams, ArtifactVerifierConsumerContractPayload) -> ArtifactVerifierConsumerContractFuture<'a>`).
//!   - Owned-object `Overrides` (`#[derive(Default)]`) and `build_*` builders plus standalone `mock_*` function mocks (with zero stateless stub `IArtifactVerifierPort` in `call/mock.rs` and zero mock variant in `ArtifactVerifierIdentifier`):
//!     - Handed-port registration builders (taking injected `port: Arc<dyn IArtifactVerifierPort>` as a leading handed parameter ahead of `overrides` and defaulting `declaration` via `build_artifact_verifier_declaration` from [`crate::declaration`]): `RegisteredArtifactVerifierMemberParamsOverrides`, `build_registered_artifact_verifier_member_params`, `RegisteredArtifactVerifierMemberOverrides`, `build_registered_artifact_verifier_member`, `SingleArtifactVerifierMemberDepsParamsOverrides`, and `build_single_artifact_verifier_member_deps_params`.
//!     - Production deps, error, and call builders (paired with their `*Overrides` structs): `build_empty_artifact_verifier_call_deps_params`, `build_artifact_verifier_call_deps_constructor_params`, `build_artifact_verifier_call_deps`, `build_artifact_verifier_call_deps_error_constructor_params`, `build_artifact_verifier_call_deps_error`, `build_artifact_verifier_call_params`, and `build_artifact_verifier_call_payload`.
//!     - Contract-case and contract-runner builders (paired with their `*Overrides` structs): `build_artifact_verifier_accepted_contract_case`, `build_artifact_verifier_unaccepted_form_contract_case`, `build_artifact_verifier_value_refusal_contract_case`, `build_artifact_verifier_producer_contract_deps`, `build_artifact_verifier_producer_contract_params`, `build_artifact_verifier_producer_contract_payload`, `build_artifact_verifier_producer_contract_success_return`, `build_artifact_verifier_consumer_contract_deps`, `build_artifact_verifier_consumer_contract_params`, `build_artifact_verifier_consumer_contract_payload`, and `build_artifact_verifier_consumer_contract_success_return`.
//!     - Standalone function mocks `mock_call_artifact_verifier` (`CallArtifactVerifierFn`), `mock_run_artifact_verifier_producer_contract` (`RunArtifactVerifierProducerContractFn`), and `mock_run_artifact_verifier_consumer_contract` (`RunArtifactVerifierConsumerContractFn`).
//!
//! Branches (canonical `Ord`, `ALL`, and `BTreeSet` ordering across `EmptyArtifactVerifierCallDepsParams`, `ArtifactVerifierCallDepsErrorConstructorParams`, `ArtifactVerifierCallDepsError`, and `#[cfg(any(test, feature = "test-support"))]` `ArtifactVerifierAttestationViolation`, `ArtifactVerifierConsumerCaseGroup`, `ArtifactVerifierProducerContractSuccessReturn`, and `ArtifactVerifierConsumerContractSuccessReturn`):
//! - `BRANCH-CLOSED-SET-AND-VALUE-ORDER`: Condition: `ArtifactVerifierAttestationViolation::ALL` and `ArtifactVerifierConsumerCaseGroup::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and instances of `EmptyArtifactVerifierCallDepsParams`, `ArtifactVerifierCallDepsErrorConstructorParams`, `ArtifactVerifierCallDepsError`, `ArtifactVerifierProducerContractSuccessReturn`, and `ArtifactVerifierConsumerContractSuccessReturn` are compared and inserted into a `BTreeSet`.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` order and orders composite structs lexicographically by declared fields with zero hand-written `Ord` implementations. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically across closed sets and ordered structs owned by this folder.
//!
//! Branches (`name` across `ArtifactVerifierAttestationViolation` and `ArtifactVerifierConsumerCaseGroup` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-IDENTIFIER-SPELLING`: Condition: any closed variant of `ArtifactVerifierAttestationViolation` or `ArtifactVerifierConsumerCaseGroup` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static canonical snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//!
//! Branches (`RegisteredArtifactVerifierMember::new` and accessors `identifier`, `declaration`, and `port`):
//! - `BRANCH-REGISTERED-MEMBER-NEW-AND-ACCESSORS`: Condition: `RegisteredArtifactVerifierMember::new(params)` receives a validated `ArtifactVerifierDeclaration` and an `Arc<dyn IArtifactVerifierPort>`.
//!   Decision: binds `params.declaration` and `params.port` into private fields without cloning the underlying verifier state or exposing concrete/vendor types (`S30`).
//!   Dependency: `ArtifactVerifierDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `RegisteredArtifactVerifierMember` whose `identifier()` equals `params.declaration.identifier()`, `declaration()` borrows `&ArtifactVerifierDeclaration`, and `port()` borrows `&Arc<dyn IArtifactVerifierPort>`.
//!
//! Branches (`ArtifactVerifierCallDeps::empty`, `ArtifactVerifierCallDeps::from_single_member`, `ArtifactVerifierCallDeps::try_new`, accessors `members`, `get`, `len`, and `is_empty`, and `ArtifactVerifierCallDepsError::new`, `map_key`, `declared_identifier`, `Display`, and `std::error::Error::source`):
//! - `BRANCH-CALL-DEPS-EMPTY-AND-SINGLE-MEMBER`: Condition: `ArtifactVerifierCallDeps::empty(params)` or `ArtifactVerifierCallDeps::from_single_member(params)` is called.
//!   Decision: constructs an empty `BTreeMap` (`len() == 0`, `is_empty() == true`, `get(_)` returning `None`) from `EmptyArtifactVerifierCallDepsParams` or inserts `params.member` under `params.member.identifier()` (`len() == 1`, `is_empty() == false`, `get(member.identifier())` returning `Some(&member)`) from `SingleArtifactVerifierMemberDepsParams` with key-declaration coherence guaranteed by construction.
//!   Dependency: `RegisteredArtifactVerifierMember::identifier` and `BTreeMap::insert`.
//!   Outcome: returns `ArtifactVerifierCallDeps` exposing deterministic `BTreeMap` lookups and exact registration counts.
//! - `BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH-REFUSED`: Condition: at least one `(map_key, member)` entry in `params.members` (scanned in ascending `BTreeMap` `ArtifactVerifierIdentifier` order) has `map_key != member.identifier()`.
//!   Decision: refuses incoherent composition-root registration before any runtime `call_artifact_verifier` invocation (`SI-04`, `S30`), constructing `ArtifactVerifierCallDepsError::new` whose `Display` formats canonical `map_key.name()` and `declared_identifier.name()` spellings and whose `std::error::Error::source` returns `None`.
//!   Dependency: `RegisteredArtifactVerifierMember::identifier`, `ArtifactVerifierIdentifier::name` from [`crate::declaration`], and `ArtifactVerifierCallDepsError::new`.
//!   Outcome: returns `Err(ArtifactVerifierCallDepsError)` exposing the first mismatched `map_key()` and `declared_identifier()`.
//! - `BRANCH-CALL-DEPS-TRY-NEW-COHERENT-ADMITTED`: Condition: `params.members` is empty or every `(map_key, member)` entry in `params.members` satisfies `map_key == member.identifier()`.
//!   Decision: admits `params.members` into private `BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember>` custody with zero `HashMap` usage.
//!   Dependency: `RegisteredArtifactVerifierMember::identifier` and `BTreeMap::get`.
//!   Outcome: returns `Ok(ArtifactVerifierCallDeps)` exposing `members()`, `get(identifier)`, `len()`, and `is_empty()`.
//!
//! Branches (`Debug` across `RegisteredArtifactVerifierMemberParams`, `RegisteredArtifactVerifierMember`, `SingleArtifactVerifierMemberDepsParams`, `ArtifactVerifierCallDepsConstructorParams`, `ArtifactVerifierCallDeps`, and `ArtifactVerifierCallPayload`):
//! - `BRANCH-CALL-DIAGNOSTICS-SECRET-AND-PORT-SAFE`: Condition: `RegisteredArtifactVerifierMemberParams`, `RegisteredArtifactVerifierMember`, `SingleArtifactVerifierMemberDepsParams`, `ArtifactVerifierCallDepsConstructorParams`, `ArtifactVerifierCallDeps`, or `ArtifactVerifierCallPayload` (carrying secret-backed `VerificationSecret` or public `PresenceConfirmationNonce` `SingleUseWrapper`) is formatted via `std::fmt::Debug`.
//!   Decision: formats `ArtifactVerifierIdentifier::name`, `ArtifactVerifierDeclaration` metadata, `ArtifactVerifierExecutionContext`, and `SingleUseFormDescriptor` metadata alone without requiring `Debug` on `dyn IArtifactVerifierPort` and without reading or emitting raw secret or single-use payload bytes.
//!   Dependency: `ArtifactVerifierIdentifier::name` from [`crate::declaration`] and `SingleUseWrapper::fmt` from [`boundary_wrappers::single_use_wrapper`] over [`boundary_wrappers::secret_wrapper`].
//!   Outcome: writes deterministic secret-free diagnostic text and returns `Ok(())`.
//!
//! Branches (`call_artifact_verifier`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.get(params.identifier)` returns `None` because `params.identifier` is absent from `deps.members()`.
//!   Decision: refuses dispatch before invoking any port handle, constructs `ArtifactVerifierError::from_validated` under `PreEffectArtifactVerifierDisposition::PreEffectFailure` and `RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier { identifier: params.identifier }` carrying `payload.input.single_use_ticket` (`Option<SingleUseWrapper>`) unconsumed by move, and emits a secret-free structured refusal event inside the family-call `tracing` span (`SI-04`, `S30`).
//!   Dependency: `ArtifactVerifierCallDeps::get`, `ArtifactVerifierExecutionContext::execution_idempotency_key` from [`crate::declaration`], `ExecutionStageIdempotencyKey` accessors from [`boundary_wrappers::idempotency_primitives`], `ArtifactVerifierError::from_validated` from [`crate::error`], and `tracing::Instrument::instrument`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::PreEffectFailure`, `ArtifactVerifierRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, `ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry`, unconsumed `Option<SingleUseWrapper>` preserved). `#[cfg(test)]` verification of the family-call span and outcome event is via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-RECEIPT-SLOT-FORM-REFUSED@v2`: Condition: `deps.get(params.identifier)` returns `Some(registered)`, and pre-decode family acceptance `admit_artifact_verifier_composition` over `registered.declaration().clone()`, `params.plan_params.clone()`, `payload.input.input_forms()`, `payload.execution_context.execution_idempotency_key().scope_kind()`, and `declared_provenance: None` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == Some(offending_slot)`.
//!   Decision: refuses unaccepted input slot form descriptor, incompatible bundle-and-provenance descriptor pairing, untrusted signer commitment scheme, missing or weaker `ML-DSA-87` rotation anchor, or single-use ticket policy/bound violation ahead of port dispatch and ahead of any product receipt decoding (`SI-04`, `IC-02`, `XA-08`, `S30`), projects `ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot)`, preserves `payload.input.single_use_ticket` unconsumed by move, and emits a secret-free structured refusal event inside the family-call `tracing` span.
//!   Dependency: `ArtifactVerifierCallDeps::get`, `RegisteredArtifactVerifierMember::declaration`, `ArtifactVerifierInput::input_forms` and `ArtifactVerifierExecutionContext::execution_idempotency_key` from [`crate::declaration`], `ExecutionStageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `admit_artifact_verifier_composition` and `ArtifactVerifierCompositionRefusal::failed_slot` from [`crate::acceptance`], `ArtifactVerifierSlotForm::from_input_forms` and `ArtifactVerifierError::from_validated` from [`crate::error`], and `tracing::Instrument::instrument`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, `ArtifactVerifierRefusalDetail::ReceiptFormRefusal { verifier: Some(params.identifier), slot_form }`, unconsumed `Option<SingleUseWrapper>` preserved). `#[cfg(test)]` verification of the family-call span and outcome event is via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-RECEIPT-STAGE-POLICY-REFUSED@v3`: Condition: `deps.get(params.identifier)` returns `Some(registered)`, and pre-decode family acceptance `admit_artifact_verifier_composition` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == None` (`DisallowedExecutionScope` on `SagaCompensation` or `SagaFinalizer`, `UnsupportedTargetOs`, `UnsupportedTargetArchitecture`, `UnsupportedArtifactRole`, `UnsupportedUpdateChannel`, `MissingRequiredCrossSlotRelation`, or `UnemittedOutputAttestationForm`).
//!   Decision: refuses stage-scope, host platform/role/channel matrix, missing cross-slot relation, or unemitted output attestation mismatch ahead of port dispatch without falsely attributing the refusal to an input slot (`IC-02`, `XA-08`, `S30`), carries `Box::new(composition_refusal)` intact inside `PreEffectMemberSourceErrorParams` under `PreEffectArtifactVerifierDisposition::ValueRefusal` (recoverable by reference via `ArtifactVerifierError::downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>`), preserves `payload.input.single_use_ticket` unconsumed by move, and emits a secret-free structured refusal event inside the family-call `tracing` span.
//!   Dependency: `ArtifactVerifierCallDeps::get`, `RegisteredArtifactVerifierMember::declaration`, `admit_artifact_verifier_composition` and `ArtifactVerifierCompositionRefusal::failed_slot` from [`crate::acceptance`], `ArtifactVerifierError::from_validated` from [`crate::error`], and `tracing::Instrument::instrument`.
//!   Outcome: returns `ArtifactVerifierCallFuture` resolving to `Err(ArtifactVerifierError)` (`ArtifactVerifierDisposition::ValueRefusal`, intact `ArtifactVerifierCompositionRefusal` member source under `params.identifier`, unconsumed `Option<SingleUseWrapper>` preserved). `#[cfg(test)]` verification of the family-call span and outcome event, the event carrying `"member_source"` and none of the source's text, is via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-PORT-ERROR-PROPAGATED@v3`: Condition: `deps.get(params.identifier)` returns `Some(registered)`, `admit_artifact_verifier_composition` returns `Ok(_expected_output_forms)`, and `registered.port().verify_artifact(ArtifactVerifierPortParams { plan_params: params.plan_params }, ArtifactVerifierPortPayload { execution_context: payload.execution_context, input: payload.input }).await` returns `Err(port_error)`.
//!   Decision: surfaces `port_error` intact without wrapping, converting, or discarding its `ArtifactVerifierDisposition`, opaque adapter `MemberSource` or `ArtifactVerifierRefusalDetail`, or unconsumed `Option<SingleUseWrapper>` (`SI-04`, `IC-02`, `XA-08`, `S30`), and emits a secret-free structured error event inside the family-call `tracing` span.
//!   Dependency: `RegisteredArtifactVerifierMember::port`, `IArtifactVerifierPort::verify_artifact` from [`crate::port`], `ArtifactVerifierError` inspection accessors from [`crate::error`], and `tracing::Instrument::instrument`.
//!   Outcome: returns `Err(port_error)` unchanged. `#[cfg(test)]` verification of the family-call span and outcome event, the event of a member-source `port_error` carrying `"member_source"` and none of the source's text, is via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-VERIFIED-ATTESTATION-EMITTED@v2`: Condition: `deps.get(params.identifier)` returns `Some(registered)`, `admit_artifact_verifier_composition` returns `Ok(_expected_output_forms)`, and `registered.port().verify_artifact(ArtifactVerifierPortParams { plan_params: params.plan_params }, ArtifactVerifierPortPayload { execution_context: payload.execution_context, input: payload.input }).await` returns `Ok(output)`.
//!   Decision: emits a secret-free structured completion event inside the family-call `tracing` span recording `params.identifier.name()`, `output.output_forms().attestation_form.name()`, and `output.single_use_commit_receipt.is_some()`, and returns the verified pre-execution `ArtifactVerifierOutput` directly with zero per-function return wrapper (`SI-04`, `IC-02`, `XA-08`, `S30`).
//!   Dependency: `RegisteredArtifactVerifierMember::port`, `IArtifactVerifierPort::verify_artifact` from [`crate::port`], `ArtifactVerifierOutput::output_forms` and `VerifiedArtifactAttestationFormDescriptor::name` from [`crate::declaration`], and `tracing::Instrument::instrument`.
//!   Outcome: returns `Ok(output)`. `#[cfg(test)]` verification of the family-call span and outcome event is via `telemetry_capture::capture::arm`.
//!
//! Branches (`Display` and `std::error::Error::source` across `ArtifactVerifierInputDecodeFailure`, `ArtifactVerifierProducerContractError`, and `ArtifactVerifierConsumerContractError` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE-DELEGATE`: Condition: `self` is any `ArtifactVerifierInputDecodeFailure` variant, `CaseRejectedByAcceptance`, `InvalidAcceptedInput`, `UnexpectedCallFailure`, or `OutputAttestationDecode` on `ArtifactVerifierProducerContractError`, or `ProducerObligation`, `UnacceptedFormWrongError`, or `RefusalCaseWrongDisposition` on `ArtifactVerifierConsumerContractError`.
//!   Decision: exhaustive `match` formats secret-free context delegating to the carried error's `Display` output without raw secret bytes and exposes `Some(err)` from `std::error::Error::source`.
//!   Dependency: carried error `Display::fmt` across [`crate::declaration`], [`crate::error`], [`crate::acceptance`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`].
//!   Outcome: writes secret-free diagnostic text and returns `Some(err as &(dyn std::error::Error + 'static))`.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE-LOCAL`: Condition: `self` is `EmptyCaseList`, `UnregisteredVerifier`, `OutputFormMismatch`, `AttestationViewViolation`, `SingleUseCommitMismatch`, or `CaseCounterOverflow` on `ArtifactVerifierProducerContractError`, or `EmptyCaseGroup`, `UnacceptedFormUnexpectedlySucceeded`, `RefusalCaseUnexpectedlySucceeded`, `SingleUseRecoveryViolation`, or `CounterOverflow` on `ArtifactVerifierConsumerContractError`.
//!   Decision: exhaustive `match` formats canonical closed identifier `.name()` spellings and `SingleUseFormDescriptor` metadata alone without raw secret or single-use payload bytes and reports zero underlying error source.
//!   Dependency: `ArtifactVerifierIdentifier::name` and `VerifiedArtifactAttestationFormDescriptor::name` from [`crate::declaration`], `ArtifactVerifierAttestationViolation::name`, `ArtifactVerifierConsumerCaseGroup::name`, and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free diagnostic text and returns `None` from `std::error::Error::source`.
//!
//! Branches (`run_artifact_verifier_producer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-EMPTY-OR-UNREGISTERED-REFUSED`: Condition: `payload.cases.is_empty()` or `deps.call_deps.get(params.verifier)` returns `None`.
//!   Decision: refuses vacuous zero-case runs and unregistered verifier identifiers before executing any contract case.
//!   Dependency: `ArtifactVerifierCallDeps::get`.
//!   Outcome: returns `Err(ArtifactVerifierProducerContractError::EmptyCaseList)` or `Err(ArtifactVerifierProducerContractError::UnregisteredVerifier { verifier: params.verifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-CASE-ARRANGEMENT-INVALID`: Condition: `payload.cases` is non-empty, `params.verifier` is registered, and for a case at `case_index`, pre-call `admit_artifact_verifier_composition` rejects its forms or pre-call receipt inspection of a required or present optional input slot fails (`SignedArtifactBundle::decode_receipt`, `ArtifactProvenanceBundle::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `HandshakeKeyCommitment::decode_receipt`, `PqKeyCommitment::decode_receipt`, or `SingleUseWrapper::inspect_for_receipt`).
//!   Decision: halts on `case_index` ahead of `call_artifact_verifier` so invalid test arrangement never masks a producer bug.
//!   Dependency: `admit_artifact_verifier_composition` from [`crate::acceptance`], `SignedArtifactBundle::decode_receipt` and `ArtifactProvenanceBundle::decode_receipt` from [`crate::declaration`], `CompatibilitySuiteId::decode_receipt` from [`protocol_products::deployment_identity`], `HandshakeKeyCommitment::decode_receipt` and `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], and `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(ArtifactVerifierProducerContractError::CaseRejectedByAcceptance { case_index, refusal })` or `Err(ArtifactVerifierProducerContractError::InvalidAcceptedInput { case_index, detail })`.
//! - `BRANCH-PRODUCER-CONTRACT-CALL-OR-OUTPUT-VIOLATION`: Condition: pre-call arrangement checks pass for `case_index`, and `call_artifact_verifier` returns `Err(error)`, `output.output_forms() != expected_output_forms`, `output.verified_attestation.decode_receipt` fails, decoded `VerifiedArtifactAttestationView` disagrees with `params.verifier`, `SignedArtifactBundleView` platform/role/channel/version/length/digest fields, `HandshakeKeyCommitmentView` signer scheme/commitment, non-revoked `SignerKeyTrustRule` lifecycle (`XA-08`), or `CompatibilitySuiteIdView` digest (`SI-04`, `IC-02`), `output.single_use_commit_receipt` disagrees with `expected_ticket_form` under `SingleUseCommitMode::OutputEmission`, or `usize::checked_add` overflows.
//!   Decision: rejects the non-conforming producer implementation at `case_index` with its intact typed cause (`SI-04`, `IC-02`, `XA-08`, `S30`).
//!   Dependency: `call_artifact_verifier`, `ArtifactVerifierOutput::output_forms` and `VerifiedArtifactAttestation::decode_receipt` from [`crate::declaration`], `SingleUseCommitMode` from [`boundary_wrappers::single_use_wrapper`], and `usize::checked_add`.
//!   Outcome: returns `Err(ArtifactVerifierProducerContractError::UnexpectedCallFailure | OutputFormMismatch | OutputAttestationDecode | AttestationViewViolation | SingleUseCommitMismatch | CaseCounterOverflow)`.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-CASES-VERIFIED`: Condition: `payload.cases` is non-empty, `params.verifier` is registered, and every case passes `call_artifact_verifier`, `VerifiedArtifactAttestation::decode_receipt` conformance for the computed output form, canonical slot-inheritance and non-revoked `XA-08` signer-lifecycle verification, and `SingleUseCommitMode::OutputEmission` receipt checks within `usize::checked_add` counter bounds.
//!   Decision: records exact verified case and committed single-use ticket counts across all accepted input forms and multi-slot combinations (`SI-04`, `IC-02`, `XA-08`, `S30`).
//!   Dependency: `call_artifact_verifier`, `VerifiedArtifactAttestation::decode_receipt` from [`crate::declaration`], and `usize::checked_add`.
//!   Outcome: returns `Ok(ArtifactVerifierProducerContractSuccessReturn { verified_case_count, committed_single_use_ticket_count })`.
//!
//! Branches (`run_artifact_verifier_consumer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-EMPTY-GROUP-OR-PRODUCER-FAILURE`: Condition: any of `payload.accepted_cases`, `payload.unaccepted_form_cases`, `payload.boundary_refusal_cases`, or `payload.malformed_or_invalid_value_cases` is empty, or delegating `payload.accepted_cases` to `run_artifact_verifier_producer_contract` returns `Err(err)`.
//!   Decision: refuses vacuous omission of any mandatory consumer-contract obligation group and surfaces any accepted-case or unregistered-verifier failure intact.
//!   Dependency: `run_artifact_verifier_producer_contract`.
//!   Outcome: returns `Err(ArtifactVerifierConsumerContractError::EmptyCaseGroup { group })` or `Err(ArtifactVerifierConsumerContractError::ProducerObligation(err))`.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-FORM-VIOLATION`: Condition: accepted cases pass, and for a case at `case_index` in `payload.unaccepted_form_cases`, `IArtifactVerifierPort::verify_artifact` on the registered member returns `Ok(output)`, returns `Err(err)` whose disposition is not `ArtifactVerifierDisposition::ValueRefusal` or whose cause disagrees with `expected_offending_slot` (`ReceiptFormRefusal` on `Some(slot)` vs `ArtifactVerifierCompositionRefusal` member source on `None`), fails to return any supplied `SingleUseWrapper` unconsumed with identical `SingleUseFormDescriptor` and payload bytes via `ArtifactVerifierError::split_unconsumed_single_use_ticket`, or overflows `usize::checked_add`.
//!   Decision: invokes `IArtifactVerifierPort::verify_artifact` directly on the registered consumer (rationale: calling `IArtifactVerifierPort::verify_artifact` directly prevents `call_artifact_verifier`'s pre-dispatch acceptance from masking an implementer that omits on-receipt acceptance), rejecting consumer implementations that admit unaccepted closed form-descriptor variants, misclassify receipt-form refusals, or lose single-use ticket custody, and refusing counter overflow (`SI-04`, `IC-02`, `XA-08`, `S30`).
//!   Dependency: `ArtifactVerifierCallDeps::get`, `RegisteredArtifactVerifierMember::port`, `IArtifactVerifierPort::verify_artifact` from [`crate::port`], `ArtifactVerifierError::split_unconsumed_single_use_ticket` and `ArtifactVerifierError::downcast_member_source_ref` from [`crate::error`], `ArtifactVerifierCompositionRefusal` from [`crate::acceptance`], `SingleUseWrapper::expose_secret_bytes` from [`boundary_wrappers::single_use_wrapper`], and `usize::checked_add`.
//!   Outcome: returns `Err(ArtifactVerifierConsumerContractError::UnacceptedFormUnexpectedlySucceeded | UnacceptedFormWrongError | SingleUseRecoveryViolation | CounterOverflow)`.
//! - `BRANCH-CONSUMER-CONTRACT-REFUSAL-OR-TICKET-RECOVERY-VIOLATION`: Condition: accepted and unaccepted-form groups pass, and for a case at `case_index` in `payload.boundary_refusal_cases` (`BoundaryRefusal`) or `payload.malformed_or_invalid_value_cases` (`MalformedOrInvalidValue`), `call_artifact_verifier` returns `Ok(output)`, returns `Err(err)` with `err.disposition() != ArtifactVerifierDisposition::ValueRefusal`, fails exact form-and-byte unconsumed `SingleUseWrapper` move recovery via `ArtifactVerifierError::split_unconsumed_single_use_ticket`, or overflows `usize::checked_add`.
//!   Decision: rejects consumer implementations that accept out-of-bounds payloads, malformed canonical encodings, tampered digests (`SI-04`), incompatible targets or version downgrades (`IC-02`), expired or `Revoked` signing keys (`XA-08`), or reused-key `InputFingerprint` conflicts, or that consume single-use tickets before verification succeeds.
//!   Dependency: `call_artifact_verifier`, `ArtifactVerifierError::split_unconsumed_single_use_ticket` from [`crate::error`], `SingleUseWrapper::expose_secret_bytes` from [`boundary_wrappers::single_use_wrapper`], and `usize::checked_add`.
//!   Outcome: returns `Err(ArtifactVerifierConsumerContractError::RefusalCaseUnexpectedlySucceeded | RefusalCaseWrongDisposition | SingleUseRecoveryViolation | CounterOverflow)`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-OBLIGATIONS-VERIFIED`: Condition: all four non-empty consumer-contract groups pass (`accepted_cases` at inclusive bounds and interior samples, `unaccepted_form_cases`, `boundary_refusal_cases` just outside declared bounds, and `malformed_or_invalid_value_cases`) with exact unconsumed `SingleUseWrapper` move recovery on every refusal within `usize::checked_add` counter bounds.
//!   Decision: confirms full consumer-contract conformance across form acceptance, boundary enforcement, malformed-wire and domain-policy value refusals, and pre-effect single-use recovery (`SI-04`, `IC-02`, `XA-08`, `S30`).
//!   Dependency: `run_artifact_verifier_producer_contract`, `call_artifact_verifier`, `ArtifactVerifierError::split_unconsumed_single_use_ticket` from [`crate::error`], and `usize::checked_add`.
//!   Outcome: returns `Ok(ArtifactVerifierConsumerContractSuccessReturn { accepted_case_count, unaccepted_form_case_count, boundary_refusal_case_count, malformed_or_invalid_case_count, recovered_single_use_ticket_count })`.

#[cfg(any(test, feature = "test-support"))]
mod consumer_runner;
#[cfg(any(test, feature = "test-support"))]
mod contract_fmt;
#[cfg(any(test, feature = "test-support"))]
mod contract_runners;
mod deps;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_contract_violations;
#[cfg(test)]
mod test_contract_diagnostics;
#[cfg(test)]
mod test_deps;
#[cfg(test)]
mod test_deps_and_call;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_faults;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_producer_contract_violations;
#[cfg(test)]
mod test_telemetry_harness;

use tracing::Instrument as _;

use crate::acceptance::{
    ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, admit_artifact_verifier_composition,
};
use crate::error::{
    ArtifactVerifierError, ArtifactVerifierSlotForm, PreEffectArtifactVerifierDisposition,
    PreEffectMemberSourceErrorParams, PreEffectRefusalDetailErrorParams,
    RecoverableArtifactVerifierRefusalDetail, ValidatedArtifactVerifierErrorParams,
    ValidatedArtifactVerifierErrorSpec,
};
use crate::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
};

use self::deps::{
    CallTelemetryTimer, build_call_span, emit_call_error_event, emit_call_success_event,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::consumer_runner::run_artifact_verifier_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_runners::run_artifact_verifier_producer_contract;
pub use self::interface::{
    ArtifactVerifierCallDeps, ArtifactVerifierCallDepsConstructorParams,
    ArtifactVerifierCallDepsError, ArtifactVerifierCallDepsErrorConstructorParams,
    ArtifactVerifierCallDepsReturn, ArtifactVerifierCallParams, ArtifactVerifierCallPayload,
    ArtifactVerifierCallReturn, CallArtifactVerifierFn, EmptyArtifactVerifierCallDepsParams,
    RegisteredArtifactVerifierMember, RegisteredArtifactVerifierMemberParams,
    SingleArtifactVerifierMemberDepsParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    ArtifactVerifierAcceptedContractCase, ArtifactVerifierAttestationViolation,
    ArtifactVerifierConsumerCaseGroup, ArtifactVerifierConsumerContractDeps,
    ArtifactVerifierConsumerContractError, ArtifactVerifierConsumerContractFuture,
    ArtifactVerifierConsumerContractParams, ArtifactVerifierConsumerContractPayload,
    ArtifactVerifierConsumerContractReturn, ArtifactVerifierConsumerContractSuccessReturn,
    ArtifactVerifierInputDecodeFailure, ArtifactVerifierProducerContractDeps,
    ArtifactVerifierProducerContractError, ArtifactVerifierProducerContractFuture,
    ArtifactVerifierProducerContractParams, ArtifactVerifierProducerContractPayload,
    ArtifactVerifierProducerContractReturn, ArtifactVerifierProducerContractSuccessReturn,
    ArtifactVerifierUnacceptedFormContractCase, ArtifactVerifierValueRefusalContractCase,
    RunArtifactVerifierConsumerContractFn, RunArtifactVerifierProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ArtifactVerifierCallDepsConstructorParamsOverrides,
    ArtifactVerifierCallDepsErrorConstructorParamsOverrides, ArtifactVerifierCallParamsOverrides,
    ArtifactVerifierCallPayloadOverrides, EmptyArtifactVerifierCallDepsParamsOverrides,
    RegisteredArtifactVerifierMemberOverrides, RegisteredArtifactVerifierMemberParamsOverrides,
    SingleArtifactVerifierMemberDepsParamsOverrides, build_artifact_verifier_call_deps,
    build_artifact_verifier_call_deps_constructor_params, build_artifact_verifier_call_deps_error,
    build_artifact_verifier_call_deps_error_constructor_params,
    build_artifact_verifier_call_params, build_artifact_verifier_call_payload,
    build_empty_artifact_verifier_call_deps_params, build_registered_artifact_verifier_member,
    build_registered_artifact_verifier_member_params,
    build_single_artifact_verifier_member_deps_params, mock_call_artifact_verifier,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_contract::{
    ArtifactVerifierAcceptedContractCaseOverrides, ArtifactVerifierConsumerContractDepsOverrides,
    ArtifactVerifierConsumerContractParamsOverrides,
    ArtifactVerifierConsumerContractPayloadOverrides,
    ArtifactVerifierConsumerContractSuccessReturnOverrides,
    ArtifactVerifierProducerContractDepsOverrides, ArtifactVerifierProducerContractParamsOverrides,
    ArtifactVerifierProducerContractPayloadOverrides,
    ArtifactVerifierProducerContractSuccessReturnOverrides,
    ArtifactVerifierUnacceptedFormContractCaseOverrides,
    ArtifactVerifierValueRefusalContractCaseOverrides,
    build_artifact_verifier_accepted_contract_case, build_artifact_verifier_consumer_contract_deps,
    build_artifact_verifier_consumer_contract_params,
    build_artifact_verifier_consumer_contract_payload,
    build_artifact_verifier_consumer_contract_success_return,
    build_artifact_verifier_producer_contract_deps,
    build_artifact_verifier_producer_contract_params,
    build_artifact_verifier_producer_contract_payload,
    build_artifact_verifier_producer_contract_success_return,
    build_artifact_verifier_unaccepted_form_contract_case,
    build_artifact_verifier_value_refusal_contract_case,
    mock_run_artifact_verifier_consumer_contract, mock_run_artifact_verifier_producer_contract,
};

/// Sole `artifact-verifier-port` family call entrypoint resolving `params.identifier` in `deps`, running pre-decode receipt acceptance through [`admit_artifact_verifier_composition`], preserving any unconsumed `SingleUseWrapper` on pre-effect refusal, and dispatching across `dyn IArtifactVerifierPort` inside a direct `tracing` span (`SI-04`, `IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04, IC-02, XA-08, S30, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-RECEIPT-SLOT-FORM-REFUSED
/// // Contract: call_artifact_verifier refuses unregistered identifiers and unaccepted bundle forms ahead of port dispatch while preserving unconsumed VerificationSecret tickets.
/// // Arrange: an empty deps table, a Sigstore deps table, a Linux StandaloneExecutable plan requiring VerificationSecret, and payloads with SigstoreCosignBundle vs AuthenticodeSignedBinary.
/// // Act: invoke call_artifact_verifier against empty deps and with AuthenticodeSignedBinary against Sigstore, polling both Send futures.
/// // Assert: unselected identifier returns PreEffectFailure(UnselectedIdentifier) with recovered ticket and incompatible bundle returns ValueRefusal(ReceiptFormRefusal) on SignedBundle with recovered ticket.
/// use std::collections::BTreeMap;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use artifact_verifier_port::call::{
///     ArtifactVerifierCallDeps, ArtifactVerifierCallParams, ArtifactVerifierCallPayload,
///     EmptyArtifactVerifierCallDepsParams, RegisteredArtifactVerifierMember,
///     RegisteredArtifactVerifierMemberParams, SingleArtifactVerifierMemberDepsParams,
///     call_artifact_verifier,
/// };
/// use artifact_verifier_port::declaration::{
///     ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
///     ArtifactProvenanceBundleView, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
///     ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
///     ArtifactUpdateChannel, ArtifactVerifierDeclaration, ArtifactVerifierExecutionContext,
///     ArtifactVerifierExecutionContextConstructorParams, ArtifactVerifierIdentifier,
///     ArtifactVerifierInput, ArtifactVerifierPlanParams,
///     ArtifactVerifierPlanParamsConstructorParams, CanonicalMemberDeclarationParams,
///     DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement,
///     SignedArtifactBundle, SignedArtifactBundleConstructorParams,
///     SignedArtifactBundleFormDescriptor, SignedArtifactBundleView, SignerKeyTrustRule,
///     SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec, SingleUseTicketRequirement,
///     TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
/// };
/// use artifact_verifier_port::error::{
///     ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRefusalDetail,
///     ArtifactVerifierSlotForm, PreEffectArtifactVerifierDisposition,
///     PreEffectRefusalDetailErrorParams, RecoverableArtifactVerifierRefusalDetail,
///     ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
/// };
/// use artifact_verifier_port::port::{
///     ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
///     IArtifactVerifierPort,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
/// };
///
/// struct UnusedPort;
/// impl IArtifactVerifierPort for UnusedPort {
///     fn verify_artifact<'a>(
///         &'a self,
///         _params: ArtifactVerifierPortParams,
///         payload: ArtifactVerifierPortPayload,
///     ) -> ArtifactVerifierCallFuture<'a> {
///         Box::pin(async move {
///             Err(ArtifactVerifierError::from_validated(
///                 ValidatedArtifactVerifierErrorParams {
///                     spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
///                         PreEffectRefusalDetailErrorParams {
///                             disposition: PreEffectArtifactVerifierDisposition::PreEffectFailure,
///                             detail: RecoverableArtifactVerifierRefusalDetail::LiveLeaseConflict,
///                             unconsumed_single_use_ticket: payload.input.single_use_ticket,
///                         },
///                     ),
///                 },
///             ))
///         })
///     }
/// }
///
/// fn poll_ready(mut fut: ArtifactVerifierCallFuture<'_>) -> Option<artifact_verifier_port::call::ArtifactVerifierCallReturn> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match Pin::as_mut(&mut fut).poll(&mut cx) {
///         Poll::Ready(out) => Some(out),
///         Poll::Pending => None,
///     }
/// }
///
/// fn make_payload(bundle_form: SignedArtifactBundleFormDescriptor, target_os: ArtifactTargetOs) -> Result<ArtifactVerifierCallPayload, Box<dyn std::error::Error>> {
///     let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?;
///     let fp = InputFingerprint::try_new(InputFingerprintConstructorParams { digest: KeyedDigest { bytes: [0x33_u8; 64] } })?;
///     let execution_context = ArtifactVerifierExecutionContext::try_new(ArtifactVerifierExecutionContextConstructorParams { idempotency_key: key, input_fingerprint: fp })?;
///     let signed_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
///         form_descriptor: bundle_form,
///         view: SignedArtifactBundleView {
///             target_os,
///             target_arch: ArtifactTargetArchitecture::X86_64,
///             artifact_role: NativeArtifactRole::StandaloneExecutable,
///             update_channel: ArtifactUpdateChannel::Stable,
///             release_version: ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams { major: 1, minor: 0, patch: 0, build_sequence: 1 })?,
///             artifact_byte_length: 4_096,
///             artifact_sha512_digest: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///             signer_scheme: SignatureSchemeId::MlDsa87,
///             signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///             signature_bundle_bytes: vec![0xAA_u8; 32],
///         },
///     })?;
///     let provenance_bundle = ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
///         form_descriptor: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
///         view: ArtifactProvenanceBundleView {
///             bundle_digest: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
///             compatibility_suite_digest: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///             signed_at_unix_millis: 1_700_000_010_000,
///             transparency_or_ticket_sequence: 1,
///             provenance_payload_bytes: vec![0xBB_u8; 32],
///         },
///     })?;
///     let compatibility_suite = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///         form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///         view: CompatibilitySuiteIdView { bytes: [0x77_u8; BYTES64_IDENTIFIER_BYTES] },
///     })?;
///     let signer_key_commitment = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///         form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         view: HandshakeKeyCommitmentView { scheme_id: SignatureSchemeId::MlDsa87, commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES] },
///     })?;
///     let ticket = make_ticket()?;
///     Ok(ArtifactVerifierCallPayload {
///         execution_context,
///         input: ArtifactVerifierInput { signed_bundle, provenance_bundle, compatibility_suite, signer_key_commitment, rotation_anchor: None, single_use_ticket: Some(ticket) },
///     })
/// }
///
/// fn make_ticket() -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
///     let secret_form = SecretFormDescriptor::VerificationSecret { declared_byte_length: 16 };
///     let secret = SecretWrapper::try_new(SecretWrapperConstructorParams { form_descriptor: secret_form, secret_bytes: vec![0x99_u8; 16] })?;
///     Ok(SingleUseWrapper::try_new(SingleUseWrapperConstructorParams { form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form }, material: SingleUseMaterial::Secret(secret) })?)
/// }
///
/// // Arrange
/// let signer_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams { scheme_id: SignatureSchemeId::MlDsa87, key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES] })?;
/// let plan_params = ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
///     target_os: ArtifactTargetOs::Linux,
///     target_arch: ArtifactTargetArchitecture::X86_64,
///     expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
///     required_update_channel: ArtifactUpdateChannel::Stable,
///     installed_version_floor: None,
///     downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
///     rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
///     single_use_ticket_policy: SingleUseTicketRequirement::RequireVerificationSecret,
///     trusted_signers: BTreeMap::from([(signer_id, SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams { spec: SignerKeyTrustRuleSpec::Active { valid_from_unix_millis: 1_700_000_000_000 } })?)]),
///     max_artifact_bytes: 8_388_608,
///     max_signature_bundle_bytes: 4_096,
///     max_provenance_payload_bytes: 4_096,
/// })?;
/// let deps = ArtifactVerifierCallDeps::from_single_member(SingleArtifactVerifierMemberDepsParams {
///     member: RegisteredArtifactVerifierMember::new(RegisteredArtifactVerifierMemberParams {
///         declaration: ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams { identifier: ArtifactVerifierIdentifier::Sigstore }),
///         port: Arc::new(UnusedPort),
///     }),
/// });
/// let params = ArtifactVerifierCallParams { identifier: ArtifactVerifierIdentifier::Sigstore, plan_params };
///
/// // Act
/// let unselected = poll_ready(call_artifact_verifier(&ArtifactVerifierCallDeps::empty(EmptyArtifactVerifierCallDepsParams {}), params.clone(), make_payload(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle, ArtifactTargetOs::Linux)?)).expect("ready").expect_err("unselected refused");
/// let bad_form = poll_ready(call_artifact_verifier(&deps, params, make_payload(SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary, ArtifactTargetOs::Windows)?)).expect("ready").expect_err("bad form refused");
///
/// // Assert
/// assert_eq!(unselected.disposition(), ArtifactVerifierDisposition::PreEffectFailure);
/// assert_eq!(unselected.refusal_detail(), Some(&ArtifactVerifierRefusalDetail::UnselectedIdentifier { identifier: ArtifactVerifierIdentifier::Sigstore }));
/// assert_eq!(unselected, ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
///     spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(PreEffectRefusalDetailErrorParams { disposition: PreEffectArtifactVerifierDisposition::PreEffectFailure, detail: RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier { identifier: ArtifactVerifierIdentifier::Sigstore }, unconsumed_single_use_ticket: Some(make_ticket()?) }),
/// }));
/// assert_eq!(unselected.split_unconsumed_single_use_ticket().unconsumed_single_use_ticket.expect("unselected ticket").expose_secret_bytes(), &[0x99_u8; 16]);
/// assert_eq!(bad_form.disposition(), ArtifactVerifierDisposition::ValueRefusal);
/// assert_eq!(bad_form.refusal_detail(), Some(&ArtifactVerifierRefusalDetail::ReceiptFormRefusal { verifier: Some(ArtifactVerifierIdentifier::Sigstore), slot_form: ArtifactVerifierSlotForm::SignedBundle { received_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary } }));
/// assert_eq!(bad_form, ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
///     spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(PreEffectRefusalDetailErrorParams { disposition: PreEffectArtifactVerifierDisposition::ValueRefusal, detail: RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal { verifier: Some(ArtifactVerifierIdentifier::Sigstore), slot_form: ArtifactVerifierSlotForm::SignedBundle { received_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary } }, unconsumed_single_use_ticket: Some(make_ticket()?) }),
/// }));
/// assert_eq!(bad_form.split_unconsumed_single_use_ticket().unconsumed_single_use_ticket.expect("bad_form ticket").expose_secret_bytes(), &[0x99_u8; 16]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_artifact_verifier<'a>(
    deps: &'a ArtifactVerifierCallDeps,
    params: ArtifactVerifierCallParams,
    payload: ArtifactVerifierCallPayload,
) -> ArtifactVerifierCallFuture<'a> {
    let verifier_name = params.identifier.name();
    let span = build_call_span(verifier_name, &payload);

    Box::pin(
        async move {
            let timer = CallTelemetryTimer::start();
            let Some(registered) = deps.get(params.identifier) else {
                let err =
                    ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
                        spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                            PreEffectRefusalDetailErrorParams {
                                disposition:
                                    PreEffectArtifactVerifierDisposition::PreEffectFailure,
                                detail:
                                    RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier {
                                        identifier: params.identifier,
                                    },
                                unconsumed_single_use_ticket: payload.input.single_use_ticket,
                            },
                        ),
                    });
                emit_call_error_event(verifier_name, timer.elapsed_micros(), &err);
                return Err(err);
            };

            let input_forms = payload.input.input_forms();
            let acceptance = admit_artifact_verifier_composition(
                &ArtifactVerifierAcceptanceDeps {},
                ArtifactVerifierAcceptanceParams {
                    declaration: registered.declaration().clone(),
                    plan_params: params.plan_params.clone(),
                },
                ArtifactVerifierAcceptancePayload {
                    input_forms,
                    execution_scope: payload
                        .execution_context
                        .execution_idempotency_key()
                        .scope_kind(),
                    declared_provenance: None,
                },
            );
            if let Err(composition_refusal) = acceptance {
                let err = match composition_refusal.failed_slot() {
                    Some(offending_slot) => {
                        let slot_form =
                            ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot);
                        ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
                            spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                                PreEffectRefusalDetailErrorParams {
                                    disposition:
                                        PreEffectArtifactVerifierDisposition::ValueRefusal,
                                    detail:
                                        RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                                            verifier: Some(params.identifier),
                                            slot_form,
                                        },
                                    unconsumed_single_use_ticket: payload.input.single_use_ticket,
                                },
                            ),
                        })
                    }
                    None => ArtifactVerifierError::from_validated(
                        ValidatedArtifactVerifierErrorParams {
                            spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                                PreEffectMemberSourceErrorParams {
                                    disposition:
                                        PreEffectArtifactVerifierDisposition::ValueRefusal,
                                    verifier: params.identifier,
                                    source: Box::new(composition_refusal),
                                    unconsumed_single_use_ticket: payload.input.single_use_ticket,
                                },
                            ),
                        },
                    ),
                };
                emit_call_error_event(verifier_name, timer.elapsed_micros(), &err);
                return Err(err);
            }

            let port_outcome = registered
                .port()
                .verify_artifact(
                    ArtifactVerifierPortParams {
                        plan_params: params.plan_params,
                    },
                    ArtifactVerifierPortPayload {
                        execution_context: payload.execution_context,
                        input: payload.input,
                    },
                )
                .await;
            match port_outcome {
                Ok(output) => {
                    emit_call_success_event(verifier_name, timer.elapsed_micros(), &output);
                    Ok(output)
                }
                Err(port_error) => {
                    emit_call_error_event(verifier_name, timer.elapsed_micros(), &port_error);
                    Err(port_error)
                }
            }
        }
        .instrument(span),
    )
}
