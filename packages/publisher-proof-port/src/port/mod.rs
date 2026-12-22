//! Dynamically dispatchable `Send`-future `IPublisherProofPort` verifying strength-ordered publisher authority proofs over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port interface folder sits in `publisher-proof-port` with zero process-boundary dependencies and zero concrete, adapter, or vendor runtime dependencies.
//! It owns the cohesive, `dyn`-compatible `IPublisherProofPort` trait and its port-boundary call types (`PublisherProofPortParams`, `PublisherProofPortPayload`, `PublisherProofPortReturn`, and `PublisherProofPortFuture`), stated exclusively in `publisher-proof-port`'s own terms so every outside-service member (`PublisherProofIdentifier::Provenance` and `PublisherProofIdentifier::MaintainerOauth`) implements the port whole without leaking concrete or vendor types across the boundary (`PC-01`, `PC-02`, `PC-03`).
//! Because `publisher-proof-port` is a non-irreversible outside-service verification family (`PublisherProofFinalityMode::NonIrreversible`, `PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry`, zero `reconcile` surface) whose sole input slot (`PublisherProofInputSlot::Evidence`) carries cloneable secret-wrapped `PublisherProofEvidenceProduct` rather than a move-only single-use wrapper, this port carries fresh evidence directly with zero `ResumeByKey` arm and zero single-use recovery slot.
//!
//! Requirements:
//! - `PC-01`
//! - `PC-02`
//! - `PC-03`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero per-function return wrapper structs, and zero concrete, adapter, or vendor types):
//! - Named direct-return and `Send`-future aliases preventing inline nested generics in port signatures:
//!   - `PublisherProofPortReturn = Result<PublisherProofVerdictProduct, PublisherProofError>` returning the verified non-secret `PublisherProofVerdictProduct` from [`crate::declaration`] or the concrete-independent `PublisherProofError` from [`crate::error`] directly with zero per-function return wrapper.
//!   - `PublisherProofPortFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = PublisherProofPortReturn> + Send + 'a>>` boxing each outside-service verification future as `Send` tied to `&'a self`, naming `PublisherProofPortReturn` as its `Output`.
//! - Validated port call parameter object `PublisherProofPortParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, zero production `Default`):
//!   - `pub plan_params: PublisherProofPlanParams` from [`crate::declaration`], carrying pre-validated `proof_purpose`, `authority_posture` (bound to `proof_purpose.required_authority_posture()` across `DeploymentAuthorityPosture` from [`protocol_products::compatibility_suite`]), `principal_form`, `provenance_availability`, `minimum_proof_class` (`ClaimProofClassIdentifier` from [`protocol_products::intent_and_voucher_forms`]), and `max_proof_validity_window_seconds`.
//!   - Rationale: carrying already-validated `PublisherProofPlanParams` alone keeps inconsistent authority-posture or validity-window states structurally unrepresentable on the port boundary while leaving member-declaration and slot-form acceptance exclusively to `publisher-proof-port`'s acceptance function.
//! - Per-run port call payload object `PublisherProofPortPayload` (`Clone`, `Debug`, `Send + Sync + 'static`, zero `Copy`, zero production `Default`; `PartialEq` and `Eq` strictly behind `#[cfg(any(test, feature = "test-support"))]`):
//!   - `pub idempotency_key: ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], carrying per-run execution context (`ExecutionIdempotencyScopeKind`, `correlation_id`, `stage_identity_digest`, and `issued_at_unix_millis`) for secret-free tracing and request correlation. Rationale: narrowing to `ExecutionStageIdempotencyKey` makes a root `IdempotencyScopeKind::SagaRun` key structurally unrepresentable on a port invocation.
//!   - `pub evidence: PublisherProofEvidenceProduct` from [`crate::declaration`], carrying the fresh secret-wrapped evidence boundary product (`SigstoreProvenance` or `NpmMaintainerOauth`) for the sole input slot `PublisherProofInputSlot::Evidence`. Rationale: `PublisherProofPortPayload` omits `Copy` and production `PartialEq`/`Eq` because `PublisherProofEvidenceProduct` holds private `MemoryOnly` `SecretWrapper` OAuth token custody (zeroized on drop, constant-time equality strictly behind `test-support`), ensuring `PublisherProofPortPayload`'s `Debug` renders only non-secret execution-key metadata and the evidence form descriptor with zero raw OAuth token bytes.
//! - Cohesive dynamically dispatchable port trait `IPublisherProofPort: Send + Sync`:
//!   - `fn verify_proof<'a>(&'a self, params: PublisherProofPortParams, payload: PublisherProofPortPayload) -> PublisherProofPortFuture<'a>;`
//!   - `dyn`-compatibility: requires no `Sized` bound on implementers or supertraits, declares zero associated constants, zero associated types, and zero generic methods, takes `&self` by shared reference, names `Self` nowhere outside the receiver, and declares zero `async fn` and zero `impl Trait` return types, admitting dispatch through `&dyn IPublisherProofPort` and `Box<dyn IPublisherProofPort>`.
//!   - Cohesion: declares the single publisher-authority verification capability implemented whole by both `PublisherProofIdentifier::Provenance` and `PublisherProofIdentifier::MaintainerOauth` adapters with zero unimplemented or refusing-by-construction operations and zero vendor vocabulary on the port.
//!   - Pre-decode acceptance and strength-ordering contract (`PC-01`, `PC-03`): on receipt, each implementer checks family acceptance against its `PublisherProofMemberDeclaration`, `params.plan_params`, and `payload.evidence.form_descriptor()` prior to calling `PublisherProofEvidenceProduct::decode_receipt`, and enforces `ClaimProofClassIdentifier::Provenance` strictly above `ClaimProofClassIdentifier::MaintainerOauth` from [`protocol_products::intent_and_voucher_forms`] (refusing maintainer-OAuth fallback whenever `PackageProvenanceAvailability::Available`).
//!   - Authority-posture separation and verdict emission (`PC-01`, `PC-02`, `PC-03`): enforces `DeploymentAuthorityPosture` separation from [`protocol_products::compatibility_suite`] so `FirstFinderEscrow` never confers `ExplicitPublisher` rights and carries zero maintainer identity commitment while propagating explicit `UpstreamAttestationPresence`, returning `Ok(PublisherProofVerdictProduct)` matching `payload.evidence.form_descriptor().emitted_verdict_form()`, bounded by `params.plan_params.max_proof_validity_window_seconds()`, and carrying zero raw OAuth tokens or reusable raw proof material so downstream claim verification can issue `CT-CLAIM-VOUCHER-V1` attestations.
//!   - Failure dispositions, bounded calls, and cancel-safe concurrency: returns `Err(PublisherProofError)` with `PublisherProofDisposition::ValueRefusal` on invalid, forged, revoked, or insufficient-strength authority, form/posture mismatch, or authoritative service refusal, and `Err(PublisherProofError)` with `PublisherProofDisposition::PreEffectFailure` on deadline expiry or transient outside-service outage (eligible for bounded retry per `PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry`). Every adapter applies its admitted deadline, bounded retry, and response-size limits internally without leaking vendor settings onto the port, never blocks an async executor thread or holds a lock guard across `.await`, and stays cancel-safe so dropping a pending `PublisherProofPortFuture` leaves zero irreversible side effect and zero store custody.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`Default`) and `build_<type>` builders for every owned struct in this folder: `PublisherProofPortParamsOverrides` (`pub plan_params: Option<PublisherProofPlanParams>`) with `build_publisher_proof_port_params` (defaulting via `build_publisher_proof_plan_params` from [`crate::declaration`]), and `PublisherProofPortPayloadOverrides` (`pub idempotency_key: Option<ExecutionStageIdempotencyKey>`, `pub evidence: Option<PublisherProofEvidenceProduct>`) with `build_publisher_proof_port_payload` (defaulting via `build_execution_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`] and `build_publisher_proof_evidence_product` from [`crate::declaration`]).
//!   - Stateful in-memory service simulation and port-contract runners live outside this interface folder in the package's `port_substitute` module, keeping this folder strictly acyclic and adding zero mock variants to production `PublisherProofIdentifier`.
//! - Verification posture (types-and-interface-only public folder):
//!   - Rationale: this folder declares only boundary types, type aliases, and the `IPublisherProofPort` trait with zero production functions or provided trait methods, so it carries no branch contract and proves `PC-01`, `PC-02`, and `PC-03` (including `dyn IPublisherProofPort` dynamic dispatch, `Send + Sync` port bounds, `Send` `PublisherProofPortFuture` bounds, direct `PublisherProofVerdictProduct` and `PublisherProofError` returns, secret-free `Debug` on `PublisherProofPortPayload`, and `test-support` builders) through public executable documentation examples and `Covers:`-tagged in-folder unit tests.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_dispatch;

pub use self::interface::{
    IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortParams,
    PublisherProofPortPayload, PublisherProofPortReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublisherProofPortParamsOverrides, PublisherProofPortPayloadOverrides,
    build_publisher_proof_port_params, build_publisher_proof_port_payload,
};
