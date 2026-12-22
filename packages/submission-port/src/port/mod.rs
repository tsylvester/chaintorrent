//! Dynamically dispatchable `Send`-future `ISubmissionPort` trait routing nonzero paid intents via `self_funded` (`RO-02`), sponsored intents via `paymaster` or `relayer` (`RO-01`, `LC07`), and receipt queries (`LC-13`, `XA-11`, `X33`) over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This interface-and-types folder of `submission-port` has zero process-boundary dependencies and zero concrete, adapter, or vendor runtime dependencies, owning the sole dynamically dispatchable port trait (`ISubmissionPort`), its named `Send`-future and direct two-arm return aliases, its fixed-plan parameter struct, its move-only fresh and key-resumed invocation payloads, and its concrete-independent settlement and receipt-query output surface exchanged across `submission-port/{call,reconcile,port_substitute}`, `adapter-submission-{self-funded,paymaster,relayer}`, `apps/relayer`, workflow stages, and composition roots.
//! Every type owned by this folder carries zero production `Default` implementations, zero `Arc` or `Rc` reference sharing, zero concrete-specific or vendor variants, zero raw secret bytes (rendering form descriptors alone in `Debug` over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]), and zero shared prefix or suffix across any closed enum's variants.
//! Because this public folder holds only types and the `ISubmissionPort` trait with zero production functions, it omits a branch contract and proves every requirement tag below through public executable documentation examples (`///` doctests) paired with `Covers:` headers.
//!
//! Requirements:
//! - `LC-13`
//! - `LC07`
//! - `RO-01`
//! - `RO-02`
//! - `XA-11`
//! - `X33`
//!
//! Architectural surface and owned types:
//! - Direct return alias, `Send`-future alias, and dynamically dispatchable port trait:
//!   - `SubmissionPortReturn` (`pub type SubmissionPortReturn = Result<SubmissionOutput, SubmissionError>`): direct two-arm outcome returning `SubmissionOutput` or `SubmissionError` from [`crate::error`] with zero per-function return wrapper.
//!   - `SubmissionPortFuture<'a>` (`pub type SubmissionPortFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = SubmissionPortReturn> + Send + 'a>>`): heap-allocated, `Send`-bound future named by the family package for adapter-bearing submission calls.
//!   - `ISubmissionPort` (`pub trait ISubmissionPort: Send + Sync`): cohesive, strictly `dyn`-compatible port trait declaring zero `Sized` bound, zero associated constants, zero associated types, zero generic methods, zero `async fn`, and zero `impl Trait` return types, taking `&'a self` by shared reference and naming `Self` nowhere else:
//!     - `fn invoke<'a>(&'a self, params: SubmissionPortParams, payload: SubmissionPortPayload) -> SubmissionPortFuture<'a>;`
//!     - Rationale: `SubmissionMemberDeclaration` in [`crate::declaration`] scopes provisional `Compensable` hooks (`CompensateProvisional`, `FinalizeProvisional`) to `Compensable` adapters, direct commits to `Terminal` adapters, and read-only `QueryReceipt` lookups to `Resumable` or primary adapters; routing all four `SubmissionOperationKind` operations through a single cohesive `invoke` method governed by `params.plan_params` guarantees every submission adapter (`self_funded`, `paymaster`, `relayer`, and any further member with zero separate `bundler` family per `RO-01`) implements `ISubmissionPort` whole with zero unimplemented or by-construction-refusing trait methods, shares one `LC-13` intent-submission boundary across paid and sponsored routes, and never returns a concrete, adapter, or callback to callers.
//! - Fixed-plan port parameters and invocation payload types (each carrying `pub` fields for zero-wrapper move destructuring of single-use inputs, zero production `Default`, and zero `Arc` or `Rc`):
//!   - `SubmissionPortParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!     - `pub plan_params: SubmissionPlanParameters` (from [`crate::declaration`], carrying `funding_mode`, `target_chain_id`, `signed_intent_form`, `operation_kind`, `payment_class`, `sponsorship_envelope_form`, `quota_allowance_form`, `tls_profile_form`, `minimum_confirmation_tier`, `finality_mode`, `replay_keying_mode`, `max_call_payload_bytes`, `deadline_millis`, and `max_sponsor_units`).
//!     - Rationale: member selection (`SubmissionIdentifier`) stays on `submission-port/call` dispatch parameters outside `SubmissionPortParams` so adding a further submission adapter requires zero changes to `ISubmissionPort` or its parameter surface, while `plan_params` fixes `RO-02` `SelfFunded` paid routing, `RO-01`/`LC07` `Sponsored` policy bounds, `XA-11` TLS 1.3 profile form, and `X33` `IntentCounter` replay policy ahead of execution.
//!   - `SubmissionFreshInput` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`; `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`), holding every declared `SubmissionSlotIdentifier` slot from [`crate::declaration`]:
//!     - `pub signed_intent: SignedIntentProduct` (move-only single-use signed intent from [`protocol_products::intent_and_voucher_forms`] wrapping `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] under `signed_intent_single_use_form_descriptor` in [`crate::declaration`], enforcing `LC-13` and `X33` explicit monotonic `IntentNonce` single-spend semantics; `Debug` renders `SignedIntentFormDescriptor` alone without exposing payload or signature bytes).
//!     - `pub tls_profile: TlsProfileDescriptor` (`XA-11` `0-RTT`-rejecting `RFC 10024` TLS 1.3 profile descriptor from [`protocol_products::key_commitment`] validated by each adapter before outbound transport).
//!     - `pub sponsorship_envelope: Option<SponsorshipEnvelope>` (`RO-01`, `LC07` per-intent `Base` `ERC-4337` or `Chain_PQ` native sponsorship envelope from [`crate::declaration`]; `None` on `SubmissionFundingMode::SelfFunded` and all `RO-02` nonzero paid intents).
//!     - `pub quota_allowance: Option<QuotaAllowance>` (`LC07` account-level `PeriodicWindow`, `AllowedActions`, or `PeriodicAllowedActions` quota allowance from [`crate::declaration`]; `None` on `SubmissionFundingMode::SelfFunded` and all `RO-02` nonzero paid intents).
//!   - `SubmissionKeyedRequest` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!     - `pub deduplication_key: SubmissionDeduplicationKey` (signature-byte-independent explicit-`IntentNonce` deduplication key from [`crate::declaration`] per `X33` and `LC-13`, identifying the submission across `QueryReceipt`, lapsed-lease reconciliation, `CompensateProvisional`, and `FinalizeProvisional` without re-supplying any moved `SignedIntentProduct`).
//!     - `pub tls_profile: TlsProfileDescriptor` (`XA-11` `0-RTT`-rejecting TLS 1.3 profile descriptor from [`protocol_products::key_commitment`] governing the outbound query or provisional-lifecycle request).
//!   - `SubmissionInvocationEnvelope` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`; `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`; closed two-arm enum with zero shared prefix or suffix):
//!     - `Fresh(SubmissionFreshInput)` — fresh `SubmitIntent` invocation supplying the move-only `SignedIntentProduct` and declared slot products.
//!     - `ResumeByKey(SubmissionKeyedRequest)` — key-only invocation for `QueryReceipt`, lapsed-lease reconciliation, `CompensateProvisional`, and `FinalizeProvisional` after single-use inputs are in durable `idempotency-store-port` custody or settled.
//!   - `SubmissionPortPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`; `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     - `pub idempotency_key: ExecutionStageIdempotencyKey` (narrowed non-`SagaRun` execution key from [`boundary_wrappers::idempotency_primitives`] covering `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer` with its caller-supplied issue timestamp, making a `SagaRun` key unrepresentable at the port boundary).
//!     - `pub fencing_token: Option<FencingToken>` (optional monotonic lease fencing token from [`boundary_wrappers::idempotency_primitives`]; `Some` on lease-fenced irreversible `SubmitIntent`, `CompensateProvisional`, `FinalizeProvisional`, and lapsed-lease reconciliation calls; `None` on unleased read-only `QueryReceipt`).
//!     - `pub input_fingerprint: Option<InputFingerprint>` (optional secret-safe `64`-byte `KMAC256` input fingerprint from [`boundary_wrappers::idempotency_primitives`] over `KeyedDigest` from [`boundary_wrappers::secret_wrapper`], binding key-payload consistency without exposing raw secret bytes).
//!     - `pub envelope: SubmissionInvocationEnvelope` (`Fresh` or `ResumeByKey` invocation envelope).
//! - Concrete-independent port output types (each carrying `pub` fields, `Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero production `Default`, zero `Arc` or `Rc`, and zero stored error objects, error codes, or error strings):
//!   - `SubmissionPendingStatus`:
//!     - `pub identifier: SubmissionIdentifier` (from [`crate::declaration`]).
//!     - `pub deduplication_key: SubmissionDeduplicationKey` (from [`crate::declaration`], `X33`).
//!     - `pub observed_tier: Option<SettlementTierIdentifier>` (optional currently observed confirmation tier from [`protocol_products::deployment_identity`] below `plan_params.minimum_confirmation_tier()`, or `None` while pending ahead of `Included`).
//!     - `pub observed_at_unix_millis: std::num::NonZeroU64` (strictly nonzero observation timestamp making uninitialized `0` timestamps unrepresentable by construction, matching `MIN_ISSUED_AT_UNIX_MILLIS` in [`boundary_wrappers::idempotency_primitives`]).
//!   - `SubmissionAbsentStatus`:
//!     - `pub identifier: SubmissionIdentifier` (from [`crate::declaration`]).
//!     - `pub deduplication_key: SubmissionDeduplicationKey` (from [`crate::declaration`], `X33`).
//!     - `pub observed_at_unix_millis: std::num::NonZeroU64` (strictly nonzero observation timestamp).
//!   - `SubmissionObservedRefusal`:
//!     - `pub identifier: SubmissionIdentifier` (from [`crate::declaration`]).
//!     - `pub deduplication_key: SubmissionDeduplicationKey` (from [`crate::declaration`], `X33`).
//!     - `pub observation: ObservedServiceSettlement` (strictly data-only outside-service fact from [`boundary_wrappers::idempotency_primitives`] covering `NoEffectObserved`, `CounterpartyStateOccupied`, `DeadlineElapsedUnfulfilled`, and `RevertedOnServiceState`, composable by `submission-port/reconcile` with an active lease `FencingToken` into `ObservedSettlementOutcome` and `SubmissionOutcomeRecord`).
//!   - `SubmissionOutput` (closed four-arm enum with zero shared prefix or suffix):
//!     - `Receipt(SubmissionReceipt)` — positive canonical receipt (`ProvisionalReservation`, `OnChainCommit`, or `ConfirmedSettlement` from [`crate::declaration`]) emitted by `SubmitIntent`, `QueryReceipt`, `CompensateProvisional`, or `FinalizeProvisional`.
//!     - `Pending(SubmissionPendingStatus)` — non-terminal in-flight observation returned by `QueryReceipt` when the outside service recognizes `deduplication_key` below the requested confirmation tier.
//!     - `Absent(SubmissionAbsentStatus)` — absence observation returned by `QueryReceipt` when the outside service holds no record for `deduplication_key`, allowing `submission-port/reconcile` to re-run under the same deduplication identity or settle `NoEffectObserved`.
//!     - `ObservedRefusal(SubmissionObservedRefusal)` — objective negative outside-service settlement fact returned by `QueryReceipt` without reconstructing error objects.
//! - Implementer contract upheld by every `ISubmissionPort` adapter (`self_funded`, `paymaster`, `relayer`, and any further member):
//!   - Checks `params.plan_params` and received slot form descriptors via `submission-port/acceptance` against its `SubmissionMemberDeclaration` before decoding any product wrapper, verifies `tls_profile` against `XA-11` (`0-RTT` disabled, `0x11ED`/`0x11EC`, `0x1302`, pinned pure `ML-DSA-87` on daemon/relayer channels), enforces `RO-02` direct `self_funded` routing for nonzero paid intents and `RO-01`/`LC07` sponsorship/quota limits for free-path routes without false authorization, deduplicates strictly on `X33` explicit-`IntentNonce` `SubmissionDeduplicationKey` (never signature bytes), and runs every outbound call under its declared deadline with cancel-safety.
//!   - Returns `SubmissionError` from [`crate::error`] carrying `SubmissionDisposition`, either an opaque uniquely owned member error source or a closed `SubmissionRefusalDetail`, an actionable `SubmissionRecoveryAction`, and any unconsumed move-only `SignedIntentProduct` returned intact by move on `ValueRefusal` and `PreEffectFailure` (and absent on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `SubmissionPortParams`, `SubmissionFreshInput`, `SubmissionKeyedRequest`, `SubmissionPortPayload`, `SubmissionPendingStatus`, `SubmissionAbsentStatus`, and `SubmissionObservedRefusal` (zero enum builders on `SubmissionInvocationEnvelope` and `SubmissionOutput`, whose arm payload structs each provide their own builders; stateful `ISubmissionPort` substitution lives in `submission-port/port_substitute`).

mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_builders;

pub use self::interface::{
    ISubmissionPort, SubmissionAbsentStatus, SubmissionFreshInput, SubmissionInvocationEnvelope,
    SubmissionKeyedRequest, SubmissionObservedRefusal, SubmissionOutput, SubmissionPendingStatus,
    SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload, SubmissionPortReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SubmissionAbsentStatusOverrides, SubmissionFreshInputOverrides,
    SubmissionKeyedRequestOverrides, SubmissionObservedRefusalOverrides,
    SubmissionPendingStatusOverrides, SubmissionPortParamsOverrides,
    SubmissionPortPayloadOverrides, build_submission_absent_status, build_submission_fresh_input,
    build_submission_keyed_request, build_submission_observed_refusal,
    build_submission_pending_status, build_submission_port_params, build_submission_port_payload,
};
