//! Single `pairing-stage-port` family call entrypoint alongside `test-support` reusable producer and consumer contract test runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-call folder sits at the top of `pairing-stage-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] with zero concrete, adapter, or vendor dependencies, zero `idempotency-store-port` dependency, zero `reconcile` surface, and zero `port_substitute`.
//! It owns the sole runtime entrypoint (`invoke_pairing_stage`) into the cohesive in-process `Q17g` reader-pairing stage family — dispatching by closed `PairingStageIdentifier` over a `BTreeMap`-backed `PairingStageCallDeps` table without ever returning a concrete handle to callers, instrumenting every invocation in a secret-free `tracing` span bound to [`boundary_wrappers::idempotency_primitives`] execution metadata, returning unconsumed single-use pairing inputs intact by move on unselected-identifier refusal, and surfacing selected member outputs and `PairingStageError` values unchanged — together with reusable `proptest`-backed producer-contract and consumer-contract test runners behind `#[cfg(any(test, feature = "test-support"))]`.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `IW-05@v2`
//! - `XA-02@v2`
//! - `X33@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero per-function return wrapper on `invoke_pairing_stage`):
//! - Production family-call dependencies, parameters, signature aliases, and sole dispatch entrypoint:
//!   - Named collaborator-table aliases: `pub type PairingStagePortHandle = Arc<dyn IPairingStagePort>;` and `pub type PairingStageMemberMap = BTreeMap<PairingStageIdentifier, PairingStagePortHandle>;` over [`crate::declaration`] and [`crate::port`].
//!     Rationale: `Arc<dyn IPairingStagePort>` lets composition roots construct `Q17g` pairing concretes once post-fold and share least-authority `BTreeMap` member tables across concurrent stage and daemon callers without leaking concrete types or using `HashMap`, while every error and secret or single-use product remains uniquely owned with zero `Arc` or `Rc`.
//!   - `PairingStageCallDeps` (`Clone`, zero production `Default`; `{ pub members: PairingStageMemberMap }`), implementing secret-free `std::fmt::Debug` over the ordered `PairingStageIdentifier::name()` keys in `members` without adding a `Debug` supertrait bound to `IPairingStagePort`.
//!   - `PairingStageCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`; `{ pub identifier: PairingStageIdentifier, pub plan_params: PairingStagePlanParams }` over [`crate::declaration`]).
//!   - Direct family-call signature reusing `PairingStagePayload`, `PairingStagePortParams`, `PairingStagePortReturn` (`Result<PairingStageOutput, PairingStageError>`), and `PairingStageCallFuture<'a>` (`Pin<Box<dyn Future<Output = PairingStagePortReturn> + Send + 'a>>`) from [`crate::port`] with zero per-function return wrapper and zero `ResumeByKey` envelope variant (rationale: `pairing-stage-port` is `NonIrreversibleInProcess` under `FreshSessionRestartWithImmediateMemoryErasure`, and its `MemoryOnly` `dk_pair` and hedged coin `m` wrappers refuse durable store persistence by construction):
//!     `pub type PairingStageCallFn = for<'a> fn(&'a PairingStageCallDeps, PairingStageCallParams, PairingStagePayload) -> PairingStageCallFuture<'a>;`, implemented by `pub fn invoke_pairing_stage<'a>(deps: &'a PairingStageCallDeps, params: PairingStageCallParams, payload: PairingStagePayload) -> PairingStageCallFuture<'a>`.
//!   - Direct `tracing` observability on `invoke_pairing_stage`:
//!     Attaches a `tracing::info_span!("pairing_stage_call", ...)` via `tracing::Instrument::instrument` (holding zero `!Send` span-entry guard across `.await`) carrying secret-free `execution_scope` (`ExecutionIdempotencyScopeKind::name`), `issued_at_unix_millis`, correlation and stage-identity metadata from `payload.metadata.execution_key` ([`boundary_wrappers::idempotency_primitives`]), `member_identifier` (`params.identifier.name()`), and session/suite spellings, and emits one structured outcome event inside that span recording `duration_micros` (`u64::try_from(...).unwrap_or(u64::MAX)`, zero `as` casts) plus closed output or `XA-04` error identifiers (`disposition`, `failed_capability`, `recovery_action`, `recoverable_inputs_kind`, and refusal-kind or `"opaque_member_source"`) with zero raw secret, SAS, or `XA-02` nonce bytes.
//!     `#[cfg(test)]` verification of `"pairing_stage_call"` `INFO` spans and child `INFO`/`ERROR` outcome events runs exclusively via `telemetry_capture::capture::arm` (target `"pairing_stage_port::call"`, bounded `max_records`, zero local subscriber or harness).
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `PairingStageCallDepsOverrides` (`#[derive(Default)]`, `{ pub members: Option<PairingStageMemberMap> }`), `build_pairing_stage_call_deps` (defaulting `members` to an empty least-authority `BTreeMap::new()` with zero mock member or `port_substitute`), `PairingStageCallParamsOverrides` (`#[derive(Default)]`), `build_pairing_stage_call_params`, and standalone function mock `mock_invoke_pairing_stage` implementing `PairingStageCallFn` with zero extra parameters and returning `Ok(PairingStageOutput::PreparedBootstrap(build_prepared_reader_bootstrap_output(Default::default())))`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: bounded contract-runner constants, closed check and slot identifiers, and `PairingContractValidationError`:
//!   - Resource and deterministic-RNG bounds: `PAIRING_CONTRACT_SEED_BYTES` (`32`, fixed `ChaCha` seed width for `proptest::test_runner::TestRng`), `MIN_PAIRING_CONTRACT_CASES` (`1_u32`), `DEFAULT_PAIRING_CONTRACT_CASES` (`4_u32`), `MAX_PAIRING_CONTRACT_CASES` (`64_u32`), `MAX_PAIRING_REGRESSION_CASES` (`64`), and `MAX_PAIRING_SHRINK_STEPS` (`128`), bounding every generated sample loop, persisted regression replay list, and `ValueTree` simplification pass with checked integer arithmetic (`checked_add`, `saturating_add`, `checked_sub`) and zero `as` conversions.
//!   - Closed test-support identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str` via exhaustive `match`, and boundary admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`) returning its named two-arm `Result<Self, PairingContractValidationError>` `*AdmissionReturn` alias:
//!     - `PairingContractDomain` (`PairingContractDomainAdmissionReturn`; `Domain`, `ProducerCheck`, `ConsumerCheck`, `MalformedSlot`, `ALL: [Self; 4]`, spellings `"domain"`, `"producer_check"`, `"consumer_check"`, `"malformed_slot"`).
//!     - `PairingProducerContractCheck` (`PairingProducerContractCheckAdmissionReturn`; `FoldComputedOutputForms`, `PreparedBootstrapConformance`, `IssuedChallengeConformance`, `WrappedSecretsEnvelopeConformance`, `SyncedReaderSecretsRoundTrip`, `ALL: [Self; 5]`, spellings `"fold_computed_output_forms"`, `"prepared_bootstrap_conformance"`, `"issued_challenge_conformance"`, `"wrapped_secrets_envelope_conformance"`, `"synced_reader_secrets_round_trip"`).
//!     - `PairingConsumerContractCheck` (`PairingConsumerContractCheckAdmissionReturn`; `AcceptedRelatedSessionForms`, `UnacceptedDescriptorRefusal`, `AtDeclaredBoundsAcceptance`, `OutsideDeclaredBoundsRefusal`, `MalformedEncodingValueRefusal`, `ALL: [Self; 5]`, spellings `"accepted_related_session_forms"`, `"unaccepted_descriptor_refusal"`, `"at_declared_bounds_acceptance"`, `"outside_declared_bounds_refusal"`, `"malformed_encoding_value_refusal"`).
//!     - `PairingMalformedProductSlot` (`PairingMalformedProductSlotAdmissionReturn`; `Principal`, `IdentityPqAnchor`, `ReaderCommitment`, `RootCommitment`, `EphemeralPublicKey`, `DeviceBindingPop`, `HedgedWrapCoins`, `PairwiseEnvelope`, `RecipientBundleEntry`, `ALL: [Self; 9]`, spellings `"principal"`, `"identity_pq_anchor"`, `"reader_commitment"`, `"root_commitment"`, `"ephemeral_public_key"`, `"device_binding_pop"`, `"hedged_wrap_coins"`, `"pairwise_envelope"`, `"recipient_bundle_entry"`).
//!   - `PairingContractValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`): `UnknownIdentifierName { domain: PairingContractDomain, unrecognized_name: String }`, `ZeroCasesPerCombination`, `CasesPerCombinationExceedsMaximum { actual_cases: u32, max_cases: u32 }`, `RegressionCaseCountExceedsMaximum { actual_count: usize, max_count: usize }`, and `ShrinkTraceExceedsMaximum { actual_steps: usize, max_steps: usize }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: reusable four-slot `Send`-future producer-contract test runner (`run_pairing_stage_producer_contract`):
//!   - Parameters, persisted regression fixture, and payload (zero production defaults):
//!     - `PairingStageProducerContractParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: PairingStageIdentifier, pub declaration: PairingStageDeclaration, pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor, pub cases_per_combination: u32, pub seed_bytes: [u8; PAIRING_CONTRACT_SEED_BYTES] }` over [`crate::declaration`] and [`protocol_products::compatibility_suite`]).
//!     - `PairingProducerRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub check: PairingProducerContractCheck, pub plan_params: PairingStagePlanParams, pub observed_admission_tier: VerifiedAdmissionSettlementTier, pub explicit_session_nonce: u64, pub case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES], pub shrink_trace: Vec<bool> }`), where `shrink_trace` (`0..=MAX_PAIRING_SHRINK_STEPS` ordered `ValueTree::simplify` / `complicate` decisions) deterministically reconstructs minimized `proptest` samples — including move-only `!Clone` single-use wrappers — inside a synchronous scope before `.await` so zero `!Send` `TestRunner` or `Box<dyn ValueTree>` crosses an await point.
//!     - `PairingStageProducerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub persisted_regressions: Vec<PairingProducerRegressionCase> }`, ordered replay list replayed in sequence ahead of new seeded instances).
//!   - Named return, error, `Send`-future, and function-pointer types:
//!     - `PairingStageProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub replayed_regressions: u32, pub verified_combinations: u32, pub verified_output_samples: u32 }`).
//!     - `PairingStageProducerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes):
//!       - Configuration, plan-coverage, generator, acceptance, and call-dispatch variants: `InvalidContractConfig(PairingContractValidationError)`, `NoAdmittedPlanCombinations { release_compatibility_form: ReleaseCompatibilitySetFormDescriptor }`, `GeneratorFailure { detail: String }`, `AcceptanceRejectedAdmittedPlan { check: PairingProducerContractCheck, minimized_regression: Box<PairingProducerRegressionCase>, refusal: Box<PairingStageCompositionRefusal> }`, and `CallFailedOnAcceptedInput { check: PairingProducerContractCheck, minimized_regression: Box<PairingProducerRegressionCase>, error: PairingStageError }`.
//!       - Output-kind, product-conformance, single-use `dk_pair`, and `IW-05` bundle-confinement variants: `UnexpectedOutputSessionKind { check: PairingProducerContractCheck, minimized_regression: Box<PairingProducerRegressionCase>, expected_kind: PairingOutputKind, actual_kind: PairingOutputKind }`, `OutputProductConformanceFailed { check: PairingProducerContractCheck, minimized_regression: Box<PairingProducerRegressionCase>, detail: String }`, `SingleUseDecapsulationKeyViolation { check: PairingProducerContractCheck, minimized_regression: Box<PairingProducerRegressionCase>, reason: PairingStageDeclarationError }`, and `SyncedBundleConfinementOrRoundTripMismatch { check: PairingProducerContractCheck, minimized_regression: Box<PairingProducerRegressionCase>, expected_slots: BTreeSet<SyncedEnvelopeSecretSlotKey>, actual_slots: BTreeSet<SyncedEnvelopeSecretSlotKey> }`.
//!     - `pub type PairingStageProducerContractReturn = Result<PairingStageProducerContractSuccessReturn, PairingStageProducerContractError>;`, `pub type PairingStageProducerContractFuture<'a> = Pin<Box<dyn Future<Output = PairingStageProducerContractReturn> + Send + 'a>>;`, and `pub type PairingStageProducerContractFn = for<'a> fn(&'a PairingStageCallDeps, PairingStageProducerContractParams, PairingStageProducerContractPayload) -> PairingStageProducerContractFuture<'a>;`, implemented by `pub fn run_pairing_stage_producer_contract<'a>(deps: &'a PairingStageCallDeps, params: PairingStageProducerContractParams, payload: PairingStageProducerContractPayload) -> PairingStageProducerContractFuture<'a>`.
//!   - Builders and function mock: `PairingStageProducerContractParamsOverrides`, `build_pairing_stage_producer_contract_params`, `PairingProducerRegressionCaseOverrides`, `build_pairing_producer_regression_case`, `PairingStageProducerContractPayloadOverrides`, `build_pairing_stage_producer_contract_payload`, `PairingStageProducerContractSuccessReturnOverrides`, `build_pairing_stage_producer_contract_success_return`, and `mock_run_pairing_stage_producer_contract` implementing `PairingStageProducerContractFn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: reusable four-slot `Send`-future consumer-contract test runner (`run_pairing_stage_consumer_contract`) and related-session pipeline discipline:
//!   - Parameters, persisted regression fixture, and payload (zero production defaults):
//!     - `PairingStageConsumerContractParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: PairingStageIdentifier, pub declaration: PairingStageDeclaration, pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor, pub cases_per_combination: u32, pub seed_bytes: [u8; PAIRING_CONTRACT_SEED_BYTES] }`).
//!     - `PairingConsumerRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub check: PairingConsumerContractCheck, pub plan_params: PairingStagePlanParams, pub malformed_slot: Option<PairingMalformedProductSlot>, pub observed_settlement_tier: SettlementTierIdentifier, pub replay_keying_mode: ReplayKeyingModeIdentifier, pub requested_session_kdf: SuiteKdfIdentifier, pub explicit_session_nonce: u64, pub minimum_unspent_session_nonce: u64, pub case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES], pub shrink_trace: Vec<bool> }`), over [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::compatibility_suite`].
//!     - `PairingStageConsumerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub persisted_regressions: Vec<PairingConsumerRegressionCase> }`, ordered replay list replayed in sequence ahead of new seeded instances).
//!   - Named return, error, `Send`-future, and function-pointer types:
//!     - `PairingStageConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub replayed_regressions: u32, pub verified_accepted_cases: u32, pub verified_unaccepted_descriptor_refusals: u32, pub verified_boundary_cases: u32, pub verified_malformed_value_refusals: u32 }`).
//!     - `PairingStageConsumerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes):
//!       - Configuration, plan-coverage, generator, and false-rejection variants: `InvalidContractConfig(PairingContractValidationError)`, `NoAdmittedPlanCombinations { release_compatibility_form: ReleaseCompatibilitySetFormDescriptor }`, `GeneratorFailure { detail: String }`, and `AcceptedInputRejected { check: PairingConsumerContractCheck, minimized_regression: Box<PairingConsumerRegressionCase>, error: PairingStageError }`.
//!       - False-acceptance, wrong-disposition, and single-use recovery violation variants: `RejectedInputUnexpectedlyAccepted { check: PairingConsumerContractCheck, minimized_regression: Box<PairingConsumerRegressionCase>, actual_output_kind: PairingOutputKind }`, `UnexpectedRefusalDisposition { check: PairingConsumerContractCheck, minimized_regression: Box<PairingConsumerRegressionCase>, expected_disposition: PairingStageDisposition, actual_disposition: PairingStageDisposition }`, and `SingleUseInputNotRecoveredIntact { check: PairingConsumerContractCheck, minimized_regression: Box<PairingConsumerRegressionCase>, expected_kind: PairingRecoverableInputsKind, actual_kind: PairingRecoverableInputsKind }`.
//!     - `pub type PairingStageConsumerContractReturn = Result<PairingStageConsumerContractSuccessReturn, PairingStageConsumerContractError>;`, `pub type PairingStageConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = PairingStageConsumerContractReturn> + Send + 'a>>;`, and `pub type PairingStageConsumerContractFn = for<'a> fn(&'a PairingStageCallDeps, PairingStageConsumerContractParams, PairingStageConsumerContractPayload) -> PairingStageConsumerContractFuture<'a>;`, implemented by `pub fn run_pairing_stage_consumer_contract<'a>(deps: &'a PairingStageCallDeps, params: PairingStageConsumerContractParams, payload: PairingStageConsumerContractPayload) -> PairingStageConsumerContractFuture<'a>`.
//!   - Builders and function mock: `PairingStageConsumerContractParamsOverrides`, `build_pairing_stage_consumer_contract_params`, `PairingConsumerRegressionCaseOverrides`, `build_pairing_consumer_regression_case`, `PairingStageConsumerContractPayloadOverrides`, `build_pairing_stage_consumer_contract_payload`, `PairingStageConsumerContractSuccessReturnOverrides`, `build_pairing_stage_consumer_contract_success_return`, and `mock_run_pairing_stage_consumer_contract` implementing `PairingStageConsumerContractFn`, with zero `port_substitute` exported for `IPairingStagePort` (rationale: `pairing-stage-port` is an in-process stage family rather than an OS or outside-service process boundary, so downstream concrete and plan tests wire real `Q17g` concretes while `call`'s own unit tests keep their in-memory `IPairingStagePort` test double strictly private to `#[cfg(test)]`).
//!   - Related-session tuple construction across both contract runners:
//!     Rationale: real `Q17g` concretes authenticate `cmt_R`, `ek_pair`, `r_R`, `SAS` transcript digests, and `AES-256-GCM` `pairwise_sync_envelope` tags across a pairing session without depending on `signature-port` or `hashing-port`.
//!     Both runners therefore source `PrincipalId`, `PqKeyCommitment`, `ParameterSetDigest`, `WrapCoinsProduct`, and `CustodyProtected` `EnvelopeSecretKeyProduct` samples from `protocol_products` `arb_*` form builders, construct distinct `SignatureSchemeId::MlDsa87` reader and root `HandshakeKeyCommitment`s (`InitialMlDsa87Anchor` `reader_pq_key_commitment` matching `reader_device_commitment` and `session_commitment_digest` matching `*bootstrap_artifact.commitment_bytes()` inside `PairwiseDeviceBindingPopView`), and chain the member's own `ReaderBootstrapPrepare` -> (`RootChallengeEncapsulate`) -> `RootConfirmAndWrapSecrets` -> `ReaderVerifyAndUnwrapSecrets` outputs via `invoke_pairing_stage` whenever those upstream transforms are accepted by `declaration` (falling back to standalone `arb_*` boundary products solely when a narrowed custom `PairingStageDeclaration` omits an upstream session transform).
//!
//! Branches (`PairingStageCallDeps::fmt` for `std::fmt::Debug` and `PairingStageCallParams` canonical `Ord` ordering):
//! - `BRANCH-CALL-DEPS-DEBUG-AND-PARAMS-ORDER`:
//!   Condition: `PairingStageCallDeps` (empty or populated with `PairingStageIdentifier::Q17g`) is formatted via `std::fmt::Debug`, and pairs of `PairingStageCallParams` differing in `identifier` or `plan_params` fields are compared via `Ord::cmp` and collected into `BTreeSet`.
//!   Decision: `PairingStageCallDeps::fmt` renders only the ordered `PairingStageIdentifier::name()` spellings registered in `members` without reading collaborator internals, and derived `Ord` on `PairingStageCallParams` orders deterministically by `identifier` and then `plan_params`.
//!   Dependency: `PairingStageIdentifier::name` and `PairingStagePlanParams::cmp` from [`crate::declaration`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free `Debug` text for `PairingStageCallDeps` and orders `PairingStageCallParams` deterministically across `BTreeSet` and `Ord::cmp`.
//!
//! Branches (`invoke_pairing_stage`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None` for the requested `PairingStageIdentifier` across any of the four `PairingStageInput` arms (`BootstrapPrepare`, `ChallengeEncapsulate`, `ConfirmAndWrap` under `Qr512Direct` or `CommitRevealSession`, or `VerifyAndUnwrap`).
//!   Decision: refuses dispatch fail-closed before touching any port member, extracts every unconsumed single-use pairing input intact by move via `payload.into_pre_effect_refusal_error(PairingPayloadRefusalParams { disposition: PairingPreEffectDisposition::ValueRefusal, detail: PairingPreEffectRefusalDetail::UnselectedIdentifier { identifier: params.identifier } })`, and emits a secret-free structured `tracing` error outcome event inside the call span carrying `duration_micros` and closed `XA-04` identifiers (`IW-05`, `XA-02`, `X33`).
//!   Dependency: `BTreeMap::get`, `PairingStagePayload::into_pre_effect_refusal_error` and `PairingPayloadRefusalParams` from [`crate::port`], `PairingPreEffectDisposition` and `PairingPreEffectRefusalDetail` from [`crate::error`], `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and `tracing` (`info_span!`, `Instrument`).
//!   Outcome: returns `Err(PairingStageError)` with `PairingStageDisposition::ValueRefusal`, `PairingStageRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and all unconsumed single-use pairing wrappers preserved by move.
//! - `BRANCH-CALL-SELECTED-MEMBER-SUCCESS@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(member)` and `member.invoke(PairingStagePortParams { plan_params: params.plan_params }, payload).await` resolves to `Ok(output)` (`PreparedBootstrap`, `IssuedChallenge`, `WrappedSecrets`, or `SyncedSecrets`).
//!   Decision: executes the member future inside the `tracing` call span without blocking the executor or holding any `!Send` guard across `.await`, emits a secret-free structured `tracing` outcome event recording `duration_micros`, `output.kind().name()`, `output.session_form().name()`, and `output.output_slot().name()`, and returns `output` directly (`IW-05`, `XA-02`, `X33`).
//!   Dependency: `BTreeMap::get`, `IPairingStagePort::invoke`, `PairingStagePortParams`, and `PairingStageOutput::{kind, session_form, output_slot}` from [`crate::port`], `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and `tracing` (`info_span!`, `Instrument`).
//!   Outcome: returns `Ok(PairingStageOutput)` directly with zero per-function return wrapper.
//! - `BRANCH-CALL-SELECTED-MEMBER-ERROR-SURFACED@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(member)` and `member.invoke(PairingStagePortParams { plan_params: params.plan_params }, payload).await` resolves to `Err(error)` carrying either `PairingStageCause::RefusalDetail` or `PairingStageCause::MemberSource` (with populated pre-effect `PairingRecoverableSingleUseInputs` on `ValueRefusal` / `PreEffectFailure` or `NoneSupplied` on post-custody / replay refusals).
//!   Decision: emits a secret-free structured `tracing` error outcome event inside the call span recording `duration_micros`, `error.disposition().name()`, `error.failed_capability().name()`, `error.recovery_action().name()`, `error.recoverable_inputs_kind().name()`, and refusal-kind or `"opaque_member_source"` classification without reading raw secret, SAS, or `XA-02` presence-nonce bytes, and surfaces `error` unchanged.
//!   Dependency: `BTreeMap::get`, `IPairingStagePort::invoke` from [`crate::port`], `PairingStageError` inspection accessors from [`crate::error`], `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and `tracing` (`info_span!`, `Instrument`).
//!   Outcome: returns `Err(PairingStageError)` unchanged, preserving typed `downcast_member_ref` opaque-source recovery and unconsumed single-use pairing inputs by move.
//!
//! Branches (test-support closed-set canonical `Ord`, `ALL`, `name`, `try_from_name`, and `TryFrom<&str>` across `PairingContractDomain`, `PairingProducerContractCheck`, `PairingConsumerContractCheck`, and `PairingMalformedProductSlot` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING`:
//!   Condition: `ALL` on `PairingContractDomain`, `PairingProducerContractCheck`, `PairingConsumerContractCheck`, and `PairingMalformedProductSlot` are compared across adjacent pairs, collected from reversed order into `BTreeSet`, and queried via `name(self)`.
//!   Decision: derived `Ord` ranks every closed-set member in strictly ascending `ALL` declaration order and exhaustive `match` in `name(self)` maps each variant to its distinct lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp` and `BTreeSet::from`.
//!   Outcome: `ALL` is strictly ascending with distinct canonical spellings, and `BTreeSet` iteration reproduces `ALL` identically.
//! - `BRANCH-CONTRACT-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` equals `variant.name()` for a member of the target closed set's `ALL` slice.
//!   Decision: compares `name` against each member's declared `name()` spelling in `ALL`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-CONTRACT-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target closed set's `ALL` slice.
//!   Decision: rejects the unrecognized spelling fail-closed under the target set's `PairingContractDomain` variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(PairingContractValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`run_pairing_stage_producer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-CONFIG`:
//!   Condition: `params.cases_per_combination < MIN_PAIRING_CONTRACT_CASES` (`0`), `params.cases_per_combination > MAX_PAIRING_CONTRACT_CASES`, `payload.persisted_regressions.len() > MAX_PAIRING_REGRESSION_CASES`, or any persisted regression carries `shrink_trace.len() > MAX_PAIRING_SHRINK_STEPS`.
//!   Decision: rejects out-of-bounds sample, regression-replay, or shrink-trace counts fail-closed ahead of RNG setup or member dispatch.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingStageProducerContractError::InvalidContractConfig(error))`.
//! - `BRANCH-PRODUCER-CONTRACT-NO-ADMITTED-COMBINATIONS`:
//!   Condition: configuration bounds validate, and `(params.declaration, params.release_compatibility_form)` admits zero mutually compatible `(PairingKemSuite, PairingCommitRevealFormDescriptor, PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, SuiteChainFormsIdentifier, PqKeyCommitmentFormDescriptor, RecipientDeliverySecretForm)` plan combinations.
//!   Decision: refuses vacuous producer verification when release stage filtering leaves zero admitted combinations on `params.declaration`.
//!   Dependency: `PairingStageDeclaration` and `PairingStagePlanParams::try_new` from [`crate::declaration`], and `ReleaseCompatibilitySetFormDescriptor::admits_statement_form` and `CompatibilityStatementFormDescriptor::from_capability_choice` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(PairingStageProducerContractError::NoAdmittedPlanCombinations { release_compatibility_form: params.release_compatibility_form })`.
//! - `BRANCH-PRODUCER-CONTRACT-ACCEPTANCE-OR-CALL-FAILURE`:
//!   Condition: persisted regressions in `payload.persisted_regressions` (replayed first) and `params.cases_per_combination` seeded `proptest` instances per admitted combination are evaluated, and either `admit_pairing_stage_composition` rejects an admitted combination (`FoldComputedOutputForms`) or `invoke_pairing_stage` returns `Err(error)` on a valid related session input.
//!   Decision: reduces generated failures via bounded deterministic `(case_seed, shrink_trace)` `ValueTree` `simplify` / `complicate` replay (`0..=MAX_PAIRING_SHRINK_STEPS`) without holding `!Send` `proptest` state across `.await`, capturing the minimized `PairingProducerRegressionCase`.
//!   Dependency: `admit_pairing_stage_composition` from [`crate::acceptance`], `invoke_pairing_stage`, and `arb_*` form builders from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(AcceptanceRejectedAdmittedPlan { check, minimized_regression, refusal })` or `Err(CallFailedOnAcceptedInput { check, minimized_regression, error })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-OR-CUSTODY-VIOLATION`:
//!   Condition: `invoke_pairing_stage` returns `Ok(output)` on an accepted input, and `output.kind()` disagrees with `plan_params.session_form()`, an emitted boundary product fails its receipt-decoder conformance check (`EnvelopePublicKeyProduct::decode_receipt`, `EnvelopeSecretKeyProduct::decode_receipt`, `HandshakeKeyCommitment::decode_receipt`, `SingleUseWrapper::inspect_for_receipt`, `EnvelopeProduct::decode_receipt`, `PrincipalId::decode_receipt`, or `ParameterSetDigest::decode_receipt`), `SingleUsePairingDecapsulationKey::consume_for_unwrap` under `SingleUseCommitMode::OutputEmission` fails, or `WrappedSecrets` / `SyncedSecrets` violates `CustodyProtected` `RecipientDeliverySecretForm` slot-set and round-trip agreement.
//!   Decision: shrinks any generated failing sample via bounded `ValueTree` replay and reports the exact conformance, single-use `dk_pair`, or `IW-05` custody-confinement violation with its `minimized_regression`.
//!   Dependency: `SingleUsePairingDecapsulationKey::consume_for_unwrap` and `RecipientDeliverySecretForm::try_from_envelope_secret_key_form` from [`crate::declaration`], `SingleUseWrapper::inspect_for_receipt` and `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], and product `decode_receipt` conformance checks from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(UnexpectedOutputSessionKind { .. })`, `Err(OutputProductConformanceFailed { .. })`, `Err(SingleUseDecapsulationKeyViolation { .. })`, or `Err(SyncedBundleConfinementOrRoundTripMismatch { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-ACCEPTED-FORMS-PASS`:
//!   Condition: all persisted regressions and all `params.cases_per_combination` seeded instances across every admitted form combination pass `admit_pairing_stage_composition`, `invoke_pairing_stage`, output receipt-decoder conformance checks, `OutputEmission` `dk_pair` single-use consumption, and `CustodyProtected` `envelope_secrets` round-trip verification (`holder_seed` and `dk_pair` absent from synced reader outputs per `IW-05`, `XA-02`, `X33`).
//!   Decision: tallies `replayed_regressions`, `verified_combinations`, and `verified_output_samples` using checked arithmetic.
//!   Dependency: `invoke_pairing_stage`, `admit_pairing_stage_composition` from [`crate::acceptance`], and receipt decoders from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(PairingStageProducerContractSuccessReturn)`.
//!
//! Branches (`run_pairing_stage_consumer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-CONFIG`:
//!   Condition: `params.cases_per_combination < MIN_PAIRING_CONTRACT_CASES` (`0`), `params.cases_per_combination > MAX_PAIRING_CONTRACT_CASES`, `payload.persisted_regressions.len() > MAX_PAIRING_REGRESSION_CASES`, or any persisted regression carries `shrink_trace.len() > MAX_PAIRING_SHRINK_STEPS`.
//!   Decision: rejects out-of-bounds sample, regression-replay, or shrink-trace counts fail-closed ahead of RNG setup or member dispatch.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingStageConsumerContractError::InvalidContractConfig(error))`.
//! - `BRANCH-CONSUMER-CONTRACT-NO-ADMITTED-COMBINATIONS`:
//!   Condition: configuration bounds validate, and `(params.declaration, params.release_compatibility_form)` admits zero mutually compatible plan combinations.
//!   Decision: refuses vacuous consumer verification when release stage filtering leaves zero admitted combinations on `params.declaration`.
//!   Dependency: `PairingStageDeclaration` and `PairingStagePlanParams::try_new` from [`crate::declaration`], and `ReleaseCompatibilitySetFormDescriptor::admits_statement_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(PairingStageConsumerContractError::NoAdmittedPlanCombinations { release_compatibility_form: params.release_compatibility_form })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-AT-BOUND-INPUT-REJECTED`:
//!   Condition: persisted regressions (replayed first), `AcceptedRelatedSessionForms` instances, or `AtDeclaredBoundsAcceptance` boundary-extreme instances (`explicit_session_nonce` at `MIN_PAIRING_SESSION_NONCE` `1_u64` and `u64::MAX`, `observed_admission_settlement_tier` at exact `minimum_admission_tier` and `Settled`, and `recipient_secrets_bundle` cardinality at `MIN_SYNCED_RECIPIENT_SECRET_FORMS` `1` and maximum admitted `CustodyProtected` suite count up to `MAX_SYNCED_RECIPIENT_SECRET_FORMS`) return `Err(error)` from `invoke_pairing_stage`.
//!   Decision: shrinks any generated failing sample via bounded `ValueTree` replay and captures `minimized_regression` alongside the unexpected `PairingStageError`.
//!   Dependency: `invoke_pairing_stage` and `arb_*` form builders from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(PairingStageConsumerContractError::AcceptedInputRejected { check, minimized_regression, error })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OUT-OF-BOUNDS-OR-MALFORMED-ACCEPTED`:
//!   Condition: `invoke_pairing_stage` returns `Ok(output)` on any negative case under `UnacceptedDescriptorRefusal` (unaccepted closed form descriptors, mismatched session/bootstrap arms, `LaunchStageHandshake` / `AnySchemeSigner` device commitments, recipient-delivery algebras on pairwise slots, `SecretMaterialKind::HolderSeed` static salt export, wrong-form `XA-02` presence/session/reveal single-use wrappers, or `MemoryOnly` pairwise `dk_pair` inside `recipient_secrets_bundle`).
//!   The same branch triggers when `invoke_pairing_stage` returns `Ok(output)` under `OutsideDeclaredBoundsRefusal` (`SettlementTierIdentifier::Included`, sub-floor finality, `explicit_session_nonce < minimum_unspent_session_nonce` replay under `X33`, non-`IntentCounter` replay mode, `SuiteKdfIdentifier::Blake3Keyed`, empty `recipient_secrets_bundle`, incompatible `CredentialForm`, self-paired device commitments, or mismatched `cmt_R` / `SAS` digests) or `MalformedEncodingValueRefusal` (`arb_malformed_*` corruptions across all `9` `PairingMalformedProductSlot`s under accepted form descriptors).
//!   Decision: shrinks any generated malformed or negative sample that slipped past validation via bounded `ValueTree` replay and records `output.kind()` on `minimized_regression`.
//!   Dependency: `invoke_pairing_stage`, `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`], `CredentialForm` from [`protocol_products::credential_forms`], `SuiteKdfIdentifier` from [`protocol_products::compatibility_suite`], and `arb_malformed_*` generators from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(PairingStageConsumerContractError::RejectedInputUnexpectedlyAccepted { check, minimized_regression, actual_output_kind: output.kind() })`.
//! - `BRANCH-CONSUMER-CONTRACT-WRONG-DISPOSITION-OR-LOST-SINGLE-USE-RECOVERY`:
//!   Condition: a negative case under `UnacceptedDescriptorRefusal`, `OutsideDeclaredBoundsRefusal`, or `MalformedEncodingValueRefusal` returns `Err(error)` whose `error.disposition()` differs from `PairingStageDisposition::ValueRefusal`, or whose `error.into_recoverable_single_use_inputs()` either differs in `PairingRecoverableInputsKind` or fails `subtle::ConstantTimeEq::ct_eq` against the pre-call single-use wrapper snapshot (`NoneSupplied`, `HedgedCoins`, `QrRootWrap`, `CommitRevealRootWrap`, or `ReaderUnwrap`).
//!   Decision: shrinks any generated sample whose refusal corrupted disposition classification or dropped/altered an unconsumed single-use pairing input (`IW-05`, `XA-02`, `X33`), recording the minimized regression without exposing raw secret bytes.
//!   Dependency: `PairingStageError::{disposition, recoverable_inputs_kind, into_recoverable_single_use_inputs}` and `PairingRecoverableInputsKind` from [`crate::error`], and `PairingRecoverableSingleUseInputs::ct_eq` from [`crate::declaration`].
//!   Outcome: returns `Err(UnexpectedRefusalDisposition { .. })` or `Err(SingleUseInputNotRecoveredIntact { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS`:
//!   Condition: all persisted regressions, accepted related session tuples, at-bound acceptance cases, unaccepted closed form-descriptor refusals, outside-bound refusals, and shrinking malformed-encoding `ValueRefusal` cases pass with `PairingStageDisposition::ValueRefusal` and constant-time-verified single-use input move recovery across all active `PairingRecoverableInputsKind` arms.
//!   Decision: tallies `replayed_regressions`, `verified_accepted_cases`, `verified_unaccepted_descriptor_refusals`, `verified_boundary_cases`, and `verified_malformed_value_refusals` using checked arithmetic.
//!   Dependency: `invoke_pairing_stage`, `PairingStageError::into_recoverable_single_use_inputs` from [`crate::error`], and `arb_*` / `arb_malformed_*` generators from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(PairingStageConsumerContractSuccessReturn)`.
//!
//! Branches (`PairingContractValidationError`, `PairingStageProducerContractError`, and `PairingStageConsumerContractError` `std::fmt::Display` and `std::error::Error::source` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-ERRORS-DISPLAY-SECRET-FREE`:
//!   Condition: any variant of `PairingContractValidationError`, `PairingStageProducerContractError`, or `PairingStageConsumerContractError` is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message from closed-set `name()` spellings, declared bounds, slot counts, and inner secret-free error `Display` outputs alone, never reading raw secret, SAS, or `XA-02` presence-nonce bytes.
//!   Dependency: closed-set `name()` methods and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-CONTRACT-ERRORS-SOURCE-DELEGATE`:
//!   Condition: `std::error::Error::source` is queried on `PairingStageProducerContractError::{InvalidContractConfig, AcceptanceRejectedAdmittedPlan, CallFailedOnAcceptedInput, SingleUseDecapsulationKeyViolation}` or `PairingStageConsumerContractError::{InvalidContractConfig, AcceptedInputRejected}`.
//!   Decision: exhaustive `match` delegates `std::error::Error::source` to the wrapped upstream error reference intact.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-CONTRACT-ERRORS-SOURCE-LOCAL`:
//!   Condition: `std::error::Error::source` is queried on any variant of `PairingContractValidationError` or any local conformance-violation variant of `PairingStageProducerContractError` or `PairingStageConsumerContractError` carrying no wrapped upstream `Error`.
//!   Decision: exhaustive `match` reports zero underlying error cause.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod call_dispatch;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_cases;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_eval;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod contract_identifiers_and_errors;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_session_chain;
#[cfg(any(test, feature = "test-support"))]
mod contract_shared;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_identifiers_and_errors;
#[cfg(test)]
mod test_double;
#[cfg(test)]
mod test_double_outputs;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_producer_contract;

pub use call_dispatch::invoke_pairing_stage;
#[cfg(any(test, feature = "test-support"))]
pub use contract_consumer::run_pairing_stage_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use contract_producer::run_pairing_stage_producer_contract;
pub use interface::{
    PairingStageCallDeps, PairingStageCallFn, PairingStageCallParams, PairingStageMemberMap,
    PairingStagePortHandle,
};
#[cfg(any(test, feature = "test-support"))]
pub use interface_contract::{
    DEFAULT_PAIRING_CONTRACT_CASES, MAX_PAIRING_CONTRACT_CASES, MAX_PAIRING_REGRESSION_CASES,
    MAX_PAIRING_SHRINK_STEPS, MIN_PAIRING_CONTRACT_CASES, PAIRING_CONTRACT_SEED_BYTES,
    PairingConsumerContractCheck, PairingConsumerContractCheckAdmissionReturn,
    PairingConsumerRegressionCase, PairingContractDomain, PairingContractDomainAdmissionReturn,
    PairingContractValidationError, PairingMalformedProductSlot,
    PairingMalformedProductSlotAdmissionReturn, PairingProducerContractCheck,
    PairingProducerContractCheckAdmissionReturn, PairingProducerRegressionCase,
    PairingStageConsumerContractError, PairingStageConsumerContractFn,
    PairingStageConsumerContractFuture, PairingStageConsumerContractParams,
    PairingStageConsumerContractPayload, PairingStageConsumerContractReturn,
    PairingStageConsumerContractSuccessReturn, PairingStageProducerContractError,
    PairingStageProducerContractFn, PairingStageProducerContractFuture,
    PairingStageProducerContractParams, PairingStageProducerContractPayload,
    PairingStageProducerContractReturn, PairingStageProducerContractSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    PairingConsumerRegressionCaseOverrides, PairingProducerRegressionCaseOverrides,
    PairingStageCallDepsOverrides, PairingStageCallParamsOverrides,
    PairingStageConsumerContractParamsOverrides, PairingStageConsumerContractPayloadOverrides,
    PairingStageConsumerContractSuccessReturnOverrides,
    PairingStageProducerContractParamsOverrides, PairingStageProducerContractPayloadOverrides,
    PairingStageProducerContractSuccessReturnOverrides, build_pairing_consumer_regression_case,
    build_pairing_producer_regression_case, build_pairing_stage_call_deps,
    build_pairing_stage_call_params, build_pairing_stage_consumer_contract_params,
    build_pairing_stage_consumer_contract_payload,
    build_pairing_stage_consumer_contract_success_return,
    build_pairing_stage_producer_contract_params, build_pairing_stage_producer_contract_payload,
    build_pairing_stage_producer_contract_success_return, mock_invoke_pairing_stage,
    mock_run_pairing_stage_consumer_contract, mock_run_pairing_stage_producer_contract,
};
