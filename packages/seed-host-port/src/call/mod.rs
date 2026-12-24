//! Single seed-host family call entrypoint supporting fresh and resume-by-key envelopes alongside `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This family-port folder sits directly above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] inside `seed-host-port` with zero concrete, adapter, or OS process-boundary dependencies.
//! It owns the sole stage-invocation entrypoint `call_seed_host` into the `seed-host-port` family — dispatching fold-admitted `SeedHostPlanParams` and move-only `Fresh(SeedHostInput)` or `ResumeByKey` envelopes to dynamically dispatched `ISeedHostPort` handles keyed by `SeedHostIdentifier` (`owned`, `rqbit`) in a deterministic `BTreeMap`, constructing `UnselectedIdentifier` refusals infallibly via `SeedHostError::new` while recovering any unconsumed `SeedHostSingleUseTicket` by move, surfacing member `SeedHostError` outcomes unchanged, and recording secret-free `tracing` spans and structured outcome events.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, it owns the parameter and payload builders, function mocks, cohesive `ISeedHostContractHarness` trait, structural Merkle object fixture builder, and stateful async `proptest`-backed producer and consumer contract test runners exercising both `call_seed_host` and direct `ISeedHostPort::invoke` member calls across valid relational input forms, idempotent `Fresh` and `ResumeByKey` replays, declared quota and collection bounds, unaccepted closed form descriptors, and shrinking malformed product encodings.
//!
//! Requirements:
//! - `SW-03@v3`
//!
//! Coupled: `crate::reconcile`
//!
//! Architectural surface and owned types:
//! - Direct two-arm family-call return, `Send` boxed-future, member-map, and signature aliases (`interface.rs`):
//!   - `SeedHostMemberHandle` (`pub type SeedHostMemberHandle = std::sync::Arc<dyn ISeedHostPort>;`) and `SeedHostMemberMap` (`pub type SeedHostMemberMap = std::collections::BTreeMap<SeedHostIdentifier, SeedHostMemberHandle>;`):
//!     Stores constructed `ISeedHostPort` handles from [`crate::port`] keyed in canonical ascending `Ord` order by `SeedHostIdentifier` (`Owned`, `Rqbit`, zero `Mock` variant) from [`crate::declaration`] with zero `HashMap`.
//!   - `SeedHostCallReturn` (`pub type SeedHostCallReturn = Result<SeedHostOutput, SeedHostError>;`):
//!     Returns `SeedHostOutput` from [`crate::declaration`] or `SeedHostError` from [`crate::error`] directly with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper, naming the `Result` arm explicitly in `interface.rs` so `SeedHostCallFuture` carries zero nested inline generic (`clippy::type_complexity`).
//!   - `SeedHostCallFuture<'a>` (`pub type SeedHostCallFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = SeedHostCallReturn> + Send + 'a>>;`) and `CallSeedHostFn` (`pub type CallSeedHostFn = for<'a> fn(&'a SeedHostCallDeps, SeedHostCallParams, SeedHostCallPayload) -> SeedHostCallFuture<'a>;`):
//!     Names the heap-allocated `'a`-lifetime-bound `Send` future and four-slot function-pointer signature implemented by `call_seed_host` (`SW-03`).
//! - Four-slot family-call dependency, parameter, and move-only payload bundles (`interface.rs`, deriving zero `Default` impls):
//!   - `SeedHostCallDeps { pub members: SeedHostMemberMap }` (`Clone`, `Send + Sync + 'static`, manual `std::fmt::Debug` formatting registered `SeedHostIdentifier` keys in ascending `BTreeMap` order because `dyn ISeedHostPort` omits `Debug`):
//!     Holds only the post-fold `ISeedHostPort` handles called by `call_seed_host`, never exposing concrete or adapter types to callers.
//!   - `SeedHostCallParams { pub identifier: SeedHostIdentifier, pub plan_params: SeedHostPlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Pairs the selected `SeedHostIdentifier` with the fold-admitted `SeedHostPlanParams` from [`crate::declaration`], exposing public fields directly without a separate fallible `try_new` constructor because `SeedHostIdentifier` is closed and `SeedHostPlanParams::try_new` already enforces every per-operation role, holding-kind, finality, and crash-repetition invariant.
//!   - `SeedHostCallPayload { pub idempotency_key: StageIdempotencyKey, pub envelope: SeedHostInvocationEnvelope }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!     Pairs per-run `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] with move-only `SeedHostInvocationEnvelope` from [`crate::declaration`] (`Fresh(SeedHostInput)` carrying request products and any move-only `SeedHostSingleUseTicket`, or key-only `ResumeByKey` when inputs and any single-use stage ticket reside in durable idempotency-store custody).
//!     Omits `SeedHostLeaseContext` because `call_seed_host` always constructs `SeedHostPortPayload` with `lease_context: None` so the adapter acquires or resumes its own stage lease in durable idempotency storage.
//! - Sole family-call entrypoint and direct workspace instrumentation (`mod.rs`):
//!   - `pub fn call_seed_host<'a>(deps: &'a SeedHostCallDeps, params: SeedHostCallParams, payload: SeedHostCallPayload) -> SeedHostCallFuture<'a>`:
//!     Resolves `deps.members.get(&params.identifier)` by cloning `SeedHostMemberHandle` before entering the async future (holding zero lock guard or borrowed cell across `.await`), forwards selected calls to `ISeedHostPort::invoke` with `lease_context: None`, and surfaces member `SeedHostError` values unchanged.
//!     Constructs `UnselectedIdentifier` refusals infallibly via `SeedHostError::new` (`SeedHostErrorParams` over `SeedHostInfallibleCause` from [`crate::error`], never `SeedHostError::try_new` on typed production state) while recovering any `SeedHostSingleUseTicket` by move via `SeedHostInvocationEnvelope::into_single_use_ticket`.
//!     Instruments every invocation inside a `"call_seed_host"` `tracing` span carrying secret-free `(run_key, stage_id, member_id)` correlation fields (lowercase-hex `payload.idempotency_key.correlation_id()`, `<scope_kind>:<lowercase_hex_stage_identity_digest>`, `params.identifier.name()`, and `params.plan_params.operation().name()`, with zero `Debug` formatting) and emits one structured outcome event per call carrying monotonic write-only telemetry `duration_micros: u64`, canonical identifier `name()` and optional `SeedHostSlotBoundary` slot spellings, and `SingleUseFormDescriptor` metadata alone (never raw secret or single-use bytes from [`boundary_wrappers::secret_wrapper`] or [`boundary_wrappers::single_use_wrapper`]).
//!     Verifies `"call_seed_host"` spans and outcome events across all four `call_seed_host` branches in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (target `"seed_host_port::call"`, bounded `max_records`, zero local subscriber, `set_global_default`, or `rebuild_interest_cache`).
//!     Rationale: `seed-host-port/call` is a family-call dispatch folder whose `SeedHostCallDeps` holds only `SeedHostMemberMap` with zero `clock-port` collaborator, so `#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant` (`0_u64` on `wasm32`) measures write-only `tracing` outcome-event telemetry duration alone without influencing any branch decision, return value, or error payload.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`interface.rs` for named types and aliases; `mock.rs` for builders, function mocks, structural Merkle fixture helper, and stateful contract runners):
//!   - Closed-set contract identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved outside `ALL`), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its public named admission return alias (`Result<<Identifier>, SeedHostContractError>`), with zero shared variant prefix or suffix:
//!     - `SeedHostContractDomain` (`SeedHostContractDomainAdmissionReturn`; `Domain`, `EntryMode`, `CheckKind`, spellings `"domain"`, `"entry_mode"`, `"check_kind"`, wire codes `1_u8..=3_u8`).
//!     - `SeedHostContractEntryMode` (`SeedHostContractEntryModeAdmissionReturn`; `FamilyCall`, `DirectPort`, spellings `"family_call"`, `"direct_port"`, wire codes `1_u8`, `2_u8`), selecting dispatch through `call_seed_host` versus direct `ISeedHostPort::invoke` calls.
//!     - `SeedHostContractCheckKind` (`SeedHostContractCheckKindAdmissionReturn`; `AcceptedFreshOutputConformance`, `IdempotentReplayAndResume`, `StatefulCustodyLifecycle`, `UnselectedMemberTicketRecovery`, `UnacceptedDescriptorOrScopeRefused`, `DeclaredBoundEdgeEnforcement`, `MalformedEncodingValueRefusal`, spellings `"accepted_fresh_output_conformance"`, `"idempotent_replay_and_resume"`, `"stateful_custody_lifecycle"`, `"unselected_member_ticket_recovery"`, `"unaccepted_descriptor_or_scope_refused"`, `"declared_bound_edge_enforcement"`, `"malformed_encoding_value_refusal"`, wire codes `1_u8..=7_u8`).
//!   - Cohesive `dyn`-compatible contract harness trait `ISeedHostContractHarness` (`pub trait ISeedHostContractHarness: Send + Sync`), `SeedHostContractHarnessHandle` (`pub type SeedHostContractHarnessHandle = std::sync::Arc<dyn ISeedHostContractHarness>;`), and Merkle fixture records (`interface.rs`), implemented whole with fixed 3-arity `(&self, params, payload)` methods (`clippy::too_many_arguments`-proof):
//!     - `fn read_declaration(&self, params: ReadHarnessDeclarationParams, payload: ReadHarnessDeclarationPayload) -> SeedHostDeclaration;` over fieldless `Copy` `ReadHarnessDeclarationParams` and `ReadHarnessDeclarationPayload`.
//!     - `fn spawn_member<'a>(&'a self, params: SpawnHarnessMemberParams, payload: SpawnHarnessMemberPayload) -> SpawnHarnessMemberFuture<'a>;` (`SpawnHarnessMemberReturn = Result<SeedHostMemberHandle, SeedHostContractError>`, `SpawnHarnessMemberFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = SpawnHarnessMemberReturn> + Send + 'a>>`, `SpawnHarnessMemberParams { pub declaration: SeedHostDeclaration }`, fieldless `Copy` `SpawnHarnessMemberPayload`), creating a fresh isolated `ISeedHostPort` instance per stateful lifecycle or bound scenario.
//!     - `fn materialize_merkle_fixture<'a>(&'a self, params: MaterializeMerkleFixtureParams, payload: MaterializeMerkleFixturePayload) -> MaterializeMerkleFixtureFuture<'a>;` (`MaterializeMerkleFixtureReturn = Result<SeedHostMerkleObjectFixture, SeedHostContractError>`, `MaterializeMerkleFixtureFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = MaterializeMerkleFixtureReturn> + Send + 'a>>`):
//!       Takes `MaterializeMerkleFixtureParams { pub object_role: SeedHostObjectRole, pub scheme_id: CommitmentSchemeId, pub merkle_codec_kind: MerkleCodecKind, pub challenged_leaf_index: u64 }` and `MaterializeMerkleFixturePayload { pub object_bytes: Vec<u8>, pub challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES] }`.
//!       Returns `SeedHostMerkleObjectFixture { pub root: MerkleRoot, pub target_root: MerkleRootProduct, pub outboard: MerkleOutboardProduct, pub verified_slices: Vec<MerkleVerifiedSliceProduct>, pub challenge_request: MerkleCustodyChallengeProduct }` (`Clone`, `Debug`, `PartialEq`, `Eq`), backed by `build_structural_seed_host_merkle_fixture` in `mock.rs` for structural substitutes and by real cryptographic `CT-MERKLE-512-4K-V1` / `BLAKE3` Bao tree builders in adapter test targets.
//!   - Persisted regression-replay record, contract error, and stateful async `proptest` producer and consumer contract runners (`interface.rs` and `mock.rs`):
//!     - `SeedHostContractRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`) storing replayable `Clone` case recipes (`check_kind`, `operation`, `object_role`, `commitment_scheme_id`, `merkle_codec_kind`, `swarm_codec_kind`, `emitted_locator_kind`, `holding_kind`, `requested_finality`, `object_bytes`, `single_use_ticket_seed`, `malformed_slot`, and `case_seed`) so move-only `!Clone` `SeedHostInput` and `SeedHostSingleUseTicket` values are freshly reconstructed on every replay pass ahead of seeded `proptest` generation across both `FamilyCall` and `DirectPort`.
//!     - `SeedHostContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero shared variant prefix or suffix) enumerating `UnknownIdentifierName`, `UnknownWireCode`, `EmptyEntryModes`, `ZeroProptestCases`, `Declaration(SeedHostDeclarationError)` from [`crate::declaration`], `Composition(SeedHostCompositionRefusal)` from [`crate::acceptance`], `Boundary(SeedHostBoundaryError)` from [`crate::error`] (the three upstream variants surfaced unchanged via `std::error::Error::source`), `HarnessSetup`, `UnexpectedCallRefusal`, `ExpectedValueRefusalMissing`, `UnexpectedErrorDisposition`, `UnexpectedRefusalDetail`, `SingleUseTicketNotRecovered`, and `OutputConformanceMismatch`.
//!     - Four-slot runner bundles (`SeedHostContractRunnerDeps { pub harness: SeedHostContractHarnessHandle }` with `Clone` and manual `Debug`, `SeedHostContractRunnerParams { pub entry_modes: std::collections::BTreeSet<SeedHostContractEntryMode>, pub proptest_cases: u32, pub deterministic_seed: [u8; 32] }`, `SeedHostProducerContractPayload { pub regression_cases: Vec<SeedHostContractRegressionCase> }`, and `SeedHostConsumerContractPayload { pub regression_cases: Vec<SeedHostContractRegressionCase> }`, deriving zero `Default` impls) and runners:
//!       - `run_seed_host_producer_contract<'a>(deps: &'a SeedHostContractRunnerDeps, params: SeedHostContractRunnerParams, payload: SeedHostProducerContractPayload) -> SeedHostProducerContractFuture<'a>` (`RunSeedHostProducerContractFn`, `SeedHostProducerContractReturn = Result<SeedHostProducerContractSuccessReturn, SeedHostContractError>`):
//!         Pre-generates `Send`-safe seeded `proptest` samples across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`] (alongside public `PresenceConfirmationNonce` tickets built via [`boundary_wrappers::single_use_wrapper`]) before `.await` boundaries (so `!Send` `proptest` `ValueTree` handles never cross `.await`).
//!         Executes stateful custody lifecycles (`PinCustody` -> `FinalizeCustody` / `CompensateCustody` / `UpdateHoldingPolicy` / `ChallengeCustody` / `InspectArchive` / `EvictVoluntary`) plus idempotent `Fresh` and `ResumeByKey` replays across `FamilyCall` (`call_seed_host`) and `DirectPort` (`ISeedHostPort::invoke`), verifying every emitted `SeedHostOutput` wrapper through its owning `protocol-products` receipt decoder against `accept_seed_host`'s computed `SeedHostOutputForm`.
//!       - `run_seed_host_consumer_contract<'a>(deps: &'a SeedHostContractRunnerDeps, params: SeedHostContractRunnerParams, payload: SeedHostConsumerContractPayload) -> SeedHostConsumerContractFuture<'a>` (`RunSeedHostConsumerContractFn`, `SeedHostConsumerContractReturn = Result<SeedHostConsumerContractSuccessReturn, SeedHostContractError>`):
//!         Verifies across `FamilyCall` (including `UnselectedIdentifier` refusal) and `DirectPort` that every accepted relational input combination succeeds, every unaccepted closed form-descriptor variant and out-of-scope authority parameter is refused, and acceptance holds at declared quota, locator (`MAX_OBJECT_SWARM_LOCATORS`), verified-slice (`MAX_PIN_VERIFIED_SLICES`), and challenge-leaf bounds while refusal holds just outside each bound.
//!         Verifies that shrinking malformed product encodings (`arb_malformed_*` across `protocol-products`, covering both port-decoded wrappers reaching `call_seed_host` / `ISeedHostPort::invoke` and pre-invocation request-decoded wrappers converting infallibly via `SeedHostError::from_move_recovery`) fail with `SeedHostDisposition::ValueRefusal` while returning every unconsumed `SeedHostSingleUseTicket` intact by move.
//!   - Builders and function mocks (`mock.rs`, `<Type>Overrides` implementing `Default` and `build_<type>` builders):
//!     - Family-call and harness builders: `SeedHostCallDeps` (`build_seed_host_call_deps` taking handed `SeedHostMemberMap` ahead of fieldless `SeedHostCallDepsOverrides`, exporting zero stateless `ISeedHostPort` stub from `call` because `seed-host-port/port_substitute` owns the stateful `ISeedHostPort` substitute), `SeedHostCallParams`, `SeedHostCallPayload`, `ReadHarnessDeclarationParams`, `ReadHarnessDeclarationPayload`, `SpawnHarnessMemberParams`, `SpawnHarnessMemberPayload`, `MaterializeMerkleFixtureParams`, `MaterializeMerkleFixturePayload`, and `SeedHostMerkleObjectFixture`.
//!     - Contract-runner builders and function mocks: `SeedHostContractRegressionCase`, `SeedHostContractRunnerDeps` (`build_seed_host_contract_runner_deps` taking handed `SeedHostContractHarnessHandle` ahead of `SeedHostContractRunnerDepsOverrides`), `SeedHostContractRunnerParams`, `SeedHostProducerContractPayload`, `SeedHostConsumerContractPayload`, `SeedHostProducerContractSuccessReturn`, and `SeedHostConsumerContractSuccessReturn`, plus `mock_call_seed_host`, `mock_run_seed_host_producer_contract`, and `mock_run_seed_host_consumer_contract`.
//!
//! Branches (`call_seed_host`):
//! - `BRANCH-CALL-UNSELECTED-MEMBER-REFUSED@v2`: Condition: `deps.members.get(&params.identifier)` returns `None` (`params.identifier` is absent from `deps.members`) for either `SeedHostInvocationEnvelope::Fresh(input)` (carrying `Some(ticket)` or `None` `SeedHostSingleUseTicket`) or `SeedHostInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses dispatch prior to any port call, extracts any unconsumed `SeedHostSingleUseTicket` by move via `payload.envelope.into_single_use_ticket()`, constructs `SeedHostError` infallibly via `SeedHostError::new` (`SeedHostErrorParams` over `SeedHostInfallibleCause` from [`crate::error`], never `SeedHostError::try_new` on typed production state) under `SeedHostDisposition::ValueRefusal`, `operation: Some(params.plan_params.operation())`, and `SeedHostRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and emits a secret-free structured `tracing` refusal event inside the `(run_key, stage_id, member_id)` family-call span carrying `duration_micros`, canonical `name()` spellings, and any `SingleUseFormDescriptor` metadata alone.
//!   Dependency: `BTreeMap::get`, `SeedHostInvocationEnvelope::into_single_use_ticket`, `SeedHostPlanParams::operation`, `SeedHostIdentifier::name`, `SeedHostOperationKind::name` from [`crate::declaration`], `SeedHostError::new` and `SeedHostDisposition::name` from [`crate::error`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], and `tracing` span/event instrumentation.
//!   Outcome: returns `SeedHostCallFuture` resolving directly to `Err(SeedHostError)` with `disposition() == SeedHostDisposition::ValueRefusal`, `operation() == Some(params.plan_params.operation())`, `refusal_detail() == Some(&SeedHostRefusalDetail::UnselectedIdentifier { identifier: params.identifier })`, and `into_unconsumed_single_use_ticket()` yielding the handed `Option<SeedHostSingleUseTicket>` by move.
//! - `BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.envelope` is `SeedHostInvocationEnvelope::Fresh(input)`, and `member.invoke` resolves to `Ok(output)`.
//!   Decision: clones the `SeedHostMemberHandle` without holding any lock guard or borrowed cell across `.await`, wraps `params.plan_params` into `SeedHostPortParams { plan_params: params.plan_params }` and moves `payload.idempotency_key` and `Fresh(input)` into `SeedHostPortPayload { idempotency_key: payload.idempotency_key, lease_context: None, envelope: SeedHostInvocationEnvelope::Fresh(input) }` (`lease_context: None` designating standard stage lease acquisition rather than external reconciliation), awaits `ISeedHostPort::invoke` inside a `tracing` span carrying `(run_key, stage_id, member_id)` and `params.plan_params.operation().name()`, and emits a structured completion event carrying `duration_micros` inside that span.
//!   Dependency: `BTreeMap::get`, `ISeedHostPort::invoke`, `SeedHostPortParams`, `SeedHostPortPayload` from [`crate::port`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], `SeedHostIdentifier::name`, `SeedHostOperationKind::name` from [`crate::declaration`], and `tracing::Instrument`.
//!   Outcome: returns `SeedHostCallFuture` resolving directly to `Ok(output)` (`SeedHostOutput`).
//! - `BRANCH-CALL-RESUME-BY-KEY-DISPATCH-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.envelope` is `SeedHostInvocationEnvelope::ResumeByKey` for a stage key whose inputs and any single-use stage ticket reside in durable idempotency-store custody, and `member.invoke` resolves to `Ok(output)`.
//!   Decision: clones the `SeedHostMemberHandle` without holding any lock guard across `.await`, forwards `SeedHostPortParams { plan_params: params.plan_params }` and `SeedHostPortPayload { idempotency_key: payload.idempotency_key, lease_context: None, envelope: SeedHostInvocationEnvelope::ResumeByKey }` to `ISeedHostPort::invoke` inside the `(run_key, stage_id, member_id)` `tracing` span without re-supplying moved inputs, and emits a structured completion event carrying `duration_micros` on settlement.
//!   Dependency: `BTreeMap::get`, `ISeedHostPort::invoke`, `SeedHostPortParams`, `SeedHostPortPayload` from [`crate::port`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and `tracing::Instrument`.
//!   Outcome: returns `SeedHostCallFuture` resolving directly to `Ok(output)` (`SeedHostOutput`).
//! - `BRANCH-CALL-MEMBER-ERROR-SURFACED-UNCHANGED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)` for either `Fresh(input)` or `ResumeByKey`, and `member.invoke` resolves to `Err(error)` across any `SeedHostDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) and either `SeedHostErrorCause` (`MemberSource` or `RefusalDetail`).
//!   Decision: surfaces `error: SeedHostError` verbatim without wrapping, rewriting, or dropping opaque `MemberSource` reference recovery (`downcast_member_source::<E>()`) or pre-effect `SeedHostSingleUseTicket` move recovery (`into_unconsumed_single_use_ticket()`), and emits a secret-free structured `tracing` failure event inside the `(run_key, stage_id, member_id)` family-call span recording `duration_micros`, canonical `disposition().name()`, cause, refusal-detail, and optional `SeedHostSlotBoundary` slot identifiers, and any `unconsumed_single_use_ticket_form()` descriptor metadata alone.
//!   Dependency: `BTreeMap::get`, `ISeedHostPort::invoke` from [`crate::port`], `SeedHostError` inspection accessors, `SeedHostDisposition::name`, and `SeedHostSlotBoundary` from [`crate::error`], `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], and `tracing::Instrument`.
//!   Outcome: returns `SeedHostCallFuture` resolving directly to `Err(error)` unchanged.
//!
//! Branches (`SeedHostCallDeps` `Debug`, `SeedHostCallParams` canonical `Ord`, and `SeedHostCallPayload` `Debug` and test-configuration `PartialEq`/`Eq`):
//! - `BRANCH-CALL-BUNDLE-DIAGNOSTICS-ORDER-AND-TEST-EQUALITY`: Condition: `SeedHostCallDeps` is formatted via `std::fmt::Debug`, `SeedHostCallParams` values are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`, or `SeedHostCallPayload` values are formatted via `std::fmt::Debug` or compared via `PartialEq`/`Eq` under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: formats `SeedHostCallDeps` with its registered `SeedHostIdentifier` keys in ascending `BTreeMap` order without requiring `Debug` on `dyn ISeedHostPort`, orders `SeedHostCallParams` deterministically by `identifier` then `plan_params`, and delegates `SeedHostCallPayload` secret-free `Debug` and test-configuration `PartialEq`/`Eq` to `StageIdempotencyKey` and `SeedHostInvocationEnvelope` (rendering `SingleUseFormDescriptor` metadata alone in `Debug` and evaluating constant-time ticket equality under `#[cfg(any(test, feature = "test-support"))]`).
//!   Dependency: `BTreeMap::keys`, `Ord::cmp` over `SeedHostIdentifier` and `SeedHostPlanParams`, `SeedHostInvocationEnvelope` `Debug` and test-configuration `PartialEq` from [`crate::declaration`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `std::fmt::Result`, `std::cmp::Ordering`, or `bool`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` contract identifiers, `SeedHostContractError`, `build_structural_seed_host_merkle_fixture`, `run_seed_host_producer_contract`, and `run_seed_host_consumer_contract`):
//! - `BRANCH-CONTRACT-IDENTIFIER-METADATA-ADMISSION-AND-ORDER@v2`: Condition: `SeedHostContractDomain`, `SeedHostContractEntryMode`, or `SeedHostContractCheckKind` is queried via `name`, `Display`, `wire_code`, `try_from_name` (`TryFrom<&str>`), `try_from_wire_code` (`TryFrom<u8>`), or `Ord` across `ALL`, `SeedHostContractError` is formatted via `Display` or queried via `std::error::Error::source`, or `build_structural_seed_host_merkle_fixture` materializes structural Merkle wrappers.
//!   Decision: maps every closed variant to its distinct canonical snake-case `&'static str` spelling and nonzero `u8` wire code (`0_u8` reserved outside `ALL`) in strictly ascending `ALL` and `Ord` order, fails closed on unknown names or wire codes under `SeedHostContractDomain`, formats secret-free diagnostics while returning `Some(inner)` on `Declaration`, `Composition`, and `Boundary` and `None` on runner-originated variants, and constructs receipt-decodable `MerkleRootProduct`, `MerkleOutboardProduct`, `MerkleVerifiedSliceProduct` (populating `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` on `MerkleVerifiedSliceView`), and `Request` `MerkleCustodyChallengeProduct` wrappers for structural harnesses.
//!   Dependency: `<Identifier>::name`, `<Identifier>::wire_code`, `SeedHostDeclarationError` from [`crate::declaration`], `SeedHostCompositionRefusal` from [`crate::acceptance`], `SeedHostBoundaryError` from [`crate::error`], and `MerkleRootProduct::try_new`, `MerkleOutboardProduct::try_new`, `MerkleVerifiedSliceProduct::try_new`, `MerkleCustodyChallengeProduct::try_new` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `&'static str`, `u8`, `Ok(variant)` or `Err(SeedHostContractError)`, `std::cmp::Ordering`, `std::fmt::Result`, `Option<&(dyn std::error::Error + 'static)>`, or `MaterializeMerkleFixtureReturn`.
//! - `BRANCH-PRODUCER-CONTRACT-PARAM-REFUSAL-OR-HARNESS-FAILURE`: Condition: `run_seed_host_producer_contract` receives empty `params.entry_modes`, `params.proptest_cases == 0`, an upstream declaration, composition, or harness error, or an unexpected member refusal or output-conformance mismatch on an accepted invocation.
//!   Decision: refuses invalid runner configuration (`EmptyEntryModes`, `ZeroProptestCases`) before spawning member handles and reports any harness setup failure, unexpected member error, or receipt-decoder output mismatch as a typed `SeedHostContractError` naming the active `SeedHostContractEntryMode`, `SeedHostContractCheckKind`, and `SeedHostOperationKind`.
//!   Dependency: `ISeedHostContractHarness::read_declaration`, `ISeedHostContractHarness::spawn_member`, `ISeedHostContractHarness::materialize_merkle_fixture`, `accept_seed_host` from [`crate::acceptance`], `call_seed_host`, and `ISeedHostPort::invoke` from [`crate::port`].
//!   Outcome: returns `SeedHostProducerContractFuture` resolving to `Err(SeedHostContractError)`.
//! - `BRANCH-PRODUCER-CONTRACT-STATEFUL-CONFORMANCE-VERIFIED@v2`: Condition: `params.entry_modes` is non-empty, `params.proptest_cases >= 1`, and the member under test conforms across replayed `payload.regression_cases`, seeded `proptest` form-builder instances (including `MerkleVerifiedSliceView` boundary-leaf witness prefix and suffix bytes), and stateful custody lifecycle chains (`PinCustody` -> `FinalizeCustody` / `CompensateCustody` / `UpdateHoldingPolicy` / `ChallengeCustody` / `InspectArchive` / `EvictVoluntary` across both `Fresh` and idempotent `ResumeByKey` envelopes) under every selected `SeedHostContractEntryMode` (`FamilyCall` via `call_seed_host` and `DirectPort` via `ISeedHostPort::invoke`).
//!   Decision: pre-generates `Send`-safe deterministic seeded cases from `protocol-products` and `boundary-wrappers` form builders before `.await` points, computes each stage's `SeedHostOutputForm` via `accept_seed_host`, executes each fresh, replay, and lifecycle step against isolated spawned member instances, and decodes every emitted product wrapper through its owning receipt decoder (verifying relational `(Request, AuditPacket)` custody-challenge conformance, `provisional_on_return` holding-state parity, `inherited_slots` provenance, archive visibility filtering, and capacity byte-sum invariants).
//!   Dependency: `accept_seed_host` from [`crate::acceptance`], `call_seed_host`, `ISeedHostPort::invoke` from [`crate::port`], `ISeedHostContractHarness`, `proptest` form builders plus receipt decoders across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`], and `SingleUseWrapper` builders plus `inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `SeedHostProducerContractFuture` resolving to `Ok(SeedHostProducerContractSuccessReturn)`.
//! - `BRANCH-CONSUMER-CONTRACT-PARAM-REFUSAL-OR-VIOLATION`: Condition: `run_seed_host_consumer_contract` receives empty `params.entry_modes` or `params.proptest_cases == 0`, or the member under test rejects an accepted input, admits an unaccepted form descriptor or out-of-scope authority parameter, violates a declared quota, locator-count, slice-count, or challenge-leaf bound edge, fails to return `SeedHostDisposition::ValueRefusal` on a malformed product encoding, or drops an unconsumed `SeedHostSingleUseTicket`.
//!   Decision: refuses invalid runner parameters before execution and classifies any consumer-contract breach into `UnexpectedCallRefusal`, `ExpectedValueRefusalMissing`, `UnexpectedErrorDisposition`, `UnexpectedRefusalDetail`, `SingleUseTicketNotRecovered`, or `OutputConformanceMismatch`.
//!   Dependency: `accept_seed_host` from [`crate::acceptance`], `call_seed_host`, `ISeedHostPort::invoke` from [`crate::port`], and `SeedHostError` inspection plus `into_unconsumed_single_use_ticket` from [`crate::error`].
//!   Outcome: returns `SeedHostConsumerContractFuture` resolving to `Err(SeedHostContractError)`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTANCE-BOUNDS-AND-MALFORMED-REFUSALS-VERIFIED@v2`: Condition: `params.entry_modes` is non-empty, `params.proptest_cases >= 1`, and across `FamilyCall` (`call_seed_host`, including `UnselectedIdentifier` refusal) and `DirectPort` (`ISeedHostPort::invoke`) the member accepts all valid relational input combinations and exact declared bounds (over slices carrying `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`), refuses every unaccepted closed form-descriptor variant and out-of-scope authority parameter, refuses inputs just outside declared quota, `MAX_OBJECT_SWARM_LOCATORS`, `MAX_PIN_VERIFIED_SLICES`, and `total_leaf_count` bounds, and refuses replayed regression cases plus shrinking malformed encodings (`arb_malformed_*` across `protocol-products`, including malformed slice boundary-leaf witnesses) with `SeedHostDisposition::ValueRefusal` while returning every unconsumed `SeedHostSingleUseTicket` intact by move.
//!   Decision: replays `payload.regression_cases` ahead of seeded `proptest` valid, boundary-edge, unaccepted-descriptor, and malformed-encoding suites (covering both port-decoded malformed wrappers reaching `call_seed_host` / `ISeedHostPort::invoke` and pre-invocation request-decoded malformed wrappers converting infallibly via `SeedHostError::from_move_recovery`), verifying `ValueRefusal` dispositions and constant-time equality on recovered `SeedHostSingleUseTicket` values.
//!   Dependency: `accept_seed_host` from [`crate::acceptance`], `call_seed_host`, `ISeedHostPort::invoke` from [`crate::port`], `SeedHostError::from_move_recovery` and `SeedHostError::into_unconsumed_single_use_ticket` from [`crate::error`], `ISeedHostContractHarness`, `arb_*` / `arb_malformed_*` generators across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`], and `SingleUseWrapper` builders from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `SeedHostConsumerContractFuture` resolving to `Ok(SeedHostConsumerContractSuccessReturn)`.

use std::fmt::{Debug, Formatter, Write};

use tracing::Instrument;

use crate::declaration::{SeedHostIdentifier, SeedHostOperationKind, SeedHostSingleUseTicket};
use crate::error::{
    SeedHostDisposition, SeedHostError, SeedHostErrorCauseKind, SeedHostErrorParams,
    SeedHostInfallibleCause, SeedHostRefusalDetail, SeedHostSlotBoundary,
};
use crate::port::{SeedHostPortParams, SeedHostPortPayload};

#[cfg(any(test, feature = "test-support"))]
mod contract_identifiers_and_error;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds_and_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_descriptors;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_merkle_and_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_output_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_lifecycle;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_sample_reconstruction;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract_harness_ops;
#[cfg(test)]
mod test_contract_harness_queries;
#[cfg(test)]
mod test_contract_harness_support;
#[cfg(test)]
mod test_contract_identifiers_and_fixture;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_errors_and_bundles;
#[cfg(test)]
mod test_tracing;

pub use self::interface::{
    CallSeedHostFn, SeedHostCallDeps, SeedHostCallFuture, SeedHostCallParams, SeedHostCallPayload,
    SeedHostCallReturn, SeedHostMemberHandle, SeedHostMemberMap,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    ISeedHostContractHarness, MaterializeMerkleFixtureFuture, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, MaterializeMerkleFixtureReturn, ReadHarnessDeclarationParams,
    ReadHarnessDeclarationPayload, RunSeedHostConsumerContractFn, RunSeedHostProducerContractFn,
    SeedHostConsumerContractFuture, SeedHostConsumerContractPayload,
    SeedHostConsumerContractReturn, SeedHostConsumerContractSuccessReturn,
    SeedHostContractCheckKind, SeedHostContractCheckKindAdmissionReturn, SeedHostContractDomain,
    SeedHostContractDomainAdmissionReturn, SeedHostContractEntryMode,
    SeedHostContractEntryModeAdmissionReturn, SeedHostContractError, SeedHostContractHarnessHandle,
    SeedHostContractRegressionCase, SeedHostContractRunnerDeps, SeedHostContractRunnerParams,
    SeedHostMerkleObjectFixture, SeedHostProducerContractFuture, SeedHostProducerContractPayload,
    SeedHostProducerContractReturn, SeedHostProducerContractSuccessReturn,
    SpawnHarnessMemberFuture, SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
    SpawnHarnessMemberReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    MaterializeMerkleFixtureParamsOverrides, MaterializeMerkleFixturePayloadOverrides,
    ReadHarnessDeclarationParamsOverrides, ReadHarnessDeclarationPayloadOverrides,
    SeedHostCallDepsOverrides, SeedHostCallParamsOverrides, SeedHostCallPayloadOverrides,
    SeedHostConsumerContractPayloadOverrides, SeedHostConsumerContractSuccessReturnOverrides,
    SeedHostContractRegressionCaseOverrides, SeedHostContractRunnerDepsOverrides,
    SeedHostContractRunnerParamsOverrides, SeedHostMerkleObjectFixtureOverrides,
    SeedHostProducerContractPayloadOverrides, SeedHostProducerContractSuccessReturnOverrides,
    SpawnHarnessMemberParamsOverrides, SpawnHarnessMemberPayloadOverrides,
    build_materialize_merkle_fixture_params, build_materialize_merkle_fixture_payload,
    build_read_harness_declaration_params, build_read_harness_declaration_payload,
    build_seed_host_call_deps, build_seed_host_call_params, build_seed_host_call_payload,
    build_seed_host_consumer_contract_payload, build_seed_host_consumer_contract_success_return,
    build_seed_host_contract_regression_case, build_seed_host_contract_runner_deps,
    build_seed_host_contract_runner_params, build_seed_host_merkle_object_fixture,
    build_seed_host_producer_contract_payload, build_seed_host_producer_contract_success_return,
    build_spawn_harness_member_params, build_spawn_harness_member_payload, mock_call_seed_host,
    mock_run_seed_host_consumer_contract, mock_run_seed_host_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_runner::run_seed_host_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_merkle_and_conformance::build_structural_seed_host_merkle_fixture;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer_runner::run_seed_host_producer_contract;

impl Debug for SeedHostCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let registered_members: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(SeedHostIdentifier::name)
            .collect();
        f.debug_struct("SeedHostCallDeps")
            .field("members", &registered_members)
            .finish()
    }
}

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

struct TelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl TelemetryTimer {
    fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

const fn refusal_detail_identifier(detail: &SeedHostRefusalDetail) -> &'static str {
    match detail {
        SeedHostRefusalDetail::ReceiptFormRefusal { .. } => "receipt_form_refusal",
        SeedHostRefusalDetail::BoundaryValidation { .. } => "boundary_validation",
        SeedHostRefusalDetail::AuthorityScopeDenied { .. } => "authority_scope_denied",
        SeedHostRefusalDetail::UnselectedIdentifier { .. } => "unselected_identifier",
        SeedHostRefusalDetail::ReplayedFailure { .. } => "replayed_failure",
        SeedHostRefusalDetail::LiveLeaseConflict { .. } => "live_lease_conflict",
        SeedHostRefusalDetail::SupersededLeaseToken { .. } => "superseded_lease_token",
        SeedHostRefusalDetail::ResumeCustodyNotFound { .. } => "resume_custody_not_found",
        SeedHostRefusalDetail::KeyPayloadMismatch { .. } => "key_payload_mismatch",
        SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {
            "already_claimed_single_use_output"
        }
        SeedHostRefusalDetail::CapacityQuotaExceeded { .. } => "capacity_quota_exceeded",
        SeedHostRefusalDetail::HoldingStateConflict(_) => "holding_state_conflict",
        SeedHostRefusalDetail::CustodyChallengeFailed(_) => "custody_challenge_failed",
    }
}

const fn refusal_detail_slot(detail: &SeedHostRefusalDetail) -> Option<SeedHostSlotBoundary> {
    match detail {
        SeedHostRefusalDetail::ReceiptFormRefusal { slot } => Some(*slot),
        SeedHostRefusalDetail::BoundaryValidation { slot, .. } => *slot,
        SeedHostRefusalDetail::AuthorityScopeDenied { .. }
        | SeedHostRefusalDetail::UnselectedIdentifier { .. }
        | SeedHostRefusalDetail::ReplayedFailure { .. }
        | SeedHostRefusalDetail::LiveLeaseConflict { .. }
        | SeedHostRefusalDetail::SupersededLeaseToken { .. }
        | SeedHostRefusalDetail::ResumeCustodyNotFound { .. }
        | SeedHostRefusalDetail::KeyPayloadMismatch { .. }
        | SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
        | SeedHostRefusalDetail::CapacityQuotaExceeded { .. }
        | SeedHostRefusalDetail::HoldingStateConflict(_)
        | SeedHostRefusalDetail::CustodyChallengeFailed(_) => None,
    }
}

/// Dispatches fold-admitted [`SeedHostPlanParams`](crate::declaration::SeedHostPlanParams) and move-only [`Fresh`](crate::declaration::SeedHostInvocationEnvelope::Fresh) or [`ResumeByKey`](crate::declaration::SeedHostInvocationEnvelope::ResumeByKey) envelopes to the selected [`ISeedHostPort`](crate::port::ISeedHostPort) member (`SW-03`).
#[must_use]
pub fn call_seed_host<'a>(
    deps: &'a SeedHostCallDeps,
    params: SeedHostCallParams,
    payload: SeedHostCallPayload,
) -> SeedHostCallFuture<'a> {
    let selected_member = deps.members.get(&params.identifier).cloned();
    let operation = params.plan_params.operation();
    let operation_name = operation.name();
    let member_name = params.identifier.name();
    let envelope_mode = if payload.envelope.is_resume_by_key() {
        "resume_by_key"
    } else {
        "fresh"
    };
    let run_key = encode_lowercase_hex(payload.idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
    let stage_scope = payload.idempotency_key.scope_kind().name();
    let stage_id = format!("{stage_scope}:{stage_digest_hex}");
    let span = tracing::info_span!(
        "call_seed_host",
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        stage_scope = stage_scope,
        issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        operation = operation_name,
        member_id = member_name,
        envelope_mode = envelope_mode,
    );

    match selected_member {
        None => {
            let timer = TelemetryTimer::start();
            let unconsumed_single_use_ticket = payload.envelope.into_single_use_ticket();
            let ticket_form_label = unconsumed_single_use_ticket
                .as_ref()
                .map(SeedHostSingleUseTicket::single_use_form_descriptor)
                .map(|form| form.to_string());
            let error = SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::UnselectedIdentifier {
                    identifier: params.identifier,
                    attribute_member_id: false,
                    unconsumed_single_use_ticket,
                },
            });
            Box::pin(
                async move {
                    let duration_micros = timer.elapsed_micros();
                    tracing::warn!(
                        outcome = "refused",
                        duration_micros = duration_micros,
                        disposition = SeedHostDisposition::ValueRefusal.name(),
                        cause_kind = SeedHostErrorCauseKind::RefusalDetail.name(),
                        refusal_detail = "unselected_identifier",
                        operation = operation_name,
                        member_id = member_name,
                        envelope_mode = envelope_mode,
                        unconsumed_single_use_ticket_form = ticket_form_label.as_deref(),
                        "seed-host family call refused unselected member identifier"
                    );
                    Err(error)
                }
                .instrument(span),
            )
        }
        Some(member) => {
            let port_params = SeedHostPortParams {
                plan_params: params.plan_params,
            };
            let port_payload = SeedHostPortPayload {
                idempotency_key: payload.idempotency_key,
                lease_context: None,
                envelope: payload.envelope,
            };
            Box::pin(
                async move {
                    let timer = TelemetryTimer::start();
                    let invoke_outcome = member.invoke(port_params, port_payload).await;
                    let duration_micros = timer.elapsed_micros();
                    match invoke_outcome {
                        Ok(output) => {
                            tracing::info!(
                                outcome = "succeeded",
                                duration_micros = duration_micros,
                                operation = output.operation_kind().name(),
                                member_id = member_name,
                                envelope_mode = envelope_mode,
                                total_held_bytes = output.capacity_snapshot().total_held_bytes(),
                                "seed-host family call completed"
                            );
                            Ok(output)
                        }
                        Err(error) => {
                            let refusal_label =
                                error.refusal_detail().map(refusal_detail_identifier);
                            let refusal_slot = error.refusal_detail().and_then(refusal_detail_slot);
                            let refusal_slot_direction =
                                refusal_slot.map(|slot| slot.direction().name());
                            let refusal_slot_label =
                                refusal_slot.map(SeedHostSlotBoundary::slot_name);
                            let ticket_form_label = error
                                .unconsumed_single_use_ticket_form()
                                .map(|form| form.to_string());
                            let attributed_member = error.member_id().map(SeedHostIdentifier::name);
                            let attributed_operation =
                                error.operation().map(SeedHostOperationKind::name);
                            tracing::warn!(
                                outcome = "failed",
                                duration_micros = duration_micros,
                                disposition = error.disposition().name(),
                                cause_kind = error.cause_kind().name(),
                                refusal_detail = refusal_label,
                                refusal_slot_direction = refusal_slot_direction,
                                refusal_slot = refusal_slot_label,
                                selected_member_id = member_name,
                                attributed_member_id = attributed_member,
                                operation = attributed_operation,
                                envelope_mode = envelope_mode,
                                unconsumed_single_use_ticket_form = ticket_form_label.as_deref(),
                                "seed-host family call failed"
                            );
                            Err(error)
                        }
                    }
                }
                .instrument(span),
            )
        }
    }
}
