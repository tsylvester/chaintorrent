//! Single `cas-port` family call entrypoint (`call_cas`) supporting `Fresh` and `ResumeByKey` envelopes alongside `#[cfg(any(test, feature = "test-support"))]` reusable producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This family-call folder is the sole runtime entrypoint into `cas-port` for stage concretes, composition roots, and contract tests, sitting above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] with zero concrete, adapter, or OS process-boundary dependencies so callers never hold or receive a concrete or adapter implementation directly.
//! Before delegating to the selected `ICasPort` member, `call_cas` validates member registration, execution-scope and read-only resume rules, pre-decode receipt invariants, and `accept_cas_forms` admission (`PR-04`, `PR-05`, `PR-06`) — enforcing Option C1 unkeyed `64`-byte (`512`-bit) `CT-MERKLE-512-4K-V1` `PlaintextPublic` commitment alignment, zero symlinks, and zero secret material in the plaintext CAS (`PR-04`), independent plaintext quota, live-project pinning, and non-re-authorizable eviction warning policy (`PR-05`), and zero-remote, zero-chain, zero-entitlement, and zero-authorization local hit serving (`PR-06`) while returning any unconsumed `SingleUseWrapper` by move on pre-effect refusal.
//!
//! Requirements:
//! - `PR-04@v2`
//! - `PR-05@v2`
//! - `PR-06@v2`
//!
//! Coupled: `crate::reconcile`, `crate::port_substitute`
//!
//! Architectural surface and owned types:
//! - Production family-call collaborators, parameters, and entrypoint (`interface.rs` and `mod.rs`):
//!   - `CasRegisteredMember` (`!Clone`, `!Copy`, `Send + Sync`, holding zero `Arc` or `Rc` handles; `{ pub declaration: CasMemberDeclaration, pub port: Box<dyn ICasPort> }` over [`crate::declaration`] and [`crate::port`]), implementing custom secret-free `std::fmt::Debug` formatting `identifier: self.declaration.identifier()` and `declaration: &self.declaration` without requiring `Debug` on `dyn ICasPort`:
//!     Pairing `CasMemberDeclaration` with `Box<dyn ICasPort>` on each registered entry lets `call_cas` evaluate `CasCallPayload::validate_execution_context` and `accept_cas_forms` from [`crate::acceptance`] ahead of `ICasPort::invoke` while keeping `ICasPort` a single-method `dyn`-compatible port trait.
//!   - `CasCallDeps` (`!Clone`, `!Copy`, `Send + Sync`, `Debug`, holding zero `Arc` or `Rc` handles and omitting production `Default`; `{ pub members: BTreeMap<CasIdentifier, CasRegisteredMember> }` keyed by ordered `CasIdentifier` from [`crate::declaration`]):
//!     Admitting an empty `BTreeMap` lets composition roots for non-CAS plans construct `CasCallDeps` with zero unused handles and lets `call_cas` refuse unconfigured `CasIdentifier` selections as `CasRefusalDetail::UnselectedIdentifier` without introducing mock variants on `CasIdentifier`.
//!   - `CasCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: CasIdentifier, pub plan_params: CasStagePlanParams }` over [`crate::declaration`]).
//!   - `CasCallFn` (`for<'a> fn(&'a CasCallDeps, CasCallParams, CasCallPayload) -> CasCallFuture<'a>`) and `pub fn call_cas<'a>(deps: &'a CasCallDeps, params: CasCallParams, payload: CasCallPayload) -> CasCallFuture<'a>` over `CasCallPayload` and `CasCallFuture` (`Pin<Box<dyn Future<Output = CasCallReturn> + Send + 'a>>`) from [`crate::port`], resolving directly to `CasCallReturn` (`Result<CasOutput, CasError>` over [`crate::port`] and [`crate::error`]) with zero per-function return wrapper.
//!   - Pre-effect check ordering and `ResumeByKey` acceptance rationale:
//!     - On `CasInvocationEnvelope::Fresh(input)`, `call_cas` resolves `deps.members.get(&params.identifier)`, validates `payload.validate_execution_context` against `registered_member.declaration.operation_declaration(params.plan_params.operation)`, and gates `input` through `input.verify_pre_decode_receipt` followed by `accept_cas_forms` over the projected `CasInputSlotForms` and `Some(execution_key.scope_kind())` before moving `payload` into `registered_member.port.invoke`.
//!     - On mutating `CasInvocationEnvelope::ResumeByKey` calls (where single-use and product inputs already reside in durable store custody), `call_cas` synthesizes member-supported baseline `CasInputSlotForms` from `registered_member.declaration` for `params.plan_params.operation` and runs `accept_cas_forms` so non-compliant policies, ceilings, finality modes, saga-handler wiring, crash-repetition flags, execution scopes, and unaccepted `PinProject` or `UnpinProject` pin forms fail closed before touching the adapter without demanding fresh input wrappers.
//!   - Receipt acceptance refusal mapping rationale:
//!     - Policy, quota-mode, eviction-form, zero-ceiling, finality, saga-wiring, and crash-repetition `CasCompositionRefusal` variants map via exhaustive `31`-arm matching (zero wildcard arms) onto `CasTicketEligibleRefusalDetail::PolicyViolation`, ceiling overflows onto `TarballByteLengthExceedsLimit`, quota-below-ceiling onto `QuotaExceeded`, and execution-scope refusals onto `InvalidIdempotencyScope`.
//!     - Secret-backed single-use wrappers map onto `SecretMaterialForbiddenInPlaintextCas` (carrying `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]), non-`PlaintextPublic` roots onto `NonPlaintextPublicRootRejected` (over [`protocol_products::merkle_commitment`]), unaccepted deployment forms onto `DeploymentProvenanceRefusal` (over [`protocol_products::deployment_identity`]), and slot-presence, single-use bounds or member-admission, root-codec, commit-slot alignment, provenance-kind, and pin-form refusals onto `ReceiptFormRefusal { expected_slot }`, returning `CasError::from_pre_effect_refusal` (`CasPreEffectDisposition::ValueRefusal`) with any unconsumed `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] recovered by move.
//!   - Direct poll-scoped instrumentation rationale: `call_cas` instruments every invocation under `tracing::info_span!("cas_port.call", run_key = %correlation_id_hex, stage_id = %stage_identity_digest_hex, member_id = params.identifier.name(), scope = payload.idempotency_key.scope_kind().name(), issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(), operation = params.plan_params.operation.name(), envelope = payload.envelope.kind().name())`:
//!     Uses a `Send` poll-entering future wrapper (never holding a `!Send` `tracing::span::Entered` guard across `.await`, formatting lowercase hex `correlation_id` and `stage_identity_digest` from [`boundary_wrappers::idempotency_primitives`] with zero direct OS clock calls, and delegating span timing to the composition-root `tracing` collector), emitting a structured `tracing::info!` outcome event on `Ok(CasOutput)` and a secret-free structured `tracing::warn!` outcome event carrying `disposition` (`CasDisposition::name`), `refusal_detail` (or opaque member-source classification), `recovery_action` (`CasRecoveryAction::name`), and optional `SingleUseFormDescriptor` summary on `Err(CasError)`.
//!     `#[cfg(test)]` unit tests verify `"cas_port.call"` spans and structured outcome events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), arming with a caller target filter and bounded `max_records` limit, with zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, and zero local capture-harness wrapper (`PR-04@v2`, `PR-05@v2`, `PR-06@v2`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`interface.rs` and `mock.rs`):
//!   - Owned-object builders and standalone `call_cas` function mock (with zero builders on closed-set or sum enums and zero inline `ICasPort` substitute outside `cas-port/port_substitute`):
//!     - `CasRegisteredMemberOverrides` (`#[derive(Default)]`, `{ pub declaration: Option<CasMemberDeclaration> }`) and `build_cas_registered_member(port: Box<dyn ICasPort>, overrides: CasRegisteredMemberOverrides) -> CasRegisteredMember` taking the handed `Box<dyn ICasPort>` ahead of `overrides` and defaulting `declaration` via `build_cas_member_declaration(Default::default())` from [`crate::declaration`].
//!     - `CasCallDepsOverrides` (`#[derive(Default)]`, `{ pub members: Option<BTreeMap<CasIdentifier, CasRegisteredMember>> }`) and `build_cas_call_deps(overrides: CasCallDepsOverrides) -> CasCallDeps` defaulting `members` to an empty `BTreeMap`, plus `CasCallParamsOverrides` (`#[derive(Default)]`, `{ pub identifier: Option<CasIdentifier>, pub plan_params: Option<CasStagePlanParams> }`) and `build_cas_call_params(overrides: CasCallParamsOverrides) -> CasCallParams`.
//!     - Standalone function mock `mock_call_cas<'a>(_deps: &'a CasCallDeps, params: CasCallParams, _payload: CasCallPayload) -> CasCallFuture<'a>` implementing `CasCallFn` with identical signature and zero extra parameters, dispatching exhaustively across all eight `CasOperationKind` variants to return a ready `Send` future resolving to `Ok(CasOutput)` built from [`crate::port`]'s per-operation output builders.
//!   - Data-only verified tarball corpus, replayable single-use ticket sample specification, and safe synchronous future polling rationale:
//!     - `CasVerifiedTarballFixture` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub codec_kind: MerkleCodecKind, pub tarball_byte_length: u64, pub verified_root: CtMerkle512Root, pub target_root: MerkleRootProduct, pub tarball_outboard: MerkleOutboardProduct, pub tarball_slices: Vec<MerkleVerifiedSliceProduct> }` over [`protocol_products::merkle_commitment`]) with `CasVerifiedTarballFixtureOverrides`, `build_cas_verified_tarball_fixture`, and `build_cas_verified_tarball_fixture_corpus() -> Vec<CasVerifiedTarballFixture>` covering both `MerkleCodecKind::ALL` variants (`FieldFrame` and `EvmAbi`) across `0`-byte empty root-leaf, `1`-byte `MIN_CAS_TARBALL_BYTE_LENGTH`, `4_096`-byte `CT_MERKLE_512_4K_LEAF_BYTES` single-leaf boundary, and `4_097`-byte two-leaf multi-slice tarballs:
//!       Passing verified tarball bundles as pure data objects in contract-runner payloads (with zero callbacks or closures) lets in-memory substitutes use `build_cas_verified_tarball_fixture_corpus()` directly while `adapter-cas-filesystem` supplies cryptographically `CT-MERKLE-512-4K-V1`-hashed fixtures from its own test target without coupling `cas-port` to `hashing-port`.
//!     - Closed replayable single-use ticket sample `CasContractTicketSample` (`Clone`, `Debug`, `PartialEq`, `Eq`; `Absent`, `PublicUnscoped { material_kind: PublicSingleUseMaterialKind, payload_bytes: Vec<u8> }`, `SecretUnscoped { material_kind: SecretMaterialKind, payload_bytes: Vec<u8> }`, `SecretAssetScoped { material_kind: SecretMaterialKind, payload_bytes: Vec<u8> }`, `SecretEntitlementScoped { material_kind: SecretMaterialKind, payload_bytes: Vec<u8> }` over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]), minting fresh move-only `Option<SingleUseWrapper>` instances on each persisted regression replay and `proptest` shrink pass without cloning `SingleUseWrapper`.
//!     - Safe synchronous future polling rationale: both contract runners execute `call_cas` `CasCallFuture` values inside synchronous `proptest::test_runner::TestRunner::run` closures via a `std::task::Wake` thread-park waker (`zero unsafe_code`, zero external async-runtime dependency) so shrinking and `FileFailurePersistence::SourceParallel("proptest-regressions")` work identically across in-memory substitutes and real adapters.
//!   - Reusable four-slot producer-contract test runner (`run_cas_producer_contract`):
//!     - Closed check identifier `CasProducerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedInvocation`, `OperationAlignment`, `SlotFormsMatch`, `FencingTokenPresence`, `ReceiptConformance`, `ServedHitIntegrity`, `PinSetMembership`, with `ALL: [Self; 7]` in strictly ascending `Ord` order, total `const fn name(self) -> &'static str` via exhaustive `match`, and zero shared prefix or suffix across variants).
//!     - Persisted regression record `CasProducerRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub plan_params: CasStagePlanParams, pub operation_input: CasOperationInput, pub ticket_sample: CasContractTicketSample, pub idempotency_key: StageIdempotencyKey }` over [`crate::declaration`], [`crate::port`], and [`boundary_wrappers::idempotency_primitives`]) with `CasProducerRegressionCaseOverrides` and `build_cas_producer_regression_case`, replayed ahead of seeded `proptest` generation.
//!     - Four-slot request and payload types plus builders: `CasProducerContractDeps<'a>` (`Debug`; `{ pub call_deps: &'a CasCallDeps }`, `CasProducerContractDepsOverrides`, `build_cas_producer_contract_deps`), `CasProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: CasIdentifier, pub seeded_cases: u32, pub seed: [u8; 32] }`, `CasProducerContractParamsOverrides`, `build_cas_producer_contract_params`), and `CasProducerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub verified_tarball_fixtures: Vec<CasVerifiedTarballFixture>, pub regression_cases: Vec<CasProducerRegressionCase> }`, `CasProducerContractPayloadOverrides`, `build_cas_producer_contract_payload`).
//!     - Success outcome and typed contract error: `CasProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub cases_verified: u64 }`, `CasProducerContractSuccessReturnOverrides`, `build_cas_producer_contract_success_return`) and `CasProducerContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `UnregisteredTargetMember { identifier: CasIdentifier }`, `EmptyVerifiedTarballFixtures`, `ZeroSeededCaseCount`, `MissingAcceptedCodecFixture { codec_kind: MerkleCodecKind }`, `ProptestRunner { reason: String }`, `CheckViolation { check: CasProducerContractCheck, operation: CasOperationKind, detail: String }`).
//!     - Return alias, function type, runner, and standalone mock: `CasProducerContractReturn` (`Result<CasProducerContractSuccessReturn, CasProducerContractError>`), `CasProducerContractFn` (`for<'a> fn(&CasProducerContractDeps<'a>, CasProducerContractParams, CasProducerContractPayload) -> CasProducerContractReturn`), `run_cas_producer_contract`, and `mock_run_cas_producer_contract`.
//!   - Reusable four-slot consumer-contract test runner (`run_cas_consumer_contract`):
//!     - Closed check identifier `CasConsumerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedFormSucceeds`, `UnacceptedDescriptorRefused`, `AtDeclaredBoundHolds`, `OutsideDeclaredBoundFails`, `MalformedEncodingValueRefusal`, `MismatchedStreamNotServed`, `SingleUseTicketRecoveredOnPreEffectError`, with `ALL: [Self; 7]` in strictly ascending `Ord` order, total `const fn name(self) -> &'static str` via exhaustive `match`, and zero shared prefix or suffix across variants) and closed regression expectation `CasConsumerRegressionExpectation` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedSuccess`, `PreEffectValueRefusal`, `ALL: [Self; 2]`, total `const fn name(self) -> &'static str`, and zero shared prefix or suffix across variants).
//!     - Persisted regression record `CasConsumerRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub expectation: CasConsumerRegressionExpectation, pub plan_params: CasStagePlanParams, pub operation_input: CasOperationInput, pub ticket_sample: CasContractTicketSample, pub idempotency_key: StageIdempotencyKey }`) with `CasConsumerRegressionCaseOverrides` and `build_cas_consumer_regression_case`, replayed ahead of seeded `proptest` generation.
//!     - Four-slot request and payload types plus builders: `CasConsumerContractDeps<'a>` (`Debug`; `{ pub call_deps: &'a CasCallDeps }`, `CasConsumerContractDepsOverrides`, `build_cas_consumer_contract_deps`), `CasConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: CasIdentifier, pub seeded_cases: u32, pub seed: [u8; 32] }`, `CasConsumerContractParamsOverrides`, `build_cas_consumer_contract_params`), and `CasConsumerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub verified_tarball_fixtures: Vec<CasVerifiedTarballFixture>, pub regression_cases: Vec<CasConsumerRegressionCase> }`, `CasConsumerContractPayloadOverrides`, `build_cas_consumer_contract_payload`).
//!     - Success outcome and typed contract error: `CasConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub cases_verified: u64 }`, `CasConsumerContractSuccessReturnOverrides`, `build_cas_consumer_contract_success_return`) and `CasConsumerContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `UnregisteredTargetMember { identifier: CasIdentifier }`, `EmptyVerifiedTarballFixtures`, `ZeroSeededCaseCount`, `MissingAcceptedCodecFixture { codec_kind: MerkleCodecKind }`, `ProptestRunner { reason: String }`, `CheckViolation { check: CasConsumerContractCheck, operation: CasOperationKind, detail: String }`).
//!     - Return alias, function type, runner, and standalone mock: `CasConsumerContractReturn` (`Result<CasConsumerContractSuccessReturn, CasConsumerContractError>`), `CasConsumerContractFn` (`for<'a> fn(&CasConsumerContractDeps<'a>, CasConsumerContractParams, CasConsumerContractPayload) -> CasConsumerContractReturn`), `run_cas_consumer_contract`, and `mock_run_cas_consumer_contract`.
//!
//! Branches (`CasRegisteredMember::fmt` for `std::fmt::Debug` and `CasCallParams` canonical `Ord` ordering):
//! - `BRANCH-CALL-TYPES-DEBUG-AND-ORDER`: Condition: `CasRegisteredMember` or `CasCallDeps` is formatted via `std::fmt::Debug`, or `CasCallParams` records are compared via `PartialOrd` / `Ord` and inserted into `BTreeSet`.
//!   Decision: `CasRegisteredMember::fmt` formats `identifier: self.declaration.identifier()` and `declaration: &self.declaration` with zero raw secret bytes and zero `Debug` bound on `dyn ICasPort`, and derived `Ord` orders `CasCallParams` deterministically by `identifier` then `plan_params`.
//!   Dependency: `CasMemberDeclaration::identifier` from [`crate::declaration`] and `Ord::cmp`.
//!   Outcome: writes secret-free `Debug` output and yields deterministic total ordering across `CasCallParams`.
//!
//! Branches (`call_cas`):
//! - `BRANCH-CALL-UNSELECTED-MEMBER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None` across `CasInvocationEnvelope::Fresh` (with or without `SingleUseWrapper`) or `CasInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses the unconfigured member identifier ahead of execution-context or port work, extracts `payload.into_unconsumed_single_use_ticket()` by move, constructs `CasError::from_unselected_member` (`CasPreEffectDisposition::ValueRefusal`), and emits a secret-free structured `tracing::warn!` event inside `cas_port.call` (`PR-04@v2`, `PR-05@v2`, `PR-06@v2`).
//!   Dependency: `CasCallPayload::into_unconsumed_single_use_ticket` from [`crate::port`] and `CasError::from_unselected_member` from [`crate::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`, `CasRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`) carrying any unconsumed `SingleUseWrapper` by move, with `"cas_port.call"` span and secret-free `tracing::warn!` event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-INVALID-EXECUTION-CONTEXT@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(registered_member)` and `payload.validate_execution_context` against `registered_member.declaration.operation_declaration(params.plan_params.operation)` returns `Err(boxed_refusal)` matching `CasPreEffectContextRefusal::TicketEligible(detail)` (`IdempotencyScopeKind::SagaRun`, an unadmitted `ExecutionIdempotencyScopeKind`, or `Some(FencingToken)` on read-only `ServeHit` or `InspectCachePolicy`).
//!   Decision: refuses the invalid execution scope or read-only fencing token ahead of product decoding or port invocation, extracts `payload.into_unconsumed_single_use_ticket()` by move, constructs `CasError::from_pre_effect_refusal` (`CasPreEffectDisposition::ValueRefusal`, `member: Some(params.identifier)`, `detail`), and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CasMemberDeclaration::operation_declaration` from [`crate::declaration`], `CasCallPayload::validate_execution_context` and `CasCallPayload::into_unconsumed_single_use_ticket` from [`crate::port`], and `CasError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`, `CasRefusalDetail::InvalidIdempotencyScope`) carrying any unconsumed `SingleUseWrapper` by move, with `"cas_port.call"` span and secret-free `tracing::warn!` event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-READ-ONLY-RESUME-REFUSED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(registered_member)` and `payload.validate_execution_context` returns `Err(boxed_refusal)` matching `CasPreEffectContextRefusal::ReadOnlyResume { operation }` (`CasInvocationEnvelope::ResumeByKey` supplied on `ServeHit` or `InspectCachePolicy`).
//!   Decision: refuses key-only saga resume on side-effect-free read-only CAS operations (`PR-05@v2`, `PR-06@v2`) via `CasError::from_read_only_resume_refusal` (`CasPreEffectDisposition::ValueRefusal`, `member: Some(params.identifier)`) and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CasMemberDeclaration::operation_declaration` from [`crate::declaration`], `CasCallPayload::validate_execution_context` from [`crate::port`], and `CasError::from_read_only_resume_refusal` from [`crate::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`, `CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation`, `unconsumed_single_use_ticket: None`), with `"cas_port.call"` span and secret-free `tracing::warn!` event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-FRESH-PRE-DECODE-REFUSED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(registered_member)`, `payload.validate_execution_context` admits `execution_key`, `payload.envelope` is `CasInvocationEnvelope::Fresh(input)`, and `input.verify_pre_decode_receipt(CasVerifyPreDecodeReceiptParams { expected_operation: params.plan_params.operation })` returns `Err(boxed_detail)` (mismatched `CasOperationInput` arm, secret-backed `SingleUseWrapper` forbidden in plaintext CAS, empty or `> MAX_CAS_COMMIT_SLICE_COUNT` `CommitArtifact` slice vector, or invalid `CasProjectPinSlot`).
//!   Decision: refuses the malformed or secret-bearing receipt envelope ahead of `accept_cas_forms`, product decoding, or port invocation (`PR-04@v2`, `PR-05@v2`), extracts `payload.into_unconsumed_single_use_ticket()` by move without reading wrapped secret bytes, constructs `CasError::from_pre_effect_refusal` (`CasPreEffectDisposition::ValueRefusal`, `member: Some(params.identifier)`, `detail: *boxed_detail`), and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CasInput::verify_pre_decode_receipt` and `CasCallPayload::into_unconsumed_single_use_ticket` from [`crate::port`], and `CasError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`, `ReceiptFormRefusal` or `SecretMaterialForbiddenInPlaintextCas`) carrying any unconsumed `SingleUseWrapper` by move, with `"cas_port.call"` span and secret-free `tracing::warn!` event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-ACCEPTANCE-REFUSED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(registered_member)`, `payload.validate_execution_context` admits `execution_key`, and `accept_cas_forms` over `(registered_member.declaration.clone(), params.plan_params)` and either `Fresh(input)`'s projected `CasInputSlotForms` or `ResumeByKey`'s member-baseline `CasInputSlotForms` with `Some(execution_key.scope_kind())` returns `Err(composition_refusal)`.
//!   Decision: maps every `CasCompositionRefusal` variant via exhaustive `31`-arm `match` (zero wildcard arms) onto its corresponding `CasTicketEligibleRefusalDetail` (`PolicyViolation`, `TarballByteLengthExceedsLimit`, `QuotaExceeded`, `InvalidIdempotencyScope`, `SecretMaterialForbiddenInPlaintextCas`, `NonPlaintextPublicRootRejected`, `DeploymentProvenanceRefusal`, or `ReceiptFormRefusal { expected_slot }`; `PR-04@v2`, `PR-05@v2`, `PR-06@v2`), extracts `payload.into_unconsumed_single_use_ticket()` by move, constructs `CasError::from_pre_effect_refusal` (`CasPreEffectDisposition::ValueRefusal`, `member: Some(params.identifier)`), and emits a secret-free `tracing::warn!` event.
//!   Dependency: `accept_cas_forms` from [`crate::acceptance`], `ExecutionStageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `CasCallPayload::into_unconsumed_single_use_ticket` from [`crate::port`], and `CasError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: resolves `CasCallFuture` to `Err(CasError)` (`CasDisposition::ValueRefusal`) carrying the mapped `CasRefusalDetail` and any unconsumed `SingleUseWrapper` by move without invoking `ICasPort::invoke`, with `"cas_port.call"` span and secret-free `tracing::warn!` event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-FRESH-DISPATCH@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(registered_member)`, `payload.envelope` is `CasInvocationEnvelope::Fresh`, and `validate_execution_context`, `verify_pre_decode_receipt`, and `accept_cas_forms` all succeed across any of the eight `CasOperationKind` operations.
//!   Decision: forwards `CasPortParams { plan_params: params.plan_params }` and `payload` into `registered_member.port.invoke` inside the poll-entered `cas_port.call` `tracing` span, emits structured `tracing::info!` on `Ok(CasOutput)` or secret-free `tracing::warn!` on `Err(CasError)` (`PR-04@v2`, `PR-05@v2`, `PR-06@v2`), and surfaces the member's `CasCallReturn` unchanged.
//!   Dependency: `accept_cas_forms` from [`crate::acceptance`] and `ICasPort::invoke` from [`crate::port`].
//!   Outcome: resolves `CasCallFuture` directly to the selected member's `Ok(CasOutput)` or `Err(CasError)` preserving opaque `CasMemberErrorSource` downcasting and moved `Option<SingleUseWrapper>` recovery, with `"cas_port.call"` span and structured outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-RESUME-BY-KEY-DISPATCH@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(registered_member)`, `payload.envelope` is `CasInvocationEnvelope::ResumeByKey` on a mutating `CasOperationKind` (`CommitArtifact`, `FinalizeCommit`, `CompensateCommit`, `PinProject`, `UnpinProject`, or `EnforceQuotaEviction`), and `validate_execution_context` and `accept_cas_forms` over the member-baseline `CasInputSlotForms` succeed.
//!   Decision: forwards `CasPortParams { plan_params: params.plan_params }` and key-only `payload` (including optional `recovery_fencing_token`) into `registered_member.port.invoke` inside the poll-entered `cas_port.call` `tracing` span, emits structured `tracing::info!` on `Ok(CasOutput)` or secret-free `tracing::warn!` on `Err(CasError)` (`PR-04@v2`, `PR-05@v2`), and surfaces the member's settled replay, lease-conflict, unknown-key, or post-custody outcome unchanged.
//!   Dependency: `accept_cas_forms` from [`crate::acceptance`] and `ICasPort::invoke` from [`crate::port`].
//!   Outcome: resolves `CasCallFuture` directly to the selected member's `Ok(CasOutput)` or `Err(CasError)` with zero residual `SingleUseWrapper` on settled replays or post-custody failures, with `"cas_port.call"` span and structured outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//!
//! Branches (`CasProducerContractCheck`, `CasConsumerContractCheck`, `CasConsumerRegressionExpectation`, `CasProducerContractError`, and `CasConsumerContractError`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `ALL` on `CasProducerContractCheck`, `CasConsumerContractCheck`, and `CasConsumerRegressionExpectation` (alongside ordered `CasProducerContractParams`, `CasProducerContractSuccessReturn`, `CasConsumerContractParams`, and `CasConsumerContractSuccessReturn`) is compared across adjacent pairs, `BTreeSet` insertion, and `name(self)`.
//!   Decision: derived `Ord` ranks every `ALL` slice in strictly ascending order and orders parameter and success records deterministically by declared fields, while exhaustive `match` with zero wildcard arms maps every closed-set variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name(self)` returns each variant's distinct static spelling.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, any `CasProducerContractError` or `CasConsumerContractError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats a secret-free diagnostic message from `CasIdentifier::name`, `MerkleCodecKind::name`, `CasOperationKind::name`, `CasProducerContractCheck::name`, and `CasConsumerContractCheck::name` alone, and returns `None` from `std::error::Error::source`.
//!   Dependency: `CasIdentifier::name` and `CasOperationKind::name` from [`crate::declaration`], `MerkleCodecKind::name` from [`protocol_products::merkle_commitment`], `CasProducerContractCheck::name`, and `CasConsumerContractCheck::name`.
//!   Outcome: writes a secret-free diagnostic string and returns `std::fmt::Result`, or returns `None` from `std::error::Error::source`.
//!
//! Branches (`run_cas_producer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-PRECONDITION-REFUSAL`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `deps.call_deps.members.get(&params.identifier)` is `None`, `params.seeded_cases == 0`, `payload.verified_tarball_fixtures.is_empty()`, or any `CasRootFormDescriptor` in `registered_member.declaration.accepted_root_forms()` lacks a matching `codec_kind` entry in `payload.verified_tarball_fixtures`.
//!   Decision: refuses missing target member registration, zero seeded cases, or incomplete verified tarball fixture coverage ahead of contract execution.
//!   Dependency: `CasMemberDeclaration::accepted_root_forms` and `CasRootFormDescriptor::codec_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(CasProducerContractError)` (`UnregisteredTargetMember`, `ZeroSeededCaseCount`, `EmptyVerifiedTarballFixtures`, or `MissingAcceptedCodecFixture`).
//! - `BRANCH-PRODUCER-CONTRACT-CHECK-VIOLATION`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, a replayed `CasProducerRegressionCase`, boundary fixture workflow, or seeded `proptest` sample across the member's accepted forms (`CommitArtifact` in `Resumable` and `Compensable` + `FinalizeCommit` / `CompensateCommit`, `ServeHit`, `PinProject`, `UnpinProject`, `EnforceQuotaEviction`, and `InspectCachePolicy`) returns `Err(CasError)` on an admitted call, emits a `CasOutput` whose `operation_kind()`, `output_slot_forms()`, or `settled_fencing_token().is_some()` disagrees with `accept_cas_forms` and `performs_irreversible_effect()`, fails `CasOutput::validate_receipt()`, serves a `ServeHit` tarball differing from the committed root or byte length (`PR-04`, `PR-06`), or fails to reflect `PinProject` / `UnpinProject` transitions in `resolving_projects` (`PR-05`).
//!   Decision: replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of `RngAlgorithm::ChaCha`-seeded combinations over `payload.verified_tarball_fixtures`, `arb_deployment_id` from [`protocol_products::deployment_identity`], `CasProjectPinId`, and optional `PublicUnscoped` `SingleUseWrapper`, shrinks any failing generated case, and reports the violated `CasProducerContractCheck` (`AcceptedInvocation`, `OperationAlignment`, `SlotFormsMatch`, `FencingTokenPresence`, `ReceiptConformance`, `ServedHitIntegrity`, or `PinSetMembership`, or `ProptestRunner` on strategy failure).
//!   Dependency: `call_cas`, `accept_cas_forms` from [`crate::acceptance`], `CasOutput::validate_receipt` from [`crate::port`], and `arb_deployment_id` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(CasProducerContractError::CheckViolation { check, operation, detail })` or `Err(CasProducerContractError::ProptestRunner { reason })`.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, every replayed `CasProducerRegressionCase`, every accepted form and multi-operation workflow (`CommitArtifact` followed by `ServeHit`, `PinProject`, and `UnpinProject`; `Compensable` `CommitArtifact` followed by `FinalizeCommit` and `CompensateCommit`; `EnforceQuotaEviction`; and `InspectCachePolicy`), and every seeded `proptest` producer sample succeeds through `call_cas` and passes `accept_cas_forms` output-form matching, fencing-token presence, `CasOutput::validate_receipt()`, served-hit tarball integrity (`PR-04`, `PR-06`), and pin-set accounting (`PR-05`).
//!   Decision: counts every verified regression, boundary, and seeded producer case via checked `checked_add`.
//!   Dependency: `call_cas`, `accept_cas_forms` from [`crate::acceptance`], `CasOutput::validate_receipt` from [`crate::port`], and `arb_deployment_id` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(CasProducerContractSuccessReturn { cases_verified })`.
//!
//! Branches (`run_cas_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-PRECONDITION-REFUSAL`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `deps.call_deps.members.get(&params.identifier)` is `None`, `params.seeded_cases == 0`, `payload.verified_tarball_fixtures.is_empty()`, or any accepted `CasRootFormDescriptor` lacks a matching `codec_kind` entry in `payload.verified_tarball_fixtures`.
//!   Decision: refuses missing target member registration, zero seeded cases, or missing codec fixtures ahead of consumer-contract execution.
//!   Dependency: `CasMemberDeclaration::accepted_root_forms` and `CasRootFormDescriptor::codec_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(CasConsumerContractError)` (`UnregisteredTargetMember`, `ZeroSeededCaseCount`, `EmptyVerifiedTarballFixtures`, or `MissingAcceptedCodecFixture`).
//! - `BRANCH-CONSUMER-CONTRACT-CHECK-VIOLATION`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, a replayed `CasConsumerRegressionCase`, closed-descriptor probe, boundary probe, or shrinking malformed-encoding `proptest` sample violates any consumer rule — an accepted form combination fails (`AcceptedFormSucceeds`), an unaccepted closed descriptor variant or non-compliant policy/finality/scope/secret-ticket request is not refused as `CasDisposition::ValueRefusal` (`UnacceptedDescriptorRefused`), an exact declared ceiling, quota, or slice-count bound fails (`AtDeclaredBoundHolds`), or a value just outside a declared bound (`0` or over-limit ceiling, `max_retained_bytes < effective_tarball_ceiling`, `0` or `MAX_CAS_COMMIT_SLICE_COUNT + 1` slices, or `total_byte_length == declared_tarball_byte_ceiling + 1`) is not refused as `CasDisposition::ValueRefusal` (`OutsideDeclaredBoundFails`);
//!   or a shrinking malformed encoding from `arb_malformed_merkle_root_product`, `arb_malformed_merkle_outboard_product`, `arb_malformed_merkle_verified_slice_product`, or `arb_malformed_deployment_id` under an accepted descriptor does not return `CasDisposition::ValueRefusal` (`MalformedEncodingValueRefusal`), a mismatched-root or truncated/non-contiguous `CommitArtifact` stream becomes serveable under `ServeHit` (`MismatchedStreamNotServed`, `PR-04`), or any pre-effect refusal carrying a `SingleUseWrapper` fails to return that exact wrapper unconsumed by move under constant-time `SingleUseWrapper::eq` (`SingleUseTicketRecoveredOnPreEffectError`, `PR-04`).
//!   Decision: replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of closed-descriptor, exact-bound, outside-bound, and shrinking malformed-encoding `proptest` suites, shrinks any failing generated sample, and reports the violated `CasConsumerContractCheck` (or `ProptestRunner` on strategy failure).
//!   Dependency: `call_cas`, `CasError::into_unconsumed_single_use_ticket` from [`crate::error`], `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`], `arb_deployment_id` and `arb_malformed_deployment_id` from [`protocol_products::deployment_identity`], and `arb_malformed_merkle_root_product`, `arb_malformed_merkle_outboard_product`, and `arb_malformed_merkle_verified_slice_product` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(CasConsumerContractError::CheckViolation { check, operation, detail })` or `Err(CasConsumerContractError::ProptestRunner { reason })`.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, every replayed `CasConsumerRegressionCase`, every accepted form combination, every unaccepted closed form-descriptor refusal, every exact-bound acceptance and just-outside-bound refusal, every shrinking malformed-encoding refusal under accepted descriptors, every mismatched-stream non-serveability check (`PR-04`, `PR-06`), and every constant-time single-use wrapper move-recovery assertion (`PR-04`, `PR-05`) passes through `call_cas`.
//!   Decision: counts every verified regression, descriptor-matrix, boundary, and shrinking `proptest` consumer case via checked `checked_add`.
//!   Dependency: `call_cas`, `CasError::into_unconsumed_single_use_ticket` from [`crate::error`], `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`], `arb_deployment_id` and `arb_malformed_deployment_id` from [`protocol_products::deployment_identity`], and `arb_malformed_merkle_root_product`, `arb_malformed_merkle_outboard_product`, and `arb_malformed_merkle_verified_slice_product` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(CasConsumerContractSuccessReturn { cases_verified })`.

#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod dispatch;
mod instrumentation;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_probes;
#[cfg(any(test, feature = "test-support"))]
mod mock_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod mock_function;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_checks;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_contract;
mod refusal_map;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_acceptance_finality_refusals;
#[cfg(test)]
mod test_acceptance_limit_refusals;
#[cfg(test)]
mod test_acceptance_refusals;
#[cfg(test)]
mod test_acceptance_slot_refusals;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_dispatch;
#[cfg(test)]
mod test_dispatch_resume;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_ops;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_telemetry;

pub use self::dispatch::call_cas;
pub use self::interface::{CasCallDeps, CasCallFn, CasCallParams, CasRegisteredMember};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    CasConsumerContractCheck, CasConsumerContractDeps, CasConsumerContractError,
    CasConsumerContractFn, CasConsumerContractParams, CasConsumerContractPayload,
    CasConsumerContractReturn, CasConsumerContractSuccessReturn, CasConsumerRegressionCase,
    CasConsumerRegressionExpectation, CasContractTicketSample, CasProducerContractCheck,
    CasProducerContractDeps, CasProducerContractError, CasProducerContractFn,
    CasProducerContractParams, CasProducerContractPayload, CasProducerContractReturn,
    CasProducerContractSuccessReturn, CasProducerRegressionCase, CasVerifiedTarballFixture,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, CasConsumerContractDepsOverrides,
    CasConsumerContractParamsOverrides, CasConsumerContractPayloadOverrides,
    CasConsumerContractSuccessReturnOverrides, CasConsumerRegressionCaseOverrides,
    CasProducerContractDepsOverrides, CasProducerContractParamsOverrides,
    CasProducerContractPayloadOverrides, CasProducerContractSuccessReturnOverrides,
    CasProducerRegressionCaseOverrides, CasRegisteredMemberOverrides,
    CasVerifiedTarballFixtureOverrides, build_cas_call_deps, build_cas_call_params,
    build_cas_consumer_contract_deps, build_cas_consumer_contract_params,
    build_cas_consumer_contract_payload, build_cas_consumer_contract_success_return,
    build_cas_consumer_regression_case, build_cas_producer_contract_deps,
    build_cas_producer_contract_params, build_cas_producer_contract_payload,
    build_cas_producer_contract_success_return, build_cas_producer_regression_case,
    build_cas_registered_member, build_cas_verified_tarball_fixture,
    build_cas_verified_tarball_fixture_corpus, mock_call_cas, mock_run_cas_consumer_contract,
    mock_run_cas_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_contract::run_cas_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer_contract::run_cas_producer_contract;
