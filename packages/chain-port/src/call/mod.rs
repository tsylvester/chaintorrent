//! Single `chain-port` family call entrypoint and `test-support` reusable producer and consumer contract test runners over [`crate::ledger_views`], [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port folder sits directly above [`crate::ledger_views`], [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] with zero concrete, adapter, algebraic-capability, uninjected process-boundary, or vendor RPC dependencies, owning the sole post-admission `chain-port` entrypoint (`call_chain`), its private endpoint-indexed `IChainPort` dependency table (`ChainCallDeps`), and `#[cfg(any(test, feature = "test-support"))]` seeded call-input generators plus reusable producer and consumer contract test runners.
//! Keeping constructed `Arc<dyn IChainPort>` handles private inside `ChainRegisteredEndpoint` and `ChainCallDeps` guarantees that downstream stages, `adapter-discovery-seeder-map`, and concurrent `2-of-3` `chain-port/quorum_view` aggregators invoke classical-launch `Base` and post-quantum `Chain_PQ` endpoints exclusively through `call_chain` without ever extracting or calling raw adapter handles directly (`XA-06`).
//! Indexing registered endpoints by `(ChainIdentifier, ChainEndpointOrdinal)` lets single-endpoint callers address `PRIMARY_CHAIN_ENDPOINT_INDEX` (`0_u8`) while `chain-port/quorum_view` fans out concurrent lock-free calls across all configured `Base` or `Chain_PQ` RPC endpoints (`MIN_QUORUM_ENDPOINT_COUNT` = `3_u8` up to `MAX_CONFIGURED_ENDPOINTS_PER_CHAIN`) through one cohesive family call signature.
//! Refusing `ChainOperation::ReadServiceDeclaration` at post-admission `call_chain` preserves strict type separation between pre-fold `ServiceDeclarationRefusal` and post-admission `ChainError` with zero `From` or error-coercion aliasing, while refusing `ChainInvocationEnvelope::ResumeByKey` reflects `chain-port`'s read-only posture (`performs_irreversible_effect == false`, zero durable idempotency store, and zero `SingleUseWrapper` consumption across all operations).
//! On every fresh post-admission call, `call_chain` runs pre-decode slot-form acceptance via `accept_chain` from [`crate::acceptance`], validates every inbound product wrapper through its owning `decode_receipt` conformance check before touching `IChainPort`, dispatches inside a direct workspace `tracing` span with zero lock guards held across `.await`, surfaces adapter `ChainError` values intact, and verifies returned view and product conformance before emitting `ChainCallOutput`.
//!
//! Requirements:
//! - `LC-01`
//! - `LC-02`
//! - `LC-03`
//! - `LC-04`
//! - `LC-05`
//! - `LC-06`
//! - `LC-07`
//! - `LC-08`
//! - `LC-09`
//! - `LC-10`
//! - `LC-11`
//! - `LC-12`
//! - `LC-13`
//! - `FF-04`
//! - `CD-04`
//! - `LI-01`
//! - `XA-06@v2`
//! - `R10`
//! - `BS20`
//! - `BS36`
//!
//! Coupled: `crate::quorum_view`, `crate::port_substitute`
//!
//! Architectural surface and owned types in `interface.rs` (with zero shared prefix or suffix across every closed enum's variants and zero `as` conversions):
//! - Bounds, upstream protocol limits, and direct workspace instrumentation constants:
//!   - Upstream ledger-view and declaration bounds reused without redeclaration: `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` (`256`), `MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS` (`256`), `MAX_ALIAS_OPAQUE_KEY_BYTES` (`256`), `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` (`4_096`, strict `< 4 KiB` exclusive proof-packet ceiling), `MAX_CT_PROOF_PACKET_BYTES` (`4_095`, inclusive `1..=4_095` proof-packet byte ceiling), `MAX_RECEIPT_EVENT_TOPICS` (`4`), and `MAX_RECEIPT_EVENT_DATA_BYTES` (`65_536`) from [`crate::ledger_views`]; and `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`), `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`), `MIN_ALIAS_NAMESPACE_BYTES` (`1`), and `MAX_ALIAS_NAMESPACE_BYTES` (`128`) from [`crate::declaration`].
//!   - Upstream wrapper and product bounds reused without redeclaration: `MIN_SINGLE_USE_BYTE_LENGTH` (`1`) from [`boundary_wrappers::single_use_wrapper`]; `BYTES64_IDENTIFIER_BYTES` (`64`), `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`), and `ProductKeyedDigestParams` from [`protocol_products::deployment_identity`]; `MIN_INTENT_CALL_PAYLOAD_BYTES` (`1`) and `MAX_INTENT_CALL_PAYLOAD_BYTES` (`1_572_864`) from [`protocol_products::intent_and_voucher_forms`]; and `MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`86_400_u32`), `MAX_HASH_CARD_LIVE_PARAMETER_SETS` (`32`), and `MAX_LOCATORS_PER_SWARM_OBJECT` (`8`) from [`protocol_products::compatibility_suite`].
//!   - Owned endpoint-fanout and instrumentation constants: `PRIMARY_CHAIN_ENDPOINT_INDEX` (`0_u8`, canonical zero-based ordinal index for single-endpoint reads), `MAX_CONFIGURED_ENDPOINTS_PER_CHAIN` (`16_u8`, bounding per-chain RPC endpoint tables inside `ChainCallDeps` so single-adapter contract harnesses and `>= MIN_QUORUM_ENDPOINT_COUNT` `2-of-3` multi-operator quorum pools fit without unbounded fan-out, `XA-06`), and `CHAIN_CALL_SPAN_TARGET` (`"chaintorrent::chain_port::call"`, fixed direct workspace `tracing` target emitting secret-free identifier and form-descriptor span and outcome metadata).
//! - Closed domain identifier, bounded endpoint ordinal, private `IChainPort` dependency table (`ChainCallDeps`), and dependency-wiring error:
//!   - `ChainCallDomain` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ChainCallDomainAdmissionReturn = Result<ChainCallDomain, ChainCallDepsBuildError>`; `Domain` `"call_domain"` at `1_u8`, `RunnerSuite` `"contract_runner_suite"` at `2_u8`, `VerificationCategory` `"contract_verification_category"` at `3_u8`), exposing `ALL` in strictly ascending `Ord` and `wire_code` order, `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`).
//!   - `ChainEndpointOrdinalConstructorParams { pub ordinal: u8 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and `ChainEndpointOrdinal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `ordinal: u8` bounded strictly below `MAX_CONFIGURED_ENDPOINTS_PER_CHAIN`, omitting `Default` in production), constructed exclusively via `ChainEndpointOrdinal::try_new(params: ChainEndpointOrdinalConstructorParams) -> ChainEndpointOrdinalReturn` (`Result<ChainEndpointOrdinal, ChainCallDepsBuildError>`, with no other producer) and exposing `const fn index(self) -> u8` and `const fn as_usize(self) -> usize` (exhaustive `0_u8..16_u8` mapping).
//!   - `ChainRegisteredEndpointConstructorParams { pub endpoint_ordinal: ChainEndpointOrdinal, pub declaration: ChainMemberDeclaration, pub port: Arc<dyn IChainPort> }` over [`crate::ledger_views`], [`crate::declaration`], and [`crate::port`], paired with `ChainRegisteredEndpoint` (`Clone`, metadata-only `Debug` rendering `(chain_identifier, endpoint_ordinal, access_scope)` without exposing the private `Arc<dyn IChainPort>`, omitting `Default` in production):
//!     - Constructed exclusively via `ChainRegisteredEndpoint::try_new(params: ChainRegisteredEndpointConstructorParams) -> ChainRegisteredEndpointTryNewReturn` (`Result<ChainRegisteredEndpoint, ChainCallDepsBuildError>`), requiring `params.declaration.access_scope()` to admit at least one post-admission `ChainOperation` (`operation != ChainOperation::ReadServiceDeclaration`) so pre-fold-only service-declaration reader handles never enter post-fold `ChainCallDeps`.
//!     - Exposes `const fn endpoint_ordinal(&self) -> ChainEndpointOrdinal`, `const fn chain_identifier(&self) -> ChainIdentifier`, and `const fn declaration(&self) -> &ChainMemberDeclaration`, keeping `port: Arc<dyn IChainPort>` strictly private to `chain-port/call` so callers never receive an adapter handle.
//!   - `ChainCallDepsConstructorParams { pub endpoints: Vec<ChainRegisteredEndpoint> }` and `ChainCallDeps` (`Clone`, metadata-only `Debug`, omitting `Default` in production), holding private `endpoints_by_chain: BTreeMap<ChainIdentifier, Vec<ChainRegisteredEndpoint>>` constructed exclusively via `ChainCallDeps::try_new(params: ChainCallDepsConstructorParams) -> ChainCallDepsTryNewReturn` (`Result<ChainCallDeps, ChainCallDepsBuildError>`):
//!     - Refuses empty endpoint lists, enforces `1..=usize::from(MAX_CONFIGURED_ENDPOINTS_PER_CHAIN)` endpoints per registered `ChainIdentifier` with contiguous zero-based ascending `ChainEndpointOrdinal` sequences (`0..count`, checked via `usize::from` and `saturating_add` with zero gaps or duplicates), and requires uniform `(caip2_chain_id, registry_contract, adapter_registry_contract)` across multi-endpoint registrations of the same `ChainIdentifier` so `chain-port/quorum_view` never aggregates mismatched chain IDs or contract bindings (`XA-06`).
//!     - Exposes `has_chain(&self, identifier: ChainIdentifier) -> bool`, `configured_endpoint_count(&self, identifier: ChainIdentifier) -> u8`, `endpoint_ordinals(&self, identifier: ChainIdentifier) -> Vec<ChainEndpointOrdinal>`, and `endpoint_declaration(&self, identifier: ChainIdentifier, ordinal: ChainEndpointOrdinal) -> Option<&ChainMemberDeclaration>`, exposing zero public methods returning `&dyn IChainPort` or `Arc<dyn IChainPort>`.
//!   - `ChainCallDepsBuildError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!     `UnknownDomainSpelling { domain: ChainCallDomain }`, `UnrecognizedWireTag { domain: ChainCallDomain, wire_code: u8 }`, `OrdinalExceedsCeiling { supplied_ordinal: u8, max_ordinal: u8 }`, `PreFoldOnlyAccessScopeRejected { chain: ChainIdentifier, endpoint_ordinal: ChainEndpointOrdinal }`, `EmptyEndpointTable`, `ChainEndpointLimitExceeded { chain: ChainIdentifier, actual_count: usize, max_count: u8 }`, `NonContiguousOrdinalSequence { chain: ChainIdentifier, expected_ordinal: u8, actual_ordinal: u8 }`, and `MismatchedEndpointChainBinding { chain: ChainIdentifier, offending_ordinal: ChainEndpointOrdinal }`.
//! - Four-slot `call_chain` signature types, borrow-preserving invocation envelope, and direct workspace `tracing` instrumentation (omitting `Default` in production and adding zero per-function return wrapper structs):
//!   - `ChainCallParams { pub identifier: ChainIdentifier, pub endpoint_ordinal: ChainEndpointOrdinal, pub plan_params: ChainStagePlanParams, pub input_forms: ChainInputForms }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::ledger_views`] and [`crate::declaration`].
//!   - `ChainCallInput<'a>` (`Debug`, plus `PartialEq` and `Eq` under `#[cfg(any(test, feature = "test-support"))]`), covering the twelve post-admission `IChainPort` operations from [`crate::port`] over [`crate::ledger_views`] and [`crate::declaration`] and exposing `const fn operation(&self) -> ChainOperation` and `const fn primary_input_slot(&self) -> ChainInputSlot`:
//!     - Settlement-reference and zero-gas `BS36` authorization variants: `CurrentSettlementReference { target_tier: SettlementTierIdentifier }`, `InspectReferenceTier { checkpoint: SettlementReference, observed_now_unix_seconds: u64 }`, `EvaluateAuthorization { reference: SettlementReference, attempt_context: AttemptContext }`, and `EvaluateAuthorizationBatch { batch_request: AuthorizationEvaluationBatchRequest }`.
//!     - Deployment, locator, asset-supply, transition, grant-request, and account variants: `ReadDeploymentAndLocators { reference: SettlementReference, deployment_id: DeploymentId }`, `ReadAssetSupplyAndParameterSets { reference: SettlementReference, query: AssetLedgerQueryTarget }`, `ReadEntitlementTransitionsAndLocks { reference: SettlementReference, entitlement_contract: PrincipalId, entitlement_id: EntitlementId, target_interval: Option<IntervalIndex> }`, `ReadGrantRequestsBatch { include_closed_requests: bool, reference: SettlementReference, asset_root: MerkleRoot, requester_filter: Option<PrincipalId>, page_offset: u32, max_page_items: u16 }`, and `ReadAccountAndEnvelopeKeys { suite_filter: Option<CompatibilitySuiteId>, reference: SettlementReference, account_principal: PrincipalId }`.
//!     - Proof-verification, archive-recovery, and non-consuming borrow-capable resource-estimation variants: `VerifyStateAndEventProofs { reference: SettlementReference, state_slot_queries: Vec<StateProofSlotQuery>, event_log_queries: Vec<ReceiptEventFilterQuery>, supplied_proof_bundle: Option<VerifiedChainProofBundle> }`, `RecoverArchiveEnvelope { minimum_reference: Option<SettlementReference>, lookup_key: ArchiveEnvelopeLookupKey }`, and `EstimateFeeAndResources { input_form: ResourceEstimationInputForm, is_priced_settlement: bool, reference: SettlementReference, target: ResourceEstimationTarget<'a> }`.
//!   - `ChainInvocationEnvelope<'a>` (`Debug`, plus `PartialEq` and `Eq` under `#[cfg(any(test, feature = "test-support"))]`; `Fresh(Box<ChainCallInput<'a>>)`, `ResumeByKey`, exposing `const fn is_resume_by_key(&self) -> bool`) and `ChainCallPayload<'a> { pub observation_context: ChainReadObservationContext, pub envelope: ChainInvocationEnvelope<'a> }` (`Debug`, plus `PartialEq` and `Eq` under `#[cfg(any(test, feature = "test-support"))]`) over [`crate::ledger_views`] and [`boundary_wrappers::idempotency_primitives`].
//!   - `ChainCallOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`), wrapping the twelve post-admission `<Method>Output` structs from [`crate::port`] and exposing `const fn operation(&self) -> ChainOperation` and `const fn output_slot(&self) -> ChainOutputSlot` over [`crate::declaration`]:
//!     - Settlement, authorization, deployment, and asset variants: `CurrentSettlementReference(CurrentSettlementReferenceOutput)`, `InspectReferenceTier(InspectReferenceTierOutput)`, `EvaluateAuthorization(EvaluateAuthorizationOutput)`, `EvaluateAuthorizationBatch(EvaluateAuthorizationBatchOutput)`, `ReadDeploymentAndLocators(ReadDeploymentAndLocatorsOutput)`, and `ReadAssetSupplyAndParameterSets(ReadAssetSupplyAndParameterSetsOutput)`.
//!     - Transition, grant-request, account, proof, archive, and estimation variants: `ReadEntitlementTransitionsAndLocks(ReadEntitlementTransitionsAndLocksOutput)`, `ReadGrantRequestsBatch(ReadGrantRequestsBatchOutput)`, `ReadAccountAndEnvelopeKeys(ReadAccountAndEnvelopeKeysOutput)`, `VerifyStateAndEventProofs(VerifyStateAndEventProofsOutput)`, `RecoverArchiveEnvelope(RecoverArchiveEnvelopeOutput)`, and `EstimateFeeAndResources(EstimateFeeAndResourcesOutput)`.
//!   - Direct return, future, and function-pointer aliases: `ChainCallReturn = Result<ChainCallOutput, ChainError>` over [`crate::error`], `ChainCallFuture<'a> = Pin<Box<dyn Future<Output = ChainCallReturn> + Send + 'a>>`, and `CallChainFn = for<'a> fn(&'a ChainCallDeps, ChainCallParams, ChainCallPayload<'a>) -> ChainCallFuture<'a>`, implemented by the folder's sole production function `pub fn call_chain<'a>(deps: &'a ChainCallDeps, params: ChainCallParams, payload: ChainCallPayload<'a>) -> ChainCallFuture<'a>`.
//!   - Direct workspace `tracing` instrumentation under `CHAIN_CALL_SPAN_TARGET`:
//!     - Wraps every invocation in an async-aware `tracing` span recording `chain_identifier = params.identifier.name()`, `endpoint_ordinal = params.endpoint_ordinal.index()`, `operation = params.plan_params.operation().name()`, and correlation fields from `payload.observation_context.stage_idempotency_key()` (`Option<StageIdempotencyKey>`): when `Some(stage_key)`, records `has_stage_idempotency_key = true`, `scope_kind = stage_key.scope_kind().name()`, and secret-free lowercase hexadecimal `correlation_id` (`stage_key.correlation_id()`) and `stage_identity_digest` (`stage_key.stage_identity_digest()`); when `None`, records `has_stage_idempotency_key = false`, `scope_kind = params.plan_params.observation_correlation_scope().map_or("uncorrelated", ExecutionIdempotencyScopeKind::name)`, and `tracing::field::Empty` for `correlation_id` and `stage_identity_digest`.
//!     - Emits structured outcome events inside that span carrying monotonic telemetry `duration_micros: u64` (measured solely for write-only `tracing` telemetry without influencing any branch decision, return value, or error payload) alongside canonical `name()` spellings and closed form descriptors (`ChainDisposition::name`, `ChainRefusalKind::name`, `ChainReceiptSlot::slot_name`, `ChainSafeRecoveryAction::name`) with zero raw secret bytes, zero uninjected OS clock reads in decision or return paths, and zero lock guards across `.await`.
//!     - Captures and asserts spans and outcome events in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]`, `features = ["test-support"]`) with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, and zero capture-serialization locks (`XA-06@v2`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, builders, function mocks, multi-sample seeded call-input generators, and reusable four-slot producer and consumer contract test runners in `mock.rs`:
//!   - Handed-handle and `Option`-override builders (`#[derive(Default)]` on every `*Overrides` struct, omitting ad-hoc suffixes):
//!     - `ChainEndpointOrdinalConstructorParamsOverrides` + `build_chain_endpoint_ordinal_constructor_params` + `build_chain_endpoint_ordinal`, `ChainRegisteredEndpointConstructorParamsOverrides` + `build_chain_registered_endpoint_constructor_params` + `build_chain_registered_endpoint` (each taking handed `port: Arc<dyn IChainPort>` ahead of `ChainRegisteredEndpointConstructorParamsOverrides` because `chain-port/port_substitute` sits downstream of `chain-port/call`), and `ChainCallDepsConstructorParamsOverrides` + `build_chain_call_deps_constructor_params` + `build_chain_call_deps` (each taking handed `endpoints: Vec<ChainRegisteredEndpoint>` ahead of `ChainCallDepsConstructorParamsOverrides`).
//!     - `ChainCallParamsOverrides` + `build_chain_call_params` and `ChainCallPayloadOverrides` + `build_chain_call_payload` (taking handed `envelope: ChainInvocationEnvelope<'a>` ahead of `overrides` so borrowed `ResourceEstimationTarget<'a>` targets compose without lifetime-erasing copies) across `ChainIdentifier::Base` and `ChainIdentifier::ChainPq`, paired with standalone function mock `mock_call_chain` matching `CallChainFn` with zero extra parameters or hidden call-recording state.
//!   - Multi-sample seeded `proptest` valid and shrinking malformed call-input generators with persisted minimal regression fixtures replayed ahead of seeded generation:
//!     - `OwnedChainCallSample` (owning single-use `SignedIntentProduct` and `ClaimVoucherProduct` fixtures alongside the remaining eleven post-admission call inputs and materializing shared `&SignedIntentProduct` / `&ClaimVoucherProduct` borrows at invocation time), `ChainCallRegressionFixture` (`Clone`, `Debug`, `PartialEq`, `Eq`; `ChainCallRegressionFixtureOverrides`, `build_chain_call_regression_fixture`), and `persisted_chain_call_regression_fixtures() -> Vec<ChainCallRegressionFixture>`.
//!     - `arb_valid_chain_call_sample(identifier: ChainIdentifier, operation: ChainOperation)` and `arb_malformed_chain_call_sample(identifier: ChainIdentifier, operation: ChainOperation)` composing the multi-sample valid (`arb_*`) and shrinking malformed-encoding (`arb_malformed_*`) strategies across [`crate::ledger_views`], [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   - Closed contract-runner identifiers and secret-free contract failure error (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `ChainContractRunnerSuite` (`Copy`, `PartialOrd`, `Ord`, `Hash`; `ChainContractRunnerSuiteAdmissionReturn = Result<ChainContractRunnerSuite, ChainCallDepsBuildError>`; `ProducerEmission` `"producer_emission"` at `1_u8`, `ConsumerBoundary` `"consumer_boundary"` at `2_u8`) and `ChainContractVerificationCategory` (`Copy`, `PartialOrd`, `Ord`, `Hash`; `ChainContractVerificationCategoryAdmissionReturn = Result<ChainContractVerificationCategory, ChainCallDepsBuildError>`; `AcceptedFormExecution` at `1_u8`, `UnacceptedDescriptorRejection` at `2_u8`, `DeclaredBoundInclusivePass` at `3_u8`, `OutOfBoundsAdjacentRejection` at `4_u8`, `MalformedEncodingValueRefusal` at `5_u8`), each exposing `ALL`, `name`, `wire_code`, `try_from_name` (`TryFrom<&str>`), and `try_from_wire_code` (`TryFrom<u8>`).
//!     - `ChainContractFailure` (`Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes):
//!       - Precondition, endpoint-selection, and acceptance variants: `EmptyOperationCoverage`, `PreFoldOperationDisallowed { operation: ChainOperation }`, `ZeroSeededCaseCount`, `UnconfiguredTargetEndpoint { identifier: ChainIdentifier, endpoint_ordinal: ChainEndpointOrdinal }`, and `AcceptanceComputationFailed { operation: ChainOperation, refusal: ChainCompositionRefusal }`.
//!       - Producer-emission and consumer-boundary variants: `AcceptedSampleRejected { category: ChainContractVerificationCategory, operation: ChainOperation, disposition: ChainDisposition }`, `EmittedOutputViolatedForm { operation: ChainOperation, output_slot: ChainOutputSlot }`, `UnacceptedDescriptorPermitted { operation: ChainOperation, slot: ChainReceiptSlot }`, `BoundaryViolationPermitted { operation: ChainOperation, slot: ChainReceiptSlot }`, and `MalformedSampleMisclassified { operation: ChainOperation, actual_disposition: Option<ChainDisposition> }`.
//!   - Reusable four-slot producer-contract test runner (`run_chain_producer_contract` matching `RunChainProducerContractFn = for<'a> fn(&'a ChainProducerContractDeps, ChainProducerContractParams, ChainProducerContractPayload) -> ChainProducerContractFuture<'a>`, `mock_run_chain_producer_contract`, and `*Overrides` + `build_*` builders with handed `ChainCallDeps` on `build_chain_producer_contract_deps`):
//!     `ChainProducerContractDeps { pub call_deps: ChainCallDeps }`, `ChainProducerContractParams { pub identifier: ChainIdentifier, pub endpoint_ordinal: ChainEndpointOrdinal, pub covered_operations: BTreeSet<ChainOperation>, pub seeded_cases_per_operation: u16, pub deterministic_seed: [u8; 32] }`, `ChainProducerContractPayload { pub regression_fixtures: Vec<ChainCallRegressionFixture> }`, `ChainProducerContractSummary { pub identifier: ChainIdentifier, pub operations_verified: usize, pub emitted_outputs_verified: usize }`, `ChainProducerContractReturn = Result<ChainProducerContractSummary, ChainContractFailure>`, and `ChainProducerContractFuture<'a> = Pin<Box<dyn Future<Output = ChainProducerContractReturn> + Send + 'a>>`.
//!   - Reusable four-slot consumer-contract test runner (`run_chain_consumer_contract` matching `RunChainConsumerContractFn = for<'a> fn(&'a ChainConsumerContractDeps, ChainConsumerContractParams, ChainConsumerContractPayload) -> ChainConsumerContractFuture<'a>`, `mock_run_chain_consumer_contract`, and `*Overrides` + `build_*` builders with handed `ChainCallDeps` on `build_chain_consumer_contract_deps`):
//!     `ChainConsumerContractDeps { pub call_deps: ChainCallDeps }`, `ChainConsumerContractParams { pub identifier: ChainIdentifier, pub endpoint_ordinal: ChainEndpointOrdinal, pub covered_operations: BTreeSet<ChainOperation>, pub seeded_cases_per_operation: u16, pub deterministic_seed: [u8; 32] }`, `ChainConsumerContractPayload { pub regression_fixtures: Vec<ChainCallRegressionFixture> }`, `ChainConsumerContractSummary { pub identifier: ChainIdentifier, pub accepted_cases_verified: usize, pub descriptor_refusals_verified: usize, pub boundary_pairs_verified: usize, pub malformed_value_refusals_verified: usize }`, `ChainConsumerContractReturn = Result<ChainConsumerContractSummary, ChainContractFailure>`, and `ChainConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = ChainConsumerContractReturn> + Send + 'a>>`.
//!
//! Branches (closed-set ordering, identifier spellings and wire codes, boundary admissions, and input/envelope/output operation projections):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `ChainCallDomain` (plus `#[cfg(any(test, feature = "test-support"))]` `ChainContractRunnerSuite` and `ChainContractVerificationCategory`), `ChainEndpointOrdinal` values across `0..MAX_CONFIGURED_ENDPOINTS_PER_CHAIN`, and `ChainCallParams` bundles are compared via `PartialOrd` / `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every `ALL` slice in strictly ascending declaration and nonzero `wire_code` order and orders `ChainEndpointOrdinal` strictly by ascending zero-based `u8` ordinal with zero hand-written `Ord` implementations.
//!   Dependency: `Ord::cmp`, `ChainCallDomain::wire_code`, and `ChainEndpointOrdinal::index`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and `wire_code`, `BTreeSet` iteration reproduces `ALL`, and the `PRIMARY_CHAIN_ENDPOINT_INDEX` (`0_u8`) ordinal sorts ahead of all higher ordinals.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any closed variant of `ChainCallDomain` (`3` variants), or under `#[cfg(any(test, feature = "test-support"))]` `ChainContractRunnerSuite` (`2` variants) or `ChainContractVerificationCategory` (`5` variants), is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling or distinct nonzero `u8` wire code (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name: &str` matches one variant's canonical `name()` spelling in the target closed set's `ALL` slice.
//!   Decision: total scan over `ALL` locates the unique closed variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name: &str` matches no variant's `name()` spelling in `ALL` (including empty, uppercase, whitespace-padded, or unrecognized spellings).
//!   Decision: fails closed at the text intake boundary with the target closed set's `ChainCallDomain` without carrying raw untrusted strings in the error.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ChainCallDepsBuildError::UnknownDomainSpelling { domain })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` matches one nonzero `wire_code()` in the target closed set's `ALL` slice.
//!   Decision: exhaustive `match` admits the nonzero discriminant into its unique closed variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` is `0_u8` or exceeds the target closed set's declared nonzero range.
//!   Decision: rejects reserved zero and out-of-range discriminants fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ChainCallDepsBuildError::UnrecognizedWireTag { domain, wire_code })`.
//! - `BRANCH-INPUT-ENVELOPE-AND-OUTPUT-PROJECTIONS`:
//!   Condition: any twelve-variant `ChainCallInput<'a>` is queried via `operation(&self)` or `primary_input_slot(&self)`, `ChainInvocationEnvelope<'a>` is queried via `is_resume_by_key(&self)`, or any twelve-variant `ChainCallOutput` is queried via `operation(&self)` or `output_slot(&self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each post-admission variant bijectively to its `ChainOperation`, `ChainInputSlot` (projecting `AssetRootQuery` vs `AliasLookupQuery` from `AssetLedgerQueryTarget` on `ReadAssetSupplyAndParameterSets`), `bool` resume flag, or `ChainOutputSlot`.
//!   Dependency: `ChainOperation`, `ChainInputSlot`, `ChainOutputSlot`, and `AssetLedgerQueryTarget` from [`crate::declaration`] and [`crate::port`].
//!   Outcome: returns the exact `ChainOperation`, `ChainInputSlot`, `bool`, or `ChainOutputSlot`.
//!
//! Branches (`ChainEndpointOrdinal::try_new`, `ChainRegisteredEndpoint::try_new`, `ChainCallDeps::try_new`, endpoint projections, and `ChainCallDepsBuildError` diagnostics):
//! - `BRANCH-ENDPOINT-ORDINAL-OUT-OF-BOUNDS`:
//!   Condition: `ChainEndpointOrdinal::try_new(params)` receives `params.ordinal >= MAX_CONFIGURED_ENDPOINTS_PER_CHAIN` (`16_u8`).
//!   Decision: refuses out-of-range endpoint ordinals via `MAX_CONFIGURED_ENDPOINTS_PER_CHAIN.saturating_sub(1_u8)` before indexing endpoint tables (`XA-06`).
//!   Dependency: `u8::saturating_sub`.
//!   Outcome: returns `Err(ChainCallDepsBuildError::OrdinalExceedsCeiling { supplied_ordinal: params.ordinal, max_ordinal: 15_u8 })`.
//! - `BRANCH-ENDPOINT-ORDINAL-VALID-AND-PRIMARY`:
//!   Condition: `ChainEndpointOrdinal::try_new(params)` receives `params.ordinal < MAX_CONFIGURED_ENDPOINTS_PER_CHAIN` (including `PRIMARY_CHAIN_ENDPOINT_INDEX` `0_u8`) and is queried via `index(self)` and `as_usize(self)`.
//!   Decision: encapsulates the validated zero-based `u8` ordinal as `ChainEndpointOrdinal`'s sole constructor and converts to `usize` via exhaustive zero-based ordinal matching with zero `as` conversions.
//!   Dependency: none.
//!   Outcome: returns `Ok(ChainEndpointOrdinal)` (projecting `0_u8` on `PRIMARY_CHAIN_ENDPOINT_INDEX` via `index()` and `usize` via `as_usize()`).
//! - `BRANCH-REGISTERED-ENDPOINT-PRE-FOLD-ONLY-SCOPE-REFUSAL`:
//!   Condition: `ChainRegisteredEndpoint::try_new` receives a `ChainMemberDeclaration` whose `access_scope()` admits no post-admission `ChainOperation` (every `operation` in `ChainOperation::ALL` with `operation != ChainOperation::ReadServiceDeclaration` has `!params.declaration.access_scope().admits_operation(operation)`).
//!   Decision: refuses registering a pre-fold-only `ReadServiceDeclaration` reader handle into post-fold `ChainCallDeps` where `call_chain` dispatches only post-admission operations.
//!   Dependency: `ChainOperation::ALL`, `ChainAccessScope::admits_operation`, `ChainMemberDeclaration::access_scope`, and `ChainMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainCallDepsBuildError::PreFoldOnlyAccessScopeRejected { chain: params.declaration.identifier(), endpoint_ordinal: params.endpoint_ordinal })`.
//! - `BRANCH-REGISTERED-ENDPOINT-TRY-NEW-AND-METADATA-DEBUG`:
//!   Condition: `ChainRegisteredEndpoint::try_new` receives a `ChainMemberDeclaration` admitting at least one post-admission `ChainOperation` and `Arc<dyn IChainPort>`, and the resulting `ChainRegisteredEndpoint` is inspected via `endpoint_ordinal`, `chain_identifier`, `declaration`, or `Debug::fmt`.
//!   Decision: stores `port` privately inside `ChainRegisteredEndpoint`, projects `endpoint_ordinal`, `declaration.identifier()`, and `&declaration`, and formats only `(chain_identifier, endpoint_ordinal, access_scope)` in `Debug` without exposing `IChainPort`.
//!   Dependency: `ChainMemberDeclaration::identifier` and `ChainMemberDeclaration::access_scope` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainRegisteredEndpoint)` and renders adapter-free diagnostic metadata.
//! - `BRANCH-CALL-DEPS-EMPTY-OR-LIMIT-REFUSAL`:
//!   Condition: `ChainCallDeps::try_new` receives `params.endpoints.is_empty()`, or grouping endpoints by `chain_identifier()` yields a per-chain bucket whose length exceeds `usize::from(MAX_CONFIGURED_ENDPOINTS_PER_CHAIN)`.
//!   Decision: refuses empty dependency tables and unbounded per-chain RPC endpoint lists ahead of quorum fan-out (`XA-06`).
//!   Dependency: `ChainRegisteredEndpoint::chain_identifier` and `usize::from`.
//!   Outcome: returns `Err(ChainCallDepsBuildError::EmptyEndpointTable)` or `Err(ChainCallDepsBuildError::ChainEndpointLimitExceeded { chain, actual_count, max_count: MAX_CONFIGURED_ENDPOINTS_PER_CHAIN })`.
//! - `BRANCH-CALL-DEPS-ORDINAL-SEQUENCE-OR-CHAIN-BINDING-REFUSAL`:
//!   Condition: `params.endpoints` is non-empty and within `MAX_CONFIGURED_ENDPOINTS_PER_CHAIN` per chain, and within any `ChainIdentifier` bucket sorted by `endpoint_ordinal` an entry's `endpoint_ordinal.index()` differs from its checked zero-based position (gap or duplicate) or disagrees with ordinal `0`'s `service_capabilities()` in `caip2_chain_id()`, `registry_contract()`, or `adapter_registry_contract()`.
//!   Decision: refuses gapped, duplicate, or chain-ID/contract-divergent endpoint pools so `chain-port/quorum_view` `2-of-3` aggregation always targets a uniform chain and contract deployment (`XA-06`).
//!   Dependency: `ChainMemberDeclaration::service_capabilities` and `ChainServiceCapabilities` accessors from [`crate::declaration`], plus `u8::saturating_add`.
//!   Outcome: returns `Err(ChainCallDepsBuildError::NonContiguousOrdinalSequence { chain, expected_ordinal, actual_ordinal })` or `Err(ChainCallDepsBuildError::MismatchedEndpointChainBinding { chain, offending_ordinal })`.
//! - `BRANCH-CALL-DEPS-TRY-NEW-AND-PROJECTIONS`:
//!   Condition: `ChainCallDeps::try_new` receives `1..=16` contiguous zero-based endpoints per configured `ChainIdentifier` (`Base` and/or `ChainPq`) with uniform chain and registry bindings, and `ChainCallDeps` is queried via `has_chain`, `configured_endpoint_count`, `endpoint_ordinals`, `endpoint_declaration`, or `Debug::fmt`.
//!   Decision: stores the ordered `BTreeMap<ChainIdentifier, Vec<ChainRegisteredEndpoint>>` privately, returns `0_u8` / empty `Vec` / `None` for unconfigured chains or ordinals and exact counts, ordered `Vec<ChainEndpointOrdinal>`, and `Some(&ChainMemberDeclaration)` for configured entries without exposing `&dyn IChainPort` (`XA-06`).
//!   Dependency: `BTreeMap::get` and `u8::try_from`.
//!   Outcome: returns `Ok(ChainCallDeps)` and the exact projected `bool`, `u8`, `Vec<ChainEndpointOrdinal>`, `Option<&ChainMemberDeclaration>`, or adapter-free `std::fmt::Result`.
//! - `BRANCH-DEPS-BUILD-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any `ChainCallDepsBuildError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats secret-free diagnostics from canonical `ChainCallDomain::name`, `ChainIdentifier::name`, and scalar bounds and returns `None` from `Error::source`.
//!   Dependency: `ChainCallDomain::name` and `ChainIdentifier::name` from [`crate::ledger_views`].
//!   Outcome: writes a secret-free diagnostic (`std::fmt::Result`) or returns `None`.
//!
//! Branches (`call_chain` common pre-dispatch gates, pre-decode `accept_chain` enforcement, and intact adapter `ChainError` propagation):
//! - `BRANCH-CALL-UNSELECTED-CHAIN-OR-ENDPOINT@v2`:
//!   Condition: `deps` holds no registered endpoint for `(params.identifier, params.endpoint_ordinal)` (either `params.identifier` is absent from `deps` or `params.endpoint_ordinal.as_usize()` reaches or exceeds the configured endpoint count for `params.identifier`).
//!   Decision: refuses unconfigured chain or out-of-range endpoint selection fail-closed inside the `CHAIN_CALL_SPAN_TARGET` `tracing` span without touching any adapter (`XA-06@v2`).
//!   Dependency: `ChainCallDeps` private endpoint lookup, `ChainEndpointOrdinal::as_usize`, `ChainStagePlanParams::operation` from [`crate::declaration`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal`, `member: None`, `ChainRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, `operation: params.plan_params.operation()`, and `Some(payload.observation_context)`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` capturing the secret-free `CHAIN_CALL_SPAN_TARGET` span and structured refusal event (`XA-06@v2`).
//! - `BRANCH-CALL-PRE-FOLD-SERVICE-DECLARATION-OPERATION-REFUSED`:
//!   Condition: `(params.identifier, params.endpoint_ordinal)` resolves a registered endpoint, and `params.plan_params.operation() == ChainOperation::ReadServiceDeclaration` or `params.input_forms.operation() == ChainOperation::ReadServiceDeclaration`.
//!   Decision: refuses pre-fold `ReadServiceDeclaration` at the post-admission family call boundary without invoking `IChainPort::read_service_declaration`, preserving strict separation between pre-fold `ServiceDeclarationRefusal` and post-admission `ChainError`.
//!   Dependency: `ChainStagePlanParams::operation` and `ChainInputForms::operation` from [`crate::declaration`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal`, `member: Some(params.identifier)`, `operation: ChainOperation::ReadServiceDeclaration`, and `ChainRefusalDetail::ReceiptFormRefusal { slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier), declaration_error: None }`.
//! - `BRANCH-CALL-RESUME-BY-KEY-REFUSED-ON-READ-ONLY-PORT`:
//!   Condition: `(params.identifier, params.endpoint_ordinal)` resolves a registered endpoint for a post-admission operation, and `payload.envelope` is `ChainInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption on read-only `chain-port` (`performs_irreversible_effect() == false`, zero durable idempotency store, and `consumes_single_use_input() == false` across every `ChainInputSlot`) without invoking `IChainPort`.
//!   Dependency: `ChainStagePlanParams::operation` and `ChainMemberDeclaration::operation_declaration` from [`crate::declaration`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal`, `member: Some(params.identifier)`, `operation: params.plan_params.operation()`, and `ChainRefusalDetail::ReceiptFormRefusal { slot: ChainReceiptSlot::Input(expected_input_slot), declaration_error: None }`.
//! - `BRANCH-CALL-OPERATION-OR-RECEIVED-FORM-DESCRIPTOR-MISMATCH`:
//!   Condition: `payload.envelope` is `ChainInvocationEnvelope::Fresh(input)`, and `input.operation() != params.plan_params.operation()`, `params.input_forms.operation() != params.plan_params.operation()`, `payload.observation_context.settlement_reference().chain_identifier() != params.identifier`, or `(payload.observation_context.stage_idempotency_key(), params.plan_params.observation_correlation_scope())` disagrees (`None` when `observation_correlation_scope()` is `Some(_)`, or `Some(stage_key)` with `stage_key.scope_kind() != IdempotencyScopeKind::SagaRun` disagreeing with `Some(expected_scope.into_scope_kind())`).
//!   This branch likewise selects when any inbound product wrapper's pre-decode `.form_descriptor()` / `.form()` (or `AssetLedgerQueryTarget` variant versus `uses_alias_lookup`, or `EstimateFeeAndResources` `input_form` and `ResourceEstimationTarget` variant versus `EstimateFeeAndResourcesInputForms::target_form`) disagrees with the descriptor declared in `params.input_forms`.
//!   Decision: refuses mismatched operation variants, mismatched observation correlation scopes, or unaligned received wrapper form descriptors ahead of `accept_chain` and byte decoding while leaving any borrowed `&'a SignedIntentProduct` or `&'a ClaimVoucherProduct` unconsumed.
//!   Dependency: `ChainCallInput::{operation, primary_input_slot}`, `ChainReadObservationContext::{settlement_reference, stage_idempotency_key}` from [`crate::ledger_views`], `ChainStagePlanParams::{operation, observation_correlation_scope}` and `ChainInputForms::operation` from [`crate::declaration`], `StageIdempotencyKey::scope_kind` and `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], pre-decode wrapper `form_descriptor` / `form` accessors across `protocol_products`, and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal`, `member: Some(params.identifier)`, and `ChainRefusalDetail::ReceiptFormRefusal { slot: ChainReceiptSlot::Input(input.primary_input_slot()), declaration_error: None }`.
//! - `BRANCH-CALL-BORROWED-SINGLE-USE-INSPECTION-REFUSED`:
//!   Condition: `input` is `ChainCallInput::EstimateFeeAndResources` carrying `ResourceEstimationTarget::SignedIntentBorrow { signed_intent }` or `ResourceEstimationTarget::ClaimVoucherBorrow { claim_voucher }`, and non-consuming `expose_for_custody()` returns `Err(_)` (such as a `SecretCustodyClass::MemoryOnly` wrapper) or borrows fewer than `MIN_SINGLE_USE_BYTE_LENGTH` bytes.
//!   Decision: refuses secret-memory-only or uninspectable single-use custody on public estimation slots ahead of `accept_chain` and `decode_receipt` without consuming `signed_intent` or `claim_voucher` (deriving `ChainSingleUseInspection::BorrowedReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped { material_kind, declared_byte_length })` when inspectable and `ChainSingleUseInspection::FoldDeclarationOnly` on non-borrowing calls).
//!   Dependency: `SignedIntentProduct::expose_for_custody` and `ClaimVoucherProduct::expose_for_custody` from [`protocol_products::intent_and_voucher_forms`], `SingleUseFormDescriptor`, `PublicSingleUseMaterialKind`, and `MIN_SINGLE_USE_BYTE_LENGTH` from [`boundary_wrappers::single_use_wrapper`], `ChainSingleUseInspection` from [`crate::acceptance`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal`, `member: Some(params.identifier)`, and `ChainRefusalDetail::ReceiptFormRefusal { slot: ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget), declaration_error: None }`.
//! - `BRANCH-CALL-PRE-DECODE-ACCEPTANCE-SCOPE-VIOLATION`:
//!   Condition: pre-decode `accept_chain` runs with `execution_scope = payload.observation_context.stage_idempotency_key().map_or(IdempotencyScopeKind::StageExecution, |key| key.scope_kind())` and `OutputSlotCustodyMode::PublicMultiUse`, and returns `ArchiveReadPermissionDenied`, `HolderScopeWideningRefused { operation, .. }` where `!endpoint.declaration().access_scope().admits_operation(operation)`, or `AliasNamespaceScopeDenied` where `input` carries `AssetLedgerQueryTarget::AliasKey { namespace, .. }` with `!endpoint.declaration().access_scope().admits_namespace(namespace)`.
//!   Decision: constructs a `ChainVerifiedScopeRejection` (`ArchiveHistoryDisabled`, `DisallowedOperation(operation)`, or `DisallowedNamespace(namespace.clone())`) against `active_scope = endpoint.declaration().access_scope().clone()` and maps the holder least-authority rejection onto `ChainRefusalDetail::AccessScopeViolation` before payload decoding or RPC execution.
//!   Dependency: `accept_chain` and `ChainCompositionRefusal` from [`crate::acceptance`], `ChainReadObservationContext::stage_idempotency_key` from [`crate::ledger_views`], `ChainAccessScope` predicates from [`crate::declaration`], `StageIdempotencyKey::scope_kind`, `IdempotencyScopeKind`, and `OutputSlotCustodyMode::PublicMultiUse` from [`boundary_wrappers::idempotency_primitives`], and `ChainVerifiedScopeRejection::try_new` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal`, `member: Some(params.identifier)`, and `ChainRefusalDetail::AccessScopeViolation { active_scope, target }`.
//! - `BRANCH-CALL-PRE-DECODE-ACCEPTANCE-FORM-REFUSAL`:
//!   Condition: pre-decode `accept_chain` returns any other `Err(ChainCompositionRefusal)`, including plan-level subscope widening (`HolderScopeWideningRefused` when `active_scope.admits_operation(operation)` holds, or `AliasNamespaceScopeDenied` without a runtime `AliasKey` rejected by `active_scope`) and all remaining thirty-four committed `ChainCompositionRefusal` variants in [`crate::acceptance`].
//!   Decision: maps `ChainCompositionRefusal` deterministically onto `ChainRefusalDetail::ReceiptFormRefusal { slot, declaration_error: None }` without decoding payloads or consuming borrowed single-use wrappers:
//!   plan-level `HolderScopeWideningRefused` and `AliasNamespaceScopeDenied` map to `ChainReceiptSlot::CrossSlot(ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets)`;
//!   `SelectedChainDisagreement`, `InputChainDisagreement`, `ChainFormsMemberDisagreement`, `ChainFormsDeclaration`, `ChainFormsAlignmentRefused`, `WordLayoutConflict`, `PrincipalWidthConflict`, and `EntitlementWidthConflict` map to `ChainReceiptSlot::CrossSlot(ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth)`;
//!   `PricedDeploymentRequiresSoftOrHigherTier` maps to `ChainReceiptSlot::CrossSlot(ChainCrossSlotRelation::PricedDeploymentRequiresSoftOrHigherTier)`, `InadmissibleHashCardPolicy` to `ChainReceiptSlot::CrossSlot(ChainCrossSlotRelation::BaseRestrictsToPublicOrProjectDogfoodPolicy)`, `InadmissibleProofTransportOperation` to `ChainReceiptSlot::CrossSlot(ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs)`, `InadmissibleArchiveEnvelopeSourceOrForm` to `ChainReceiptSlot::CrossSlot(ChainCrossSlotRelation::RecoveredEnvelopeRestrictsToRecipientDeliveryRole)`, and `InadmissibleReadOnlyOutputCustody` to `ChainReceiptSlot::Output(expected_output_slot)`;
//!   and `UnknownIdentifierName`, `UnknownWireCode`, `OperationSlotDisagreement`, `DisallowedSagaRunExecutionScope`, `TlsTransportProfileDisagreement`, `InsufficientSettlementTier`, `UnsupportedServiceContentTermsForm`, `UnsupportedServicePaymentAssetForm`, `UnsupportedServiceVerifierForm`, `UnsupportedDeliveryStatementVersion`, `IncompatibleSuiteOrReleaseCapability`, `InadmissibleCommitmentScheme`, `InadmissibleMerkleCommitmentForm`, `InadmissibleSwarmLocatorForm`, `InadmissibleKeyOrAnchorCommitmentForm`, `InadmissibleEnvelopeOrPopForm`, `IncompatibleDeliveryStatementCollaborators`, `PlanExpectationViolated`, `UnexpectedSingleUseWrapper`, `SecretMaterialOnPublicChainSlot`, and `InadmissibleSingleUsePublicForm` map to `ChainReceiptSlot::Input(input.primary_input_slot())`.
//!   Dependency: `accept_chain` and `ChainCompositionRefusal` from [`crate::acceptance`], `ChainCrossSlotRelation` from [`crate::declaration`], and `ChainReceiptSlot` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal`, `member: Some(params.identifier)`, and `ChainRefusalDetail::ReceiptFormRefusal { slot, declaration_error: None }`.
//! - `BRANCH-CALL-ADAPTER-ERROR-SURFACED-INTACT@v2`:
//!   Condition: pre-decode `accept_chain` and pre-dispatch receipt-decoder and least-authority checks succeed, and the selected `IChainPort` method future resolves to `Err(adapter_error)`.
//!   Decision: surfaces `adapter_error: ChainError` intact and unaltered without wrapping, coercing, or erasing its `ChainDisposition`, opaque `MemberSource` downcasting, `ChainRefusalDetail` (including `QuorumVerification`), `ChainReadObservationContext`, or `ChainRecoveredSingleUseInput` entries (`XA-06@v2`), emitting a secret-free structured refusal event in the active `tracing` span.
//!   Dependency: `IChainPort` from [`crate::port`] and `ChainError` accessors from [`crate::error`].
//!   Outcome: returns `Err(adapter_error)` unchanged, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` capturing the secret-free `CHAIN_CALL_SPAN_TARGET` span and structured refusal event (`XA-06@v2`).
//!
//! Branches (`call_chain` for settlement references, tier inspection, single and batch `BS36` authorization, deployment and `BS20` locators, and `R10` asset supply and parameter sets):
//! - `BRANCH-CALL-SETTLEMENT-REFERENCE-PRE-OR-POST-REFUSAL`:
//!   Condition: `input` selects `CurrentSettlementReference` or `InspectReferenceTier` after passing pre-decode `accept_chain`, and either pre-dispatch validation fails (`checkpoint` disagrees with `params.identifier` or `service_capabilities().caip2_chain_id().chain_id()`, violates `minimum_settlement_tier()` or `validate_for_deployment_pricing`, or fails `SettlementReference::age_seconds_at(observed_now_unix_seconds)` on a backward clock) or the adapter's returned `SettlementReference`, `ReferenceTierInspectionView`, or `replacement_reference` violates chain identity, `target_tier`, `minimum_settlement_tier()`, pricing-tier floor, `age_seconds_at` parity, `has_reached_hard_destruction_tier()` on `hard_destruction_reference()`, or distinct non-contradictory reorg replacement (`LC-04`, `XA-06`).
//!   Decision: refuses under-tiered, wrong-chain, backward-clock, or contradictory settlement reference records fail-closed as `ReceiptFormRefusal`.
//!   Dependency: `SettlementReference` (`age_seconds_at`, `satisfies_minimum_tier`, `has_reached_hard_destruction_tier`) and `ReferenceTierInspectionView` from [`crate::ledger_views`], `ChainStagePlanParams` and `ChainServiceCapabilities` from [`crate::declaration`], `SettlementTierIdentifier::validate_for_deployment_pricing` from [`protocol_products::deployment_identity`], `IChainPort::{current_settlement_reference, inspect_reference_tier}` from [`crate::port`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `ChainRefusalDetail::ReceiptFormRefusal`.
//! - `BRANCH-CALL-SETTLEMENT-REFERENCE-AND-INSPECT-SUCCESS@v2`:
//!   Condition: `CurrentSettlementReference` or `InspectReferenceTier` passes pre-decode `accept_chain` and pre-dispatch reference and `SettlementReference::age_seconds_at` checks, and `IChainPort::current_settlement_reference` or `IChainPort::inspect_reference_tier` resolves to a chain-matched, tier- and pricing-compliant output (`LC-04`, `XA-06@v2`).
//!   Decision: emits a secret-free completion event in the `CHAIN_CALL_SPAN_TARGET` span and returns the verified output.
//!   Dependency: `IChainPort::{current_settlement_reference, inspect_reference_tier}` from [`crate::port`] and `SettlementReference` and `ReferenceTierInspectionView` accessors from [`crate::ledger_views`].
//!   Outcome: returns `Ok(ChainCallOutput::CurrentSettlementReference(output))` or `Ok(ChainCallOutput::InspectReferenceTier(output))`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` capturing the secret-free `CHAIN_CALL_SPAN_TARGET` span and structured completion event (`XA-06@v2`).
//! - `BRANCH-CALL-AUTHORIZATION-SCOPE-DECODE-OR-OUTPUT-REFUSAL`:
//!   Condition: `input` selects `EvaluateAuthorization` or `EvaluateAuthorizationBatch` after passing pre-decode `accept_chain`, and holder `ChainAccessScope::admits_contract` rejects any `entitlement_contract`, any `AttemptContext` wrapper fails `decode_receipt` (`DeploymentId`, `PrincipalId`, `EntitlementId`, `IntervalIndex`, or `HandshakeKeyCommitment`), `reference` (or item `settlement_reference()`) fails chain/tier/pricing floors, or `batch_request.max_page_items()` / `contexts().len()` lies outside `1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` (`1..=256`).
//!   This branch likewise selects when the returned `AuthorizationItemEvaluation` or `AuthorizationBatchPageView` violates complete `AttemptContext` preservation (`LC-06`), `AuthorizationEvaluationOutcome` invariants (single-asset `LC-02` binding, `active_interval == attempt_context.credential_interval()` and non-zero `recorded_envelope_digest` on `Authorized` `LC-11`, `Soft`+ priced tier on `PendingSettlement` `LC-04`, `LC-12`/`LC-13` denial fidelity), `state_proof()` chain parity, or checked `page_offset + evaluations.len() <= total_requested_items` non-cycling `next_page_offset()` pagination (`LC-06`, `BS36`).
//!   Decision: returns `AccessScopeViolation` (`DisallowedContract`) on out-of-scope contract targets ahead of RPC dispatch, or `ReceiptFormRefusal` on malformed inputs or broadened, mismatched-context, or mis-paginated authorization outputs (`LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`).
//!   Dependency: `ChainAccessScope::admits_contract` from [`crate::declaration`], `AttemptContext`, `AuthorizationEvaluationBatchRequest`, `AuthorizationItemEvaluation`, `AuthorizationEvaluationOutcome`, `AuthorizationBatchPageView`, and `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` from [`crate::ledger_views`], `decode_receipt` across [`protocol_products::deployment_identity`] and [`protocol_products::key_commitment`], `IChainPort::{evaluate_authorization, evaluate_authorization_batch}` from [`crate::port`], and `ChainVerifiedScopeRejection::try_new` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `AccessScopeViolation` or `ReceiptFormRefusal`.
//! - `BRANCH-CALL-AUTHORIZATION-SINGLE-AND-BATCH-SUCCESS`:
//!   Condition: `EvaluateAuthorization` or `EvaluateAuthorizationBatch` passes pre-decode `accept_chain`, contract scope, pagination bounds (`1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS`), and `decode_receipt` checks, and `IChainPort::evaluate_authorization` or `IChainPort::evaluate_authorization_batch` resolves to zero-gas, zero-session-lock three-state (`Authorized`, `PendingSettlement`, `Denied`) `AuthorizationItemEvaluation` / `AuthorizationBatchPageView` outputs preserving every `AttemptContext` (`LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `XA-06`, `BS36`).
//!   Decision: confirms single-asset binding, settlement-tier floors, non-zero envelope recording, and checked integer-offset pagination and wraps the verified output in `ChainCallOutput`.
//!   Dependency: `IChainPort::{evaluate_authorization, evaluate_authorization_batch}` from [`crate::port`] and `AuthorizationItemEvaluation` and `AuthorizationBatchPageView` accessors from [`crate::ledger_views`].
//!   Outcome: returns `Ok(ChainCallOutput::EvaluateAuthorization(output))` or `Ok(ChainCallOutput::EvaluateAuthorizationBatch(output))`.
//! - `BRANCH-CALL-DEPLOYMENT-AND-LOCATORS-DECODE-OR-POLICY-REFUSAL`:
//!   Condition: `input` selects `ReadDeploymentAndLocators` after passing pre-decode `accept_chain`, and pre-dispatch `reference` or `DeploymentId::decode_receipt` fails, or the returned `DeploymentLedgerRecordView` disagrees with `(reference, deployment_id)` (`FF-04`), violates `ChainIdentifier::admits_base_catalog_pricing` or `ChainServiceCapabilities::admits_hash_card_form` (`Base` `$0.00` public/dogfood policy `LC-03`) or `min_settlement_tier()` pricing floor (`LC-04`), or fails `CompatibilityStatementProduct::decode_receipt`, `DeploymentHashCardProduct::decode_receipt`, `ContentTermsProduct::decode_receipt` (`LI-01`), `PieceGeometryProduct::decode_receipt`, or `SwarmLocatorProduct::decode_receipt` across `locators_view().ciphertext_locators()` and every live `ParameterSetDigest` `DeploymentSidecarLocatorEntry` in `locators_view().sidecar_locators()` (`LC-09`, `BS20`).
//!   Decision: refuses malformed `DeploymentId` inputs or non-conforming deployment, compatibility-statement, hash-card, content-terms, geometry, or locator outputs as `ReceiptFormRefusal`.
//!   Dependency: `DeploymentId::decode_receipt` and `ContentTermsProduct::decode_receipt` from [`protocol_products::deployment_identity`], `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`], `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `CompatibilityStatementProduct::decode_receipt` and `DeploymentHashCardProduct::decode_receipt` from [`protocol_products::compatibility_suite`], `DeploymentLedgerRecordView`, `DeploymentLocatorsView`, and `DeploymentSidecarLocatorEntry` from [`crate::ledger_views`], `ChainServiceCapabilities::admits_hash_card_form` from [`crate::declaration`], `IChainPort::read_deployment_and_locators` from [`crate::port`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `ChainRefusalDetail::ReceiptFormRefusal`.
//! - `BRANCH-CALL-DEPLOYMENT-AND-LOCATORS-SUCCESS`:
//!   Condition: `ReadDeploymentAndLocators` passes pre-decode `accept_chain` and `DeploymentId::decode_receipt`, and `IChainPort::read_deployment_and_locators` returns a `DeploymentLedgerRecordView` whose registry-assigned state-locked `DeploymentId` (`FF-04`), `CompatibilityStatementProduct`, `DeploymentHashCardProduct` (`LC-01`, `LC-03`), mandatory `ContentTermsProduct` (`LI-01`), `PieceGeometryProduct`, complete live parameter-set sidecar coverage (`LC-09`), and magnet-sufficient `DeploymentLocatorsView` `SwarmLocatorProduct`s (`BS20`, zero raw `ip:port` or static seeder snapshots) all pass `decode_receipt`.
//!   Decision: wraps the verified deployment and locator record in `ChainCallOutput`.
//!   Dependency: `IChainPort::read_deployment_and_locators` from [`crate::port`], `DeploymentLedgerRecordView` accessors from [`crate::ledger_views`], and `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::swarm_locators`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Ok(ChainCallOutput::ReadDeploymentAndLocators(output))`.
//! - `BRANCH-CALL-ASSET-SUPPLY-SCOPE-DECODE-OR-INVARIANT-REFUSAL`:
//!   Condition: `input` selects `ReadAssetSupplyAndParameterSets` after passing pre-decode `accept_chain`, and `AssetLedgerQueryTarget::AliasKey` violates holder `ChainAccessScope::admits_namespace(&namespace)`, non-whitespace printable-ASCII `MIN_ALIAS_NAMESPACE_BYTES..=MAX_ALIAS_NAMESPACE_BYTES` (`1..=128`), or `1..=MAX_ALIAS_OPAQUE_KEY_BYTES` (`1..=256`), `AssetLedgerQueryTarget::AssetRoot` violates `CtMerkle512_4kV1` or `MerkleRootProduct::decode_receipt`, or `reference` fails chain/tier/pricing floors.
//!   This branch likewise selects when the returned `AssetLedgerStateView` or `registered_deployments` mismatches `reference` (or queried `asset_root` / `deployment_ids()`), sets `supply_state().has_protocol_supply_cap() == true` (`R10`, while preserving discretionary `supply_state().minting_enabled()`), violates `EscrowAndClaimStateView` (`escrowed_at_zero_price()` on `FirstFinderEscrow` `LC-03`, `settled_claim_voucher_nonce()` `VoucherIdentifier` `LC-07`, and `InitialMlDsa87Anchor` `claimed_authority_pq_commitment()` `PqKeyCommitment::decode_receipt` when `claimed_from_escrow()` `LC-01`), or fails `authority_pq_commitment()` `PqKeyCommitment::decode_receipt`, `ContentTermsProduct::decode_receipt` (`LI-01`), strictly ascending append-only `AliasBindingRecordView` (`LC-01`, `LC-08`), `ParameterSetProduct::decode_receipt` / zero-live-entitlement `RetiredZeroLiveEntitlements` (`LC-08`, `LC-09`), or `DeploymentId::decode_receipt` (`FF-04`).
//!   Decision: returns `AccessScopeViolation` (`DisallowedNamespace`) when holder `access_scope` denies the alias namespace ahead of RPC dispatch, or `ReceiptFormRefusal` on query or output conformance violations (`LC-01`, `LC-03`, `LC-07`, `LC-08`, `LC-09`, `LI-01`, `FF-04`, `R10`).
//!   Dependency: `ChainAccessScope::admits_namespace`, `MIN_ALIAS_NAMESPACE_BYTES`, and `MAX_ALIAS_NAMESPACE_BYTES` from [`crate::declaration`], `AssetLedgerStateView`, `EntitlementSupplyStateView` (`has_protocol_supply_cap`, `minting_enabled`), `EscrowAndClaimStateView`, `AssetParameterSetRecordView`, `AliasBindingRecordView`, and `MAX_ALIAS_OPAQUE_KEY_BYTES` from [`crate::ledger_views`], `AssetLedgerQueryTarget` and `IChainPort::read_asset_supply_and_parameter_sets` from [`crate::port`], `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`], `ParameterSetProduct::decode_receipt` from [`protocol_products::credential_forms`], `DeploymentId::decode_receipt`, `PrincipalId::decode_receipt`, and `ContentTermsProduct::decode_receipt` from [`protocol_products::deployment_identity`], `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], and `ChainVerifiedScopeRejection::try_new` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `AccessScopeViolation` or `ReceiptFormRefusal`.
//! - `BRANCH-CALL-ASSET-SUPPLY-AND-PARAMETER-SETS-SUCCESS`:
//!   Condition: `ReadAssetSupplyAndParameterSets` passes pre-decode `accept_chain`, namespace scope, and query checks, and `IChainPort::read_asset_supply_and_parameter_sets` returns a valid `AssetLedgerStateView` and matching `registered_deployments` confirming dynamic post-registration unbounded supply (`!supply_state().has_protocol_supply_cap()` with discretionary `supply_state().minting_enabled()`, `R10`), append-only alias records (`LC-01`, `LC-08`), escrow and claim authority (`LC-03`, `LC-07`), mandatory `ContentTermsProduct` (`LI-01`), and live/retired parameter sets (`LC-09`, `FF-04`, `XA-06`).
//!   Decision: wraps the verified asset supply and parameter-set output in `ChainCallOutput`.
//!   Dependency: `IChainPort::read_asset_supply_and_parameter_sets` from [`crate::port`], `AssetLedgerStateView` and `EntitlementSupplyStateView` accessors from [`crate::ledger_views`], and `ParameterSetProduct::decode_receipt` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Ok(ChainCallOutput::ReadAssetSupplyAndParameterSets(output))`.
//!
//! Branches (`call_chain` for delivery-only transitions and locks, grant-request batches, account and PoP envelope keys, `< 4 KiB` state and event proofs, archive `E_n` recovery, and non-consuming resource estimation):
//! - `BRANCH-CALL-TRANSITIONS-AND-LOCKS-SCOPE-DECODE-OR-OUTPUT-REFUSAL`:
//!   Condition: `input` selects `ReadEntitlementTransitionsAndLocks` after passing pre-decode `accept_chain`, and holder `ChainAccessScope::admits_contract` rejects `entitlement_contract`, `reference` or `PrincipalId` / `EntitlementId` / `IntervalIndex` `decode_receipt` fails, or the returned `EntitlementIntervalStateView`, `PaymentLockStateView`, or `EntitlementTransitionRecordView` list disagrees with `(reference, entitlement_contract, entitlement_id)`.
//!   This branch likewise selects when `EntitlementIntervalStateView` or `EntitlementTransitionRecordView` violates single-asset binding (`LC-02`), `direct_transfer_and_approval_disabled() == true`, non-zero `recorded_envelope_digest()`, `reentrancy_guard_post_final_state() == true` (`LC-11`), service-admitted `VerifierForm` matching `statement_version()` (`LC-05`), `EnvelopePublicKeyProduct::decode_receipt`, `PaymentAssetId::decode_receipt` (`LC-10`), checked interval progression, `IntentCounter` `IntentNonce` (`LC-13`), or chain `unsigned_txid()` width.
//!   Decision: returns `AccessScopeViolation` (`DisallowedContract`) on out-of-scope contracts ahead of RPC dispatch, or `ReceiptFormRefusal` on malformed inputs or non-delivery/unguarded/envelopeless transition outputs (`LC-01`, `LC-02`, `LC-05`, `LC-10`, `LC-11`, `LC-13`).
//!   Dependency: `ChainAccessScope::admits_contract` and `ChainServiceCapabilities::admits_verifier_form` from [`crate::declaration`], `EntitlementIntervalStateView`, `PaymentLockStateView`, and `EntitlementTransitionRecordView` (`reentrancy_guard_post_final_state`) from [`crate::ledger_views`], `decode_receipt` across [`protocol_products::deployment_identity`] and [`protocol_products::envelope_and_pop_forms`], `VerifierForm::statement_version` from [`protocol_products::delivery_statements`], `IntentNonce::replay_mode` from [`protocol_products::intent_and_voucher_forms`], `IChainPort::read_entitlement_transitions_and_locks` from [`crate::port`], and `ChainVerifiedScopeRejection::try_new` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `AccessScopeViolation` or `ReceiptFormRefusal`.
//! - `BRANCH-CALL-TRANSITIONS-AND-LOCKS-SUCCESS`:
//!   Condition: `ReadEntitlementTransitionsAndLocks` passes pre-decode `accept_chain`, contract scope, and `decode_receipt` checks, and `IChainPort::read_entitlement_transitions_and_locks` returns valid single-asset `EntitlementIntervalStateView`, `CAIP-19` `PaymentLockStateView`, and delivery-only `EntitlementTransitionRecordView` records (`reentrancy_guard_post_final_state() == true`, `LC-01`, `LC-02`, `LC-05`, `LC-10`, `LC-11`, `XA-06`).
//!   Decision: wraps the verified transition and lock output in `ChainCallOutput`.
//!   Dependency: `IChainPort::read_entitlement_transitions_and_locks` from [`crate::port`] and `EntitlementIntervalStateView`, `PaymentLockStateView`, and `EntitlementTransitionRecordView` accessors from [`crate::ledger_views`].
//!   Outcome: returns `Ok(ChainCallOutput::ReadEntitlementTransitionsAndLocks(output))`.
//! - `BRANCH-CALL-GRANT-REQUESTS-BOUNDS-DECODE-OR-AUTHORITY-REFUSAL`:
//!   Condition: `input` selects `ReadGrantRequestsBatch` after passing pre-decode `accept_chain`, and `reference` fails chain/tier/pricing floors, `asset_root.scheme_id()` disagrees with `input_forms.asset_root_form.scheme_id()` (`CtMerkle512_4kV1` on `ChainPq`), `max_page_items` lies outside `1..=MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS` (`1..=256`), or `requester_filter` fails `PrincipalId::decode_receipt`.
//!   This branch likewise selects when the returned `GrantRequestBatchPageView` disagrees with `(reference, page_offset)`, exceeds `usize::from(max_page_items)`, violates checked `page_offset + requests.len() <= total_matching_requests` or non-cycling `next_page_offset()`, violates `state_proof()` chain parity, or carries any `GrantRequestRecordView` failing `asset_root` / `requester_filter` agreement, `PrincipalId::decode_receipt` / `EntitlementId::decode_receipt`, `GrantRequestStatus::OpenZeroAuthority` when `!include_closed_requests`, or `confers_decryption_authority() == false` (`LC-06`, `LC-12`).
//!   Decision: refuses out-of-bounds integer-offset pagination, cycling offsets, malformed requester filters, or grant requests claiming decryption authority as `ReceiptFormRefusal` (`LC-06`, `LC-12`).
//!   Dependency: `GrantRequestRecordView` (`confers_decryption_authority`), `GrantRequestBatchPageView`, `GrantRequestStatus`, and `MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS` from [`crate::ledger_views`], `PrincipalId::decode_receipt` and `EntitlementId::decode_receipt` from [`protocol_products::deployment_identity`], `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`], `IChainPort::read_grant_requests_batch` from [`crate::port`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `ChainRefusalDetail::ReceiptFormRefusal`.
//! - `BRANCH-CALL-GRANT-REQUESTS-BATCH-SUCCESS`:
//!   Condition: `ReadGrantRequestsBatch` passes pre-decode `accept_chain`, `1..=MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS` (`1..=256`) `max_page_items` bounds, and `decode_receipt` checks, and `IChainPort::read_grant_requests_batch` returns `0..=usize::from(max_page_items)` durable `GrantRequestRecordView` records with checked `page_offset` pagination and `confers_decryption_authority() == false` (`LC-06`, `LC-12`, `XA-06`).
//!   Decision: wraps the verified grant-request batch page in `ChainCallOutput`.
//!   Dependency: `IChainPort::read_grant_requests_batch` from [`crate::port`] and `GrantRequestBatchPageView` and `GrantRequestRecordView` accessors from [`crate::ledger_views`].
//!   Outcome: returns `Ok(ChainCallOutput::ReadGrantRequestsBatch(output))`.
//! - `BRANCH-CALL-ACCOUNT-AND-ENVELOPE-KEYS-DECODE-OR-POP-REFUSAL`:
//!   Condition: `input` selects `ReadAccountAndEnvelopeKeys` after passing pre-decode `accept_chain`, and `reference`, `account_principal.decode_receipt`, or optional `suite_filter.decode_receipt` fails, or the returned `ChainAccountStateView` disagrees with `(reference, account_principal)`, lacks `IntentCounter` `next_intent_nonce()`, valid `HandshakeKeyCommitment` / `PqKeyCommitment`, or `OnChainJcsDigest` `DidDocumentAnchor`, carries empty or classical-only-on-`ChainPq` `device_signers()` or lacks an active control-branch signer, or contains any `RegisteredEnvelopeKeyRecordView` failing `suite_filter`, `EnvelopePublicKeyProduct::decode_receipt`, `verified_pop_form() == output_forms.pop_statement_form` (`PopStatementFormDescriptor::from_algebra(envelope_algebra())`), or non-zero `public_key_digest()` (`LC-01`, `LC-08`, `LC-13`).
//!   Decision: refuses malformed account/suite inputs or unproven, pairwise, identity-element, or wrong-signer account outputs as `ReceiptFormRefusal`.
//!   Dependency: `ChainAccountStateView`, `AccountDeviceSignerEntry`, and `RegisteredEnvelopeKeyRecordView` (`verified_pop_form`) from [`crate::ledger_views`], `PrincipalId::decode_receipt` and `CompatibilitySuiteId::decode_receipt` from [`protocol_products::deployment_identity`], `HandshakeKeyCommitment::decode_receipt`, `PqKeyCommitment::decode_receipt`, `DidDocumentAnchor::decode_receipt`, and `SignatureSchemeId::{is_post_quantum_or_hybrid, has_pq_rotation_and_migration_authority}` from [`protocol_products::key_commitment`], `EnvelopePublicKeyProduct::decode_receipt` and `PopStatementFormDescriptor::from_algebra` from [`protocol_products::envelope_and_pop_forms`], `IntentNonce::replay_mode` from [`protocol_products::intent_and_voucher_forms`], `IChainPort::read_account_and_envelope_keys` from [`crate::port`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `ChainRefusalDetail::ReceiptFormRefusal`.
//! - `BRANCH-CALL-ACCOUNT-AND-ENVELOPE-KEYS-SUCCESS`:
//!   Condition: `ReadAccountAndEnvelopeKeys` passes pre-decode `accept_chain` and `decode_receipt` checks, and `IChainPort::read_account_and_envelope_keys` returns a valid `ChainAccountStateView` with `InitialMlDsa87Anchor` `PqKeyCommitment`, explicit `IntentNonce`, admitted `AccountDeviceSignerEntry` records, and PoP-verified recipient `RegisteredEnvelopeKeyRecordView` entries (`verified_pop_form()`, `LC-01`, `LC-08`, `LC-13`, `XA-06`).
//!   Decision: wraps the verified account and envelope-key state in `ChainCallOutput`.
//!   Dependency: `IChainPort::read_account_and_envelope_keys` from [`crate::port`] and `ChainAccountStateView` and `RegisteredEnvelopeKeyRecordView` accessors from [`crate::ledger_views`].
//!   Outcome: returns `Ok(ChainCallOutput::ReadAccountAndEnvelopeKeys(output))`.
//! - `BRANCH-CALL-PROOFS-SCOPE-BOUNDS-OR-CHAIN-REFUSAL`:
//!   Condition: `input` selects `VerifyStateAndEventProofs` after passing pre-decode `accept_chain`, and holder `ChainAccessScope::admits_contract` rejects any queried `account_principal` or `emitting_contract`, all query lists and `supplied_proof_bundle` are empty or exceed `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` (`256`), `state_slot_queries` is non-empty or `supplied_proof_bundle` is `Some` on `ChainIdentifier::Base`, any query principal fails `PrincipalId::decode_receipt`, any `topic_filters` slice lies outside `1..=MAX_RECEIPT_EVENT_TOPICS` (`4`), has an all-zero primary topic, or carries non-zero trailing `32` bytes on `Base` `32`-byte topics, or `reference` or `supplied_proof_bundle` fails validation.
//!   This branch likewise selects when `output.verification` (`ChainProofVerificationOutcome`) mismatches `(params.identifier, reference)`, violates `BaseReceiptEvents` on `Base` versus `ChainPqBundle(VerifiedChainProofBundle)` on `ChainPq`, disagrees with `output_forms` state/event proof inclusion flags, or violates `1..=MAX_CT_PROOF_PACKET_BYTES` (`4_095`) and strict `< CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` (`4_096`, `< 4 KiB`) across `CtJmtStateProofPacket` (including checked `jmt_proof_bytes.len() + ancestry_mmr_peak_bytes.len() < 4_096`) and `ChainReceiptEventProofPacket` (plus `0..=MAX_RECEIPT_EVENT_DATA_BYTES` `65_536`, `LC-06`, `LC-12`, `XA-06`, `BS36`).
//!   Decision: returns `AccessScopeViolation` (`DisallowedContract`) on disallowed contract queries ahead of RPC dispatch, or `ReceiptFormRefusal` on empty, oversized, wrong-chain, or unverified proof outcomes.
//!   Dependency: `ChainAccessScope::admits_contract` from [`crate::declaration`], `CtJmtStateProofPacket`, `ChainReceiptEventProofPacket`, `VerifiedChainProofBundle`, `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES`, `MAX_CT_PROOF_PACKET_BYTES`, `MAX_RECEIPT_EVENT_TOPICS`, `MAX_RECEIPT_EVENT_DATA_BYTES`, and `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` from [`crate::ledger_views`], `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `StateProofSlotQuery`, `ReceiptEventFilterQuery`, `ChainProofVerificationOutcome`, and `IChainPort::verify_state_and_event_proofs` from [`crate::port`], and `ChainVerifiedScopeRejection::try_new` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `AccessScopeViolation` or `ReceiptFormRefusal`.
//! - `BRANCH-CALL-VERIFY-STATE-AND-EVENT-PROOFS-SUCCESS`:
//!   Condition: `VerifyStateAndEventProofs` passes pre-decode `accept_chain`, contract scope, and query bounds, and `IChainPort::verify_state_and_event_proofs` returns `VerifyStateAndEventProofsOutput { verification }` matching `ChainProofVerificationOutcome::BaseReceiptEvents` on `Base` or `ChainProofVerificationOutcome::ChainPqBundle(VerifiedChainProofBundle)` on `ChainPq` pinned to `reference` within the strict `< 4 KiB` (`4_096` exclusive / `4_095` inclusive) `CtJmtStateProofPacket` and `ChainReceiptEventProofPacket` ceilings (`LC-06`, `LC-12`, `XA-06`, `BS36`).
//!   Decision: wraps the verified state and event proof outcome in `ChainCallOutput`.
//!   Dependency: `IChainPort::verify_state_and_event_proofs` and `ChainProofVerificationOutcome` from [`crate::port`], and `VerifiedChainProofBundle` from [`crate::ledger_views`].
//!   Outcome: returns `Ok(ChainCallOutput::VerifyStateAndEventProofs(output))`.
//! - `BRANCH-CALL-ARCHIVE-RECOVERY-SCOPE-DECODE-OR-SOURCE-REFUSAL`:
//!   Condition: `input` selects `RecoverArchiveEnvelope` after passing pre-decode `accept_chain`, and holder `ChainAccessScope::admits_contract` rejects `lookup_key.entitlement_contract()`, `lookup_key` or `minimum_reference` fails chain/tier/pricing or `decode_receipt` checks, or the returned `RecoveredArchiveEnvelope` disagrees with `lookup_key`, violates `minimum_reference` or tier/pricing floors, mismatches `output_forms.source_kind` (`ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog` on `Base` versus `ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree` on `ChainPq`) or `output_forms.envelope_member`, carries a zero `recorded_envelope_digest()`, violates `tx_envelope_inclusion_proof_bytes()` (`None` on `Base`, `1..=MAX_CT_PROOF_PACKET_BYTES` `< 4_096` on `ChainPq`), or fails `EnvelopeProduct::decode_receipt` under `output_forms.envelope_form` (`CD-04`, `LC-05`, `LC-06`, `LC-11`).
//!   Decision: returns `AccessScopeViolation` (`DisallowedContract`) when holder contract scope forbids `lookup_key.entitlement_contract()` ahead of RPC dispatch, or `ReceiptFormRefusal` on malformed lookup keys or unverified archive envelopes (`CD-04`).
//!   Dependency: `ChainAccessScope::admits_contract` from [`crate::declaration`], `ArchiveEnvelopeLookupKey`, `RecoveredArchiveEnvelope`, `ArchiveEnvelopeSourceKind`, `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES`, and `MAX_CT_PROOF_PACKET_BYTES` from [`crate::ledger_views`], `decode_receipt` from [`protocol_products::deployment_identity`], `EnvelopeProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`], `IChainPort::recover_archive_envelope` from [`crate::port`], and `ChainVerifiedScopeRejection::try_new` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `AccessScopeViolation` or `ReceiptFormRefusal`.
//! - `BRANCH-CALL-RECOVER-ARCHIVE-ENVELOPE-SUCCESS`:
//!   Condition: `RecoverArchiveEnvelope` passes pre-decode `accept_chain`, archive and contract scope checks, and `lookup_key` `decode_receipt` validation, and `IChainPort::recover_archive_envelope` returns a `RecoveredArchiveEnvelope` (`ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog` on `Base` or `ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree` on `ChainPq`) whose recipient-delivery `EnvelopeProduct` passes `decode_receipt` under `output_forms.envelope_form` matching `lookup_key` and non-zero `recorded_envelope_digest()` (`CD-04`, `LC-05`, `LC-06`, `LC-11`, `XA-06`).
//!   Decision: wraps the verified archive-recovered envelope output in `ChainCallOutput`.
//!   Dependency: `IChainPort::recover_archive_envelope` from [`crate::port`], `RecoveredArchiveEnvelope` accessors from [`crate::ledger_views`], and `EnvelopeProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(ChainCallOutput::RecoverArchiveEnvelope(output))`.
//! - `BRANCH-CALL-ESTIMATE-RESOURCES-SCOPE-DECODE-OR-SPONSORSHIP-REFUSAL`:
//!   Condition: `input` selects `EstimateFeeAndResources` after passing pre-decode `accept_chain` (including non-consuming `BorrowedReceiptWrapper` inspection where applicable), and holder `ChainAccessScope::admits_contract` rejects `target_contract`, the delivery statement's `entitlement_contract`, or the voucher's `registry_contract`, `reference`, `is_priced_settlement == params.plan_params.is_priced_deployment()`, or priced sponsorship exclusion (`is_priced_settlement && input_forms.includes_sponsorship_evaluation`) fails, or `UnsignedIntentCall` fails `action_kind`, `caip2_chain_id`, `PrincipalId::decode_receipt`, `IntentCounter` `IntentNonce`, or `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
//!   This branch likewise selects when `DeliveryStatementBundle` fails `DeliveryStatementProduct::decode_receipt` or relational `DeliveryProofProduct::decode_receipt`, `SignedIntentBorrow` or `ClaimVoucherBorrow` fails non-consuming `decode_receipt` (or chain/action alignment), or the returned `ChainResourceEstimate` mismatches `reference`, violates `ChainMeteringEstimate::BaseEvm` (with `None` PQ precompile/STARK postures) versus `ChainMeteringEstimate::ChainPqVector` (`[exec_gas, transient_witness_bytes, archive_bytes]` + refundable `StateSlotQuota` deposit + `Some` PQ postures), disagrees with `output_forms.includes_sponsorship_evaluation` (`None` on `is_priced_settlement`), or carries an invalid `SponsorshipAllowanceEvaluation` (`SponsorshipQuotaStatus`, `LC-05`, `LC-07`, `LC-10`, `LC-13`).
//!   Decision: returns `AccessScopeViolation` (`DisallowedContract`) on out-of-scope target contracts ahead of RPC dispatch, or `ReceiptFormRefusal` on malformed estimation targets, subsidized priced calls, or wrong-chain fee estimates while leaving any borrowed `&'a SignedIntentProduct` or `&'a ClaimVoucherProduct` unconsumed.
//!   Dependency: `ChainAccessScope::admits_contract` and `ResourceEstimationInputForm` from [`crate::declaration`], `ChainResourceEstimate`, `ChainMeteringEstimate`, `SponsorshipAllowanceEvaluation`, and `SponsorshipQuotaStatus` from [`crate::ledger_views`], `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `DeliveryStatementProduct::decode_receipt` and `DeliveryProofProduct::decode_receipt` from [`protocol_products::delivery_statements`], `SignedIntentProduct::decode_receipt`, `ClaimVoucherProduct::decode_receipt`, and `IntentNonce::replay_mode` from [`protocol_products::intent_and_voucher_forms`], `ResourceEstimationTarget` and `IChainPort::estimate_fee_and_resources` from [`crate::port`], and `ChainVerifiedScopeRejection::try_new` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `AccessScopeViolation` or `ReceiptFormRefusal`, leaving borrowed single-use wrappers unconsumed.
//! - `BRANCH-CALL-ESTIMATE-FEE-AND-RESOURCES-SUCCESS`:
//!   Condition: `EstimateFeeAndResources` passes pre-decode `accept_chain`, contract scope, pricing-sponsorship consistency, and non-consuming target `decode_receipt` checks across `UnsignedIntentCall`, `DeliveryStatementBundle`, `SignedIntentBorrow`, or `ClaimVoucherBorrow`, and `IChainPort::estimate_fee_and_resources` returns a chain-matched `ChainResourceEstimate` (`ChainMeteringEstimate::BaseEvm` on `Base` or `ChainMeteringEstimate::ChainPqVector` `[exec_gas, transient_witness_bytes, archive_bytes]` + `StateSlotQuota` on `ChainPq`) and truthful optional `SponsorshipAllowanceEvaluation` (`SponsorshipQuotaStatus::{AdmittedWithinCap, GlobalWindowExhausted, LiabilityCeilingReached, IdentityWindowExhausted}`, `LC-05`, `LC-07`, `LC-10`, `LC-13`, `XA-06`).
//!   Decision: wraps the verified resource and sponsorship estimate in `ChainCallOutput` with zero `SingleUseWrapper` consumption.
//!   Dependency: `IChainPort::estimate_fee_and_resources` from [`crate::port`] and `ChainResourceEstimate`, `ChainMeteringEstimate`, and `SponsorshipQuotaStatus` from [`crate::ledger_views`].
//!   Outcome: returns `Ok(ChainCallOutput::EstimateFeeAndResources(output))`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `mock_call_chain`, seeded call-input generators, `run_chain_producer_contract`, `run_chain_consumer_contract`, and `ChainContractFailure`):
//! - `BRANCH-TEST-SUPPORT-MOCK-CALL-CHAIN`:
//!   Condition: `mock_call_chain(_deps, params, _payload)` is invoked under `#[cfg(any(test, feature = "test-support"))]` through `CallChainFn`.
//!   Decision: exhaustively matches `params.plan_params.operation()` across all thirteen `ChainOperation` variants with zero wildcard arms, zero extra parameters, and zero hidden call-recording state, constructing the matching `ChainCallOutput` from [`crate::port`]'s output builders for the twelve post-admission operations and refusing pre-fold `ChainOperation::ReadServiceDeclaration` via `build_chain_error` from [`crate::error`].
//!   Dependency: `ChainStagePlanParams::operation` from [`crate::declaration`], `#[cfg(any(test, feature = "test-support"))]` output builders from [`crate::port`], and `build_chain_error` from [`crate::error`].
//!   Outcome: returns `ChainCallFuture<'a>` resolving immediately to `Ok(ChainCallOutput)` on post-admission operations or `Err(ChainError)` (`ChainDisposition::ValueRefusal`, `ChainRefusalDetail::ReceiptFormRefusal` on `ChainInputSlot::TargetSettlementTier`) on `ChainOperation::ReadServiceDeclaration`.
//! - `BRANCH-TEST-SUPPORT-SAMPLE-GENERATORS-AND-REGRESSION-REPLAY`:
//!   Condition: `persisted_chain_call_regression_fixtures()`, `arb_valid_chain_call_sample(identifier, operation)`, or `arb_malformed_chain_call_sample(identifier, operation)` is evaluated under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: replays persisted minimal regression fixtures ahead of seeded `proptest` generation and emits valid `OwnedChainCallSample` fixtures covering every admitted closed descriptor variant, declared bound, and interior range for `(identifier, operation)` alongside shrinking malformed-encoding and domain-corrupted samples wrapped under valid descriptors.
//!   Dependency: `arb_*` and `arb_malformed_*` strategies across [`crate::ledger_views`], [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Vec<ChainCallRegressionFixture>` or boxed `proptest` strategies yielding valid or malformed `OwnedChainCallSample` values.
//! - `BRANCH-TEST-SUPPORT-PRODUCER-CONTRACT-PRECONDITION-OR-EMISSION-FAILURE`:
//!   Condition: `run_chain_producer_contract(deps, params, payload)` receives empty `params.covered_operations`, `ChainOperation::ReadServiceDeclaration` in `covered_operations`, `params.seeded_cases_per_operation == 0`, or an unconfigured `(params.identifier, params.endpoint_ordinal)`, or executing `call_chain` over replayed regression and seeded valid `OwnedChainCallSample` instances yields a rejected accepted input or an emitted `ChainCallOutput` violating `accept_chain`'s computed `ChainOutputForms` or owning `decode_receipt` checks.
//!   Decision: fails the producer-contract run deterministically naming the failing operation, category, disposition, or output slot.
//!   Dependency: `call_chain`, `accept_chain` from [`crate::acceptance`], `arb_valid_chain_call_sample`, and `decode_receipt` checks across `protocol_products`.
//!   Outcome: returns `Err(ChainContractFailure::EmptyOperationCoverage)`, `Err(ChainContractFailure::PreFoldOperationDisallowed { .. })`, `Err(ChainContractFailure::ZeroSeededCaseCount)`, `Err(ChainContractFailure::UnconfiguredTargetEndpoint { .. })`, `Err(ChainContractFailure::AcceptanceComputationFailed { .. })`, `Err(ChainContractFailure::AcceptedSampleRejected { .. })`, or `Err(ChainContractFailure::EmittedOutputViolatedForm { .. })`.
//! - `BRANCH-TEST-SUPPORT-PRODUCER-CONTRACT-PASS-AND-MOCK`:
//!   Condition: `run_chain_producer_contract(deps, params, payload)` replays `payload.regression_fixtures` ahead of `params.seeded_cases_per_operation` seeded valid samples per covered post-admission `ChainOperation` and every emitted `ChainCallOutput` matches `accept_chain`'s computed `ChainOutputForms` and passes owning `decode_receipt` conformance checks (or `mock_run_chain_producer_contract` is invoked through `RunChainProducerContractFn`).
//!   Decision: tallies verified operations and emitted outputs via `usize::saturating_add` with zero bare arithmetic.
//!   Dependency: `call_chain`, `accept_chain` from [`crate::acceptance`], `arb_valid_chain_call_sample`, `build_chain_producer_contract_summary`, and `usize::saturating_add`.
//!   Outcome: returns `Ok(ChainProducerContractSummary)`.
//! - `BRANCH-TEST-SUPPORT-CONSUMER-CONTRACT-PRECONDITION-OR-BOUNDARY-FAILURE`:
//!   Condition: `run_chain_consumer_contract(deps, params, payload)` receives empty or pre-fold `covered_operations`, `seeded_cases_per_operation == 0`, or an unconfigured `(params.identifier, params.endpoint_ordinal)`, an accepted valid or exact-bound (`256` page items, `4_095`-byte `MAX_CT_PROOF_PACKET_BYTES` proof packets, `4` event topics, `65_536`-byte event data, `128`-byte namespace, `256`-byte alias key, `1_572_864`-byte intent calldata) sample is refused, or an unaccepted closed form-descriptor variant is permitted.
//!   This branch likewise selects when an out-of-bounds adjacent input (`0` or `257` batch/`max_page_items`, `page_offset + len > total`, `0` or `86_401` `τ_soft`/`τ_wallet` seconds, `0` or `4_096`-byte `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` `CtJmtStateProofPacket` or `ChainReceiptEventProofPacket` proofs, `0` or `5` event topics, `65_537`-byte event data, `0` or `129`-byte alias namespaces, `0` or `257`-byte opaque alias keys, `0` or `1_572_865`-byte intent calldata, `Included` tier on priced deployments, or backward clocks) is permitted, or when a malformed canonical encoding fails to return `Err(ChainError)` with `ChainDisposition::ValueRefusal`.
//!   Decision: fails the consumer-contract run naming the rejected precondition, permitted violation, or misclassified disposition.
//!   Dependency: `call_chain`, `arb_valid_chain_call_sample`, `arb_malformed_chain_call_sample`, and `ChainError::disposition` from [`crate::error`].
//!   Outcome: returns `Err(ChainContractFailure::EmptyOperationCoverage)`, `Err(ChainContractFailure::PreFoldOperationDisallowed { .. })`, `Err(ChainContractFailure::ZeroSeededCaseCount)`, `Err(ChainContractFailure::UnconfiguredTargetEndpoint { .. })`, `Err(ChainContractFailure::AcceptedSampleRejected { .. })`, `Err(ChainContractFailure::UnacceptedDescriptorPermitted { .. })`, `Err(ChainContractFailure::BoundaryViolationPermitted { .. })`, or `Err(ChainContractFailure::MalformedSampleMisclassified { .. })`.
//! - `BRANCH-TEST-SUPPORT-CONSUMER-CONTRACT-PASS-AND-MOCK`:
//!   Condition: `run_chain_consumer_contract(deps, params, payload)` replays `payload.regression_fixtures` ahead of seeded cases across every covered post-admission `ChainOperation` and confirms that accepted forms and exact bounds succeed, every unaccepted closed descriptor variant and out-of-bounds adjacent value is refused, and every malformed-encoding sample fails with `ChainDisposition::ValueRefusal` while leaving borrowed `SignedIntentProduct` and `ClaimVoucherProduct` single-use wrappers unconsumed (or `mock_run_chain_consumer_contract` is invoked through `RunChainConsumerContractFn`).
//!   Decision: tallies verified accepted, descriptor-refusal, boundary-pair, and malformed-refusal counts via `usize::saturating_add`.
//!   Dependency: `call_chain`, `arb_valid_chain_call_sample`, `arb_malformed_chain_call_sample`, `build_chain_consumer_contract_summary`, and `usize::saturating_add`.
//!   Outcome: returns `Ok(ChainConsumerContractSummary)`.
//! - `BRANCH-TEST-SUPPORT-CONTRACT-FAILURE-DISPLAY-AND-SOURCE`:
//!   Condition: `ChainContractFailure` is formatted via `std::fmt::Display` or queried via `std::error::Error::source` under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: formats secret-free diagnostics from closed identifier `name()` spellings and surfaces `Some(source)` referencing `ChainCompositionRefusal` on `AcceptanceComputationFailed` (`None` on domain-local variants).
//!   Dependency: `ChainCompositionRefusal` from [`crate::acceptance`], `ChainIdentifier::name` from [`crate::ledger_views`], `ChainOperation::name` and `ChainOutputSlot::name` from [`crate::declaration`], and `ChainDisposition::name` and `ChainReceiptSlot::slot_name` from [`crate::error`].
//!   Outcome: writes a secret-free diagnostic (`std::fmt::Result`) or returns the exact `Option<&(dyn std::error::Error + 'static)>`.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod checks_common;
mod checks_core;
mod checks_extended;
mod checks_proofs_archive_estimate;
mod deps;
mod dispatch;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_cases;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_builders;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_fmt;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples_extended;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples_malformed;
mod telemetry;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_acceptance_and_adapter_err;
#[cfg(test)]
mod test_common_gates;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_core_ops;
#[cfg(test)]
mod test_deps;
#[cfg(test)]
mod test_extended_ops;
#[cfg(test)]
mod test_port_fixture;
#[cfg(test)]
mod test_proofs_archive_estimate;
#[cfg(test)]
mod test_telemetry_harness;

pub use self::interface::{
    CHAIN_CALL_SPAN_TARGET, CallChainFn, ChainCallDeps, ChainCallDepsBuildError,
    ChainCallDepsConstructorParams, ChainCallDepsTryNewReturn, ChainCallDomain,
    ChainCallDomainAdmissionReturn, ChainCallFuture, ChainCallInput, ChainCallOutput,
    ChainCallParams, ChainCallPayload, ChainCallReturn, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParams, ChainEndpointOrdinalReturn, ChainInvocationEnvelope,
    ChainRegisteredEndpoint, ChainRegisteredEndpointConstructorParams,
    ChainRegisteredEndpointTryNewReturn, MAX_CONFIGURED_ENDPOINTS_PER_CHAIN,
    PRIMARY_CHAIN_ENDPOINT_INDEX,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    ChainCallRegressionFixture, ChainCallSampleStrategy, ChainConsumerContractDeps,
    ChainConsumerContractFuture, ChainConsumerContractParams, ChainConsumerContractPayload,
    ChainConsumerContractReturn, ChainConsumerContractSummary, ChainContractFailure,
    ChainContractRunnerSuite, ChainContractRunnerSuiteAdmissionReturn,
    ChainContractVerificationCategory, ChainContractVerificationCategoryAdmissionReturn,
    ChainProducerContractDeps, ChainProducerContractFuture, ChainProducerContractParams,
    ChainProducerContractPayload, ChainProducerContractReturn, ChainProducerContractSummary,
    OwnedChainCallInput, OwnedChainCallSample, OwnedResourceEstimationTarget,
    RunChainConsumerContractFn, RunChainProducerContractFn,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ChainCallDepsConstructorParamsOverrides, ChainCallParamsOverrides, ChainCallPayloadOverrides,
    ChainCallRegressionFixtureOverrides, ChainConsumerContractDepsOverrides,
    ChainConsumerContractParamsOverrides, ChainConsumerContractPayloadOverrides,
    ChainConsumerContractSummaryOverrides, ChainEndpointOrdinalConstructorParamsOverrides,
    ChainProducerContractDepsOverrides, ChainProducerContractParamsOverrides,
    ChainProducerContractPayloadOverrides, ChainProducerContractSummaryOverrides,
    ChainRegisteredEndpointConstructorParamsOverrides, arb_malformed_chain_call_sample,
    arb_valid_chain_call_sample, build_chain_call_deps, build_chain_call_deps_constructor_params,
    build_chain_call_params, build_chain_call_payload, build_chain_call_regression_fixture,
    build_chain_consumer_contract_deps, build_chain_consumer_contract_params,
    build_chain_consumer_contract_payload, build_chain_consumer_contract_summary,
    build_chain_endpoint_ordinal, build_chain_endpoint_ordinal_constructor_params,
    build_chain_producer_contract_deps, build_chain_producer_contract_params,
    build_chain_producer_contract_payload, build_chain_producer_contract_summary,
    build_chain_registered_endpoint, build_chain_registered_endpoint_constructor_params,
    mock_call_chain, mock_run_chain_consumer_contract, mock_run_chain_producer_contract,
    persisted_chain_call_regression_fixtures, run_chain_consumer_contract,
    run_chain_producer_contract,
};

/// Sole post-admission `chain-port` family call entrypoint enforcing endpoint selection, pre-fold and read-only resume refusal, pre-decode `accept_chain` from [`crate::acceptance`], holder least-authority scope checks, inbound/outbound product `decode_receipt` conformance, direct workspace `tracing` telemetry under [`CHAIN_CALL_SPAN_TARGET`], and intact adapter `ChainError` surfacing from [`crate::error`] (`LC-01`..`LC-13`, `FF-04`, `CD-04`, `LI-01`, `XA-06`, `R10`, `BS20`, `BS36`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CALL-DEPS-EMPTY-OR-LIMIT-REFUSAL
/// // Contract: ChainCallDomain round-trips canonical spellings and wire codes, and ChainCallDeps::try_new refuses an empty endpoint table fail-closed.
/// // Arrange: ChainCallDomain::ALL and an empty ChainCallDepsConstructorParams.
/// // Act: round-trip ChainCallDomain admissions and invoke ChainCallDeps::try_new on empty endpoints.
/// // Assert: every domain variant round-trips with wire codes 1..=3 and empty endpoints yields Err(ChainCallDepsBuildError::EmptyEndpointTable).
/// use chain_port::call::{
///     CallChainFn, ChainCallDeps, ChainCallDepsBuildError, ChainCallDepsConstructorParams,
///     ChainCallDomain, call_chain,
/// };
///
/// // Arrange
/// let fn_ptr: CallChainFn = call_chain;
/// let _ = fn_ptr;
/// let domains = ChainCallDomain::ALL;
///
/// // Act
/// let mut codes = Vec::new();
/// for domain in domains {
///     let by_name = ChainCallDomain::try_from_name(domain.name())?;
///     let by_code = ChainCallDomain::try_from_wire_code(domain.wire_code())?;
///     assert_eq!(by_name, domain);
///     assert_eq!(by_code, domain);
///     codes.push(domain.wire_code());
/// }
/// let empty_deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams {
///     endpoints: Vec::new(),
/// });
///
/// // Assert
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8]);
/// assert_eq!(empty_deps.err(), Some(ChainCallDepsBuildError::EmptyEndpointTable));
/// # Ok::<(), ChainCallDepsBuildError>(())
/// ```
pub fn call_chain<'a>(
    deps: &'a ChainCallDeps,
    params: ChainCallParams,
    payload: ChainCallPayload<'a>,
) -> ChainCallFuture<'a> {
    self::dispatch::dispatch_call_chain(deps, params, payload)
}
