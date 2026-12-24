//! Stateful in-memory swarm transport port substitute simulating peer transfers, corrupted pieces, and disconnects alongside the reusable port-contract test runner over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This `#[cfg(any(test, feature = "test-support"))]` folder sits downstream of [`crate::call`] at the top of `transport-port`, holding zero concrete or vendor torrent-engine types, zero `Mock` variant on `TransportIdentifier`, and zero engine handle shared with peer discovery.
//! It owns the stateful in-memory `ITransportPort` substitute (`TransportPortSubstitute`) backed by an optionally shared root-keyed simulated swarm medium (`TransportSimulatedSwarm`) — simulating peer transfers, multi-homed compatible locators sharing one `bytes64`-root-keyed swarm object (`EC-02@v3`), corrupted remote pieces including pieces that pass legacy SHA-1 wire framing and fail mandatory post-transport Option C1 streaming Merkle verification before entering storage (`SW-01@v3`, `EC-02@v3`), peer disconnects and outer-edge refusals halting cleanly at verified piece boundaries with zero unauthenticated partial byte exposure, and resumable missing-piece window completion — together with the reusable four-slot port-contract test runner (`run_transport_port_contract`) executed over `TransportPortSubstitute` in `transport-port` and over process-boundary transport adapters against deterministic fixtures and out-of-band live services.
//! Both `TransportPortSubstitute` and `run_transport_port_contract` preserve and verify `MerkleVerifiedSliceView` boundary-leaf witness bytes (`leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`) across multi-homed codec re-encoding and synthesized verified-slice fixtures (`SW-01@v3`, `EC-02@v3`).
//!
//! Requirements:
//! - `SW-01@v3`
//! - `EC-02@v3`
//!
//! Architectural surface and owned types:
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (reserving `0_u8` outside `ALL` so zero-initialized memory never aliases an admitted variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`):
//!   - `TransportSubstituteDomain` (`Domain`, `WireFraming`, `FaultPersistence`, `PortContractPhase`; spellings `"domain"`, `"wire_framing"`, `"fault_persistence"`, `"port_contract_phase"`, wire codes `1_u8..=4_u8`) typing unknown-spelling and unknown-wire-code boundary refusals in `TransportPortContractViolation` without holding closed-set domain names as raw text.
//!   - `TransportSimulatedWireFraming` (`LegacySha1PieceHashPassed`, `NativeStreamingFrameReceived`; spellings `"legacy_sha1_piece_hash_passed"`, `"native_streaming_frame_received"`, wire codes `1_u8`, `2_u8`) classifying whether a simulated remote piece passed legacy BitTorrent v1 `20`-byte SHA-1 piece-hash framing (`TransportPieceVerificationAuthority::StreamingMerkleRootOnly`, `SW-01`) or arrived over native Merkle-stream framing before mandatory post-transport Option C1 streaming Merkle verification (`EC-02`).
//!   - `TransportSubstituteFaultPersistence` (`OneShot`, `Permanent`; spellings `"one_shot"`, `"permanent"`, wire codes `1_u8`, `2_u8`) governing whether an injected fault state resets atomically to `HealthySwarm` once triggered (simulating transient peer corruption or mid-window disconnect followed by retry or peer failover) or persists across calls (supporting dedicated outer-edge refusal substitutes).
//!   - `TransportPortContractPhase` (`PreconditionAndScopeCheck`, `ProducerAndConsumerContracts`, `RootTranslationAndObjectIsolation`, `MultiHomedSharedObjectTransfer`, `IncrementalStagingAndWindowAcquisition`, `HolderScopeAndDirectPortGate`, `CorruptedPieceMerkleRefusal`, `InterruptionAndMissingWindowResume`; spellings `"precondition_and_scope_check"`, `"producer_and_consumer_contracts"`, `"root_translation_and_object_isolation"`, `"multi_homed_shared_object_transfer"`, `"incremental_staging_and_window_acquisition"`, `"holder_scope_and_direct_port_gate"`, `"corrupted_piece_merkle_refusal"`, `"interruption_and_missing_window_resume"`, wire codes `1_u8..=8_u8`) identifying the exact port-contract verification stage reporting a `TransportPortContractViolation`.
//!   - Public named two-arm admission return aliases (`Result<<Identifier>, TransportPortContractViolation>`): `TransportSubstituteDomainAdmissionReturn`, `TransportSimulatedWireFramingAdmissionReturn`, `TransportSubstituteFaultPersistenceAdmissionReturn`, and `TransportPortContractPhaseAdmissionReturn`.
//! - Deterministic fault-configuration records and closed service-state sum (`interface.rs`):
//!   - `TransportPieceCorruptionRule { pub wire_framing: TransportSimulatedWireFraming, pub failure_reason: TransportPieceVerificationFailureReason, pub target_piece_index: Option<PieceIndex>, pub persistence: TransportSubstituteFaultPersistence }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::error`] and [`protocol_products::piece_geometry`], targeting either `0`-byte root-leaf / leading-piece payloads (`target_piece_index: None`) or a specific `PieceIndex` (`Some(piece_index)`) to simulate post-SHA-1 or native streaming Merkle piece corruption (`SW-01`, `EC-02`).
//!   - `TransportDisconnectRule { pub reason: TransportInterruptionReason, pub verified_pieces_before_interruption: u32, pub persistence: TransportSubstituteFaultPersistence }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::error`], halting network operations cleanly after committing at most `verified_pieces_before_interruption` Merkle-verified pieces with zero unauthenticated partial bytes stored.
//!   - Outer-edge fault configuration records over [`crate::error`] and [`boundary_wrappers::idempotency_primitives`]:
//!     `TransportMemberSourceFaultConfig { pub disposition: TransportDisposition, pub member_error: SyntheticTransportMemberError, pub persistence: TransportSubstituteFaultPersistence }` (`Clone`, `Debug`, `PartialEq`, `Eq`),
//!     `TransportLiveLeaseFaultConfig { pub disposition: TransportLiveLeaseDisposition, pub active_fencing_token: FencingToken, pub persistence: TransportSubstituteFaultPersistence }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`),
//!     `TransportKeyPayloadMismatchFaultConfig { pub fingerprints: DistinctInputFingerprints, pub persistence: TransportSubstituteFaultPersistence }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`),
//!     `TransportAlreadyClaimedFaultConfig { pub disposition: TransportAlreadyClaimedDisposition, pub persistence: TransportSubstituteFaultPersistence }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and
//!     `TransportReplayedFailureFaultConfig { pub disposition: TransportReplayedFailureDisposition, pub outcome: ObservedSettlementOutcome, pub persistence: TransportSubstituteFaultPersistence }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `TransportSubstituteServiceState` (`Clone`, `Debug`, `PartialEq`, `Eq`), closed explicit initial and runtime service state enumerating `HealthySwarm`, `CorruptedPieceFault(TransportPieceCorruptionRule)`, `DisconnectFault(TransportDisconnectRule)`, `OpaqueMemberSourceFault(TransportMemberSourceFaultConfig)`, `LiveLeaseConflictFault(TransportLiveLeaseFaultConfig)`, `KeyPayloadMismatchFault(TransportKeyPayloadMismatchFaultConfig)`, `AlreadyClaimedOutputFault(TransportAlreadyClaimedFaultConfig)`, and `ReplayedFailureFault(TransportReplayedFailureFaultConfig)`, providing a dedicated state for every outer-edge refusal that no request payload alone reaches alongside stateful swarm simulation.
//! - Root-keyed simulated swarm medium (`simulated_swarm.rs`, one adapter/medium class in its own file):
//!   - `SimulatedSwarmObjectKey { pub object_role: MerkleObjectRole, pub object_root: MerkleRoot, pub total_byte_length: u64, pub piece_size_bytes: u32, pub piece_count: u64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`protocol_products::merkle_commitment`] and [`crate::declaration`], exposing `pub fn from_target(target: &SwarmObjectTarget) -> Self`.
//!     Keys in-memory swarm storage by `(MerkleObjectRole, MerkleRoot, total_byte_length, piece_size_bytes, piece_count)` rather than by transport locator string or member identifier so multi-homed compatible `SwarmLocatorProduct` entries (`BitTorrentV1` and `MerkleStreamNative`, or `RootOnly` and `DeploymentCiphertext` locators sharing one authenticated `bytes64` `Ciphertext` `MerkleRoot`) resolve to one shared swarm object (`EC-02`) while deployment ciphertext (`MerkleObjectRole::Ciphertext`) and per-parameter-set header sidecars (`MerkleObjectRole::Sidecar` bound to `(DeploymentId, ParameterSetDigest)` from [`protocol_products::deployment_identity`]) remain strictly isolated (`SW-01`, `EC-02`).
//!   - `TransportSimulatedSwarmConstructorParams` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `InspectSimulatedSwarmParams` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `InspectSimulatedSwarmPayload` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and `SimulatedSwarmCatalogSnapshot { pub staged_object_keys: std::collections::BTreeSet<SimulatedSwarmObjectKey>, pub total_registered_locator_count: usize }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `TransportSimulatedSwarm` (`Clone`, custom secret-free `std::fmt::Debug`, `Send + Sync + 'static`), wrapping a single shared `std::sync::Arc<std::sync::Mutex<SimulatedSwarmCatalogState>>` (`std::collections::BTreeMap<SimulatedSwarmObjectKey, StagedSwarmObjectRecord>`), constructed via `TransportSimulatedSwarm::new(params: TransportSimulatedSwarmConstructorParams) -> Self` and inspected via `TransportSimulatedSwarm::inspect_catalog(&self, params: InspectSimulatedSwarmParams, payload: InspectSimulatedSwarmPayload) -> SimulatedSwarmCatalogSnapshot` so standalone substitutes and multi-peer seeder/leecher pairs share one deterministic in-memory swarm medium.
//! - Stateful in-memory `ITransportPort` substitute (`substitute.rs`, one adapter class in its own file):
//!   - `TransportPortSubstituteConstructorParams { pub declaration: TransportDeclaration, pub holder_scope: Option<TransportHolderScope>, pub initial_state: TransportSubstituteServiceState, pub simulated_swarm: TransportSimulatedSwarm }` (`Clone`, custom secret-free `std::fmt::Debug`, omitting `Default` so every caller supplies explicit member declaration and initial service state).
//!   - Three-argument method parameter, payload, and inspection records (`interface.rs`):
//!     `SetSubstituteServiceStateParams` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `SetSubstituteServiceStatePayload { pub next_state: TransportSubstituteServiceState }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `InspectSubstituteTargetParams` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `InspectSubstituteTargetPayload { pub target: SwarmObjectTarget }` (`Clone`, `Debug`, `PartialEq`, `Eq`), and `SubstituteTargetInspection { pub object_key: SimulatedSwarmObjectKey, pub staged_in_swarm: bool, pub staged_piece_count: u64, pub complete_object_staged: bool, pub registered_locators: Vec<SwarmLocatorProduct>, pub locally_verified_piece_indices: std::collections::BTreeSet<PieceIndex>, pub locally_verified_empty_root_leaf: bool, pub recorded_invocation_count: u64 }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `TransportPortSubstitute` (custom secret-free `std::fmt::Debug`, `Send + Sync + 'static`), implementing `ITransportPort` from [`crate::port`] and exposing infallible `TransportPortSubstitute::new(params: TransportPortSubstituteConstructorParams) -> Self`, `TransportPortSubstitute::set_service_state(&self, params: SetSubstituteServiceStateParams, payload: SetSubstituteServiceStatePayload) -> TransportSubstituteServiceState`, and `TransportPortSubstitute::inspect_target_state(&self, params: InspectSubstituteTargetParams, payload: InspectSubstituteTargetPayload) -> SubstituteTargetInspection`.
//!   - Concurrency, lock-order, and poison-recovery invariant: `TransportPortSubstitute` guards its per-handle runtime state (`active_state`, per-target local verified-piece ledger `std::collections::BTreeMap<SimulatedSwarmObjectKey, LocalVerifiedTargetProgress>`, and `recorded_invocation_count: u64`) with one `std::sync::Mutex` and accesses shared swarm state through `TransportSimulatedSwarm`'s `std::sync::Mutex` in separate non-overlapping synchronous blocks (never holding both mutexes simultaneously, recovering from poisoned locks deterministically via `std::sync::PoisonError::into_inner` with zero `unwrap`, `expect`, or `panic!`, and dropping every `std::sync::MutexGuard` before returning `Box::pin(std::future::ready(outcome))` so zero lock guard spans `.await`).
//! - Reusable four-slot port-contract test runner and move-only violation error (`interface.rs`, `interface_violation.rs`, and `mod.rs`):
//!   - `RunTransportPortContractDeps { pub call_deps: TransportCallDeps, pub peer_seed_port: Option<SharedTransportPort>, pub corrupted_piece_port: SharedTransportPort, pub interrupted_transfer_port: SharedTransportPort, pub narrowed_scope_port: SharedTransportPort }` (`Clone`, custom secret-free `std::fmt::Debug`, omitting `Default`), holding solely repo-owned `ITransportPort` trait-object handles (`SharedTransportPort` from [`crate::port`] and `TransportCallDeps` from [`crate::call`]) with zero concrete or substitute struct fields so `transport-port` and separate adapter packages run the identical port-contract suite across substitutes, deterministic fixtures, and out-of-band live services.
//!   - `RunTransportPortContractParams { pub identifier: TransportIdentifier, pub declaration: TransportDeclaration, pub holder_scope: Option<TransportHolderScope>, pub narrowed_holder_scope: TransportHolderScope, pub sample_params: TransportFormSampleParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::declaration`].
//!   - `RunTransportPortContractPayload { pub execution_context: TransportExecutionContext, pub seed_peer_endpoints: Vec<CandidatePeerEndpoint>, pub fingerprint_digest_key: Vec<u8>, pub fingerprint_secret_context: Option<SecretWrapper> }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::declaration`], [`protocol_products::swarm_locators`], and [`boundary_wrappers::secret_wrapper`].
//!   - `RunTransportPortContractSuccessReturn { pub identifier: TransportIdentifier, pub producer_summary: RunTransportProducerContractSuccessReturn, pub consumer_summary: RunTransportConsumerContractSuccessReturn, pub verified_translation_determinism_count: usize, pub verified_multi_homed_object_count: usize, pub verified_incremental_window_count: usize, pub verified_piece_corruption_refusal_count: usize, pub verified_resumable_interruption_count: usize, pub verified_holder_scope_refusal_count: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::declaration`] and [`crate::call`].
//!   - `RunTransportPortContractReturn` (`Result<RunTransportPortContractSuccessReturn, TransportPortContractViolation>`), `RunTransportPortContractFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = RunTransportPortContractReturn> + Send + 'a>>`), `RunTransportPortContractFn` (`for<'a> fn(&'a RunTransportPortContractDeps, RunTransportPortContractParams, RunTransportPortContractPayload) -> RunTransportPortContractFuture<'a>`), and `pub fn run_transport_port_contract<'a>(deps: &'a RunTransportPortContractDeps, params: RunTransportPortContractParams, payload: RunTransportPortContractPayload) -> RunTransportPortContractFuture<'a>`.
//!   - Uniquely owned thread-safe move-only error `TransportPortContractViolation` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero shared variant prefix or suffix):
//!     Enumerates `UnknownIdentifierName { domain: TransportSubstituteDomain, unrecognized_name: String }`, `UnknownWireCode { domain: TransportSubstituteDomain, wire_code: u8 }`, `DeclarationIdentifierMismatch { expected_identifier: TransportIdentifier, declared_identifier: TransportIdentifier }`, `ZeroSamplesPerFormConfigured { identifier: TransportIdentifier }`, `SubjectMemberMissingFromCallDeps { identifier: TransportIdentifier }`, `NarrowedHolderScopeDoesNotRestrictDeclaration { identifier: TransportIdentifier }`, `NoNetworkFormAdmittedForPortVerification { identifier: TransportIdentifier }`,
//!     `ProducerOrConsumerContract(Box<TransportContractViolation>)`, `AcceptanceRejectedAdmittedPortForm { phase: TransportPortContractPhase, stage_plan_params: Box<TransportStagePlanParams>, refusal: Box<TransportCompositionRefusal> }`, `PortOperationFailed { phase: TransportPortContractPhase, stage_plan_params: Box<TransportStagePlanParams>, error: Box<TransportError> }`, `PortOutputValidationFailed { phase: TransportPortContractPhase, error: Box<TransportDeclarationError> }`,
//!     `NonDeterministicRootToLocatorTranslation { identifier: TransportIdentifier, initial_locator: Box<SwarmLocatorProduct>, repeated_locator: Box<SwarmLocatorProduct> }`, `MultiHomedObjectDivergence { identifier: TransportIdentifier, expected_root: Box<MerkleRoot>, actual_root: Box<MerkleRoot> }`, `IncrementalStagingProgressInconsistent { identifier: TransportIdentifier, expected_staged_count: u64, actual_staged_count: u64, complete_object_staged: bool }`, `IncrementalAcquisitionRemainingCountInvalid { identifier: TransportIdentifier, expected_remaining: u64, actual_remaining: u64 }`,
//!     `ExpectedPortRefusalAccepted { phase: TransportPortContractPhase, stage_plan_params: Box<TransportStagePlanParams>, output_form: TransportVerifiedOutputForm }`, `UnexpectedPortRefusalShape { phase: TransportPortContractPhase, expected_disposition: TransportDisposition, actual_disposition: TransportDisposition, error: Box<TransportError> }`, `InterruptedWindowProgressInvalid { identifier: TransportIdentifier, progress: TransportResumableWindowProgress }`, and `CheckedCounterOverflow { phase: TransportPortContractPhase }`,
//!     preserving live `TransportContractViolation`, `TransportError`, `TransportDeclarationError`, and `TransportCompositionRefusal` causes intact through `std::error::Error::source` and `TransportError::downcast_member_source_ref`.
//! - Direct observability of `TransportPortSubstitute::invoke` and `run_transport_port_contract`, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` targeting `"transport_port::port_substitute"`, with zero local subscriber, warm-up loop, or harness:
//!   - `TransportPortSubstitute::invoke` runs inside a `"transport_port_substitute_invoke"` span carrying the run key `correlation_id` and the stage identifier `stage_identity_digest` (lowercase hex of `payload.execution_context.idempotency_key.correlation_id()` and `stage_identity_digest()`), `member_identifier` (`declaration.identifier().name()`), `stage_operation`, and `execution_scope`.
//!   - `run_transport_port_contract` runs inside a `"run_transport_port_contract"` span, attached across `.await` via `tracing::Instrument::instrument`, carrying `correlation_id` and `stage_identity_digest` (the same projections of `payload.execution_context.idempotency_key`), `member_identifier` (`params.identifier.name()`), and `execution_scope`, and every port call the runner makes runs inside that span.
//!   - Each emits one structured outcome event in its span on every exit branch, carrying `member_identifier` and write-only `elapsed_micros: u64` (the call's elapsed time: `#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant` with `0_u64` on `wasm32`, never influencing any branch decision, output, or error).
//!   - The `invoke` event also carries `operation_kind`, plus `emitted_output_operation` on `Ok`, or `disposition` and `refusal_detail` on `Err` (the `Display` rendering of the `TransportError` for a family refusal detail, giving it as identifiers and form descriptors, or `"member_source"` for a member source, whose own `Display` text is never emitted).
//!   - The runner event carries the verified probe counts on `Ok`, or on `Err` `refusal_detail` (the `Display` rendering of the `TransportPortContractViolation`, wrapped cause diagnostics included, or `"member_source"` where the violation, or the contract violation it wraps, carries a member-source `TransportError`, whose own `Display` text is never emitted) and `disposition` whenever the violation, or the contract violation it wraps, carries a `TransportError`.
//!   - A corrupted-piece rejection also emits a corruption event (`member_identifier`, `operation_kind`, `wire_framing`, `verification_authority`, `failure_reason`), and a `DisconnectFault` interruption also emits an interruption event (`member_identifier`, `operation_kind`, `interruption_reason`, `verified_piece_count`, `remaining_piece_count`) carrying `governing_setting: "verified_pieces_before_interruption"`, the `TransportDisconnectRule` field that bounds the committed window for every simulated reason, `CallDeadlineElapsed` included.
//!   - An outcome event whose error reaches a declared bound carries `governing_setting`: `"MAX_TRANSPORT_LOCATOR_SET_COUNT"` (`LocatorSetExceedsMaximum`), `"MAX_TRANSPORT_CANDIDATE_PEERS"` (`CandidatePeerCountExceedsMaximum`), `"MAX_TRANSPORT_PIECE_BATCH_COUNT"` (`PieceBatchCountExceedsMaximum`, `MissingPieceSelectionExceedsMaximum`), `"MAX_VERIFIED_SLICES_PER_PIECE"` (`VerifiedSliceCountExceedsMaximum`), `"MAX_TRANSPORT_PIECE_PAYLOAD_BYTES"` (`PieceSizeExceedsTransportCeiling`, `VerifiedPiecePayloadExceedsMaximum`), `"streaming_u64_extent_ceiling"` (`ExtentExceedsStreamingU64Ceiling`), or, on the runner's `ZeroSamplesPerFormConfigured`, `"samples_per_form"`.
//! - Builders and function mocks (`mock.rs`):
//!   - Handed-collaborator `#[derive(Default)]` overrides and builder `RunTransportPortContractDepsOverrides { pub peer_seed_port: Option<Option<SharedTransportPort>> }` and `build_run_transport_port_contract_deps(call_deps: TransportCallDeps, corrupted_piece_port: SharedTransportPort, interrupted_transfer_port: SharedTransportPort, narrowed_scope_port: SharedTransportPort, overrides: RunTransportPortContractDepsOverrides) -> RunTransportPortContractDeps`, taking required collaborator port handles as leading handed parameters in declared field order.
//!   - Standard `#[derive(Default)]` `<Type>Overrides` and `build_<type>` builders for fault-rule and simulated-swarm records: `TransportPieceCorruptionRule`, `TransportDisconnectRule`, `TransportMemberSourceFaultConfig`, `TransportLiveLeaseFaultConfig`, `TransportKeyPayloadMismatchFaultConfig`, `TransportAlreadyClaimedFaultConfig`, `TransportReplayedFailureFaultConfig`, `SimulatedSwarmObjectKey`, `TransportSimulatedSwarmConstructorParams`, `TransportSimulatedSwarm` (`build_transport_simulated_swarm`), `InspectSimulatedSwarmParams`, `InspectSimulatedSwarmPayload`, and `SimulatedSwarmCatalogSnapshot`.
//!   - Standard `#[derive(Default)]` `<Type>Overrides` and `build_<type>` builders for substitute and port-contract records: `TransportPortSubstituteConstructorParams`, `TransportPortSubstitute` (`build_transport_port_substitute`), `SetSubstituteServiceStateParams`, `SetSubstituteServiceStatePayload`, `InspectSubstituteTargetParams`, `InspectSubstituteTargetPayload`, `SubstituteTargetInspection`, `RunTransportPortContractParams`, `RunTransportPortContractPayload` (composing `build_secret_wrapper` from [`boundary_wrappers::secret_wrapper`]), and `RunTransportPortContractSuccessReturn`.
//!   - Production-signature function mock `mock_run_transport_port_contract` (`RunTransportPortContractFn`).
//!
//! Branches (closed identifier projections, boundary text and wire-code admissions, `SimulatedSwarmObjectKey::from_target`, and canonical closed-set ordering):
//! - `BRANCH-SUBSTITUTE-IDENTIFIER-METADATA-AND-ORDER`: Condition: any closed variant of `TransportSubstituteDomain`, `TransportSimulatedWireFraming`, `TransportSubstituteFaultPersistence`, or `TransportPortContractPhase` is queried via `name(self)` or `wire_code(self)`, or compared via `PartialOrd` or `Ord` alongside `TransportPieceCorruptionRule`, `TransportDisconnectRule`, `TransportLiveLeaseFaultConfig`, `TransportKeyPayloadMismatchFaultConfig`, `TransportAlreadyClaimedFaultConfig`, `SimulatedSwarmObjectKey`, `TransportSimulatedSwarmConstructorParams`, `InspectSimulatedSwarmParams`, `InspectSimulatedSwarmPayload`, `SimulatedSwarmCatalogSnapshot`, `SetSubstituteServiceStateParams`, `InspectSubstituteTargetParams`, `RunTransportPortContractParams`, and `RunTransportPortContractSuccessReturn`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`), and derived `Ord` orders every `ALL` slice strictly ascending and orders parameter-bearing records deterministically by declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns the canonical `&'static str` spelling, nonzero `u8` wire code, or deterministic `std::cmp::Ordering`.
//! - `BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name` or `wire_code` matches a variant in `TransportSubstituteDomain::ALL`, `TransportSimulatedWireFraming::ALL`, `TransportSubstituteFaultPersistence::ALL`, or `TransportPortContractPhase::ALL` under `try_from_name` (`TryFrom<&str>`) or `try_from_wire_code` (`TryFrom<u8>`).
//!   Decision: total spelling or wire-code scan across `ALL` selects the unique owning variant.
//!   Dependency: `<Identifier>::name`, `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SUBSTITUTE-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name` or `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range wire codes).
//!   Decision: spelling or wire-code scan exhausts `ALL` without match and fails closed at the boundary.
//!   Dependency: `<Identifier>::name`, `<Identifier>::wire_code`.
//!   Outcome: returns `Err(TransportPortContractViolation::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })` or `Err(TransportPortContractViolation::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-OBJECT-KEY-FROM-TARGET`: Condition: `SimulatedSwarmObjectKey::from_target(target)` inspects a validated `&SwarmObjectTarget`.
//!   Decision: projects `(target.form().object_kind.merkle_object_role(), target.decoded_root(), target.total_byte_length(), target.piece_size_bytes(), target.piece_count())` so multi-homed compatible locators sharing one authenticated `bytes64` `MerkleRoot` map to the identical key while `MerkleObjectRole::Ciphertext` and `MerkleObjectRole::Sidecar` never collide (`SW-01`, `EC-02`).
//!   Dependency: `SwarmObjectTarget::form`, `TransportObjectKind::merkle_object_role`, `SwarmObjectTarget::decoded_root`, `SwarmObjectTarget::total_byte_length`, `SwarmObjectTarget::piece_size_bytes`, `SwarmObjectTarget::piece_count` from [`crate::declaration`].
//!   Outcome: returns `SimulatedSwarmObjectKey`.
//!
//! Branches (`TransportSimulatedSwarm::new`, `TransportSimulatedSwarm::inspect_catalog`, and secret-free `std::fmt::Debug` across `TransportSimulatedSwarm`, `TransportPortSubstituteConstructorParams`, `TransportPortSubstitute`, and `RunTransportPortContractDeps`):
//! - `BRANCH-SWARM-NEW-AND-CATALOG-SNAPSHOT`: Condition: `TransportSimulatedSwarm::new(params)` allocates an empty shared in-memory swarm catalog, or `TransportSimulatedSwarm::inspect_catalog(&self, params, payload)` snapshots its current staged objects.
//!   Decision: locks the internal `std::sync::Mutex` in a synchronous block recovering via `std::sync::PoisonError::into_inner`, collects staged `SimulatedSwarmObjectKey` entries into an ascending `BTreeSet`, sums registered locator counts via `usize::saturating_add`, and drops the guard before returning.
//!   Dependency: `std::sync::PoisonError::into_inner`, `usize::saturating_add`.
//!   Outcome: `new` returns `TransportSimulatedSwarm` and `inspect_catalog` returns `SimulatedSwarmCatalogSnapshot`.
//! - `BRANCH-SUBSTITUTE-SECRET-FREE-DEBUG`: Condition: `TransportSimulatedSwarm`, `TransportPortSubstituteConstructorParams`, `TransportPortSubstitute`, or `RunTransportPortContractDeps` is formatted through `std::fmt::Debug`.
//!   Decision: formats `TransportSimulatedSwarm` via staged-object and registered-locator counts, formats `TransportPortSubstituteConstructorParams` and `TransportPortSubstitute` via `declaration.identifier().name()`, `holder_scope.is_some()`, active service-state metadata, and invocation count, and formats `RunTransportPortContractDeps` via `TransportCallDeps` member spellings and boolean collaborator presence without requiring `Debug` on `dyn ITransportPort` or reading raw secret bytes.
//!   Dependency: `TransportDeclaration::identifier`, `TransportIdentifier::name` from [`crate::declaration`], `TransportCallDeps::fmt` from [`crate::call`], `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes a deterministic, secret-free debug summary and returns `std::fmt::Result`.
//!
//! Branches (`TransportPortSubstitute::new`, `TransportPortSubstitute::set_service_state`, and `TransportPortSubstitute::inspect_target_state`):
//! - `BRANCH-SUBSTITUTE-NEW-EXPLICIT-STATE`: Condition: `TransportPortSubstitute::new(params)` receives `TransportPortSubstituteConstructorParams` carrying explicit `declaration`, `holder_scope`, `initial_state`, and `simulated_swarm`.
//!   Decision: seals `declaration`, `holder_scope`, `simulated_swarm`, and the per-handle `std::sync::Mutex` initialized with `params.initial_state`, an empty local verified-piece `BTreeMap`, and `recorded_invocation_count: 0_u64` with zero runtime checks, zero hidden defaults, and zero `unwrap`, `expect`, or `panic!`.
//!   Dependency: none.
//!   Outcome: returns `TransportPortSubstitute`.
//! - `BRANCH-SUBSTITUTE-SET-SERVICE-STATE`: Condition: `TransportPortSubstitute::set_service_state(&self, params, payload)` replaces the active `TransportSubstituteServiceState` with `payload.next_state`.
//!   Decision: acquires the local runtime `std::sync::Mutex` (recovering via `std::sync::PoisonError::into_inner`), swaps `active_state` with `payload.next_state` via `std::mem::replace`, and drops the guard synchronously.
//!   Dependency: `std::sync::PoisonError::into_inner`, `std::mem::replace`.
//!   Outcome: returns the prior `TransportSubstituteServiceState`.
//! - `BRANCH-SUBSTITUTE-INSPECT-TARGET-ABSENT`: Condition: `TransportPortSubstitute::inspect_target_state(&self, params, payload)` inspects `payload.target` when `SimulatedSwarmObjectKey::from_target(&payload.target)` is absent from both `TransportSimulatedSwarm` and the substitute's local verified-piece ledger.
//!   Decision: reads the local runtime mutex and the swarm catalog mutex in separate non-overlapping synchronous blocks and reports zero staged pieces, empty registered locators, and empty locally verified pieces alongside `recorded_invocation_count`.
//!   Dependency: `SimulatedSwarmObjectKey::from_target`, `std::sync::PoisonError::into_inner`.
//!   Outcome: returns `SubstituteTargetInspection` with `staged_in_swarm: false`, `staged_piece_count: 0`, `complete_object_staged: false`, empty `registered_locators` and `locally_verified_piece_indices`, and `locally_verified_empty_root_leaf: false`.
//! - `BRANCH-SUBSTITUTE-INSPECT-TARGET-STAGED-OR-VERIFIED`: Condition: `TransportPortSubstitute::inspect_target_state(&self, params, payload)` inspects `payload.target` after one or more verified staging or acquisition calls for `SimulatedSwarmObjectKey::from_target(&payload.target)`.
//!   Decision: reads the local runtime mutex and the swarm catalog mutex in separate non-overlapping synchronous blocks and projects cumulative staged piece count (`0_u64` for a staged `0`-byte `EmptyObjectRootLeaf` with `complete_object_staged: true`, or `u64::try_from(staged_pieces.len()).unwrap_or(u64::MAX)` compared against `payload.target.piece_count()`), registered locators, and locally verified `PieceIndex`es (`< payload.target.piece_count()`) or `0`-byte root-leaf flag (`SW-01`, `EC-02`).
//!   Dependency: `SimulatedSwarmObjectKey::from_target`, `SwarmObjectTarget::piece_count` from [`crate::declaration`], `std::sync::PoisonError::into_inner`.
//!   Outcome: returns `SubstituteTargetInspection` reflecting exact cumulative staged and locally verified state.
//!
//! Branches (`TransportPortSubstitute::invoke` implementing `ITransportPort::invoke`):
//! - `BRANCH-INVOKE-HOLDER-SCOPE-REFUSAL@v2`: Condition: `recorded_invocation_count` increments via `u64::saturating_add(1_u64)` in its scoped local-mutex block, `self.holder_scope` is `Some(scope)`, and `scope` disallows `params.plan_params.operation_kind()`, `params.plan_params.target_form().object_kind`, `params.plan_params.locator_kind()`, or `params.plan_params.peer_dial_policy()`.
//!   Decision: enforces least-authority `TransportHolderScope` ahead of product wrapper decoding via infallible `TransportError::holder_scope_refusal` naming the violated `TransportCapabilityField` (`AllowedOperations`, `AllowedObjectKinds`, `AllowedLocatorKinds`, or `AllowedPeerDialPolicies`), `member_identifier: Some(self.declaration.identifier())`, and `idempotency_key: Some(payload.execution_context.idempotency_key)`.
//!   Dependency: `TransportHolderScope::allowed_operations`, `TransportHolderScope::allowed_object_kinds`, `TransportHolderScope::allowed_locator_kinds`, `TransportHolderScope::allowed_peer_dial_policies`, `TransportStagePlanParams::operation_kind`, `TransportStagePlanParams::target_form`, `TransportStagePlanParams::locator_kind`, `TransportStagePlanParams::peer_dial_policy` from [`crate::declaration`], `TransportError::holder_scope_refusal` from [`crate::error`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Err(TransportError)` with `disposition() == TransportDisposition::ValueRefusal` and `refusal_detail() == Some(&TransportRefusalDetail::HolderScopeRefusal { .. })`, with the invoke span and its outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSAL@v2`: Condition: any configured `holder_scope` permits `params.plan_params`, and pre-decode `accept_transport_composition` (`dag_provenance: None`, `execution_scope: payload.execution_context.idempotency_key.scope_kind()`, and slot form descriptors borrowed from `&payload.envelope` without decoding private canonical bytes while deferring empty-vector count bounds to `validate_receipt`) returns `Err(refusal)`.
//!   Decision: maps `EnvelopeFormMismatch` via `DistinctInputEnvelopeForms::compare` into infallible `TransportError::input_envelope_form_refusal`, maps `OutboardFormMismatch`, `VerifiedSliceFormMismatch`, `IncompletePieceCoverageForTranslation`, `SwarmLocatorFormMismatch`, and `CandidatePeerFormMismatch` into infallible `TransportError::slot_relation_refusal`, and maps `UnsupportedExecutionScope`, member-capability refusals, `ObjectTarget` constituent-form mismatches, and slot-presence or unfiltered-peer-form refusals into infallible `TransportError::input_slot_capability_refusal` ahead of wrapper decoding (`SW-01`).
//!   Dependency: `StageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `accept_transport_composition` from [`crate::acceptance`], `DistinctInputEnvelopeForms::compare`, `TransportError::input_envelope_form_refusal`, `TransportError::input_slot_capability_refusal`, `TransportError::slot_relation_refusal` from [`crate::error`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Err(TransportError)` with `disposition() == TransportDisposition::ValueRefusal` and `refusal_detail() == Some(&TransportRefusalDetail::ReceiptFormRefusal { .. })`, with the invoke span and its outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-INPUT-RECEIPT-VALIDATION-REFUSAL@v2`: Condition: pre-decode `holder_scope` and `accept_transport_composition` checks pass, and `payload.envelope.validate_receipt(ValidateTransportTransferEnvelopeParams { accepted_form: params.plan_params.expected_input_form() })` returns `Err(declaration_error)`.
//!   Decision: refuses malformed encodings, unsupported version tags, all-zero identities/roots/BTIH, `x.pe=` or raw IP literals in locators, bogon or port-`0` candidate peers, `ObservedUnfiltered` peer policies, out-of-bounds counts or `u64` streaming extents, non-ascending `PieceIndex` sequences, and cross-slot root/extent/identity disagreements before any state mutation via infallible `TransportError::declaration_validation_refusal` at `TransportReceiptBoundary::InputEnvelope` (`SW-01`, `EC-02`).
//!   Dependency: `TransportTransferEnvelope::validate_receipt` from [`crate::declaration`], `TransportError::declaration_validation_refusal` from [`crate::error`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Err(TransportError)` with `disposition() == TransportDisposition::ValueRefusal` and `refusal_detail() == Some(&TransportRefusalDetail::DeclarationValidation { boundary: TransportReceiptBoundary::InputEnvelope, error: declaration_error })`, with the invoke span and its outcome event, any `governing_setting` included, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-OUTER-EDGE-SERVICE-FAULT@v2`: Condition: pre-decode and input-receipt checks pass, and `active_state` is `OpaqueMemberSourceFault`, `LiveLeaseConflictFault`, `KeyPayloadMismatchFault`, `AlreadyClaimedOutputFault`, or `ReplayedFailureFault`.
//!   Decision: resets `active_state` to `HealthySwarm` inside the scoped local-mutex block when the fault's `persistence` is `TransportSubstituteFaultPersistence::OneShot` (retaining `active_state` when `Permanent`), drops the mutex guard, and constructs the corresponding `TransportError` infallibly via `TransportError::from_member_source`, `TransportError::live_lease_conflict`, `TransportError::key_payload_mismatch`, `TransportError::already_claimed_single_use_output`, or `TransportError::replayed_failure` without mutating swarm or local piece storage.
//!   Dependency: `TransportError::from_member_source`, `TransportError::live_lease_conflict`, `TransportError::key_payload_mismatch`, `TransportError::already_claimed_single_use_output`, `TransportError::replayed_failure` from [`crate::error`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Err(TransportError)` carrying the configured disposition and intact opaque `MemberSource` or outer-edge `TransportRefusalDetail`, with the invoke span and its outcome event, including the `"member_source"` refusal detail on a member source, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-TRANSLATE-ROOT-TO-LOCATOR@v2`: Condition: validated `payload.envelope` is `TransportTransferEnvelope::TranslateRootToLocator(translation_envelope)` and no outer-edge service fault fired (`TranslateRootToLocator` uses zero network peers).
//!   Decision: projects `SwarmLocatorTargetView` from `translation_envelope.target().identity()` and `decoded_root()`, deterministically derives a non-zero `20`-byte SHA-1-width BTIH and canonical lowercase `magnet:?xt=urn:btih:<40-hex>` URI (free of `x.pe=` and raw IPv4/IPv6 literals) via `TransportTransferEnvelope::compute_envelope_fingerprint` (`TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION`) on `SwarmLocatorKind::BitTorrentV1` or preserves `relay_hint_uri` on `SwarmLocatorKind::MerkleStreamNative`, and constructs `SwarmLocatorProduct` and `TransportLocatorTranslationProduct` under `params.plan_params.computed_output_form()` (`SW-01`, `EC-02`).
//!   Dependency: `TransportTransferEnvelope::compute_envelope_fingerprint`, `TransportLocatorTranslationProduct::try_new` from [`crate::declaration`], `SwarmLocatorProduct::try_new` from [`protocol_products::swarm_locators`], `TransportError::declaration_validation_refusal` from [`crate::error`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Ok(TransportFamilyOutput::LocatorTranslated(translation_product))`, with the invoke span and its outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-CORRUPTED-PIECE-MERKLE-REFUSAL@v2`: Condition: validated `payload.envelope` is `AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding` while `active_state` is `CorruptedPieceFault(rule)` whose `target_piece_index` matches an incoming piece (`None` matching a `0`-byte `EmptyObjectRootLeaf` or the leading piece of a non-empty batch, or `Some(target_idx)` present in the requested `PieceAcquisitionSelection::MissingPieces` or incoming `VerifiedPieceBatchPayload::Pieces`).
//!   Decision: resets `active_state` to `HealthySwarm` when `rule.persistence == TransportSubstituteFaultPersistence::OneShot` (retaining `active_state` when `Permanent`), evaluates `rule.wire_framing` (`LegacySha1PieceHashPassed` passing legacy BitTorrent v1 SHA-1 piece framing without trusting it under `TransportPieceVerificationAuthority::StreamingMerkleRootOnly`, or `NativeStreamingFrameReceived`), and rejects the corrupted piece during post-transport Option C1 streaming Merkle verification against `target.decoded_root()` (`CtMerkle512_4kV1` or `Blake3Bao1k`) before any bytes from the batch enter `TransportSimulatedSwarm` or the local verified-piece ledger (`SW-01`, `EC-02`).
//!   Dependency: `TransportError::piece_merkle_verification_refusal` from [`crate::error`], `SwarmObjectTarget::decoded_root` from [`crate::declaration`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Err(TransportError)` with `disposition() == TransportDisposition::ValueRefusal`, `disposition().preserves_resumable_pre_effect_state() == true`, and `refusal_detail() == Some(&TransportRefusalDetail::PieceMerkleVerificationRefusal { .. })`, with the invoke span, its corruption event, and its outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-DISCONNECT-AT-VERIFIED-BOUNDARY@v2`: Condition: validated `payload.envelope` is `AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding` (narrowed via `TransportNetworkOperationKind::narrow` to `TransportOperationKindNarrowing::Network(network_op)`), no `CorruptedPieceFault` matched, and `active_state` is `DisconnectFault(rule)`.
//!   Decision: resets `active_state` to `HealthySwarm` when `rule.persistence == TransportSubstituteFaultPersistence::OneShot` (retaining `active_state` when `Permanent`), commits at most the leading `usize::try_from(rule.verified_pieces_before_interruption)` Merkle-verified pieces of a non-empty batch (clamped strictly below the batch length so at least one piece or the `0`-byte root leaf remains interrupted, committing on `AcquireVerifiedPieces` only pieces already verified in `TransportSimulatedSwarm`) with zero unauthenticated partial bytes stored, computes `TransportResumableWindowProgress` infallibly via `TransportResumableWindowProgress::from_initial_geometry` or `TransportResumableWindowProgress::from_window_state`, and constructs `TransportError::resumable_transfer_interrupted`.
//!   Dependency: `TransportNetworkOperationKind::narrow`, `TransportResumableWindowProgress::from_initial_geometry`, `TransportResumableWindowProgress::from_window_state`, `TransportError::resumable_transfer_interrupted` from [`crate::error`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Err(TransportError)` with `disposition() == TransportDisposition::PreEffectFailure`, `disposition().preserves_resumable_pre_effect_state() == true`, and `refusal_detail() == Some(&TransportRefusalDetail::ResumableTransferInterrupted { .. })`, with the invoke span, its interruption event and `governing_setting`, and its outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-STAGE-VERIFIED-OBJECT-FOR-SEEDING@v2`: Condition: validated `payload.envelope` is `TransportTransferEnvelope::StageVerifiedObjectForSeeding(seed_envelope)` with no matching `CorruptedPieceFault` or `DisconnectFault`.
//!   Decision: stages `0`-byte `EmptyObjectRootLeaf` or merges each verified `VerifiedTransportPiece` by `PieceIndex` into the single shared `SimulatedSwarmObjectKey::from_target(seed_envelope.target())` record in `TransportSimulatedSwarm`, deduplicates and registers every `SwarmLocatorProduct` in `seed_envelope.locators()` by decoded `(SwarmLocatorScope, MerkleRoot, SwarmLocatorPayloadView)` onto that root-keyed object so multi-homed compatible locators share one stored object (`EC-02`), computes cumulative `staged_piece_count` and `complete_object_staged = (staged_piece_count == seed_envelope.target().piece_count())`, and constructs `VerifiedSeedStagingOutput`.
//!   Dependency: `SimulatedSwarmObjectKey::from_target`, `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `VerifiedSeedStagingOutput::try_new` from [`crate::declaration`], `std::sync::PoisonError::into_inner`.
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Ok(TransportFamilyOutput::ObjectStagedForSeeding(staged_output))`, with the invoke span and its outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-ACQUIRE-UNSEEDED-OR-MISSING-PIECE-INTERRUPTED@v2`: Condition: validated `payload.envelope` is `TransportTransferEnvelope::AcquireVerifiedPieces(acquire_envelope)` with no matching `CorruptedPieceFault` or `DisconnectFault`, and `TransportSimulatedSwarm` holds no entry for `SimulatedSwarmObjectKey::from_target(acquire_envelope.target())`, holds no registered locator matching any entry in `acquire_envelope.locators()`, or lacks the `0`-byte `EmptyObjectRootLeaf` or one or more requested `PieceIndex`es in `acquire_envelope.selection()`.
//!   Decision: commits any leading contiguous prefix of requested `PieceIndex`es already present and Merkle-verified in `TransportSimulatedSwarm` into the substitute's local verified-piece ledger while exposing zero unauthenticated partial bytes for missing pieces, computes infallible `TransportResumableWindowProgress` pointing at the earliest missing `PieceIndex` (or `EmptyObject` on a `0`-byte target), and constructs `TransportError::resumable_transfer_interrupted` with `reason: TransportInterruptionReason::NoReachableCandidatePeers`.
//!   Dependency: `SimulatedSwarmObjectKey::from_target`, `TransportNetworkOperationKind::narrow`, `TransportResumableWindowProgress::from_initial_geometry`, `TransportResumableWindowProgress::from_window_state`, `TransportError::resumable_transfer_interrupted` from [`crate::error`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Err(TransportError)` with `disposition() == TransportDisposition::PreEffectFailure` and `refusal_detail() == Some(&TransportRefusalDetail::ResumableTransferInterrupted { reason: TransportInterruptionReason::NoReachableCandidatePeers, .. })`, with the invoke span and its outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-INVOKE-ACQUIRE-VERIFIED-PIECES-SUCCESS@v3`: Condition: validated `payload.envelope` is `TransportTransferEnvelope::AcquireVerifiedPieces(acquire_envelope)` with no matching `CorruptedPieceFault` or `DisconnectFault`, and `TransportSimulatedSwarm` holds `SimulatedSwarmObjectKey::from_target(acquire_envelope.target())` with a registered locator matching an `active_locator` in `acquire_envelope.locators()` and complete verified coverage for `acquire_envelope.selection()`.
//!   Decision: selects the earliest matching `active_locator` from `acquire_envelope.locators()`, decodes and verifies every requested `MerkleVerifiedSliceProduct` against `acquire_envelope.target().decoded_root()` and `total_byte_length()` under `CommitmentSchemeId` (preserving `MerkleVerifiedSliceView` boundary-leaf witness bytes `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` when re-encoding via `MerkleVerifiedSliceProduct::try_new` across differing `merkle_codec_kind` multi-homed callers), records all verified `PieceIndex`es (or `0`-byte root-leaf completion) in the substitute's local verified-piece ledger, computes `remaining_unfetched_piece_count` via `acquire_envelope.target().piece_count().checked_sub(cumulative_verified_count)`, and constructs `VerifiedPieceAcquisitionOutput` (`SW-01@v3`, `EC-02@v3`).
//!   Dependency: `SimulatedSwarmObjectKey::from_target`, `MerkleVerifiedSliceProduct::decode_receipt`, `MerkleVerifiedSliceProduct::try_new` from [`protocol_products::merkle_commitment`], `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `VerifiedTransportPiece::try_new`, `VerifiedPieceAcquisitionOutput::try_new` from [`crate::declaration`].
//!   Outcome: returns a ready `TransportPortCallFuture` resolving to `Ok(TransportFamilyOutput::VerifiedPiecesAcquired(acquisition_output))`, with the invoke span and its outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//!
//! Branches (`TransportPortContractViolation::fmt` for `std::fmt::Display` and `TransportPortContractViolation::source` for `std::error::Error`):
//! - `BRANCH-PORT-VIOLATION-DISPLAY-SECRET-FREE`: Condition: any `TransportPortContractViolation` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical `<Identifier>::name()` spellings, non-secret piece and window counts, closed form descriptors, or wrapped cause diagnostics with zero raw secret bytes.
//!   Dependency: `TransportSubstituteDomain::name`, `TransportPortContractPhase::name`, `TransportIdentifier::name`, `TransportDeclarationError::fmt` from [`crate::declaration`], `TransportDisposition::name`, `TransportError::fmt` from [`crate::error`], `TransportCompositionRefusal::fmt` from [`crate::acceptance`], `TransportContractViolation::fmt` from [`crate::call`], `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-PORT-VIOLATION-SOURCE-DELEGATE`: Condition: `std::error::Error::source(&self)` inspects `ProducerOrConsumerContract(inner)`, `AcceptanceRejectedAdmittedPortForm { refusal, .. }`, `PortOperationFailed { error, .. }`, `PortOutputValidationFailed { error, .. }`, or `UnexpectedPortRefusalShape { error, .. }`.
//!   Decision: exhaustive `match` exposes the wrapped `TransportContractViolation`, `TransportCompositionRefusal`, `TransportError`, or `TransportDeclarationError` reference unchanged so callers preserve full type recovery and `TransportError::downcast_member_source_ref`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-PORT-VIOLATION-SOURCE-LOCAL`: Condition: `std::error::Error::source(&self)` inspects any identifier, precondition, determinism, multi-homed, incremental-progress, expected-refusal, window-progress, or counter-overflow variant originating directly in `port_substitute`.
//!   Decision: exhaustive `match` reports zero nested error cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`run_transport_port_contract`):
//! - `BRANCH-PORT-CONTRACT-PRECONDITION-REFUSAL@v2`: Condition: `params.declaration.identifier() != params.identifier`, `params.sample_params.samples_per_form == 0`, `!deps.call_deps.members.contains_key(&params.identifier)`, no stage plan configuration admitted by `params.declaration` is excluded by `params.narrowed_holder_scope`, or zero network (`AcquireVerifiedPieces` and `StageVerifiedObjectForSeeding`) stage forms are admitted by `(params.declaration, params.holder_scope)`.
//!   Decision: refuses mismatched declarations, zero-sample configurations, unwired subject ports, vacuous least-authority holder scopes, or declaration matrices lacking network transfer coverage fail-closed under `TransportPortContractPhase::PreconditionAndScopeCheck`.
//!   Dependency: `TransportDeclaration::identifier`, `TransportHolderScope::permits_stage_plan_params` from [`crate::declaration`], `accept_transport_composition` from [`crate::acceptance`].
//!   Outcome: returns `Err(TransportPortContractViolation::DeclarationIdentifierMismatch { .. })`, `Err(TransportPortContractViolation::ZeroSamplesPerFormConfigured { .. })`, `Err(TransportPortContractViolation::SubjectMemberMissingFromCallDeps { .. })`, `Err(TransportPortContractViolation::NarrowedHolderScopeDoesNotRestrictDeclaration { .. })`, or `Err(TransportPortContractViolation::NoNetworkFormAdmittedForPortVerification { .. })`, with the runner span and its refusal outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-FAILURE@v2`: Condition: preconditions pass, and `run_transport_producer_contract` or `run_transport_consumer_contract` from [`crate::call`] over `(deps.call_deps, deps.peer_seed_port)` returns `Err(contract_violation)`.
//!   Decision: surfaces the intact `TransportContractViolation` under `TransportPortContractPhase::ProducerAndConsumerContracts` without altering inner `TransportError`, `TransportDeclarationError`, or `TransportCompositionRefusal` causes (`SW-01`, `EC-02`).
//!   Dependency: `run_transport_producer_contract`, `run_transport_consumer_contract` from [`crate::call`].
//!   Outcome: returns `Err(TransportPortContractViolation::ProducerOrConsumerContract(Box::new(contract_violation)))`, with the runner span and its failure outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-PORT-CONTRACT-TRANSLATION-OR-MULTI-HOMED-VIOLATION@v3`: Condition: producer and consumer contracts pass, and during `TransportPortContractPhase::RootTranslationAndObjectIsolation` or `TransportPortContractPhase::MultiHomedSharedObjectTransfer` pre-run `accept_transport_composition` fails, `TranslateRootToLocator`, `StageVerifiedObjectForSeeding`, or `AcquireVerifiedPieces` fails, repeated `TranslateRootToLocator` calls for one authenticated `SwarmObjectTarget` emit differing `SwarmLocatorProduct` values, cross-target ciphertext versus per-parameter-set `HeaderSidecar` binding unexpectedly succeeds or fails outside `TransportDisposition::ValueRefusal`, multi-homed compatible locators attached to one `bytes64`-root-keyed object yield divergent `MerkleRoot` or piece bytes (`SW-01@v3`, `EC-02@v3`), or `usize::checked_add` overflows.
//!   Decision: halts at the offending translation, object-isolation, or multi-homed sharing probe over synthesized `MerkleVerifiedSliceView` fixtures carrying boundary-leaf witness bytes (`leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`), returning the intact refusal or divergence diagnostic.
//!   Dependency: `accept_transport_composition` from [`crate::acceptance`], `call_transport` from [`crate::call`], `ITransportPort::invoke` from [`crate::port`], `build_transport_transfer_envelope_form_samples`, `TransportFamilyOutput::validate_receipt` from [`crate::declaration`], `SwarmLocatorProduct::decode_receipt`, `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(TransportPortContractViolation::AcceptanceRejectedAdmittedPortForm { .. })`, `Err(TransportPortContractViolation::PortOperationFailed { .. })`, `Err(TransportPortContractViolation::PortOutputValidationFailed { .. })`, `Err(TransportPortContractViolation::NonDeterministicRootToLocatorTranslation { .. })`, `Err(TransportPortContractViolation::ExpectedPortRefusalAccepted { .. })`, `Err(TransportPortContractViolation::UnexpectedPortRefusalShape { .. })`, `Err(TransportPortContractViolation::MultiHomedObjectDivergence { .. })`, or `Err(TransportPortContractViolation::CheckedCounterOverflow { .. })`, with the runner span and its failure outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v3`: Condition: translation and multi-homed probes pass, and during `TransportPortContractPhase::IncrementalStagingAndWindowAcquisition` or `TransportPortContractPhase::HolderScopeAndDirectPortGate` incremental multi-window `StageVerifiedObjectForSeeding` reports inconsistent `staged_piece_count` or `complete_object_staged`, sequential `PieceAcquisitionSelection::MissingPieces` windows report invalid `remaining_unfetched_piece_count` or mismatched verified piece bytes, `deps.narrowed_scope_port.invoke` accepts a call disallowed by `params.narrowed_holder_scope` or fails outside `TransportDisposition::ValueRefusal` with `TransportRefusalDetail::HolderScopeRefusal`, or direct `ITransportPort::invoke` pre-decode `ReceiptFormRefusal` or `DeclarationValidation` gating accepts an invalid request or misclassifies its disposition.
//!   Decision: enforces stateful multi-window staging and acquisition accounting over synthesized `MerkleVerifiedSliceView` fixtures carrying boundary-leaf witness bytes (`leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`) alongside direct `ITransportPort::invoke` pre-decode least-authority and receipt refusal gates (`SW-01@v3`, `EC-02@v3`).
//!   Dependency: `ITransportPort::invoke` from [`crate::port`], `call_transport` from [`crate::call`], `VerifiedTransportPiece::reassemble_verified_bytes` from [`crate::declaration`], `TransportError::disposition`, `TransportError::refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(TransportPortContractViolation::PortOperationFailed { .. })`, `Err(TransportPortContractViolation::PortOutputValidationFailed { .. })`, `Err(TransportPortContractViolation::IncrementalStagingProgressInconsistent { .. })`, `Err(TransportPortContractViolation::IncrementalAcquisitionRemainingCountInvalid { .. })`, `Err(TransportPortContractViolation::ExpectedPortRefusalAccepted { .. })`, `Err(TransportPortContractViolation::UnexpectedPortRefusalShape { .. })`, or `Err(TransportPortContractViolation::CheckedCounterOverflow { .. })`, with the runner span and its failure outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v3`: Condition: incremental window and holder-scope probes pass, and either `deps.corrupted_piece_port.invoke` on `TransportPortContractPhase::CorruptedPieceMerkleRefusal` accepts a corrupted piece or fails outside `TransportDisposition::ValueRefusal` with `TransportRefusalDetail::PieceMerkleVerificationRefusal` (`SW-01@v3`, `EC-02@v3`), or `deps.interrupted_transfer_port.invoke` on `TransportPortContractPhase::InterruptionAndMissingWindowResume` succeeds instead of interrupting, fails outside `TransportDisposition::PreEffectFailure` (`!error.disposition().preserves_resumable_pre_effect_state()`), reports out-of-bounds `TransportResumableWindowProgress`, or fails to complete verified missing-piece resumption via `call_transport` on `deps.call_deps`.
//!   Decision: enforces fail-closed post-transport Option C1 streaming Merkle piece-corruption rejection before storage over synthesized `MerkleVerifiedSliceView` fixtures carrying boundary-leaf witness bytes (`leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`) (`SW-01@v3`, `EC-02@v3`) and verified-piece-boundary interruption recovery without unauthenticated partial byte exposure.
//!   Dependency: `ITransportPort::invoke` from [`crate::port`], `call_transport` from [`crate::call`], `TransportDisposition::preserves_resumable_pre_effect_state`, `TransportError::disposition`, `TransportError::cause`, `TransportError::refusal_detail` from [`crate::error`], `VerifiedPieceAcquisitionOutput::validate_against_request` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportPortContractViolation::ExpectedPortRefusalAccepted { .. })`, `Err(TransportPortContractViolation::UnexpectedPortRefusalShape { .. })`, `Err(TransportPortContractViolation::InterruptedWindowProgressInvalid { .. })`, `Err(TransportPortContractViolation::PortOperationFailed { .. })`, `Err(TransportPortContractViolation::PortOutputValidationFailed { .. })`, or `Err(TransportPortContractViolation::CheckedCounterOverflow { .. })`, with the runner span and its failure outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-PORT-CONTRACT-VERIFIED@v3`: Condition: preconditions, `run_transport_producer_contract`, `run_transport_consumer_contract`, `TranslateRootToLocator` determinism and ciphertext-versus-sidecar target isolation, multi-homed compatible-locator shared-object retrieval, incremental piece-window staging and missing-piece acquisition, direct `ITransportPort::invoke` least-authority `HolderScopeRefusal` and pre-decode receipt gating, post-transport streaming Merkle corrupted-piece refusal (`SW-01@v3`, `EC-02@v3`), and interrupted-window `PreEffectFailure` resumption all succeed.
//!   Decision: verifies `MerkleVerifiedSliceView` boundary-leaf witness bytes (`leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`) across multi-homed codec re-encoding and synthesized verified-slice fixtures and aggregates verified probe counts across every port-contract phase via `usize::checked_add` alongside `producer_summary` and `consumer_summary`.
//!   Dependency: `run_transport_producer_contract`, `run_transport_consumer_contract`, `call_transport` from [`crate::call`], `ITransportPort::invoke` from [`crate::port`], `accept_transport_composition` from [`crate::acceptance`], `usize::checked_add`.
//!   Outcome: returns `Ok(RunTransportPortContractSuccessReturn { identifier: params.identifier, producer_summary, consumer_summary, verified_translation_determinism_count, verified_multi_homed_object_count, verified_incremental_window_count, verified_piece_corruption_refusal_count, verified_resumable_interruption_count, verified_holder_scope_refusal_count })`, with the runner span's run key, stage identifier, and member identifier and the completion event's duration and probe counts verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.

mod identifiers;
mod interface;
mod interface_violation;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_substitute_and_contract;
mod port_contract_fault_phases;
mod port_contract_helpers;
mod port_contract_multi_homed_phase;
mod port_contract_phases;
mod port_contract_synthesis;
mod port_contract_window_and_fault_phases;
mod simulated_swarm;
mod substitute;
mod substitute_faults;
mod substitute_helpers;
mod substitute_swarm_ops;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_defective_port;
#[cfg(test)]
mod test_identifiers_and_swarm;
#[cfg(test)]
mod test_port_contract_runner;
#[cfg(test)]
mod test_port_contract_verified;
#[cfg(test)]
mod test_simulated_swarm;
#[cfg(test)]
mod test_substitute_invoke;
#[cfg(test)]
mod test_substitute_outer_faults;
#[cfg(test)]
mod test_substitute_resumable;
#[cfg(test)]
mod test_substitute_transfers;
#[cfg(test)]
mod test_violation_and_preconditions;
mod violation_fmt;

use std::fmt::{Debug, Formatter};
use std::time::Instant;

use tracing::Instrument;

use crate::call::{
    RunTransportConsumerContractDeps, RunTransportConsumerContractParams,
    RunTransportConsumerContractPayload, RunTransportProducerContractDeps,
    RunTransportProducerContractParams, RunTransportProducerContractPayload,
    run_transport_consumer_contract, run_transport_producer_contract,
};
use crate::declaration::TransportStagePlanParams;

use self::port_contract_fault_phases::{
    verify_corrupted_piece_merkle_refusal, verify_interruption_and_missing_window_resume,
};
use self::port_contract_helpers::collect_admitted_plans;
use self::port_contract_multi_homed_phase::verify_multi_homed_shared_object_transfer;
use self::port_contract_phases::{
    PortPhaseContext, find_primary_network_pair, verify_translation_determinism_and_isolation,
};
use self::port_contract_window_and_fault_phases::{
    verify_holder_scope_and_direct_port_gate, verify_incremental_staging_and_window_acquisition,
};
use self::substitute_faults::{service_state_label, service_state_persistence};

pub use self::interface::{
    InspectSimulatedSwarmParams, InspectSimulatedSwarmPayload, InspectSubstituteTargetParams,
    InspectSubstituteTargetPayload, RunTransportPortContractDeps, RunTransportPortContractFn,
    RunTransportPortContractFuture, RunTransportPortContractParams,
    RunTransportPortContractPayload, RunTransportPortContractReturn,
    RunTransportPortContractSuccessReturn, SetSubstituteServiceStateParams,
    SetSubstituteServiceStatePayload, SimulatedSwarmCatalogSnapshot, SimulatedSwarmObjectKey,
    SubstituteTargetInspection, TransportAlreadyClaimedFaultConfig, TransportDisconnectRule,
    TransportKeyPayloadMismatchFaultConfig, TransportLiveLeaseFaultConfig,
    TransportMemberSourceFaultConfig, TransportPieceCorruptionRule, TransportPortContractPhase,
    TransportPortContractPhaseAdmissionReturn, TransportPortSubstituteConstructorParams,
    TransportReplayedFailureFaultConfig, TransportSimulatedSwarmConstructorParams,
    TransportSimulatedWireFraming, TransportSimulatedWireFramingAdmissionReturn,
    TransportSubstituteDomain, TransportSubstituteDomainAdmissionReturn,
    TransportSubstituteFaultPersistence, TransportSubstituteFaultPersistenceAdmissionReturn,
    TransportSubstituteServiceState,
};
pub use self::interface_violation::TransportPortContractViolation;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    InspectSimulatedSwarmParamsOverrides, InspectSimulatedSwarmPayloadOverrides,
    SimulatedSwarmCatalogSnapshotOverrides, SimulatedSwarmObjectKeyOverrides,
    TransportAlreadyClaimedFaultConfigOverrides, TransportDisconnectRuleOverrides,
    TransportKeyPayloadMismatchFaultConfigOverrides, TransportLiveLeaseFaultConfigOverrides,
    TransportMemberSourceFaultConfigOverrides, TransportPieceCorruptionRuleOverrides,
    TransportReplayedFailureFaultConfigOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, build_inspect_simulated_swarm_params,
    build_inspect_simulated_swarm_payload, build_simulated_swarm_catalog_snapshot,
    build_simulated_swarm_object_key, build_transport_already_claimed_fault_config,
    build_transport_disconnect_rule, build_transport_key_payload_mismatch_fault_config,
    build_transport_live_lease_fault_config, build_transport_member_source_fault_config,
    build_transport_piece_corruption_rule, build_transport_replayed_failure_fault_config,
    build_transport_simulated_swarm, build_transport_simulated_swarm_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_substitute_and_contract::{
    InspectSubstituteTargetParamsOverrides, InspectSubstituteTargetPayloadOverrides,
    RunTransportPortContractDepsOverrides, RunTransportPortContractParamsOverrides,
    RunTransportPortContractPayloadOverrides, RunTransportPortContractSuccessReturnOverrides,
    SetSubstituteServiceStateParamsOverrides, SetSubstituteServiceStatePayloadOverrides,
    SubstituteTargetInspectionOverrides, TransportPortSubstituteConstructorParamsOverrides,
    build_inspect_substitute_target_params, build_inspect_substitute_target_payload,
    build_run_transport_port_contract_deps, build_run_transport_port_contract_params,
    build_run_transport_port_contract_payload, build_run_transport_port_contract_success_return,
    build_set_substitute_service_state_params, build_set_substitute_service_state_payload,
    build_substitute_target_inspection, build_transport_port_substitute,
    build_transport_port_substitute_constructor_params, mock_run_transport_port_contract,
};
pub use self::simulated_swarm::TransportSimulatedSwarm;
pub use self::substitute::TransportPortSubstitute;

impl Debug for TransportPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportPortSubstituteConstructorParams")
            .field("member_identifier", &self.declaration.identifier().name())
            .field("has_holder_scope", &self.holder_scope.is_some())
            .field("initial_state", &service_state_label(&self.initial_state))
            .field(
                "initial_state_persistence",
                &service_state_persistence(&self.initial_state),
            )
            .field("simulated_swarm", &self.simulated_swarm)
            .finish()
    }
}

impl Debug for RunTransportPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunTransportPortContractDeps")
            .field("call_deps", &self.call_deps)
            .field("has_peer_seed_port", &self.peer_seed_port.is_some())
            .field("has_corrupted_piece_port", &true)
            .field("has_interrupted_transfer_port", &true)
            .field("has_narrowed_scope_port", &true)
            .finish()
    }
}

/// Executes the reusable `transport-port` port-contract verification suite across producer and consumer contracts, root-to-locator determinism, ciphertext-versus-sidecar object isolation, multi-homed compatible-locator sharing, incremental multi-window staging and acquisition, direct least-authority holder-scope and receipt gating, post-transport Option C1 streaming Merkle corrupted-piece refusal, and interrupted-window resumption (`SW-01`, `EC-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01, EC-02, BRANCH-PORT-CONTRACT-PRECONDITION-REFUSAL
/// // Contract: run_transport_port_contract refuses an unwired subject TransportIdentifier in call_deps fail-closed with SubjectMemberMissingFromCallDeps before claiming port conformance.
/// // Arrange: empty TransportCallDeps, healthy collaborator TransportPortSubstitute handles, and default RunTransportPortContractParams and RunTransportPortContractPayload.
/// // Act: poll run_transport_port_contract to completion.
/// // Assert: returns whole-equal Err(TransportPortContractViolation::SubjectMemberMissingFromCallDeps { identifier: TransportIdentifier::Rqbit }).
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use transport_port::call::{TransportCallDepsOverrides, build_transport_call_deps};
/// use transport_port::declaration::TransportIdentifier;
/// use transport_port::port::SharedTransportPort;
/// use transport_port::port_substitute::{
///     RunTransportPortContractDepsOverrides, RunTransportPortContractParamsOverrides,
///     RunTransportPortContractPayloadOverrides, TransportPortContractViolation,
///     TransportPortSubstituteConstructorParamsOverrides,
///     build_run_transport_port_contract_deps, build_run_transport_port_contract_params,
///     build_run_transport_port_contract_payload, build_transport_port_substitute,
///     run_transport_port_contract,
/// };
///
/// // Arrange
/// let port: SharedTransportPort = Arc::new(build_transport_port_substitute(
///     TransportPortSubstituteConstructorParamsOverrides::default(),
/// ));
/// let deps = build_run_transport_port_contract_deps(
///     build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides),
///     Arc::clone(&port),
///     Arc::clone(&port),
///     port,
///     RunTransportPortContractDepsOverrides::default(),
/// );
/// let params = build_run_transport_port_contract_params(
///     RunTransportPortContractParamsOverrides::default(),
/// );
/// let payload = build_run_transport_port_contract_payload(
///     RunTransportPortContractPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_transport_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) else {
///     panic!("precondition refusal resolves immediately");
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(TransportPortContractViolation::SubjectMemberMissingFromCallDeps {
///         identifier: TransportIdentifier::Rqbit,
///     })
/// );
/// ```
pub fn run_transport_port_contract<'a>(
    deps: &'a RunTransportPortContractDeps,
    params: RunTransportPortContractParams,
    payload: RunTransportPortContractPayload,
) -> RunTransportPortContractFuture<'a> {
    let span = tracing::info_span!(
        "run_transport_port_contract",
        member_identifier = params.identifier.name()
    );
    Box::pin(
        async move {
            let started_at = Instant::now();
            if params.declaration.identifier() != params.identifier {
                return Err(
                    TransportPortContractViolation::DeclarationIdentifierMismatch {
                        expected_identifier: params.identifier,
                        declared_identifier: params.declaration.identifier(),
                    },
                );
            }
            if params.sample_params.samples_per_form == 0 {
                return Err(
                    TransportPortContractViolation::ZeroSamplesPerFormConfigured {
                        identifier: params.identifier,
                    },
                );
            }
            let Some(subject_port) = deps.call_deps.members.get(&params.identifier) else {
                return Err(
                    TransportPortContractViolation::SubjectMemberMissingFromCallDeps {
                        identifier: params.identifier,
                    },
                );
            };

            let all_declaration_plans = collect_admitted_plans(&params.declaration, None);
            let disallowed_by_narrowed: Vec<TransportStagePlanParams> = all_declaration_plans
                .into_iter()
                .filter(|plan| {
                    !params
                        .narrowed_holder_scope
                        .permits_stage_plan_params(*plan)
                })
                .collect();
            if disallowed_by_narrowed.is_empty() {
                return Err(
                    TransportPortContractViolation::NarrowedHolderScopeDoesNotRestrictDeclaration {
                        identifier: params.identifier,
                    },
                );
            }

            let admitted_plans =
                collect_admitted_plans(&params.declaration, params.holder_scope.as_ref());
            let Some(primary_network_pair) = find_primary_network_pair(&admitted_plans) else {
                return Err(
                    TransportPortContractViolation::NoNetworkFormAdmittedForPortVerification {
                        identifier: params.identifier,
                    },
                );
            };

            let producer_summary = run_transport_producer_contract(
                &RunTransportProducerContractDeps {
                    call_deps: deps.call_deps.clone(),
                    peer_seed_port: deps.peer_seed_port.clone(),
                },
                RunTransportProducerContractParams {
                    identifier: params.identifier,
                    declaration: params.declaration.clone(),
                    holder_scope: params.holder_scope.clone(),
                    sample_params: params.sample_params,
                },
                RunTransportProducerContractPayload {
                    execution_context: payload.execution_context,
                    seed_peer_endpoints: payload.seed_peer_endpoints.clone(),
                },
            )
            .await
            .map_err(|violation| {
                TransportPortContractViolation::ProducerOrConsumerContract(Box::new(violation))
            })?;

            let consumer_summary = run_transport_consumer_contract(
                &RunTransportConsumerContractDeps {
                    call_deps: deps.call_deps.clone(),
                    peer_seed_port: deps.peer_seed_port.clone(),
                },
                RunTransportConsumerContractParams {
                    identifier: params.identifier,
                    declaration: params.declaration.clone(),
                    holder_scope: params.holder_scope.clone(),
                    sample_params: params.sample_params,
                },
                RunTransportConsumerContractPayload {
                    execution_context: payload.execution_context,
                    seed_peer_endpoints: payload.seed_peer_endpoints.clone(),
                    fingerprint_digest_key: payload.fingerprint_digest_key.clone(),
                    fingerprint_secret_context: payload.fingerprint_secret_context.clone(),
                },
            )
            .await
            .map_err(|violation| {
                TransportPortContractViolation::ProducerOrConsumerContract(Box::new(violation))
            })?;

            let phase_ctx = PortPhaseContext {
                deps,
                subject_port,
                params: &params,
                payload: &payload,
                admitted_plans: &admitted_plans,
            };

            let verified_translation_determinism_count =
                verify_translation_determinism_and_isolation(
                    &phase_ctx,
                    primary_network_pair.seed_plan,
                    primary_network_pair.acquire_plan,
                )
                .await?;
            let verified_multi_homed_object_count =
                verify_multi_homed_shared_object_transfer(&phase_ctx, primary_network_pair).await?;
            let verified_incremental_window_count =
                verify_incremental_staging_and_window_acquisition(&phase_ctx, primary_network_pair)
                    .await?;
            let verified_holder_scope_refusal_count = verify_holder_scope_and_direct_port_gate(
                &phase_ctx,
                primary_network_pair,
                &disallowed_by_narrowed,
            )
            .await?;
            let verified_piece_corruption_refusal_count =
                verify_corrupted_piece_merkle_refusal(&phase_ctx, primary_network_pair).await?;
            let verified_resumable_interruption_count =
                verify_interruption_and_missing_window_resume(&phase_ctx, primary_network_pair)
                    .await?;

            let elapsed_micros =
                u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
            tracing::info!(
                elapsed_micros,
                member_identifier = params.identifier.name(),
                verified_translation_determinism_count,
                verified_multi_homed_object_count,
                verified_incremental_window_count,
                verified_piece_corruption_refusal_count,
                verified_resumable_interruption_count,
                verified_holder_scope_refusal_count,
                "transport port contract suite completed cleanly"
            );

            Ok(RunTransportPortContractSuccessReturn {
                identifier: params.identifier,
                producer_summary,
                consumer_summary,
                verified_translation_determinism_count,
                verified_multi_homed_object_count,
                verified_incremental_window_count,
                verified_piece_corruption_refusal_count,
                verified_resumable_interruption_count,
                verified_holder_scope_refusal_count,
            })
        }
        .instrument(span),
    )
}
