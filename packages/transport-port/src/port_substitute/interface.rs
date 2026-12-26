//! Closed substitute and port-contract identifiers, deterministic fault-configuration records, simulated-swarm keys and snapshots, substitute parameter/inspection structs, and four-slot [`super::run_transport_port_contract`] types for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{FencingToken, ObservedSettlementOutcome};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::merkle_commitment::{MerkleObjectRole, MerkleRoot};
use protocol_products::piece_geometry::PieceIndex;
use protocol_products::swarm_locators::{CandidatePeerEndpoint, SwarmLocatorProduct};

use crate::call::{
    RunTransportConsumerContractSuccessReturn, RunTransportProducerContractSuccessReturn,
    TransportCallDeps,
};
use crate::declaration::{
    SwarmObjectTarget, TransportDeclaration, TransportExecutionContext, TransportFormSampleParams,
    TransportHolderScope, TransportIdentifier,
};
use crate::error::{
    DistinctInputFingerprints, SyntheticTransportMemberError, TransportAlreadyClaimedDisposition,
    TransportDisposition, TransportInterruptionReason, TransportLiveLeaseDisposition,
    TransportPieceVerificationFailureReason, TransportReplayedFailureDisposition,
};
use crate::port::SharedTransportPort;

use super::TransportSimulatedSwarm;
use super::interface_violation::TransportPortContractViolation;

/// Closed identifier naming every closed-set domain in [`super`] for typed unknown-spelling and unknown-wire-code boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportSubstituteDomain {
    /// Closed [`TransportSubstituteDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`TransportSimulatedWireFraming`] domain (`"wire_framing"`, wire code `2_u8`).
    WireFraming,
    /// Closed [`TransportSubstituteFaultPersistence`] domain (`"fault_persistence"`, wire code `3_u8`).
    FaultPersistence,
    /// Closed [`TransportPortContractPhase`] domain (`"port_contract_phase"`, wire code `4_u8`).
    PortContractPhase,
}

/// Two-arm boundary admission return alias for [`TransportSubstituteDomain`].
pub type TransportSubstituteDomainAdmissionReturn =
    Result<TransportSubstituteDomain, TransportPortContractViolation>;

/// Closed wire-framing classification distinguishing simulated remote pieces that passed legacy BitTorrent v1 `20`-byte SHA-1 piece-hash framing from native Merkle-stream frames ahead of mandatory Option C1 streaming Merkle verification (`SW-01`, `EC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportSimulatedWireFraming {
    /// Simulated piece passed legacy BitTorrent v1 `20`-byte SHA-1 piece framing before failing post-transport Option C1 streaming Merkle verification (`"legacy_sha1_piece_hash_passed"`, wire code `1_u8`).
    LegacySha1PieceHashPassed,
    /// Simulated piece arrived over native Merkle-stream framing before failing post-transport Option C1 streaming Merkle verification (`"native_streaming_frame_received"`, wire code `2_u8`).
    NativeStreamingFrameReceived,
}

/// Two-arm boundary admission return alias for [`TransportSimulatedWireFraming`].
pub type TransportSimulatedWireFramingAdmissionReturn =
    Result<TransportSimulatedWireFraming, TransportPortContractViolation>;

/// Closed fault-lifecycle policy governing whether an injected [`TransportSubstituteServiceState`] resets atomically to `HealthySwarm` once triggered or persists across calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportSubstituteFaultPersistence {
    /// Resets `active_state` atomically to [`TransportSubstituteServiceState::HealthySwarm`] once triggered (`"one_shot"`, wire code `1_u8`).
    OneShot,
    /// Retains the active fault state across repeated invocations (`"permanent"`, wire code `2_u8`).
    Permanent,
}

/// Two-arm boundary admission return alias for [`TransportSubstituteFaultPersistence`].
pub type TransportSubstituteFaultPersistenceAdmissionReturn =
    Result<TransportSubstituteFaultPersistence, TransportPortContractViolation>;

/// Closed execution stage identifier reporting where [`super::run_transport_port_contract`] detected a [`TransportPortContractViolation`] (`SW-01`, `EC-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v4, EC-02@v4, BRANCH-SUBSTITUTE-IDENTIFIER-METADATA-AND-ORDER, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN, BRANCH-SUBSTITUTE-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: closed port_substitute identifiers map each variant to a distinct lowercase snake-case spelling and nonzero wire code in strictly ascending ALL order and refuse unknown spellings and 0_u8 wire codes fail-closed.
/// // Arrange: TransportPortContractPhase::ALL, TransportSimulatedWireFraming::LegacySha1PieceHashPassed, an unrecognized spelling, and reserved wire code 0_u8.
/// // Act: project name and wire_code, round-trip known boundary inputs via try_from_name and try_from_wire_code, and evaluate unknown boundary inputs.
/// // Assert: ALL ascends strictly, known spellings and wire codes round-trip, and invalid inputs return UnknownIdentifierName and UnknownWireCode.
/// use transport_port::port_substitute::{
///     TransportPortContractPhase, TransportPortContractViolation,
///     TransportSimulatedWireFraming, TransportSubstituteDomain,
/// };
///
/// // Arrange
/// let first_phase = TransportPortContractPhase::PreconditionAndScopeCheck;
/// let final_phase = TransportPortContractPhase::InterruptionAndMissingWindowResume;
/// let framing = TransportSimulatedWireFraming::LegacySha1PieceHashPassed;
///
/// // Act
/// let admitted_framing = TransportSimulatedWireFraming::try_from_name(framing.name())?;
/// let admitted_phase = TransportPortContractPhase::try_from_wire_code(final_phase.wire_code())?;
/// let unknown_name = TransportPortContractPhase::try_from_name("unrecognized_stage");
/// let reserved_zero = TransportPortContractPhase::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(first_phase.name(), "precondition_and_scope_check");
/// assert_eq!(first_phase.wire_code(), 1_u8);
/// assert_eq!(final_phase.wire_code(), 8_u8);
/// assert_eq!(admitted_framing, framing);
/// assert_eq!(admitted_phase, final_phase);
/// assert!(TransportPortContractPhase::ALL.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     unknown_name,
///     Err(TransportPortContractViolation::UnknownIdentifierName {
///         domain: TransportSubstituteDomain::PortContractPhase,
///         unrecognized_name: String::from("unrecognized_stage"),
///     })
/// );
/// assert_eq!(
///     reserved_zero,
///     Err(TransportPortContractViolation::UnknownWireCode {
///         domain: TransportSubstituteDomain::PortContractPhase,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), TransportPortContractViolation>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportPortContractPhase {
    /// Initial declaration, sample-count, member-presence, narrowed-scope, and network-form precondition validation (`"precondition_and_scope_check"`, wire code `1_u8`).
    PreconditionAndScopeCheck,
    /// Reusable [`crate::call::run_transport_producer_contract`] and [`crate::call::run_transport_consumer_contract`] verification (`"producer_and_consumer_contracts"`, wire code `2_u8`).
    ProducerAndConsumerContracts,
    /// `TranslateRootToLocator` determinism and ciphertext-versus-sidecar object isolation verification (`"root_translation_and_object_isolation"`, wire code `3_u8`).
    RootTranslationAndObjectIsolation,
    /// Multi-homed compatible-locator shared-object staging and acquisition verification (`"multi_homed_shared_object_transfer"`, wire code `4_u8`).
    MultiHomedSharedObjectTransfer,
    /// Incremental multi-window `StageVerifiedObjectForSeeding` and sequential `MissingPieces` acquisition accounting verification (`"incremental_staging_and_window_acquisition"`, wire code `5_u8`).
    IncrementalStagingAndWindowAcquisition,
    /// Direct [`crate::port::ITransportPort::invoke`] least-authority `HolderScopeRefusal` and pre-decode receipt gating verification (`"holder_scope_and_direct_port_gate"`, wire code `6_u8`).
    HolderScopeAndDirectPortGate,
    /// Post-transport Option C1 streaming Merkle corrupted-piece `ValueRefusal` verification (`"corrupted_piece_merkle_refusal"`, wire code `7_u8`).
    CorruptedPieceMerkleRefusal,
    /// Mid-window `PreEffectFailure` interruption and verified missing-piece window resumption verification (`"interruption_and_missing_window_resume"`, wire code `8_u8`).
    InterruptionAndMissingWindowResume,
}

/// Two-arm boundary admission return alias for [`TransportPortContractPhase`].
pub type TransportPortContractPhaseAdmissionReturn =
    Result<TransportPortContractPhase, TransportPortContractViolation>;

/// Deterministic piece-corruption fault rule simulating post-SHA-1 or native streaming Merkle piece-verification failures before storage (`SW-01`, `EC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportPieceCorruptionRule {
    /// Simulated transport wire framing preceding mandatory Option C1 streaming Merkle verification.
    pub wire_framing: TransportSimulatedWireFraming,
    /// Closed streaming Merkle verification failure reason surfaced on rejection.
    pub failure_reason: TransportPieceVerificationFailureReason,
    /// Target piece index (`None` matching `0`-byte root-leaf payloads or the leading piece of a non-empty batch; `Some(PieceIndex)` matching a specific piece).
    pub target_piece_index: Option<PieceIndex>,
    /// One-shot or permanent fault lifecycle policy.
    pub persistence: TransportSubstituteFaultPersistence,
}

/// Deterministic mid-transfer interruption fault rule halting network operations cleanly at a verified piece boundary (`SW-01`, `EC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportDisconnectRule {
    /// Closed interruption reason surfaced in `ResumableTransferInterrupted`.
    pub reason: TransportInterruptionReason,
    /// Maximum leading Merkle-verified pieces committed before interruption (clamped strictly below batch length so at least one piece or root leaf remains interrupted).
    pub verified_pieces_before_interruption: u32,
    /// One-shot or permanent fault lifecycle policy.
    pub persistence: TransportSubstituteFaultPersistence,
}

/// Outer-edge fault configuration surfacing an opaque [`SyntheticTransportMemberError`] through `TransportError::from_member_source`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportMemberSourceFaultConfig {
    /// Concrete-independent failure disposition paired with `member_error`.
    pub disposition: TransportDisposition,
    /// Synthetic opaque member error preserved for shared-reference downcasting.
    pub member_error: SyntheticTransportMemberError,
    /// One-shot or permanent fault lifecycle policy.
    pub persistence: TransportSubstituteFaultPersistence,
}

/// Outer-edge fault configuration surfacing `TransportRefusalDetail::LiveLeaseConflict`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportLiveLeaseFaultConfig {
    /// Narrowed disposition admitted on `LiveLeaseConflict`.
    pub disposition: TransportLiveLeaseDisposition,
    /// Active lease grant fencing token contesting the stage idempotency key.
    pub active_fencing_token: FencingToken,
    /// One-shot or permanent fault lifecycle policy.
    pub persistence: TransportSubstituteFaultPersistence,
}

/// Outer-edge fault configuration surfacing `TransportRefusalDetail::KeyPayloadMismatch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportKeyPayloadMismatchFaultConfig {
    /// Validated pair of distinct expected and actual stage input fingerprints.
    pub fingerprints: DistinctInputFingerprints,
    /// One-shot or permanent fault lifecycle policy.
    pub persistence: TransportSubstituteFaultPersistence,
}

/// Outer-edge fault configuration surfacing `TransportRefusalDetail::AlreadyClaimedSingleUseOutput`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportAlreadyClaimedFaultConfig {
    /// Narrowed disposition admitted on `AlreadyClaimedSingleUseOutput`.
    pub disposition: TransportAlreadyClaimedDisposition,
    /// One-shot or permanent fault lifecycle policy.
    pub persistence: TransportSubstituteFaultPersistence,
}

/// Outer-edge fault configuration surfacing `TransportRefusalDetail::ReplayedFailure`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportReplayedFailureFaultConfig {
    /// Narrowed disposition admitted on `ReplayedFailure`.
    pub disposition: TransportReplayedFailureDisposition,
    /// Lease-fenced data-only observed-settlement outcome record.
    pub outcome: ObservedSettlementOutcome,
    /// One-shot or permanent fault lifecycle policy.
    pub persistence: TransportSubstituteFaultPersistence,
}

/// Closed explicit initial and runtime service state for [`super::TransportPortSubstitute`] covering healthy swarm transfer and every outer-edge or mid-transfer refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportSubstituteServiceState {
    /// Normal in-memory swarm translation, staging, and verified piece acquisition.
    HealthySwarm,
    /// Simulates a corrupted remote piece failing mandatory post-transport Option C1 streaming Merkle verification before storage (`SW-01`, `EC-02`).
    CorruptedPieceFault(TransportPieceCorruptionRule),
    /// Simulates a peer disconnect, deadline, cancellation, or peer exhaustion halting cleanly at a verified piece boundary.
    DisconnectFault(TransportDisconnectRule),
    /// Simulates an adapter-originated opaque `MemberSource` failure.
    OpaqueMemberSourceFault(TransportMemberSourceFaultConfig),
    /// Simulates an active in-flight `LiveLeaseConflict` refusal.
    LiveLeaseConflictFault(TransportLiveLeaseFaultConfig),
    /// Simulates an idempotency-key `KeyPayloadMismatch` refusal.
    KeyPayloadMismatchFault(TransportKeyPayloadMismatchFaultConfig),
    /// Simulates a repeat-claim `AlreadyClaimedSingleUseOutput` refusal.
    AlreadyClaimedOutputFault(TransportAlreadyClaimedFaultConfig),
    /// Simulates a settled-observation `ReplayedFailure` refusal.
    ReplayedFailureFault(TransportReplayedFailureFaultConfig),
}

/// Root-and-geometry swarm storage key isolating `MerkleObjectRole::Ciphertext` from `MerkleObjectRole::Sidecar` while uniting multi-homed compatible locators sharing one authenticated `bytes64` `MerkleRoot` (`SW-01`, `EC-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v4, EC-02@v4, BRANCH-OBJECT-KEY-FROM-TARGET
/// // Contract: SimulatedSwarmObjectKey::from_target maps RootScopedCiphertext and DeploymentCiphertext targets sharing one bytes64 MerkleRoot and piece geometry to an equal key while isolating HeaderSidecar targets under MerkleObjectRole::Sidecar.
/// // Arrange: default 32 KiB piece geometry and shared bytes64 root across RootScopedCiphertext, DeploymentCiphertext, and HeaderSidecar SwarmObjectTarget instances built via build_swarm_object_target.
/// // Act: project SimulatedSwarmObjectKey::from_target across all three targets.
/// // Assert: RootScopedCiphertext and DeploymentCiphertext keys are equal under MerkleObjectRole::Ciphertext and strictly differ from the HeaderSidecar key under MerkleObjectRole::Sidecar.
/// use protocol_products::merkle_commitment::MerkleObjectRole;
/// use transport_port::declaration::{
///     SwarmObjectTargetOverrides, TransportObjectKind, TransportObjectTargetFormOverrides,
///     build_swarm_object_target, build_transport_object_target_form,
/// };
/// use transport_port::port_substitute::SimulatedSwarmObjectKey;
///
/// // Arrange
/// let root_only_target = build_swarm_object_target(SwarmObjectTargetOverrides {
///     form: Some(build_transport_object_target_form(
///         TransportObjectTargetFormOverrides {
///             object_kind: Some(TransportObjectKind::RootScopedCiphertext),
///             ..Default::default()
///         },
///     )),
///     ..Default::default()
/// });
/// let deployment_ct_target = build_swarm_object_target(SwarmObjectTargetOverrides::default());
/// let sidecar_target = build_swarm_object_target(SwarmObjectTargetOverrides {
///     form: Some(build_transport_object_target_form(
///         TransportObjectTargetFormOverrides {
///             object_kind: Some(TransportObjectKind::HeaderSidecar),
///             ..Default::default()
///         },
///     )),
///     ..Default::default()
/// });
///
/// // Act
/// let root_only_key = SimulatedSwarmObjectKey::from_target(&root_only_target);
/// let deployment_ct_key = SimulatedSwarmObjectKey::from_target(&deployment_ct_target);
/// let sidecar_key = SimulatedSwarmObjectKey::from_target(&sidecar_target);
///
/// // Assert
/// assert_eq!(root_only_key.object_role, MerkleObjectRole::Ciphertext);
/// assert_eq!(root_only_key, deployment_ct_key);
/// assert_eq!(sidecar_key.object_role, MerkleObjectRole::Sidecar);
/// assert_ne!(deployment_ct_key, sidecar_key);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimulatedSwarmObjectKey {
    /// Merkle commitment object role (`MerkleObjectRole::Ciphertext` or `MerkleObjectRole::Sidecar`).
    pub object_role: MerkleObjectRole,
    /// Authenticated `64`-byte object [`MerkleRoot`].
    pub object_root: MerkleRoot,
    /// Total object streaming byte extent.
    pub total_byte_length: u64,
    /// Piece byte width (`<= MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`).
    pub piece_size_bytes: u32,
    /// Total piece count covering `total_byte_length`.
    pub piece_count: u64,
}

/// Constructor parameters for [`TransportSimulatedSwarm::new`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportSimulatedSwarmConstructorParams;

/// Control parameters for [`TransportSimulatedSwarm::inspect_catalog`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSimulatedSwarmParams;

/// Data payload for [`TransportSimulatedSwarm::inspect_catalog`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSimulatedSwarmPayload;

/// Deterministic snapshot of staged root-keyed objects and registered locators returned by [`TransportSimulatedSwarm::inspect_catalog`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimulatedSwarmCatalogSnapshot {
    /// Ascending set of staged [`SimulatedSwarmObjectKey`] entries currently present in the simulated swarm.
    pub staged_object_keys: BTreeSet<SimulatedSwarmObjectKey>,
    /// Cumulative count of deduplicated [`SwarmLocatorProduct`] entries registered across all staged objects.
    pub total_registered_locator_count: usize,
}

/// Explicit constructor parameters for [`super::TransportPortSubstitute::new`] (omitting `Default` so callers declare member capabilities and initial state explicitly).
#[derive(Clone)]
pub struct TransportPortSubstituteConstructorParams {
    /// Member declaration governing accepted stage configurations and capability refusals.
    pub declaration: TransportDeclaration,
    /// Optional least-authority holder capability scope enforced ahead of wrapper decoding.
    pub holder_scope: Option<TransportHolderScope>,
    /// Explicit initial runtime service state.
    pub initial_state: TransportSubstituteServiceState,
    /// Shared or standalone in-memory simulated swarm medium.
    pub simulated_swarm: TransportSimulatedSwarm,
}

/// Control parameters for [`super::TransportPortSubstitute::set_service_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetSubstituteServiceStateParams;

/// Data payload for [`super::TransportPortSubstitute::set_service_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetSubstituteServiceStatePayload {
    /// Replacement [`TransportSubstituteServiceState`] installed atomically on the substitute.
    pub next_state: TransportSubstituteServiceState,
}

/// Control parameters for [`super::TransportPortSubstitute::inspect_target_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSubstituteTargetParams;

/// Data payload for [`super::TransportPortSubstitute::inspect_target_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectSubstituteTargetPayload {
    /// Validated [`SwarmObjectTarget`] whose shared swarm and local verified-piece progress is queried.
    pub target: SwarmObjectTarget,
}

/// Cumulative shared-swarm and per-substitute local verified-piece snapshot returned by [`super::TransportPortSubstitute::inspect_target_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubstituteTargetInspection {
    /// Root-keyed [`SimulatedSwarmObjectKey`] projected from `payload.target`.
    pub object_key: SimulatedSwarmObjectKey,
    /// Whether `object_key` currently has a staged record in [`TransportSimulatedSwarm`].
    pub staged_in_swarm: bool,
    /// Cumulative verified staged piece count in [`TransportSimulatedSwarm`] (`0` for empty or unstaged objects).
    pub staged_piece_count: u64,
    /// Whether all pieces (or the `0`-byte root leaf) for `payload.target` are staged in [`TransportSimulatedSwarm`].
    pub complete_object_staged: bool,
    /// Deduplicated [`SwarmLocatorProduct`] entries registered on `object_key` in [`TransportSimulatedSwarm`].
    pub registered_locators: Vec<SwarmLocatorProduct>,
    /// Ascending locally verified [`PieceIndex`] entries (`< payload.target.piece_count()`) recorded by this substitute handle.
    pub locally_verified_piece_indices: BTreeSet<PieceIndex>,
    /// Whether this substitute handle has locally verified the `0`-byte `EmptyObjectRootLeaf` for `object_key`.
    pub locally_verified_empty_root_leaf: bool,
    /// Cumulative `ITransportPort::invoke` count recorded on this substitute handle.
    pub recorded_invocation_count: u64,
}

/// Collaborator dependencies for [`super::run_transport_port_contract`] holding solely repo-owned [`crate::port::ITransportPort`] trait-object handles (`SW-01`, `EC-02`).
#[derive(Clone)]
pub struct RunTransportPortContractDeps {
    /// Primary family-call table under test dispatching through [`crate::call::call_transport`].
    pub call_deps: TransportCallDeps,
    /// Optional companion seeder [`SharedTransportPort`] sharing the swarm medium with the subject port.
    pub peer_seed_port: Option<SharedTransportPort>,
    /// Dedicated [`SharedTransportPort`] configured to surface post-transport streaming Merkle `PieceMerkleVerificationRefusal` (`SW-01`, `EC-02`).
    pub corrupted_piece_port: SharedTransportPort,
    /// Dedicated [`SharedTransportPort`] configured to interrupt mid-window at a verified piece boundary (`PreEffectFailure`) before resumption on `call_deps`.
    pub interrupted_transfer_port: SharedTransportPort,
    /// Dedicated [`SharedTransportPort`] configured with `params.narrowed_holder_scope` to verify direct `HolderScopeRefusal` enforcement.
    pub narrowed_scope_port: SharedTransportPort,
}

/// Fixed member declaration, optional holder scope, narrowed least-authority scope, and seeded sample parameters for [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportPortContractParams {
    /// Subject [`TransportIdentifier`] under test in [`RunTransportPortContractDeps::call_deps`].
    pub identifier: TransportIdentifier,
    /// Subject member [`TransportDeclaration`].
    pub declaration: TransportDeclaration,
    /// Optional active [`TransportHolderScope`] on the subject port in [`RunTransportPortContractDeps::call_deps`].
    pub holder_scope: Option<TransportHolderScope>,
    /// Strictly narrower [`TransportHolderScope`] configured on [`RunTransportPortContractDeps::narrowed_scope_port`].
    pub narrowed_holder_scope: TransportHolderScope,
    /// Deterministic ChaCha seed and per-form interior sample count.
    pub sample_params: TransportFormSampleParams,
}

/// Per-run execution context, dialable seeder endpoints, and secret-safe fingerprinting inputs for [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunTransportPortContractPayload {
    /// Per-call execution context carrying [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`].
    pub execution_context: TransportExecutionContext,
    /// Arrival-ordered dialable [`CandidatePeerEndpoint`] entries encoded into deduplicated candidate-peer products for network operations.
    pub seed_peer_endpoints: Vec<CandidatePeerEndpoint>,
    /// `KMAC256` PRF key bytes supplied to [`crate::call::run_transport_consumer_contract`] envelope-fingerprint verification.
    pub fingerprint_digest_key: Vec<u8>,
    /// Optional secret context bound into [`crate::call::run_transport_consumer_contract`] envelope-fingerprint verification without exposing raw secret bytes.
    pub fingerprint_secret_context: Option<SecretWrapper>,
}

/// Aggregated producer, consumer, translation-determinism, multi-homed, incremental-window, piece-corruption, resumable-interruption, and holder-scope verification summary returned by [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportPortContractSuccessReturn {
    /// Verified [`TransportIdentifier`] member key.
    pub identifier: TransportIdentifier,
    /// Summary returned by [`crate::call::run_transport_producer_contract`].
    pub producer_summary: RunTransportProducerContractSuccessReturn,
    /// Summary returned by [`crate::call::run_transport_consumer_contract`].
    pub consumer_summary: RunTransportConsumerContractSuccessReturn,
    /// Count of `TranslateRootToLocator` determinism and ciphertext-versus-sidecar target-isolation probes verified.
    pub verified_translation_determinism_count: usize,
    /// Count of multi-homed compatible-locator shared-object transfers verified (`EC-02`).
    pub verified_multi_homed_object_count: usize,
    /// Count of incremental multi-window seed-staging and sequential missing-piece acquisition probes verified.
    pub verified_incremental_window_count: usize,
    /// Count of post-transport streaming Merkle corrupted-piece `ValueRefusal` probes verified (`SW-01`, `EC-02`).
    pub verified_piece_corruption_refusal_count: usize,
    /// Count of mid-window `PreEffectFailure` interruptions cleanly resumed to completion via missing-piece windows.
    pub verified_resumable_interruption_count: usize,
    /// Count of direct [`crate::port::ITransportPort::invoke`] least-authority `HolderScopeRefusal` and pre-decode receipt gating probes verified.
    pub verified_holder_scope_refusal_count: usize,
}

/// Two-arm outcome returned by [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).
pub type RunTransportPortContractReturn =
    Result<RunTransportPortContractSuccessReturn, TransportPortContractViolation>;

/// Heap-allocated sendable future returned by [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).
pub type RunTransportPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = RunTransportPortContractReturn> + Send + 'a>>;

/// Function-pointer signature of [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).
pub type RunTransportPortContractFn = for<'a> fn(
    &'a RunTransportPortContractDeps,
    RunTransportPortContractParams,
    RunTransportPortContractPayload,
) -> RunTransportPortContractFuture<'a>;

pub(super) type InternalPortContractCountReturn = Result<usize, TransportPortContractViolation>;
pub(super) type InternalPortContractUnitReturn = Result<(), TransportPortContractViolation>;
pub(super) type InternalAcceptancePayloadReturn =
    Result<crate::acceptance::AcceptTransportCompositionPayload, TransportPortContractViolation>;
pub(super) type InternalSwarmLocatorReturn =
    Result<SwarmLocatorProduct, TransportPortContractViolation>;
pub(super) type InternalTargetReturn = Result<SwarmObjectTarget, TransportPortContractViolation>;
pub(super) type InternalOutboardReturn = Result<
    protocol_products::merkle_commitment::MerkleOutboardProduct,
    TransportPortContractViolation,
>;
pub(super) type InternalVerifiedPayloadReturn =
    Result<crate::declaration::VerifiedPieceBatchPayload, TransportPortContractViolation>;
pub(super) type InternalSeedStagingOutputReturn =
    Result<crate::declaration::VerifiedSeedStagingOutput, TransportPortContractViolation>;
pub(super) type InternalAcquisitionOutputReturn =
    Result<crate::declaration::VerifiedPieceAcquisitionOutput, TransportPortContractViolation>;
pub(super) struct StoredPieceSlices {
    pub(super) piece_index: PieceIndex,
    pub(super) stored_slices: Vec<protocol_products::merkle_commitment::MerkleVerifiedSliceProduct>,
}

pub(super) type ReassembledPieceByteBuffer = Vec<u8>;
pub(super) type InternalPieceBytesReturn =
    Result<Vec<ReassembledPieceByteBuffer>, TransportPortContractViolation>;
#[cfg(test)]
pub(super) type TestDrivenFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub(super) type InternalEnvelopeReturn =
    Result<crate::declaration::TransportTransferEnvelope, TransportPortContractViolation>;
pub(super) type InternalBoxedPortReturn =
    Result<crate::declaration::TransportFamilyOutput, Box<crate::error::TransportError>>;
pub(super) type InternalVerifiedSliceReturn = Result<
    protocol_products::merkle_commitment::MerkleVerifiedSliceProduct,
    crate::declaration::TransportDeclarationError,
>;
pub(super) type InternalVerifiedSlicesReturn = Result<
    Vec<protocol_products::merkle_commitment::MerkleVerifiedSliceProduct>,
    crate::declaration::TransportDeclarationError,
>;
pub(super) type InternalVerifiedPiecesReturn = Result<
    Vec<crate::declaration::VerifiedTransportPiece>,
    crate::declaration::TransportDeclarationError,
>;
