//! Public telemetry, idempotency-slot, and domain-separation constants, pure schedule/power gate types,
//! collaborator handles and constructor bundles, [`OwnedSeedHostAdapter`], and standalone four-slot factory
//! aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use clock_port::call::CallClockDeps;
use clock_port::declaration::ClockIdentifier;
use filesystem_port::declaration::{FilesystemDeclaration, FilesystemIdentifier};
use filesystem_port::port::IFilesystemPort;
use hashing_port::call::HashingCallDeps;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{IdempotencyNamespace, RetentionAndLeasePolicy};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleOutboardProduct, MerkleRoot, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::SwarmLocatorProduct;
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostCustodyAuditStatus, SeedHostCustodyState,
    SeedHostDeduplicationIdentity, SeedHostFinalityMode, SeedHostHoldingKind, SeedHostObjectRole,
    SeedHostOutput, SeedHostOutputForm, SeedHostPlanParams,
};
use storage_port::call::StorageCallDeps;
use transport_port::call::TransportCallDeps;

use crate::declaration::OwnedSeedHostDeclarationBundle;
use crate::error::{OwnedPauseReason, OwnedSeedHostError};
use crate::settings::{OwnedSeedHostSettings, ScheduleDayOfWeek, SeedingScheduleWindow};

/// Exact `tracing` target emitted by every span and structured event in [`super`] (`RO-04`, `RO-05@v2`).
pub const OWNED_SEED_HOST_TELEMETRY_TARGET: &str = "adapter_seed_host_owned::adapter";

/// Exact outer invocation span name emitted on every `ISeedHostPort::invoke` call (`RO-04`, `RO-05@v2`).
pub const OWNED_SEED_HOST_INVOKE_SPAN_NAME: &str = "owned_seed_host_invoke";

/// Exact child span name emitted around every inner family-port call (`RO-04`, `RO-05@v2`).
pub const OWNED_SEED_HOST_INNER_CALL_SPAN_NAME: &str = "owned_seed_host_inner_port_call";

/// Default holder-scoped `idempotency-store-port` namespace for owned seed-host custody records (`XA-03@v2`).
pub const OWNED_SEED_HOST_DEFAULT_STORE_NAMESPACE: &str = "adapter_seed_host_owned.custody";

/// Public multi-use settled outcome slot index matching `seed-host-port/reconcile` (`0_u16`).
pub const OWNED_SEED_HOST_OUTCOME_SLOT_INDEX: u16 = 0_u16;

/// Single-use stage ticket custody slot index (`0_u16`).
pub const OWNED_SEED_HOST_TICKET_SLOT_INDEX: u16 = 0_u16;

/// Domain-separation customization bytes for `KMAC256` `InputFingerprint` key derivation (`<= MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`).
pub const OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION: &[u8] =
    b"chaintorrent.adapter-seed-host-owned.fingerprint-key.v1";

/// Explicit host power and metered-network state supplied by the composition root or daemon shell (`ST-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnedHostEnvironmentState {
    /// Whether the host is currently running on battery power.
    pub on_battery: bool,
    /// Whether the active network connection is metered.
    pub metered_network: bool,
}

/// Fieldless dependencies slot for [`super::evaluate_schedule_and_power_gate`] (pure evaluation calls zero ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EvaluateScheduleAndPowerGateDeps {}

/// Parameters slot for [`super::evaluate_schedule_and_power_gate`] carrying active schedule windows and pause flags (`ST-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvaluateScheduleAndPowerGateParams<'a> {
    /// Configured half-open UTC seeding schedule windows (empty admits all UTC times).
    pub schedule_windows: &'a [SeedingScheduleWindow],
    /// Whether background seeding pauses while on battery power.
    pub pause_on_battery: bool,
    /// Whether background seeding pauses on metered network connections.
    pub pause_on_metered_connection: bool,
}

/// Payload slot for [`super::evaluate_schedule_and_power_gate`] carrying current UTC day, minute, and host environment (`ST-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateScheduleAndPowerGatePayload {
    /// Current UTC weekday.
    pub utc_day: ScheduleDayOfWeek,
    /// Current UTC minute of day (`0..1440`).
    pub utc_minute_of_day: u16,
    /// Current host power and network state.
    pub environment: OwnedHostEnvironmentState,
}

/// Two-arm return alias for [`super::evaluate_schedule_and_power_gate`].
pub type EvaluateScheduleAndPowerGateReturn = Result<(), OwnedPauseReason>;

/// Standalone four-slot function-pointer signature for [`super::evaluate_schedule_and_power_gate`].
pub type EvaluateScheduleAndPowerGateFn = for<'a> fn(
    &EvaluateScheduleAndPowerGateDeps,
    EvaluateScheduleAndPowerGateParams<'a>,
    EvaluateScheduleAndPowerGatePayload,
) -> EvaluateScheduleAndPowerGateReturn;

/// Shared handle over [`CallClockDeps`] so [`OwnedSeedHostInnerDeps`] remains `Clone + Send + Sync + 'static`.
pub type SharedClockCallDeps = Arc<CallClockDeps>;

/// Shared handle over dynamically dispatchable [`IFilesystemPort`] so short-lived `CallFilesystemDeps<'_>` never spans `.await`.
pub type SharedFilesystemPort = Arc<dyn IFilesystemPort>;

/// Collaborator bundle pairing a [`FilesystemIdentifier`], its [`FilesystemDeclaration`], and [`SharedFilesystemPort`].
#[derive(Clone)]
pub struct OwnedFilesystemCollaborator {
    /// Selected `filesystem-port` member identifier (must be `FilesystemIdentifier::Os`).
    pub identifier: FilesystemIdentifier,
    /// Static `filesystem-port` declaration (must match `identifier` and `CiphertextStore`).
    pub declaration: FilesystemDeclaration,
    /// Thread-safe dynamically dispatchable `IFilesystemPort` handle.
    pub port: SharedFilesystemPort,
}

impl fmt::Debug for OwnedFilesystemCollaborator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedFilesystemCollaborator")
            .field("identifier", &self.identifier)
            .field("declaration", &self.declaration)
            .finish_non_exhaustive()
    }
}

/// Injected inner family-port collaborator bundle for [`OwnedSeedHostAdapter`] (`Clone + Send + Sync + 'static`).
#[derive(Clone)]
pub struct OwnedSeedHostInnerDeps {
    /// Selected `clock-port` member identifier wired inside `clock_deps`.
    pub clock_identifier: ClockIdentifier,
    /// Shared `clock-port` collaborator registry supporting split `read_clock` and `wait_clock_retry` (`XA-10@v3`).
    pub clock_deps: SharedClockCallDeps,
    /// Isolated `CiphertextStore` `filesystem-port` collaborator (`SW-05@v2`, `PR-05`).
    pub filesystem: OwnedFilesystemCollaborator,
    /// `storage-port` collaborator registry owning `OwnedCiphertext` / `CiphertextIndex`.
    pub storage_deps: StorageCallDeps,
    /// `transport-port` collaborator registry owning `Rqbit` streaming staging.
    pub transport_deps: TransportCallDeps,
    /// `hashing-port` collaborator registry owning `CtMerkle` and/or `Blake3Bao` verification.
    pub hashing_deps: HashingCallDeps,
    /// `idempotency-store-port` collaborator registry owning `StageLeasesAndOutcomes` custody (`XA-03@v2`).
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
}

impl fmt::Debug for OwnedSeedHostInnerDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSeedHostInnerDeps")
            .field("clock_identifier", &self.clock_identifier)
            .field("filesystem", &self.filesystem)
            .field("storage_deps", &self.storage_deps)
            .field("transport_deps", &self.transport_deps)
            .field("hashing_deps", &self.hashing_deps)
            .field("idempotency_store_deps", &self.idempotency_store_deps)
            .finish_non_exhaustive()
    }
}

/// Move-only constructor parameters for [`OwnedSeedHostAdapter::try_new`] (zero OS, network, storage, or clock I/O).
pub struct OwnedSeedHostAdapterConstructorParams {
    /// Validated operational settings from [`crate::settings`].
    pub settings: OwnedSeedHostSettings,
    /// Injected inner family-port collaborator handles.
    pub inner_deps: OwnedSeedHostInnerDeps,
    /// Non-zero `SecretFormDescriptor::WrappingKey` secret for `KMAC256` `InputFingerprint` derivation.
    pub digest_secret: SecretWrapper,
    /// Holder-scoped `idempotency-store-port` namespace confining stage leases and outcomes.
    pub store_namespace: IdempotencyNamespace,
    /// Lease duration and outcome retention policy aligned with `StageLeasesAndOutcomes`.
    pub store_timing_policy: RetentionAndLeasePolicy,
    /// Explicit initial host power and metered-network state.
    pub initial_environment: OwnedHostEnvironmentState,
}

impl fmt::Debug for OwnedSeedHostAdapterConstructorParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSeedHostAdapterConstructorParams")
            .field("settings", &self.settings)
            .field("inner_deps", &self.inner_deps)
            .field("digest_secret_form", &self.digest_secret.form_descriptor())
            .field("store_namespace", &self.store_namespace)
            .field("store_timing_policy", &self.store_timing_policy)
            .field("initial_environment", &self.initial_environment)
            .finish()
    }
}

/// Two-arm constructor return alias for [`OwnedSeedHostAdapter::try_new`].
pub type OwnedSeedHostAdapterTryNewReturn = Result<OwnedSeedHostAdapter, OwnedSeedHostError>;

/// Fieldless parameters slot for [`OwnedSeedHostAdapter::environment_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadEnvironmentStateParams {}

/// Fieldless payload slot for [`OwnedSeedHostAdapter::environment_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadEnvironmentStatePayload {}

/// Parameters slot carrying the replacement [`OwnedHostEnvironmentState`] into [`OwnedSeedHostAdapter::update_environment_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpdateEnvironmentStateParams {
    /// New explicit host power and metered-network state.
    pub environment: OwnedHostEnvironmentState,
}

/// Fieldless payload slot for [`OwnedSeedHostAdapter::update_environment_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpdateEnvironmentStatePayload {}

/// Dependencies slot for [`super::construct_owned_seed_host_adapter`].
#[derive(Clone, Debug)]
pub struct ConstructOwnedSeedHostAdapterDeps {
    /// Injected inner family-port collaborator handles.
    pub inner_deps: OwnedSeedHostInnerDeps,
}

/// Parameters slot for [`super::construct_owned_seed_host_adapter`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructOwnedSeedHostAdapterParams {
    /// Holder-scoped `idempotency-store-port` namespace confining stage leases and outcomes.
    pub store_namespace: IdempotencyNamespace,
    /// Lease duration and outcome retention policy aligned with `StageLeasesAndOutcomes`.
    pub store_timing_policy: RetentionAndLeasePolicy,
    /// Explicit initial host power and metered-network state.
    pub initial_environment: OwnedHostEnvironmentState,
}

/// Move-only payload slot for [`super::construct_owned_seed_host_adapter`].
pub struct ConstructOwnedSeedHostAdapterPayload {
    /// Validated operational settings from [`crate::settings`].
    pub settings: OwnedSeedHostSettings,
    /// Non-zero `SecretFormDescriptor::WrappingKey` secret for `KMAC256` `InputFingerprint` derivation.
    pub digest_secret: SecretWrapper,
}

impl fmt::Debug for ConstructOwnedSeedHostAdapterPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstructOwnedSeedHostAdapterPayload")
            .field("settings", &self.settings)
            .field("digest_secret_form", &self.digest_secret.form_descriptor())
            .finish()
    }
}

/// Move-only success return wrapping the constructed [`OwnedSeedHostAdapter`].
pub struct ConstructOwnedSeedHostAdapterSuccessReturn {
    /// Constructed `ISeedHostPort` adapter for `SeedHostIdentifier::Owned`.
    pub adapter: OwnedSeedHostAdapter,
}

impl fmt::Debug for ConstructOwnedSeedHostAdapterSuccessReturn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstructOwnedSeedHostAdapterSuccessReturn")
            .field("adapter", &self.adapter)
            .finish()
    }
}

/// Two-arm return alias for [`super::construct_owned_seed_host_adapter`].
pub type ConstructOwnedSeedHostAdapterReturn =
    Result<ConstructOwnedSeedHostAdapterSuccessReturn, OwnedSeedHostError>;

/// Standalone four-slot factory function-pointer signature for [`super::construct_owned_seed_host_adapter`].
pub type ConstructOwnedSeedHostAdapterFn = fn(
    &ConstructOwnedSeedHostAdapterDeps,
    ConstructOwnedSeedHostAdapterParams,
    ConstructOwnedSeedHostAdapterPayload,
) -> ConstructOwnedSeedHostAdapterReturn;

pub(super) type HoldingMapKey = (SeedHostObjectRole, MerkleRoot);

#[derive(Clone, Debug)]
pub(super) struct OwnedHoldingBaseline {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
    pub(super) scheme_id: CommitmentSchemeId,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) total_byte_length: u64,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) custody_state: SeedHostCustodyState,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) audit_status: Option<SeedHostCustodyAuditStatus>,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) outboard: Option<MerkleOutboardProduct>,
    pub(super) verified_slices: Vec<MerkleVerifiedSliceProduct>,
    pub(super) lru_sequence: u64,
}

#[derive(Clone, Debug)]
pub(super) struct OwnedHoldingEntry {
    pub(super) active: OwnedHoldingBaseline,
    pub(super) pre_provisional_snapshot: Option<OwnedHoldingBaseline>,
    pub(super) pending_provisional_eviction: bool,
}

#[derive(Clone, Debug)]
pub(super) struct OwnedPendingPinSpec {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
    pub(super) scheme_id: CommitmentSchemeId,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) total_byte_length: u64,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) outboard: Option<MerkleOutboardProduct>,
    pub(super) verified_slices: Vec<MerkleVerifiedSliceProduct>,
    pub(super) finality: SeedHostFinalityMode,
}

#[derive(Clone, Debug)]
pub(super) struct OwnedPendingSettlementSpec {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
    pub(super) is_finalize: bool,
}

#[derive(Clone, Debug)]
pub(super) struct OwnedPendingUpdatePolicySpec {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) additional_locators: Vec<SwarmLocatorProduct>,
    pub(super) finality: SeedHostFinalityMode,
}

#[derive(Clone, Debug)]
pub(super) struct OwnedPendingEvictSpec {
    pub(super) explicit_targets: Vec<HoldingMapKey>,
    pub(super) target_reclaim_bytes: Option<u64>,
    pub(super) finality: SeedHostFinalityMode,
}

#[derive(Clone, Debug)]
pub(super) enum OwnedPendingStageAction {
    PinCustody(Box<OwnedPendingPinSpec>),
    Settlement(OwnedPendingSettlementSpec),
    UpdateHoldingPolicy(Box<OwnedPendingUpdatePolicySpec>),
    EvictVoluntary(OwnedPendingEvictSpec),
}

#[derive(Clone, Debug)]
pub(super) struct OwnedInFlightStageRecord {
    pub(super) plan_params: SeedHostPlanParams,
    pub(super) expected_output_form: SeedHostOutputForm,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: SeedHostDeduplicationIdentity,
    pub(super) target_root: Option<MerkleRoot>,
    pub(super) action: OwnedPendingStageAction,
    pub(super) active_fencing_token: FencingToken,
}

#[derive(Clone, Debug)]
pub(super) struct OwnedSettledStageRecord {
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) output: SeedHostOutput,
}

#[derive(Debug)]
pub(super) struct OwnedCoordinationState {
    pub(super) environment: OwnedHostEnvironmentState,
    pub(super) holdings: BTreeMap<HoldingMapKey, OwnedHoldingEntry>,
    pub(super) lru_sequence: u64,
    pub(super) obligated_bytes: u64,
    pub(super) voluntary_bytes: u64,
    pub(super) obligated_object_count: u64,
    pub(super) voluntary_object_count: u64,
    pub(super) in_flight_stages: BTreeMap<StageIdempotencyKey, OwnedInFlightStageRecord>,
    pub(super) settled_outputs: BTreeMap<StageIdempotencyKey, OwnedSettledStageRecord>,
    pub(super) corrupted_challenge_targets: BTreeSet<HoldingMapKey>,
}

/// Primary `ISeedHostPort` process-boundary adapter for `SeedHostIdentifier::Owned` (`SW-03@v2`, `SW-05@v2`, `SW-07`, `ST-06`, `PR-05`, `XA-03@v2`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
pub struct OwnedSeedHostAdapter {
    pub(super) settings: OwnedSeedHostSettings,
    pub(super) declaration_bundle: OwnedSeedHostDeclarationBundle,
    pub(super) inner_deps: OwnedSeedHostInnerDeps,
    pub(super) digest_secret: SecretWrapper,
    pub(super) store_namespace: IdempotencyNamespace,
    pub(super) store_timing_policy: RetentionAndLeasePolicy,
    pub(super) state: Mutex<OwnedCoordinationState>,
}
