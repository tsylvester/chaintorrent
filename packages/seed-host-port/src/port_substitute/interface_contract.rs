//! Cohesive `dyn`-compatible port-contract clock, fault-injector, and subject-factory traits, [`SeedHostSubstituteHarness`], four-slot port-contract runner bundles, and internal helper return aliases for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy,
};
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteSubjectFactory;
use protocol_products::merkle_commitment::MerkleRoot;

use crate::call::{
    MaterializeMerkleFixtureFuture, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, SeedHostContractEntryMode, SeedHostContractRegressionCase,
    SeedHostMemberHandle,
};
use crate::declaration::{
    SeedHostDeclaration, SeedHostIdentifier, SeedHostObjectRole, SeedHostSingleUseTicket,
};
use crate::error::SeedHostError;
use crate::reconcile::SeedHostReconcileDeps;

use super::interface_errors::{SeedHostPortContractError, SeedHostPortContractReturn};
use super::interface_identifiers::{SeedHostChallengeSimulationMode, SeedHostPortContractProfile};

/// Control parameters for [`ISeedHostPortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSeedHostContractClockParams {
    /// Deterministic virtual-clock delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`ISeedHostPortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSeedHostContractClockPayload;

/// Direct two-arm return alias for [`ISeedHostPortContractClock::advance_subject_clock`].
pub type AdvanceSeedHostContractClockReturn = Result<u64, SeedHostError>;

/// Heap-allocated `'a`-lifetime-bound `Send` future returned by [`ISeedHostPortContractClock::advance_subject_clock`].
pub type AdvanceSeedHostContractClockFuture<'a> =
    Pin<Box<dyn Future<Output = AdvanceSeedHostContractClockReturn> + Send + 'a>>;

/// Cohesive, dynamically dispatchable subject virtual-clock driver implemented whole by every port-contract subject.
pub trait ISeedHostPortContractClock: Send + Sync {
    /// Advances the prepared subject's clock by `params.delta_millis` and returns the updated Unix timestamp in milliseconds.
    fn advance_subject_clock<'a>(
        &'a self,
        params: AdvanceSeedHostContractClockParams,
        payload: AdvanceSeedHostContractClockPayload,
    ) -> AdvanceSeedHostContractClockFuture<'a>;
}

/// Shared dynamically dispatchable [`ISeedHostPortContractClock`] handle.
pub type SharedSeedHostPortContractClock = Arc<dyn ISeedHostPortContractClock>;

/// Control parameters for [`ISeedHostPortContractFaultInjector::stage_challenge_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageContractChallengeFaultParams {
    /// Target Option C1 custody-challenge simulation mode.
    pub mode: SeedHostChallengeSimulationMode,
    /// Target ciphertext or header-sidecar object role.
    pub object_role: SeedHostObjectRole,
}

/// Payload bundle for [`ISeedHostPortContractFaultInjector::stage_challenge_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageContractChallengeFaultPayload {
    /// Canonical `64`-byte target Merkle root receiving the challenge fault override.
    pub target_root: MerkleRoot,
}

/// Confirmation returned by [`ISeedHostPortContractFaultInjector::stage_challenge_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChallengeFaultStaged {
    /// Active Option C1 custody-challenge simulation mode staged for the target holding.
    pub mode: SeedHostChallengeSimulationMode,
    /// Object role of the targeted holding.
    pub object_role: SeedHostObjectRole,
}

/// Direct two-arm return alias for [`ISeedHostPortContractFaultInjector::stage_challenge_fault`].
pub type StageContractChallengeFaultReturn = Result<ChallengeFaultStaged, SeedHostError>;

/// Heap-allocated `'a`-lifetime-bound `Send` future returned by [`ISeedHostPortContractFaultInjector::stage_challenge_fault`].
pub type StageContractChallengeFaultFuture<'a> =
    Pin<Box<dyn Future<Output = StageContractChallengeFaultReturn> + Send + 'a>>;

/// Control parameters for [`ISeedHostPortContractFaultInjector::interrupt_next_in_flight_stage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterruptInFlightStageParams {
    /// When `true`, interrupts the next in-flight irreversible stage after lease grant; when `false`, restores `Healthy`.
    pub enabled: bool,
}

/// Fieldless invocation payload for [`ISeedHostPortContractFaultInjector::interrupt_next_in_flight_stage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterruptInFlightStagePayload;

/// Confirmation returned by [`ISeedHostPortContractFaultInjector::interrupt_next_in_flight_stage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InFlightInterruptionStaged {
    /// Whether post-lease in-flight stage interruption is now active.
    pub enabled: bool,
}

/// Direct two-arm return alias for [`ISeedHostPortContractFaultInjector::interrupt_next_in_flight_stage`].
pub type InterruptInFlightStageReturn = Result<InFlightInterruptionStaged, SeedHostError>;

/// Heap-allocated `'a`-lifetime-bound `Send` future returned by [`ISeedHostPortContractFaultInjector::interrupt_next_in_flight_stage`].
pub type InterruptInFlightStageFuture<'a> =
    Pin<Box<dyn Future<Output = InterruptInFlightStageReturn> + Send + 'a>>;

/// Cohesive, dynamically dispatchable deterministic fault injector implemented whole by substitute and recorded-fixture subjects (omitted as `None` on live-service targets).
pub trait ISeedHostPortContractFaultInjector: Send + Sync {
    /// Stages a deterministic Option C1 custody-challenge fault for `(params.object_role, payload.target_root)`.
    fn stage_challenge_fault<'a>(
        &'a self,
        params: StageContractChallengeFaultParams,
        payload: StageContractChallengeFaultPayload,
    ) -> StageContractChallengeFaultFuture<'a>;

    /// Enables or disables post-lease in-flight stage interruption on the prepared subject.
    fn interrupt_next_in_flight_stage<'a>(
        &'a self,
        params: InterruptInFlightStageParams,
        payload: InterruptInFlightStagePayload,
    ) -> InterruptInFlightStageFuture<'a>;
}

/// Shared dynamically dispatchable [`ISeedHostPortContractFaultInjector`] handle.
pub type SharedSeedHostPortContractFaultInjector = Arc<dyn ISeedHostPortContractFaultInjector>;

/// Fieldless parameter bundle for [`ISeedHostPortContractSubjectFactory::read_subject_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadPortSubjectDeclarationParams;

/// Fieldless payload bundle for [`ISeedHostPortContractSubjectFactory::read_subject_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadPortSubjectDeclarationPayload;

/// Control parameters for [`ISeedHostPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareSeedHostContractSubjectParams {
    /// Member declaration configuring the isolated port-contract subject.
    pub declaration: SeedHostDeclaration,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Fieldless invocation payload for [`ISeedHostPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareSeedHostContractSubjectPayload;

/// Fresh isolated port-contract subject pairing member handle, reconciliation wiring, clock controller, and optional fault injector.
#[derive(Clone)]
pub struct PreparedSeedHostContractSubject {
    /// Member capability and authority-scope declaration bound to this subject.
    pub declaration: SeedHostDeclaration,
    /// Dynamically dispatchable `ISeedHostPort` handle under test.
    pub member_handle: SeedHostMemberHandle,
    /// Wired [`SeedHostReconcileDeps`] pairing `member_handle` with its backing durable idempotency store.
    pub reconcile_deps: SeedHostReconcileDeps,
    /// Backing durable [`IdempotencyStoreIdentifier`].
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped [`IdempotencyStorePlanParams`] for reconciliation calls.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Expected public multi-use [`IdempotencyOutcomeRecordForm`] settled by this subject.
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
    /// Starting virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Subject virtual clock controller.
    pub clock_controller: SharedSeedHostPortContractClock,
    /// Optional deterministic fault injector (`Some` in deterministic checks; `None` on live-service targets).
    pub fault_injector: Option<SharedSeedHostPortContractFaultInjector>,
}

/// Direct two-arm return alias for [`ISeedHostPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareSeedHostContractSubjectReturn =
    Result<PreparedSeedHostContractSubject, SeedHostError>;

/// Heap-allocated `'a`-lifetime-bound `Send` future returned by [`ISeedHostPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareSeedHostContractSubjectFuture<'a> =
    Pin<Box<dyn Future<Output = PrepareSeedHostContractSubjectReturn> + Send + 'a>>;

/// Cohesive, dynamically dispatchable subject factory preparing isolated virtual-clock-driven subjects for [`super::run_seed_host_port_contract`].
pub trait ISeedHostPortContractSubjectFactory: Send + Sync {
    /// Reads the subject's static or service-read [`SeedHostDeclaration`].
    fn read_subject_declaration(
        &self,
        params: ReadPortSubjectDeclarationParams,
        payload: ReadPortSubjectDeclarationPayload,
    ) -> SeedHostDeclaration;

    /// Prepares a fresh isolated [`PreparedSeedHostContractSubject`] bound to `params.declaration` at `params.initial_unix_millis`.
    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareSeedHostContractSubjectParams,
        payload: PrepareSeedHostContractSubjectPayload,
    ) -> PrepareSeedHostContractSubjectFuture<'a>;

    /// Materializes coherent Merkle root, outboard, verified-slice, and custody-challenge request products over `payload.object_bytes`.
    fn materialize_subject_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a>;
}

/// Shared dynamically dispatchable [`ISeedHostPortContractSubjectFactory`] handle.
pub type SharedSeedHostPortContractSubjectFactory = Arc<dyn ISeedHostPortContractSubjectFactory>;

/// Constructor parameters for [`SeedHostSubstituteHarness::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct SeedHostSubstituteHarnessConstructorParams {
    /// Member capability and authority-scope declaration shared by prepared subjects.
    pub declaration: SeedHostDeclaration,
    /// Default initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub default_initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` secret driving fingerprinting, at-rest custody encryption, and Bao authentication.
    pub digest_secret: SecretWrapper,
    /// Holder-scoped [`IdempotencyNamespace`] confining backing store records.
    pub store_namespace: IdempotencyNamespace,
    /// Lease and retention timing policy validated against the backing store declaration.
    pub store_timing_policy: RetentionAndLeasePolicy,
}

/// Validated reusable substitute harness implementing both [`crate::call::ISeedHostContractHarness`] and [`ISeedHostPortContractSubjectFactory`].
#[derive(Clone, PartialEq, Eq)]
pub struct SeedHostSubstituteHarness {
    pub(super) declaration: SeedHostDeclaration,
    pub(super) default_initial_unix_millis: NonZeroU64,
    pub(super) digest_secret: SecretWrapper,
    pub(super) store_namespace: IdempotencyNamespace,
    pub(super) store_timing_policy: RetentionAndLeasePolicy,
    pub(super) store_subject_factory: IdempotencyStoreSubstituteSubjectFactory,
}

/// Collaborator dependency bundle for [`super::run_seed_host_port_contract`].
#[derive(Clone)]
pub struct SeedHostPortContractRunnerDeps {
    /// Subject factory preparing isolated seed-host subjects and Merkle fixtures across all seven checks.
    pub subject_factory: SharedSeedHostPortContractSubjectFactory,
}

/// Fixed runner parameters selecting entry modes, execution profile, `proptest` case count, deterministic seed, and virtual-clock start timestamp.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostPortContractRunnerParams {
    /// Non-empty ordered set of [`SeedHostContractEntryMode`] dispatch paths to verify.
    pub entry_modes: BTreeSet<SeedHostContractEntryMode>,
    /// Execution profile (`DeterministicPackageCheck` or `LiveServiceVerification`).
    pub profile: SeedHostPortContractProfile,
    /// Strictly positive seeded `proptest` case budget.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha PRNG seed driving sample generation.
    pub deterministic_seed: [u8; 32],
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Persisted regression-replay payload bundle consumed by [`super::run_seed_host_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostPortContractPayload {
    /// Persisted producer regression cases replayed ahead of seeded generation.
    pub producer_regressions: Vec<SeedHostContractRegressionCase>,
    /// Persisted consumer regression cases replayed ahead of seeded generation.
    pub consumer_regressions: Vec<SeedHostContractRegressionCase>,
}

/// Summary report returned when all seven [`super::SeedHostPortContractCheck`] checks pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostPortContractReport {
    /// Verified selectable seed-host member identifier (`Owned` or `Rqbit`).
    pub member_id: SeedHostIdentifier,
    /// Execution profile verified (`DeterministicPackageCheck` or `LiveServiceVerification`).
    pub profile: SeedHostPortContractProfile,
    /// Count of closed [`super::SeedHostPortContractCheck`] checks verified (`7`).
    pub verified_check_count: u16,
    /// Cumulative verified cases across all seven checks.
    pub verified_case_count: u32,
}

/// Heap-allocated `'a`-lifetime-bound `Send` future returned by [`super::run_seed_host_port_contract`].
pub type SeedHostPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = SeedHostPortContractReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature implemented by [`super::run_seed_host_port_contract`].
pub type RunSeedHostPortContractFn = for<'a> fn(
    &'a SeedHostPortContractRunnerDeps,
    SeedHostPortContractRunnerParams,
    SeedHostPortContractPayload,
) -> SeedHostPortContractFuture<'a>;

pub(super) type InternalCheckCasesReturn = Result<u32, SeedHostPortContractError>;

pub(super) struct OptionalNonceTicketPair {
    pub(super) submitted: Option<SeedHostSingleUseTicket>,
    pub(super) expected: Option<SeedHostSingleUseTicket>,
}

pub(super) type MakeOptionalNonceTicketPairReturn =
    Result<OptionalNonceTicketPair, SeedHostPortContractError>;
