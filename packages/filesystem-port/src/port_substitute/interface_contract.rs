//! Cohesive `dyn`-compatible fixture-controller and subject-factory traits, [`FilesystemSubstituteSubjectFactory`], four-slot port-contract runner surface, and internal helper return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemDeclaration, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, FilesystemStagePlanParams, PrincipalPermissionFormDescriptor,
    StagingTempKeyDescriptor,
};
use crate::error::FilesystemError;
use crate::port::{FilesystemTargetPath, FilesystemWriteContent, StagingArtifactRole};
use crate::reconcile::SharedFilesystemPort;

use super::interface_identifiers_and_errors::{
    ContractStagingArtifactObservation, FilesystemContractCorruptionKind,
    FilesystemPortContractRunnerReturn, FilesystemPortContractViolation,
};
use super::interface_substitute::VirtualHostStore;

/// Control parameters for [`IFilesystemPortContractFixtureController::seed_staging_artifact`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedContractStagingArtifactParams {
    /// Lease-fenced single-segment staging filename descriptor under `{holder_root}/tmp/`.
    pub staging_key: StagingTempKeyDescriptor,
    /// `.tmp` staging temp file vs `.bak` provisional backup selection.
    pub artifact_role: StagingArtifactRole,
    /// Intended-principal file permission posture applied to the seeded artifact (`SI-05`).
    pub applied_permission: PrincipalPermissionFormDescriptor,
}

/// Payload carried into [`IFilesystemPortContractFixtureController::seed_staging_artifact`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedContractStagingArtifactPayload {
    /// Public/at-rest-ciphertext byte buffer or custody-protected secret wrapper written into `{holder_root}/tmp/`.
    pub content: FilesystemWriteContent,
    /// Optional verified Merkle commitment root product associated with the staged artifact (`PR-04`).
    pub optional_merkle_root: Option<MerkleRootProduct>,
}

/// Secret-free confirmation returned by [`IFilesystemPortContractFixtureController::seed_staging_artifact`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContractStagingArtifactSeeded {
    /// Confined holder scope owning `{holder_root}/tmp/`.
    pub holder_scope: FilesystemHolderScope,
    /// Exact byte length seeded into the staging artifact.
    pub byte_length: u64,
}

/// Direct two-arm return alias for [`IFilesystemPortContractFixtureController::seed_staging_artifact`].
pub type SeedContractStagingArtifactReturn = Result<ContractStagingArtifactSeeded, FilesystemError>;

/// Heap-allocated sendable future returned by [`IFilesystemPortContractFixtureController::seed_staging_artifact`].
pub type SeedContractStagingArtifactFuture<'a> =
    Pin<Box<dyn Future<Output = SeedContractStagingArtifactReturn> + Send + 'a>>;

/// Control parameters for [`IFilesystemPortContractFixtureController::inspect_staging_artifact`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectContractStagingArtifactParams {
    /// Lease-fenced single-segment staging filename descriptor under `{holder_root}/tmp/`.
    pub staging_key: StagingTempKeyDescriptor,
    /// `.tmp` staging temp file vs `.bak` provisional backup selection.
    pub artifact_role: StagingArtifactRole,
}

/// Fieldless invocation payload for [`IFilesystemPortContractFixtureController::inspect_staging_artifact`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectContractStagingArtifactPayload;

/// Direct two-arm return alias for [`IFilesystemPortContractFixtureController::inspect_staging_artifact`].
pub type InspectContractStagingArtifactReturn =
    Result<ContractStagingArtifactObservation, FilesystemError>;

/// Heap-allocated sendable future returned by [`IFilesystemPortContractFixtureController::inspect_staging_artifact`].
pub type InspectContractStagingArtifactFuture<'a> =
    Pin<Box<dyn Future<Output = InspectContractStagingArtifactReturn> + Send + 'a>>;

/// Control parameters for [`IFilesystemPortContractFixtureController::corrupt_target_or_permission`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CorruptContractTargetParams {
    /// Portable backing-store corruption kind (`TruncateOrInflateCommittedBytes` or `WidenPermissionsBeyondPrincipal`).
    pub corruption_kind: FilesystemContractCorruptionKind,
    /// Target corrupted byte length applied under `TruncateOrInflateCommittedBytes` (`<= MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
    pub target_byte_length: u64,
}

/// Payload carried into [`IFilesystemPortContractFixtureController::corrupt_target_or_permission`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CorruptContractTargetPayload {
    /// Validated holder-scoped committed target path to corrupt.
    pub target_path: FilesystemTargetPath,
}

/// Secret-free confirmation returned by [`IFilesystemPortContractFixtureController::corrupt_target_or_permission`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContractTargetCorrupted {
    /// Confined holder scope owning the corrupted target.
    pub holder_scope: FilesystemHolderScope,
    /// Portable corruption kind applied to the target.
    pub corruption_kind: FilesystemContractCorruptionKind,
}

/// Direct two-arm return alias for [`IFilesystemPortContractFixtureController::corrupt_target_or_permission`].
pub type CorruptContractTargetReturn = Result<ContractTargetCorrupted, FilesystemError>;

/// Heap-allocated sendable future returned by [`IFilesystemPortContractFixtureController::corrupt_target_or_permission`].
pub type CorruptContractTargetFuture<'a> =
    Pin<Box<dyn Future<Output = CorruptContractTargetReturn> + Send + 'a>>;

/// Cohesive three-method `dyn`-compatible fixture controller implemented whole by both [`super::FilesystemPortSubstitute`] and `adapter-filesystem-os` as an ordinary unprivileged user (`SI-05`, `PR-04`).
pub trait IFilesystemPortContractFixtureController: Send + Sync {
    /// Seeds a `.tmp` or `.bak` staging artifact directly inside `{holder_root}/tmp/` under `params.applied_permission`.
    fn seed_staging_artifact<'a>(
        &'a self,
        params: SeedContractStagingArtifactParams,
        payload: SeedContractStagingArtifactPayload,
    ) -> SeedContractStagingArtifactFuture<'a>;

    /// Inspects whether a `.tmp` or `.bak` staging artifact is absent or present with its exact byte length inside `{holder_root}/tmp/`.
    fn inspect_staging_artifact<'a>(
        &'a self,
        params: InspectContractStagingArtifactParams,
        payload: InspectContractStagingArtifactPayload,
    ) -> InspectContractStagingArtifactFuture<'a>;

    /// Applies portable byte truncation/inflation (`PR-04`) or principal-permission widening (`SI-05`) on a committed target inside the confined holder scope.
    fn corrupt_target_or_permission<'a>(
        &'a self,
        params: CorruptContractTargetParams,
        payload: CorruptContractTargetPayload,
    ) -> CorruptContractTargetFuture<'a>;
}

/// Shared dynamically dispatchable [`IFilesystemPortContractFixtureController`] handle.
pub type SharedFilesystemContractFixtureController =
    Arc<dyn IFilesystemPortContractFixtureController>;

/// Control parameters for [`IFilesystemPortContractSubjectFactory::prepare_contract_subject`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareFilesystemContractSubjectParams {
    /// Least-authority [`FilesystemDeclaration`] confining the prepared subject handle.
    pub declaration: FilesystemDeclaration,
    /// Virtual host or temporary directory root identifier isolating distinct contract runs while sharing one host across scopes within a run.
    pub host_environment_id: u64,
}

/// Fieldless invocation payload for [`IFilesystemPortContractSubjectFactory::prepare_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareFilesystemContractSubjectPayload;

/// Prepared isolated port-contract subject pairing its [`FilesystemDeclaration`], dynamically dispatchable [`SharedFilesystemPort`], and [`SharedFilesystemContractFixtureController`].
#[derive(Clone)]
pub struct PreparedFilesystemContractSubject {
    /// Least-authority [`FilesystemDeclaration`] confining `port` and `fixture_controller`.
    pub declaration: FilesystemDeclaration,
    /// Dynamically dispatchable [`crate::port::IFilesystemPort`] handle under verification.
    pub port: SharedFilesystemPort,
    /// Cohesive fixture controller operating over the same backing store and holder scope as `port`.
    pub fixture_controller: SharedFilesystemContractFixtureController,
}

/// Direct two-arm return alias for [`IFilesystemPortContractSubjectFactory::prepare_contract_subject`].
pub type PrepareFilesystemContractSubjectReturn =
    Result<PreparedFilesystemContractSubject, FilesystemError>;

/// Heap-allocated sendable future returned by [`IFilesystemPortContractSubjectFactory::prepare_contract_subject`].
pub type PrepareFilesystemContractSubjectFuture<'a> =
    Pin<Box<dyn Future<Output = PrepareFilesystemContractSubjectReturn> + Send + 'a>>;

/// Cohesive `dyn`-compatible subject factory preparing isolated host-partitioned subjects for [`super::run_filesystem_port_contract`].
pub trait IFilesystemPortContractSubjectFactory: Send + Sync {
    /// Prepares a `Healthy` [`PreparedFilesystemContractSubject`] confined to `params.declaration` inside `params.host_environment_id`.
    fn prepare_contract_subject<'a>(
        &'a self,
        params: PrepareFilesystemContractSubjectParams,
        payload: PrepareFilesystemContractSubjectPayload,
    ) -> PrepareFilesystemContractSubjectFuture<'a>;
}

/// Shared dynamically dispatchable [`IFilesystemPortContractSubjectFactory`] handle.
pub type SharedFilesystemPortContractSubjectFactory =
    Arc<dyn IFilesystemPortContractSubjectFactory>;

/// Constructor parameters for [`FilesystemSubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct FilesystemSubstituteSubjectFactoryConstructorParams {
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` authenticating virtual file integrity tags across prepared subjects.
    pub integrity_key: SecretWrapper,
}

/// Validated virtual-host subject factory partitioning in-memory backing stores by `host_environment_id` and implementing [`IFilesystemPortContractSubjectFactory`].
#[derive(Clone)]
pub struct FilesystemSubstituteSubjectFactory {
    pub(super) integrity_key: SecretWrapper,
    pub(super) host_environments: Arc<Mutex<BTreeMap<u64, Arc<Mutex<VirtualHostStore>>>>>,
}

/// Control parameters for [`FilesystemSubstituteSubjectFactory::inspect_host_environment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSubstituteHostEnvironmentParams {
    /// Target virtual host environment identifier to inspect.
    pub host_environment_id: u64,
}

/// Fieldless invocation payload for [`FilesystemSubstituteSubjectFactory::inspect_host_environment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSubstituteHostEnvironmentPayload;

/// Secret-free diagnostic snapshot returned by [`FilesystemSubstituteSubjectFactory::inspect_host_environment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemSubstituteHostSnapshot {
    /// Inspected virtual host environment identifier.
    pub host_environment_id: u64,
    /// Whether `host_environment_id` has been initialized in this factory.
    pub environment_exists: bool,
    /// Number of distinct [`FilesystemHolderScope`] partitions initialized inside `host_environment_id`.
    pub initialized_scope_count: usize,
}

/// Collaborator dependency bundle for [`super::run_filesystem_port_contract`].
#[derive(Clone)]
pub struct FilesystemPortContractRunnerDeps {
    /// Subject factory preparing host-isolated subjects for all ten [`super::FilesystemPortContractCheck`] checks.
    pub subject_factory: SharedFilesystemPortContractSubjectFactory,
}

/// Deterministic member, sample-count, seed, and starting-timestamp parameters for [`super::run_filesystem_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemPortContractRunnerParams {
    /// Target [`FilesystemIdentifier`] parameterized onto every prepared declaration and baseline runner call.
    pub identifier: FilesystemIdentifier,
    /// Per-plan `proptest` sample case count (`MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES`).
    pub sample_case_count: u32,
    /// Deterministic `32`-byte ChaCha PRNG seed driving baseline sample generation.
    pub deterministic_seed: [u8; 32],
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Fieldless invocation payload for [`super::run_filesystem_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemPortContractRunnerPayload;

/// Summary report returned when all ten [`super::FilesystemPortContractCheck`] checks pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemPortContractReport {
    /// Verified filesystem adapter [`FilesystemIdentifier`].
    pub member_identifier: FilesystemIdentifier,
    /// Count of closed [`super::FilesystemPortContractCheck`] checks verified (`10`).
    pub verified_check_count: u16,
    /// Saturated total case tally accumulated across all ten contract checks.
    pub verified_case_count: u32,
}

/// Heap-allocated sendable future returned by [`super::run_filesystem_port_contract`].
pub type FilesystemPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = FilesystemPortContractRunnerReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature implemented by [`super::run_filesystem_port_contract`].
pub type RunFilesystemPortContractFn = for<'a> fn(
    &'a FilesystemPortContractRunnerDeps,
    FilesystemPortContractRunnerParams,
    FilesystemPortContractRunnerPayload,
) -> FilesystemPortContractFuture<'a>;

pub(super) type InternalContractSetupReturn<T> = Result<T, FilesystemPortContractViolation>;
pub(super) type InternalContractCheckReturn = Result<u32, FilesystemPortContractViolation>;
pub(super) type InternalContractSubjectReturn =
    Result<PreparedFilesystemContractSubject, FilesystemPortContractViolation>;
pub(super) type InternalContractOutputReturn =
    Result<crate::port::FilesystemOutput, FilesystemPortContractViolation>;
pub(super) type InternalContractErrorReturn =
    Result<FilesystemError, FilesystemPortContractViolation>;
pub(super) type AdmittedOperationSet = BTreeSet<FilesystemOperationKind>;

pub(super) struct IsolationScopeBundle {
    pub(super) decl: FilesystemDeclaration,
    pub(super) write_plan: FilesystemStagePlanParams,
    pub(super) read_plan: FilesystemStagePlanParams,
    pub(super) write_form: AtomicWriteFormDescriptor,
}

pub(super) struct CiphertextSchemePlans {
    pub(super) write_plan: FilesystemStagePlanParams,
    pub(super) read_plan: FilesystemStagePlanParams,
}
