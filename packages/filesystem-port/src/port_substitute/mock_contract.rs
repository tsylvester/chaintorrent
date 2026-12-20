//! Reusable `test-support` fixture-controller, subject-factory, host-snapshot, and port-contract runner builders plus [`mock_run_filesystem_port_contract`] for [`super`].

use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::call::DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES;
use crate::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, FilesystemIdentifier,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor, build_filesystem_declaration,
    build_staging_temp_key_descriptor,
};
use crate::port::{
    FilesystemTargetPath, FilesystemWriteContent, StagingArtifactRole, build_filesystem_target_path,
};
use crate::reconcile::SharedFilesystemPort;

use super::interface::{
    ContractStagingArtifactSeeded, ContractTargetCorrupted, CorruptContractTargetParams,
    CorruptContractTargetPayload, FilesystemContractCorruptionKind, FilesystemPortContractFuture,
    FilesystemPortContractReport, FilesystemPortContractRunnerDeps,
    FilesystemPortContractRunnerParams, FilesystemPortContractRunnerPayload,
    FilesystemSubstituteHostSnapshot, InspectContractStagingArtifactParams,
    InspectContractStagingArtifactPayload, InspectSubstituteHostEnvironmentParams,
    InspectSubstituteHostEnvironmentPayload, PrepareFilesystemContractSubjectParams,
    PrepareFilesystemContractSubjectPayload, PreparedFilesystemContractSubject,
    SeedContractStagingArtifactParams, SeedContractStagingArtifactPayload,
    SharedFilesystemContractFixtureController, SharedFilesystemPortContractSubjectFactory,
};

const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x4B_u8; 32];
const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_HOST_ENVIRONMENT_ID: u64 = 1_u64;
const DEFAULT_STAGING_CONTENT_BYTES: &[u8; 36] = b"chaintorrent-default-staged-artifact";
const DEFAULT_STAGING_CONTENT_BYTE_LEN: u64 = 36_u64;
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 10_u16;

fn build_default_staging_key() -> StagingTempKeyDescriptor {
    build_staging_temp_key_descriptor(Default::default())
}

/// Optional field overrides for [`build_seed_contract_staging_artifact_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedContractStagingArtifactParamsOverrides {
    /// Optional replacement [`StagingTempKeyDescriptor`].
    pub staging_key: Option<StagingTempKeyDescriptor>,
    /// Optional replacement [`StagingArtifactRole`].
    pub artifact_role: Option<StagingArtifactRole>,
    /// Optional replacement file [`PrincipalPermissionFormDescriptor`].
    pub applied_permission: Option<PrincipalPermissionFormDescriptor>,
}

/// Builds valid [`SeedContractStagingArtifactParams`].
#[must_use]
pub fn build_seed_contract_staging_artifact_params(
    overrides: SeedContractStagingArtifactParamsOverrides,
) -> SeedContractStagingArtifactParams {
    SeedContractStagingArtifactParams {
        staging_key: overrides
            .staging_key
            .unwrap_or_else(build_default_staging_key),
        artifact_role: overrides
            .artifact_role
            .unwrap_or(StagingArtifactRole::StagingTemp),
        applied_permission: overrides
            .applied_permission
            .unwrap_or(PrincipalPermissionFormDescriptor::FileReadWrite),
    }
}

/// Optional field overrides for [`build_seed_contract_staging_artifact_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedContractStagingArtifactPayloadOverrides {
    /// Optional replacement [`FilesystemWriteContent`].
    pub content: Option<FilesystemWriteContent>,
    /// Optional replacement `Option<MerkleRootProduct>`.
    pub optional_merkle_root: Option<Option<MerkleRootProduct>>,
}

/// Builds valid [`SeedContractStagingArtifactPayload`].
#[must_use]
pub fn build_seed_contract_staging_artifact_payload(
    overrides: SeedContractStagingArtifactPayloadOverrides,
) -> SeedContractStagingArtifactPayload {
    SeedContractStagingArtifactPayload {
        content: overrides.content.unwrap_or_else(|| {
            FilesystemWriteContent::PublicOrAtRestCiphertext(DEFAULT_STAGING_CONTENT_BYTES.to_vec())
        }),
        optional_merkle_root: overrides.optional_merkle_root.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_contract_staging_artifact_seeded`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContractStagingArtifactSeededOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement seeded byte length.
    pub byte_length: Option<u64>,
}

/// Builds valid [`ContractStagingArtifactSeeded`].
#[must_use]
pub fn build_contract_staging_artifact_seeded(
    overrides: ContractStagingArtifactSeededOverrides,
) -> ContractStagingArtifactSeeded {
    ContractStagingArtifactSeeded {
        holder_scope: overrides
            .holder_scope
            .unwrap_or(FilesystemHolderScope::ConfigurationStore),
        byte_length: overrides
            .byte_length
            .unwrap_or(DEFAULT_STAGING_CONTENT_BYTE_LEN),
    }
}

/// Optional field overrides for [`build_inspect_contract_staging_artifact_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectContractStagingArtifactParamsOverrides {
    /// Optional replacement [`StagingTempKeyDescriptor`].
    pub staging_key: Option<StagingTempKeyDescriptor>,
    /// Optional replacement [`StagingArtifactRole`].
    pub artifact_role: Option<StagingArtifactRole>,
}

/// Builds valid [`InspectContractStagingArtifactParams`].
#[must_use]
pub fn build_inspect_contract_staging_artifact_params(
    overrides: InspectContractStagingArtifactParamsOverrides,
) -> InspectContractStagingArtifactParams {
    InspectContractStagingArtifactParams {
        staging_key: overrides
            .staging_key
            .unwrap_or_else(build_default_staging_key),
        artifact_role: overrides
            .artifact_role
            .unwrap_or(StagingArtifactRole::StagingTemp),
    }
}

/// Fieldless overrides struct for [`build_inspect_contract_staging_artifact_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectContractStagingArtifactPayloadOverrides;

/// Builds [`InspectContractStagingArtifactPayload`].
#[must_use]
pub const fn build_inspect_contract_staging_artifact_payload(
    _overrides: InspectContractStagingArtifactPayloadOverrides,
) -> InspectContractStagingArtifactPayload {
    InspectContractStagingArtifactPayload
}

/// Optional field overrides for [`build_corrupt_contract_target_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CorruptContractTargetParamsOverrides {
    /// Optional replacement [`FilesystemContractCorruptionKind`].
    pub corruption_kind: Option<FilesystemContractCorruptionKind>,
    /// Optional replacement `target_byte_length`.
    pub target_byte_length: Option<u64>,
}

/// Builds valid [`CorruptContractTargetParams`].
#[must_use]
pub fn build_corrupt_contract_target_params(
    overrides: CorruptContractTargetParamsOverrides,
) -> CorruptContractTargetParams {
    CorruptContractTargetParams {
        corruption_kind: overrides
            .corruption_kind
            .unwrap_or(FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes),
        target_byte_length: overrides.target_byte_length.unwrap_or(4_u64),
    }
}

/// Optional field overrides for [`build_corrupt_contract_target_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorruptContractTargetPayloadOverrides {
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
}

/// Builds valid [`CorruptContractTargetPayload`].
#[must_use]
pub fn build_corrupt_contract_target_payload(
    overrides: CorruptContractTargetPayloadOverrides,
) -> CorruptContractTargetPayload {
    CorruptContractTargetPayload {
        target_path: overrides
            .target_path
            .unwrap_or_else(|| build_filesystem_target_path(Default::default())),
    }
}

/// Optional field overrides for [`build_contract_target_corrupted`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContractTargetCorruptedOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`FilesystemContractCorruptionKind`].
    pub corruption_kind: Option<FilesystemContractCorruptionKind>,
}

/// Builds valid [`ContractTargetCorrupted`].
#[must_use]
pub fn build_contract_target_corrupted(
    overrides: ContractTargetCorruptedOverrides,
) -> ContractTargetCorrupted {
    ContractTargetCorrupted {
        holder_scope: overrides
            .holder_scope
            .unwrap_or(FilesystemHolderScope::ConfigurationStore),
        corruption_kind: overrides
            .corruption_kind
            .unwrap_or(FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes),
    }
}

/// Optional field overrides for [`build_prepare_filesystem_contract_subject_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepareFilesystemContractSubjectParamsOverrides {
    /// Optional replacement [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
    /// Optional replacement `host_environment_id`.
    pub host_environment_id: Option<u64>,
}

/// Builds valid [`PrepareFilesystemContractSubjectParams`].
#[must_use]
pub fn build_prepare_filesystem_contract_subject_params(
    overrides: PrepareFilesystemContractSubjectParamsOverrides,
) -> PrepareFilesystemContractSubjectParams {
    PrepareFilesystemContractSubjectParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
        host_environment_id: overrides
            .host_environment_id
            .unwrap_or(DEFAULT_HOST_ENVIRONMENT_ID),
    }
}

/// Fieldless overrides struct for [`build_prepare_filesystem_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareFilesystemContractSubjectPayloadOverrides;

/// Builds [`PrepareFilesystemContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_filesystem_contract_subject_payload(
    _overrides: PrepareFilesystemContractSubjectPayloadOverrides,
) -> PrepareFilesystemContractSubjectPayload {
    PrepareFilesystemContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_filesystem_contract_subject`] (handed `port` and `fixture_controller` collaborators precede `overrides`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreparedFilesystemContractSubjectOverrides {
    /// Optional replacement [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds valid [`PreparedFilesystemContractSubject`] wrapping caller-handed `port` and `fixture_controller` trait objects.
#[must_use]
pub fn build_prepared_filesystem_contract_subject(
    port: SharedFilesystemPort,
    fixture_controller: SharedFilesystemContractFixtureController,
    overrides: PreparedFilesystemContractSubjectOverrides,
) -> PreparedFilesystemContractSubject {
    PreparedFilesystemContractSubject {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
        port,
        fixture_controller,
    }
}

/// Optional field overrides for [`build_inspect_substitute_host_environment_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectSubstituteHostEnvironmentParamsOverrides {
    /// Optional replacement `host_environment_id`.
    pub host_environment_id: Option<u64>,
}

/// Builds valid [`InspectSubstituteHostEnvironmentParams`].
#[must_use]
pub fn build_inspect_substitute_host_environment_params(
    overrides: InspectSubstituteHostEnvironmentParamsOverrides,
) -> InspectSubstituteHostEnvironmentParams {
    InspectSubstituteHostEnvironmentParams {
        host_environment_id: overrides
            .host_environment_id
            .unwrap_or(DEFAULT_HOST_ENVIRONMENT_ID),
    }
}

/// Fieldless overrides struct for [`build_inspect_substitute_host_environment_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectSubstituteHostEnvironmentPayloadOverrides;

/// Builds [`InspectSubstituteHostEnvironmentPayload`].
#[must_use]
pub const fn build_inspect_substitute_host_environment_payload(
    _overrides: InspectSubstituteHostEnvironmentPayloadOverrides,
) -> InspectSubstituteHostEnvironmentPayload {
    InspectSubstituteHostEnvironmentPayload
}

/// Optional field overrides for [`build_filesystem_substitute_host_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemSubstituteHostSnapshotOverrides {
    /// Optional replacement `host_environment_id`.
    pub host_environment_id: Option<u64>,
    /// Optional replacement `environment_exists`.
    pub environment_exists: Option<bool>,
    /// Optional replacement `initialized_scope_count`.
    pub initialized_scope_count: Option<usize>,
}

/// Builds valid [`FilesystemSubstituteHostSnapshot`].
#[must_use]
pub fn build_filesystem_substitute_host_snapshot(
    overrides: FilesystemSubstituteHostSnapshotOverrides,
) -> FilesystemSubstituteHostSnapshot {
    FilesystemSubstituteHostSnapshot {
        host_environment_id: overrides
            .host_environment_id
            .unwrap_or(DEFAULT_HOST_ENVIRONMENT_ID),
        environment_exists: overrides.environment_exists.unwrap_or(false),
        initialized_scope_count: overrides.initialized_scope_count.unwrap_or(0),
    }
}

/// Fieldless overrides struct for [`build_filesystem_port_contract_runner_deps`] (handed `subject_factory` precedes `overrides`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemPortContractRunnerDepsOverrides;

/// Builds valid [`FilesystemPortContractRunnerDeps`] wrapping caller-handed `subject_factory`.
#[must_use]
pub fn build_filesystem_port_contract_runner_deps(
    subject_factory: SharedFilesystemPortContractSubjectFactory,
    _overrides: FilesystemPortContractRunnerDepsOverrides,
) -> FilesystemPortContractRunnerDeps {
    FilesystemPortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_filesystem_port_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemPortContractRunnerParamsOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement `sample_case_count`.
    pub sample_case_count: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<[u8; 32]>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`FilesystemPortContractRunnerParams`].
#[must_use]
pub fn build_filesystem_port_contract_runner_params(
    overrides: FilesystemPortContractRunnerParamsOverrides,
) -> FilesystemPortContractRunnerParams {
    FilesystemPortContractRunnerParams {
        identifier: overrides.identifier.unwrap_or(FilesystemIdentifier::Os),
        sample_case_count: overrides
            .sample_case_count
            .unwrap_or(DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_SEED),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
    }
}

/// Fieldless overrides struct for [`build_filesystem_port_contract_runner_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemPortContractRunnerPayloadOverrides;

/// Builds [`FilesystemPortContractRunnerPayload`].
#[must_use]
pub const fn build_filesystem_port_contract_runner_payload(
    _overrides: FilesystemPortContractRunnerPayloadOverrides,
) -> FilesystemPortContractRunnerPayload {
    FilesystemPortContractRunnerPayload
}

/// Optional field overrides for [`build_filesystem_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemPortContractReportOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub member_identifier: Option<FilesystemIdentifier>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u32>,
}

/// Builds valid [`FilesystemPortContractReport`].
#[must_use]
pub fn build_filesystem_port_contract_report(
    overrides: FilesystemPortContractReportOverrides,
) -> FilesystemPortContractReport {
    FilesystemPortContractReport {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(FilesystemIdentifier::Os),
        verified_check_count: overrides
            .verified_check_count
            .unwrap_or(DEFAULT_VERIFIED_CHECK_COUNT),
        verified_case_count: overrides
            .verified_case_count
            .unwrap_or(DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES),
    }
}

/// Production-typed function mock implementing [`super::RunFilesystemPortContractFn`] with zero extra parameters and zero call-recording state.
#[must_use]
pub fn mock_run_filesystem_port_contract<'a>(
    _deps: &'a FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
    _payload: FilesystemPortContractRunnerPayload,
) -> FilesystemPortContractFuture<'a> {
    let report = build_filesystem_port_contract_report(FilesystemPortContractReportOverrides {
        member_identifier: Some(params.identifier),
        verified_check_count: None,
        verified_case_count: Some(params.sample_case_count),
    });
    Box::pin(std::future::ready(Ok(report)))
}
