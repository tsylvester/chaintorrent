//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and production-typed function mock [`mock_run_filesystem_port_contract`] for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, build_filesystem_declaration,
};
use crate::port::{FilesystemTargetPath, build_filesystem_target_path};

use super::interface::{
    ClearSubstituteEntryAnomalyParams, ClearSubstituteEntryAnomalyPayload,
    DeriveSameScopeHandleParams, DeriveSameScopeHandlePayload, FilesystemPortSubstitute,
    FilesystemPortSubstituteConstructorParams, FilesystemSubstituteEntryAnomaly,
    FilesystemSubstituteSnapshot, FilesystemSubstituteState, FilesystemSubstituteStateTransitioned,
    FilesystemSubstituteSubjectFactory, FilesystemSubstituteSubjectFactoryConstructorParams,
    InspectFilesystemSubstituteSnapshotParams, InspectFilesystemSubstituteSnapshotPayload,
    SUBSTITUTE_INTEGRITY_KEY_BYTES, SeedSubstituteEntryAnomalyParams,
    SeedSubstituteEntryAnomalyPayload, SubstituteEntryAnomalyCleared, SubstituteEntryAnomalySeeded,
    SubstituteFromSubjectFactoryParams, TransitionFilesystemSubstituteStateParams,
    TransitionFilesystemSubstituteStatePayload,
};

pub use super::mock_contract::{
    ContractStagingArtifactSeededOverrides, ContractTargetCorruptedOverrides,
    CorruptContractTargetParamsOverrides, CorruptContractTargetPayloadOverrides,
    FilesystemPortContractReportOverrides, FilesystemPortContractRunnerDepsOverrides,
    FilesystemPortContractRunnerParamsOverrides, FilesystemPortContractRunnerPayloadOverrides,
    FilesystemSubstituteHostSnapshotOverrides, InspectContractStagingArtifactParamsOverrides,
    InspectContractStagingArtifactPayloadOverrides,
    InspectSubstituteHostEnvironmentParamsOverrides,
    InspectSubstituteHostEnvironmentPayloadOverrides,
    PrepareFilesystemContractSubjectParamsOverrides,
    PrepareFilesystemContractSubjectPayloadOverrides, PreparedFilesystemContractSubjectOverrides,
    SeedContractStagingArtifactParamsOverrides, SeedContractStagingArtifactPayloadOverrides,
    build_contract_staging_artifact_seeded, build_contract_target_corrupted,
    build_corrupt_contract_target_params, build_corrupt_contract_target_payload,
    build_filesystem_port_contract_report, build_filesystem_port_contract_runner_deps,
    build_filesystem_port_contract_runner_params, build_filesystem_port_contract_runner_payload,
    build_filesystem_substitute_host_snapshot, build_inspect_contract_staging_artifact_params,
    build_inspect_contract_staging_artifact_payload,
    build_inspect_substitute_host_environment_params,
    build_inspect_substitute_host_environment_payload,
    build_prepare_filesystem_contract_subject_params,
    build_prepare_filesystem_contract_subject_payload, build_prepared_filesystem_contract_subject,
    build_seed_contract_staging_artifact_params, build_seed_contract_staging_artifact_payload,
    mock_run_filesystem_port_contract,
};

const DEFAULT_INTEGRITY_KEY_FILL_BYTE: u8 = 0x6B_u8;

pub(super) fn build_default_integrity_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_INTEGRITY_KEY_FILL_BYTE;
            SUBSTITUTE_INTEGRITY_KEY_BYTES
        ]),
    })
}

/// Optional field overrides for [`build_filesystem_port_substitute_constructor_params`] and [`build_filesystem_port_substitute`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FilesystemPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
    /// Optional replacement initial [`FilesystemSubstituteState`].
    pub initial_state: Option<FilesystemSubstituteState>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub integrity_key: Option<SecretWrapper>,
}

/// Builds valid [`FilesystemPortSubstituteConstructorParams`].
#[must_use]
pub fn build_filesystem_port_substitute_constructor_params(
    overrides: FilesystemPortSubstituteConstructorParamsOverrides,
) -> FilesystemPortSubstituteConstructorParams {
    FilesystemPortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
        initial_state: overrides
            .initial_state
            .unwrap_or(FilesystemSubstituteState::Healthy),
        integrity_key: overrides
            .integrity_key
            .unwrap_or_else(build_default_integrity_key),
    }
}

/// Builds a real stateful [`FilesystemPortSubstitute`] through [`FilesystemPortSubstitute::try_new`].
#[must_use]
pub fn build_filesystem_port_substitute(
    overrides: FilesystemPortSubstituteConstructorParamsOverrides,
) -> FilesystemPortSubstitute {
    FilesystemPortSubstitute::try_new(build_filesystem_port_substitute_constructor_params(
        overrides,
    ))
    .expect("built FilesystemPortSubstituteConstructorParams carry a valid non-zero 32-byte WrappingKey")
}

/// Optional field overrides for [`build_filesystem_substitute_subject_factory_constructor_params`] and [`build_filesystem_substitute_subject_factory`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FilesystemSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub integrity_key: Option<SecretWrapper>,
}

/// Builds valid [`FilesystemSubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_filesystem_substitute_subject_factory_constructor_params(
    overrides: FilesystemSubstituteSubjectFactoryConstructorParamsOverrides,
) -> FilesystemSubstituteSubjectFactoryConstructorParams {
    FilesystemSubstituteSubjectFactoryConstructorParams {
        integrity_key: overrides
            .integrity_key
            .unwrap_or_else(build_default_integrity_key),
    }
}

/// Builds a real validated [`FilesystemSubstituteSubjectFactory`] through [`FilesystemSubstituteSubjectFactory::try_new`].
#[must_use]
pub fn build_filesystem_substitute_subject_factory(
    overrides: FilesystemSubstituteSubjectFactoryConstructorParamsOverrides,
) -> FilesystemSubstituteSubjectFactory {
    FilesystemSubstituteSubjectFactory::try_new(
        build_filesystem_substitute_subject_factory_constructor_params(overrides),
    )
    .expect("built FilesystemSubstituteSubjectFactoryConstructorParams carry a valid non-zero 32-byte WrappingKey")
}

/// Optional field overrides for [`build_substitute_from_subject_factory_params`].
#[derive(Clone, Default)]
pub struct SubstituteFromSubjectFactoryParamsOverrides {
    /// Optional replacement validated [`FilesystemSubstituteSubjectFactory`].
    pub factory: Option<FilesystemSubstituteSubjectFactory>,
    /// Optional replacement [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
    /// Optional replacement initial [`FilesystemSubstituteState`].
    pub initial_state: Option<FilesystemSubstituteState>,
}

/// Builds valid [`SubstituteFromSubjectFactoryParams`].
#[must_use]
pub fn build_substitute_from_subject_factory_params(
    overrides: SubstituteFromSubjectFactoryParamsOverrides,
) -> SubstituteFromSubjectFactoryParams {
    SubstituteFromSubjectFactoryParams {
        factory: overrides
            .factory
            .unwrap_or_else(|| build_filesystem_substitute_subject_factory(Default::default())),
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
        initial_state: overrides
            .initial_state
            .unwrap_or(FilesystemSubstituteState::Healthy),
    }
}

/// Optional field overrides for [`build_derive_same_scope_handle_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeriveSameScopeHandleParamsOverrides {
    /// Optional replacement same-scope [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds valid [`DeriveSameScopeHandleParams`].
#[must_use]
pub fn build_derive_same_scope_handle_params(
    overrides: DeriveSameScopeHandleParamsOverrides,
) -> DeriveSameScopeHandleParams {
    DeriveSameScopeHandleParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
    }
}

/// Fieldless overrides struct for [`build_derive_same_scope_handle_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeriveSameScopeHandlePayloadOverrides;

/// Builds [`DeriveSameScopeHandlePayload`].
#[must_use]
pub const fn build_derive_same_scope_handle_payload(
    _overrides: DeriveSameScopeHandlePayloadOverrides,
) -> DeriveSameScopeHandlePayload {
    DeriveSameScopeHandlePayload
}

/// Optional field overrides for [`build_transition_filesystem_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionFilesystemSubstituteStateParamsOverrides {
    /// Optional replacement target [`FilesystemSubstituteState`].
    pub target_state: Option<FilesystemSubstituteState>,
}

/// Builds valid [`TransitionFilesystemSubstituteStateParams`].
#[must_use]
pub fn build_transition_filesystem_substitute_state_params(
    overrides: TransitionFilesystemSubstituteStateParamsOverrides,
) -> TransitionFilesystemSubstituteStateParams {
    TransitionFilesystemSubstituteStateParams {
        target_state: overrides
            .target_state
            .unwrap_or(FilesystemSubstituteState::Healthy),
    }
}

/// Fieldless overrides struct for [`build_transition_filesystem_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionFilesystemSubstituteStatePayloadOverrides;

/// Builds [`TransitionFilesystemSubstituteStatePayload`].
#[must_use]
pub const fn build_transition_filesystem_substitute_state_payload(
    _overrides: TransitionFilesystemSubstituteStatePayloadOverrides,
) -> TransitionFilesystemSubstituteStatePayload {
    TransitionFilesystemSubstituteStatePayload
}

/// Optional field overrides for [`build_filesystem_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemSubstituteStateTransitionedOverrides {
    /// Optional replacement previous [`FilesystemSubstituteState`].
    pub previous_state: Option<FilesystemSubstituteState>,
    /// Optional replacement active [`FilesystemSubstituteState`].
    pub active_state: Option<FilesystemSubstituteState>,
}

/// Builds valid [`FilesystemSubstituteStateTransitioned`].
#[must_use]
pub fn build_filesystem_substitute_state_transitioned(
    overrides: FilesystemSubstituteStateTransitionedOverrides,
) -> FilesystemSubstituteStateTransitioned {
    FilesystemSubstituteStateTransitioned {
        previous_state: overrides
            .previous_state
            .unwrap_or(FilesystemSubstituteState::Healthy),
        active_state: overrides
            .active_state
            .unwrap_or(FilesystemSubstituteState::PreEffectIoUnavailable),
    }
}

/// Optional field overrides for [`build_seed_substitute_entry_anomaly_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedSubstituteEntryAnomalyParamsOverrides {
    /// Optional replacement [`FilesystemSubstituteEntryAnomaly`].
    pub anomaly: Option<FilesystemSubstituteEntryAnomaly>,
}

/// Builds valid [`SeedSubstituteEntryAnomalyParams`].
#[must_use]
pub fn build_seed_substitute_entry_anomaly_params(
    overrides: SeedSubstituteEntryAnomalyParamsOverrides,
) -> SeedSubstituteEntryAnomalyParams {
    SeedSubstituteEntryAnomalyParams {
        anomaly: overrides
            .anomaly
            .unwrap_or(FilesystemSubstituteEntryAnomaly::OverPermissiveSharedAccess),
    }
}

/// Optional field overrides for [`build_seed_substitute_entry_anomaly_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedSubstituteEntryAnomalyPayloadOverrides {
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
}

/// Builds valid [`SeedSubstituteEntryAnomalyPayload`].
#[must_use]
pub fn build_seed_substitute_entry_anomaly_payload(
    overrides: SeedSubstituteEntryAnomalyPayloadOverrides,
) -> SeedSubstituteEntryAnomalyPayload {
    SeedSubstituteEntryAnomalyPayload {
        target_path: overrides
            .target_path
            .unwrap_or_else(|| build_filesystem_target_path(Default::default())),
    }
}

/// Optional field overrides for [`build_substitute_entry_anomaly_seeded`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubstituteEntryAnomalySeededOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`FilesystemSubstituteEntryAnomaly`].
    pub anomaly: Option<FilesystemSubstituteEntryAnomaly>,
}

/// Builds valid [`SubstituteEntryAnomalySeeded`].
#[must_use]
pub fn build_substitute_entry_anomaly_seeded(
    overrides: SubstituteEntryAnomalySeededOverrides,
) -> SubstituteEntryAnomalySeeded {
    SubstituteEntryAnomalySeeded {
        holder_scope: overrides
            .holder_scope
            .unwrap_or(FilesystemHolderScope::ConfigurationStore),
        anomaly: overrides
            .anomaly
            .unwrap_or(FilesystemSubstituteEntryAnomaly::OverPermissiveSharedAccess),
    }
}

/// Fieldless overrides struct for [`build_clear_substitute_entry_anomaly_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClearSubstituteEntryAnomalyParamsOverrides;

/// Builds [`ClearSubstituteEntryAnomalyParams`].
#[must_use]
pub const fn build_clear_substitute_entry_anomaly_params(
    _overrides: ClearSubstituteEntryAnomalyParamsOverrides,
) -> ClearSubstituteEntryAnomalyParams {
    ClearSubstituteEntryAnomalyParams
}

/// Optional field overrides for [`build_clear_substitute_entry_anomaly_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClearSubstituteEntryAnomalyPayloadOverrides {
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
}

/// Builds valid [`ClearSubstituteEntryAnomalyPayload`].
#[must_use]
pub fn build_clear_substitute_entry_anomaly_payload(
    overrides: ClearSubstituteEntryAnomalyPayloadOverrides,
) -> ClearSubstituteEntryAnomalyPayload {
    ClearSubstituteEntryAnomalyPayload {
        target_path: overrides
            .target_path
            .unwrap_or_else(|| build_filesystem_target_path(Default::default())),
    }
}

/// Optional field overrides for [`build_substitute_entry_anomaly_cleared`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubstituteEntryAnomalyClearedOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement `Option<FilesystemSubstituteEntryAnomaly>`.
    pub cleared_prior_anomaly: Option<Option<FilesystemSubstituteEntryAnomaly>>,
}

/// Builds valid [`SubstituteEntryAnomalyCleared`].
#[must_use]
pub fn build_substitute_entry_anomaly_cleared(
    overrides: SubstituteEntryAnomalyClearedOverrides,
) -> SubstituteEntryAnomalyCleared {
    SubstituteEntryAnomalyCleared {
        holder_scope: overrides
            .holder_scope
            .unwrap_or(FilesystemHolderScope::ConfigurationStore),
        cleared_prior_anomaly: overrides.cleared_prior_anomaly.unwrap_or(Some(
            FilesystemSubstituteEntryAnomaly::OverPermissiveSharedAccess,
        )),
    }
}

/// Fieldless overrides struct for [`build_inspect_filesystem_substitute_snapshot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectFilesystemSubstituteSnapshotParamsOverrides;

/// Builds [`InspectFilesystemSubstituteSnapshotParams`].
#[must_use]
pub const fn build_inspect_filesystem_substitute_snapshot_params(
    _overrides: InspectFilesystemSubstituteSnapshotParamsOverrides,
) -> InspectFilesystemSubstituteSnapshotParams {
    InspectFilesystemSubstituteSnapshotParams
}

/// Fieldless overrides struct for [`build_inspect_filesystem_substitute_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectFilesystemSubstituteSnapshotPayloadOverrides;

/// Builds [`InspectFilesystemSubstituteSnapshotPayload`].
#[must_use]
pub const fn build_inspect_filesystem_substitute_snapshot_payload(
    _overrides: InspectFilesystemSubstituteSnapshotPayloadOverrides,
) -> InspectFilesystemSubstituteSnapshotPayload {
    InspectFilesystemSubstituteSnapshotPayload
}

/// Optional field overrides for [`build_filesystem_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemSubstituteSnapshotOverrides {
    /// Optional replacement [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
    /// Optional replacement [`FilesystemSubstituteState`].
    pub active_state: Option<FilesystemSubstituteState>,
    /// Optional replacement `root_directory_created`.
    pub root_directory_created: Option<bool>,
    /// Optional replacement `staging_directory_created`.
    pub staging_directory_created: Option<bool>,
    /// Optional replacement `committed_directory_count`.
    pub committed_directory_count: Option<usize>,
    /// Optional replacement `committed_regular_file_count`.
    pub committed_regular_file_count: Option<usize>,
    /// Optional replacement `active_staging_temp_count`.
    pub active_staging_temp_count: Option<usize>,
    /// Optional replacement `active_provisional_backup_count`.
    pub active_provisional_backup_count: Option<usize>,
    /// Optional replacement `active_custody_secret_file_count`.
    pub active_custody_secret_file_count: Option<usize>,
    /// Optional replacement `seeded_anomaly_count`.
    pub seeded_anomaly_count: Option<usize>,
}

/// Builds valid [`FilesystemSubstituteSnapshot`].
#[must_use]
pub fn build_filesystem_substitute_snapshot(
    overrides: FilesystemSubstituteSnapshotOverrides,
) -> FilesystemSubstituteSnapshot {
    FilesystemSubstituteSnapshot {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
        active_state: overrides
            .active_state
            .unwrap_or(FilesystemSubstituteState::Healthy),
        root_directory_created: overrides.root_directory_created.unwrap_or(false),
        staging_directory_created: overrides.staging_directory_created.unwrap_or(false),
        committed_directory_count: overrides.committed_directory_count.unwrap_or(0),
        committed_regular_file_count: overrides.committed_regular_file_count.unwrap_or(0),
        active_staging_temp_count: overrides.active_staging_temp_count.unwrap_or(0),
        active_provisional_backup_count: overrides.active_provisional_backup_count.unwrap_or(0),
        active_custody_secret_file_count: overrides.active_custody_secret_file_count.unwrap_or(0),
        seeded_anomaly_count: overrides.seeded_anomaly_count.unwrap_or(0),
    }
}
