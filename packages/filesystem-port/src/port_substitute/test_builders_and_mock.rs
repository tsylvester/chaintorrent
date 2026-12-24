//! Unit tests for `test-support` builders and [`super::mock_run_filesystem_port_contract`] in [`super`].

use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{FilesystemHolderScope, FilesystemIdentifier};
use crate::port::{
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, StagingArtifactRole,
    build_filesystem_target_path, build_scoped_relative_path,
};

use super::test_harness::poll_ready;
use super::{
    ClearSubstituteEntryAnomalyParams, ClearSubstituteEntryAnomalyParamsOverrides,
    ClearSubstituteEntryAnomalyPayloadOverrides, ContractStagingArtifactSeededOverrides,
    ContractTargetCorruptedOverrides, CorruptContractTargetParamsOverrides,
    CorruptContractTargetPayloadOverrides, DeriveSameScopeHandleParamsOverrides,
    DeriveSameScopeHandlePayload, DeriveSameScopeHandlePayloadOverrides,
    FilesystemContractCorruptionKind, FilesystemPortContractReport,
    FilesystemPortContractReportOverrides, FilesystemPortContractRunnerDepsOverrides,
    FilesystemPortContractRunnerParamsOverrides, FilesystemPortContractRunnerPayload,
    FilesystemPortContractRunnerPayloadOverrides,
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteEntryAnomaly,
    FilesystemSubstituteHostSnapshotOverrides, FilesystemSubstituteSnapshotOverrides,
    FilesystemSubstituteState, FilesystemSubstituteStateTransitionedOverrides,
    FilesystemSubstituteSubjectFactoryConstructorParamsOverrides,
    InspectContractStagingArtifactParamsOverrides, InspectContractStagingArtifactPayload,
    InspectContractStagingArtifactPayloadOverrides, InspectFilesystemSubstituteSnapshotParams,
    InspectFilesystemSubstituteSnapshotParamsOverrides, InspectFilesystemSubstituteSnapshotPayload,
    InspectFilesystemSubstituteSnapshotPayloadOverrides,
    InspectSubstituteHostEnvironmentParamsOverrides, InspectSubstituteHostEnvironmentPayload,
    InspectSubstituteHostEnvironmentPayloadOverrides,
    PrepareFilesystemContractSubjectParamsOverrides, PrepareFilesystemContractSubjectPayload,
    PrepareFilesystemContractSubjectPayloadOverrides, PreparedFilesystemContractSubjectOverrides,
    RunFilesystemPortContractFn, SUBSTITUTE_INTEGRITY_KEY_BYTES,
    SeedContractStagingArtifactParamsOverrides, SeedContractStagingArtifactPayloadOverrides,
    SeedSubstituteEntryAnomalyParamsOverrides, SeedSubstituteEntryAnomalyPayloadOverrides,
    SubstituteEntryAnomalyClearedOverrides, SubstituteEntryAnomalySeededOverrides,
    SubstituteFromSubjectFactoryParamsOverrides,
    TransitionFilesystemSubstituteStateParamsOverrides, TransitionFilesystemSubstituteStatePayload,
    TransitionFilesystemSubstituteStatePayloadOverrides,
    build_clear_substitute_entry_anomaly_params, build_clear_substitute_entry_anomaly_payload,
    build_contract_staging_artifact_seeded, build_contract_target_corrupted,
    build_corrupt_contract_target_params, build_corrupt_contract_target_payload,
    build_derive_same_scope_handle_params, build_derive_same_scope_handle_payload,
    build_filesystem_port_contract_report, build_filesystem_port_contract_runner_deps,
    build_filesystem_port_contract_runner_params, build_filesystem_port_contract_runner_payload,
    build_filesystem_port_substitute, build_filesystem_port_substitute_constructor_params,
    build_filesystem_substitute_host_snapshot, build_filesystem_substitute_snapshot,
    build_filesystem_substitute_state_transitioned, build_filesystem_substitute_subject_factory,
    build_filesystem_substitute_subject_factory_constructor_params,
    build_inspect_contract_staging_artifact_params,
    build_inspect_contract_staging_artifact_payload,
    build_inspect_filesystem_substitute_snapshot_params,
    build_inspect_filesystem_substitute_snapshot_payload,
    build_inspect_substitute_host_environment_params,
    build_inspect_substitute_host_environment_payload,
    build_prepare_filesystem_contract_subject_params,
    build_prepare_filesystem_contract_subject_payload, build_prepared_filesystem_contract_subject,
    build_seed_contract_staging_artifact_params, build_seed_contract_staging_artifact_payload,
    build_seed_substitute_entry_anomaly_params, build_seed_substitute_entry_anomaly_payload,
    build_substitute_entry_anomaly_cleared, build_substitute_entry_anomaly_seeded,
    build_substitute_from_subject_factory_params,
    build_transition_filesystem_substitute_state_params,
    build_transition_filesystem_substitute_state_payload, mock_run_filesystem_port_contract,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-TEST-SUPPORT-SUBSTITUTE-BUILDERS-AND-FUNCTION-MOCK
/// Contract: every build_* builder produces valid default and override-customized instances and mock_run_filesystem_port_contract implements RunFilesystemPortContractFn returning Ok(FilesystemPortContractReport).
/// Arrange: default and override inputs for substitute, factory, fixture, and runner builders plus function pointer typed as RunFilesystemPortContractFn.
/// Act: invoke every builder and poll mock_run_filesystem_port_contract.
/// Assert: every built instance reflects its overrides and mock_run_filesystem_port_contract resolves to Ok(FilesystemPortContractReport) with verified_check_count == 10.
#[test]
fn builders_and_function_mock_construct_valid_instances() {
    // Arrange
    let runner_fn: RunFilesystemPortContractFn = mock_run_filesystem_port_contract;
    let su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 4,
        }),
        material: Some(SingleUseMaterial::Public(vec![1, 2, 3, 4])),
    });
    let _ = su.form_descriptor();
    let target = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 2,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });

    // Act
    let ctor = build_filesystem_port_substitute_constructor_params(
        FilesystemPortSubstituteConstructorParamsOverrides {
            initial_state: Some(FilesystemSubstituteState::PreEffectIoUnavailable),
            ..Default::default()
        },
    );
    let sub = build_filesystem_port_substitute(Default::default());
    let fac_ctor = build_filesystem_substitute_subject_factory_constructor_params(
        FilesystemSubstituteSubjectFactoryConstructorParamsOverrides::default(),
    );
    let fac = build_filesystem_substitute_subject_factory(Default::default());
    let from_fac = build_substitute_from_subject_factory_params(
        SubstituteFromSubjectFactoryParamsOverrides::default(),
    );
    let derive_params =
        build_derive_same_scope_handle_params(DeriveSameScopeHandleParamsOverrides::default());
    let derive_payload =
        build_derive_same_scope_handle_payload(DeriveSameScopeHandlePayloadOverrides);
    let transition_params = build_transition_filesystem_substitute_state_params(
        TransitionFilesystemSubstituteStateParamsOverrides {
            target_state: Some(FilesystemSubstituteState::DeadlineElapsedBeforeEffect),
        },
    );
    let transition_payload = build_transition_filesystem_substitute_state_payload(
        TransitionFilesystemSubstituteStatePayloadOverrides,
    );
    let transitioned = build_filesystem_substitute_state_transitioned(
        FilesystemSubstituteStateTransitionedOverrides {
            active_state: Some(FilesystemSubstituteState::DeadlineElapsedBeforeEffect),
            ..Default::default()
        },
    );
    let seed_anomaly_params =
        build_seed_substitute_entry_anomaly_params(SeedSubstituteEntryAnomalyParamsOverrides {
            anomaly: Some(FilesystemSubstituteEntryAnomaly::ForeignPrincipalOwned),
        });
    let seed_anomaly_payload =
        build_seed_substitute_entry_anomaly_payload(SeedSubstituteEntryAnomalyPayloadOverrides {
            target_path: Some(target.clone()),
        });
    let anomaly_seeded =
        build_substitute_entry_anomaly_seeded(SubstituteEntryAnomalySeededOverrides {
            anomaly: Some(FilesystemSubstituteEntryAnomaly::ForeignPrincipalOwned),
            ..Default::default()
        });
    let clear_anomaly_params =
        build_clear_substitute_entry_anomaly_params(ClearSubstituteEntryAnomalyParamsOverrides);
    let clear_anomaly_payload =
        build_clear_substitute_entry_anomaly_payload(ClearSubstituteEntryAnomalyPayloadOverrides {
            target_path: Some(target.clone()),
        });
    let anomaly_cleared =
        build_substitute_entry_anomaly_cleared(SubstituteEntryAnomalyClearedOverrides {
            cleared_prior_anomaly: Some(None),
            ..Default::default()
        });
    let inspect_snap_params = build_inspect_filesystem_substitute_snapshot_params(
        InspectFilesystemSubstituteSnapshotParamsOverrides,
    );
    let inspect_snap_payload = build_inspect_filesystem_substitute_snapshot_payload(
        InspectFilesystemSubstituteSnapshotPayloadOverrides,
    );
    let snap = build_filesystem_substitute_snapshot(FilesystemSubstituteSnapshotOverrides {
        committed_regular_file_count: Some(2),
        ..Default::default()
    });
    let seed_staging_params =
        build_seed_contract_staging_artifact_params(SeedContractStagingArtifactParamsOverrides {
            artifact_role: Some(StagingArtifactRole::ProvisionalBackup),
            ..Default::default()
        });
    let seed_staging_payload = build_seed_contract_staging_artifact_payload(
        SeedContractStagingArtifactPayloadOverrides::default(),
    );
    let staging_seeded =
        build_contract_staging_artifact_seeded(ContractStagingArtifactSeededOverrides {
            byte_length: Some(64),
            ..Default::default()
        });
    let inspect_staging_params = build_inspect_contract_staging_artifact_params(
        InspectContractStagingArtifactParamsOverrides {
            artifact_role: Some(StagingArtifactRole::ProvisionalBackup),
            ..Default::default()
        },
    );
    let inspect_staging_payload = build_inspect_contract_staging_artifact_payload(
        InspectContractStagingArtifactPayloadOverrides,
    );
    let corrupt_params =
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            corruption_kind: Some(
                FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal,
            ),
            target_byte_length: Some(12),
        });
    let corrupt_payload =
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(target.clone()),
        });
    let target_corrupted = build_contract_target_corrupted(ContractTargetCorruptedOverrides {
        corruption_kind: Some(FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal),
        ..Default::default()
    });
    let prep_params = build_prepare_filesystem_contract_subject_params(
        PrepareFilesystemContractSubjectParamsOverrides {
            host_environment_id: Some(77),
            ..Default::default()
        },
    );
    let prep_payload = build_prepare_filesystem_contract_subject_payload(
        PrepareFilesystemContractSubjectPayloadOverrides,
    );
    let prepared_subject = build_prepared_filesystem_contract_subject(
        Arc::new(sub.clone()),
        Arc::new(sub.clone()),
        PreparedFilesystemContractSubjectOverrides::default(),
    );
    let inspect_host_params = build_inspect_substitute_host_environment_params(
        InspectSubstituteHostEnvironmentParamsOverrides {
            host_environment_id: Some(77),
        },
    );
    let inspect_host_payload = build_inspect_substitute_host_environment_payload(
        InspectSubstituteHostEnvironmentPayloadOverrides,
    );
    let host_snap =
        build_filesystem_substitute_host_snapshot(FilesystemSubstituteHostSnapshotOverrides {
            host_environment_id: Some(77),
            environment_exists: Some(true),
            initialized_scope_count: Some(3),
        });
    let built_report =
        build_filesystem_port_contract_report(FilesystemPortContractReportOverrides {
            verified_case_count: Some(42),
            ..Default::default()
        });
    let deps = build_filesystem_port_contract_runner_deps(
        Arc::new(fac),
        FilesystemPortContractRunnerDepsOverrides,
    );
    let params =
        build_filesystem_port_contract_runner_params(FilesystemPortContractRunnerParamsOverrides {
            sample_case_count: Some(3),
            ..Default::default()
        });
    let payload =
        build_filesystem_port_contract_runner_payload(FilesystemPortContractRunnerPayloadOverrides);
    let report = poll_ready(runner_fn(&deps, params, payload)).expect("mock runner returns Ok");

    // Assert
    assert_eq!(
        ctor.initial_state,
        FilesystemSubstituteState::PreEffectIoUnavailable
    );
    assert_eq!(
        fac_ctor.integrity_key.form_descriptor(),
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
        }
    );
    assert_eq!(from_fac.initial_state, FilesystemSubstituteState::Healthy);
    assert_eq!(
        derive_params.declaration.holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(derive_payload, DeriveSameScopeHandlePayload);
    assert_eq!(
        transition_params.target_state,
        FilesystemSubstituteState::DeadlineElapsedBeforeEffect
    );
    assert_eq!(
        transition_payload,
        TransitionFilesystemSubstituteStatePayload
    );
    assert_eq!(
        transitioned.active_state,
        FilesystemSubstituteState::DeadlineElapsedBeforeEffect
    );
    assert_eq!(
        seed_anomaly_params.anomaly,
        FilesystemSubstituteEntryAnomaly::ForeignPrincipalOwned
    );
    assert_eq!(seed_anomaly_payload.target_path, target);
    assert_eq!(
        anomaly_seeded.anomaly,
        FilesystemSubstituteEntryAnomaly::ForeignPrincipalOwned
    );
    assert_eq!(clear_anomaly_params, ClearSubstituteEntryAnomalyParams);
    assert_eq!(clear_anomaly_payload.target_path, target);
    assert_eq!(anomaly_cleared.cleared_prior_anomaly, None);
    assert_eq!(
        inspect_snap_params,
        InspectFilesystemSubstituteSnapshotParams
    );
    assert_eq!(
        inspect_snap_payload,
        InspectFilesystemSubstituteSnapshotPayload
    );
    assert_eq!(snap.active_state, FilesystemSubstituteState::Healthy);
    assert_eq!(snap.committed_regular_file_count, 2);
    assert_eq!(
        seed_staging_params.artifact_role,
        StagingArtifactRole::ProvisionalBackup
    );
    assert_eq!(seed_staging_payload.optional_merkle_root, None);
    assert_eq!(staging_seeded.byte_length, 64);
    assert_eq!(
        inspect_staging_params.artifact_role,
        StagingArtifactRole::ProvisionalBackup
    );
    assert_eq!(
        inspect_staging_payload,
        InspectContractStagingArtifactPayload
    );
    assert_eq!(
        corrupt_params.corruption_kind,
        FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal
    );
    assert_eq!(corrupt_params.target_byte_length, 12);
    assert_eq!(corrupt_payload.target_path, target);
    assert_eq!(
        target_corrupted.corruption_kind,
        FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal
    );
    assert_eq!(prep_params.host_environment_id, 77);
    assert_eq!(prep_payload, PrepareFilesystemContractSubjectPayload);
    assert_eq!(
        prepared_subject.declaration.holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(inspect_host_params.host_environment_id, 77);
    assert_eq!(
        inspect_host_payload,
        InspectSubstituteHostEnvironmentPayload
    );
    assert!(host_snap.environment_exists);
    assert_eq!(host_snap.initialized_scope_count, 3);
    assert_eq!(built_report.verified_case_count, 42);
    assert_eq!(payload, FilesystemPortContractRunnerPayload);
    assert_eq!(
        sub.declaration().holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(
        report,
        FilesystemPortContractReport {
            member_identifier: FilesystemIdentifier::Os,
            verified_check_count: 10,
            verified_case_count: 3,
        }
    );
} // builders_and_function_mock_construct_valid_instances
