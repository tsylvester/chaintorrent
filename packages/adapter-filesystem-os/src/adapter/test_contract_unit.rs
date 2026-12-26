//! Unit tests for [`super::OsFilesystemContractSubjectFactory`] and [`super::OsFilesystemContractFixtureController`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use filesystem_port::declaration::{
    FilesystemHolderScope, FilesystemOperationKind, FilesystemPathFormKind,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
    StagingTempKeyParams,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port::{
    FilesystemEntryKind, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, FilesystemWriteContent, StagingArtifactRole,
};
use filesystem_port::port_substitute::{
    ContractStagingArtifactObservation, CorruptContractTargetParams, CorruptContractTargetPayload,
    FilesystemContractCorruptionKind, IFilesystemPortContractFixtureController,
    IFilesystemPortContractSubjectFactory, InspectContractStagingArtifactParams,
    InspectContractStagingArtifactPayload, PrepareFilesystemContractSubjectParams,
    PrepareFilesystemContractSubjectPayload, SeedContractStagingArtifactParams,
    SeedContractStagingArtifactPayload,
};

use crate::error::{
    OsFilesystemError, OsFilesystemErrorNewParams, OsFilesystemFailureDetail, OsFilesystemPhase,
    OsFilesystemTypedDisposition, OsIoFailureKind, OsPermissionViolationKind,
};

use super::telemetry_and_errors::package_stage_recovered_inputs;
use super::test::{
    ExpectedOsErrorParams, TempTestDir, assert_whole_os_pre_custody_error, make_adapter_in,
    make_named_path, make_stage_key, run_current_thread,
};
use super::{
    MAX_CONTRACT_FACTORY_BASE_ROOT_BYTES, OsFilesystemContractFixtureController,
    OsFilesystemContractFixtureControllerParams, OsFilesystemContractSubjectFactory,
    OsFilesystemContractSubjectFactoryParams,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CONTRACT-SUBJECT-FACTORY-TRY-NEW-AND-PREPARE
/// Contract: OsFilesystemContractSubjectFactory::try_new refuses invalid base paths without disk mutation and prepare_contract_subject constructs isolated per-(host_environment_id, holder_scope) subjects.
/// Arrange: invalid base paths (empty, >512 bytes, relative, traversal "..", control char) and a valid temporary base root directory.
/// Act: invoke try_new across invalid and valid paths, then invoke prepare_contract_subject for two holder scopes inside one host_environment_id.
/// Assert: every invalid path returns Err(OsFilesystemError) with ValueRefusal, valid try_new succeeds, and prepared subjects bind distinct confined holder scopes cleanly.
#[test]
fn contract_subject_factory_validates_base_root_and_prepares_subjects() {
    // Arrange
    let temp = TempTestDir::new("factory-unit");
    let invalid_paths = [
        PathBuf::new(),
        PathBuf::from("relative/path"),
        temp.path().join("..").join("escape"),
        PathBuf::from(format!(
            "{}/{}",
            temp.path().display(),
            "a".repeat(MAX_CONTRACT_FACTORY_BASE_ROOT_BYTES)
        )),
        PathBuf::from(format!("{}/bad\x01dir", temp.path().display())),
    ];
    let valid_base = temp.child("valid-base");
    let cfg_adapter = make_adapter_in(
        temp.child("decl-cfg"),
        FilesystemHolderScope::ConfigurationStore,
        4_096,
        5_000,
    );
    let cas_adapter = make_adapter_in(
        temp.child("decl-cas"),
        FilesystemHolderScope::PlaintextCasStore,
        4_096,
        5_000,
    );

    let expected_factory_errors = [
        OsFilesystemFailureDetail::IoOperation {
            phase: OsFilesystemPhase::PathResolution,
            io_kind: OsIoFailureKind::InvalidInput,
            optional_raw_os_error: None,
        },
        OsFilesystemFailureDetail::RootConfinementEscape {
            path_form_kind: FilesystemPathFormKind::RootDirectory,
            phase: OsFilesystemPhase::PathResolution,
        },
        OsFilesystemFailureDetail::RootConfinementEscape {
            path_form_kind: FilesystemPathFormKind::RootDirectory,
            phase: OsFilesystemPhase::PathResolution,
        },
        OsFilesystemFailureDetail::IoOperation {
            phase: OsFilesystemPhase::PathResolution,
            io_kind: OsIoFailureKind::InvalidInput,
            optional_raw_os_error: None,
        },
        OsFilesystemFailureDetail::IoOperation {
            phase: OsFilesystemPhase::PathResolution,
            io_kind: OsIoFailureKind::InvalidInput,
            optional_raw_os_error: None,
        },
    ]
    .into_iter()
    .map(|detail| {
        OsFilesystemError::new(OsFilesystemErrorNewParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            typed_disposition: OsFilesystemTypedDisposition::PreCustody {
                disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                optional_recovered_inputs: None,
            },
            detail,
        })
    })
    .collect::<Vec<_>>();

    // Act
    let mut invalid_errors = Vec::new();
    for p in invalid_paths {
        let err =
            OsFilesystemContractSubjectFactory::try_new(OsFilesystemContractSubjectFactoryParams {
                base_root_directory: p,
            })
            .expect_err("invalid base_root_directory must fail");
        invalid_errors.push(err);
    }
    let factory =
        OsFilesystemContractSubjectFactory::try_new(OsFilesystemContractSubjectFactoryParams {
            base_root_directory: valid_base,
        })
        .expect("valid factory base constructs");
    let (sub_a, sub_b) = run_current_thread(async {
        let a = factory
            .prepare_contract_subject(
                PrepareFilesystemContractSubjectParams {
                    declaration: cfg_adapter.declaration().clone(),
                    host_environment_id: 77,
                },
                PrepareFilesystemContractSubjectPayload,
            )
            .await
            .expect("cfg subject prepares");
        let b = factory
            .prepare_contract_subject(
                PrepareFilesystemContractSubjectParams {
                    declaration: cas_adapter.declaration().clone(),
                    host_environment_id: 77,
                },
                PrepareFilesystemContractSubjectPayload,
            )
            .await
            .expect("cas subject prepares");
        (a, b)
    });

    // Assert
    assert_eq!(invalid_errors, expected_factory_errors);
    assert_eq!(
        sub_a.declaration.holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(
        sub_b.declaration.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
} // contract_subject_factory_validates_base_root_and_prepares_subjects

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CONTRACT-FIXTURE-SEED-AND-INSPECT-STAGING, BRANCH-CONTRACT-FIXTURE-CORRUPT-TARGET-OR-PERMISSION
/// Contract: OsFilesystemContractFixtureController refuses disallowed staging permissions, MemoryOnly secrets (recovering SecretWrapper), cross-scope targets, absent targets, and directory truncation while cleanly seeding and inspecting staging artifacts.
/// Arrange: ConfigurationStore adapter and OsFilesystemContractFixtureController with a valid staging key, a MemoryOnly secret, a foreign-scope target, and an absent target.
/// Act: invoke seed_staging_artifact (invalid perm, MemoryOnly secret, valid .tmp), inspect_staging_artifact (before/after seed), and corrupt_target_or_permission (cross-scope, oversized length, absent target, directory truncation).
/// Assert: every invalid call returns ValueRefusal with expected OsFilesystemError detail and recovered SecretWrapper where applicable, and valid seed/inspect round-trips exact byte_length.
#[test]
fn contract_fixture_controller_refuses_invalid_inputs_and_seeds_staging() {
    // Arrange
    let temp = TempTestDir::new("fixture-unit");
    let adapter = make_adapter_in(
        temp.child("cfg"),
        FilesystemHolderScope::ConfigurationStore,
        4_096,
        5_000,
    );
    let ctrl = OsFilesystemContractFixtureController::from_adapter(
        OsFilesystemContractFixtureControllerParams {
            adapter: adapter.clone(),
        },
    );
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 60);
    let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
        idempotency_key: &key,
        fencing_token: FencingToken::initial(),
    })
    .expect("staging key valid");
    let mem_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 16,
        },
        secret_bytes: vec![0x6B_u8; 16],
    })
    .expect("memory-only secret valid");
    let foreign_target = make_named_path(FilesystemHolderScope::PlaintextCasStore, 16, "x.bin");
    let absent_target = make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "none.bin");
    let root_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: false,
        },
    })
    .expect("root target valid");

    // Act
    let (
        dir_perm_err,
        secret_err,
        before_obs,
        seeded,
        after_obs,
        scope_err,
        len_err,
        absent_err,
        dir_trunc_err,
    ) = run_current_thread(async {
        let e1 = ctrl
            .seed_staging_artifact(
                SeedContractStagingArtifactParams {
                    staging_key: staging_key.clone(),
                    artifact_role: StagingArtifactRole::StagingTemp,
                    applied_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
                },
                SeedContractStagingArtifactPayload {
                    content: FilesystemWriteContent::PublicOrAtRestCiphertext(vec![1, 2, 3]),
                    optional_merkle_root: None,
                },
            )
            .await
            .expect_err("directory permission on staging file must fail");
        let e2 = ctrl
            .seed_staging_artifact(
                SeedContractStagingArtifactParams {
                    staging_key: staging_key.clone(),
                    artifact_role: StagingArtifactRole::StagingTemp,
                    applied_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                },
                SeedContractStagingArtifactPayload {
                    content: FilesystemWriteContent::CustodyProtectedSecret(mem_secret.clone()),
                    optional_merkle_root: None,
                },
            )
            .await
            .expect_err("disallowed custody secret must fail");
        let obs0 = ctrl
            .inspect_staging_artifact(
                InspectContractStagingArtifactParams {
                    staging_key: staging_key.clone(),
                    artifact_role: StagingArtifactRole::StagingTemp,
                },
                InspectContractStagingArtifactPayload,
            )
            .await
            .expect("inspect before seed succeeds");
        let s = ctrl
            .seed_staging_artifact(
                SeedContractStagingArtifactParams {
                    staging_key: staging_key.clone(),
                    artifact_role: StagingArtifactRole::StagingTemp,
                    applied_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                },
                SeedContractStagingArtifactPayload {
                    content: FilesystemWriteContent::PublicOrAtRestCiphertext(vec![0xAB_u8; 17]),
                    optional_merkle_root: None,
                },
            )
            .await
            .expect("valid seed succeeds");
        let obs1 = ctrl
            .inspect_staging_artifact(
                InspectContractStagingArtifactParams {
                    staging_key: staging_key.clone(),
                    artifact_role: StagingArtifactRole::StagingTemp,
                },
                InspectContractStagingArtifactPayload,
            )
            .await
            .expect("inspect after seed succeeds");
        let e_scope = ctrl
            .corrupt_target_or_permission(
                CorruptContractTargetParams {
                    corruption_kind:
                        FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes,
                    target_byte_length: 4,
                },
                CorruptContractTargetPayload {
                    target_path: foreign_target,
                },
            )
            .await
            .expect_err("cross-scope corruption must fail");
        let e_len = ctrl
            .corrupt_target_or_permission(
                CorruptContractTargetParams {
                    corruption_kind:
                        FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes,
                    target_byte_length: MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1),
                },
                CorruptContractTargetPayload {
                    target_path: absent_target.clone(),
                },
            )
            .await
            .expect_err("oversized target_byte_length must fail");
        let e_absent = ctrl
            .corrupt_target_or_permission(
                CorruptContractTargetParams {
                    corruption_kind:
                        FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes,
                    target_byte_length: 4,
                },
                CorruptContractTargetPayload {
                    target_path: absent_target.clone(),
                },
            )
            .await
            .expect_err("absent target corruption must fail");
        let e_dir = ctrl
            .corrupt_target_or_permission(
                CorruptContractTargetParams {
                    corruption_kind:
                        FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes,
                    target_byte_length: 4,
                },
                CorruptContractTargetPayload {
                    target_path: root_target.clone(),
                },
            )
            .await
            .expect_err("directory truncation must fail");
        (e1, e2, obs0, s, obs1, e_scope, e_len, e_absent, e_dir)
    });

    // Assert
    assert_whole_os_pre_custody_error(
        &dir_perm_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::PermissionPosture {
                permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
                violation: OsPermissionViolationKind::OverPermissiveAccessMode,
            },
            optional_target_path: None,
            optional_idempotency_key: None,
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &secret_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::PermissionPosture {
                permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                violation: OsPermissionViolationKind::OverPermissiveAccessMode,
            },
            optional_target_path: None,
            optional_idempotency_key: None,
            optional_fencing_token: None,
            optional_recovered_inputs: package_stage_recovered_inputs(
                None,
                Some(mem_secret.clone()),
            ),
        },
    );
    let recovered = secret_err
        .into_recovered_inputs()
        .and_then(|r| r.into_parts().optional_custody_secret_payload);
    assert_eq!(recovered, Some(mem_secret));
    assert_eq!(before_obs, ContractStagingArtifactObservation::Absent);
    assert_eq!(seeded.byte_length, 17);
    assert_eq!(
        after_obs,
        ContractStagingArtifactObservation::Present { byte_length: 17 }
    );
    assert_whole_os_pre_custody_error(
        &scope_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::HolderScopeMismatch {
                adapter_scope: FilesystemHolderScope::ConfigurationStore,
                requested_scope: FilesystemHolderScope::PlaintextCasStore,
            },
            optional_target_path: None,
            optional_idempotency_key: None,
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &len_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1),
                max_io_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
            optional_target_path: Some(&absent_target),
            optional_idempotency_key: None,
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &absent_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::MissingTargetEntry {
                path_form_kind: FilesystemPathFormKind::NamedRelativeEntry,
            },
            optional_target_path: Some(&absent_target),
            optional_idempotency_key: None,
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &dir_trunc_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::UnexpectedEntryKind {
                expected_kind: FilesystemEntryKind::RegularFile,
                phase: OsFilesystemPhase::EntryRead,
            },
            optional_target_path: Some(&root_target),
            optional_idempotency_key: None,
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
} // contract_fixture_controller_refuses_invalid_inputs_and_seeds_staging
