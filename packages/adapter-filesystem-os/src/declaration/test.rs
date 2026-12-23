//! Unit tests proving `PlaintextCasStore`, `CiphertextStore`, and `ConfigurationStore` declaration branches plus shared test helpers for [`super`].

use std::collections::BTreeSet;
use std::path::PathBuf;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_DECLARED_ATOMIC_WRITE_FORMS,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use crate::settings::{OsFilesystemSettingsOverrides, build_os_filesystem_settings};

use super::declare_os_filesystem;
use super::interface::{
    OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT, OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH,
    OS_FILESYSTEM_MEMBER_IDENTIFIER,
};
use super::mock::{
    DeclareOsFilesystemDepsOverrides, DeclareOsFilesystemParamsOverrides,
    DeclareOsFilesystemPayloadOverrides, build_declare_os_filesystem_deps,
    build_declare_os_filesystem_params, build_declare_os_filesystem_payload,
};

pub(super) fn expected_base_path_forms(
    holder_scope: FilesystemHolderScope,
) -> BTreeSet<FilesystemPathFormDescriptor> {
    let mut forms = BTreeSet::from([
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir: false,
        },
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir: true,
        },
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope,
            max_relative_depth: OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH,
        },
    ]);
    for exec_scope in ExecutionIdempotencyScopeKind::ALL {
        forms.insert(FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope,
            scope_kind: exec_scope.into_scope_kind(),
        });
    }
    forms
}

pub(super) fn expected_identity_partitioned_path_forms(
    holder_scope: FilesystemHolderScope,
) -> BTreeSet<FilesystemPathFormDescriptor> {
    let mut forms = expected_base_path_forms(holder_scope);
    for principal_form in PrincipalIdFormDescriptor::ALL {
        for optional_deployment_form in [None, Some(DeploymentIdFormDescriptor::CanonicalBytes64)] {
            forms.insert(FilesystemPathFormDescriptor::IdentityPartitioned {
                holder_scope,
                principal_form,
                optional_deployment_form,
                max_relative_depth: OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH,
            });
        }
    }
    forms
}

pub(super) fn expected_strict_permissions() -> BTreeSet<PrincipalPermissionFormDescriptor> {
    BTreeSet::from([
        PrincipalPermissionFormDescriptor::DirectoryExclusive,
        PrincipalPermissionFormDescriptor::FileReadWrite,
        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
    ])
}

pub(super) fn expected_public_multi_use_writes(
    holder_scope: FilesystemHolderScope,
    permissions: &[PrincipalPermissionFormDescriptor],
    required_merkle_root_form: Option<MerkleRootForm>,
    max_payload_bytes: u64,
) -> BTreeSet<AtomicWriteFormDescriptor> {
    let mut forms = BTreeSet::new();
    for &target_permission in permissions {
        for replacement_policy in AtomicTargetReplacementPolicy::ALL {
            let descriptor = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                holder_scope,
                target_permission,
                replacement_policy,
                payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
                optional_single_use_input: None,
                required_merkle_root_form,
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                max_payload_bytes,
            });
            assert!(
                descriptor.is_ok(),
                "expected valid public multi-use write form"
            );
            if let Ok(valid) = descriptor {
                forms.insert(valid);
            }
        }
    }
    forms
}

pub(super) fn expected_finality_declarations() -> BTreeSet<FilesystemFinalityDeclaration> {
    let wiring_result = CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
        finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
        finalizer_action: CompensableActionKind::RetireProvisionalBackup,
        compensation_scope: IdempotencyScopeKind::SagaCompensation,
        compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
    });
    assert!(wiring_result.is_ok(), "expected valid compensable wiring");
    let mut declarations = BTreeSet::new();
    if let Ok(wiring) = wiring_result {
        for crash_repetition_policy in FilesystemCrashRepetitionPolicy::ALL {
            for refusal_can_follow_effect in [false, true] {
                let comp =
                    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
                        finality_mode: FilesystemFinalityMode::Compensable,
                        compensable_wiring: Some(wiring),
                        crash_repetition_policy,
                        outcome_record_version: SettlementOutcomeRecordVersion::V1,
                        can_refuse_after_admission: true,
                        refusal_can_follow_effect,
                    });
                assert!(comp.is_ok(), "expected valid compensable finality");
                if let Ok(valid) = comp {
                    declarations.insert(valid);
                }
            }
            let resumable =
                FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
                    finality_mode: FilesystemFinalityMode::Resumable,
                    compensable_wiring: None,
                    crash_repetition_policy,
                    outcome_record_version: SettlementOutcomeRecordVersion::V1,
                    can_refuse_after_admission: true,
                    refusal_can_follow_effect: false,
                });
            assert!(resumable.is_ok(), "expected valid resumable finality");
            if let Ok(valid) = resumable {
                declarations.insert(valid);
            }
        }
    }
    declarations
}

#[cfg(windows)]
fn alternate_host_root_directory() -> PathBuf {
    PathBuf::from(r"D:\alternate-chaintorrent-root\store-b")
}

#[cfg(not(windows))]
fn alternate_host_root_directory() -> PathBuf {
    PathBuf::from("/srv/alternate-chaintorrent-root/store-b")
}

/// Covers: SI-05, PR-04, BRANCH-DECLARE-PLAINTEXT-CAS-SCOPE
/// Contract: declare_os_filesystem for PlaintextCasStore admits all 6 operations, 8 path forms including TwoPrefixLevels CtMerkle512_4kV1, 3 strict owner-only permissions, 16 Merkle-verified public write forms, 0 single-use forms, 6 finality declarations, and isolates OS root paths.
/// Arrange: PlaintextCasStore settings at (min_io, min_deadline), (max_io, max_deadline), and an alternate OS root directory.
/// Act: invoke declare_os_filesystem for each settings fixture.
/// Assert: returns Ok with identifier Os, inner-selection count 0, holder_scope PlaintextCasStore, ceilings matching settings, all 6 operations, exact 8 path forms (SagaRun absent), 3 strict permissions, exact 16 write forms, empty single-use forms, 6 finality declarations, and identical declarations across alternate root_directory.
#[test]
fn declare_plaintext_cas_scope_admits_two_level_ct_merkle_and_sixteen_writes() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let cases = [
        (
            MIN_ATOMIC_WRITE_MAX_BYTES,
            MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            None,
        ),
        (
            MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            None,
        ),
        (
            MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            Some(alternate_host_root_directory()),
        ),
    ];
    let expected_ops = BTreeSet::from(FilesystemOperationKind::ALL);
    let mut expected_paths = expected_base_path_forms(FilesystemHolderScope::PlaintextCasStore);
    expected_paths.insert(FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    });
    let expected_perms = expected_strict_permissions();
    let expected_finalities = expected_finality_declarations();
    let mut max_ceiling_declarations = Vec::new();

    for (max_io_bytes, call_deadline_millis, root_directory) in cases {
        let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
            holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
            root_directory,
            call_deadline_millis: Some(call_deadline_millis),
            max_io_bytes: Some(max_io_bytes),
        });
        let mut expected_writes = BTreeSet::new();
        for root_form in [
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ] {
            expected_writes.extend(expected_public_multi_use_writes(
                FilesystemHolderScope::PlaintextCasStore,
                &[
                    PrincipalPermissionFormDescriptor::FileReadWrite,
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ],
                Some(root_form),
                max_io_bytes,
            ));
        }

        // Act
        let result = declare_os_filesystem(
            &deps,
            params,
            build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
                settings: Some(settings),
            }),
        );

        // Assert
        assert!(result.is_ok(), "PlaintextCasStore declaration must succeed");
        if let Ok(declaration) = result {
            assert_eq!(declaration.identifier(), OS_FILESYSTEM_MEMBER_IDENTIFIER);
            assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
            assert_eq!(OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT, 0);
            assert_eq!(
                declaration.holder_scope(),
                FilesystemHolderScope::PlaintextCasStore
            );
            assert_eq!(declaration.max_supported_io_bytes(), max_io_bytes);
            assert_eq!(
                declaration.max_supported_deadline_millis(),
                call_deadline_millis
            );
            assert_eq!(declaration.admitted_operations(), &expected_ops);
            assert_eq!(declaration.admitted_path_forms().len(), 8);
            assert_eq!(declaration.admitted_path_forms(), &expected_paths);
            assert!(!declaration.admitted_path_forms().contains(
                &FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                    holder_scope: FilesystemHolderScope::PlaintextCasStore,
                    scope_kind: IdempotencyScopeKind::SagaRun,
                }
            ));
            assert_eq!(declaration.admitted_permission_forms(), &expected_perms);
            assert_eq!(declaration.admitted_atomic_write_forms().len(), 16);
            assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
            assert!(declaration.admitted_single_use_forms().is_empty());
            assert_eq!(declaration.admitted_finality_declarations().len(), 6);
            assert_eq!(
                declaration.admitted_finality_declarations(),
                &expected_finalities
            );
            if max_io_bytes == MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
                max_ceiling_declarations.push(declaration);
            }
        }
    }
    assert_eq!(max_ceiling_declarations.len(), 2);
    assert_eq!(max_ceiling_declarations[0], max_ceiling_declarations[1]);
} // declare_plaintext_cas_scope_admits_two_level_ct_merkle_and_sixteen_writes

/// Covers: SI-05, PR-04, BRANCH-DECLARE-CIPHERTEXT-STORE-SCOPE
/// Contract: declare_os_filesystem for CiphertextStore admits 11 path forms (7 base + 4 SinglePrefixTier across Ciphertext/Sidecar x CtMerkle512_4kV1/Blake3Bao1k), 3 strict permissions, all 32 Merkle-verified public write forms, 0 single-use forms, and 6 finality declarations.
/// Arrange: CiphertextStore settings with max_io_bytes 4_194_304 and call_deadline_millis 45_000.
/// Act: invoke declare_os_filesystem.
/// Assert: returns Ok with identifier Os, holder_scope CiphertextStore, ceilings matching settings, all 6 operations, exact 11 path forms, 3 strict permissions, 32 atomic-write forms (matching MAX_DECLARED_ATOMIC_WRITE_FORMS), 0 single-use forms, and 6 finality declarations.
#[test]
fn declare_ciphertext_store_scope_admits_four_single_tier_paths_and_thirty_two_writes() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let max_io_bytes = 4_194_304_u64;
    let call_deadline_millis = 45_000_u64;
    let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::CiphertextStore),
        root_directory: None,
        call_deadline_millis: Some(call_deadline_millis),
        max_io_bytes: Some(max_io_bytes),
    });
    let mut expected_paths = expected_base_path_forms(FilesystemHolderScope::CiphertextStore);
    for object_role in [MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar] {
        for commitment_scheme in CommitmentSchemeId::ALL {
            expected_paths.insert(FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::CiphertextStore,
                object_role,
                commitment_scheme,
                sharding_layout: ContentShardingLayout::SinglePrefixTier,
            });
        }
    }
    let mut expected_writes = BTreeSet::new();
    for scheme_id in CommitmentSchemeId::ALL {
        for codec_kind in MerkleCodecKind::ALL {
            for root_form in [
                MerkleRootForm::Ciphertext {
                    scheme_id,
                    codec_kind,
                },
                MerkleRootForm::Sidecar {
                    scheme_id,
                    codec_kind,
                },
            ] {
                expected_writes.extend(expected_public_multi_use_writes(
                    FilesystemHolderScope::CiphertextStore,
                    &[
                        PrincipalPermissionFormDescriptor::FileReadWrite,
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ],
                    Some(root_form),
                    max_io_bytes,
                ));
            }
        }
    }

    // Act
    let result = declare_os_filesystem(
        &deps,
        params,
        build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
            settings: Some(settings),
        }),
    );

    // Assert
    assert!(result.is_ok(), "CiphertextStore declaration must succeed");
    if let Ok(declaration) = result {
        assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
        assert_eq!(
            declaration.holder_scope(),
            FilesystemHolderScope::CiphertextStore
        );
        assert_eq!(declaration.max_supported_io_bytes(), max_io_bytes);
        assert_eq!(
            declaration.max_supported_deadline_millis(),
            call_deadline_millis
        );
        assert_eq!(
            declaration.admitted_operations(),
            &BTreeSet::from(FilesystemOperationKind::ALL)
        );
        assert_eq!(declaration.admitted_path_forms().len(), 11);
        assert_eq!(declaration.admitted_path_forms(), &expected_paths);
        assert_eq!(
            declaration.admitted_permission_forms(),
            &expected_strict_permissions()
        );
        assert_eq!(
            declaration.admitted_atomic_write_forms().len(),
            MAX_DECLARED_ATOMIC_WRITE_FORMS
        );
        assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
        assert!(declaration.admitted_single_use_forms().is_empty());
        assert_eq!(
            declaration.admitted_finality_declarations(),
            &expected_finality_declarations()
        );
    }
} // declare_ciphertext_store_scope_admits_four_single_tier_paths_and_thirty_two_writes

/// Covers: SI-05, PR-04, BRANCH-DECLARE-CONFIGURATION-STORE-SCOPE
/// Contract: declare_os_filesystem for ConfigurationStore admits 11 path forms (7 base + 4 IdentityPartitioned), 3 strict permissions, 4 non-Merkle public write forms, 0 single-use forms, and 6 finality declarations.
/// Arrange: ConfigurationStore settings with max_io_bytes 65_536 and call_deadline_millis 10_000.
/// Act: invoke declare_os_filesystem.
/// Assert: returns Ok with identifier Os, holder_scope ConfigurationStore, ceilings matching settings, exact 11 path forms, 3 strict permissions, 4 public multi-use writes, empty single-use forms, and 6 finality declarations.
#[test]
fn declare_configuration_store_scope_admits_identity_partitions_and_four_public_writes() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let max_io_bytes = 65_536_u64;
    let call_deadline_millis = 10_000_u64;
    let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        root_directory: None,
        call_deadline_millis: Some(call_deadline_millis),
        max_io_bytes: Some(max_io_bytes),
    });
    let expected_paths =
        expected_identity_partitioned_path_forms(FilesystemHolderScope::ConfigurationStore);
    let expected_writes = expected_public_multi_use_writes(
        FilesystemHolderScope::ConfigurationStore,
        &[
            PrincipalPermissionFormDescriptor::FileReadWrite,
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        ],
        None,
        max_io_bytes,
    );

    // Act
    let result = declare_os_filesystem(
        &deps,
        params,
        build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
            settings: Some(settings),
        }),
    );

    // Assert
    assert!(
        result.is_ok(),
        "ConfigurationStore declaration must succeed"
    );
    if let Ok(declaration) = result {
        assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
        assert_eq!(
            declaration.holder_scope(),
            FilesystemHolderScope::ConfigurationStore
        );
        assert_eq!(declaration.max_supported_io_bytes(), max_io_bytes);
        assert_eq!(
            declaration.max_supported_deadline_millis(),
            call_deadline_millis
        );
        assert_eq!(declaration.admitted_path_forms().len(), 11);
        assert_eq!(declaration.admitted_path_forms(), &expected_paths);
        assert_eq!(
            declaration.admitted_permission_forms(),
            &expected_strict_permissions()
        );
        assert_eq!(declaration.admitted_atomic_write_forms().len(), 4);
        assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
        assert!(declaration.admitted_single_use_forms().is_empty());
        assert_eq!(
            declaration.admitted_finality_declarations(),
            &expected_finality_declarations()
        );
    }
} // declare_configuration_store_scope_admits_identity_partitions_and_four_public_writes
