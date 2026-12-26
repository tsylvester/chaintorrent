//! Reusable producer, consumer, deterministic local port-contract, and `#[ignore]` live port-contract tests for [`super`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
};
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemConsumerContractParams, FilesystemConsumerContractPayload,
    FilesystemMemberBinding, FilesystemProducerContractParams, FilesystemProducerContractPayload,
    run_filesystem_consumer_contract, run_filesystem_producer_contract,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemEffectDeclaration,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemOperationOutput,
    FilesystemPortCallParams, FilesystemPortCallPayload, FilesystemReadContent,
    FilesystemReadOutcome, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams, IFilesystemPort,
};
use filesystem_port::port_substitute::{
    FilesystemPortContractRunnerDeps, FilesystemPortContractRunnerParams,
    FilesystemPortContractRunnerPayload, run_filesystem_port_contract,
};

use crate::settings::{OsFilesystemSettingsOverrides, build_os_filesystem_settings};

use super::test::{
    TempTestDir, make_adapter_in, make_named_path, make_resumable_finality, make_stage_key,
    run_current_thread,
};
use super::{
    OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER, OsFilesystemAdapter,
    OsFilesystemAdapterConstructorParams, OsFilesystemContractSubjectFactory,
    OsFilesystemContractSubjectFactoryParams,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-ENSURE-SCOPED-DIRECTORY@v2, BRANCH-INVOKE-ATOMIC-WRITE-FRESH-STAGED-AND-RENAMED@v2, BRANCH-INVOKE-ATOMIC-WRITE-RESUME-BY-KEY-PROMOTE-OR-CONVERGE@v2, BRANCH-INVOKE-REMOVE-SCOPED-ENTRY@v2
/// Contract: OsFilesystemAdapter satisfies both run_filesystem_producer_contract and run_filesystem_consumer_contract over admitted ConfigurationStore stage plans.
/// Arrange: two isolated ConfigurationStore OsFilesystemAdapter instances admitting EnsureScopedDirectory, AtomicTempThenRenameWrite (CreateOrIdempotentMatch for producer Fresh+ResumeByKey and ProvisionalBackupSwap for consumer multi-length boundary probes), and RemoveScopedEntry stage plans.
/// Act: run run_filesystem_producer_contract and run_filesystem_consumer_contract on a current-thread Tokio runtime with sample_case_count == 2.
/// Assert: both contract runners resolve to Ok with positive verified case tallies across Fresh, ResumeByKey, unaccepted descriptor refusals, and boundary probes.
#[test]
fn os_adapter_satisfies_producer_and_consumer_contracts() {
    // Arrange
    let temp = TempTestDir::new("prod-cons-contract");
    let resumable = make_resumable_finality();
    let root_form = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        includes_same_volume_staging_dir: true,
    };
    let rel_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 1,
    };
    let staging_form = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let idempotent_write_form =
        AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
            payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
            optional_single_use_input: None,
            required_merkle_root_form: None,
            settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
            max_payload_bytes: 1_024,
        })
        .expect("idempotent write form valid");
    let provisional_write_form =
        AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
            payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
            optional_single_use_input: None,
            required_merkle_root_form: None,
            settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
            max_payload_bytes: 1_024,
        })
        .expect("provisional write form valid");
    let decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: FilesystemOperationKind::ALL.into_iter().collect(),
        admitted_path_forms: BTreeSet::from([root_form, rel_form, staging_form]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([
            idempotent_write_form,
            provisional_write_form,
        ]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([resumable]),
        max_supported_io_bytes: 2_048,
        max_supported_deadline_millis: 5_000,
    })
    .expect("contract declaration valid");
    let prod_adapter = OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
        settings: build_os_filesystem_settings(OsFilesystemSettingsOverrides {
            holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
            root_directory: Some(temp.child("prod")),
            call_deadline_millis: Some(5_000),
            max_io_bytes: Some(2_048),
        }),
        declaration: decl.clone(),
    })
    .expect("prod adapter valid");
    let cons_adapter = OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
        settings: build_os_filesystem_settings(OsFilesystemSettingsOverrides {
            holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
            root_directory: Some(temp.child("cons")),
            call_deadline_millis: Some(5_000),
            max_io_bytes: Some(2_048),
        }),
        declaration: decl,
    })
    .expect("cons adapter valid");
    let dir_plan = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        expected_input_forms: FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: root_form,
            principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
            atomic_write_form: None,
            single_use_input_form: None,
            merkle_root_form: None,
        })
        .expect("dir slots valid"),
        effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
        admits_crash_repetition: true,
        max_io_bytes: 0,
        call_deadline_millis: 3_000,
    })
    .expect("dir plan valid");
    let make_write_plan = |wf: AtomicWriteFormDescriptor| {
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: rel_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: Some(wf),
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("write slots valid"),
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 1_024,
            call_deadline_millis: 3_000,
        })
        .expect("write plan valid")
    };
    let prod_write_plan = make_write_plan(idempotent_write_form);
    let cons_write_plan = make_write_plan(provisional_write_form);
    let remove_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: staging_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("remove slots valid"),
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: 3_000,
        })
        .expect("remove plan valid");
    let prod_plans = vec![dir_plan, prod_write_plan, remove_plan];
    let cons_plans = vec![dir_plan, cons_write_plan, remove_plan];

    // Act
    let (prod_summary, cons_summary) = run_current_thread(async {
        let prod_deps = CallFilesystemDeps {
            members: BTreeMap::from([(
                OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER,
                FilesystemMemberBinding {
                    declaration: prod_adapter.declaration(),
                    port: &prod_adapter,
                },
            )]),
        };
        let p = run_filesystem_producer_contract(
            &prod_deps,
            FilesystemProducerContractParams {
                identifier: OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER,
                sample_case_count: 2,
                deterministic_seed: [0x11_u8; 32],
            },
            FilesystemProducerContractPayload {
                admitted_stage_plans: prod_plans,
            },
        )
        .await
        .expect("producer contract must pass");

        let cons_deps = CallFilesystemDeps {
            members: BTreeMap::from([(
                OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER,
                FilesystemMemberBinding {
                    declaration: cons_adapter.declaration(),
                    port: &cons_adapter,
                },
            )]),
        };
        let c = run_filesystem_consumer_contract(
            &cons_deps,
            FilesystemConsumerContractParams {
                identifier: OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER,
                sample_case_count: 2,
                deterministic_seed: [0x22_u8; 32],
            },
            FilesystemConsumerContractPayload {
                admitted_stage_plans: cons_plans,
            },
        )
        .await
        .expect("consumer contract must pass");
        (p, c)
    });

    // Assert
    assert!(prod_summary.verified_fresh_cases >= 6);
    assert!(prod_summary.verified_resume_cases >= 6);
    assert!(cons_summary.verified_accepted_cases >= 12);
    assert!(cons_summary.verified_unaccepted_descriptor_refusals > 0);
    assert!(cons_summary.verified_boundary_cases > 0);
} // os_adapter_satisfies_producer_and_consumer_contracts

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CONTRACT-SUBJECT-FACTORY-TRY-NEW-AND-PREPARE, BRANCH-CONTRACT-FIXTURE-SEED-AND-INSPECT-STAGING, BRANCH-CONTRACT-FIXTURE-CORRUPT-TARGET-OR-PERMISSION
/// Contract: OsFilesystemContractSubjectFactory passes all ten FilesystemPortContractCheck checks in run_filesystem_port_contract locally over real OS directories.
/// Arrange: OsFilesystemContractSubjectFactory rooted in a temporary test directory with sample_case_count == 2.
/// Act: invoke run_filesystem_port_contract on a current-thread Tokio runtime.
/// Assert: resolves to Ok(FilesystemPortContractReport) with member_identifier == Os, verified_check_count == 10, and verified_case_count > 10.
#[test]
fn os_adapter_passes_full_ten_check_port_contract() {
    // Arrange
    let temp = TempTestDir::new("port-contract-local");
    let factory =
        OsFilesystemContractSubjectFactory::try_new(OsFilesystemContractSubjectFactoryParams {
            base_root_directory: temp.child("contract-root"),
        })
        .expect("factory constructs");
    let deps = FilesystemPortContractRunnerDeps {
        subject_factory: Arc::new(factory),
    };
    let params = FilesystemPortContractRunnerParams {
        identifier: FilesystemIdentifier::Os,
        sample_case_count: 2,
        deterministic_seed: [0x55_u8; 32],
        initial_unix_millis: 1_700_000_000_000,
    };

    // Act
    let report = run_current_thread(run_filesystem_port_contract(
        &deps,
        params,
        FilesystemPortContractRunnerPayload,
    ))
    .expect("all ten port-contract checks must pass on OsFilesystemAdapter");

    // Assert
    assert_eq!(report.member_identifier, FilesystemIdentifier::Os);
    assert_eq!(report.verified_check_count, 10);
    assert!(report.verified_case_count > 10);
} // os_adapter_passes_full_ten_check_port_contract

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CONTRACT-SUBJECT-FACTORY-TRY-NEW-AND-PREPARE, BRANCH-INVOKE-ATOMIC-WRITE-FRESH-STAGED-AND-RENAMED@v2, BRANCH-INVOKE-READ-COMMITTED-ENTRY-REGULAR-FILE-AND-INTEGRITY@v2
/// Contract: out-of-band live port-contract run passes full-sample execution and verifies committed files survive fresh adapter construction after simulated process restart.
/// Arrange: OsFilesystemContractSubjectFactory rooted in a temporary directory with sample_case_count == 4 and a persisted file verified across two distinct OsFilesystemAdapter handles.
/// Act: run run_filesystem_port_contract, write a file through one OsFilesystemAdapter, drop it, construct a fresh OsFilesystemAdapter over the same root, and read the file back.
/// Assert: port contract passes all 10 checks and the fresh post-restart adapter verifies KMAC256 integrity and returns identical bytes.
#[test]
#[ignore = "out-of-band live port-contract verification with higher sample count and restart survival"]
fn os_adapter_live_port_contract_and_post_restart_survival() {
    // Arrange
    let temp = TempTestDir::new("port-contract-live");
    let factory =
        OsFilesystemContractSubjectFactory::try_new(OsFilesystemContractSubjectFactoryParams {
            base_root_directory: temp.child("live-root"),
        })
        .expect("factory constructs");
    let deps = FilesystemPortContractRunnerDeps {
        subject_factory: Arc::new(factory),
    };
    let params = FilesystemPortContractRunnerParams {
        identifier: FilesystemIdentifier::Os,
        sample_case_count: 4,
        deterministic_seed: [0x99_u8; 32],
        initial_unix_millis: 1_700_000_100_000,
    };
    let restart_root = temp.child("restart-scope");
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 16,
    };
    let wf = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 4_096,
    })
    .expect("wf valid");
    let write_plan = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        expected_input_forms: FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: path_form,
            principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
            atomic_write_form: Some(wf),
            single_use_input_form: None,
            merkle_root_form: None,
        })
        .expect("slots valid"),
        effect_declaration: FilesystemEffectDeclaration::Irreversible(make_resumable_finality()),
        admits_crash_repetition: true,
        max_io_bytes: 4_096,
        call_deadline_millis: 5_000,
    })
    .expect("write plan valid");
    let read_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("read slots valid"),
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 4_096,
            call_deadline_millis: 5_000,
        })
        .expect("read plan valid");
    let target = make_named_path(
        FilesystemHolderScope::ConfigurationStore,
        16,
        "durable/survives.toml",
    );

    // Act
    let (report, post_restart) = run_current_thread(async {
        let rep = run_filesystem_port_contract(&deps, params, FilesystemPortContractRunnerPayload)
            .await
            .expect("live port contract passes");
        {
            let first = make_adapter_in(
                restart_root.clone(),
                FilesystemHolderScope::ConfigurationStore,
                4_096,
                5_000,
            );
            first
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: write_plan,
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 90),
                        optional_fencing_token: Some(FencingToken::initial()),
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::AtomicWrite,
                                target_path: target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: Some(
                                    FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                                        write_form: wf,
                                        content: FilesystemWriteContent::PublicOrAtRestCiphertext(
                                            b"survives-process-restart".to_vec(),
                                        ),
                                    })
                                    .expect("wp valid"),
                                ),
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("fresh valid"),
                        ),
                    },
                )
                .await
                .expect("write before restart succeeds");
        }
        let fresh_handle = make_adapter_in(
            restart_root,
            FilesystemHolderScope::ConfigurationStore,
            4_096,
            5_000,
        );
        let read_out = fresh_handle
            .invoke(
                FilesystemPortCallParams {
                    plan_params: read_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 91),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy:
                                    FilesystemMissingEntryPolicy::RefuseWhenMissing,
                                optional_expected_secret_form: None,
                            },
                            target_path: target,
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("fresh valid"),
                    ),
                },
            )
            .await
            .expect("read after restart succeeds");
        (rep, read_out)
    });

    // Assert
    assert_eq!(report.verified_check_count, 10);
    assert!(matches!(
        post_restart.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(e))
            if e.content() == &FilesystemReadContent::PublicOrAtRestCiphertext(b"survives-process-restart".to_vec())
    ));
} // os_adapter_live_port_contract_and_post_restart_survival
