//! Unit tests covering `Fresh` `AtomicTempThenRenameWrite` (staged-and-renamed, idempotent match, conflict) and `ReadCommittedEntry` regular-file integrity & custody-secret reads for [`super`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemPathFormKind, FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port::{
    FilesystemAtomicWriteSettlement, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemPortCallParams, FilesystemPortCallPayload,
    FilesystemReadContent, FilesystemReadOutcome, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams, IFilesystemPort, ProvisionalBackupOutcome,
};
use filesystem_port::port_substitute::{
    CorruptContractTargetParams, CorruptContractTargetPayload, FilesystemContractCorruptionKind,
    IFilesystemPortContractFixtureController,
};

use crate::error::OsFilesystemFailureDetail;

use super::test::{
    ExpectedOsErrorParams, TempTestDir, assert_whole_os_pre_custody_error, make_adapter_in,
    make_named_path, make_resumable_finality, make_stage_key, run_current_thread,
};
use super::{OsFilesystemContractFixtureController, OsFilesystemContractFixtureControllerParams};

fn make_read_plan(
    path_form: FilesystemPathFormDescriptor,
    perm: PrincipalPermissionFormDescriptor,
    max_io_bytes: u64,
) -> FilesystemStagePlanParams {
    FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: path_form.holder_scope(),
        operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        expected_input_forms: FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: path_form,
            principal_permission_form: perm,
            atomic_write_form: None,
            single_use_input_form: None,
            merkle_root_form: None,
        })
        .expect("read slots valid"),
        effect_declaration: FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        },
        admits_crash_repetition: false,
        max_io_bytes,
        call_deadline_millis: 3_000,
    })
    .expect("read plan valid")
}

fn make_resumable_write_plan(
    holder_scope: FilesystemHolderScope,
    path_form: FilesystemPathFormDescriptor,
    write_form: AtomicWriteFormDescriptor,
) -> FilesystemStagePlanParams {
    FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope,
        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        expected_input_forms: FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: path_form,
            principal_permission_form: write_form.target_permission(),
            atomic_write_form: Some(write_form),
            single_use_input_form: write_form.optional_single_use_input(),
            merkle_root_form: write_form.required_merkle_root_form(),
        })
        .expect("write slots valid"),
        effect_declaration: FilesystemEffectDeclaration::Irreversible(make_resumable_finality()),
        admits_crash_repetition: true,
        max_io_bytes: write_form.max_payload_bytes(),
        call_deadline_millis: 3_000,
    })
    .expect("write plan valid")
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-ATOMIC-WRITE-FRESH-STAGED-AND-RENAMED@v2, BRANCH-INVOKE-ATOMIC-WRITE-FRESH-CONFLICT-OR-IDEMPOTENT-MATCH@v2, BRANCH-INVOKE-READ-COMMITTED-ENTRY-REGULAR-FILE-AND-INTEGRITY@v2
/// Contract: Fresh AtomicTempThenRenameWrite stages, syncs, and renames atomically, converges idempotently on identical CreateOrIdempotentMatch payloads, refuses divergent overwrites, and ReadCommittedEntry enforces max_io_bytes, KMAC256 integrity, and CustodyProtectedSecret isolation.
/// Arrange: CustodyKeyringStore OsFilesystemAdapter with a 32-byte WrappingKey secret file and a ConfigurationStore OsFilesystemAdapter with a public file.
/// Act: commit both files, replay identical write, attempt divergent overwrite, read secret with matching and mismatched SecretFormDescriptor, read public file under tight max_io_bytes, and corrupt bytes then re-read.
/// Assert: initial write yields StagedAndRenamed, identical replay yields IdempotentExistingTargetMatched, divergent overwrite yields IdempotentTargetContentMismatch, matching secret read returns intact SecretWrapper, mismatched secret read fails with ValueRefusal, tight max_io_bytes returns ReadEntryExceedsMaxIo, and corrupted read fails with IdempotentTargetContentMismatch.
#[test]
fn atomic_write_fresh_idempotent_conflict_and_regular_file_integrity_reads() {
    // Arrange
    let temp = TempTestDir::new("write-read-integrity");
    let cfg_adapter = make_adapter_in(
        temp.child("cfg"),
        FilesystemHolderScope::ConfigurationStore,
        4_096,
        5_000,
    );
    let cfg_ctrl = OsFilesystemContractFixtureController::from_adapter(
        OsFilesystemContractFixtureControllerParams {
            adapter: cfg_adapter.clone(),
        },
    );
    let cfg_path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 16,
    };
    let cfg_wf = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 4_096,
    })
    .expect("cfg write form valid");
    let cfg_wplan = make_resumable_write_plan(
        FilesystemHolderScope::ConfigurationStore,
        cfg_path_form,
        cfg_wf,
    );
    let cfg_target = make_named_path(
        FilesystemHolderScope::ConfigurationStore,
        16,
        "docs/config.toml",
    );

    let custody_adapter = make_adapter_in(
        temp.child("custody"),
        FilesystemHolderScope::CustodyKeyringStore,
        4_096,
        5_000,
    );
    let sec_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let wrong_sec_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };
    let sec_path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        max_relative_depth: 16,
    };
    let sec_wf = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::CustodyProtectedSecret {
            secret_form: sec_form,
        },
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::EncryptedMultiUse,
        max_payload_bytes: 4_096,
    })
    .expect("sec write form valid");
    let sec_wplan = make_resumable_write_plan(
        FilesystemHolderScope::CustodyKeyringStore,
        sec_path_form,
        sec_wf,
    );
    let sec_target = make_named_path(
        FilesystemHolderScope::CustodyKeyringStore,
        16,
        "keys/wrap.bin",
    );
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: sec_form,
        secret_bytes: vec![0x5A_u8; 32],
    })
    .expect("secret valid");

    // Act
    let (w1, w2, conflict_err, too_big_err, corrupt_err, sec_read_ok, sec_wrong_err) =
        run_current_thread(async {
            let make_cfg_w = |bytes: &[u8], tag: u8| FilesystemPortCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, tag),
                optional_fencing_token: Some(FencingToken::initial()),
                optional_input_fingerprint: None,
                envelope: FilesystemInvocationEnvelope::Fresh(
                    FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                        directive: FilesystemFreshOperationDirective::AtomicWrite,
                        target_path: cfg_target.clone(),
                        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                        optional_write_payload: Some(
                            FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                                write_form: cfg_wf,
                                content: FilesystemWriteContent::PublicOrAtRestCiphertext(
                                    bytes.to_vec(),
                                ),
                            })
                            .expect("wp valid"),
                        ),
                        optional_single_use_token: None,
                        optional_merkle_root: None,
                    })
                    .expect("fresh valid"),
                ),
            };
            let o1 = cfg_adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: cfg_wplan,
                    },
                    make_cfg_w(b"hello-world-payload", 10),
                )
                .await
                .expect("first write succeeds");
            let o2 = cfg_adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: cfg_wplan,
                    },
                    make_cfg_w(b"hello-world-payload", 11),
                )
                .await
                .expect("idempotent replay succeeds");
            let c_err = cfg_adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: cfg_wplan,
                    },
                    make_cfg_w(b"divergent-payload!!", 12),
                )
                .await
                .expect_err("divergent overwrite must fail");
            let big_err = cfg_adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: make_read_plan(
                            cfg_path_form,
                            PrincipalPermissionFormDescriptor::FileReadWrite,
                            4,
                        ),
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 13),
                        optional_fencing_token: None,
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::ReadEntry {
                                    missing_entry_policy:
                                        FilesystemMissingEntryPolicy::RefuseWhenMissing,
                                    optional_expected_secret_form: None,
                                },
                                target_path: cfg_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("fresh valid"),
                        ),
                    },
                )
                .await
                .expect_err("read over max_io_bytes must fail");

            cfg_ctrl
                .corrupt_target_or_permission(
                    CorruptContractTargetParams {
                        corruption_kind:
                            FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes,
                        target_byte_length: 5,
                    },
                    CorruptContractTargetPayload {
                        target_path: cfg_target.clone(),
                    },
                )
                .await
                .expect("corruption succeeds");
            let corr_err = cfg_adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: make_read_plan(
                            cfg_path_form,
                            PrincipalPermissionFormDescriptor::FileReadWrite,
                            1_024,
                        ),
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 14),
                        optional_fencing_token: None,
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::ReadEntry {
                                    missing_entry_policy:
                                        FilesystemMissingEntryPolicy::RefuseWhenMissing,
                                    optional_expected_secret_form: None,
                                },
                                target_path: cfg_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("fresh valid"),
                        ),
                    },
                )
                .await
                .expect_err("corrupted read must fail");

            custody_adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: sec_wplan,
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 15),
                        optional_fencing_token: Some(FencingToken::initial()),
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::AtomicWrite,
                                target_path: sec_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: Some(
                                    FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                                        write_form: sec_wf,
                                        content: FilesystemWriteContent::CustodyProtectedSecret(
                                            secret.clone(),
                                        ),
                                    })
                                    .expect("sec wp valid"),
                                ),
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("sec fresh valid"),
                        ),
                    },
                )
                .await
                .expect("secret write succeeds");
            let s_ok = custody_adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: make_read_plan(
                            sec_path_form,
                            PrincipalPermissionFormDescriptor::FileReadWrite,
                            1_024,
                        ),
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 16),
                        optional_fencing_token: None,
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::ReadEntry {
                                    missing_entry_policy:
                                        FilesystemMissingEntryPolicy::RefuseWhenMissing,
                                    optional_expected_secret_form: Some(sec_form),
                                },
                                target_path: sec_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("fresh valid"),
                        ),
                    },
                )
                .await
                .expect("matching secret read succeeds");
            let s_wrong = custody_adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: make_read_plan(
                            sec_path_form,
                            PrincipalPermissionFormDescriptor::FileReadWrite,
                            1_024,
                        ),
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 17),
                        optional_fencing_token: None,
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::ReadEntry {
                                    missing_entry_policy:
                                        FilesystemMissingEntryPolicy::RefuseWhenMissing,
                                    optional_expected_secret_form: Some(wrong_sec_form),
                                },
                                target_path: sec_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("fresh valid"),
                        ),
                    },
                )
                .await
                .expect_err("wrong secret form read must fail");
            (o1, o2, c_err, big_err, corr_err, s_ok, s_wrong)
        });

    // Assert
    assert!(matches!(
        w1.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(o)
            if o.settlement_kind() == FilesystemAtomicWriteSettlement::StagedAndRenamed
                && o.provisional_backup_state() == ProvisionalBackupOutcome::NotApplicable
    ));
    assert!(matches!(
        w2.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(o)
            if o.settlement_kind() == FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched
    ));
    assert_whole_os_pre_custody_error(
        &conflict_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::IdempotentTargetContentMismatch {
                path_form_kind: FilesystemPathFormKind::NamedRelativeEntry,
            },
            optional_target_path: Some(&cfg_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                12,
            )),
            optional_fencing_token: Some(FencingToken::initial()),
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &too_big_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::ReadEntryExceedsMaxIo {
                actual_bytes: 19,
                max_io_bytes: 4,
            },
            optional_target_path: Some(&cfg_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                13,
            )),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &corrupt_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::IdempotentTargetContentMismatch {
                path_form_kind: FilesystemPathFormKind::NamedRelativeEntry,
            },
            optional_target_path: Some(&cfg_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                14,
            )),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert!(matches!(
        sec_read_ok.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(e))
            if e.content() == &FilesystemReadContent::CustodyProtectedSecret(secret)
    ));
    assert_whole_os_pre_custody_error(
        &sec_wrong_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::IdempotentTargetContentMismatch {
                path_form_kind: FilesystemPathFormKind::NamedRelativeEntry,
            },
            optional_target_path: Some(&sec_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                17,
            )),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
} // atomic_write_fresh_idempotent_conflict_and_regular_file_integrity_reads
