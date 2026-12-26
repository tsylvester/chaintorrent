//! Unit tests for `EnsureScopedDirectory` and `ReadCommittedEntry` (custody isolation and `KMAC256` integrity verification) on [`super::FilesystemPortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, OutputSlotCustodyMode, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides,
    FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemIdentityHolderScope, FilesystemPreCustodyDisposition, FilesystemStageErrorContext,
    FilesystemStageErrorContextNewParams, FilesystemStageOperationContext,
    FilesystemStageScopeContext,
};
use crate::port::{
    FilesystemFreshInputOverrides, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemMissingEntryPolicy, FilesystemOperationOutput, FilesystemPortCallParamsOverrides,
    FilesystemPortCallPayloadOverrides, FilesystemReadContent, FilesystemReadOutcome,
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayloadOverrides, IFilesystemPort, ScopedRelativePathOverrides,
    build_filesystem_fresh_input, build_filesystem_port_call_params,
    build_filesystem_port_call_payload, build_filesystem_target_path,
    build_filesystem_write_payload, build_scoped_relative_path,
};

use super::test_harness::{assert_pre_custody_member_error, poll_ready};
use super::{
    CorruptContractTargetParamsOverrides, CorruptContractTargetPayloadOverrides,
    FilesystemContractCorruptionKind, FilesystemPortSubstituteConstructorParamsOverrides,
    IFilesystemPortContractFixtureController, SubstituteFilesystemMemberError,
    build_corrupt_contract_target_params, build_corrupt_contract_target_payload,
    build_filesystem_port_substitute,
};

/// Covers: SI-05@v3, PR-04@v3, BRANCH-INVOKE-ENSURE-SCOPED-DIRECTORY, BRANCH-INVOKE-READ-COMMITTED-ENTRY@v2
/// Contract: EnsureScopedDirectory creates and idempotently confirms directories (plus {holder_root}/tmp/ on RootDirectory) while refusing regular-file collisions; ReadCommittedEntry enforces absent policy, directory vs regular-file reads, KMAC256 corruption detection, and CustodyProtectedSecret isolation.
/// Arrange: CustodyKeyringStore substitute supporting RootDirectory, NamedRelativeEntry directories, and CustodyProtectedSecret files.
/// Act: ensure root+staging directory twice, probe absent under ReportAbsent and RefuseWhenMissing, write and read CustodyProtectedSecret file under None/wrong/matching secret forms, and corrupt file bytes to trigger KMAC256 refusal.
/// Assert: EnsureScopedDirectory reports created=true then false, ReportAbsent yields Absent, RefuseWhenMissing yields MissingCommittedEntry, custody secret requires matching SecretFormDescriptor, and corrupted bytes yield CorruptedCommittedEntryIntegrity.
#[test]
fn ensure_scoped_directory_and_read_committed_entry_enforce_custody_and_integrity() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 16,
    };
    let wrong_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let root_path_form = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        includes_same_volume_staging_dir: true,
    };
    let file_path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        max_relative_depth: 2,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret { secret_form }),
        optional_single_use_input: Some(None),
        required_merkle_root_form: Some(None),
        settled_output_custody: Some(OutputSlotCustodyMode::EncryptedMultiUse),
        max_payload_bytes: Some(256),
    });
    let finality = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        ..Default::default()
    });
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ])),
        admitted_path_forms: Some(BTreeSet::from([root_path_form, file_path_form])),
        admitted_permission_forms: Some(BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_finality_declarations: Some(BTreeSet::from([finality])),
        ..Default::default()
    });
    let sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        });
    let root_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(root_path_form),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::DirectoryExclusive,
                ),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(finality)),
        admits_crash_repetition: Some(true),
        max_io_bytes: Some(0),
        call_deadline_millis: Some(5_000),
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(file_path_form),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(finality)),
        admits_crash_repetition: Some(true),
        max_io_bytes: Some(256),
        call_deadline_millis: Some(5_000),
    });
    let read_file_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(file_path_form),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        }),
        admits_crash_repetition: Some(false),
        max_io_bytes: Some(256),
        call_deadline_millis: Some(5_000),
    });
    let root_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            includes_same_volume_staging_dir: true,
        }),
    });
    let secret_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            max_relative_depth: 2,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("keyring/seed.enc".to_owned()),
            }),
        }),
    });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x9C_u8; 16]),
    });
    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x44_u8; 32]),
            stage_identity_digest: Some([0x55_u8; 64]),
            issued_at_unix_millis: Some(1_700_000_000_000),
        },
    );
    let key = exec_key.into_stage_idempotency_key();

    // Act
    let dir_first = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(root_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::EnsureDirectory),
                    target_path: Some(root_path.clone()),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("first root dir ensure succeeds");
    let dir_second = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(root_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::EnsureDirectory),
                    target_path: Some(root_path),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("second root dir ensure succeeds");
    let absent_out = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(read_file_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                        optional_expected_secret_form: Some(secret_form),
                    }),
                    target_path: Some(secret_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("ReportAbsent succeeds");
    let refuse_missing_err = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(read_file_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: Some(secret_form),
                    }),
                    target_path: Some(secret_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("RefuseWhenMissing refuses absent file");

    let secret_wp = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(write_form),
        content: Some(FilesystemWriteContent::CustodyProtectedSecret(
            secret.clone(),
        )),
    });
    let _ = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(write_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::AtomicWrite),
                    target_path: Some(secret_path.clone()),
                    optional_write_payload: Some(Some(secret_wp)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("custody secret commit succeeds");

    let read_none_err = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(read_file_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    }),
                    target_path: Some(secret_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("custody file refuses optional_expected_secret_form: None");

    let read_wrong_form_err = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(read_file_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: Some(wrong_secret_form),
                    }),
                    target_path: Some(secret_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("custody file refuses mismatched SecretFormDescriptor");

    let read_ok = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(read_file_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: Some(secret_form),
                    }),
                    target_path: Some(secret_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("custody secret read succeeds");

    let _ = poll_ready(sub.corrupt_target_or_permission(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            corruption_kind: Some(
                FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes,
            ),
            target_byte_length: Some(8),
        }),
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(secret_path.clone()),
        }),
    ))
    .expect("corrupting target bytes succeeds");

    let read_corrupted_err = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(read_file_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: Some(secret_form),
                    }),
                    target_path: Some(secret_path),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("corrupted committed file refused");

    // Assert
    let read_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::CustodyKeyring,
            optional_principal_id: None,
        },
        operation: FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: Some(exec_key),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    assert!(matches!(
        dir_first.detail(),
        FilesystemOperationOutput::DirectoryEnsured {
            created_directory: true,
            staging_directory_ensured: true,
        }
    ));
    assert!(matches!(
        dir_second.detail(),
        FilesystemOperationOutput::DirectoryEnsured {
            created_directory: false,
            staging_directory_ensured: true,
        }
    ));
    assert!(matches!(
        absent_out.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
    ));
    assert_pre_custody_member_error(
        refuse_missing_err,
        read_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::MissingCommittedEntry {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        },
        None,
        None,
    );
    assert_pre_custody_member_error(
        read_none_err,
        read_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::CustodySecretRequiresExpectedSecretForm,
        None,
        None,
    );
    assert_pre_custody_member_error(
        read_wrong_form_err,
        read_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::SecretFormDisagreementOnRead {
            expected_form: wrong_secret_form,
            actual_form: secret_form,
        },
        None,
        None,
    );
    if let FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) =
        read_ok.detail()
    {
        assert_eq!(
            entry.content(),
            &FilesystemReadContent::CustodyProtectedSecret(secret)
        );
    } else {
        panic!(
            "expected Present CustodyProtectedSecret, got {:?}",
            read_ok.detail()
        );
    }
    assert_pre_custody_member_error(
        read_corrupted_err,
        read_ctx,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::CorruptedCommittedEntryIntegrity {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        },
        None,
        None,
    );
} // ensure_scoped_directory_and_read_committed_entry_enforce_custody_and_integrity
