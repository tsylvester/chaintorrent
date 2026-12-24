//! Unit tests for execution-context and acceptance refusals, receipt/bound/cross-slot refusals, and anomaly/ancestor refusals on [`super::FilesystemPortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, build_execution_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCodecKind, MerkleObjectRole, MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    MerkleRootView, build_ct_merkle_512_root, build_merkle_root_product,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, ContentShardingLayout,
    FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlot, FilesystemInputSlotFormsOverrides,
    FilesystemOperationKind, FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemError, FilesystemErrorNewParams, FilesystemIdentityHolderScope,
    FilesystemMutatingOperationKind, FilesystemPreCustodyDisposition, FilesystemStageErrorContext,
    FilesystemStageErrorContextNewParams, FilesystemStageOperationContext,
    FilesystemStageScopeContext, FilesystemTypedFailure,
};
use crate::port::{
    FilesystemEntryKind, FilesystemFreshInputOverrides, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemPortCallParamsOverrides,
    FilesystemPortCallPayloadOverrides, FilesystemResumeInputOverrides,
    FilesystemResumeOperationDirective, FilesystemTargetPathOverrides, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayloadOverrides, IFilesystemPort,
    ScopedRelativePathOverrides, build_filesystem_fresh_input, build_filesystem_port_call_params,
    build_filesystem_port_call_payload, build_filesystem_resume_input,
    build_filesystem_target_path, build_filesystem_write_payload, build_scoped_relative_path,
};

use super::test_harness::{assert_pre_custody_member_error, poll_ready};
use super::{
    ClearSubstituteEntryAnomalyParamsOverrides, ClearSubstituteEntryAnomalyPayloadOverrides,
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteEntryAnomaly,
    SeedSubstituteEntryAnomalyParamsOverrides, SeedSubstituteEntryAnomalyPayloadOverrides,
    SubstituteFilesystemMemberError, build_clear_substitute_entry_anomaly_params,
    build_clear_substitute_entry_anomaly_payload, build_filesystem_port_substitute,
    build_seed_substitute_entry_anomaly_params, build_seed_substitute_entry_anomaly_payload,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-EXECUTION-CONTEXT-OR-ACCEPTANCE-REFUSAL@v2, BRANCH-INVOKE-RECEIPT-DECODE-BOUND-OR-CROSS-SLOT-REFUSAL@v2, BRANCH-INVOKE-ANOMALY-OR-ANCESTOR-KIND-REFUSAL@v2
/// Contract: IFilesystemPort::invoke refuses ResumeByKey on ReadOnly stages, cross-scope/acceptance mismatches, stage-ceiling and Merkle root disagreements, seeded anomalies, and file-as-directory ancestor conflicts with ValueRefusal and intact input recovery.
/// Arrange: ConfigurationStore and PlaintextCasStore substitutes with valid and violating payloads, seeded SymbolicLinkOrReparsePoint anomaly, and a regular file blocking a child path.
/// Act: invoke IFilesystemPort::invoke across each violation class.
/// Assert: slot violations yield ReceiptFormRefusal, ceiling violations emit write_form.max_payload_bytes, Merkle disagreements yield ContentAddressedMerkleRootDisagreement, anomalies yield their exact member errors, and ancestor file conflicts yield EntryKindConflict.
#[test]
fn invoke_refuses_context_acceptance_receipt_bounds_anomalies_and_ancestor_conflicts() {
    // Arrange
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        max_payload_bytes: Some(32),
        ..Default::default()
    });
    let resumable = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        ..Default::default()
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_form)),
                ..Default::default()
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
        max_io_bytes: Some(32),
        ..Default::default()
    });
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        ..Default::default()
    });
    let sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        });
    let read_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        max_io_bytes: Some(32),
        ..Default::default()
    });
    let file_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/parent".to_owned()),
            }),
        }),
    });
    let child_under_file = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/parent/child.toml".to_owned()),
            }),
        }),
    });
    let exec_key = build_execution_stage_idempotency_key(Default::default());
    let key = exec_key.into_stage_idempotency_key();
    let read_call_params = build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
        plan_params: Some(read_plan),
    });
    let write_call_params = build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
        plan_params: Some(write_plan),
    });

    // Act
    let err_resume_read = poll_ready(sub.invoke(
        read_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
                build_filesystem_resume_input(FilesystemResumeInputOverrides {
                    directive: Some(FilesystemResumeOperationDirective::EnsureDirectory),
                    target_path: Some(file_path.clone()),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    ),
                    optional_merkle_root: Some(None),
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("ResumeByKey on ReadOnly stage refused");

    let err_slot = poll_ready(sub.invoke(
        read_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                        optional_expected_secret_form: None,
                    }),
                    target_path: Some(file_path.clone()),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("slot mismatch refused");

    let oversized_wp = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(write_form),
        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(vec![
            0xAA_u8;
            40
        ])),
    });
    let ceiling_guard = arm(ArmCaptureParams {
        targets: vec!["filesystem_port::port_substitute".to_owned()],
        max_records: 16,
    });
    let err_ceiling = poll_ready(sub.invoke(
        write_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(file_path.clone()),
                    optional_write_payload: Some(Some(oversized_wp)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("payload > write_form.max_payload_bytes refused");
    let ceiling_telemetry = ceiling_guard.finish();

    let ct_root_a = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let ct_root_b = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x22_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let cas_merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cas_path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let cas_read_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(cas_path_form),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(Some(cas_merkle_form)),
            },
        )),
        max_io_bytes: Some(1_024),
        ..Default::default()
    });
    let cas_sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_filesystem_declaration(
                FilesystemDeclarationOverrides {
                    holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
                    admitted_operations: Some(BTreeSet::from([
                        FilesystemOperationKind::ReadCommittedEntry,
                    ])),
                    admitted_path_forms: Some(BTreeSet::from([cas_path_form])),
                    admitted_permission_forms: Some(BTreeSet::from([
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let cas_target = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            artifact_kind: crate::port::ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: ct_root_a.into_merkle_root(),
        }),
    });
    let wrong_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(cas_merkle_form),
        view: Some(MerkleRootView::PlaintextPublic {
            root: ct_root_b.into_merkle_root(),
        }),
    });
    let err_merkle = poll_ready(cas_sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(cas_read_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                        optional_expected_secret_form: None,
                    }),
                    target_path: Some(cas_target),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ),
                    optional_merkle_root: Some(Some(wrong_product)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("Merkle root disagreement refused");

    let _ = sub
        .seed_entry_anomaly(
            build_seed_substitute_entry_anomaly_params(SeedSubstituteEntryAnomalyParamsOverrides {
                anomaly: Some(FilesystemSubstituteEntryAnomaly::SymbolicLinkOrReparsePoint),
            }),
            build_seed_substitute_entry_anomaly_payload(
                SeedSubstituteEntryAnomalyPayloadOverrides {
                    target_path: Some(file_path.clone()),
                },
            ),
        )
        .expect("seed symlink anomaly");
    let err_symlink = poll_ready(sub.invoke(
        read_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                        optional_expected_secret_form: None,
                    }),
                    target_path: Some(file_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("symlink anomaly refused");
    let _ = sub
        .clear_entry_anomaly(
            build_clear_substitute_entry_anomaly_params(ClearSubstituteEntryAnomalyParamsOverrides),
            build_clear_substitute_entry_anomaly_payload(
                ClearSubstituteEntryAnomalyPayloadOverrides {
                    target_path: Some(file_path.clone()),
                },
            ),
        )
        .expect("clear anomaly");

    let parent_wp = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(write_form),
        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
            b"file-parent".to_vec(),
        )),
    });
    let _ = poll_ready(sub.invoke(
        write_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(file_path),
                    optional_write_payload: Some(Some(parent_wp)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("parent regular file commit succeeds");
    let err_ancestor = poll_ready(sub.invoke(
        read_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                        optional_expected_secret_form: None,
                    }),
                    target_path: Some(child_under_file),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("file ancestor refused");

    // Assert
    let cfg_read_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: None,
        },
        operation: FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: Some(exec_key),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    let cfg_write_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: None,
        },
        operation: FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
            idempotency_key: exec_key,
            optional_fencing_token: Some(FencingToken::initial()),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    let cas_read_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: FilesystemStageScopeContext::PlaintextCas {
            optional_merkle_root: Some(ct_root_a),
        },
        operation: FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: Some(exec_key),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    assert_pre_custody_member_error(
        err_resume_read,
        cfg_read_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::ReadOnlyStageDisallowsKeyResume {
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        },
        None,
        None,
    );
    assert_eq!(
        err_slot,
        FilesystemError::new(FilesystemErrorNewParams {
            stage_context: cfg_read_ctx.clone(),
            failure: FilesystemTypedFailure::ReceiptFormRefusal {
                expected_slot: FilesystemInputSlot::PrincipalPermission,
                optional_recovered_inputs: None,
            },
        })
    );
    assert_pre_custody_member_error(
        err_ceiling,
        cfg_write_ctx,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::WritePayloadExceedsStageCeiling {
            actual_bytes: 40,
            declared_write_max_bytes: 32,
            stage_max_io_bytes: 32,
        },
        None,
        None,
    );
    assert!(
        ceiling_telemetry
            .events
            .iter()
            .any(|e| e.field("setting") == Some("write_form.max_payload_bytes"))
    );
    assert_pre_custody_member_error(
        err_merkle,
        cas_read_ctx,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::ContentAddressedMerkleRootDisagreement,
        None,
        None,
    );
    assert_pre_custody_member_error(
        err_symlink,
        cfg_read_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::SymbolicLinkOrReparsePointRefused {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
        },
        None,
        None,
    );
    assert_pre_custody_member_error(
        err_ancestor,
        cfg_read_ctx,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::EntryKindConflict {
            expected: FilesystemEntryKind::Directory,
            actual: FilesystemEntryKind::RegularFile,
        },
        None,
        None,
    );
} // invoke_refuses_context_acceptance_receipt_bounds_anomalies_and_ancestor_conflicts
