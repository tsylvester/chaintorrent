//! Unit tests for pre-resume target probe errors, target state conflicts, and converged target-probe short-circuiting in [`super::reconcile_filesystem_stage`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomePayload,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::build_idempotency_outcome_record_form;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleObjectRole,
    MerkleRootConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root,
    build_merkle_root_product,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, ContentShardingLayout,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemInputSlotFormsOverrides, FilesystemOperationKind, FilesystemOutputFormDescriptor,
    FilesystemPathFormDescriptor, FilesystemStagePlanParams, FilesystemStagePlanParamsOverrides,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error};
use crate::port::{
    ContentAddressedArtifactKind, FilesystemAtomicWriteSettlement, FilesystemEntryKind,
    FilesystemOperationOutput, FilesystemOutput, FilesystemOutputOverrides, FilesystemOutputParams,
    FilesystemReadContent, FilesystemReadEntry, FilesystemReadEntryParams, FilesystemReadOutcome,
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, build_filesystem_output,
    build_filesystem_target_path,
};

use super::test::{ScriptedFilesystemPort, poll_ready};
use super::test_harness::{build_deps_with_port, seed_lapsed_stage_on_substitute};
use super::{
    FILESYSTEM_MERKLE_OUTCOME_SUMMARY_BYTES, FILESYSTEM_OUTCOME_FACT_FRAME_VERSION,
    FilesystemReconcileDirective, FilesystemReconcileDisposition, FilesystemReconcileError,
    FilesystemReconcileOutcomeKind, FilesystemTargetProbeState,
    ReconcileFilesystemStageParamsOverrides, ReconcileFilesystemStagePayloadOverrides,
    ReconcileFilesystemStageSuccessReturn, build_reconcile_filesystem_stage_params,
    build_reconcile_filesystem_stage_payload, reconcile_filesystem_stage,
};

pub(super) fn build_staging_cleanup_plan(
    scope: FilesystemHolderScope,
    scope_kind: IdempotencyScopeKind,
) -> FilesystemStagePlanParams {
    build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(scope),
        operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                    holder_scope: scope,
                    scope_kind,
                }),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            },
        )),
        ..Default::default()
    })
}

/// Covers: XA-03@v2, BRANCH-RECONCILE-TARGET-PROBE-ERROR-OR-CONFLICT@v2
/// Contract: Pre-resume ReadCommittedEntry probe errors propagate as TargetProbePort (emitting call_deadline_millis on AmbiguousInFlightFailure) and irreconcilable committed target states fail closed with TargetStateConflict without settling store custody.
/// Arrange: lapsed stages on real IdempotencyStorePortSubstitute with probe plans configured to return PreEffectFailure, AmbiguousInFlightFailure, and a conflicting committed RegularFile byte length.
/// Act: invoke reconcile_filesystem_stage across all three scenarios.
/// Assert: PreEffectFailure classifies as RetryableTransient, AmbiguousInFlightFailure classifies as UnresolvableEscalationRequired and emits stage_plan_params.call_deadline_millis, and conflicting committed file returns TargetStateConflict without settling the store.
#[test]
fn target_probe_errors_and_conflicts_fail_closed_preserving_custody() {
    // Arrange
    let key = build_stage_idempotency_key(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let probe_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        ..Default::default()
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(
            build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
                finality_mode: Some(FilesystemFinalityMode::Resumable),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([write_plan
            .expected_input_forms()
            .atomic_write_form()
            .expect("atomic write form")])),
        admitted_finality_declarations: Some(BTreeSet::from([write_plan
            .effect_declaration()
            .finality()
            .expect("finality")])),
        ..Default::default()
    });

    // 0. PreEffectFailure from probe (RetryableTransient)
    let fix0 = seed_lapsed_stage_on_substitute(key, outcome_form.clone(), Vec::new(), true);
    let pre_effect_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        ..Default::default()
    });
    let expected_pre_effect = FilesystemReconcileError::TargetProbePort(Box::new(
        build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::PreEffectFailure),
            ..Default::default()
        }),
    ));
    let port0 = ScriptedFilesystemPort::new(vec![Err(pre_effect_err)]);
    let deps0 = build_deps_with_port(decl.clone(), port0.clone(), fix0.store_deps);
    let params0 =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            stage_plan_params: Some(write_plan),
            optional_target_probe_plan_params: Some(Some(probe_plan)),
            store_plan_params: Some(fix0.store_plan_params),
            ..Default::default()
        });

    // 1. AmbiguousInFlightFailure from probe
    let fix1 = seed_lapsed_stage_on_substitute(key, outcome_form.clone(), Vec::new(), true);
    let ambiguous_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
        ..Default::default()
    });
    let expected_ambiguous = FilesystemReconcileError::TargetProbePort(Box::new(
        build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        }),
    ));
    let port1 = ScriptedFilesystemPort::new(vec![Err(ambiguous_err)]);
    let deps1 = build_deps_with_port(decl.clone(), port1.clone(), fix1.store_deps);
    let params1 =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            stage_plan_params: Some(write_plan),
            optional_target_probe_plan_params: Some(Some(probe_plan)),
            store_plan_params: Some(fix1.store_plan_params),
            ..Default::default()
        });
    let payload1 =
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            directive: Some(FilesystemReconcileDirective::AtomicWrite {
                replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: Some(32),
                optional_override_staging_key: None,
            }),
            ..Default::default()
        });

    // 2. Conflicting RegularFile byte length (observed 4 bytes != expected 32 bytes)
    let fix2 = seed_lapsed_stage_on_substitute(key, outcome_form, Vec::new(), true);
    let probe_output_form = FilesystemOutputFormDescriptor::from_admitted_stage(&probe_plan);
    let conflicting_read = FilesystemOutput::try_new(FilesystemOutputParams {
        output_form: probe_output_form,
        target_path: build_filesystem_target_path(Default::default()),
        applied_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        detail: FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(
            FilesystemReadEntry::try_new(FilesystemReadEntryParams {
                entry_kind: FilesystemEntryKind::RegularFile,
                observed_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                byte_length: 4,
                content: FilesystemReadContent::PublicOrAtRestCiphertext(vec![1, 2, 3, 4]),
                optional_verified_merkle_root: None,
            })
            .expect("valid read entry"),
        )),
    })
    .expect("valid probe output");
    let port2 = ScriptedFilesystemPort::new(vec![Ok(conflicting_read)]);
    let deps2 = build_deps_with_port(decl, port2.clone(), fix2.store_deps);
    let params2 =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            stage_plan_params: Some(write_plan),
            optional_target_probe_plan_params: Some(Some(probe_plan)),
            store_plan_params: Some(fix2.store_plan_params),
            ..Default::default()
        });

    // Act
    let res0 = poll_ready(reconcile_filesystem_stage(
        &deps0,
        params0,
        payload1.clone(),
    ));
    let guard1 = arm(ArmCaptureParams {
        targets: vec!["filesystem_port::reconcile".to_owned()],
        max_records: 16,
    });
    let res1 = poll_ready(reconcile_filesystem_stage(
        &deps1,
        params1,
        payload1.clone(),
    ));
    let tel1 = guard1.finish();
    let res2 = poll_ready(reconcile_filesystem_stage(
        &deps2,
        params2.clone(),
        payload1.clone(),
    ));
    let follow_up_after_conflict =
        poll_ready(reconcile_filesystem_stage(&deps2, params2, payload1));

    // Assert
    let err0 = res0.expect_err("probe pre-effect failure must fail");
    assert_eq!(err0, expected_pre_effect);
    assert_eq!(
        err0.reconcile_disposition(),
        FilesystemReconcileDisposition::RetryableTransient
    );
    let err1 = res1.expect_err("probe deadline failure must fail");
    assert_eq!(err1, expected_ambiguous);
    assert_eq!(
        err1.reconcile_disposition(),
        FilesystemReconcileDisposition::UnresolvableEscalationRequired
    );
    assert!(
        tel1.events
            .iter()
            .any(|e| e.field("governed_setting") == Some("stage_plan_params.call_deadline_millis"))
    );
    assert_eq!(
        res2,
        Err(FilesystemReconcileError::TargetStateConflict {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        })
    );
    let conflict_follow_up_err = follow_up_after_conflict
        .expect_err("store custody must remain unsettled and live-leased after conflict");
    assert_eq!(
        conflict_follow_up_err.reconcile_disposition(),
        FilesystemReconcileDisposition::ActiveLeaseConflict
    );
    assert_eq!(port0.recorded_calls().len(), 1);
    assert_eq!(port1.recorded_calls().len(), 1);
    assert_eq!(port2.recorded_calls().len(), 1);
} // target_probe_errors_and_conflicts_fail_closed_preserving_custody

/// Covers: XA-03@v2, BRANCH-RECONCILE-TARGET-PROBE-CONVERGED-SHORT-CIRCUIT
/// Contract: When pre-resume ReadCommittedEntry proves CreateOrIdempotentMatch AtomicWrite (Merkle-verified PlaintextCasStore) already converged on disk, reconcile_filesystem_stage short-circuits without ResumeByKey, cleans up superseded staging .tmp, and settles an 88-byte Merkle-framed OutputProducts record.
/// Arrange: PlaintextCasStore CtMerkle512_4kV1 lapsed stage on real IdempotencyStorePortSubstitute with probe returning matching RegularFile + MerkleRootProduct and cleanup returning ScopedEntryRemoved { existed_prior_to_removal: true }.
/// Act: invoke reconcile_filesystem_stage.
/// Assert: resolves to Ok(ReconciledCommitted) with ObservedPresent probe, superseded_staging_temp_removed = true, IdempotentExistingTargetMatched output, 88-byte summary frame containing the 64-byte Merkle root, and zero ResumeByKey port calls.
#[test]
fn target_probe_converged_short_circuit_cleans_staging_and_settles_merkle_summary() {
    // Arrange
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let merkle_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x5A_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let merkle_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(merkle_form),
        view: Some(MerkleRootView::PlaintextPublic { root: merkle_root }),
    });
    let cas_path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let cas_target = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root,
        }),
    });
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        payload_persistence: Some(PayloadPersistenceClass::PublicOrAtRestCiphertext),
        optional_single_use_input: Some(None),
        required_merkle_root_form: Some(Some(merkle_form)),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicMultiUse),
        max_payload_bytes: Some(4_096),
    });
    let finality = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        crash_repetition_policy: Some(FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence),
        ..Default::default()
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(cas_path_form),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(None),
                merkle_root_form: Some(Some(merkle_form)),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(finality)),
        admits_crash_repetition: Some(true),
        max_io_bytes: Some(4_096),
        ..Default::default()
    });
    let probe_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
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
                merkle_root_form: Some(Some(merkle_form)),
            },
        )),
        max_io_bytes: Some(4_096),
        ..Default::default()
    });
    let cleanup_plan = build_staging_cleanup_plan(
        FilesystemHolderScope::PlaintextCasStore,
        IdempotencyScopeKind::StageExecution,
    );
    let staging_path_form = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let cleanup_finality = cleanup_plan
        .effect_declaration()
        .finality()
        .expect("cleanup plan finality");
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ])),
        admitted_path_forms: Some(BTreeSet::from([cas_path_form, staging_path_form])),
        admitted_permission_forms: Some(BTreeSet::from([
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_finality_declarations: Some(BTreeSet::from([finality, cleanup_finality])),
        ..Default::default()
    });

    let key = build_stage_idempotency_key(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let fixture = seed_lapsed_stage_on_substitute(key, outcome_form, Vec::new(), true);

    let probe_out = FilesystemOutput::try_new(FilesystemOutputParams {
        output_form: FilesystemOutputFormDescriptor::from_admitted_stage(&probe_plan),
        target_path: cas_target.clone(),
        applied_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        detail: FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(
            FilesystemReadEntry::try_new(FilesystemReadEntryParams {
                entry_kind: FilesystemEntryKind::RegularFile,
                observed_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                byte_length: 12,
                content: FilesystemReadContent::PublicOrAtRestCiphertext(vec![0xAB; 12]),
                optional_verified_merkle_root: Some(merkle_product.clone()),
            })
            .expect("valid cas read"),
        )),
    })
    .expect("valid probe out");
    let cleanup_out = build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(FilesystemOutputFormDescriptor::from_admitted_stage(
            &cleanup_plan,
        )),
        detail: Some(FilesystemOperationOutput::ScopedEntryRemoved {
            existed_prior_to_removal: true,
        }),
        ..Default::default()
    });
    let fs_port = ScriptedFilesystemPort::new(vec![Ok(probe_out), Ok(cleanup_out)]);
    let deps = build_deps_with_port(decl, fs_port.clone(), fixture.store_deps);
    let params = build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
        stage_plan_params: Some(write_plan),
        optional_target_probe_plan_params: Some(Some(probe_plan)),
        optional_staging_cleanup_plan_params: Some(Some(cleanup_plan)),
        store_plan_params: Some(fixture.store_plan_params),
        ..Default::default()
    });
    let payload =
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            directive: Some(FilesystemReconcileDirective::AtomicWrite {
                replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: Some(12),
                optional_override_staging_key: None,
            }),
            target_path: Some(cas_target),
            principal_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
            optional_merkle_root: Some(Some(merkle_product)),
            ..Default::default()
        });

    // Act
    let res = poll_ready(reconcile_filesystem_stage(&deps, params, payload));

    // Assert
    let ok = res.expect("probe short-circuit reconciliation succeeds");
    assert_eq!(
        ok.outcome_kind(),
        FilesystemReconcileOutcomeKind::ReconciledCommitted
    );
    assert_eq!(
        ok.target_probe_state(),
        FilesystemTargetProbeState::ObservedPresent
    );
    let commit = match ok {
        ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(commit) => commit,
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(_)
        | ReconcileFilesystemStageSuccessReturn::SettledNoEffect(_) => {
            panic!("expected ReconciledCommitted");
        }
    };
    assert!(commit.superseded_staging_temp_removed);
    assert_eq!(commit.previous_lapsed_token, FencingToken::initial());
    assert_eq!(
        commit.reclaimed_fencing_token.sequence(),
        FencingToken::initial().sequence() + 1
    );
    match commit.filesystem_output.detail() {
        FilesystemOperationOutput::AtomicWriteCommitted(w) => {
            assert_eq!(
                w.settlement_kind(),
                FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched
            );
            assert_eq!(w.committed_byte_length(), 12);
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::ReadEntry(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
            panic!("expected AtomicWriteCommitted");
        }
    }
    let slots = match commit.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { slots } => slots,
        SettlementOutcomePayload::ObservedSettlement(_) => {
            panic!("expected OutputProducts");
        }
    };
    assert_eq!(
        slots[0].encoded_bytes().len(),
        FILESYSTEM_MERKLE_OUTCOME_SUMMARY_BYTES
    );
    assert_eq!(
        slots[0].encoded_bytes()[0],
        FILESYSTEM_OUTCOME_FACT_FRAME_VERSION
    );
    assert_eq!(&slots[0].encoded_bytes()[24..88], &merkle_root.to_bytes());
    let calls = fs_port.recorded_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].operation_kind,
        FilesystemOperationKind::ReadCommittedEntry
    );
    assert!(!calls[0].is_resume);
    assert_eq!(
        calls[1].operation_kind,
        FilesystemOperationKind::RemoveScopedEntry
    );
    assert_eq!(
        calls[1].optional_fencing_token,
        Some(commit.reclaimed_fencing_token)
    );
} // target_probe_converged_short_circuit_cleans_staging_and_settles_merkle_summary
