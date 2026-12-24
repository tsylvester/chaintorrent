//! Unit tests for `ResumeByKey` convergence and settlement, `NoEffectObserved` settlement, and retained/escalated port failure handling in [`super::reconcile_filesystem_stage`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettlementOutcomePayload, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordFormConstructorParamsOverrides,
    IdempotencyStoreIdentifier, OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, SingleUseCustodyValue, build_idempotency_outcome_record_form,
    build_idempotency_store_declaration, build_outcome_output_slot_declaration,
    build_single_use_custody_slot,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides,
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemInputSlotFormsOverrides,
    FilesystemOperationKind, FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor,
    FilesystemStagePlanParamsOverrides, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error};
use crate::port::{
    FilesystemAtomicWriteOutcomeOverrides, FilesystemAtomicWriteSettlement,
    FilesystemOperationOutput, FilesystemOutputOverrides, FilesystemTargetPathOverrides,
    FilesystemTargetPathSpec, ProvisionalBackupOutcome, build_filesystem_atomic_write_outcome,
    build_filesystem_output, build_filesystem_target_path, build_scoped_relative_path,
};

use super::test::{NoEffectStoreWrapper, ScriptedFilesystemPort, poll_ready};
use super::test_harness::{build_deps_with_port, seed_lapsed_stage_on_substitute};
use super::test_post_reclamation::build_staging_cleanup_plan;
use super::{
    FILESYSTEM_NO_EFFECT_OBSERVED_FACT_BYTES, FILESYSTEM_OUTCOME_FACT_FRAME_VERSION,
    FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES, FilesystemNoEffectSettlementPolicy,
    FilesystemReconcileDirective, FilesystemReconcileDisposition, FilesystemReconcileError,
    FilesystemReconcileOutcomeKind, FilesystemTargetProbeState,
    ReconcileFilesystemStageParamsOverrides, ReconcileFilesystemStagePayloadOverrides,
    ReconcileFilesystemStageSuccessReturn, build_reconcile_filesystem_stage_params,
    build_reconcile_filesystem_stage_payload, reconcile_filesystem_stage,
};

/// Covers: XA-03@v2, BRANCH-RECONCILE-RESUME-PORT-CONVERGED-AND-SETTLED@v2
/// Contract: reconcile_filesystem_stage invokes ResumeByKey under the reclaimed fencing token, refuses mismatched emitted output forms without settling, transfers claim-once single-use custody slots into single_use_output_custody, and settles a 24-byte OutputProducts summary emitting telemetry.
/// Arrange: lapsed stage carrying 1 PublicSingleUseClaimOnce single-use wrapper on real IdempotencyStorePortSubstitute, plus scripted filesystem port returning PromotedStagedTempOnResume (and a second test returning a mismatched output form).
/// Act: invoke reconcile_filesystem_stage for both the conformant and mismatched-output scenarios while telemetry capture is armed via telemetry_capture::capture::arm.
/// Assert: conformant run returns ReconciledCommitted with 24-byte summary, 1 output_custody_confirmation, and span/outcome/lease_duration_millis events; mismatched output returns EmittedFilesystemOutputMismatch without settling.
#[test]
fn resume_port_converged_transfers_claim_once_custody_and_rejects_mismatched_output() {
    // Arrange
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 8,
    };
    let su_slot_form = SingleUseCustodySlotForm::RawWrapper(su_form);
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        replacement_policy: Some(AtomicTargetReplacementPolicy::ProvisionalBackupSwap),
        optional_single_use_input: Some(Some(su_form)),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
        ..Default::default()
    });
    let plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        ..Default::default()
    });
    let slot_decl = build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
        slot_index: Some(0),
        custody_mode: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
        single_use_custody_form: Some(Some(su_slot_form)),
    });
    let outcome_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            }),
            ..Default::default()
        },
    );
    let key = build_stage_idempotency_key(Default::default());
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x77; 8])),
    });
    let custody_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0),
        slot_form: Some(su_slot_form),
        value: Some(SingleUseCustodyValue::RawWrapper(wrapper)),
    });
    let fixture =
        seed_lapsed_stage_on_substitute(key, outcome_form.clone(), vec![custody_slot], true);
    let expected_output_form = FilesystemOutputFormDescriptor::from_admitted_stage(&plan);
    let resumed_output = build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(expected_output_form),
        detail: Some(FilesystemOperationOutput::AtomicWriteCommitted(
            build_filesystem_atomic_write_outcome(FilesystemAtomicWriteOutcomeOverrides {
                committed_byte_length: Some(40),
                settlement_kind: Some(FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume),
                provisional_backup_state: Some(ProvisionalBackupOutcome::BackedUpPriorTarget),
                settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
                optional_single_use_commit_receipt: Some(Some(SingleUseCommitReceipt {
                    form_descriptor: su_form,
                    commit_mode: SingleUseCommitMode::DurableStoreCustody,
                })),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let fs_port = ScriptedFilesystemPort::new(vec![Ok(resumed_output)]);
    let deps = build_deps_with_port(decl, fs_port.clone(), fixture.store_deps);
    let params = build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
        stage_plan_params: Some(plan),
        store_plan_params: Some(fixture.store_plan_params),
        ..Default::default()
    });
    let payload =
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            directive: Some(FilesystemReconcileDirective::AtomicWrite {
                replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                settled_output_custody: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
                optional_expected_byte_length: Some(40),
                optional_override_staging_key: None,
            }),
            custodied_input_slots: Some(vec![su_slot_form]),
            expected_outcome_form: Some(outcome_form),
            ..Default::default()
        });

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec!["filesystem_port::reconcile".to_owned()],
        max_records: 16,
    });
    let res = poll_ready(reconcile_filesystem_stage(&deps, params, payload));
    let tel = guard.finish();

    // Assert
    let ok = res.expect("ResumeByKey reconciliation succeeds");
    let commit = match ok {
        ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(commit) => commit,
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(_)
        | ReconcileFilesystemStageSuccessReturn::SettledNoEffect(_) => {
            panic!("expected ReconciledCommitted");
        }
    };
    assert_eq!(commit.output_custody_confirmations.len(), 1);
    assert_eq!(
        commit.output_custody_confirmations[0].slot_form,
        su_slot_form
    );
    let slots = match commit.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { slots } => slots,
        SettlementOutcomePayload::ObservedSettlement(_) => {
            panic!("expected OutputProducts");
        }
    };
    assert_eq!(
        slots[0].encoded_bytes().len(),
        FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES
    );
    assert_eq!(fs_port.recorded_calls().len(), 1);
    assert!(fs_port.recorded_calls()[0].is_resume);
    assert!(
        tel.spans
            .iter()
            .any(|s| s.name == "filesystem_stage_reconcile")
    );
    assert!(tel.events.iter().any(|e| {
        e.field("governed_setting") == Some("store_plan_params.timing_policy.lease_duration_millis")
    }));
    assert!(tel.events.iter().any(|e| {
        e.field("outcome") == Some("ok") && e.field("outcome_kind") == Some("reconciled_committed")
    }));

    // Mismatched emitted output form refuses without settling
    let default_form = build_idempotency_outcome_record_form(Default::default());
    let mis_fix = seed_lapsed_stage_on_substitute(key, default_form, Vec::new(), true);
    let wrong_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        ..Default::default()
    });
    let actual_wrong_form = FilesystemOutputFormDescriptor::from_admitted_stage(&wrong_plan);
    let mismatched_out = build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(actual_wrong_form),
        ..Default::default()
    });
    let mis_port = ScriptedFilesystemPort::new(vec![Ok(mismatched_out)]);
    let mis_deps = build_deps_with_port(
        build_filesystem_declaration(Default::default()),
        mis_port,
        mis_fix.store_deps,
    );
    let mis_params =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            store_plan_params: Some(mis_fix.store_plan_params),
            ..Default::default()
        });
    let expected_default_form =
        FilesystemOutputFormDescriptor::from_admitted_stage(&mis_params.stage_plan_params);
    let mis_payload =
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            ..Default::default()
        });
    let mis_res = poll_ready(reconcile_filesystem_stage(
        &mis_deps,
        mis_params.clone(),
        mis_payload.clone(),
    ));
    assert_eq!(
        mis_res,
        Err(FilesystemReconcileError::EmittedFilesystemOutputMismatch {
            expected_form: Box::new(expected_default_form),
            actual_form: Box::new(actual_wrong_form),
        })
    );
    let unsettled_check = poll_ready(reconcile_filesystem_stage(
        &mis_deps,
        mis_params,
        mis_payload,
    ))
    .expect_err("mismatched output must leave store record unsettled and live-leased");
    assert_eq!(
        unsettled_check.reconcile_disposition(),
        FilesystemReconcileDisposition::ActiveLeaseConflict
    );
} // resume_port_converged_transfers_claim_once_custody_and_rejects_mismatched_output

/// Covers: XA-03@v2, BRANCH-RECONCILE-NO-EFFECT-OBSERVED-SETTLED
/// Contract: When ResumeByKey returns ValueRefusal confirming zero committed mutation under SettleObservedNoEffectOnValueRefusal, reconcile_filesystem_stage cleans up partial staging .tmp, encodes a 16-byte data-only NoEffectObserved fact buffer, and returns SettledNoEffect carrying released_unconsumed_inputs by move.
/// Arrange: lapsed stage holding 1 secret single-use input wrapped in NoEffectStoreWrapper, optional staging cleanup plan, and scripted filesystem port returning ValueRefusal on ResumeByKey followed by ScopedEntryRemoved { existed_prior_to_removal: true }.
/// Act: invoke reconcile_filesystem_stage with SettleObservedNoEffectOnValueRefusal.
/// Assert: resolves to Ok(SettledNoEffect) with superseded_staging_temp_removed = true, 16-byte framed NoEffectObserved fact matching previous_lapsed_token, and 1 moved released_unconsumed_inputs wrapper matching the original secret bytes.
#[test]
fn no_effect_observed_cleans_staging_encodes_16_byte_fact_and_releases_single_use_inputs() {
    // Arrange
    let secret_bytes = vec![0xD1, 0xD2, 0xD3, 0xD4];
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: secret_bytes.len(),
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let su_slot_form = SingleUseCustodySlotForm::RawWrapper(su_form);
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        replacement_policy: Some(AtomicTargetReplacementPolicy::ProvisionalBackupSwap),
        payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret { secret_form }),
        optional_single_use_input: Some(Some(su_form)),
        settled_output_custody: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
        ..Default::default()
    });
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        max_relative_depth: 2,
    };
    let staging_path_form = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(path_form),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                merkle_root_form: Some(None),
            },
        )),
        ..Default::default()
    });
    let cleanup_plan = build_staging_cleanup_plan(
        FilesystemHolderScope::CustodyKeyringStore,
        IdempotencyScopeKind::StageExecution,
    );
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ])),
        admitted_path_forms: Some(BTreeSet::from([path_form, staging_path_form])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        ..Default::default()
    });
    let slot_decl = build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
        slot_index: Some(0),
        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
        single_use_custody_form: Some(Some(su_slot_form)),
    });
    let outcome_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            }),
            ..Default::default()
        },
    );
    let key = build_stage_idempotency_key(Default::default());
    let make_slot = || {
        let w = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(secret_bytes.clone()),
                },
            ))),
        });
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(0),
            slot_form: Some(su_slot_form),
            value: Some(SingleUseCustodyValue::RawWrapper(w)),
        })
    };
    let fixture =
        seed_lapsed_stage_on_substitute(key, outcome_form.clone(), vec![make_slot()], true);
    let wrapper_store = NoEffectStoreWrapper::new(fixture.substitute.clone(), vec![make_slot()]);
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                wrapper_store.clone(),
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(build_idempotency_store_declaration(Default::default())),
                },
            ),
        )])),
    });

    let cleanup_out = build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(FilesystemOutputFormDescriptor::from_admitted_stage(
            &cleanup_plan,
        )),
        detail: Some(FilesystemOperationOutput::ScopedEntryRemoved {
            existed_prior_to_removal: true,
        }),
        ..Default::default()
    });
    let fs_port = ScriptedFilesystemPort::new(vec![
        Err(build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::ValueRefusal),
            ..Default::default()
        })),
        Ok(cleanup_out),
    ]);
    let deps = build_deps_with_port(decl, fs_port, store_deps);
    let target_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            max_relative_depth: 2,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });
    let params = build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
        stage_plan_params: Some(plan),
        optional_staging_cleanup_plan_params: Some(Some(cleanup_plan)),
        store_plan_params: Some(fixture.store_plan_params),
        ..Default::default()
    });
    let payload =
        build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
            stage_key: Some(key),
            directive: Some(FilesystemReconcileDirective::AtomicWrite {
                replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                settled_output_custody: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                optional_expected_byte_length: None,
                optional_override_staging_key: None,
            }),
            target_path: Some(target_path),
            custodied_input_slots: Some(vec![su_slot_form]),
            expected_outcome_form: Some(outcome_form),
            no_effect_settlement_policy: Some(
                FilesystemNoEffectSettlementPolicy::SettleObservedNoEffectOnValueRefusal,
            ),
            ..Default::default()
        });

    // Act
    let res = poll_ready(reconcile_filesystem_stage(&deps, params, payload));

    // Assert
    let ok = res.expect("NoEffectObserved settlement succeeds");
    assert_eq!(
        ok.outcome_kind(),
        FilesystemReconcileOutcomeKind::SettledNoEffect
    );
    let settled = match ok {
        ReconcileFilesystemStageSuccessReturn::SettledNoEffect(settled) => settled,
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(_)
        | ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(_) => {
            panic!("expected SettledNoEffect");
        }
    };
    assert!(settled.superseded_staging_temp_removed);
    assert_eq!(
        settled.observed_outcome_record.fact_kind(),
        ObservedSettlementFactKind::NoEffectObserved
    );
    assert_eq!(settled.released_unconsumed_inputs.total_slot_count(), 1);
    assert_eq!(
        settled.released_unconsumed_inputs.raw_wrappers[0].slot_form,
        su_form
    );
    let expected_released_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(secret_bytes),
                },
            ))),
        });
    assert_eq!(
        settled.released_unconsumed_inputs.raw_wrappers[0].wrapper,
        expected_released_wrapper
    );
    let fact_bytes = wrapper_store
        .captured_observed_fact_bytes()
        .expect("observed fact bytes captured");
    assert_eq!(fact_bytes.len(), FILESYSTEM_NO_EFFECT_OBSERVED_FACT_BYTES);
    assert_eq!(fact_bytes[0], FILESYSTEM_OUTCOME_FACT_FRAME_VERSION);
    assert_eq!(
        fact_bytes[1],
        FilesystemHolderScope::CustodyKeyringStore.wire_code()
    );
    assert_eq!(
        fact_bytes[2],
        FilesystemOperationKind::AtomicTempThenRenameWrite.wire_code()
    );
    assert_eq!(
        fact_bytes[3],
        FilesystemTargetProbeState::NotProbed.wire_code()
    );
    assert_eq!(fact_bytes[4], 1_u8);
    assert_eq!(
        &fact_bytes[8..16],
        &FencingToken::initial().sequence().to_le_bytes()
    );
} // no_effect_observed_cleans_staging_encodes_16_byte_fact_and_releases_single_use_inputs

/// Covers: XA-03@v2, BRANCH-RECONCILE-PORT-FAILURE-RETAINED-OR-ESCALATED@v2
/// Contract: ResumeByKey port failures outside NoEffectObserved leave durable custody persisted, emit stage_plan_params.call_deadline_millis on deadline expiry, and return FilesystemPort preserving the underlying FilesystemError and its escalation classification.
/// Arrange: lapsed stages on real IdempotencyStorePortSubstitute paired with scripted filesystem ports returning PreEffectFailure, AmbiguousInFlightFailure, and ValueRefusal under RetainInFlightForRetryOrEscalation.
/// Act: invoke reconcile_filesystem_stage for all three dispositions while telemetry capture is armed via telemetry_capture::capture::arm.
/// Assert: PreEffectFailure classifies as RetryableTransient, AmbiguousInFlightFailure emits call_deadline_millis and classifies as UnresolvableEscalationRequired, and ValueRefusal under RetainInFlightForRetryOrEscalation classifies as UnresolvableEscalationRequired.
#[test]
fn resume_port_failures_retain_store_custody_and_classify_retry_vs_escalation() {
    // Arrange
    let key = build_stage_idempotency_key(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let cases = [
        (
            FilesystemDisposition::PreEffectFailure,
            FilesystemReconcileDisposition::RetryableTransient,
            false,
        ),
        (
            FilesystemDisposition::AmbiguousInFlightFailure,
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
            true,
        ),
        (
            FilesystemDisposition::ValueRefusal,
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
            false,
        ),
    ];

    // Act & Assert
    for (fs_disp, expected_reconcile_disp, expect_deadline_event) in cases {
        let fixture = seed_lapsed_stage_on_substitute(key, outcome_form.clone(), Vec::new(), true);
        let fs_err = build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(fs_disp),
            ..Default::default()
        });
        let expected_err = FilesystemReconcileError::FilesystemPort(Box::new(
            build_filesystem_error(FilesystemErrorOverrides {
                disposition: Some(fs_disp),
                ..Default::default()
            }),
        ));
        let fs_port = ScriptedFilesystemPort::new(vec![Err(fs_err)]);
        let deps = build_deps_with_port(
            build_filesystem_declaration(Default::default()),
            fs_port,
            fixture.store_deps,
        );
        let params =
            build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
                store_plan_params: Some(fixture.store_plan_params),
                ..Default::default()
            });
        let payload =
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                stage_key: Some(key),
                no_effect_settlement_policy: Some(
                    FilesystemNoEffectSettlementPolicy::RetainInFlightForRetryOrEscalation,
                ),
                ..Default::default()
            });

        let guard = arm(ArmCaptureParams {
            targets: vec!["filesystem_port::reconcile".to_owned()],
            max_records: 16,
        });
        let res = poll_ready(reconcile_filesystem_stage(
            &deps,
            params.clone(),
            payload.clone(),
        ));
        let tel = guard.finish();

        let err = res.expect_err("port failure must propagate as Err");
        assert_eq!(err, expected_err);
        assert_eq!(err.reconcile_disposition(), expected_reconcile_disp);
        assert_eq!(
            err.requires_operator_escalation(),
            expected_reconcile_disp.requires_operator_escalation()
        );
        let saw_deadline_event = tel
            .events
            .iter()
            .any(|e| e.field("governed_setting") == Some("stage_plan_params.call_deadline_millis"));
        assert_eq!(saw_deadline_event, expect_deadline_event);
        let follow_up_err = poll_ready(reconcile_filesystem_stage(&deps, params, payload))
            .expect_err("durable custody must remain unsettled and live-leased after port failure");
        assert_eq!(
            follow_up_err.reconcile_disposition(),
            FilesystemReconcileDisposition::ActiveLeaseConflict
        );
    }
} // resume_port_failures_retain_store_custody_and_classify_retry_vs_escalation
