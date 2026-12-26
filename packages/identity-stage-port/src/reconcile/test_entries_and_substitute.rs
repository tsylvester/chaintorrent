//! Unit tests covering per-entry escalation branches (`UnexpectedSagaRun`, `InvalidStageKeyScope`, `MemoryOnly` custody, `X33`/`LC-13`/principal deduplication violations, and all three output-conformance mismatch arms) for [`super::reconcile_lapsed_identity_stage_leases`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOutputForm, ServiceDeduplicationForm,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    DeduplicationDescriptorSummaryOverrides, RecoveredSingleUseSlotSummaryOverrides,
    build_deduplication_descriptor_summary, build_recovered_single_use_slot_summary,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, LapsedRecordEntry, LapsedRecordsListedResponseOverrides,
    LapsedSagaRunSummaryOverrides, LapsedStageLeaseSummaryOverrides,
    build_lapsed_records_listed_response, build_lapsed_saga_run_summary,
    build_lapsed_stage_lease_summary,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, SignedIntentFormDescriptor,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    BoundIdentityOutputOverrides, IdentityCustodyCapability, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStageOutput,
    IdentityStageOutputFormBundleConstructorParamsOverrides, IdentityStageOutputFormDescriptor,
    IdentityStagePlanParametersConstructorParamsOverrides, RevokedDeviceOutputOverrides,
    build_bound_identity_output, build_identity_stage_output_form_bundle,
    build_identity_stage_plan_parameters, build_purge_revoked_device_plan_params,
    build_revoked_device_output, build_rotate_pq_key_commitment_plan_params,
};
use crate::error::{IdentityStageFailedCapability, IdentityStageRecoveryAction};

use super::interface::{
    IdentityStageEscalationCause, IdentityStageEscalationReason,
    IdentityStageReconcileEntryOutcome, IdentityStageReconcileOutputMismatch,
};
use super::mock::{
    IdentityStageReconcileParamsOverrides, IdentityStageReconcilePayloadOverrides,
    build_identity_stage_reconcile_params, build_identity_stage_reconcile_payload,
};
use super::reconcile_lapsed_identity_stage_leases;
use super::test_harness::{
    INITIAL_VIRTUAL_CLOCK_MILLIS, ScriptedIdentityStagePort, ScriptedStorePort, expect_escalation,
    make_stage_key, poll_ready, wire_reconcile_deps,
};

/// Covers: XA-03@v3, BRANCH-RECONCILE-ENTRY-UNEXPECTED-SAGA-OR-INVALID-KEY@v3
/// Contract: `SagaRun` entries and `StageLease` entries with `SagaRun`-scoped keys are escalated without invoking `IIdentityStagePort::invoke`, and reconciliation continues cleanly to subsequent healthy lapsed leases.
/// Arrange: scripted store returning (1) `LapsedRecordEntry::SagaRun`, (2) `LapsedRecordEntry::StageLease` with `SagaRun` key scope, and (3) one healthy `StageExecution` entry in strictly ascending key order.
/// Act: invoke `reconcile_lapsed_identity_stage_leases`.
/// Assert: entries 0 and 1 escalate with `UnexpectedSagaRunRecord` (`UnexpectedSagaRunEntry`) and `InvalidStageKeyScope` (`InvalidStageKeyScope`), `IdempotencyCustody`, and `ReconcileInFlightStage`; entry 2 settles via `ResumeByKey`; and `stage_port` was called exactly once (only for entry 2).
#[test]
fn reconcile_escalates_unexpected_saga_run_and_invalid_key_scope_then_continues() {
    // Arrange
    let params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let output_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
        namespace: params.store_plan_params.namespace().clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: params.max_lapsed_records_per_pass,
    };
    let saga_key_1 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x11; 32]),
        stage_identity_digest: Some([0x11; 64]),
        issued_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS),
    });
    let saga_key_2 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x22; 32]),
        stage_identity_digest: Some([0x22; 64]),
        issued_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS),
    });
    let valid_stage_key = make_stage_key(0x33, INITIAL_VIRTUAL_CLOCK_MILLIS);
    let saga_progress = idempotency_store_port::declaration::build_saga_run_progress_record(
        idempotency_store_port::declaration::SagaRunProgressRecordOverrides {
            run_key: Some(saga_key_1),
            ..Default::default()
        },
    );
    let saga_summary = build_lapsed_saga_run_summary(LapsedSagaRunSummaryOverrides {
        progress_record: Some(saga_progress),
        ..Default::default()
    });

    let invalid_scope_stage = build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides {
        stage_key: Some(saga_key_2),
        deduplication_summary: Some(None),
        ..Default::default()
    });
    let healthy_stage = build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides {
        stage_key: Some(valid_stage_key),
        deduplication_summary: Some(None),
        ..Default::default()
    });
    let listed = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(output_form),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(vec![
                LapsedRecordEntry::SagaRun(Box::new(saga_summary)),
                LapsedRecordEntry::StageLease(Box::new(invalid_scope_stage)),
                LapsedRecordEntry::StageLease(Box::new(healthy_stage)),
            ]),
            next_cursor: Some(None),
        }),
    ));
    let store_port = ScriptedStorePort::new(vec![Ok(listed)]);
    let expected_output = IdentityStageOutput::BoundIdentity(build_bound_identity_output(
        BoundIdentityOutputOverrides::default(),
    ));
    let stage_port = ScriptedIdentityStagePort::new(vec![Ok(expected_output.clone())]);
    let deps = wire_reconcile_deps(store_port, None, stage_port.clone(), None);
    let payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides::default());

    // Act
    let report = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps, params, payload,
    ))
    .expect("reconciliation completes batch past individual escalations");

    // Assert
    assert_eq!(report.scanned_count, 3);
    assert_eq!(report.escalated_count, 2);
    assert_eq!(report.settled_output_count, 1);
    assert_eq!(stage_port.recorded_calls().len(), 1);
    assert!(stage_port.recorded_calls()[0].was_resume_by_key);
    let cand_0 = expect_escalation(&report.entries[0].outcome);
    assert_eq!(
        cand_0.escalation_reason,
        IdentityStageEscalationReason::UnexpectedSagaRunRecord
    );
    assert_eq!(
        cand_0.failed_capability,
        IdentityStageFailedCapability::IdempotencyCustody
    );
    assert_eq!(
        cand_0.recovery_action,
        IdentityStageRecoveryAction::ReconcileInFlightStage
    );
    assert_eq!(
        cand_0.cause,
        IdentityStageEscalationCause::UnexpectedSagaRunEntry {
            run_key: saga_key_1
        }
    );
    let cand_1 = expect_escalation(&report.entries[1].outcome);
    assert_eq!(
        cand_1.escalation_reason,
        IdentityStageEscalationReason::InvalidStageKeyScope
    );
    assert_eq!(
        cand_1.failed_capability,
        IdentityStageFailedCapability::IdempotencyCustody
    );
    assert_eq!(
        cand_1.recovery_action,
        IdentityStageRecoveryAction::ReconcileInFlightStage
    );
    assert_eq!(
        cand_1.cause,
        IdentityStageEscalationCause::InvalidStageKeyScope {
            scope_kind: IdempotencyScopeKind::SagaRun,
        }
    );
    assert_eq!(
        report.entries[2].outcome,
        IdentityStageReconcileEntryOutcome::SettledOutput(Box::new(expected_output))
    );
} // reconcile_escalates_unexpected_saga_run_and_invalid_key_scope_then_continues

/// Covers: XA-03@v3, IW-04@v3, LC-13@v3, X33@v3, BRANCH-RECONCILE-ENTRY-CUSTODY-OR-DEDUP-POLICY-VIOLATION@v3
/// Contract: stage-lease summaries carrying `MemoryOnly` custodied slots or `X33`/`LC-13`/principal-violating deduplication metadata are escalated ahead of `IIdentityStagePort::invoke` with exact reason, capability, and recovery action.
/// Arrange: (1) `BindIdentity` batch with a `MemoryOnly` slot entry and an `LC-13` mismatched-namespace deduplication entry, (2) `RotatePqKeyCommitment` batch with a non-`MlDsa87` signer (`PqRotationAuthorityViolation`) and a mismatched principal width (`DeduplicationMetadataMismatch`), and (3) `PurgeRevokedDeviceLocalState` with mismatched principal width.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` on all three batches.
/// Assert: every violating entry escalates with its exact reason, capability, recovery action, and cause without invoking `IIdentityStagePort::invoke`.
#[test]
fn reconcile_escalates_memory_only_custody_and_dedup_policy_violations_ahead_of_resume() {
    // Arrange — batch 1: BindIdentity (MemoryOnly + LC-13 mismatch)
    let bind_params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let output_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
        namespace: bind_params.store_plan_params.namespace().clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: bind_params.max_lapsed_records_per_pass,
    };
    let mem_slot =
        build_recovered_single_use_slot_summary(RecoveredSingleUseSlotSummaryOverrides {
            slot_index: Some(1),
            slot_form: Some(SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            )),
            secret_custody_class: Some(Some(SecretCustodyClass::MemoryOnly)),
            ..Default::default()
        });
    let mem_entry = build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides {
        stage_key: Some(make_stage_key(0x11, INITIAL_VIRTUAL_CLOCK_MILLIS)),
        deduplication_summary: Some(None),
        custodied_slot_summaries: Some(vec![mem_slot]),
        ..Default::default()
    });
    let wrong_ns_dedup =
        build_deduplication_descriptor_summary(DeduplicationDescriptorSummaryOverrides {
            deduplication_form: Some(ServiceDeduplicationForm::ChainIntentNonce {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            }),
            replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::IntentCounter)),
            caip2_namespace: Some(Some(Caip2ChainNamespace::ChainPq)),
            principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
            ..Default::default()
        });
    let lc13_entry = build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides {
        stage_key: Some(make_stage_key(0x22, INITIAL_VIRTUAL_CLOCK_MILLIS)),
        deduplication_summary: Some(Some(wrong_ns_dedup)),
        ..Default::default()
    });
    let batch_1 = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(output_form.clone()),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(vec![
                LapsedRecordEntry::StageLease(Box::new(mem_entry)),
                LapsedRecordEntry::StageLease(Box::new(lc13_entry)),
            ]),
            next_cursor: Some(None),
        }),
    ));

    // Arrange — batch 2: RotatePqKeyCommitment (X33 signer violation + principal mismatch)
    let rotate_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(512_001),
                },
            )),
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(Default::default()),
            )),
            ..Default::default()
        },
    );
    let rotate_params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
            identity_stage_plan_params: Some(rotate_plan),
            ..Default::default()
        });
    let bad_x33_dedup =
        build_deduplication_descriptor_summary(DeduplicationDescriptorSummaryOverrides {
            deduplication_form: Some(ServiceDeduplicationForm::KeyRotationCounter {
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::Ed25519,
            }),
            replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::RotationCounter)),
            principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
            pq_commitment_form: Some(Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)),
            rotation_signer_scheme: Some(Some(SignatureSchemeId::Ed25519)),
            ..Default::default()
        });
    let bad_rot_principal_dedup =
        build_deduplication_descriptor_summary(DeduplicationDescriptorSummaryOverrides {
            deduplication_form: Some(ServiceDeduplicationForm::KeyRotationCounter {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::MlDsa87,
            }),
            replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::RotationCounter)),
            principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
            pq_commitment_form: Some(Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)),
            rotation_signer_scheme: Some(Some(SignatureSchemeId::MlDsa87)),
            ..Default::default()
        });
    let batch_2 = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(output_form.clone()),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(vec![
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(make_stage_key(0x31, INITIAL_VIRTUAL_CLOCK_MILLIS)),
                        deduplication_summary: Some(Some(bad_x33_dedup)),
                        ..Default::default()
                    },
                ))),
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(make_stage_key(0x32, INITIAL_VIRTUAL_CLOCK_MILLIS)),
                        deduplication_summary: Some(Some(bad_rot_principal_dedup)),
                        ..Default::default()
                    },
                ))),
            ]),
            next_cursor: Some(None),
        }),
    ));

    // Arrange — batch 3: PurgeRevokedDeviceLocalState (local principal mismatch)
    let purge_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from([
                IdentityCustodyCapability::EnvelopeKey,
                IdentityCustodyCapability::DeviceRole,
            ])),
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(Default::default()),
                ),
            ),
            ..Default::default()
        },
    );
    let purge_params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
            identity_stage_plan_params: Some(purge_plan),
            ..Default::default()
        });
    let bad_local_dedup =
        build_deduplication_descriptor_summary(DeduplicationDescriptorSummaryOverrides {
            principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
            ..Default::default()
        });
    let batch_3 = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(output_form),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(vec![LapsedRecordEntry::StageLease(Box::new(
                build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(make_stage_key(0x41, INITIAL_VIRTUAL_CLOCK_MILLIS)),
                    deduplication_summary: Some(Some(bad_local_dedup)),
                    ..Default::default()
                }),
            ))]),
            next_cursor: Some(None),
        }),
    ));

    let store_port = ScriptedStorePort::new(vec![Ok(batch_1), Ok(batch_2), Ok(batch_3)]);
    let stage_port = ScriptedIdentityStagePort::new(Vec::new());
    let deps = wire_reconcile_deps(store_port, None, stage_port.clone(), None);
    let payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides::default());

    // Act
    let report_1 = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        bind_params,
        payload,
    ))
    .expect("batch 1 completes");
    let report_2 = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        rotate_params,
        payload,
    ))
    .expect("batch 2 completes");
    let report_3 = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        purge_params,
        payload,
    ))
    .expect("batch 3 completes");

    // Assert
    assert!(stage_port.recorded_calls().is_empty());
    assert_eq!(report_1.escalated_count, 2);
    let cand_mem = expect_escalation(&report_1.entries[0].outcome);
    assert_eq!(
        cand_mem.escalation_reason,
        IdentityStageEscalationReason::MemoryOnlyCustodyViolation
    );
    assert_eq!(
        cand_mem.failed_capability,
        IdentityStageFailedCapability::IdempotencyCustody
    );
    assert_eq!(
        cand_mem.recovery_action,
        IdentityStageRecoveryAction::VerifyCustodyAndRollback
    );
    assert_eq!(
        cand_mem.cause,
        IdentityStageEscalationCause::MemoryOnlyCustodySlot {
            slot_index: 1,
            slot_form: SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712
            ),
        }
    );
    let dedup_expectations = [
        (
            "lc13_namespace_mismatch",
            &report_1.entries[1].outcome,
            IdentityStageEscalationReason::DeduplicationMetadataMismatch,
            IdentityStageFailedCapability::IdentityBinding,
            PrincipalIdFormDescriptor::EvmBytes20,
            wrong_ns_dedup,
        ),
        (
            "x33_rotation_signer_violation",
            &report_2.entries[0].outcome,
            IdentityStageEscalationReason::PqRotationAuthorityViolation,
            IdentityStageFailedCapability::PqKeyCommitmentRotation,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            bad_x33_dedup,
        ),
        (
            "x33_rotation_principal_mismatch",
            &report_2.entries[1].outcome,
            IdentityStageEscalationReason::DeduplicationMetadataMismatch,
            IdentityStageFailedCapability::PqKeyCommitmentRotation,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            bad_rot_principal_dedup,
        ),
        (
            "purge_local_principal_mismatch",
            &report_3.entries[0].outcome,
            IdentityStageEscalationReason::DeduplicationMetadataMismatch,
            IdentityStageFailedCapability::RevokedDeviceLocalPurge,
            PrincipalIdFormDescriptor::EvmBytes20,
            bad_local_dedup,
        ),
    ];
    for (label, outcome, reason, capability, expected_principal_form, actual_summary) in
        dedup_expectations
    {
        let cand = expect_escalation(outcome);
        assert_eq!(cand.escalation_reason, reason, "{label}");
        assert_eq!(cand.failed_capability, capability, "{label}");
        assert_eq!(
            cand.recovery_action,
            IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings,
            "{label}"
        );
        assert_eq!(
            cand.cause,
            IdentityStageEscalationCause::DeduplicationSummaryMismatch {
                expected_principal_form,
                actual_summary,
            },
            "{label}"
        );
    }
} // reconcile_escalates_memory_only_custody_and_dedup_policy_violations_ahead_of_resume

/// Covers: XA-03@v3, IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, LC-13@v3, X33@v3, BRANCH-RECONCILE-ENTRY-OUTPUT-MISMATCH-ESCALATION@v3
/// Contract: an emitted `IdentityStageOutput` disagreeing on `form_descriptor()` (`DescriptorOperation`), `output_form_bundle()` operation/form (`BundleOperation`), or `principal_form()` (`PrincipalForm`) is escalated with `OutputConformanceMismatch` and `InspectSettledOutcomeAndReplan`.
/// Arrange: scripted store with three lapsed entries for `BindIdentity` (`EvmBytes20`), and scripted stage port returning (1) `RevokedDevice` output (`DescriptorOperation`), (2) `BoundIdentity` output carrying a `RevokeDevice` `output_form_bundle` (`BundleOperation`), and (3) `BoundIdentity` output carrying a `ProtocolBytes64` `output_form_bundle` (`PrincipalForm`).
/// Act: invoke `reconcile_lapsed_identity_stage_leases`.
/// Assert: all three entries escalate in order with `DescriptorOperation`, `BundleOperation`, and `PrincipalForm` mismatches, `OutputConformanceMismatch`, `IdentityBinding`, and `InspectSettledOutcomeAndReplan`.
#[test]
fn reconcile_escalates_all_three_output_conformance_mismatch_arms() {
    // Arrange
    let params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let output_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
        namespace: params.store_plan_params.namespace().clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: params.max_lapsed_records_per_pass,
    };
    let listed = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(output_form),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(vec![
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(make_stage_key(0x11, INITIAL_VIRTUAL_CLOCK_MILLIS)),
                        deduplication_summary: Some(None),
                        ..Default::default()
                    },
                ))),
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(make_stage_key(0x22, INITIAL_VIRTUAL_CLOCK_MILLIS)),
                        deduplication_summary: Some(None),
                        ..Default::default()
                    },
                ))),
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(make_stage_key(0x33, INITIAL_VIRTUAL_CLOCK_MILLIS)),
                        deduplication_summary: Some(None),
                        ..Default::default()
                    },
                ))),
            ]),
            next_cursor: Some(None),
        }),
    ));
    let wrong_descriptor_output = IdentityStageOutput::RevokedDevice(build_revoked_device_output(
        RevokedDeviceOutputOverrides::default(),
    ));
    let wrong_bundle_op = build_identity_stage_output_form_bundle(
        IdentityStageOutputFormBundleConstructorParamsOverrides {
            operation_kind: Some(IdentityStageOperationKind::RevokeDevice),
            output_form: Some(IdentityStageOutputFormDescriptor::RevokedDevice),
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..Default::default()
        },
    );
    let wrong_bundle_output = IdentityStageOutput::BoundIdentity(build_bound_identity_output(
        BoundIdentityOutputOverrides {
            output_form_bundle: Some(wrong_bundle_op),
            ..Default::default()
        },
    ));
    let wrong_principal_bundle = build_identity_stage_output_form_bundle(
        IdentityStageOutputFormBundleConstructorParamsOverrides {
            operation_kind: Some(IdentityStageOperationKind::BindIdentity),
            output_form: Some(IdentityStageOutputFormDescriptor::BoundIdentity),
            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..Default::default()
        },
    );
    let wrong_principal_output = IdentityStageOutput::BoundIdentity(build_bound_identity_output(
        BoundIdentityOutputOverrides {
            output_form_bundle: Some(wrong_principal_bundle),
            ..Default::default()
        },
    ));
    let store_port = ScriptedStorePort::new(vec![Ok(listed)]);
    let stage_port = ScriptedIdentityStagePort::new(vec![
        Ok(wrong_descriptor_output),
        Ok(wrong_bundle_output),
        Ok(wrong_principal_output),
    ]);
    let deps = wire_reconcile_deps(store_port, None, stage_port, None);
    let payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides::default());

    // Act
    let report = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps, params, payload,
    ))
    .expect("reconcile completes with three output-mismatch escalations");

    // Assert
    assert_eq!(report.scanned_count, 3);
    assert_eq!(report.escalated_count, 3);
    let expected_mismatches = [
        IdentityStageReconcileOutputMismatch::DescriptorOperation {
            expected_output_form: IdentityStageOutputFormDescriptor::BoundIdentity,
            actual_output_form: IdentityStageOutputFormDescriptor::RevokedDevice,
        },
        IdentityStageReconcileOutputMismatch::BundleOperation {
            expected_operation: IdentityStageOperationKind::BindIdentity,
            actual_bundle_operation: IdentityStageOperationKind::RevokeDevice,
            expected_output_form: IdentityStageOutputFormDescriptor::BoundIdentity,
            actual_bundle_output_form: IdentityStageOutputFormDescriptor::RevokedDevice,
        },
        IdentityStageReconcileOutputMismatch::PrincipalForm {
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
    ];
    for (entry, expected_mismatch) in report.entries.iter().zip(expected_mismatches) {
        let cand = expect_escalation(&entry.outcome);
        assert_eq!(
            cand.escalation_reason,
            IdentityStageEscalationReason::OutputConformanceMismatch
        );
        assert_eq!(
            cand.failed_capability,
            IdentityStageFailedCapability::IdentityBinding
        );
        assert_eq!(
            cand.recovery_action,
            IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan
        );
        assert_eq!(
            cand.cause,
            IdentityStageEscalationCause::OutputMismatch(expected_mismatch)
        );
    }
} // reconcile_escalates_all_three_output_conformance_mismatch_arms
