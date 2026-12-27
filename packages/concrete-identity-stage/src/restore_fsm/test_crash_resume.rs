//! Unit tests covering asynchronous `resume_interrupted_root_restore` (`SI-15`, `XA-03`, `IW-05`) in [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    InputFingerprint, OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyInputFormDescriptor, CustodyKdfProfile,
    CustodyMemberDeclarationOverrides, CustodyRecoveryMode, CustodyStagePlanParams,
    CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode, DeviceRole,
    RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation, WrappingKeyProtectionKind,
    build_custody_member_declaration,
};
use custody_port::port_substitute::{
    CustodyPortSubstituteConstructorParamsOverrides, build_custody_port_substitute,
};
use custody_port::reconcile::{
    CustodyReconcileDeps, CustodyReconcileMember, CustodyReconcileParamsOverrides,
    CustodyReconcilePayloadOverrides, CustodyReconcileVerificationExpectation,
    build_custody_reconcile_params, build_custody_reconcile_payload,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallPayload,
    IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    IdempotencyStoreIdentifier, IdempotencyStoreInputForm, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, build_idempotency_store_declaration,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::backup_policy::{BackupProfileMode, BackupStalenessReason, BackupStatus};
use crate::error::{IdentityLifecycleError, RestoreFsmRefusal, RestoreFsmState};

use super::{
    RestoreCrashResumeDepsOverrides, RestoreCrashResumeOutcome, RestoreCrashResumeParamsOverrides,
    build_restore_crash_resume_deps, build_restore_crash_resume_params,
    build_restore_crash_resume_payload, resume_interrupted_root_restore,
};

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

fn wire_reconcile_deps() -> CustodyReconcileDeps {
    let custody_sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let custody_decl =
        build_custody_member_declaration(CustodyMemberDeclarationOverrides::default());
    let mut custody_members = BTreeMap::new();
    let _ = custody_members.insert(
        CustodyIdentifier::Keyring,
        CustodyReconcileMember {
            declaration: custody_decl,
            port: Arc::new(custody_sub),
        },
    );

    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let store_decl = build_idempotency_store_declaration(Default::default());
    let mut store_members = BTreeMap::new();
    let _ = store_members.insert(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: store_decl,
            port: Arc::new(store_sub),
        },
    );

    CustodyReconcileDeps {
        custody_members,
        idempotency_store: IdempotencyStoreCallDeps {
            members: store_members,
        },
    }
}

fn recover_root_plan_params() -> CustodyStagePlanParams {
    CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
            operation: RootOnlyCompensableOperation::RecoverRootFromHolderSeed,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    })
}

/// Covers: `SI-20`, `IW-05`, `BRANCH-CRASH-RESUME-PRECHECK-REFUSED`
/// Contract: `resume_interrupted_root_restore` refuses `CacheOnly` mode, `DeviceRole::Reader`, and non-`RecoverRootFromHolderSeed` operations ahead of `reconcile_custody`.
/// Arrange: wired `CustodyReconcileDeps` and three `RestoreCrashResumeParams` fixtures violating `profile_mode`, `device_role`, and `operation_kind`.
/// Act: invoke `resume_interrupted_root_restore` on each fixture.
/// Assert: returns `CacheOnlyModeForbidden`, `ReaderRoleForbidden`, and `InvalidStateTransition { CrashResumeAndRoleGate -> ActiveSignerAudit }` respectively.
#[test]
fn crash_resume_precheck_refuses_cache_only_reader_and_wrong_operation() {
    // Arrange
    let deps_owned = wire_reconcile_deps();
    let deps = build_restore_crash_resume_deps(&deps_owned, RestoreCrashResumeDepsOverrides);

    let cache_only_params = build_restore_crash_resume_params(RestoreCrashResumeParamsOverrides {
        profile_mode: Some(BackupProfileMode::CacheOnly),
        ..RestoreCrashResumeParamsOverrides::default()
    });
    let reader_params = build_restore_crash_resume_params(RestoreCrashResumeParamsOverrides {
        device_role: Some(DeviceRole::Reader),
        ..RestoreCrashResumeParamsOverrides::default()
    });
    let wrong_op_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
            operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    });
    let wrong_op_params = build_restore_crash_resume_params(RestoreCrashResumeParamsOverrides {
        reconcile_params: Some(build_custody_reconcile_params(
            CustodyReconcileParamsOverrides {
                custody_plan_params: Some(wrong_op_plan),
                ..CustodyReconcileParamsOverrides::default()
            },
        )),
        ..RestoreCrashResumeParamsOverrides::default()
    });

    // Act
    let r_cache = block_on_ready(resume_interrupted_root_restore(
        deps,
        cache_only_params,
        build_restore_crash_resume_payload(Default::default()),
    ));
    let r_reader = block_on_ready(resume_interrupted_root_restore(
        deps,
        reader_params,
        build_restore_crash_resume_payload(Default::default()),
    ));
    let r_wrong_op = block_on_ready(resume_interrupted_root_restore(
        deps,
        wrong_op_params,
        build_restore_crash_resume_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        r_cache,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::CacheOnlyModeForbidden
        ))
    );
    assert_eq!(
        r_reader,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ReaderRoleForbidden
        ))
    );
    assert_eq!(
        r_wrong_op,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::InvalidStateTransition {
                from_state: RestoreFsmState::CrashResumeAndRoleGate,
                to_state: RestoreFsmState::ActiveSignerAudit,
            }
        ))
    );
} // crash_resume_precheck_refuses_cache_only_reader_and_wrong_operation

/// Covers: `SI-15`, `XA-03`, `IW-05`, `BRANCH-CRASH-RESUME-RECONCILE-ERROR`
/// Contract: when `reconcile_custody` fails because the idempotency store has no persisted in-flight record (`RecordNotFound`), `resume_interrupted_root_restore` preserves `IdempotencyStoreError` unchanged inside `IdentityLifecycleError::IdempotencyStore`.
/// Arrange: wired `CustodyReconcileDeps` with an empty store substitute and `RecoverRootFromHolderSeed` reconcile params/payload.
/// Act: invoke `resume_interrupted_root_restore`.
/// Assert: returns `Err(IdentityLifecycleError::IdempotencyStore(_))` preserving full inner store error fidelity.
#[test]
fn crash_resume_propagates_idempotency_store_error_unchanged() {
    // Arrange
    let deps_owned = wire_reconcile_deps();
    let deps = build_restore_crash_resume_deps(&deps_owned, RestoreCrashResumeDepsOverrides);
    let plan = recover_root_plan_params();
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .unwrap_or_else(|_| unreachable!());
    let outcome_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            },
        })
        .unwrap_or_else(|_| unreachable!());
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let params = build_restore_crash_resume_params(RestoreCrashResumeParamsOverrides {
        reconcile_params: Some(build_custody_reconcile_params(
            CustodyReconcileParamsOverrides {
                custody_plan_params: Some(plan),
                ..CustodyReconcileParamsOverrides::default()
            },
        )),
        expected_recovery_mode: Some(CustodyRecoveryMode::PreserveBindings),
        ..RestoreCrashResumeParamsOverrides::default()
    });
    let payload = build_restore_crash_resume_payload(super::RestoreCrashResumePayloadOverrides {
        reconcile_payload: Some(build_custody_reconcile_payload(
            CustodyReconcilePayloadOverrides {
                stage_key: Some(stage_key),
                expected_input_form: Some(CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
                    blob_version: CustodyBlobVersion::V1,
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    recovery_mode: CustodyRecoveryMode::PreserveBindings,
                    handshake_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    signing_scheme: SignatureSchemeId::MlDsa87,
                    pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                }),
                custodied_input_slots: Some(Vec::new()),
                expected_outcome_form: Some(outcome_form),
                verification_expectation: Some(
                    CustodyReconcileVerificationExpectation::Unconstrained,
                ),
                ..CustodyReconcilePayloadOverrides::default()
            },
        )),
    });
    // Act
    let result = block_on_ready(resume_interrupted_root_restore(deps, params, payload));

    // Assert
    assert!(matches!(
        result,
        Err(IdentityLifecycleError::IdempotencyStore(_))
    ));
} // crash_resume_propagates_idempotency_store_error_unchanged

/// Covers: `SI-15`, `XA-03`, `IW-05`, `BRANCH-CRASH-RESUME-SUCCESS`
/// Contract: when `reconcile_custody` replays a settled `RecoverRootFromHolderSeed` record, `resume_interrupted_root_restore` advances to `RestoreFsmState::ActiveSignerAudit` and computes `BackupStatus::Verified` on `PreserveBindings` and `BackupStatus::StaleNeedsRebackup(PqAnchorRotated)` on `ExplicitRotation`.
/// Arrange: wired `CustodyReconcileDeps` whose idempotency store is pre-seeded with a settled `OutputProducts` record under `stage_key`, and two `RestoreCrashResumeParams` fixtures for `PreserveBindings` and `ExplicitRotation`.
/// Act: invoke `resume_interrupted_root_restore` for both `PreserveBindings` and `ExplicitRotation`.
/// Assert: both return `Ok(RestoreCrashResumeOutput)` carrying `AlreadySettledReplay`, `RestoreFsmState::ActiveSignerAudit`, and the exact expected `BackupStatus`.
#[test]
fn crash_resume_replays_settled_record_and_transitions_backup_status() {
    // Arrange
    let deps_owned = wire_reconcile_deps();
    let deps = build_restore_crash_resume_deps(&deps_owned, RestoreCrashResumeDepsOverrides);
    let plan = recover_root_plan_params();
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .unwrap_or_else(|_| unreachable!());
    let outcome_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            },
        })
        .unwrap_or_else(|_| unreachable!());
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let reconcile_params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(plan),
        ..CustodyReconcileParamsOverrides::default()
    });
    let composite_fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
        digest_key: b"restore-fsm.test.crash-resume.key",
        customization: b"CT-RESTORE-CRASH-RESUME-TEST-V1",
        public_input_bytes: b"settled-recover-root-payload",
        secret_digests: &[],
    })
    .unwrap_or_else(|_| unreachable!());
    let fp_slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 64_usize,
    };
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: fp_slot_form,
        slot_digest: composite_fp.keyed_digest(),
    })
    .unwrap_or_else(|_| unreachable!());
    let input_fingerprint =
        InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
            composite_fingerprint: composite_fp,
            slots: vec![fp_slot],
        })
        .unwrap_or_else(|_| unreachable!());
    let acquire_out = block_on_ready(call_idempotency_store(
        &deps_owned.idempotency_store,
        reconcile_params.store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
            },
            operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: stage_key.scope_kind(),
                fingerprint_slots: vec![fp_slot_form],
                custody_slots: Vec::new(),
                deduplication_form: None,
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::AcquireStageLease {
                    scope_kind: stage_key.scope_kind(),
                    fingerprint_slots: vec![fp_slot_form],
                    custody_slots: Vec::new(),
                    deduplication_form: None,
                    expected_outcome_form: outcome_form.clone(),
                },
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint,
                        single_use_custody_inputs: Vec::new(),
                        deduplication_identity: None,
                        expected_outcome_form: outcome_form.clone(),
                    },
                )),
            },
        },
    ))
    .unwrap_or_else(|_| unreachable!());
    let active_token = match acquire_out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
            StageLeaseAcquisitionDecision::SettledReplay(_) => unreachable!(),
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => unreachable!(),
    };
    let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0_u16,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: vec![0xAA_u8, 0xBB_u8],
    })
    .unwrap_or_else(|_| unreachable!());
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: active_token,
        settled_at_unix_millis: stage_key.issued_at_unix_millis(),
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .unwrap_or_else(|_| unreachable!());
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: reconcile_params
                .store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key,
            input_fingerprint: composite_fp,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .unwrap_or_else(|_| unreachable!());
    let _settled = block_on_ready(call_idempotency_store(
        &deps_owned.idempotency_store,
        reconcile_params.store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_form.clone(),
                observed_fact_kind: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: outcome_form.clone(),
                    observed_fact_kind: None,
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: active_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    ))
    .unwrap_or_else(|_| unreachable!());
    let expected_input_form = CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        recovery_mode: CustodyRecoveryMode::PreserveBindings,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        signing_scheme: SignatureSchemeId::MlDsa87,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    };
    let make_payload = || {
        build_restore_crash_resume_payload(super::RestoreCrashResumePayloadOverrides {
            reconcile_payload: Some(build_custody_reconcile_payload(
                CustodyReconcilePayloadOverrides {
                    run_key: Some(run_key),
                    stage_key: Some(stage_key),
                    expected_input_form: Some(expected_input_form.clone()),
                    custodied_input_slots: Some(Vec::new()),
                    expected_outcome_form: Some(outcome_form.clone()),
                    verification_expectation: Some(
                        CustodyReconcileVerificationExpectation::Unconstrained,
                    ),
                    ..CustodyReconcilePayloadOverrides::default()
                },
            )),
        })
    };
    let preserve_params = build_restore_crash_resume_params(RestoreCrashResumeParamsOverrides {
        reconcile_params: Some(reconcile_params.clone()),
        expected_recovery_mode: Some(CustodyRecoveryMode::PreserveBindings),
        ..RestoreCrashResumeParamsOverrides::default()
    });
    let rotate_params = build_restore_crash_resume_params(RestoreCrashResumeParamsOverrides {
        reconcile_params: Some(reconcile_params),
        expected_recovery_mode: Some(CustodyRecoveryMode::ExplicitRotation),
        ..RestoreCrashResumeParamsOverrides::default()
    });

    // Act
    let preserve_out = block_on_ready(resume_interrupted_root_restore(
        deps,
        preserve_params,
        make_payload(),
    ));
    let rotate_out = block_on_ready(resume_interrupted_root_restore(
        deps,
        rotate_params,
        make_payload(),
    ));

    // Assert
    let ok_preserve = match preserve_out {
        Ok(out) => out,
        Err(err) => panic!("expected Ok PreserveBindings replay, got {err}"),
    };
    let ok_rotate = match rotate_out {
        Ok(out) => out,
        Err(err) => panic!("expected Ok ExplicitRotation replay, got {err}"),
    };
    assert!(matches!(
        ok_preserve.outcome,
        RestoreCrashResumeOutcome::AlreadySettledReplay(_)
    ));
    assert_eq!(ok_preserve.final_state, RestoreFsmState::ActiveSignerAudit);
    assert_eq!(ok_preserve.resulting_backup_status, BackupStatus::Verified);
    assert!(matches!(
        ok_rotate.outcome,
        RestoreCrashResumeOutcome::AlreadySettledReplay(_)
    ));
    assert_eq!(ok_rotate.final_state, RestoreFsmState::ActiveSignerAudit);
    assert_eq!(
        ok_rotate.resulting_backup_status,
        BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)
    );
} // crash_resume_replays_settled_record_and_transitions_backup_status
