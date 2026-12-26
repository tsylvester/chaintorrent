//! Unit tests for `IRedirectPort::invoke` `Fresh` store-acquire mapping, replay/mismatch/replayed-failure handling, unexpected store arms, and post-custody crash states.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    InputFingerprintRecord, InputFingerprintSlot, InputFingerprintSlotConstructorParams,
    InputFingerprintSlotForm, SingleSlotInputFingerprintParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    PostCustodyEmittedOutputRefusalParams, PreCustodyMemberErrorParams,
    PreCustodyRefusalErrorParams,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, SettleStageOutcomeRequest, StageLeaseRenewedResponse,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParamsOverrides, TransitionSubstituteStatePayloadOverrides,
    build_idempotency_store_port_substitute, build_transition_substitute_state_params,
    build_transition_substitute_state_payload,
};

use crate::declaration::{RedirectBackupPolicy, RedirectConsentInput, RedirectOperationKind};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPostCustodyDisposition,
    RedirectPostCustodyMemberErrorParams, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams,
    RedirectReplayDisposition, RedirectReplayedFailureParams,
};
use crate::port::{IRedirectPort, RedirectPortParams};

use super::test::{
    make_execution_key, make_presence_nonce, make_user_fresh_payload, make_user_plan, poll_ready,
};
use super::*;

struct UnexpectedArmStorePort;

impl IIdempotencyStorePort for UnexpectedArmStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        Box::pin(async move {
            let stage_key = match payload.input {
                IdempotencyStoreInput::AcquireStageLease(req) => req.stage_key,
                IdempotencyStoreInput::ResumeStageByKey(req) => req.stage_key,
                IdempotencyStoreInput::RenewStageLease(req) => req.stage_key,
                IdempotencyStoreInput::SettleStageOutcome(req) => req.outcome_record.stage_key(),
                IdempotencyStoreInput::ClaimSingleUseOutputs(req) => req.stage_key,
                IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => {
                    return Err(IdempotencyStoreError::from_pre_custody_refusal(
                        PreCustodyRefusalErrorParams {
                            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                                identifier: IdempotencyStoreIdentifier::Redb,
                            },
                            unconsumed_single_use_slots: Vec::new(),
                        },
                    ));
                }
            };
            Ok(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
                StageLeaseRenewedResponse {
                    output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
                        namespace: params.plan_params.namespace().clone(),
                        scope_kind: stage_key.scope_kind(),
                    },
                    stage_key,
                    active_fencing_token: FencingToken::initial(),
                    renewed_at_unix_millis: 1_700_000_000_000,
                    lease_expires_at_unix_millis: 1_700_000_005_000,
                },
            )))
        })
    }
}

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-INVOKE-FRESH-STORE-ACQUIRE-REFUSED-OR-REPLAYED@v3
/// Contract: AcquireStageLease handles SettledReplay, KeyPayloadMismatch (with single-use recovery), LiveLeaseConflict (with single-use recovery), ReplayedFailure, pre-custody/post-custody store errors, and unexpected store output arms accurately.
/// Arrange: substitutes wired to healthy, live-leased, offline, and unexpected-arm store ports, plus a pre-settled ReplayedFailure record.
/// Act: invoke Fresh requests triggering settled replay, mismatch, live-lease conflict, store pre-custody error, replayed failure, and unexpected arm.
/// Assert: replay returns identical RedirectOutput; mismatch, live-lease conflict, and pre-custody store error equal exact outer errors and recover SingleUseWrapper; replayed failure and unexpected arm return exact dispositions with None single-use.
#[test]
fn invoke_fresh_maps_store_acquire_replay_mismatch_replayed_failure_and_store_errors() {
    // Arrange
    let sub = build_redirect_port_substitute(Default::default());
    let key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x41);
    let plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );

    // Act
    let apply_out = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x81, 32),
            },
            None,
        ),
    ))
    .expect("first apply must succeed");

    // 1. SettledReplay on zero-custody SagaGoverned FinalizeRedirect Fresh retry
    let fin_key = make_execution_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x45);
    let fin_plan = make_user_plan(
        RedirectOperationKind::FinalizeRedirect,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let first_fin = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: fin_plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            fin_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::SagaGoverned,
            Some(apply_out.backup_snapshot.clone()),
        ),
    ))
    .expect("first FinalizeRedirect must succeed");
    let replayed = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: fin_plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            fin_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::SagaGoverned,
            Some(apply_out.backup_snapshot.clone()),
        ),
    ))
    .expect("identical zero-custody Fresh retry must replay settled output");

    let mismatch_nonce = make_presence_nonce(0x82, 32);
    let expected_mismatch = make_presence_nonce(0x82, 32);
    let mismatch_err = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: mismatch_nonce,
            },
            None,
        ),
    ))
    .expect_err("distinct payload under same key must refuse with KeyPayloadMismatch");

    // LiveLeaseConflict while an active unsettled lease is held
    let sub_live_lease =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::CrashBeforeHostMutation),
            ..Default::default()
        });
    let conflict_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x46);
    let _ = poll_ready(sub_live_lease.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            conflict_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x86, 32),
            },
            None,
        ),
    ))
    .expect_err("initial CrashBeforeHostMutation holds live unsettled lease");
    let _ = sub_live_lease.transition_service_state(
        TransitionRedirectSubstituteStateParams {
            target_state: RedirectSubstituteState::Healthy,
        },
        TransitionRedirectSubstituteStatePayload,
    );
    let conflict_nonce = make_presence_nonce(0x86, 32);
    let expected_conflict_nonce = make_presence_nonce(0x86, 32);
    let conflict_err = poll_ready(sub_live_lease.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            conflict_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: conflict_nonce,
            },
            None,
        ),
    ))
    .expect_err("live unsettled lease must refuse with LiveLeaseConflict");

    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let _ = store_sub.transition_service_state(
        build_transition_substitute_state_params(TransitionSubstituteStateParamsOverrides {
            target_state: Some(IdempotencyStoreSubstituteState::PreCustodyUnavailable),
        }),
        build_transition_substitute_state_payload(TransitionSubstituteStatePayloadOverrides),
    );
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            store_decl.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: store_decl.clone(),
                port: Arc::new(store_sub.clone()),
            },
        )]),
    };
    let sub_offline_store =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            idempotency_store: Some(store_deps),
            backing_store_substitute: Some(Some(store_sub.clone())),
            ..Default::default()
        });
    let offline_nonce = make_presence_nonce(0x83, 32);
    let expected_offline = make_presence_nonce(0x83, 32);
    let offline_err = poll_ready(sub_offline_store.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x42),
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: offline_nonce,
            },
            None,
        ),
    ))
    .expect_err("offline store must fail pre-effect");

    let _ = store_sub.transition_service_state(
        build_transition_substitute_state_params(TransitionSubstituteStateParamsOverrides {
            target_state: Some(IdempotencyStoreSubstituteState::Healthy),
        }),
        build_transition_substitute_state_payload(TransitionSubstituteStatePayloadOverrides),
    );
    let replayed_key = make_execution_key(ExecutionIdempotencyScopeKind::SagaCompensation, 0x43);
    let stage_key = replayed_key.into_stage_idempotency_key();
    let restore_plan = make_user_plan(
        RedirectOperationKind::CompensateRestore,
        RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
    );
    let mut force_snap_form = apply_out.backup_snapshot.form();
    force_snap_form.backup_policy = RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift;
    let force_snap = crate::declaration::RedirectBackupSnapshot::try_new(
        crate::declaration::RedirectBackupSnapshotConstructorParams {
            form: force_snap_form,
            originating_key: apply_out.backup_snapshot.originating_key(),
            authorizing_principal: apply_out.backup_snapshot.authorizing_principal().clone(),
            scoped_binding: apply_out.backup_snapshot.scoped_binding().clone(),
            loopback_port: apply_out.backup_snapshot.loopback_port(),
            prior_baseline: apply_out.backup_snapshot.prior_baseline().clone(),
            applied_config_root: apply_out.backup_snapshot.applied_config_root().clone(),
        },
    )
    .expect("force snapshot valid");
    let probe_payload = make_user_fresh_payload(
        replayed_key,
        RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
        RedirectConsentInput::SagaGoverned,
        Some(force_snap),
    );
    let store_plan =
        build_redirect_port_substitute_constructor_params(Default::default()).store_plan_params;
    let fp = match &probe_payload.envelope {
        crate::declaration::RedirectInvocationEnvelope::Fresh(input) => input
            .compute_input_fingerprint(crate::declaration::RedirectInputFingerprintParams {
                digest_key: &[0x4D_u8; 32],
                context: b"chaintorrent.redirect-substitute.input-fingerprint.v1",
            })
            .expect("fingerprint should compute"),
        crate::declaration::RedirectInvocationEnvelope::ResumeByKey => unreachable!(),
    };
    let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 512,
        },
        slot_digest: fp.keyed_digest(),
    })
    .expect("slot valid");
    let fp_rec = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: fp,
        slot,
    });
    let obs = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
        observed_at_unix_millis: 1_700_000_000_000,
        observed_fact_bytes: Vec::new(),
    })
    .expect("observed valid");
    let outcome_form =
        crate::reconcile::RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let _ = poll_ready(store_sub.invoke(
        IdempotencyStorePortParams {
            plan_params: store_plan.clone(),
        },
        IdempotencyStorePayload {
            input_form:
                idempotency_store_port::declaration::IdempotencyStoreInputForm::AcquireStageLease {
                    scope_kind: stage_key.scope_kind(),
                    fingerprint_slots: vec![slot.slot_form()],
                    custody_slots: Vec::new(),
                    deduplication_form: None,
                    expected_outcome_form: outcome_form.clone(),
                },
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_rec,
                single_use_custody_inputs: Vec::new(),
                deduplication_identity: None,
                expected_outcome_form: outcome_form,
            })),
        },
    ))
    .expect("acquire for observed setup must succeed");
    let obs_env = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: FencingToken::initial(),
        settled_at_unix_millis: 1_700_000_000_000,
        payload: SettlementOutcomePayload::ObservedSettlement(obs),
    })
    .expect("obs envelope valid");
    let expected_replayed_outcome = match obs_env.clone().into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(narrowed) => narrowed,
        SettlementOutcomeNarrowing::OutputProducts(_) => unreachable!(),
    };
    let obs_rec = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
        namespace: store_plan.namespace().clone(),
        stage_key,
        input_fingerprint: fp,
        deduplication_identity: None,
        envelope: obs_env,
        output_slot_declarations: Vec::new(),
    })
    .expect("obs record valid");
    let obs_outcome_form =
        idempotency_store_port::declaration::IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            idempotency_store_port::declaration::ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            },
        );
    let _ = poll_ready(store_sub.invoke(
        IdempotencyStorePortParams {
            plan_params: store_plan,
        },
        IdempotencyStorePayload {
            input_form:
                idempotency_store_port::declaration::IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: obs_outcome_form,
                    observed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
                },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: FencingToken::initial(),
                outcome_record: obs_rec,
                single_use_output_custody: Vec::new(),
            })),
        },
    ))
    .expect("settle observed failure must succeed");
    let replayed_err = poll_ready(sub_offline_store.invoke(
        RedirectPortParams {
            plan_params: restore_plan,
            reclaimed_lease_token: None,
        },
        probe_payload,
    ))
    .expect_err("replayed observed failure must return ReplayedFailure");

    let bad_store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            store_decl.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: Arc::new(UnexpectedArmStorePort),
            },
        )]),
    };
    let sub_bad_arm =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            idempotency_store: Some(bad_store_deps),
            backing_store_substitute: Some(None),
            ..Default::default()
        });
    let arm_err = poll_ready(sub_bad_arm.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x44),
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x85, 32),
            },
            None,
        ),
    ))
    .expect_err("unexpected store arm must fail");

    // Assert
    assert_eq!(replayed, first_fin);
    assert_eq!(
        mismatch_err,
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            detail: RedirectLiveRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use: Some(make_presence_nonce(0x82, 32)),
        })
    );
    assert_eq!(
        mismatch_err.into_unconsumed_single_use(),
        Some(expected_mismatch)
    );
    assert_eq!(
        conflict_err,
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
            unconsumed_single_use: Some(make_presence_nonce(0x86, 32)),
        })
    );
    assert_eq!(
        conflict_err.into_unconsumed_single_use(),
        Some(expected_conflict_nonce)
    );

    let expected_offline_store_err = || {
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(
                IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        })
    };
    assert_eq!(
        offline_err,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(RedirectSubstituteMemberError::StoreOperationFailed(
                Box::new(expected_offline_store_err()),
            )),
            unconsumed_single_use: Some(make_presence_nonce(0x83, 32)),
        })
    );
    let Some(RedirectSubstituteMemberError::StoreOperationFailed(actual_offline_store_err)) =
        offline_err.downcast_member_source::<RedirectSubstituteMemberError>()
    else {
        panic!("expected StoreOperationFailed member source");
    };
    assert_eq!(
        actual_offline_store_err.as_ref(),
        &expected_offline_store_err()
    );
    assert_eq!(
        actual_offline_store_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(
            &IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            }
        )
    );
    assert_eq!(
        offline_err.into_unconsumed_single_use(),
        Some(expected_offline)
    );

    assert_eq!(
        replayed_err,
        RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
            disposition: RedirectReplayDisposition::SettledPostEffectFailure,
            outcome: expected_replayed_outcome,
        })
    );
    assert!(!replayed_err.has_unconsumed_single_use());

    let expected_arm_store_err = || {
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        )
    };
    assert_eq!(
        arm_err,
        RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
            disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(RedirectSubstituteMemberError::StoreOperationFailed(
                Box::new(expected_arm_store_err()),
            )),
        })
    );
    let Some(RedirectSubstituteMemberError::StoreOperationFailed(actual_arm_store_err)) =
        arm_err.downcast_member_source::<RedirectSubstituteMemberError>()
    else {
        panic!("expected StoreOperationFailed member source");
    };
    assert_eq!(actual_arm_store_err.as_ref(), &expected_arm_store_err());
    assert!(!arm_err.has_unconsumed_single_use());
} // invoke_fresh_maps_store_acquire_replay_mismatch_replayed_failure_and_store_errors
