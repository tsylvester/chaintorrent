//! Unit tests for `IRedirectPort::invoke` `Fresh` pre-custody validation, pre-custody faults, and healthy apply/finalize/restore lifecycles.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    build_idempotency_store_port_substitute, build_inspect_substitute_snapshot_params,
    build_inspect_substitute_snapshot_payload,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    MAX_PRESENCE_CONFIRMATION_NONCE_BYTES, MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
    RedirectBackupPolicy, RedirectConsentInput, RedirectDeclarationError,
    RedirectLoopbackPortConstructorParamsOverrides, RedirectOperationKind, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParams, RedirectPresentRootForm, RedirectScope,
    RedirectScopeFormOverrides, RedirectScopedBinding, RedirectScopedBindingForm,
    RedirectSnapshotLifecycleState, RedirectStagePlanParamsOverrides, build_redirect_loopback_port,
    build_redirect_scope_form, build_redirect_stage_plan_params,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
};
use crate::port::{
    IRedirectPort, RedirectPortParams, RedirectPortParamsOverrides, build_redirect_port_params,
};

use super::test::{
    make_execution_key, make_presence_nonce, make_prior_present_baseline, make_user_fresh_payload,
    make_user_plan, poll_ready,
};
use super::*;

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-INVOKE-PORT-PARAMS-OR-ACCEPTANCE-REFUSED@v3
/// Contract: IRedirectPort::invoke rejects reclaimed-lease Fresh envelopes, disallowed execution scopes, and slot-form, acceptance, and input-receipt failures ahead of touching store or host state while returning any SingleUseWrapper intact by move.
/// Arrange: healthy RedirectPortSubstitute over a wired idempotency store, and one Fresh request per row: reclaimed lease token, SagaCompensation key on BackupAndApply, 8-byte presence nonce, unwired compensation, and loopback-port mismatch.
/// Act: invoke IRedirectPort::invoke for each row, then inspect the substitute and store snapshots.
/// Assert: each row's refusal equals the whole expected RedirectError with ReceiptFormRefusal on the exact slot and declaration error and recovers an equal SingleUseWrapper, with zero recorded executions, host configs, stage records, and saga records.
#[test]
fn invoke_fresh_refuses_port_params_and_acceptance_failures_with_single_use_recovery() {
    // Arrange
    let store_sub = build_idempotency_store_port_substitute(Default::default());
    let store_member =
        build_idempotency_store_registered_member(Arc::new(store_sub.clone()), Default::default());
    let sub = build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    store_member.declaration.identifier(),
                    store_member,
                )])),
            },
        )),
        backing_store_substitute: Some(Some(store_sub.clone())),
        ..Default::default()
    });
    let user_plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let unwired_plan = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        scope: Some(RedirectScope::User),
        compensation_wired: Some(false),
        ..Default::default()
    });
    let other_port = build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides {
        port: Some(4_874),
    });
    let other_port_plan = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        scope: Some(RedirectScope::User),
        loopback_port: Some(other_port),
        ..Default::default()
    });
    let cases = [
        (
            "reclaimed lease token on a Fresh envelope",
            build_redirect_port_params(RedirectPortParamsOverrides {
                plan_params: Some(user_plan),
                reclaimed_lease_token: Some(Some(FencingToken::initial())),
            }),
            ExecutionIdempotencyScopeKind::StageExecution,
            0x41_u8,
            24_usize,
            RedirectReceiptSlot::ExecutionIdempotencyScope,
            None,
        ),
        (
            "execution scope disallowed for the operation",
            build_redirect_port_params(RedirectPortParamsOverrides {
                plan_params: Some(user_plan),
                ..Default::default()
            }),
            ExecutionIdempotencyScopeKind::SagaCompensation,
            0x42_u8,
            24_usize,
            RedirectReceiptSlot::ExecutionIdempotencyScope,
            Some(
                RedirectDeclarationError::ExecutionScopeDisallowedForOperation {
                    operation: RedirectOperationKind::BackupAndApply,
                    scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
                },
            ),
        ),
        (
            "presence nonce below the minimum length",
            build_redirect_port_params(RedirectPortParamsOverrides {
                plan_params: Some(user_plan),
                ..Default::default()
            }),
            ExecutionIdempotencyScopeKind::StageExecution,
            0x43_u8,
            8_usize,
            RedirectReceiptSlot::InputConsentNonce,
            Some(RedirectDeclarationError::PresenceNonceLengthOutOfBounds {
                declared_byte_length: 8,
                min_bytes: MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
                max_bytes: MAX_PRESENCE_CONFIRMATION_NONCE_BYTES,
            }),
        ),
        (
            "unwired compensation",
            build_redirect_port_params(RedirectPortParamsOverrides {
                plan_params: Some(unwired_plan),
                ..Default::default()
            }),
            ExecutionIdempotencyScopeKind::StageExecution,
            0x44_u8,
            24_usize,
            RedirectReceiptSlot::InputScopeTarget,
            None,
        ),
        (
            "loopback port disagrees with the plan",
            build_redirect_port_params(RedirectPortParamsOverrides {
                plan_params: Some(other_port_plan),
                ..Default::default()
            }),
            ExecutionIdempotencyScopeKind::StageExecution,
            0x45_u8,
            24_usize,
            RedirectReceiptSlot::InputScopeTarget,
            Some(RedirectDeclarationError::LoopbackPortMismatch {
                expected_port: other_port,
                actual_port: build_redirect_loopback_port(Default::default()),
            }),
        ),
    ];

    // Act
    let mut outcomes = Vec::new();
    for (name, params, scope_kind, seed, nonce_len, expected_slot, declaration_error) in cases {
        let err = poll_ready(sub.invoke(
            params,
            make_user_fresh_payload(
                make_execution_key(scope_kind, seed),
                RedirectBackupPolicy::FailClosedOnConfigDrift,
                RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: make_presence_nonce(seed, nonce_len),
                },
                None,
            ),
        ))
        .expect_err(name);
        outcomes.push((name, err, expected_slot, declaration_error, seed, nonce_len));
    }
    let snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );
    let store_snap = store_sub.inspect_snapshot(
        build_inspect_substitute_snapshot_params(
            InspectSubstituteSnapshotParamsOverrides::default(),
        ),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );

    // Assert
    for (name, err, expected_slot, declaration_error, seed, nonce_len) in outcomes {
        assert_eq!(
            err,
            RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
                disposition: RedirectPreEffectDisposition::ValueRefusal,
                detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot,
                    declaration_error,
                },
                unconsumed_single_use: Some(make_presence_nonce(seed, nonce_len)),
            }),
            "{name}"
        );
        assert_eq!(
            err.into_unconsumed_single_use(),
            Some(make_presence_nonce(seed, nonce_len)),
            "{name}"
        );
    }
    assert_eq!(snap.recorded_execution_count, 0);
    assert!(snap.host_configs.is_empty());
    assert_eq!(store_snap.stage_record_count, 0);
    assert_eq!(store_snap.saga_record_count, 0);
} // invoke_fresh_refuses_port_params_and_acceptance_failures_with_single_use_recovery

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-INVOKE-FRESH-PRE-CUSTODY-FAULT-OR-DRIFT-REFUSED@v3
/// Contract: Fresh invocations refuse PreCustodyHostUnavailable (PreEffectFailure), PreCustodyPermissionDenied (ValueRefusal), and ConfigDriftDetected under FailClosedOnConfigDrift (ValueRefusal) ahead of store custody while returning any SingleUseWrapper intact.
/// Arrange: healthy RedirectPortSubstitute transitioned across PreCustodyHostUnavailable, PreCustodyPermissionDenied, and ConfigDriftDetected.
/// Act: invoke BackupAndApply with a PresenceConfirmed nonce in each fault state.
/// Assert: each refusal equals the expected outer RedirectError and exact downcast RedirectSubstituteMemberError variant with intact SingleUseWrapper and zero recorded executions.
#[test]
fn invoke_fresh_refuses_pre_custody_faults_and_drift_without_consuming_single_use() {
    // Arrange
    let sub = build_redirect_port_substitute(Default::default());
    let plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let cases = [
        (
            RedirectSubstituteState::PreCustodyHostUnavailable,
            RedirectPreEffectDisposition::PreEffectFailure,
            RedirectSubstituteMemberError::HostConfigUnavailable {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
            },
            0x21_u8,
        ),
        (
            RedirectSubstituteState::PreCustodyPermissionDenied,
            RedirectPreEffectDisposition::ValueRefusal,
            RedirectSubstituteMemberError::ConfigPermissionDenied {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
            },
            0x22_u8,
        ),
        (
            RedirectSubstituteState::ConfigDriftDetected,
            RedirectPreEffectDisposition::ValueRefusal,
            RedirectSubstituteMemberError::ExternalConfigDriftDetected {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
                backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
            },
            0x23_u8,
        ),
    ];

    // Act
    let mut outcomes = Vec::new();
    for (state, expected_disp, expected_member, seed) in cases {
        let _ = sub.transition_service_state(
            TransitionRedirectSubstituteStateParams {
                target_state: state,
            },
            TransitionRedirectSubstituteStatePayload,
        );
        let nonce = make_presence_nonce(seed, 32);
        let expected_nonce = make_presence_nonce(seed, 32);
        let err = poll_ready(sub.invoke(
            RedirectPortParams {
                plan_params: plan,
                reclaimed_lease_token: None,
            },
            make_user_fresh_payload(
                make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, seed),
                RedirectBackupPolicy::FailClosedOnConfigDrift,
                RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: nonce,
                },
                None,
            ),
        ))
        .expect_err("pre-custody fault must refuse");
        outcomes.push((err, expected_disp, expected_member, expected_nonce, seed));
    }
    let snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // Assert
    for (err, expected_disp, expected_member, expected_nonce, seed) in outcomes {
        assert_eq!(
            err,
            RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                disposition: expected_disp,
                member_source: Box::new(RedirectSubstituteMemberError::HostConfigUnavailable {
                    operation: RedirectOperationKind::BackupAndApply,
                    scope: RedirectScope::User,
                }),
                unconsumed_single_use: Some(make_presence_nonce(seed, 32)),
            })
        );
        assert_eq!(
            err.downcast_member_source::<RedirectSubstituteMemberError>(),
            Some(&expected_member)
        );
        assert_eq!(err.into_unconsumed_single_use(), Some(expected_nonce));
    }
    assert_eq!(snap.recorded_execution_count, 0);
} // invoke_fresh_refuses_pre_custody_faults_and_drift_without_consuming_single_use

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-INVOKE-FRESH-HEALTHY-APPLY-RESTORE-FINALIZE-AND-SETTLE@v3
/// Contract: Healthy Fresh BackupAndApply -> FinalizeRedirect -> CompensateRestore transitions capture PriorPresent baselines, preserve passthrough counts, support ForceRestoreFromSnapshotOnDrift over external drift, and emit receipt-conformant RedirectOutputs.
/// Arrange: healthy RedirectPortSubstitute seeded with a User PriorPresent baseline carrying 5 passthrough rules.
/// Act: invoke BackupAndApply, FinalizeRedirect, simulate_config_drift, verify FailClosedOnConfigDrift CompensateRestore refuses with single-use recovery, then invoke CompensateRestore under ForceRestoreFromSnapshotOnDrift.
/// Assert: every valid transition passes RedirectOutput::verify_receipt, reaches its lifecycle state (ProvisionalApplied, FinalizedActive, CompensatedRestored), and preserves the apply originating_key and passthrough count 5; apply captures prior_root and writes a different root; FailClosedOnConfigDrift CompensateRestore yields ExternalConfigDriftDetected with intact SingleUseWrapper; and ForceRestoreFromSnapshotOnDrift leaves one present host config at prior_root with passthrough count 5 and drifted_externally cleared.
#[test]
fn invoke_fresh_healthy_lifecycle_apply_finalize_drift_and_force_restore() {
    // Arrange
    let sub = build_redirect_port_substitute(Default::default());
    let root_form = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let (prior_root, prior_baseline) = make_prior_present_baseline(root_form, 0x55, 5);
    let _ = sub
        .seed_host_config(
            SeedRedirectHostConfigParams {
                scope: RedirectScope::User,
                scoped_binding_form: RedirectScopedBindingForm::User,
                prior_config_root_form: root_form,
            },
            SeedRedirectHostConfigPayload {
                scoped_binding: RedirectScopedBinding::User,
                prior_baseline,
            },
        )
        .expect("seed must succeed");

    // Act
    // 1. BackupAndApply
    let apply_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x31);
    let apply_plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let apply_out = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: apply_plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            apply_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x71, 32),
            },
            None,
        ),
    ))
    .expect("BackupAndApply must succeed");

    // 2. FinalizeRedirect
    let fin_key = make_execution_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x32);
    let fin_plan = make_user_plan(
        RedirectOperationKind::FinalizeRedirect,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let fin_out = poll_ready(sub.invoke(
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
    .expect("FinalizeRedirect must succeed");

    // 3. Inject external config drift
    let _ = sub
        .simulate_config_drift(
            SimulateRedirectConfigDriftParams {
                scope: RedirectScope::User,
                scoped_binding_form: RedirectScopedBindingForm::User,
                drifted_root_form: root_form,
                drift_seed: [0xBE_u8; 32],
            },
            SimulateRedirectConfigDriftPayload {
                scoped_binding: RedirectScopedBinding::User,
                replacement_passthrough_count: None,
            },
        )
        .expect("drift simulation must succeed");

    // 4. FailClosedOnConfigDrift CompensateRestore refuses with single-use recovery
    let fail_closed_nonce = make_presence_nonce(0x73, 32);
    let expected_fc_nonce = make_presence_nonce(0x73, 32);
    let fail_closed_err = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: make_user_plan(
                RedirectOperationKind::CompensateRestore,
                RedirectBackupPolicy::FailClosedOnConfigDrift,
            ),
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            make_execution_key(ExecutionIdempotencyScopeKind::SagaCompensation, 0x33),
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: fail_closed_nonce,
            },
            Some(fin_out.backup_snapshot.clone()),
        ),
    ))
    .expect_err("FailClosedOnConfigDrift restore must refuse drifted host");

    // 5. ForceRestoreFromSnapshotOnDrift succeeds and restores prior_root + passthrough count 5
    let mut force_snapshot_form = fin_out.backup_snapshot.form();
    force_snapshot_form.backup_policy = RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift;
    let force_prior_snapshot = crate::declaration::RedirectBackupSnapshot::try_new(
        crate::declaration::RedirectBackupSnapshotConstructorParams {
            form: force_snapshot_form,
            originating_key: fin_out.backup_snapshot.originating_key(),
            authorizing_principal: fin_out.backup_snapshot.authorizing_principal().clone(),
            scoped_binding: fin_out.backup_snapshot.scoped_binding().clone(),
            loopback_port: fin_out.backup_snapshot.loopback_port(),
            prior_baseline: fin_out.backup_snapshot.prior_baseline().clone(),
            applied_config_root: fin_out.backup_snapshot.applied_config_root().clone(),
        },
    )
    .expect("force-restore prior snapshot should construct");
    let restore_out = poll_ready(sub.invoke(
        RedirectPortParams {
            plan_params: make_user_plan(
                RedirectOperationKind::CompensateRestore,
                RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
            ),
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            make_execution_key(ExecutionIdempotencyScopeKind::SagaCompensation, 0x34),
            RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x74, 32),
            },
            Some(force_prior_snapshot),
        ),
    ))
    .expect("ForceRestoreFromSnapshotOnDrift must succeed over drifted host");
    let snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // Assert
    let fail_closed_scope_form = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        backup_policy: Some(RedirectBackupPolicy::FailClosedOnConfigDrift),
        ..Default::default()
    });
    let force_restore_scope_form = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
        ..Default::default()
    });
    let expected_apply =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: RedirectOperationKind::BackupAndApply,
            scope_form: fail_closed_scope_form,
        });
    let apply_view = apply_out
        .verify_receipt(&expected_apply)
        .expect("apply output must pass receipt verification");
    assert_eq!(
        apply_view.backup_snapshot.form.lifecycle_state,
        RedirectSnapshotLifecycleState::ProvisionalApplied
    );
    assert_eq!(
        apply_view.backup_snapshot.prior_config_root,
        Some(prior_root)
    );
    assert_eq!(
        apply_view
            .backup_snapshot
            .preserved_passthrough_count
            .map(|c| c.get()),
        Some(5)
    );
    assert_ne!(apply_view.backup_snapshot.applied_config_root, prior_root);
    assert_eq!(apply_out.backup_snapshot.originating_key(), apply_key);

    let expected_fin =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: RedirectOperationKind::FinalizeRedirect,
            scope_form: fail_closed_scope_form,
        });
    let fin_view = fin_out
        .verify_receipt(&expected_fin)
        .expect("finalize output must pass receipt verification");
    assert_eq!(
        fin_view.backup_snapshot.form.lifecycle_state,
        RedirectSnapshotLifecycleState::FinalizedActive
    );
    assert_eq!(fin_out.backup_snapshot.originating_key(), apply_key);
    assert_eq!(
        fin_view
            .backup_snapshot
            .preserved_passthrough_count
            .map(|c| c.get()),
        Some(5)
    );

    assert_eq!(
        fail_closed_err,
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(RedirectSubstituteMemberError::ExternalConfigDriftDetected {
                operation: RedirectOperationKind::CompensateRestore,
                scope: RedirectScope::User,
                backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
            }),
            unconsumed_single_use: Some(make_presence_nonce(0x73, 32)),
        })
    );
    assert_eq!(
        fail_closed_err.downcast_member_source::<RedirectSubstituteMemberError>(),
        Some(
            &RedirectSubstituteMemberError::ExternalConfigDriftDetected {
                operation: RedirectOperationKind::CompensateRestore,
                scope: RedirectScope::User,
                backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
            }
        )
    );
    assert_eq!(
        fail_closed_err.into_unconsumed_single_use(),
        Some(expected_fc_nonce)
    );

    let expected_restore =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: RedirectOperationKind::CompensateRestore,
            scope_form: force_restore_scope_form,
        });
    let restore_view = restore_out
        .verify_receipt(&expected_restore)
        .expect("restore output must pass receipt verification");
    assert_eq!(
        restore_view.backup_snapshot.form.lifecycle_state,
        RedirectSnapshotLifecycleState::CompensatedRestored
    );
    assert_eq!(restore_out.backup_snapshot.originating_key(), apply_key);
    assert_eq!(
        restore_view
            .backup_snapshot
            .preserved_passthrough_count
            .map(|c| c.get()),
        Some(5)
    );

    assert_eq!(snap.host_configs.len(), 1);
    assert!(snap.host_configs[0].present);
    assert_eq!(snap.host_configs[0].current_config_root, Some(prior_root));
    assert_eq!(snap.host_configs[0].preserved_passthrough_count.get(), 5);
    assert!(!snap.host_configs[0].drifted_externally);
} // invoke_fresh_healthy_lifecycle_apply_finalize_drift_and_force_restore
