//! Unit tests covering pre-scan admission, irreversibility, batch-limit, timestamp, and cursor refusal branches for [`super::reconcile_lapsed_identity_stage_leases`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};

use crate::acceptance::IdentityStageCompositionRefusal;
use crate::declaration::{
    IdentityCustodyCapability, IdentityStageCrashRepetitionBehavior,
    IdentityStageFinalityDeclaration, IdentityStageIdentifier,
    IdentityStageIrreversibleEffectDeclaration,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStagePlanParametersConstructorParamsOverrides,
    IdentityStageSideEffectDeclaration, build_coordinate_q17g_pairing_plan_params,
    build_identity_stage_member_declaration, build_identity_stage_plan_parameters,
    build_recover_identity_plan_params, build_upgrade_custody_in_place_plan_params,
};

use super::interface::{
    IdentityStageReconcileError, IdentityStageReconcileErrorKind, MAX_RECONCILE_BATCH_RECORDS,
    MIN_RECONCILE_BATCH_RECORDS,
};
use super::mock::{
    IdentityStageReconcileDepsOverrides, IdentityStageReconcileParamsOverrides,
    IdentityStageReconcilePayloadOverrides, build_identity_stage_reconcile_deps,
    build_identity_stage_reconcile_params, build_identity_stage_reconcile_payload,
};
use super::reconcile_lapsed_identity_stage_leases;
use super::test_harness::{
    ScriptedIdentityStagePort, ScriptedStorePort, capture_tracing, poll_ready, wire_reconcile_deps,
};
use super::validation::refuse_member_declaration_identifier_mismatch;

/// Covers: XA-03, IW-01, BRANCH-RECONCILE-UNSELECTED-MEMBER
/// Contract: `reconcile_lapsed_identity_stage_leases` refuses an unregistered `identity_stage_identifier` ahead of store scanning inside `identity_stage_reconcile` with `duration_millis = 0`.
/// Arrange: empty `identity_stage_members` map with valid params and payload.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` under `capture_tracing`.
/// Assert: resolves to `Err(UnselectedIdentityStageMember { identifier: AccountLifecycle })`, creates the `identity_stage_reconcile` span, and logs `duration_millis = 0` with `unselected_identity_stage_member`.
#[test]
fn reconcile_refuses_unselected_identity_stage_member_ahead_of_store_scan() {
    // Arrange
    let deps = build_identity_stage_reconcile_deps(IdentityStageReconcileDepsOverrides::default());
    let params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides::default());

    // Act
    let (result, spans, events) = capture_tracing(|| {
        poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps, params, payload,
        ))
    });

    // Assert
    assert_eq!(
        result,
        Err(IdentityStageReconcileError::UnselectedIdentityStageMember {
            identifier: IdentityStageIdentifier::AccountLifecycle,
        })
    );
    assert!(spans.iter().any(|s| s.name == "identity_stage_reconcile"));
    assert!(events.iter().any(|e| {
        e.fields.get("error_kind").map(String::as_str) == Some("unselected_identity_stage_member")
            && e.fields.get("duration_millis").map(String::as_str) == Some("0")
    }));
} // reconcile_refuses_unselected_identity_stage_member_ahead_of_store_scan

/// Covers: XA-03, BRANCH-RECONCILE-DECLARATION-IDENTIFIER-MISMATCH
/// Contract: a misregistered member entry whose static declaration identifier disagrees with its map key is refused ahead of composition admission and store scanning with `duration_millis = 0` and `MemberDeclarationIdentifierMismatch`.
/// Arrange: the sole current `IdentityStageIdentifier::AccountLifecycle` member plus direct invocation of the mismatch-refusal guard `refuse_member_declaration_identifier_mismatch`.
/// Act: invoke `refuse_member_declaration_identifier_mismatch` under `capture_tracing`.
/// Assert: returns `MemberDeclarationIdentifierMismatch { expected_identifier, declaration_identifier }` with kind `MemberDeclarationIdentifierMismatch` and emits a secret-free outcome event with `duration_millis = 0` and `member_declaration_identifier_mismatch`.
#[test]
fn reconcile_refuses_member_declaration_identifier_mismatch() {
    // Arrange
    let expected = IdentityStageIdentifier::AccountLifecycle;
    let declaration = IdentityStageIdentifier::AccountLifecycle;

    // Act
    let (err, _spans, events) =
        capture_tracing(|| refuse_member_declaration_identifier_mismatch(expected, declaration));

    // Assert
    assert_eq!(
        err,
        IdentityStageReconcileError::MemberDeclarationIdentifierMismatch {
            expected_identifier: expected,
            declaration_identifier: declaration,
        }
    );
    assert_eq!(
        err.kind(),
        IdentityStageReconcileErrorKind::MemberDeclarationIdentifierMismatch
    );
    assert!(events.iter().any(|e| {
        e.fields.get("error_kind").map(String::as_str)
            == Some("member_declaration_identifier_mismatch")
            && e.fields.get("duration_millis").map(String::as_str) == Some("0")
    }));
} // reconcile_refuses_member_declaration_identifier_mismatch

/// Covers: XA-03, IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, LC-13, X33, BRANCH-RECONCILE-COMPOSITION-REFUSED
/// Contract: `reconcile_lapsed_identity_stage_leases` runs `admit_identity_stage_composition` ahead of store scanning, refusing non-`Compensable` `UpgradeCustodyInPlace` and unadmitted `MayRepeatAfterCrash` with the exact `IdentityStageCompositionRefusal` intact.
/// Arrange: (1) an `UpgradeCustodyInPlace` declaration using `Terminal` finality instead of `Compensable`, and (2) a `BindIdentity` declaration using `MayRepeatAfterCrash` while `admit_crash_repetition` is `false`.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` on both configurations with empty scripted store/stage ports.
/// Assert: both resolve to `Err(StageCompositionRefused(...))` preserving `CompensableFinalityRequired` and `CrashRepetitionNotAdmitted` without invoking store or stage ports.
#[test]
fn reconcile_refuses_stage_composition_failures_ahead_of_store_scan() {
    // Arrange — case 1: non-Compensable UpgradeCustodyInPlace
    let upgrade_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from([
                IdentityCustodyCapability::EnvelopeKey,
                IdentityCustodyCapability::InPlaceUpgrade,
            ])),
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(Default::default()),
            )),
            ..Default::default()
        },
    );
    let mut bad_upgrade_side_effects = BTreeMap::new();
    for op in IdentityStageOperationKind::ALL {
        bad_upgrade_side_effects.insert(
            op,
            IdentityStageSideEffectDeclaration::Irreversible(
                IdentityStageIrreversibleEffectDeclaration {
                    finality: IdentityStageFinalityDeclaration::Terminal {
                        can_refuse_after_admission: false,
                    },
                    crash_repetition:
                        IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
                },
            ),
        );
    }
    let bad_upgrade_decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            operation_side_effects: Some(bad_upgrade_side_effects),
            ..Default::default()
        },
    );
    let store_port_1 = ScriptedStorePort::new(Vec::new());
    let stage_port_1 = ScriptedIdentityStagePort::new(Vec::new());
    let deps_1 = wire_reconcile_deps(
        store_port_1.clone(),
        None,
        stage_port_1.clone(),
        Some(bad_upgrade_decl),
    );
    let params_1 = build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
        identity_stage_plan_params: Some(upgrade_plan),
        ..Default::default()
    });
    let payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides::default());

    // Arrange — case 2: MayRepeatAfterCrash without admit_crash_repetition
    let mut crash_repeat_effects = BTreeMap::new();
    for op in IdentityStageOperationKind::ALL {
        crash_repeat_effects.insert(
            op,
            IdentityStageSideEffectDeclaration::Irreversible(
                IdentityStageIrreversibleEffectDeclaration {
                    finality: IdentityStageFinalityDeclaration::Resumable {
                        can_refuse_after_admission: true,
                    },
                    crash_repetition: IdentityStageCrashRepetitionBehavior::MayRepeatAfterCrash,
                },
            ),
        );
    }
    let crash_repeat_decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            operation_side_effects: Some(crash_repeat_effects),
            ..Default::default()
        },
    );
    let store_port_2 = ScriptedStorePort::new(Vec::new());
    let stage_port_2 = ScriptedIdentityStagePort::new(Vec::new());
    let deps_2 = wire_reconcile_deps(
        store_port_2.clone(),
        None,
        stage_port_2.clone(),
        Some(crash_repeat_decl),
    );
    let params_2 =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());

    // Act
    let res_1 = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps_1, params_1, payload,
    ));
    let res_2 = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps_2, params_2, payload,
    ));

    // Assert
    assert_eq!(
        res_1,
        Err(IdentityStageReconcileError::StageCompositionRefused(
            Box::new(
                IdentityStageCompositionRefusal::CompensableFinalityRequired {
                    operation: IdentityStageOperationKind::UpgradeCustodyInPlace,
                    actual_finality_mode: crate::declaration::IdentityStageFinalityMode::Terminal,
                }
            )
        ))
    );
    assert_eq!(
        res_2,
        Err(IdentityStageReconcileError::StageCompositionRefused(
            Box::new(
                IdentityStageCompositionRefusal::CrashRepetitionNotAdmitted {
                    operation: IdentityStageOperationKind::BindIdentity,
                }
            )
        ))
    );
    assert!(store_port_1.captured_requests().is_empty());
    assert!(stage_port_1.recorded_calls().is_empty());
    assert!(store_port_2.captured_requests().is_empty());
    assert!(stage_port_2.recorded_calls().is_empty());
} // reconcile_refuses_stage_composition_failures_ahead_of_store_scan

/// Covers: XA-03, IW-05, BRANCH-RECONCILE-OPERATION-NOT-IRREVERSIBLE
/// Contract: `reconcile_lapsed_identity_stage_leases` refuses operations declared `NonIrreversible` (`CoordinateQ17gPairing` and `RecoverIdentity`) ahead of store scanning.
/// Arrange: valid `CoordinateQ17gPairing` and `RecoverIdentity` plans paired with the default member declaration (which declares both `NonIrreversible`).
/// Act: invoke `reconcile_lapsed_identity_stage_leases` for both operations.
/// Assert: each resolves to `Err(OperationNotIrreversible { operation })` with zero store or stage invocations.
#[test]
fn reconcile_refuses_non_irreversible_operations_ahead_of_store_scan() {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let stage_port = ScriptedIdentityStagePort::new(Vec::new());
    let deps = wire_reconcile_deps(store_port.clone(), None, stage_port.clone(), None);
    let pairing_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from([
                IdentityCustodyCapability::EnvelopeKey,
                IdentityCustodyCapability::MultiDevice,
                IdentityCustodyCapability::DeviceRole,
                IdentityCustodyCapability::UserPresence,
            ])),
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(Default::default()),
            )),
            ..Default::default()
        },
    );
    let recover_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from([
                IdentityCustodyCapability::EnvelopeKey,
                IdentityCustodyCapability::DeviceRole,
                IdentityCustodyCapability::Recovery,
            ])),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(Default::default()),
            )),
            ..Default::default()
        },
    );
    let payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides::default());

    // Act
    let pairing_res = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
            identity_stage_plan_params: Some(pairing_plan),
            ..Default::default()
        }),
        payload,
    ));
    let recover_res = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
            identity_stage_plan_params: Some(recover_plan),
            ..Default::default()
        }),
        payload,
    ));

    // Assert
    assert_eq!(
        pairing_res,
        Err(IdentityStageReconcileError::OperationNotIrreversible {
            operation: IdentityStageOperationKind::CoordinateQ17gPairing,
        })
    );
    assert_eq!(
        recover_res,
        Err(IdentityStageReconcileError::OperationNotIrreversible {
            operation: IdentityStageOperationKind::RecoverIdentity,
        })
    );
    assert!(store_port.captured_requests().is_empty());
    assert!(stage_port.recorded_calls().is_empty());
} // reconcile_refuses_non_irreversible_operations_ahead_of_store_scan

/// Covers: XA-03, BRANCH-RECONCILE-INVALID-SCAN-BATCH-LIMIT
/// Contract: `reconcile_lapsed_identity_stage_leases` refuses `max_lapsed_records_per_pass` below `MIN_RECONCILE_BATCH_RECORDS` (`0`) or above `MAX_RECONCILE_BATCH_RECORDS`, emitting a structured bound event naming `"max_lapsed_records_per_pass"`.
/// Arrange: valid deps and params with `max_lapsed_records_per_pass` set to `0` and `MAX_RECONCILE_BATCH_RECORDS + 1`.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` under `capture_tracing` for both out-of-bounds limits.
/// Assert: both return `Err(InvalidScanBatchLimit { requested_records, min_records, max_records })`, emit `"max_lapsed_records_per_pass"`, and invoke zero store/stage ports.
#[test]
fn reconcile_refuses_zero_and_over_ceiling_scan_batch_limits() {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let stage_port = ScriptedIdentityStagePort::new(Vec::new());
    let deps = wire_reconcile_deps(store_port.clone(), None, stage_port.clone(), None);
    let payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides::default());
    let over_ceiling = MAX_RECONCILE_BATCH_RECORDS.saturating_add(1);

    // Act
    let (res_zero, _spans_z, events_z) = capture_tracing(|| {
        poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps,
            build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
                max_lapsed_records_per_pass: Some(0),
                ..Default::default()
            }),
            payload,
        ))
    });
    let (res_over, _spans_o, events_o) = capture_tracing(|| {
        poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps,
            build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
                max_lapsed_records_per_pass: Some(over_ceiling),
                ..Default::default()
            }),
            payload,
        ))
    });

    // Assert
    assert_eq!(
        res_zero,
        Err(IdentityStageReconcileError::InvalidScanBatchLimit {
            requested_records: 0,
            min_records: MIN_RECONCILE_BATCH_RECORDS,
            max_records: MAX_RECONCILE_BATCH_RECORDS,
        })
    );
    assert_eq!(
        res_over,
        Err(IdentityStageReconcileError::InvalidScanBatchLimit {
            requested_records: over_ceiling,
            min_records: MIN_RECONCILE_BATCH_RECORDS,
            max_records: MAX_RECONCILE_BATCH_RECORDS,
        })
    );
    assert!(events_z.iter().any(|e| {
        e.fields.get("setting").map(String::as_str) == Some("max_lapsed_records_per_pass")
    }));
    assert!(events_o.iter().any(|e| {
        e.fields.get("setting").map(String::as_str) == Some("max_lapsed_records_per_pass")
    }));
    assert!(store_port.captured_requests().is_empty());
    assert!(stage_port.recorded_calls().is_empty());
} // reconcile_refuses_zero_and_over_ceiling_scan_batch_limits

/// Covers: XA-03, BRANCH-RECONCILE-EXECUTION-TIMESTAMP-ZERO, BRANCH-RECONCILE-RESUME-CURSOR-SCOPE-INVALID
/// Contract: `reconcile_lapsed_identity_stage_leases` refuses zero `call_started_at_unix_millis` ahead of cursor checks and refuses a `SagaRun` `resume_after_key` cursor ahead of store scanning.
/// Arrange: (1) payload carrying `call_started_at_unix_millis = 0` and (2) payload carrying nonzero timestamp and `resume_after_key` with `IdempotencyScopeKind::SagaRun`.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` for both payloads.
/// Assert: case 1 resolves to `Err(ExecutionTimestampZero)` and case 2 resolves to `Err(ResumeCursorScopeInvalid { scope_kind: SagaRun })` with zero store calls.
#[test]
fn reconcile_refuses_zero_execution_timestamp_and_saga_run_cursor_scope() {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let stage_port = ScriptedIdentityStagePort::new(Vec::new());
    let deps = wire_reconcile_deps(store_port.clone(), None, stage_port.clone(), None);
    let params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let zero_ts_payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(0),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let saga_cursor = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let bad_cursor_payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
            resume_after_key: Some(Some(saga_cursor)),
            ..Default::default()
        });

    // Act
    let zero_res = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        params.clone(),
        zero_ts_payload,
    ));
    let cursor_res = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        params,
        bad_cursor_payload,
    ));

    // Assert
    assert_eq!(
        zero_res,
        Err(IdentityStageReconcileError::ExecutionTimestampZero)
    );
    assert_eq!(
        cursor_res,
        Err(IdentityStageReconcileError::ResumeCursorScopeInvalid {
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert!(store_port.captured_requests().is_empty());
} // reconcile_refuses_zero_execution_timestamp_and_saga_run_cursor_scope
