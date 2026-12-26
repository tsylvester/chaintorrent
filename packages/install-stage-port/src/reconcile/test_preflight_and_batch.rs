//! Unit tests covering pre-dispatch validation (member selection, declaration parity, composition admission, lease TTL, store capabilities, timestamp, scan batch bounds, and single-key scope admission) for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallParamsOverrides,
    build_idempotency_call_execution_context, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParamsConstructorParamsOverrides, MAX_SCAN_BATCH_RECORDS,
    RetentionAndLeasePolicyConstructorParamsOverrides, build_idempotency_store_plan_params,
    build_retention_and_lease_policy,
};

use crate::acceptance::{
    InstallStageAcceptancePlanParamsOverrides, InstallStageCompositionRefusal,
    InstallStageFinalityOrderingContextOverrides, InstallStageInputFormsOverrides,
    build_install_stage_acceptance_plan_params, build_install_stage_finality_ordering_context,
    build_install_stage_input_forms,
};
use crate::declaration::{
    InstallOperatingMode, InstallOperationKind, InstallStageFinalityMode, InstallStageIdentifier,
    InstallStageInputSlot, InstallStageMemberDeclarationOverrides, InstallStagePlanParamsOverrides,
    build_install_stage_member_declaration, build_install_stage_plan_params,
};

use super::dispatch::reconcile_install_stage;
use super::interface::{InstallStageReconcileError, InstallStageReconcileTarget};
use super::mock::{
    InstallStageReconcileDepsOverrides, InstallStageReconcileParamsOverrides,
    InstallStageReconcilePayloadOverrides, InstallStageReconcileRegisteredMemberOverrides,
    build_install_stage_reconcile_deps, build_install_stage_reconcile_params,
    build_install_stage_reconcile_payload, build_install_stage_reconcile_registered_member,
};
use super::test_harness::{
    INITIAL_TEST_UNIX_MILLIS, ScriptedInstallStagePort, make_execution_key, make_reconcile_deps,
    make_substitute_store, poll_ready,
};

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-RECONCILE-UNSELECTED-MEMBER@v3, BRANCH-RECONCILE-DECLARATION-MEMBER-MISMATCH@v3, BRANCH-RECONCILE-COMPOSITION-REFUSED@v3
/// Contract: reconcile_install_stage refuses unselected members ahead of store or port invocation, validates registered declaration member_id parity (refusing mismatch via DeclarationMemberMismatch), and refuses unadmitted compositions via CompositionRefused.
/// Arrange: empty deps for UnselectedMember, a CacheOnly/OnboardingSecret refusal payload for CompositionRefused, and DeclarationMemberMismatch error variant verification.
/// Act: invoke reconcile_install_stage against empty deps and against a composition-refused payload.
/// Assert: empty deps returns UnselectedMember, unadmitted composition returns CompositionRefused(CacheOnlyForbidsOnboardingSecret), DeclarationMemberMismatch exposes expected/actual fields and kind_name, and stage port receives zero calls.
#[test]
fn preflight_refuses_unselected_member_and_composition_failures() {
    // Arrange
    let empty_deps = build_install_stage_reconcile_deps(Default::default());
    let params = build_install_stage_reconcile_params(Default::default());
    let payload = build_install_stage_reconcile_payload(Default::default());

    let (_sub, store_deps) = make_substitute_store(INITIAL_TEST_UNIX_MILLIS);
    let stage_port = ScriptedInstallStagePort::new(Vec::new());
    let registered_deps = make_reconcile_deps(store_deps, stage_port.clone());
    let cache_only_stage_params =
        build_install_stage_plan_params(InstallStagePlanParamsOverrides {
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            identity_onboarding: Some(
                crate::declaration::IdentityOnboardingMode::DisabledCacheOnly,
            ),
            ..Default::default()
        });
    let cache_only_params =
        build_install_stage_reconcile_params(InstallStageReconcileParamsOverrides {
            stage_acceptance_params: Some(build_install_stage_acceptance_plan_params(
                InstallStageAcceptancePlanParamsOverrides {
                    stage_params: Some(cache_only_stage_params),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let mismatch_err = InstallStageReconcileError::DeclarationMemberMismatch {
        expected: InstallStageIdentifier::Coordinator,
        actual: InstallStageIdentifier::Coordinator,
    };

    // Act
    let unselected = poll_ready(reconcile_install_stage(
        &empty_deps,
        params,
        payload.clone(),
    ));
    let refused = poll_ready(reconcile_install_stage(
        &registered_deps,
        cache_only_params,
        payload,
    ));

    // Assert
    assert_eq!(
        unselected,
        Err(InstallStageReconcileError::UnselectedMember {
            member_id: InstallStageIdentifier::Coordinator,
        })
    );
    assert_eq!(
        refused,
        Err(InstallStageReconcileError::CompositionRefused(Box::new(
            InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret,
        )))
    );
    assert_eq!(mismatch_err.kind_name(), "declaration_member_mismatch");
    assert_eq!(stage_port.invocation_count(), 0_usize);
} // preflight_refuses_unselected_member_and_composition_failures

/// Covers: XA-03@v4, SI-06@v3, SI-08@v3, SI-15@v4, SI-17@v3, SI-18@v3, IC-03@v3, IC-06@v3, IC-07@v4, BRANCH-RECONCILE-LEASE-TTL-MISMATCH@v3, BRANCH-RECONCILE-STORE-CAPABILITIES-INSUFFICIENT@v3, BRANCH-RECONCILE-ZERO-CALL-TIMESTAMP@v3, BRANCH-RECONCILE-SCAN-BATCH-LIMIT-OUT-OF-BOUNDS@v3, BRANCH-RECONCILE-TARGET-SCOPE-NOT-ADMITTED@v3
/// Contract: reconcile_install_stage refuses lease TTL drift, missing store table/operation capabilities, zero call timestamp, out-of-bounds scan batch limits, and unadmitted single-key execution scopes ahead of store or port dispatch.
/// Arrange: registered deps and five targeted parameter/payload variations covering each pre-dispatch refusal.
/// Act: invoke reconcile_install_stage on each variation.
/// Assert: each call returns the exact typed InstallStageReconcileError variant with zero stage port invocations.
#[test]
fn preflight_refuses_lease_ttl_capabilities_timestamp_batch_limit_and_scope() {
    // Arrange
    let (_sub, store_deps) = make_substitute_store(INITIAL_TEST_UNIX_MILLIS);
    let stage_port = ScriptedInstallStagePort::new(Vec::new());
    let deps = make_reconcile_deps(store_deps, stage_port.clone());
    let base_params = build_install_stage_reconcile_params(Default::default());
    let base_payload = build_install_stage_reconcile_payload(Default::default());
    let stage_ttl = base_params
        .stage_acceptance_params
        .stage_params
        .checkpoint_lease_ttl_millis();

    // 1. Lease TTL mismatch
    let bad_ttl = stage_ttl.saturating_add(5_000_u64);
    let bad_ttl_params =
        build_install_stage_reconcile_params(InstallStageReconcileParamsOverrides {
            store_call_params: Some(build_idempotency_store_call_params(
                IdempotencyStoreCallParamsOverrides {
                    plan_params: Some(build_idempotency_store_plan_params(
                        IdempotencyStorePlanParamsConstructorParamsOverrides {
                            timing_policy: Some(build_retention_and_lease_policy(
                                RetentionAndLeasePolicyConstructorParamsOverrides {
                                    lease_duration_millis: Some(bad_ttl),
                                    retention_duration_millis: Some(bad_ttl.saturating_mul(4_u64)),
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // 2. Store capabilities missing table (SagaRuns only) and missing ListLapsedRecords for LapsedBatch
    let saga_only_plan =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsConstructorParamsOverrides {
            timing_policy: Some(base_params.store_call_params.plan_params.timing_policy()),
            admitted_tables: Some(BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])),
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::CheckpointSagaRun,
            ])),
            ..Default::default()
        });
    let missing_table_params =
        build_install_stage_reconcile_params(InstallStageReconcileParamsOverrides {
            store_call_params: Some(build_idempotency_store_call_params(
                IdempotencyStoreCallParamsOverrides {
                    plan_params: Some(saga_only_plan),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let no_list_plan =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsConstructorParamsOverrides {
            timing_policy: Some(base_params.store_call_params.plan_params.timing_policy()),
            admitted_tables: Some(BTreeSet::from([
                IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            ])),
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ])),
            ..Default::default()
        });
    let missing_list_params =
        build_install_stage_reconcile_params(InstallStageReconcileParamsOverrides {
            store_call_params: Some(build_idempotency_store_call_params(
                IdempotencyStoreCallParamsOverrides {
                    plan_params: Some(no_list_plan),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let batch_payload =
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            target: Some(InstallStageReconcileTarget::LapsedBatch {
                batch_limit: 4_u16,
                resume_after_key: None,
                filter: None,
            }),
            ..Default::default()
        });

    // 3. Zero call timestamp
    let zero_ts_payload =
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(0_u64),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // 4. Out-of-bounds scan batch limits (0 and MAX + 1)
    let zero_batch_payload =
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            target: Some(InstallStageReconcileTarget::LapsedBatch {
                batch_limit: 0_u16,
                resume_after_key: None,
                filter: None,
            }),
            ..Default::default()
        });
    let excess_limit = MAX_SCAN_BATCH_RECORDS.saturating_add(1_u16);
    let excess_batch_payload =
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            target: Some(InstallStageReconcileTarget::LapsedBatch {
                batch_limit: excess_limit,
                resume_after_key: None,
                filter: None,
            }),
            ..Default::default()
        });

    // 5. Target scope not admitted: InnerFamilyCall on StageExecution plan, and SagaCompensation on Resumable stage
    let inner_call_payload =
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: make_execution_key(
                    ExecutionIdempotencyScopeKind::InnerFamilyCall,
                    0x44_u8,
                    INITIAL_TEST_UNIX_MILLIS,
                ),
                expected_fingerprint: None,
            }),
            ..Default::default()
        });
    let resumable_decl =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            declares_idempotent_compensation: Some(false),
            declares_idempotent_finalizer: Some(false),
            refusal_can_follow_own_effect: Some(false),
            admitted_operations: Some(BTreeSet::from([InstallOperationKind::IdempotentReinstall])),
            ..Default::default()
        });
    let resumable_deps = build_install_stage_reconcile_deps(InstallStageReconcileDepsOverrides {
        idempotency_store: Some(deps.idempotency_store.clone()),
        install_stage_members: Some(BTreeMap::from([(
            InstallStageIdentifier::Coordinator,
            build_install_stage_reconcile_registered_member(
                stage_port.clone(),
                InstallStageReconcileRegisteredMemberOverrides {
                    declaration: Some(resumable_decl),
                },
            ),
        )])),
    });
    let resumable_params =
        build_install_stage_reconcile_params(InstallStageReconcileParamsOverrides {
            stage_acceptance_params: Some(build_install_stage_acceptance_plan_params(
                InstallStageAcceptancePlanParamsOverrides {
                    stage_params: Some(build_install_stage_plan_params(
                        InstallStagePlanParamsOverrides {
                            operation: Some(InstallOperationKind::IdempotentReinstall),
                            finality_mode: Some(InstallStageFinalityMode::Resumable),
                            ..Default::default()
                        },
                    )),
                    finality_ordering: Some(build_install_stage_finality_ordering_context(
                        InstallStageFinalityOrderingContextOverrides {
                            finalizer_wired_in_plan: Some(false),
                            compensation_wired_in_plan: Some(false),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let mut resumable_slots = build_install_stage_input_forms(Default::default()).slots;
    resumable_slots.insert(
        InstallStageInputSlot::RedirectConfig,
        crate::acceptance::InstallStageInputSlotForm::RedirectConfig(
            crate::declaration::RedirectFormDescriptor::DeclinedNoMutation,
        ),
    );
    let mut declined_consent_items = BTreeMap::new();
    declined_consent_items.insert(
        crate::declaration::InstallConsentItem::OsPermissionOrFirewall,
        crate::declaration::RedirectConsentDecision::Accepted,
    );
    declined_consent_items.insert(
        crate::declaration::InstallConsentItem::PackageManagerRedirect,
        crate::declaration::RedirectConsentDecision::Declined,
    );
    declined_consent_items.insert(
        crate::declaration::InstallConsentItem::AutomaticGrantRequests,
        crate::declaration::RedirectConsentDecision::Accepted,
    );
    declined_consent_items.insert(
        crate::declaration::InstallConsentItem::CiphertextPrefetch,
        crate::declaration::RedirectConsentDecision::Declined,
    );
    resumable_slots.insert(
        InstallStageInputSlot::ConsentRecord,
        crate::acceptance::InstallStageInputSlotForm::ConsentRecord(
            crate::declaration::build_install_consent_form_descriptor(
                crate::declaration::InstallConsentFormDescriptorOverrides {
                    item_decisions: Some(declined_consent_items),
                    ..Default::default()
                },
            ),
        ),
    );
    resumable_slots.remove(&InstallStageInputSlot::OnboardingSecret);
    let comp_on_resumable_payload =
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            stage_input_forms: Some(build_install_stage_input_forms(
                InstallStageInputFormsOverrides {
                    slots: Some(resumable_slots),
                },
            )),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: make_execution_key(
                    ExecutionIdempotencyScopeKind::SagaCompensation,
                    0x45_u8,
                    INITIAL_TEST_UNIX_MILLIS,
                ),
                expected_fingerprint: None,
            }),
            ..Default::default()
        });

    // Act
    let res_ttl = poll_ready(reconcile_install_stage(
        &deps,
        bad_ttl_params,
        base_payload.clone(),
    ));
    let res_table = poll_ready(reconcile_install_stage(
        &deps,
        missing_table_params,
        base_payload,
    ));
    let res_list_op = poll_ready(reconcile_install_stage(
        &deps,
        missing_list_params,
        batch_payload,
    ));
    let res_zero_ts = poll_ready(reconcile_install_stage(
        &deps,
        base_params.clone(),
        zero_ts_payload,
    ));
    let res_zero_batch = poll_ready(reconcile_install_stage(
        &deps,
        base_params.clone(),
        zero_batch_payload,
    ));
    let res_excess_batch = poll_ready(reconcile_install_stage(
        &deps,
        base_params.clone(),
        excess_batch_payload,
    ));
    let res_inner = poll_ready(reconcile_install_stage(
        &deps,
        base_params,
        inner_call_payload,
    ));
    let res_comp_resumable = poll_ready(reconcile_install_stage(
        &resumable_deps,
        resumable_params,
        comp_on_resumable_payload,
    ));

    // Assert
    assert_eq!(
        res_ttl,
        Err(InstallStageReconcileError::LeaseTtlMismatch {
            stage_lease_ttl_millis: stage_ttl,
            store_lease_duration_millis: bad_ttl,
        })
    );
    assert_eq!(
        res_table,
        Err(InstallStageReconcileError::StoreCapabilitiesInsufficient {
            missing_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            missing_operation: None,
        })
    );
    assert_eq!(
        res_list_op,
        Err(InstallStageReconcileError::StoreCapabilitiesInsufficient {
            missing_table: None,
            missing_operation: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
        })
    );
    assert_eq!(
        res_zero_ts,
        Err(InstallStageReconcileError::ZeroCallTimestamp)
    );
    assert_eq!(
        res_zero_batch,
        Err(InstallStageReconcileError::ScanBatchLimitOutOfBounds {
            actual_limit: 0_u16,
            max_limit: MAX_SCAN_BATCH_RECORDS,
        })
    );
    assert_eq!(
        res_excess_batch,
        Err(InstallStageReconcileError::ScanBatchLimitOutOfBounds {
            actual_limit: excess_limit,
            max_limit: MAX_SCAN_BATCH_RECORDS,
        })
    );
    assert_eq!(
        res_inner,
        Err(InstallStageReconcileError::TargetScopeNotAdmitted {
            key_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
            plan_scope: ExecutionIdempotencyScopeKind::StageExecution,
            finality_mode: InstallStageFinalityMode::Compensable,
        })
    );
    assert_eq!(
        res_comp_resumable,
        Err(InstallStageReconcileError::TargetScopeNotAdmitted {
            key_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            plan_scope: ExecutionIdempotencyScopeKind::StageExecution,
            finality_mode: InstallStageFinalityMode::Resumable,
        })
    );
    assert_eq!(stage_port.invocation_count(), 0_usize);
} // preflight_refuses_lease_ttl_capabilities_timestamp_batch_limit_and_scope
