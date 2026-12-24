//! Unit tests for pre-dispatch validation branches of [`super::reconcile_resolution_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, IdempotencyStoreIdentifier,
    MAX_SCAN_BATCH_RECORDS, MAX_SINGLE_USE_CUSTODY_SLOTS, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::acceptance::ResolutionStageCompositionRefusal;
use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageIdentifier, ResolutionStageInputSlot,
    ResolutionStageOperationKind, ResolutionStagePlanParametersConstructorParamsOverrides,
    build_resolution_stage_plan_parameters,
};

use super::interface::{
    MIN_RECONCILE_SCAN_BATCH_LIMIT, ResolutionStageReconcileError, ResolutionStageReconcileTarget,
};
use super::mock::{
    ResolutionStageReconcileDepsOverrides, ResolutionStageReconcileParamsOverrides,
    ResolutionStageReconcilePayloadOverrides, build_resolution_stage_reconcile_deps,
    build_resolution_stage_reconcile_params, build_resolution_stage_reconcile_payload,
};
use super::reconcile_resolution_stage;
use super::test_harness::{
    ScriptedStagePort, ScriptedStorePort, TEST_LAPSED_UNIX_MILLIS, make_deps_with_ports,
    make_exec_key, make_grant_batch_params, make_prefetch_params, make_saga_run_key, poll_ready,
};

/// Covers: XA-03@v2, BRANCH-RECONCILE-UNSELECTED-MEMBER@v2
/// Contract: reconcile_resolution_stage refuses dispatch when params.member_id is absent from deps.resolution_stage_members without calling store or port, emitting an error outcome tracing event inside resolution_stage_reconcile.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort / IResolutionStagePort.
/// Mocked: ScriptedStorePort and ScriptedStagePort with zero scripted responses.
/// Arrange: ResolutionStageReconcileDeps with empty resolution_stage_members, valid params, and armed telemetry_capture::capture::arm.
/// Act: invoke reconcile_resolution_stage and poll to completion.
/// Assert: returns Err(UnselectedMember { member_id: HedgedResolution }), zero store/port calls occurred, and telemetry recorded span resolution_stage_reconcile with duration_millis = 0.
#[test]
fn pre_dispatch_refuses_unselected_member_without_touching_store_or_port() {
    // Arrange
    let capture = arm(ArmCaptureParams {
        targets: vec!["resolution_stage_port::reconcile".to_owned()],
        max_records: 8,
    });
    let store = ScriptedStorePort::new(Vec::new());
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                store.clone(),
                IdempotencyStoreRegisteredMemberOverrides::default(),
            ),
        )])),
    });
    let deps = build_resolution_stage_reconcile_deps(ResolutionStageReconcileDepsOverrides {
        idempotency_store_deps: Some(store_deps),
        resolution_stage_members: Some(BTreeMap::new()),
    });
    let params = make_grant_batch_params("stage.resolution.unselected");
    let payload = build_resolution_stage_reconcile_payload(
        ResolutionStageReconcilePayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(reconcile_resolution_stage(&deps, params, payload));
    let telemetry = capture.finish();

    // Assert
    assert_eq!(
        result,
        Err(ResolutionStageReconcileError::UnselectedMember {
            member_id: ResolutionStageIdentifier::HedgedResolution,
        })
    );
    assert!(store.recorded_ops().is_empty());
    assert!(
        telemetry
            .spans
            .iter()
            .any(|span| span.name == "resolution_stage_reconcile")
    );
    assert_eq!(
        telemetry
            .events
            .last()
            .and_then(|ev| ev.field("duration_millis")),
        Some("0")
    );
} // pre_dispatch_refuses_unselected_member_without_touching_store_or_port

/// Covers: XA-03@v2, BRANCH-RECONCILE-ZERO-TIMESTAMP
/// Contract: reconcile_resolution_stage refuses reconciled_at_unix_millis == 0 ahead of acceptance, store, or port dispatch.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort / IResolutionStagePort.
/// Mocked: ScriptedStorePort and ScriptedStagePort with zero scripted responses.
/// Arrange: registered HedgedResolution member, valid params, and payload with reconciled_at_unix_millis == 0.
/// Act: invoke reconcile_resolution_stage.
/// Assert: returns Err(ZeroReconciliationTimestamp) with zero store or port calls.
#[test]
fn pre_dispatch_refuses_zero_reconciliation_timestamp() {
    // Arrange
    let store = ScriptedStorePort::new(Vec::new());
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store.clone(), stage.clone());
    let params = make_grant_batch_params("stage.resolution.zero_ts");
    let payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(0_u64),
            ..Default::default()
        });

    // Act
    let result = poll_ready(reconcile_resolution_stage(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(ResolutionStageReconcileError::ZeroReconciliationTimestamp)
    );
    assert!(store.recorded_ops().is_empty());
    assert_eq!(stage.call_count(), 0);
} // pre_dispatch_refuses_zero_reconciliation_timestamp

/// Covers: XA-03@v2, PR-10, PR-11, BRANCH-RECONCILE-OPERATION-NOT-RECONCILABLE
/// Contract: reconcile_resolution_stage confines reconciliation strictly to DefaultHedged EnqueueGrantRequestBatch and PrefetchSetMatch, refusing ResolvePackage, SynthesizeOutagePackument, and EvaluateIndependenceHealth in both DefaultHedged and CacheOnly modes.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort / IResolutionStagePort.
/// Mocked: ScriptedStorePort and ScriptedStagePort with zero scripted responses.
/// Arrange: registered HedgedResolution member and table of non-reconcilable (mode, operation) plan parameter pairs.
/// Act: invoke reconcile_resolution_stage for each pair.
/// Assert: every pair returns exact Err(OperationNotReconcilable { operating_mode, operation_kind }) with zero store/port calls.
#[test]
fn pre_dispatch_refuses_non_reconcilable_operations_and_cache_only_mode() {
    // Arrange
    let store = ScriptedStorePort::new(Vec::new());
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store.clone(), stage.clone());
    let cases = [
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::ResolvePackage,
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::SynthesizeOutagePackument,
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
        ),
        (
            ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::ResolvePackage,
        ),
        (
            ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
        ),
    ];

    for (operating_mode, operation_kind) in cases {
        let plan_parameters = build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(operating_mode),
                operation_kind: Some(operation_kind),
                grant_batch_policy: if operating_mode == ResolutionOperatingMode::CacheOnly {
                    Some(None)
                } else {
                    None
                },
                prefetch_policy: if operating_mode == ResolutionOperatingMode::CacheOnly {
                    Some(None)
                } else {
                    None
                },
                admitted_release_set_form: if operating_mode == ResolutionOperatingMode::CacheOnly {
                    Some(None)
                } else {
                    None
                },
                ..Default::default()
            },
        );
        let params =
            build_resolution_stage_reconcile_params(ResolutionStageReconcileParamsOverrides {
                plan_parameters: Some(plan_parameters),
                ..Default::default()
            });
        let payload = build_resolution_stage_reconcile_payload(
            ResolutionStageReconcilePayloadOverrides::default(),
        );

        // Act
        let result = poll_ready(reconcile_resolution_stage(&deps, params, payload));

        // Assert
        assert_eq!(
            result,
            Err(ResolutionStageReconcileError::OperationNotReconcilable {
                operating_mode,
                operation_kind,
            })
        );
    }
    assert!(store.recorded_ops().is_empty());
    assert_eq!(stage.call_count(), 0);
} // pre_dispatch_refuses_non_reconcilable_operations_and_cache_only_mode

/// Covers: XA-03@v2, PR-10, LC-12, BRANCH-RECONCILE-ACCEPTANCE-REFUSED
/// Contract: reconcile_resolution_stage enforces admit_resolution_stage_composition ahead of store or port dispatch and carries the exact ResolutionStageCompositionRefusal unchanged.
/// Boundary: resolution-stage-port::reconcile -> resolution-stage-port::acceptance.
/// Mocked: ScriptedStorePort and ScriptedStagePort with zero scripted responses.
/// Arrange: EnqueueGrantRequestBatch plan parameters paired with a PrefetchSetMatch accepted_input_form causing InputFormOperationMismatch.
/// Act: invoke reconcile_resolution_stage.
/// Assert: returns Err(Acceptance(InputFormOperationMismatch { expected_operation: EnqueueGrantRequestBatch, actual_operation: PrefetchSetMatch, input_slot: SetMatchPrefetch })) with zero store/port calls.
#[test]
fn pre_dispatch_surfaces_acceptance_refusal_unchanged() {
    // Arrange
    let store = ScriptedStorePort::new(Vec::new());
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store.clone(), stage.clone());
    let mut params = make_grant_batch_params("stage.resolution.accept_refuse");
    params.accepted_input_form =
        make_prefetch_params("stage.resolution.accept_refuse").accepted_input_form;
    let payload = build_resolution_stage_reconcile_payload(
        ResolutionStageReconcilePayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(reconcile_resolution_stage(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(ResolutionStageReconcileError::Acceptance(
            ResolutionStageCompositionRefusal::InputFormOperationMismatch {
                expected_operation: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                actual_operation: ResolutionStageOperationKind::PrefetchSetMatch,
                input_slot: ResolutionStageInputSlot::SetMatchPrefetch,
            }
        ))
    );
    assert!(store.recorded_ops().is_empty());
    assert_eq!(stage.call_count(), 0);
} // pre_dispatch_surfaces_acceptance_refusal_unchanged

/// Covers: XA-03@v2, BRANCH-RECONCILE-SCAN-BATCH-LIMIT-OUT-OF-BOUNDS@v2
/// Contract: reconcile_resolution_stage refuses scan_batch_limit == 0 and scan_batch_limit > MAX_SCAN_BATCH_RECORDS ahead of store calls while emitting setting-named tracing event reconcile.scan_batch_limit.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort and ScriptedStagePort with zero scripted responses.
/// Arrange: valid EnqueueGrantRequestBatch params overridden with scan_batch_limit = 0 and MAX_SCAN_BATCH_RECORDS + 1.
/// Act: invoke reconcile_resolution_stage for each out-of-bounds limit under telemetry_capture::capture::arm.
/// Assert: returns exact ScanBatchLimitOutOfBounds errors, zero store/port calls, and telemetry records setting event reconcile.scan_batch_limit.
#[test]
fn pre_dispatch_refuses_out_of_bounds_scan_batch_limit_and_emits_setting_event() {
    // Arrange
    let store = ScriptedStorePort::new(Vec::new());
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store.clone(), stage.clone());
    for bad_limit in [0_u16, MAX_SCAN_BATCH_RECORDS + 1_u16] {
        let capture = arm(ArmCaptureParams {
            targets: vec!["resolution_stage_port::reconcile".to_owned()],
            max_records: 8,
        });
        let mut params = make_grant_batch_params("stage.resolution.bad_limit");
        params.scan_batch_limit = bad_limit;
        let payload = build_resolution_stage_reconcile_payload(
            ResolutionStageReconcilePayloadOverrides::default(),
        );

        // Act
        let result = poll_ready(reconcile_resolution_stage(&deps, params, payload));
        let telemetry = capture.finish();

        // Assert
        assert_eq!(
            result,
            Err(ResolutionStageReconcileError::ScanBatchLimitOutOfBounds {
                actual_limit: bad_limit,
                min_limit: MIN_RECONCILE_SCAN_BATCH_LIMIT,
                max_limit: MAX_SCAN_BATCH_RECORDS,
            })
        );
        assert!(
            telemetry
                .events
                .iter()
                .any(|ev| ev.field("setting") == Some("reconcile.scan_batch_limit"))
        );
    }
    assert!(store.recorded_ops().is_empty());
    assert_eq!(stage.call_count(), 0);
} // pre_dispatch_refuses_out_of_bounds_scan_batch_limit_and_emits_setting_event

/// Covers: XA-03@v2, BRANCH-RECONCILE-EXPECTED-OUTCOME-FORM-OR-VERSION-INVALID
/// Contract: reconcile_resolution_stage refuses non-canonical expected_outcome_form schemas (ObservedSettlement, non-zero slot_index, EncryptedMultiUse, or multi-slot OutputProducts) ahead of store calls.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort and ScriptedStagePort with zero scripted responses.
/// Arrange: valid EnqueueGrantRequestBatch params paired with four unsupported IdempotencyOutcomeRecordForm variants.
/// Act: invoke reconcile_resolution_stage for each unsupported outcome form.
/// Assert: every call returns exact ExpectedOutcomeFormUnsupported carrying the supplied form with zero store/port calls.
#[test]
fn pre_dispatch_refuses_unsupported_expected_outcome_forms() {
    // Arrange
    let store = ScriptedStorePort::new(Vec::new());
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store.clone(), stage.clone());
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let slot_one_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 1_u16,
                    slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                        MultiUseOutputCustodyMode::PublicCanonical,
                    ),
                },
            ),
        });
    let encrypted_slot_zero =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 0_u16,
                    slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                        MultiUseOutputCustodyMode::EncryptedAtRest,
                    ),
                },
            ),
        });
    let two_slot_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![
                    OutcomeOutputSlotDeclaration::try_new(
                        idempotency_store_port::declaration::OutcomeOutputSlotDeclarationConstructorParams {
                            slot_index: 0_u16,
                            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                            single_use_custody_form: None,
                        },
                    )
                    .expect("slot 0 valid"),
                    OutcomeOutputSlotDeclaration::try_new(
                        idempotency_store_port::declaration::OutcomeOutputSlotDeclarationConstructorParams {
                            slot_index: 1_u16,
                            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                            single_use_custody_form: None,
                        },
                    )
                    .expect("slot 1 valid"),
                ],
            },
        })
        .expect("two-slot form valid");

    for bad_form in [
        observed_form,
        slot_one_form,
        encrypted_slot_zero,
        two_slot_form,
    ] {
        let mut params = make_grant_batch_params("stage.resolution.bad_outcome");
        params.expected_outcome_form = bad_form.clone();
        let payload = build_resolution_stage_reconcile_payload(
            ResolutionStageReconcilePayloadOverrides::default(),
        );

        // Act
        let result = poll_ready(reconcile_resolution_stage(&deps, params, payload));

        // Assert
        assert_eq!(
            result,
            Err(
                ResolutionStageReconcileError::ExpectedOutcomeFormUnsupported {
                    expected_outcome_form: Box::new(bad_form),
                }
            )
        );
    }
    assert!(store.recorded_ops().is_empty());
    assert_eq!(stage.call_count(), 0);
} // pre_dispatch_refuses_unsupported_expected_outcome_forms

/// Covers: XA-03@v2, PR-10, PR-11, LC-12, BRANCH-RECONCILE-SINGLE-KEY-CUSTODY-SLOTS-INVALID@v2
/// Contract: reconcile_resolution_stage refuses SingleStageKey targets whose custodied_input_slots exceed MAX_SINGLE_USE_CUSTODY_SLOTS (emitting declaration.max_single_use_custody_slots) or disagree with accepted_input_form (non-empty slot on PrefetchSetMatch, or wrong intent/slot form on EnqueueGrantRequestBatch).
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort and ScriptedStagePort with zero scripted responses.
/// Arrange: SingleStageKey payloads carrying 17 slots (exceeding 16), a wrong PQ signed-intent slot for an EVM grant batch, a DeploymentAllocation slot for an EVM grant batch, and a non-empty slot for PrefetchSetMatch.
/// Act: invoke reconcile_resolution_stage for each case under telemetry_capture::capture::arm.
/// Assert: oversize count returns CustodiedSlotCountExceedsMaximum and emits declaration.max_single_use_custody_slots; incompatible slots return exact IncompatibleCustodiedSlot errors with zero store/port calls.
#[test]
fn pre_dispatch_refuses_oversized_or_incompatible_single_key_custody_slots() {
    // Arrange
    let store = ScriptedStorePort::new(Vec::new());
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store.clone(), stage.clone());
    let stage_key = make_exec_key(0x21, TEST_LAPSED_UNIX_MILLIS - 1_000);

    // Case 1: > MAX_SINGLE_USE_CUSTODY_SLOTS
    let capture = arm(ArmCaptureParams {
        targets: vec!["resolution_stage_port::reconcile".to_owned()],
        max_records: 8,
    });
    let grant_params = make_grant_batch_params("stage.resolution.slots_oversize");
    let oversize_payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: vec![
                    SingleUseCustodySlotForm::SignedIntent(
                        SignedIntentFormDescriptor::EvmEip712
                    );
                    MAX_SINGLE_USE_CUSTODY_SLOTS + 1
                ],
            }),
        });

    // Act
    let oversize_res = poll_ready(reconcile_resolution_stage(
        &deps,
        grant_params.clone(),
        oversize_payload,
    ));
    let telemetry = capture.finish();

    // Assert
    assert_eq!(
        oversize_res,
        Err(
            ResolutionStageReconcileError::CustodiedSlotCountExceedsMaximum {
                actual_count: MAX_SINGLE_USE_CUSTODY_SLOTS + 1,
                max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
            }
        )
    );
    assert!(
        telemetry
            .events
            .iter()
            .any(|ev| ev.field("setting") == Some("declaration.max_single_use_custody_slots"))
    );

    // Case 2: Wrong SignedIntent form at index 1 for EVM EnqueueGrantRequestBatch
    let wrong_intent_payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: vec![
                    SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
                    SingleUseCustodySlotForm::SignedIntent(
                        SignedIntentFormDescriptor::PqNativeMlDsa87,
                    ),
                ],
            }),
        });
    let wrong_intent_res = poll_ready(reconcile_resolution_stage(
        &deps,
        grant_params.clone(),
        wrong_intent_payload,
    ));
    assert_eq!(
        wrong_intent_res,
        Err(ResolutionStageReconcileError::IncompatibleCustodiedSlot {
            slot_index: 1,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            slot_form: SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::PqNativeMlDsa87
            ),
        })
    );

    // Case 3: Non-intent slot on EnqueueGrantRequestBatch
    let non_intent_payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: vec![SingleUseCustodySlotForm::DeploymentAllocation(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )],
            }),
        });
    let non_intent_res = poll_ready(reconcile_resolution_stage(
        &deps,
        grant_params,
        non_intent_payload,
    ));
    assert_eq!(
        non_intent_res,
        Err(ResolutionStageReconcileError::IncompatibleCustodiedSlot {
            slot_index: 0,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            slot_form: SingleUseCustodySlotForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64
            ),
        })
    );

    // Case 4: Any slot on PrefetchSetMatch
    let prefetch_params = make_prefetch_params("stage.resolution.prefetch_slot");
    let prefetch_slot_payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
            }),
        });
    let prefetch_slot_res = poll_ready(reconcile_resolution_stage(
        &deps,
        prefetch_params,
        prefetch_slot_payload,
    ));
    assert_eq!(
        prefetch_slot_res,
        Err(ResolutionStageReconcileError::IncompatibleCustodiedSlot {
            slot_index: 0,
            operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
            slot_form: SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712
            ),
        })
    );
    assert!(store.recorded_ops().is_empty());
    assert_eq!(stage.call_count(), 0);
} // pre_dispatch_refuses_oversized_or_incompatible_single_key_custody_slots
