//! Unit tests covering secret-free `Debug` formatting, canonical closed-set and ordered-record ordering, unselected member refusals, and zero caller clock refusals for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParamsOverrides, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, SingleUseCustodyValue, build_idempotency_namespace,
    build_idempotency_store_plan_params, build_single_use_custody_slot,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreUniversalSlotKind,
    OperationScopedReceiptSlot, PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams,
    ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePayloadOverrides,
    IdempotencyStorePortParams, SettleStageOutcomeRequestOverrides,
    build_acquire_stage_lease_request, build_idempotency_store_payload,
    build_settle_stage_outcome_request,
};

use super::call_idempotency_store;
use super::interface::{
    IdempotencyStoreContractKind, IdempotencyStoreOutputConformanceCheck,
    PrepareRegisteredMemberParams, PrepareRegisteredMemberPayload,
};
use super::mock::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreCallPayloadOverrides,
    IdempotencyStoreContractReportOverrides, IdempotencyStoreContractRunnerParamsOverrides,
    build_idempotency_call_execution_context, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_call_payload,
    build_idempotency_store_contract_report, build_idempotency_store_contract_runner_params,
    build_idempotency_store_contract_runner_payload, build_idempotency_store_registered_member,
    build_prepare_registered_member_params, build_prepare_registered_member_payload,
};
use super::mock_contract_types::block_on_future;

struct CountingNeverCalledPort {
    adapter_secret_marker: &'static str,
    invocations: AtomicUsize,
}

impl IIdempotencyStorePort for CountingNeverCalledPort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let _ = self.adapter_secret_marker;
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let operation_kind = payload.input_form.operation_kind();
        Box::pin(std::future::ready(Err(
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            }),
        )))
    }
}

/// Covers: XA-03, BRANCH-DEBUG-METADATA-AND-FORM-DESCRIPTORS-ONLY
/// Contract: Debug formatting on IdempotencyStoreRegisteredMember, IdempotencyStoreCallDeps, and IdempotencyStoreCallPayload emits declaration metadata and form descriptors alone without leaking adapter state or raw secret bytes.
/// Arrange: an IdempotencyStoreRegisteredMember wrapping a port with a sentinel marker and an IdempotencyStoreCallPayload carrying an ASCII sentinel inside a secret-backed SingleUseCustodySlot.
/// Act: format the registered member, call deps, and call payload via std::fmt::Debug.
/// Assert: member Debug contains "IdempotencyStoreRegisteredMember" and "Redb" and deps Debug contains "IdempotencyStoreCallDeps", "IdempotencyStoreRegisteredMember", and "Redb", both without the adapter marker, and payload Debug contains form descriptors without the secret sentinel bytes.
#[test]
fn debug_formatting_renders_declaration_and_form_descriptors_without_secret_bytes() {
    // Arrange
    let port = Arc::new(CountingNeverCalledPort {
        adapter_secret_marker: "PRIVATE_ADAPTER_HANDLE_91C4",
        invocations: AtomicUsize::new(0),
    });
    let member = build_idempotency_store_registered_member(port, Default::default());
    let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            member.clone(),
        )])),
    });
    let sentinel = b"RAW_SECRET_CUSTODY_BYTES_NEVER_LEAK";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel.len(),
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let secret_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(wrapper)),
    });
    let acquire_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        single_use_custody_inputs: Some(vec![secret_slot]),
        ..Default::default()
    });
    let store_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
            acquire_req,
        ))),
    });
    let payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
        execution_context: None,
        operation_slots: None,
        store_payload: Some(store_payload),
    });

    // Act
    let member_debug = format!("{member:?}");
    let deps_debug = format!("{deps:?}");
    let payload_debug = format!("{payload:?}");

    // Assert
    assert!(member_debug.contains("IdempotencyStoreRegisteredMember"));
    assert!(member_debug.contains("Redb"));
    assert!(!member_debug.contains("PRIVATE_ADAPTER_HANDLE_91C4"));
    assert!(deps_debug.contains("IdempotencyStoreCallDeps"));
    assert!(deps_debug.contains("IdempotencyStoreRegisteredMember"));
    assert!(deps_debug.contains("Redb"));
    assert!(!deps_debug.contains("PRIVATE_ADAPTER_HANDLE_91C4"));
    assert!(payload_debug.contains("IdempotencyStoreCallPayload"));
    assert!(payload_debug.contains("execution_context"));
    assert!(payload_debug.contains("operation_slots"));
    assert!(!payload_debug.contains("RAW_SECRET_CUSTODY_BYTES_NEVER_LEAK"));
} // debug_formatting_renders_declaration_and_form_descriptors_without_secret_bytes

/// Covers: XA-03, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set ALL slices and ordered call/contract structs sort strictly and deterministically in declared variant and field order under Ord and BTreeSet.
/// Arrange: reversed IdempotencyStoreContractKind::ALL and IdempotencyStoreOutputConformanceCheck::ALL slices alongside paired ordered call and contract structs differing in declared fields.
/// Act: compare adjacent ALL members, verify distinct canonical name() spellings, and collect reversed structs and enums into BTreeSet.
/// Assert: ALL slices ascend strictly with unique names, BTreeSet reproduces both ALL slices verbatim, and all struct types order deterministically by fields in declared order.
#[test]
fn closed_sets_and_call_records_preserve_canonical_total_ordering() {
    // Arrange
    let mut reversed_kinds = IdempotencyStoreContractKind::ALL;
    reversed_kinds.reverse();
    let mut reversed_checks = IdempotencyStoreOutputConformanceCheck::ALL;
    reversed_checks.reverse();

    let params_low = build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        identifier: Some(IdempotencyStoreIdentifier::Redb),
        plan_params: Some(build_idempotency_store_plan_params(
            IdempotencyStorePlanParamsOverrides {
                namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
                    namespace: Some("stage.alpha".to_owned()),
                })),
                ..Default::default()
            },
        )),
    });
    let params_high = build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        identifier: Some(IdempotencyStoreIdentifier::Redb),
        plan_params: Some(build_idempotency_store_plan_params(
            IdempotencyStorePlanParamsOverrides {
                namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
                    namespace: Some("stage.omega".to_owned()),
                })),
                ..Default::default()
            },
        )),
    });
    let ctx_low =
        build_idempotency_call_execution_context(IdempotencyCallExecutionContextOverrides {
            run_key: None,
            call_started_at_unix_millis: Some(1_700_000_000_010),
        });
    let ctx_high =
        build_idempotency_call_execution_context(IdempotencyCallExecutionContextOverrides {
            run_key: Some(ctx_low.run_key),
            call_started_at_unix_millis: Some(1_700_000_000_020),
        });
    let runner_params_low = build_idempotency_store_contract_runner_params(
        IdempotencyStoreContractRunnerParamsOverrides {
            seed: Some([0x01_u8; 32]),
            generated_cases_per_operation: Some(2),
        },
    );
    let runner_params_high = build_idempotency_store_contract_runner_params(
        IdempotencyStoreContractRunnerParamsOverrides {
            seed: Some([0x02_u8; 32]),
            generated_cases_per_operation: Some(1),
        },
    );
    let report_low =
        build_idempotency_store_contract_report(IdempotencyStoreContractReportOverrides {
            contract_kind: Some(IdempotencyStoreContractKind::Producer),
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            verified_case_count: Some(10),
        });
    let report_high =
        build_idempotency_store_contract_report(IdempotencyStoreContractReportOverrides {
            contract_kind: Some(IdempotencyStoreContractKind::Consumer),
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            verified_case_count: Some(1),
        });
    let prep_params: PrepareRegisteredMemberParams =
        build_prepare_registered_member_params(Default::default());
    let prep_payload: PrepareRegisteredMemberPayload =
        build_prepare_registered_member_payload(Default::default());
    let runner_payload = build_idempotency_store_contract_runner_payload(Default::default());

    // Act
    let kinds_strictly_ascending = IdempotencyStoreContractKind::ALL
        .windows(2)
        .all(|pair| matches!(pair, [prev, next] if prev < next));
    let checks_strictly_ascending = IdempotencyStoreOutputConformanceCheck::ALL
        .windows(2)
        .all(|pair| matches!(pair, [prev, next] if prev < next));
    let ordered_kinds: Vec<_> = reversed_kinds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_checks: Vec<_> = reversed_checks
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_names: BTreeSet<&'static str> = IdempotencyStoreOutputConformanceCheck::ALL
        .iter()
        .map(|c| c.name())
        .collect();

    // Assert
    assert!(kinds_strictly_ascending);
    assert!(checks_strictly_ascending);
    assert_eq!(
        ordered_kinds.as_slice(),
        IdempotencyStoreContractKind::ALL.as_slice()
    );
    assert_eq!(IdempotencyStoreContractKind::Producer.name(), "producer");
    assert_eq!(IdempotencyStoreContractKind::Consumer.name(), "consumer");
    assert_eq!(
        ordered_checks.as_slice(),
        IdempotencyStoreOutputConformanceCheck::ALL.as_slice()
    );
    assert_eq!(
        check_names.len(),
        IdempotencyStoreOutputConformanceCheck::ALL.len()
    );
    assert!(params_low < params_high);
    assert!(ctx_low < ctx_high);
    assert!(runner_params_low < runner_params_high);
    assert!(report_low < report_high);
    assert_eq!(BTreeSet::from([prep_params, prep_params]).len(), 1);
    assert_eq!(BTreeSet::from([prep_payload, prep_payload]).len(), 1);
    assert_eq!(BTreeSet::from([runner_payload, runner_payload]).len(), 1);
} // closed_sets_and_call_records_preserve_canonical_total_ordering

/// Covers: XA-03, BRANCH-UNSELECTED-MEMBER-IDENTIFIER
/// Contract: call_idempotency_store refuses dispatch when params.identifier is absent from deps.members, returning ValueRefusal UnselectedIdentifier and recovering all unconsumed SingleUseCustodySlots in encounter order across AcquireStageLease, SettleStageOutcome, and non-custody operations.
/// Arrange: empty IdempotencyStoreCallDeps, an AcquireStageLease payload with two SingleUseCustodySlots, a SettleStageOutcome payload with one SingleUseCustodySlot, and a RenewStageLease payload with zero slots.
/// Act: invoke call_idempotency_store on all three payloads.
/// Assert: each call resolves to the exact whole expected UnselectedIdentifier error and recovers every unconsumed SingleUseCustodySlot intact in encounter order by constant-time equality.
#[test]
fn unselected_member_identifier_refuses_pre_custody_and_recovers_single_use_slots() {
    // Arrange
    let empty_deps = build_idempotency_store_call_deps(Default::default());
    let params = build_idempotency_store_call_params(Default::default());

    let slot_a = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        ..Default::default()
    });
    let slot_b = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(2_u16),
        ..Default::default()
    });
    let expected_acq_a = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        ..Default::default()
    });
    let expected_acq_b = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(2_u16),
        ..Default::default()
    });
    let expected_acq_slots = vec![
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(0_u16),
            ..Default::default()
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(2_u16),
            ..Default::default()
        }),
    ];
    let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        single_use_custody_inputs: Some(vec![slot_a, slot_b]),
        ..Default::default()
    });
    let acq_store_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req))),
    });
    let acq_payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
        execution_context: None,
        operation_slots: None,
        store_payload: Some(acq_store_payload),
    });
    let expected_acq_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            unconsumed_single_use_slots: vec![expected_acq_a, expected_acq_b],
        });

    let settle_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(1_u16),
        ..Default::default()
    });
    let expected_settle_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(1_u16),
        ..Default::default()
    });
    let expected_settle_slots = vec![build_single_use_custody_slot(
        SingleUseCustodySlotOverrides {
            slot_index: Some(1_u16),
            ..Default::default()
        },
    )];
    let settle_req = build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
        single_use_output_custody: Some(vec![settle_slot]),
        ..Default::default()
    });
    let settle_store_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
            settle_req,
        ))),
    });
    let settle_payload =
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: None,
            operation_slots: None,
            store_payload: Some(settle_store_payload),
        });
    let expected_settle_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            unconsumed_single_use_slots: vec![expected_settle_slot],
        });

    let renew_payload =
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            }),
            store_payload: None,
        });
    let expected_renew_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            unconsumed_single_use_slots: Vec::new(),
        });

    // Act
    let acq_err = block_on_future(call_idempotency_store(
        &empty_deps,
        params.clone(),
        acq_payload,
    ))
    .expect_err("unselected member must fail");
    let settle_err = block_on_future(call_idempotency_store(
        &empty_deps,
        params.clone(),
        settle_payload,
    ))
    .expect_err("unselected member must fail on settle");
    let renew_err = block_on_future(call_idempotency_store(&empty_deps, params, renew_payload))
        .expect_err("unselected member must fail on renew");

    // Assert
    assert_eq!(acq_err, expected_acq_err);
    assert_eq!(
        acq_err.into_unconsumed_single_use_slots(),
        expected_acq_slots
    );
    assert_eq!(settle_err, expected_settle_err);
    assert_eq!(
        settle_err.into_unconsumed_single_use_slots(),
        expected_settle_slots
    );
    assert_eq!(renew_err, expected_renew_err);
    assert!(renew_err.into_unconsumed_single_use_slots().is_empty());
} // unselected_member_identifier_refuses_pre_custody_and_recovers_single_use_slots

/// Covers: XA-03, BRANCH-ZERO-CALL-START-TIMESTAMP-REFUSAL
/// Contract: call_idempotency_store rejects call_started_at_unix_millis == 0 ahead of acceptance or adapter invocation with TimingWindow ReceiptFormRefusal carrying ZeroGrantOrSettlementTimestamp and intact single-use move recovery.
/// Arrange: a registered CountingNeverCalledPort member, call_started_at_unix_millis == 0, and an AcquireStageLease payload carrying one secret-backed SingleUseCustodySlot.
/// Act: invoke call_idempotency_store and poll the returned future to completion.
/// Assert: the adapter port is invoked 0 times, the whole outer error equals ValueRefusal ReceiptFormRefusal(TimingWindow, Some(ZeroGrantOrSettlementTimestamp)), and the unconsumed SingleUseCustodySlot is recovered intact.
#[test]
fn zero_call_started_at_timestamp_refuses_timing_window_and_recovers_single_use_slots() {
    // Arrange
    let port = Arc::new(CountingNeverCalledPort {
        adapter_secret_marker: "zero_ts_probe",
        invocations: AtomicUsize::new(0),
    });
    let member = build_idempotency_store_registered_member(port.clone(), Default::default());
    let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    });
    let params = build_idempotency_store_call_params(Default::default());
    let slot = build_single_use_custody_slot(Default::default());
    let expected_slot_for_err = build_single_use_custody_slot(Default::default());
    let expected_slot_for_vec = build_single_use_custody_slot(Default::default());
    let req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        single_use_custody_inputs: Some(vec![slot]),
        ..Default::default()
    });
    let store_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(req))),
    });
    let payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                run_key: None,
                call_started_at_unix_millis: Some(0_u64),
            },
        )),
        operation_slots: None,
        store_payload: Some(store_payload),
    });
    let expected_error = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        PreCustodyReceiptRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::Universal {
                        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                    },
                    declaration_error: Some(
                        IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
                    ),
                },
            ),
            unconsumed_single_use_slots: vec![expected_slot_for_err],
        },
    );

    // Act
    let actual_err = block_on_future(call_idempotency_store(&deps, params, payload))
        .expect_err("zero call_started_at_unix_millis must refuse");

    // Assert
    assert_eq!(port.invocations.load(Ordering::SeqCst), 0);
    assert_eq!(actual_err, expected_error);
    assert_eq!(
        actual_err.into_unconsumed_single_use_slots(),
        vec![expected_slot_for_vec]
    );
} // zero_call_started_at_timestamp_refuses_timing_window_and_recovers_single_use_slots
