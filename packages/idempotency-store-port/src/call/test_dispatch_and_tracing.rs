//! Unit tests covering intact port-error propagation (`BRANCH-PORT-ERROR-PROPAGATED-INTACT`) and conformant dispatch (`BRANCH-DISPATCH-AND-OUTPUT-CONFORMANT`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::deployment_identity::build_single_use_deployment_id;

use crate::acceptance::{
    IdempotencyStoreOperationSlotFormsOverrides, build_idempotency_store_operation_slot_forms,
};
use crate::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, ProtocolProductCustodySlotParams,
    SingleUseCustodySlot,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, LeaseLapsedContextOverrides, PreCustodyMemberErrorParams,
    PreCustodyRefusalErrorParams, SampleIdempotencyMemberError,
    SampleIdempotencyMemberErrorOverrides, build_lease_lapsed_context,
    build_sample_idempotency_member_error,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, ExpiredRecordsPurgedResponseOverrides,
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreInput,
    IdempotencyStoreOutput, IdempotencyStorePayload, IdempotencyStorePayloadOverrides,
    IdempotencyStorePortParams, LapsedRecordEntryOverrides, LapsedRecordsListedResponseOverrides,
    StageLeaseAcquisitionDecision, StageLeaseGrantOverrides, StageLeaseOrReplayResponseOverrides,
    build_acquire_stage_lease_request, build_expired_records_purged_response,
    build_idempotency_store_payload, build_lapsed_record_entry,
    build_lapsed_records_listed_response, build_stage_lease_grant,
    build_stage_lease_or_replay_response,
};

use super::call_idempotency_store;
use super::mock::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreCallPayloadOverrides, build_idempotency_call_execution_context,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_call_payload, build_idempotency_store_registered_member,
    mock_call_idempotency_store,
};
use super::mock_contract_types::block_on_future;

enum CannedPortAction {
    MemberSourceFailure { message: &'static str },
    LeaseLapsed { observed_at_unix_millis: u64 },
}

struct CannedErrorPort {
    action: CannedPortAction,
}

impl IIdempotencyStorePort for CannedErrorPort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let operation_kind = payload.input_form.operation_kind();
        let slots = match payload.input {
            IdempotencyStoreInput::AcquireStageLease(req) => req.single_use_custody_inputs,
            IdempotencyStoreInput::SettleStageOutcome(req) => req.single_use_output_custody,
            IdempotencyStoreInput::ResumeStageByKey(_)
            | IdempotencyStoreInput::RenewStageLease(_)
            | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
            | IdempotencyStoreInput::CheckpointSagaRun(_)
            | IdempotencyStoreInput::ListLapsedRecords(_)
            | IdempotencyStoreInput::PurgeExpiredRecords(_) => Vec::new(),
        };
        let err = match &self.action {
            CannedPortAction::MemberSourceFailure { message } => {
                IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(build_sample_idempotency_member_error(
                        SampleIdempotencyMemberErrorOverrides {
                            code: Some(77),
                            detail: Some((*message).to_owned()),
                        },
                    )),
                    unconsumed_single_use_slots: slots,
                })
            }
            CannedPortAction::LeaseLapsed {
                observed_at_unix_millis,
            } => {
                let ctx = build_lease_lapsed_context(LeaseLapsedContextOverrides {
                    observed_at_unix_millis: Some(*observed_at_unix_millis),
                    ..Default::default()
                });
                IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(ctx)),
                    unconsumed_single_use_slots: slots,
                })
            }
        };
        Box::pin(std::future::ready(Err(err)))
    }
}

/// Covers: XA-03, BRANCH-PORT-ERROR-PROPAGATED-INTACT
/// Contract: call_idempotency_store propagates IIdempotencyStorePort::invoke errors verbatim, preserving opaque BoxedMemberError downcasting, LeaseLapsed refusal detail, and single-use recovery.
/// Arrange: one CannedErrorPort returning PreEffectFailure with SampleIdempotencyMemberError and one SingleUseCustodySlot, and one CannedErrorPort returning ValueRefusal LeaseLapsed at observed_at = 1_700_000_020_500 against call_started_at = 1_700_000_020_000.
/// Act: invoke call_idempotency_store directly against the member-source port and against the LeaseLapsed port.
/// Assert: member-source error matches the whole expected error, downcasts SampleIdempotencyMemberError by reference, and recovers the SingleUseCustodySlot; LeaseLapsed error matches verbatim.
#[test]
fn port_error_propagates_intact_with_opaque_source_and_lapsed_lease() {
    // Arrange
    let slot = SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
        slot_index: 0,
        product: CustodyEligibleProtocolProduct::DeploymentAllocation(
            build_single_use_deployment_id(Default::default()),
        ),
    });
    let expected_slot_a =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::DeploymentAllocation(
                build_single_use_deployment_id(Default::default()),
            ),
        });
    let expected_slot_b =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::DeploymentAllocation(
                build_single_use_deployment_id(Default::default()),
            ),
        });
    let expected_member_source =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
            code: Some(77),
            detail: Some("redb-fsync-io".to_owned()),
        });
    let member_err_port = Arc::new(CannedErrorPort {
        action: CannedPortAction::MemberSourceFailure {
            message: "redb-fsync-io",
        },
    });
    let deps_member = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(member_err_port, Default::default()),
        )])),
    });
    let params = build_idempotency_store_call_params(Default::default());
    let req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        single_use_custody_inputs: Some(vec![slot]),
        ..Default::default()
    });
    let payload_member =
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: None,
            operation_slots: None,
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input_form: None,
                    input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(req))),
                },
            )),
        });
    let expected_member_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(expected_member_source.clone()),
            unconsumed_single_use_slots: vec![expected_slot_a],
        });

    let lapsed_port = Arc::new(CannedErrorPort {
        action: CannedPortAction::LeaseLapsed {
            observed_at_unix_millis: 1_700_000_020_500,
        },
    });
    let deps_lapsed = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(lapsed_port, Default::default()),
        )])),
    });
    let payload_lapsed =
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    run_key: None,
                    call_started_at_unix_millis: Some(1_700_000_020_000),
                },
            )),
            operation_slots: Some(build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::RenewStageLease),
                    table_kind: None,
                    slot_forms: None,
                },
            )),
            store_payload: None,
        });
    let expected_lapsed_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                build_lease_lapsed_context(LeaseLapsedContextOverrides {
                    observed_at_unix_millis: Some(1_700_000_020_500),
                    ..Default::default()
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });

    // Act
    let actual_member_err = block_on_future(call_idempotency_store(
        &deps_member,
        params.clone(),
        payload_member,
    ))
    .expect_err("member failure must propagate");
    let actual_lapsed_err =
        block_on_future(call_idempotency_store(&deps_lapsed, params, payload_lapsed))
            .expect_err("lapsed lease error must propagate");

    // Assert
    assert_eq!(actual_member_err, expected_member_err);
    assert_eq!(
        actual_member_err.downcast_member_source::<SampleIdempotencyMemberError>(),
        Some(&expected_member_source)
    );
    assert_eq!(
        actual_member_err
            .source()
            .and_then(|src| src.downcast_ref::<SampleIdempotencyMemberError>()),
        Some(&expected_member_source)
    );
    assert_eq!(
        actual_member_err.into_unconsumed_single_use_slots(),
        vec![expected_slot_b]
    );
    assert_eq!(actual_lapsed_err, expected_lapsed_err);
} // port_error_propagates_intact_with_opaque_source_and_lapsed_lease

struct ConformantDispatchPort;

impl IIdempotencyStorePort for ConformantDispatchPort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let namespace = params.plan_params.namespace().clone();
        match &payload.input_form {
            crate::declaration::IdempotencyStoreInputForm::AcquireStageLease {
                scope_kind,
                custody_slots,
                expected_outcome_form,
                ..
            } => {
                let grant = build_stage_lease_grant(StageLeaseGrantOverrides {
                    previous_lapsed_token: Some(Some(FencingToken::initial())),
                    granted_at_unix_millis: Some(1_700_000_005_250),
                    lease_expires_at_unix_millis: Some(1_700_000_010_250),
                    ..Default::default()
                });
                let out = IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                    build_stage_lease_or_replay_response(StageLeaseOrReplayResponseOverrides {
                        output_form: Some(IdempotencyStoreOutputForm::StageLeaseOrReplay {
                            namespace,
                            scope_kind: *scope_kind,
                            custody_slots: custody_slots.clone(),
                            expected_outcome_form: expected_outcome_form.clone(),
                        }),
                        decision: Some(StageLeaseAcquisitionDecision::LeaseGranted(Box::new(
                            grant,
                        ))),
                    }),
                ));
                Box::pin(std::future::ready(Ok(out)))
            }
            crate::declaration::IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind,
                max_records,
            } => {
                let entry = build_lapsed_record_entry(LapsedRecordEntryOverrides {
                    table_kind: Some(*table_kind),
                    entry: None,
                });
                let cursor = match &entry {
                    crate::port::LapsedRecordEntry::StageLease(s) => s.stage_key,
                    crate::port::LapsedRecordEntry::SagaRun(s) => s.progress_record.run_key(),
                };
                let out = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
                    build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
                        output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
                            namespace,
                            table_kind: *table_kind,
                            max_records: *max_records,
                        }),
                        table_kind: Some(*table_kind),
                        observed_at_unix_millis: Some(1_700_000_005_750),
                        entries: Some(vec![entry]),
                        next_cursor: Some(Some(cursor)),
                    }),
                ));
                Box::pin(std::future::ready(Ok(out)))
            }
            crate::declaration::IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind,
                max_records,
            } => {
                let out = IdempotencyStoreOutput::ExpiredRecordsPurged(
                    build_expired_records_purged_response(ExpiredRecordsPurgedResponseOverrides {
                        output_form: Some(IdempotencyStoreOutputForm::ExpiredRecordsPurged {
                            namespace,
                            table_kind: *table_kind,
                            max_records: *max_records,
                        }),
                        table_kind: Some(*table_kind),
                        purged_at_unix_millis: Some(1_700_000_005_900),
                        purged_record_count: Some(*max_records),
                        erased_encrypted_slot_count: Some(2),
                        has_more_expired: Some(true),
                    }),
                );
                Box::pin(std::future::ready(Ok(out)))
            }
            crate::declaration::IdempotencyStoreInputForm::ResumeStageByKey { .. }
            | crate::declaration::IdempotencyStoreInputForm::RenewStageLease { .. }
            | crate::declaration::IdempotencyStoreInputForm::SettleStageOutcome { .. }
            | crate::declaration::IdempotencyStoreInputForm::ClaimSingleUseOutputs { .. }
            | crate::declaration::IdempotencyStoreInputForm::CheckpointSagaRun { .. } => {
                let mut call_params = build_idempotency_store_call_params(Default::default());
                call_params.plan_params = params.plan_params;
                let call_payload =
                    build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                        execution_context: None,
                        operation_slots: None,
                        store_payload: Some(payload),
                    });
                let deps = build_idempotency_store_call_deps(Default::default());
                let res = block_on_future(mock_call_idempotency_store(
                    &deps,
                    call_params,
                    call_payload,
                ));
                Box::pin(std::future::ready(res))
            }
        }
    }
}

/// Covers: XA-03, BRANCH-DISPATCH-AND-OUTPUT-CONFORMANT
/// Contract: call_idempotency_store returns conformant outputs unwrapped across all eight operations with matching operation kinds and holder namespace.
/// Arrange: a registered ConformantDispatchPort member and aligned call payloads across all eight IdempotencyStoreOperationKind variants at call_started_at_unix_millis = 1_700_000_005_000.
/// Act: execute all eight operations through call_idempotency_store.
/// Assert: every operation resolves to Ok(output) with matching operation kind and holder namespace.
#[test]
fn conformant_dispatch_returns_unwrapped_outputs_across_all_eight_operations() {
    // Arrange
    let port = Arc::new(ConformantDispatchPort);
    let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(port, Default::default()),
        )])),
    });
    let params = build_idempotency_store_call_params(Default::default());
    let exec_ctx =
        build_idempotency_call_execution_context(IdempotencyCallExecutionContextOverrides {
            run_key: None,
            call_started_at_unix_millis: Some(1_700_000_005_000),
        });

    // Act
    let mut outcomes = Vec::new();
    for op in IdempotencyStoreOperationKind::ALL {
        let slots = build_idempotency_store_operation_slot_forms(
            IdempotencyStoreOperationSlotFormsOverrides {
                operation_kind: Some(op),
                table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                slot_forms: None,
            },
        );
        let payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(exec_ctx),
            operation_slots: Some(slots),
            store_payload: None,
        });
        let out = block_on_future(call_idempotency_store(&deps, params.clone(), payload))
            .expect("conformant operation must succeed");
        outcomes.push((op, out));
    }

    // Assert
    assert_eq!(outcomes.len(), IdempotencyStoreOperationKind::ALL.len());
    for (op, out) in &outcomes {
        let output_form = match out {
            IdempotencyStoreOutput::StageLeaseOrReplay(r) => &r.output_form,
            IdempotencyStoreOutput::StageResumedOrReplay(r) => &r.output_form,
            IdempotencyStoreOutput::StageLeaseRenewed(r) => &r.output_form,
            IdempotencyStoreOutput::StageOutcomeSettled(r) => &r.output_form,
            IdempotencyStoreOutput::SingleUseOutputsClaimed(r) => &r.output_form,
            IdempotencyStoreOutput::SagaRunCheckpointed(r) => &r.output_form,
            IdempotencyStoreOutput::LapsedRecordsListed(r) => &r.output_form,
            IdempotencyStoreOutput::ExpiredRecordsPurged(r) => &r.output_form,
        };
        assert_eq!(output_form.operation_kind(), *op);
        assert_eq!(output_form.namespace(), params.plan_params.namespace());
    }
} // conformant_dispatch_returns_unwrapped_outputs_across_all_eight_operations
