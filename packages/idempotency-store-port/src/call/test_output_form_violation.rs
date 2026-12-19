//! Unit tests covering post-invoke output-form violation fail-closed dispositions (`BRANCH-POST-INVOKE-OUTPUT-FORM-VIOLATION`) for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::acceptance::{
    IdempotencyStoreOperationSlotFormsOverrides, build_idempotency_store_operation_slot_forms,
};
use crate::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    build_idempotency_namespace,
};
use crate::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParams,
};
use crate::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreOutputOverrides,
    IdempotencyStorePayload, IdempotencyStorePortParams, build_idempotency_store_output,
};

use super::call_idempotency_store;
use super::mock::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallPayloadOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_call_payload, build_idempotency_store_registered_member,
    mock_call_idempotency_store,
};
use super::mock_contract_types::block_on_future;

enum MalformedOutputMode {
    WrongVariantArm,
    WrongOutputFormNamespace,
}

struct MalformedOutputPort {
    mode: MalformedOutputMode,
}

impl IIdempotencyStorePort for MalformedOutputPort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let output = match self.mode {
            MalformedOutputMode::WrongVariantArm => {
                let wrong_op = match payload.input_form.operation_kind() {
                    IdempotencyStoreOperationKind::AcquireStageLease => {
                        IdempotencyStoreOperationKind::RenewStageLease
                    }
                    IdempotencyStoreOperationKind::ResumeStageByKey
                    | IdempotencyStoreOperationKind::RenewStageLease
                    | IdempotencyStoreOperationKind::SettleStageOutcome
                    | IdempotencyStoreOperationKind::ClaimSingleUseOutputs
                    | IdempotencyStoreOperationKind::CheckpointSagaRun
                    | IdempotencyStoreOperationKind::ListLapsedRecords
                    | IdempotencyStoreOperationKind::PurgeExpiredRecords => {
                        IdempotencyStoreOperationKind::AcquireStageLease
                    }
                };
                build_idempotency_store_output(IdempotencyStoreOutputOverrides {
                    operation_kind: Some(wrong_op),
                    table_kind: None,
                    output: None,
                })
            }
            MalformedOutputMode::WrongOutputFormNamespace => {
                let drifted_ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
                    namespace: Some("drifted.emitted.namespace".to_owned()),
                });
                let mut call_params = build_idempotency_store_call_params(Default::default());
                call_params.plan_params =
                    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
                        namespace: drifted_ns,
                        timing_policy: params.plan_params.timing_policy(),
                        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        additional_tables: params.plan_params.admitted_tables().clone(),
                        primary_operation: payload.input_form.operation_kind(),
                        additional_operations: params.plan_params.admitted_operations().clone(),
                    });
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
                return Box::pin(std::future::ready(res));
            }
        };
        Box::pin(std::future::ready(Ok(output)))
    }
}

/// Covers: XA-03, BRANCH-POST-INVOKE-OUTPUT-FORM-VIOLATION
/// Contract: call_idempotency_store refuses non-conformant adapter outputs fail-closed on EmittedOutputForm under SettledPostEffectFailure for SettleStageOutcome, ClaimSingleUseOutputs, and PurgeExpiredRecords and AmbiguousInFlightFailure for the remaining five operations.
/// Arrange: MalformedOutputPort instances configured with WrongVariantArm and WrongOutputFormNamespace across all eight IdempotencyStoreOperationKind variants.
/// Act: invoke call_idempotency_store across every operation kind under both output-violation modes.
/// Assert: every call fails with zero unconsumed single-use slots and equals the exact expected post-custody EmittedOutputForm error with SettledPostEffectFailure or AmbiguousInFlightFailure matching the operation kind.
#[test]
fn post_invoke_output_form_violations_fail_closed_with_operation_aligned_post_custody_disposition()
{
    // Arrange
    let base_params = build_idempotency_store_call_params(Default::default());

    for mode in [
        MalformedOutputMode::WrongVariantArm,
        MalformedOutputMode::WrongOutputFormNamespace,
    ] {
        let port = Arc::new(MalformedOutputPort { mode });
        let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                build_idempotency_store_registered_member(port, Default::default()),
            )])),
        });
        for op in IdempotencyStoreOperationKind::ALL {
            let slots = build_idempotency_store_operation_slot_forms(
                IdempotencyStoreOperationSlotFormsOverrides {
                    operation_kind: Some(op),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    slot_forms: None,
                },
            );
            let payload =
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(slots),
                    store_payload: None,
                });
            let expected_post_disp = match op {
                IdempotencyStoreOperationKind::SettleStageOutcome
                | IdempotencyStoreOperationKind::ClaimSingleUseOutputs
                | IdempotencyStoreOperationKind::PurgeExpiredRecords => {
                    IdempotencyStorePostCustodyDisposition::SettledPostEffect
                }
                IdempotencyStoreOperationKind::AcquireStageLease
                | IdempotencyStoreOperationKind::ResumeStageByKey
                | IdempotencyStoreOperationKind::RenewStageLease
                | IdempotencyStoreOperationKind::CheckpointSagaRun
                | IdempotencyStoreOperationKind::ListLapsedRecords => {
                    IdempotencyStorePostCustodyDisposition::AmbiguousInFlight
                }
            };
            let expected_err = IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                PostCustodyEmittedOutputRefusalParams {
                    disposition: expected_post_disp,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    declaration_error: None,
                },
            );
            // Act
            let actual_err =
                block_on_future(call_idempotency_store(&deps, base_params.clone(), payload))
                    .expect_err("non-conformant emitted output must fail closed");

            // Assert
            assert_eq!(actual_err, expected_err);
            assert!(!actual_err.has_unconsumed_single_use_inputs());
            assert_eq!(
                actual_err.disposition(),
                match expected_post_disp {
                    IdempotencyStorePostCustodyDisposition::SettledPostEffect => {
                        IdempotencyStoreDisposition::SettledPostEffectFailure
                    }
                    IdempotencyStorePostCustodyDisposition::AmbiguousInFlight => {
                        IdempotencyStoreDisposition::AmbiguousInFlightFailure
                    }
                }
            );
        }
    }
} // post_invoke_output_form_violations_fail_closed_with_operation_aligned_post_custody_disposition
