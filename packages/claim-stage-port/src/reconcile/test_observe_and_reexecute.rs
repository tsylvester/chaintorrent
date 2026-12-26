//! Unit tests for `reconcile_claim_stage` outside-service observation, `HandoverAcceptance` claim-once encryption, and observed refusals in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    ClaimSingleUseOutputsRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload,
};
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, arb_malformed_parameter_set_digest,
};

use crate::acceptance::admit_claim_stage_composition;
use crate::declaration::ClaimStageOperation;
use crate::error::{
    ClaimStagePreEffectDisposition, ClaimStagePreEffectMemberErrorParamsOverrides,
    ClaimStageUnconsumedInputs, StubClaimStageMemberError,
    StubClaimStageMemberErrorParamsOverrides, build_claim_stage_pre_effect_member_error,
    build_stub_claim_stage_member_error,
};
use crate::port::{
    ClaimAuthorityReceiptOutputConstructorParamsOverrides, ClaimEscrowOutputOverrides,
    ClaimStageOutput, ClaimStageSettlementObservation, build_added_sidecar_output,
    build_claim_authority_receipt_output, build_claim_escrow_output,
};

use super::interface::{
    CLAIM_HANDOVER_OUTCOME_RECORD_BYTES, ClaimStageReconcileError,
    ClaimStageReconcileFailureDisposition, ClaimStageReconcileOutcome,
    ClaimStageReconcileOutcomeKind,
};
use super::reconcile_claim_stage;
use super::test_harness::{
    INITIAL_UNIX_MILLIS, SETTLED_AT_MILLIS, ScriptedClaimPort, block_on_ready,
    build_operation_fixture, build_reconcile_deps, seed_lapsed_lease,
};
use super::test_harness_fixtures::build_matching_output_for_operation;

/// Covers: XA-03@v3, PC-04@v3, BRANCH-RECONCILE-OBSERVE-SETTLEMENT-ERROR@v3
/// Contract: when IClaimStagePort::observe_settlement returns Err(claim_error), reconcile_claim_stage leaves durable custody untouched and surfaces claim_error unchanged with whole-error equality, opaque-source downcasting, and intact single-use recovery.
/// Arrange: lapsed ClaimEscrow lease and ScriptedClaimPort returning PreEffectFailure carrying StubClaimStageMemberError.
/// Act: execute reconcile_claim_stage.
/// Assert: whole-error equality with ClaimStage(expected_claim_err), TransientRetry disposition, downcast recovers exact StubClaimStageMemberError, unconsumed ClaimEscrow single-use inputs extract intact, and durable custody remains intact in the store substitute.
#[test]
fn surfaces_observe_settlement_error_unchanged_without_mutating_custody() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let (substitute, store_deps) = seed_lapsed_lease(&fixture, None, true);
    let stub_member =
        build_stub_claim_stage_member_error(StubClaimStageMemberErrorParamsOverrides {
            label: Some("observe_rpc_timeout".to_owned()),
            detail_code: Some(503),
        });
    let claim_err =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            member_source: Some(Box::new(stub_member.clone())),
            ..Default::default()
        });
    let expected_outer = ClaimStageReconcileError::ClaimStage(Box::new(
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            member_source: Some(Box::new(stub_member.clone())),
            ..Default::default()
        }),
    ));
    let claim_port = ScriptedClaimPort::new(vec![Err(claim_err)], Vec::new());
    let deps = build_reconcile_deps(store_deps, fixture.declaration, claim_port.clone());

    // Act
    let err = block_on_ready(reconcile_claim_stage(
        &deps,
        fixture.params,
        fixture.payload,
    ))
    .expect_err("observe_settlement error must surface");
    let snap = substitute.inspect_snapshot(
        InspectSubstituteSnapshotParams {
            namespace_filter: None,
        },
        InspectSubstituteSnapshotPayload,
    );

    // Assert
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.disposition(),
        ClaimStageReconcileFailureDisposition::TransientRetry
    );
    let inner = err
        .into_claim_stage_error()
        .expect("ClaimStage error extracted intact");
    assert_eq!(
        inner.downcast_member_source_ref::<StubClaimStageMemberError>(),
        Some(&stub_member)
    );
    assert!(matches!(
        inner.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::ClaimEscrow(_)
    ));
    assert_eq!(snap.stage_record_count, 1);
    assert_eq!(claim_port.observe_call_count(), 1);
    assert!(claim_port.invoked_keys().is_empty());
} // surfaces_observe_settlement_error_unchanged_without_mutating_custody

/// Covers: XA-03@v3, PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, BRANCH-RECONCILE-OBSERVED-OUTPUT-INVALID@v3
/// Contract: reconcile_claim_stage refuses mismatched output operation/slots, settlement timestamps before stage_key.issued_at_unix_millis(), and malformed ParameterSetDigest encodings ahead of mutating durable store custody, signaling OperatorEscalation.
/// Arrange: three lapsed ClaimEscrow leases whose observe_settlement returns (1) AddSidecar output (wrong operation/slots), (2) ClaimEscrow output settled before stage_key.issued_at_unix_millis(), and (3) ClaimEscrow output embedding a malformed ParameterSetDigest from arb_malformed_parameter_set_digest.
/// Act: execute reconcile_claim_stage on each case.
/// Assert: returns ObservedOutputFormMismatch, SettlementBeforeStageKey, and ObservedOutputEncodingInvalid respectively, all requiring OperatorEscalation.
#[test]
fn refuses_invalid_observed_outputs_ahead_of_store_settlement() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let token2 = FencingToken::initial().advance().expect("token 2");

    let (_sub1, store1) = seed_lapsed_lease(&fixture, None, true);
    let wrong_op_out =
        ClaimStageOutput::AddSidecar(Box::new(build_added_sidecar_output(Default::default())));
    let expected_admitted_slots = admit_claim_stage_composition(
        &fixture.declaration,
        &fixture.params.acceptance_plan_params,
        &fixture.params.input_forms,
    )
    .expect("fixture acceptance succeeds")
    .output_slots;
    let actual_wrong_slots = wrong_op_out.output_slot_forms();
    let deps1 = build_reconcile_deps(
        store1,
        fixture.declaration.clone(),
        ScriptedClaimPort::new(
            vec![Ok(ClaimStageSettlementObservation::SettledOutput(
                Box::new(wrong_op_out),
            ))],
            Vec::new(),
        ),
    );

    let (_sub2, store2) = seed_lapsed_lease(&fixture, None, true);
    let early_ts = INITIAL_UNIX_MILLIS - 1;
    let early_out = build_matching_output_for_operation(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
        token2,
        early_ts,
    );
    let deps2 = build_reconcile_deps(
        store2,
        fixture.declaration.clone(),
        ScriptedClaimPort::new(
            vec![Ok(ClaimStageSettlementObservation::SettledOutput(
                Box::new(early_out),
            ))],
            Vec::new(),
        ),
    );

    let (_sub3, store3) = seed_lapsed_lease(&fixture, None, true);
    let mut runner = TestRunner::deterministic();
    let malformed_digest =
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .expect("deterministic malformed digest tree")
            .current();
    let bad_receipt = build_claim_authority_receipt_output(
        ClaimAuthorityReceiptOutputConstructorParamsOverrides {
            claimant_parameter_set_digest: Some(malformed_digest),
            fencing_token: Some(token2),
            settled_at_unix_millis: Some(SETTLED_AT_MILLIS),
            ..Default::default()
        },
    );
    let bad_encoding_out = ClaimStageOutput::ClaimEscrow(Box::new(build_claim_escrow_output(
        ClaimEscrowOutputOverrides {
            authority_receipt: Some(bad_receipt),
            handover_acceptance: Some(None),
        },
    )));
    let deps3 = build_reconcile_deps(
        store3,
        fixture.declaration,
        ScriptedClaimPort::new(
            vec![Ok(ClaimStageSettlementObservation::SettledOutput(
                Box::new(bad_encoding_out),
            ))],
            Vec::new(),
        ),
    );

    // Act
    let err1 = block_on_ready(reconcile_claim_stage(
        &deps1,
        fixture.params.clone(),
        fixture.payload.clone(),
    ))
    .expect_err("form mismatch must fail");
    let err2 = block_on_ready(reconcile_claim_stage(
        &deps2,
        fixture.params.clone(),
        fixture.payload.clone(),
    ))
    .expect_err("early settlement timestamp must fail");
    let err3 = block_on_ready(reconcile_claim_stage(
        &deps3,
        fixture.params,
        fixture.payload.clone(),
    ))
    .expect_err("malformed ParameterSetDigest must fail");

    // Assert
    assert_eq!(
        err1,
        ClaimStageReconcileError::ObservedOutputFormMismatch {
            stage_key: Box::new(fixture.payload.stage_key),
            expected_operation: ClaimStageOperation::ClaimEscrow,
            actual_operation: ClaimStageOperation::AddSidecar,
            expected_slots: expected_admitted_slots,
            actual_slots: actual_wrong_slots,
        }
    );
    assert!(err1.requires_operator_escalation());
    assert_eq!(
        err2,
        ClaimStageReconcileError::SettlementBeforeStageKey {
            stage_key: Box::new(fixture.payload.stage_key),
            issued_at_unix_millis: INITIAL_UNIX_MILLIS,
            settled_at_unix_millis: early_ts,
        }
    );
    assert!(err2.requires_operator_escalation());
    assert_eq!(
        err3,
        ClaimStageReconcileError::ObservedOutputEncodingInvalid {
            stage_key: Box::new(fixture.payload.stage_key),
            operation: ClaimStageOperation::ClaimEscrow,
        }
    );
    assert!(err3.requires_operator_escalation());
} // refuses_invalid_observed_outputs_ahead_of_store_settlement

/// Covers: XA-03@v3, PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, BRANCH-RECONCILE-OBSERVED-OUTPUT-SETTLED@v3
/// Contract: reconcile_claim_stage settles verified observed outputs across all five operations (including ClaimEscrow with CD-06 HandoverAcceptance persisting a 73-byte EncryptedSingleUseClaimOnce slot claimable once via ClaimSingleUseOutputs) under the reclaimed FencingToken.
/// Arrange: lapsed leases across ClaimEscrow (with and without HandoverAcceptance), AddSidecar, PublishSuccessor, ReplaceCredential, and RetireParameterSet with matching SettledOutput observations.
/// Act: execute reconcile_claim_stage on every operation and claim the encrypted HandoverAcceptance slot on the handover case.
/// Assert: every case returns Ok(ObservedOutput) with advanced active_fencing_token == 2, matching operation and output, and the handover case persists 1 encrypted claim-once output slot that claims cleanly once.
#[test]
fn settles_verified_observed_outputs_across_all_five_operations_and_handover() {
    // Arrange
    let token2 = FencingToken::initial().advance().expect("token 2");
    let cases = [
        (ClaimStageOperation::ClaimEscrow, false),
        (ClaimStageOperation::ClaimEscrow, true),
        (ClaimStageOperation::AddSidecar, false),
        (ClaimStageOperation::PublishSuccessor, false),
        (ClaimStageOperation::ReplaceCredential, false),
        (ClaimStageOperation::RetireParameterSet, false),
    ];

    // Act & Assert
    for (operation, with_handover) in cases {
        let fixture = build_operation_fixture(
            operation,
            with_handover,
            ExecutionIdempotencyScopeKind::StageExecution,
        );
        let (_sub, store_deps) = seed_lapsed_lease(&fixture, None, true);
        let observed = build_matching_output_for_operation(
            operation,
            with_handover,
            ExecutionIdempotencyScopeKind::StageExecution,
            token2,
            SETTLED_AT_MILLIS,
        );
        let claim_port = ScriptedClaimPort::new(
            vec![Ok(ClaimStageSettlementObservation::SettledOutput(
                Box::new(observed),
            ))],
            Vec::new(),
        );
        let deps =
            build_reconcile_deps(store_deps.clone(), fixture.declaration, claim_port.clone());

        let outcome = block_on_ready(reconcile_claim_stage(
            &deps,
            fixture.params.clone(),
            fixture.payload.clone(),
        ))
        .expect("observed output must settle cleanly");

        assert_eq!(
            outcome.kind(),
            ClaimStageReconcileOutcomeKind::ObservedOutput
        );
        assert_eq!(outcome.operation(), operation);
        let ClaimStageReconcileOutcome::ObservedOutput(settled) = outcome else {
            panic!("expected ObservedOutput");
        };
        assert_eq!(settled.active_fencing_token, token2);
        assert_eq!(settled.output.operation(), operation);
        assert!(claim_port.invoked_keys().is_empty());

        if with_handover {
            assert_eq!(
                settled.settled_response.output_custody_confirmations.len(),
                1
            );
            assert!(settled.settled_response.output_custody_confirmations[0].encrypted_at_rest);
            let handover_form =
                SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: CLAIM_HANDOVER_OUTCOME_RECORD_BYTES,
                    },
                });
            let claim_slots = IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
                scope_kind: fixture.payload.stage_key.scope_kind(),
                claimed_output_slots: vec![handover_form],
            };
            let claim_input_form = claim_slots.to_input_form();
            let req_decl = OutcomeOutputSlotDeclaration::try_new(
                OutcomeOutputSlotDeclarationConstructorParams {
                    slot_index: 1,
                    custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                    single_use_custody_form: Some(handover_form),
                },
            )
            .expect("valid claim decl");
            let claimed = block_on_ready(call_idempotency_store(
                &store_deps,
                fixture.params.store_params,
                IdempotencyStoreCallPayload {
                    execution_context: IdempotencyCallExecutionContext {
                        run_key: fixture.payload.run_key,
                        call_started_at_unix_millis: SETTLED_AT_MILLIS,
                    },
                    operation_slots: claim_slots,
                    store_payload: IdempotencyStorePayload {
                        input_form: claim_input_form,
                        input: IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                            ClaimSingleUseOutputsRequest {
                                stage_key: fixture.payload.stage_key.into_stage_idempotency_key(),
                                requested_slots: vec![req_decl],
                            },
                        )),
                    },
                },
            ))
            .expect("encrypted HandoverAcceptance slot must claim once cleanly");
            assert!(matches!(
                claimed,
                IdempotencyStoreOutput::SingleUseOutputsClaimed(ref resp)
                    if resp.claimed_outputs.raw_wrappers.len() == 1
            ));
        } else {
            assert!(
                settled
                    .settled_response
                    .output_custody_confirmations
                    .is_empty()
            );
        }
    }
} // settles_verified_observed_outputs_across_all_five_operations_and_handover

/// Covers: XA-03@v3, BRANCH-RECONCILE-OBSERVED-REFUSAL-INVALID@v3, BRANCH-RECONCILE-OBSERVED-REFUSAL-SETTLED@v3
/// Contract: reconcile_claim_stage refuses ObservedSettlementOutcome preceding stage_key.issued_at_unix_millis() with SettlementBeforeStageKey (OperatorEscalation), and settles valid RefusedOutcome data-only records under active_fencing_token while surfacing once-released single-use inputs on NoEffectObserved.
/// Arrange: two lapsed ClaimEscrow leases with RefusedOutcome observations: (1) settled_at_unix_millis < INITIAL_UNIX_MILLIS, and (2) valid NoEffectObserved at SETTLED_AT_MILLIS.
/// Act: execute reconcile_claim_stage on both cases.
/// Assert: case (1) returns SettlementBeforeStageKey (OperatorEscalation), and case (2) returns Ok(ObservedRefusal) releasing both ClaimVoucher and SignedIntent once by move inside settled_response.released_unconsumed_inputs.
#[test]
fn validates_and_settles_observed_refusals_releasing_unconsumed_inputs_on_no_effect() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let token2 = FencingToken::initial().advance().expect("token 2");

    let (_sub1, store1) = seed_lapsed_lease(&fixture, None, true);
    let early_ts = INITIAL_UNIX_MILLIS - 1;
    let early_refusal =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: token2,
            settled_at_unix_millis: early_ts,
            observation: ObservedServiceSettlement::try_new(
                ObservedServiceSettlementConstructorParams {
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    observed_at_unix_millis: early_ts,
                    observed_fact_bytes: vec![0x01],
                },
            )
            .expect("valid obs"),
        })
        .expect("valid early observed outcome");
    let deps1 = build_reconcile_deps(
        store1,
        fixture.declaration.clone(),
        ScriptedClaimPort::new(
            vec![Ok(ClaimStageSettlementObservation::RefusedOutcome(
                early_refusal,
            ))],
            Vec::new(),
        ),
    );

    let (_sub2, store2) = seed_lapsed_lease(&fixture, None, true);
    let valid_refusal =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: token2,
            settled_at_unix_millis: SETTLED_AT_MILLIS,
            observation: ObservedServiceSettlement::try_new(
                ObservedServiceSettlementConstructorParams {
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    observed_at_unix_millis: SETTLED_AT_MILLIS,
                    observed_fact_bytes: vec![0x02],
                },
            )
            .expect("valid obs"),
        })
        .expect("valid observed outcome");
    let deps2 = build_reconcile_deps(
        store2,
        fixture.declaration,
        ScriptedClaimPort::new(
            vec![Ok(ClaimStageSettlementObservation::RefusedOutcome(
                valid_refusal.clone(),
            ))],
            Vec::new(),
        ),
    );

    // Act
    let err1 = block_on_ready(reconcile_claim_stage(
        &deps1,
        fixture.params.clone(),
        fixture.payload.clone(),
    ))
    .expect_err("early refusal timestamp must fail");
    let ok2 = block_on_ready(reconcile_claim_stage(
        &deps2,
        fixture.params,
        fixture.payload.clone(),
    ))
    .expect("valid NoEffectObserved refusal must settle");

    // Assert
    assert_eq!(
        err1,
        ClaimStageReconcileError::SettlementBeforeStageKey {
            stage_key: Box::new(fixture.payload.stage_key),
            issued_at_unix_millis: INITIAL_UNIX_MILLIS,
            settled_at_unix_millis: early_ts,
        }
    );
    assert!(err1.requires_operator_escalation());
    assert_eq!(ok2.kind(), ClaimStageReconcileOutcomeKind::ObservedRefusal);
    let ClaimStageReconcileOutcome::ObservedRefusal(refusal_rec) = ok2 else {
        panic!("expected ObservedRefusal");
    };
    assert_eq!(refusal_rec.active_fencing_token, token2);
    assert_eq!(refusal_rec.observed_outcome, valid_refusal);
    assert_eq!(
        refusal_rec
            .settled_response
            .released_unconsumed_inputs
            .claim_vouchers
            .len(),
        1
    );
    assert_eq!(
        refusal_rec
            .settled_response
            .released_unconsumed_inputs
            .signed_intents
            .len(),
        1
    );
} // validates_and_settles_observed_refusals_releasing_unconsumed_inputs_on_no_effect
