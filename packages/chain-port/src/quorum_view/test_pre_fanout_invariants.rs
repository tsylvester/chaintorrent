//! Unit tests proving pre-fanout request invariant refusals (`BRANCH-QUORUM-REQUEST-INVARIANT-OR-CLOCK-PLAN-REFUSAL`) for [`super::read_quorum_view`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockStagePlanParamsOverrides,
    FreshnessWindowBoundsOverrides, build_clock_stage_plan_params, build_freshness_window_bounds,
};
use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_principal_id,
};

use crate::declaration::{
    ChainOperation, ChainStagePlanParamsOverrides, EstimateFeeAndResourcesInputFormsOverrides,
    build_chain_stage_plan_params, build_estimate_fee_and_resources_input_forms,
};
use crate::ledger_views::{
    AttemptContextOverrides, ChainIdentifier, ChainReadObservationContextOverrides,
    build_attempt_context, build_chain_read_observation_context,
};
use crate::port::{ReceiptEventFilterQuery, StateProofSlotQuery};

use super::interface::{
    BuiltQuorumCallPair, BuiltQuorumTestDeps, QuorumReadQuery, QuorumReferenceSelection,
    QuorumViewError, QuorumViewValidationError,
};
use super::mock::{ChainPqProofCompanionOverrides, build_chain_pq_proof_companion};
use super::read_quorum_view;
use super::test_fixture::{QuorumTestChainPort, poll_to_ready};
use super::test_fixture_helpers::{
    QuorumTestCallParams, build_keyed_obs_context, build_params_and_payload,
    build_quorum_deps_with_clock, build_ref_at,
};

/// Covers: XA-06@v3, BS36, BRANCH-QUORUM-REQUEST-INVARIANT-OR-CLOCK-PLAN-REFUSAL@v3
/// Contract: read_quorum_view refuses non-quorum operations, operation/chain mismatches, missing or SagaRun idempotency keys, out-of-bounds tau_soft, non-freshness or incompatible clock windows, and missing/unexpected/invalid Chain_PQ proof companions before any RPC fan-out.
/// Arrange: valid 3-endpoint Base and Chain_PQ fixtures mutated individually across every request-invariant refusal case.
/// Act: invoke read_quorum_view for each invalid case.
/// Assert: each case fails closed with the exact expected QuorumViewValidationError variant.
#[test]
fn pre_fanout_request_invariants_refuse_invalid_operations_keys_windows_and_companions() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        150,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let pq_ref = build_ref_at(
        ChainIdentifier::ChainPq,
        150,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x22,
    );
    let BuiltQuorumTestDeps {
        deps,
        substitute: _sub,
        clock_plan_params: clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        ],
        1_700_000_005_000,
        30_000,
    );
    let mk_base_head = |clock_p, tau| {
        build_params_and_payload(QuorumTestCallParams {
            chain: ChainIdentifier::Base,
            op: ChainOperation::CurrentSettlementReference,
            clock_plan_params: clock_p,
            tau_soft_seconds: tau,
            reference: base_ref,
            selection: QuorumReferenceSelection::DiscoverCommonHead {
                target_tier: SettlementTierIdentifier::Soft,
            },
            query: QuorumReadQuery::SettlementHead,
            companion: None,
        })
    };

    let BuiltQuorumCallPair {
        params: mut p_non_quorum,
        payload: pl_non_quorum,
    } = mk_base_head(clock_plan, 30);
    p_non_quorum.plan_params = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EstimateFeeAndResources),
        expected_chain: Some(ChainIdentifier::Base),
        ..ChainStagePlanParamsOverrides::default()
    });
    p_non_quorum.input_forms = crate::declaration::ChainInputForms::EstimateFeeAndResources(
        build_estimate_fee_and_resources_input_forms(
            EstimateFeeAndResourcesInputFormsOverrides::default(),
        ),
    );
    let BuiltQuorumCallPair {
        params: p_op_mismatch,
        payload: mut pl_op_mismatch,
    } = mk_base_head(clock_plan, 30);
    pl_op_mismatch.query = QuorumReadQuery::ReferenceTierInspection;

    let BuiltQuorumCallPair {
        params: p_chain_mismatch,
        payload: mut pl_chain_mismatch,
    } = mk_base_head(clock_plan, 30);
    pl_chain_mismatch.reference_selection = QuorumReferenceSelection::PinnedCheckpoint {
        reference: Box::new(pq_ref),
    };

    let BuiltQuorumCallPair {
        params: p_missing_key,
        payload: mut pl_missing_key,
    } = mk_base_head(clock_plan, 30);
    pl_missing_key.observation_context =
        build_chain_read_observation_context(ChainReadObservationContextOverrides {
            settlement_reference: Some(base_ref),
            stage_idempotency_key: Some(None),
            ..ChainReadObservationContextOverrides::default()
        });

    let BuiltQuorumCallPair {
        params: p_saga,
        payload: mut pl_saga,
    } = mk_base_head(clock_plan, 30);
    pl_saga.observation_context = build_keyed_obs_context(
        base_ref,
        1_700_000_000_500,
        1_700_000_000_000,
        IdempotencyScopeKind::SagaRun,
    );

    let BuiltQuorumCallPair {
        params: mut p_tau_zero,
        payload: pl_tau_zero,
    } = mk_base_head(clock_plan, 30);
    p_tau_zero.tau_soft_seconds = 0;

    let wall_plan = build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
        required_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        requested_form: Some(ClockRequestForm::WallClockSample),
    });
    let BuiltQuorumCallPair {
        params: p_wall,
        payload: pl_wall,
    } = mk_base_head(wall_plan, 30);

    let mk_auth = |chain, reference, companion| {
        build_params_and_payload(QuorumTestCallParams {
            chain,
            op: ChainOperation::EvaluateAuthorization,
            clock_plan_params: clock_plan,
            tau_soft_seconds: 30,
            reference,
            selection: QuorumReferenceSelection::PinnedCheckpoint {
                reference: Box::new(reference),
            },
            query: QuorumReadQuery::SingleAuthorization {
                attempt_context: build_attempt_context(AttemptContextOverrides {
                    settlement_reference: Some(reference),
                    ..AttemptContextOverrides::default()
                }),
            },
            companion,
        })
    };
    let BuiltQuorumCallPair {
        params: p_base_comp,
        payload: pl_base_comp,
    } = mk_auth(
        ChainIdentifier::Base,
        base_ref,
        Some(build_chain_pq_proof_companion(
            ChainPqProofCompanionOverrides::default(),
        )),
    );
    let BuiltQuorumCallPair {
        params: p_pq_missing,
        payload: pl_pq_missing,
    } = mk_auth(ChainIdentifier::ChainPq, pq_ref, None);
    let BuiltQuorumCallPair {
        params: p_pq_empty,
        payload: pl_pq_empty,
    } = mk_auth(
        ChainIdentifier::ChainPq,
        pq_ref,
        Some(build_chain_pq_proof_companion(
            ChainPqProofCompanionOverrides {
                state_slot_queries: Some(Vec::new()),
                event_log_queries: Some(Vec::new()),
                supplied_proof_bundle: Some(None),
                ..ChainPqProofCompanionOverrides::default()
            },
        )),
    );
    let BuiltQuorumCallPair {
        params: p_pq_zero_topic,
        payload: pl_pq_zero_topic,
    } = mk_auth(
        ChainIdentifier::ChainPq,
        pq_ref,
        Some(build_chain_pq_proof_companion(
            ChainPqProofCompanionOverrides {
                state_slot_queries: Some(Vec::new()),
                event_log_queries: Some(vec![ReceiptEventFilterQuery {
                    emitting_contract: build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..PrincipalIdConstructorParamsOverrides::default()
                    }),
                    topic_filters: vec![[0_u8; BYTES64_IDENTIFIER_BYTES]],
                }]),
                ..ChainPqProofCompanionOverrides::default()
            },
        )),
    );
    let BuiltQuorumCallPair {
        params: p_pq_bad_width,
        payload: pl_pq_bad_width,
    } = mk_auth(
        ChainIdentifier::ChainPq,
        pq_ref,
        Some(build_chain_pq_proof_companion(
            ChainPqProofCompanionOverrides {
                state_slot_queries: Some(vec![StateProofSlotQuery {
                    account_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                        ..PrincipalIdConstructorParamsOverrides::default()
                    }),
                    storage_slot_key_64b: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                }]),
                ..ChainPqProofCompanionOverrides::default()
            },
        )),
    );

    // Act
    let non_quorum_res = poll_to_ready(read_quorum_view(&deps, p_non_quorum, pl_non_quorum));
    let op_mismatch_res = poll_to_ready(read_quorum_view(&deps, p_op_mismatch, pl_op_mismatch));
    let chain_mismatch_res =
        poll_to_ready(read_quorum_view(&deps, p_chain_mismatch, pl_chain_mismatch));
    let missing_key_res = poll_to_ready(read_quorum_view(&deps, p_missing_key, pl_missing_key));
    let saga_res = poll_to_ready(read_quorum_view(&deps, p_saga, pl_saga));
    let tau_zero_res = poll_to_ready(read_quorum_view(&deps, p_tau_zero, pl_tau_zero));
    let wall_res = poll_to_ready(read_quorum_view(&deps, p_wall, pl_wall));
    let bad_window_outcomes: Vec<_> = [500_u64, 1_500_u64, 60_000_u64]
        .into_iter()
        .map(|bad_window_ms| {
            let bad_clock_plan = build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
                required_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                requested_form: Some(ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(bad_window_ms),
                        stricter_local_cap_millis: Some(None),
                    }),
                )),
            });
            let BuiltQuorumCallPair {
                params: p_bad_win,
                payload: pl_bad_win,
            } = mk_base_head(bad_clock_plan, 30);
            (
                bad_window_ms,
                poll_to_ready(read_quorum_view(&deps, p_bad_win, pl_bad_win)),
            )
        })
        .collect();
    let base_comp_res = poll_to_ready(read_quorum_view(&deps, p_base_comp, pl_base_comp));
    let pq_missing_res = poll_to_ready(read_quorum_view(&deps, p_pq_missing, pl_pq_missing));
    let pq_empty_res = poll_to_ready(read_quorum_view(&deps, p_pq_empty, pl_pq_empty));
    let pq_zero_topic_res =
        poll_to_ready(read_quorum_view(&deps, p_pq_zero_topic, pl_pq_zero_topic));
    let pq_bad_width_res = poll_to_ready(read_quorum_view(&deps, p_pq_bad_width, pl_pq_bad_width));

    // Assert
    assert_eq!(
        non_quorum_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::DisallowedNonQuorumOperation {
                operation: ChainOperation::EstimateFeeAndResources,
            }
        )))
    );
    assert_eq!(
        op_mismatch_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::OperationMismatch {
                plan_operation: ChainOperation::CurrentSettlementReference,
                forms_operation: ChainOperation::CurrentSettlementReference,
                query_operation: ChainOperation::InspectReferenceTier,
            }
        )))
    );
    assert_eq!(
        chain_mismatch_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::ChainIdentityMismatch {
                expected_chain: ChainIdentifier::Base,
                actual_chain: ChainIdentifier::ChainPq,
            }
        )))
    );
    assert_eq!(
        missing_key_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::MissingStageIdempotencyKey
        )))
    );
    assert_eq!(
        saga_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::DisallowedSagaRunScope
        )))
    );
    assert_eq!(
        tau_zero_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::TauSoftWindowOutOfBounds {
                supplied_seconds: 0,
                max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
            }
        )))
    );
    assert_eq!(
        wall_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::ClockPlanRequiresFreshnessCheck {
                actual_operation: ClockOperationKind::WallClockSample,
            }
        )))
    );
    for (bad_window_ms, outcome) in bad_window_outcomes {
        assert_eq!(
            outcome,
            Err(QuorumViewError::Validation(Box::new(
                QuorumViewValidationError::ClockFreshnessWindowIncompatible {
                    clock_window_millis: bad_window_ms,
                    expected_max_window_millis: 30_000,
                }
            )))
        );
    }
    assert_eq!(
        base_comp_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::UnexpectedBaseProofCompanion {
                operation: ChainOperation::EvaluateAuthorization,
            }
        )))
    );
    assert_eq!(
        pq_missing_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::MissingChainPqProofCompanion {
                operation: ChainOperation::EvaluateAuthorization,
            }
        )))
    );
    assert_eq!(
        pq_empty_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::InvalidProofCompanion {
                operation: ChainOperation::EvaluateAuthorization,
            }
        )))
    );
    assert_eq!(
        pq_zero_topic_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::InvalidProofCompanion {
                operation: ChainOperation::EvaluateAuthorization,
            }
        )))
    );
    assert_eq!(
        pq_bad_width_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::DeploymentIdentity(Box::new(
                DeploymentIdentityError::PrincipalIdFormMismatch {
                    expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    actual_form: PrincipalIdFormDescriptor::EvmBytes20,
                }
            ))
        )))
    );
} // pre_fanout_request_invariants_refuse_invalid_operations_keys_windows_and_companions
