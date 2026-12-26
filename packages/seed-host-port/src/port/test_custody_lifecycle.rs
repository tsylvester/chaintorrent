//! Unit tests for `dyn`-compatible [`super::ISeedHostPort`] custody lifecycle dispatch, lease fencing, obligated holding-conflict refusals, deadline-expiry dispositions, future-drop cancel safety, and pre-effect opaque member-source and single-use ticket recovery (`SW-03@v2`).

#![allow(clippy::expect_used)]

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    SeedHostCapacityQuotaOverrides, SeedHostCapacitySnapshotOverrides, SeedHostCustodyState,
    SeedHostHoldingRecordOverrides, SeedHostIdentifier, SeedHostInputOverrides,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostOutputOverrides, SeedHostOutputPayload,
    SeedHostPinCustodyRequestOverrides, SeedHostPlanParamsOverrides, SeedHostQuotaMode,
    SeedHostSingleUseTicket, SeedHostSingleUseTicketOverrides, build_seed_host_capacity_quota,
    build_seed_host_capacity_snapshot, build_seed_host_holding_record, build_seed_host_input,
    build_seed_host_output, build_seed_host_pin_custody_request, build_seed_host_plan_params,
    build_seed_host_single_use_ticket,
};
use crate::error::{
    SampleSeedHostMemberError, SampleSeedHostMemberErrorOverrides, SeedHostAnyDispositionRefusal,
    SeedHostDisposition, SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams,
    SeedHostHoldingConflictDetailOverrides, SeedHostInfallibleCause,
    SeedHostLeaseTokenFailurePhase, SeedHostPostOrInFlightDisposition,
    SeedHostPreEffectDisposition, build_sample_seed_host_member_error,
    build_seed_host_holding_conflict_detail,
};

use super::test_challenges_and_archive::{
    TestPortDirective, TestSeedHostPort, TestSeedHostPortParams, poll_ready,
};
use super::{
    ISeedHostPort, SeedHostLeaseContextOverrides, SeedHostPortParams, SeedHostPortParamsOverrides,
    SeedHostPortPayload, SeedHostPortPayloadOverrides, SeedHostPortReturn,
    build_seed_host_lease_context, build_seed_host_port_params, build_seed_host_port_payload,
};

#[derive(Clone, Debug)]
pub(super) enum CustodyLifecycleDirective {
    CheckLeaseGrant {
        current_grant_sequence: u64,
    },
    RefuseObligatedEviction {
        target_root_fill: u8,
    },
    FailPreEffectMemberSource {
        member_error: SampleSeedHostMemberError,
    },
    FailInFlightDeadlineMemberSource {
        member_error: SampleSeedHostMemberError,
    },
}

pub(super) fn evaluate_custody_lifecycle(
    directive: &CustodyLifecycleDirective,
    member_id: SeedHostIdentifier,
    params: SeedHostPortParams,
    payload: SeedHostPortPayload,
) -> SeedHostPortReturn {
    let unconsumed_ticket = payload.envelope.into_single_use_ticket();
    match directive {
        CustodyLifecycleDirective::CheckLeaseGrant {
            current_grant_sequence,
        } => {
            let current_grant = build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(*current_grant_sequence),
            });
            if let Some(lease_ctx) = payload.lease_context
                && lease_ctx.fencing_token < current_grant
            {
                return Err(SeedHostError::new(SeedHostErrorParams {
                    operation: Some(params.plan_params.operation()),
                    cause: SeedHostInfallibleCause::SupersededLeaseToken {
                        member_id: Some(member_id),
                        stage_key: payload.idempotency_key,
                        presented_token: lease_ctx.fencing_token,
                        current_grant,
                        phase: SeedHostLeaseTokenFailurePhase::PreEffect {
                            unconsumed_single_use_ticket: unconsumed_ticket,
                        },
                    },
                }));
            }
            let holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
                object_role: Some(
                    params
                        .plan_params
                        .object_role()
                        .unwrap_or(SeedHostObjectRole::Ciphertext),
                ),
                custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
                ..Default::default()
            });
            let held_bytes = holding.total_byte_length();
            let capacity_snapshot =
                build_seed_host_capacity_snapshot(SeedHostCapacitySnapshotOverrides {
                    capacity_quota: Some(params.plan_params.capacity_quota()),
                    eviction_policy: Some(params.plan_params.eviction_policy()),
                    voluntary_policy: Some(params.plan_params.voluntary_policy()),
                    obligated_bytes: Some(held_bytes),
                    voluntary_bytes: Some(0_u64),
                    total_held_bytes: Some(held_bytes),
                    obligated_object_count: Some(1_u64),
                    voluntary_object_count: Some(0_u64),
                });
            Ok(build_seed_host_output(SeedHostOutputOverrides {
                payload: Some(SeedHostOutputPayload::CustodyFinalized { holding }),
                capacity_snapshot: Some(capacity_snapshot),
            }))
        }
        CustodyLifecycleDirective::RefuseObligatedEviction { target_root_fill } => {
            let target_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(params.plan_params.commitment_scheme_id()),
                bytes: Some([*target_root_fill; 64]),
            });
            let detail =
                build_seed_host_holding_conflict_detail(SeedHostHoldingConflictDetailOverrides {
                    target_root: Some(target_root),
                    ..Default::default()
                });
            Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(params.plan_params.operation()),
                cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                    member_id: Some(member_id),
                    refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(detail)),
                    custody: SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        unconsumed_single_use_ticket: unconsumed_ticket,
                    },
                },
            }))
        }
        CustodyLifecycleDirective::FailPreEffectMemberSource { member_error } => {
            Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(params.plan_params.operation()),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    member_error.clone(),
                    SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                        unconsumed_single_use_ticket: unconsumed_ticket,
                    },
                ),
            }))
        }
        CustodyLifecycleDirective::FailInFlightDeadlineMemberSource { member_error } => {
            Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(params.plan_params.operation()),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    member_error.clone(),
                    SeedHostDispositionCustody::PostOrInFlight {
                        disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                    },
                ),
            }))
        }
    }
}

fn assert_send<T: Send>(_value: &T) {}
fn assert_send_sync_static<T: Send + Sync + 'static>(_value: &T) {}

/// Covers: SW-03@v2
/// Contract: ISeedHostPort dispatches dynamically across &dyn ISeedHostPort, Box<dyn ISeedHostPort>, and Arc<dyn ISeedHostPort> while satisfying Send + Sync + 'static on shared handles and payloads, returning Send SeedHostPortFuture values, and deriving CustodyFinalized or SupersededLeaseToken outcomes from params and payload.
/// Arrange: three TestSeedHostPort handles at active grant sequence 3 viewed as &dyn ISeedHostPort, Box<dyn ISeedHostPort>, and Arc<dyn ISeedHostPort>, a BoundedBytes(524_288) FinalizeCustody SeedHostPortParams, and unleased, active-grant (sequence 3), and superseded-grant (sequence 2) ResumeByKey payloads.
/// Act: invoke each dyn ISeedHostPort handle, verify Send bounds on all three returned futures, and poll all three futures to completion.
/// Assert: &dyn and Box<dyn> resolve Ok(expected_output) carrying CustodyFinalized and the 524_288-byte BoundedBytes quota, while Arc<dyn> with sequence 2 resolves Err(expected_superseded_error).
#[test]
fn dyn_seed_host_port_dispatches_across_arc_box_and_shared_ref_with_send_future() {
    // Arrange
    let bounded_quota = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(524_288_u64)),
    });
    let params = build_seed_host_port_params(SeedHostPortParamsOverrides {
        plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(SeedHostOperationKind::FinalizeCustody),
            capacity_quota: Some(bounded_quota),
            ..Default::default()
        })),
    });
    let directive = TestPortDirective::Lifecycle(CustodyLifecycleDirective::CheckLeaseGrant {
        current_grant_sequence: 3_u64,
    });
    let local_adapter = TestSeedHostPort::new(TestSeedHostPortParams {
        member_id: SeedHostIdentifier::Owned,
        directive: directive.clone(),
    });
    let borrowed_port: &dyn ISeedHostPort = &local_adapter;
    let boxed_port: Box<dyn ISeedHostPort> =
        Box::new(TestSeedHostPort::new(TestSeedHostPortParams {
            member_id: SeedHostIdentifier::Owned,
            directive: directive.clone(),
        }));
    let shared_port: Arc<dyn ISeedHostPort> =
        Arc::new(TestSeedHostPort::new(TestSeedHostPortParams {
            member_id: SeedHostIdentifier::Owned,
            directive,
        }));
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let active_grant = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(3_u64),
    });
    let stale_grant = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let first_payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let second_payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        lease_context: Some(Some(build_seed_host_lease_context(
            SeedHostLeaseContextOverrides {
                fencing_token: Some(active_grant),
                ..Default::default()
            },
        ))),
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let third_payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        idempotency_key: Some(stage_key),
        lease_context: Some(Some(build_seed_host_lease_context(
            SeedHostLeaseContextOverrides {
                fencing_token: Some(stale_grant),
                ..Default::default()
            },
        ))),
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
    });
    let expected_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
        ..Default::default()
    });
    let held_bytes = expected_holding.total_byte_length();
    let expected_output = build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::CustodyFinalized {
            holding: expected_holding,
        }),
        capacity_snapshot: Some(build_seed_host_capacity_snapshot(
            SeedHostCapacitySnapshotOverrides {
                capacity_quota: Some(bounded_quota),
                obligated_bytes: Some(held_bytes),
                voluntary_bytes: Some(0_u64),
                total_held_bytes: Some(held_bytes),
                obligated_object_count: Some(1_u64),
                voluntary_object_count: Some(0_u64),
                ..Default::default()
            },
        )),
    });
    let expected_superseded_error = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::FinalizeCustody),
        cause: SeedHostInfallibleCause::SupersededLeaseToken {
            member_id: Some(SeedHostIdentifier::Owned),
            stage_key,
            presented_token: stale_grant,
            current_grant: active_grant,
            phase: SeedHostLeaseTokenFailurePhase::PreEffect {
                unconsumed_single_use_ticket: None,
            },
        },
    });
    assert_send_sync_static(&boxed_port);
    assert_send_sync_static(&shared_port);
    assert_send_sync_static(&first_payload);

    // Act
    let borrowed_future = borrowed_port.invoke(params, first_payload);
    let boxed_future = boxed_port.invoke(params, second_payload);
    let shared_future = shared_port.invoke(params, third_payload);
    assert_send(&borrowed_future);
    assert_send(&boxed_future);
    assert_send(&shared_future);
    let borrowed_outcome = poll_ready(borrowed_future);
    let boxed_outcome = poll_ready(boxed_future);
    let shared_outcome = poll_ready(shared_future);

    // Assert
    assert_eq!(borrowed_outcome, Ok(expected_output.clone()));
    assert_eq!(boxed_outcome, Ok(expected_output));
    assert_eq!(shared_outcome, Err(expected_superseded_error));
} // dyn_seed_host_port_dispatches_across_arc_box_and_shared_ref_with_send_future

/// Covers: SW-03@v2
/// Contract: invoking dyn ISeedHostPort with lease_context carrying a superseded FencingToken under ResumeByKey returns whole-error-equal SeedHostError with SupersededLeaseToken.
/// Arrange: a dyn ISeedHostPort holding active grant sequence 4, a stage idempotency key, and a SeedHostPortPayload carrying sequence-2 SeedHostLeaseContext and ResumeByKey.
/// Act: invoke port.invoke(params, payload) and poll the returned SeedHostPortFuture to completion.
/// Assert: the returned SeedHostPortReturn equals Err(expected_error) with PreEffectFailure, Owned attribution, PinCustody operation, and SupersededLeaseToken(2 vs 4).
#[test]
fn dyn_seed_host_port_refuses_superseded_fencing_token_under_lease_context() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let presented_token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let current_grant = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(4_u64),
    });
    let lease_context = build_seed_host_lease_context(SeedHostLeaseContextOverrides {
        fencing_token: Some(presented_token),
        ..Default::default()
    });
    let adapter = TestSeedHostPort::new(TestSeedHostPortParams {
        member_id: SeedHostIdentifier::Owned,
        directive: TestPortDirective::Lifecycle(CustodyLifecycleDirective::CheckLeaseGrant {
            current_grant_sequence: 4_u64,
        }),
    });
    let port: &dyn ISeedHostPort = &adapter;
    let params = build_seed_host_port_params(SeedHostPortParamsOverrides::default());
    let payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        idempotency_key: Some(stage_key),
        lease_context: Some(Some(lease_context)),
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
    });
    let expected_error = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::SupersededLeaseToken {
            member_id: Some(SeedHostIdentifier::Owned),
            stage_key,
            presented_token,
            current_grant,
            phase: SeedHostLeaseTokenFailurePhase::PreEffect {
                unconsumed_single_use_ticket: None,
            },
        },
    });

    // Act
    let outcome = poll_ready(port.invoke(params, payload));

    // Assert
    assert_eq!(outcome, Err(expected_error));
} // dyn_seed_host_port_refuses_superseded_fencing_token_under_lease_context

/// Covers: SW-03@v2
/// Contract: invoking EvictVoluntary through dyn ISeedHostPort against a non-evictable Obligated holding refuses with whole-error-equal HoldingStateConflict(ObligatedHoldingNonEvictable).
/// Arrange: an EvictVoluntary SeedHostPortParams, a ResumeByKey SeedHostPortPayload, and a dyn ISeedHostPort configured to refuse obligated eviction on a 0x77-filled CtMerkle512_4kV1 root.
/// Act: invoke port.invoke(params, payload) and poll the returned SeedHostPortFuture to completion.
/// Assert: the returned SeedHostPortReturn equals Err(expected_error) carrying ValueRefusal, Owned attribution, EvictVoluntary operation, and ObligatedHoldingNonEvictable.
#[test]
fn dyn_seed_host_port_refuses_obligated_holding_eviction_with_holding_conflict() {
    // Arrange
    let evict_plan_params = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::EvictVoluntary),
        ..Default::default()
    });
    let params = build_seed_host_port_params(SeedHostPortParamsOverrides {
        plan_params: Some(evict_plan_params),
    });
    let payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let adapter = TestSeedHostPort::new(TestSeedHostPortParams {
        member_id: SeedHostIdentifier::Owned,
        directive: TestPortDirective::Lifecycle(
            CustodyLifecycleDirective::RefuseObligatedEviction {
                target_root_fill: 0x77_u8,
            },
        ),
    });
    let port: &dyn ISeedHostPort = &adapter;
    let target_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x77_u8; 64]),
    });
    let expected_detail =
        build_seed_host_holding_conflict_detail(SeedHostHoldingConflictDetailOverrides {
            target_root: Some(target_root),
            ..Default::default()
        });
    let expected_error = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::EvictVoluntary),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(expected_detail)),
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: None,
            },
        },
    });

    // Act
    let outcome = poll_ready(port.invoke(params, payload));

    // Assert
    assert_eq!(outcome, Err(expected_error));
} // dyn_seed_host_port_refuses_obligated_holding_eviction_with_holding_conflict

/// Covers: SW-03@v2
/// Contract: deadline expiry through dyn ISeedHostPort returns PreEffectFailure (requiring no reconciliation and recovering the unconsumed SeedHostSingleUseTicket by move) before in-flight store custody, and AmbiguousInFlightFailure (requiring reconciliation with zero unconsumed ticket) while an irreversible effect is unsettled, preserving whole-error equality and opaque member-source downcasting in both phases.
/// Arrange: a two-row table over Rqbit SampleSeedHostMemberError fixtures covering pre-effect deadline expiry (with expected unconsumed SeedHostSingleUseTicket) and in-flight deadline expiry (with None ticket) over Fresh PinCustody payloads.
/// Act: invoke port.invoke(params, payload) and poll to Err(actual_error) for each row.
/// Assert: actual_error equals expected_error, disposition and requires_reconciliation() match the phase, downcast_member_source equals Some(&expected_member_error), and into_unconsumed_single_use_ticket matches expected_recovered_ticket.
#[test]
fn dyn_seed_host_port_deadline_expiry_recovers_member_source_and_ticket_by_phase() {
    // Arrange
    let pre_effect_member_error =
        build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
            member_id: Some(SeedHostIdentifier::Rqbit),
            operation: Some(SeedHostOperationKind::PinCustody),
            detail: Some(String::from("rqbit transport connect timeout")),
        });
    let in_flight_member_error =
        build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
            member_id: Some(SeedHostIdentifier::Rqbit),
            operation: Some(SeedHostOperationKind::PinCustody),
            detail: Some(String::from("rqbit in-flight deadline expired")),
        });
    let expected_outer_ticket: SeedHostSingleUseTicket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let expected_recovered_ticket: SeedHostSingleUseTicket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let cases = [
        (
            "pre_effect_deadline_expiry",
            pre_effect_member_error.clone(),
            CustodyLifecycleDirective::FailPreEffectMemberSource {
                member_error: pre_effect_member_error.clone(),
            },
            SeedHostError::new(SeedHostErrorParams {
                operation: Some(SeedHostOperationKind::PinCustody),
                cause: SeedHostInfallibleCause::from_member_source(
                    SeedHostIdentifier::Rqbit,
                    pre_effect_member_error,
                    SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                        unconsumed_single_use_ticket: Some(expected_outer_ticket),
                    },
                ),
            }),
            SeedHostDisposition::PreEffectFailure,
            false,
            Some(expected_recovered_ticket),
        ),
        (
            "in_flight_deadline_expiry",
            in_flight_member_error.clone(),
            CustodyLifecycleDirective::FailInFlightDeadlineMemberSource {
                member_error: in_flight_member_error.clone(),
            },
            SeedHostError::new(SeedHostErrorParams {
                operation: Some(SeedHostOperationKind::PinCustody),
                cause: SeedHostInfallibleCause::from_member_source(
                    SeedHostIdentifier::Rqbit,
                    in_flight_member_error,
                    SeedHostDispositionCustody::PostOrInFlight {
                        disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                    },
                ),
            }),
            SeedHostDisposition::AmbiguousInFlightFailure,
            true,
            None,
        ),
    ];

    for (
        case_name,
        expected_member_error,
        directive,
        expected_error,
        expected_disposition,
        expected_reconciliation,
        expected_ticket,
    ) in cases
    {
        let handed_ticket =
            build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
        let pin_request = build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
            single_use_ticket: Some(Some(handed_ticket)),
            ..Default::default()
        });
        let payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
            envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(pin_request)),
                },
            ))),
            ..Default::default()
        });
        let params = build_seed_host_port_params(SeedHostPortParamsOverrides::default());
        let adapter = TestSeedHostPort::new(TestSeedHostPortParams {
            member_id: SeedHostIdentifier::Rqbit,
            directive: TestPortDirective::Lifecycle(directive),
        });
        let port: &dyn ISeedHostPort = &adapter;

        // Act
        let actual_error = poll_ready(port.invoke(params, payload))
            .expect_err("deadline expiry must return Err(SeedHostError)");

        // Assert
        assert_eq!(actual_error, expected_error, "{case_name}");
        assert_eq!(
            actual_error.disposition(),
            expected_disposition,
            "{case_name}"
        );
        assert_eq!(
            actual_error.disposition().requires_reconciliation(),
            expected_reconciliation,
            "{case_name}"
        );
        assert_eq!(
            actual_error.downcast_member_source::<SampleSeedHostMemberError>(),
            Some(&expected_member_error),
            "{case_name}"
        );
        assert_eq!(
            actual_error.into_unconsumed_single_use_ticket(),
            expected_ticket,
            "{case_name}"
        );
    }
} // dyn_seed_host_port_deadline_expiry_recovers_member_source_and_ticket_by_phase
