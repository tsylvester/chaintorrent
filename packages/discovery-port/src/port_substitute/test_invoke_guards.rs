//! Unit tests for `IDiscoveryPort::invoke` lock poisoning, envelope/selection/receipt/locator/root guards, FIFO audit ring buffer, and outer-edge fault transitions in [`super`] (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    MerkleStreamLocatorViewOverrides, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorPayloadView, SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, arb_malformed_swarm_locator_product_for_form,
    build_merkle_stream_locator_view, build_swarm_locator_product, build_swarm_locator_view,
};

use crate::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInputSlot,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryStagePlanParamsOverrides, build_discovery_declaration,
    build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryErrorCauseKind,
    DiscoveryMemberSourceErrorParams, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};
use crate::port::{DiscoveryPortParamsOverrides, IDiscoveryPort, build_discovery_port_params};

use super::test_helpers::{TelemetryCaptureGuard, poison_substitute_lock, poll_port_future};
use super::{
    DiscoveryOuterEdgeFault, DiscoveryPortSubstituteOverrides, DiscoverySubstituteMemberError,
    DiscoverySubstituteScriptedStep, DiscoverySubstituteServiceState,
    EnqueueDiscoverySubstituteStepsParamsOverrides, MAX_SUBSTITUTE_RECORDED_INVOCATIONS,
    SetDiscoverySubstituteStateParamsOverrides, build_discovery_port_substitute,
    build_enqueue_discovery_substitute_steps_params, build_set_discovery_substitute_state_params,
};

/// Covers: SW-02, BRANCH-INVOKE-LOCK-POISONED
/// Contract: IDiscoveryPort::invoke fails closed with PreEffectFailure, OpaqueMemberSource, member == Some(id), and downcastable DiscoverySubstituteMemberError::StateLockPoisoned when the internal Mutex is poisoned.
/// Arrange: an Arc<DiscoveryPortSubstitute> for Dht whose internal Mutex is poisoned, plus a valid Fresh invocation payload and stage plan.
/// Act: invoke IDiscoveryPort::invoke and poll the future to completion.
/// Assert: outcome equals outer DiscoveryError with PreEffectFailure, OpaqueMemberSource, Some(Dht), and downcast_member_source recovers StateLockPoisoned { member: Dht }.
#[test]
fn invoke_surfaces_opaque_pre_effect_error_when_mutex_is_poisoned() {
    // Arrange
    let sub = Arc::new(build_discovery_port_substitute(
        DiscoveryPortSubstituteOverrides::default(),
    ));
    poison_substitute_lock(&sub);
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default());
    let payload =
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides::default());

    // Act
    let err = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan),
        }),
        payload,
    ))
    .expect_err("poisoned mutex fails invoke");

    // Assert
    assert_eq!(
        err,
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::PreEffectFailure,
            member: DiscoveryIdentifier::Dht,
            source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                member: DiscoveryIdentifier::Dht,
            }),
        })
    );
    assert_eq!(err.disposition(), DiscoveryDisposition::PreEffectFailure);
    assert_eq!(
        err.cause_kind(),
        DiscoveryErrorCauseKind::OpaqueMemberSource
    );
    assert_eq!(err.member(), Some(DiscoveryIdentifier::Dht));
    assert!(err.source().is_some());
    assert_eq!(
        err.downcast_member_source::<DiscoverySubstituteMemberError>(),
        Some(&DiscoverySubstituteMemberError::StateLockPoisoned {
            member: DiscoveryIdentifier::Dht,
        })
    );
} // invoke_surfaces_opaque_pre_effect_error_when_mutex_is_poisoned

/// Covers: SW-02, BRANCH-INVOKE-UNSUPPORTED-RESUME-ENVELOPE
/// Contract: ResumeByKey records the invocation with received_query_form: None and received_locator_count: 0, enforces FIFO eviction at 256 recorded entries while incrementing total_invocation_count, leaves pending scripted_steps unconsumed, and returns ValueRefusal with UnsupportedResumeEnvelope.
/// Arrange: a Dht substitute with one pending scripted step and a ResumeByKey payload carrying a StageIdempotencyKey.
/// Act: invoke ResumeByKey 258 times and inspect the last error and substitute snapshot.
/// Assert: the error equals DiscoveryError::from_refusal_detail with UnsupportedResumeEnvelope, total_invocation_count is 258, recorded_invocations retains the latest 256 entries starting at sequence 3 with None/0, and pending_scripted_steps remains 1.
#[test]
fn invoke_refuses_resume_by_key_without_consuming_steps_and_bounds_audit_ring() {
    // Arrange
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides::default());
    let _ = sub
        .enqueue_scripted_steps(build_enqueue_discovery_substitute_steps_params(
            EnqueueDiscoverySubstituteStepsParamsOverrides::default(),
        ))
        .expect("enqueue one step");
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let expected_err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition: DiscoveryDisposition::ValueRefusal,
        member: Some(DiscoveryIdentifier::Dht),
        detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
            idempotency_key: key,
            effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
        },
    });

    // Act
    let mut last_err = None;
    for _ in 0..(MAX_SUBSTITUTE_RECORDED_INVOCATIONS + 2) {
        let outcome = poll_port_future(sub.invoke(
            build_discovery_port_params(DiscoveryPortParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(DiscoveryInvocationEnvelope::ResumeByKey),
            }),
        ));
        last_err = Some(outcome.expect_err("ResumeByKey is refused"));
    }
    let snap = sub.snapshot().expect("snapshot succeeds");

    // Assert
    assert_eq!(last_err.expect("recorded error"), expected_err);
    assert_eq!(
        snap.total_invocation_count,
        u64::try_from(MAX_SUBSTITUTE_RECORDED_INVOCATIONS + 2).expect("fits u64")
    );
    assert_eq!(
        snap.recorded_invocations.len(),
        MAX_SUBSTITUTE_RECORDED_INVOCATIONS
    );
    assert_eq!(snap.recorded_invocations[0].invocation_sequence, 3_u64);
    assert_eq!(snap.recorded_invocations[0].received_query_form, None);
    assert_eq!(snap.recorded_invocations[0].received_locator_count, 0_usize);
    assert_eq!(snap.pending_scripted_steps, 1_usize);
} // invoke_refuses_resume_by_key_without_consuming_steps_and_bounds_audit_ring

/// Covers: SW-02, BRANCH-INVOKE-UNSELECTED-MEMBER
/// Contract: when params.plan_params excludes self.identifier(), invoke records the Fresh invocation without consuming scripted_steps and returns ValueRefusal with UnselectedIdentifier.
/// Arrange: a Dht substitute with one pending scripted step and a stage plan configured only for DiscoveryIdentifier::Local.
/// Act: invoke IDiscoveryPort::invoke with a Fresh payload.
/// Assert: outcome equals DiscoveryError::from_refusal_detail with UnselectedIdentifier { identifier: Dht }, invocation is recorded with Some(query_form), and pending_scripted_steps remains 1.
#[test]
fn invoke_refuses_unselected_member_before_receipt_or_scripted_steps() {
    // Arrange
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides::default());
    let _ = sub
        .enqueue_scripted_steps(build_enqueue_discovery_substitute_steps_params(
            EnqueueDiscoverySubstituteStepsParamsOverrides::default(),
        ))
        .expect("enqueue one step");
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Local])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let payload =
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides::default());

    // Act
    let err = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan),
        }),
        payload,
    ))
    .expect_err("unselected member refused");
    let snap = sub.snapshot().expect("snapshot succeeds");

    // Assert
    assert_eq!(
        err,
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Dht),
            detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::Dht,
            },
        })
    );
    assert_eq!(snap.recorded_invocations.len(), 1);
    assert!(snap.recorded_invocations[0].received_query_form.is_some());
    assert_eq!(snap.pending_scripted_steps, 1);
} // invoke_refuses_unselected_member_before_receipt_or_scripted_steps

/// Covers: SW-02, BRANCH-INVOKE-PRE-DECODE-QUERY-RECEIPT-REFUSAL
/// Contract: when accept_discovery(SingleMember, QueryReceipt) fails on an unaccepted query form or disallowed IdempotencyScopeKind, invoke maps the refusal to ValueRefusal attributed to Some(self.identifier()) without consuming scripted_steps.
/// Arrange: a Dht substitute accepting only BitTorrentV1 RootOnly FieldFrame, a valid MerkleStreamNative RootOnly query, and a SagaRun-scoped idempotency key.
/// Act: invoke with the unaccepted query form and with the disallowed idempotency scope.
/// Assert: both return ValueRefusal with ReceiptFormRefusal(InputLocatorQuery) attributed to Some(Dht) and leave pending_scripted_steps untouched.
#[test]
fn invoke_maps_pre_decode_query_receipt_refusals_without_consuming_steps() {
    // Arrange
    let unaccepted_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides::default());
    let _ = sub
        .enqueue_scripted_steps(build_enqueue_discovery_substitute_steps_params(
            EnqueueDiscoverySubstituteStepsParamsOverrides::default(),
        ))
        .expect("enqueue one step");
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default());
    let unaccepted_query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(unaccepted_form),
        locators: None,
    });
    let bad_scope_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let valid_query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides::default());

    // Act
    let form_err = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(unaccepted_query)),
            ..DiscoveryInvocationPayloadOverrides::default()
        }),
    ))
    .expect_err("unaccepted query form refused");
    let scope_err = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            idempotency_key: Some(bad_scope_key),
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(valid_query.clone())),
        }),
    ))
    .expect_err("SagaRun idempotency scope refused");
    let snap = sub.snapshot().expect("snapshot succeeds");

    // Assert
    assert_eq!(
        form_err,
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Dht),
            detail: DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: unaccepted_form,
                },
            },
        })
    );
    assert_eq!(
        scope_err,
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Dht),
            detail: DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: valid_query.query_form(),
                },
            },
        })
    );
    assert_eq!(snap.pending_scripted_steps, 1);
} // invoke_maps_pre_decode_query_receipt_refusals_without_consuming_steps

/// Covers: SW-02, BRANCH-INVOKE-MALFORMED-LOCATOR-VALUE-REFUSAL
/// Contract: when QueryReceipt acceptance passes but SwarmLocatorProduct::decode_receipt fails on a malformed locator, invoke fails closed with ValueRefusal carrying DiscoveryRefusalDetail::SwarmLocators without consuming scripted_steps.
/// Arrange: a Dht substitute with one pending step and a Fresh query wrapping a malformed SwarmLocatorProduct generated under its accepted form.
/// Act: invoke IDiscoveryPort::invoke with the malformed locator query.
/// Assert: outcome returns ValueRefusal attributed to Some(Dht) carrying the exact SwarmLocatorsError from decode_receipt, and pending_scripted_steps stays 1.
#[test]
fn invoke_refuses_malformed_locator_payload_with_value_refusal() {
    // Arrange
    let accepted_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides::default());
    let _ = sub
        .enqueue_scripted_steps(build_enqueue_discovery_substitute_steps_params(
            EnqueueDiscoverySubstituteStepsParamsOverrides::default(),
        ))
        .expect("enqueue one step");
    let mut runner = TestRunner::deterministic();
    let malformed =
        arb_malformed_swarm_locator_product_for_form(accepted_form.swarm_locator_form())
            .new_tree(&mut runner)
            .expect("malformed locator generated")
            .current();
    let expected_locator_err = malformed
        .decode_receipt(
            protocol_products::swarm_locators::DecodeSwarmLocatorParams {
                accepted_form: accepted_form.swarm_locator_form(),
            },
        )
        .expect_err("malformed locator fails decode_receipt");
    let query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(accepted_form),
        locators: Some(vec![malformed]),
    });
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default());

    // Act
    let err = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(query)),
            ..DiscoveryInvocationPayloadOverrides::default()
        }),
    ))
    .expect_err("malformed locator refused");
    let snap = sub.snapshot().expect("snapshot succeeds");

    // Assert
    assert_eq!(
        err,
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Dht),
            detail: DiscoveryRefusalDetail::SwarmLocators(expected_locator_err),
        })
    );
    assert_eq!(snap.pending_scripted_steps, 1);
} // invoke_refuses_malformed_locator_payload_with_value_refusal

/// Covers: SW-02, BRANCH-INVOKE-DIVERGENT-MULTI-HOMED-ROOT-REFUSAL
/// Contract: when multi-homed query locators decode cleanly but a secondary locator commits to a different MerkleRoot than the primary locator, invoke returns ValueRefusal with QueryObjectRootMismatch without consuming scripted_steps.
/// Arrange: a Dht substitute with one pending step and a two-locator query pairing root_a (primary) and root_b (secondary).
/// Act: invoke IDiscoveryPort::invoke with the divergent multi-homed query.
/// Assert: outcome equals DiscoveryError::from_refusal_detail with QueryObjectRootMismatch { expected_root: root_a, actual_root: root_b }, and pending_scripted_steps remains 1.
#[test]
fn invoke_refuses_divergent_multi_homed_object_roots() {
    // Arrange
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_a = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x21_u8; 64]),
        ..MerkleRootConstructorParamsOverrides::default()
    });
    let root_b = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x22_u8; 64]),
        ..MerkleRootConstructorParamsOverrides::default()
    });
    let primary = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(query_form.swarm_locator_form()),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: root_a,
            }),
            ..SwarmLocatorViewOverrides::default()
        })),
    });
    let secondary = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: root_b,
            }),
            addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides::default()),
            )),
        })),
    });
    let query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query_form),
        locators: Some(vec![primary, secondary]),
    });
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides::default());
    let _ = sub
        .enqueue_scripted_steps(build_enqueue_discovery_substitute_steps_params(
            EnqueueDiscoverySubstituteStepsParamsOverrides::default(),
        ))
        .expect("enqueue one step");
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default());

    // Act
    let err = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(query)),
            ..DiscoveryInvocationPayloadOverrides::default()
        }),
    ))
    .expect_err("divergent multi-homed roots refused");
    let snap = sub.snapshot().expect("snapshot succeeds");

    // Assert
    assert_eq!(
        err,
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Dht),
            detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                expected_root: root_a,
                actual_root: root_b,
            },
        })
    );
    assert_eq!(snap.pending_scripted_steps, 1);
} // invoke_refuses_divergent_multi_homed_object_roots

/// Covers: SW-02, BRANCH-INVOKE-OUTER-EDGE-FAULT-MEMBER-SOURCE
/// Contract: when the effective service state (popped from OneShot or PersistTransition scripted_steps, or read from active_state) is OuterEdgeFault(fault), invoke surfaces DiscoveryError::from_member_source with fault.disposition(), downcastable DiscoverySubstituteMemberError::OuterEdgeFault, and emits request_deadline in tracing on RequestDeadlineElapsed.
/// Arrange: a Pex substitute starting Available with scripted OneShot(RequestDeadlineElapsed), PersistTransition(RemoteTargetRefusal), and a third unscripted call inheriting RemoteTargetRefusal, under a TelemetryCaptureGuard.
/// Act: invoke IDiscoveryPort::invoke three consecutive times and also verify TransportUnavailable and RemoteProtocolCorruption.
/// Assert: call 1 returns PreEffectFailure + RequestDeadlineElapsed (seq 1) with request_deadline telemetry, call 2 returns ValueRefusal + RemoteTargetRefusal (seq 2) persisting active_state, call 3 inherits RemoteTargetRefusal (seq 3), and all four faults match fault.disposition().
#[test]
fn invoke_surfaces_scripted_and_active_outer_edge_faults_with_downcast_and_telemetry() {
    // Arrange
    let decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Pex),
        ..DiscoveryDeclarationOverrides::default()
    });
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides {
        declaration: Some(decl),
        scripted_steps: Some(vec![
            DiscoverySubstituteScriptedStep::OneShot {
                state: DiscoverySubstituteServiceState::OuterEdgeFault(
                    DiscoveryOuterEdgeFault::RequestDeadlineElapsed,
                ),
            },
            DiscoverySubstituteScriptedStep::PersistTransition {
                next_state: DiscoverySubstituteServiceState::OuterEdgeFault(
                    DiscoveryOuterEdgeFault::RemoteTargetRefusal,
                ),
            },
        ]),
        ..DiscoveryPortSubstituteOverrides::default()
    });
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Pex])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let payload =
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides::default());
    let telemetry = TelemetryCaptureGuard::install();

    // Act
    let err1 = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("call 1 fails with RequestDeadlineElapsed");
    let err2 = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("call 2 fails with RemoteTargetRefusal");
    let err3 = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("call 3 inherits persisted RemoteTargetRefusal");
    let snap = sub.snapshot().expect("snapshot succeeds");
    let _ = sub
        .set_service_state(build_set_discovery_substitute_state_params(
            SetDiscoverySubstituteStateParamsOverrides {
                state: Some(DiscoverySubstituteServiceState::OuterEdgeFault(
                    DiscoveryOuterEdgeFault::TransportUnavailable,
                )),
            },
        ))
        .expect("set TransportUnavailable");
    let err4 = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("call 4 fails with TransportUnavailable");
    let _ = sub
        .set_service_state(build_set_discovery_substitute_state_params(
            SetDiscoverySubstituteStateParamsOverrides {
                state: Some(DiscoverySubstituteServiceState::OuterEdgeFault(
                    DiscoveryOuterEdgeFault::RemoteProtocolCorruption,
                )),
            },
        ))
        .expect("set RemoteProtocolCorruption");
    let err5 = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan),
        }),
        payload,
    ))
    .expect_err("call 5 fails with RemoteProtocolCorruption");
    let captured = telemetry.snapshot();

    // Assert
    let expected_faults = [
        (err1, DiscoveryOuterEdgeFault::RequestDeadlineElapsed, 1_u64),
        (err2, DiscoveryOuterEdgeFault::RemoteTargetRefusal, 2_u64),
        (err3, DiscoveryOuterEdgeFault::RemoteTargetRefusal, 3_u64),
        (err4, DiscoveryOuterEdgeFault::TransportUnavailable, 4_u64),
        (
            err5,
            DiscoveryOuterEdgeFault::RemoteProtocolCorruption,
            5_u64,
        ),
    ];
    for (err, fault, seq) in expected_faults {
        let expected_member = DiscoverySubstituteMemberError::OuterEdgeFault {
            member: DiscoveryIdentifier::Pex,
            fault,
            invocation_sequence: seq,
        };
        assert_eq!(
            err,
            DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
                disposition: fault.disposition(),
                member: DiscoveryIdentifier::Pex,
                source: Box::new(expected_member.clone()),
            })
        );
        assert_eq!(
            err.downcast_member_source::<DiscoverySubstituteMemberError>(),
            Some(&expected_member)
        );
    }
    assert_eq!(
        snap.active_state,
        DiscoverySubstituteServiceState::OuterEdgeFault(
            DiscoveryOuterEdgeFault::RemoteTargetRefusal
        )
    );
    assert!(
        captured
            .events
            .iter()
            .any(|ev| { ev.fields.values().any(|v| v.contains("request_deadline")) })
    );
} // invoke_surfaces_scripted_and_active_outer_edge_faults_with_downcast_and_telemetry
