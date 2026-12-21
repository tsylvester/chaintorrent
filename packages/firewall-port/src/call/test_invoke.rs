//! Unit tests for [`super::invoke_firewall`] unselected-member refusals and pre-dispatch payload admission refusals.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallIdentifier, FirewallOperationKind,
    FirewallPresenceNonce, FirewallPresenceNonceConstructorParamsOverrides,
    FirewallPresenceSlotFormDescriptor, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_presence_nonce,
    build_firewall_stage_plan_params,
};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot, FirewallRecoveryAction,
};
use crate::port::{FirewallInputPartsOverrides, FirewallInvocationEnvelope, build_firewall_input};

use super::interface::{
    FirewallCallParams, FirewallCallPayload, FirewallPortHandle, InvokeFirewallFn,
};
use super::invoke_firewall;
use super::mock::{
    FirewallCallDepsConstructorParamsOverrides, FirewallCallParamsOverrides,
    FirewallCallPayloadOverrides, FirewallRegisteredMemberParamsOverrides,
    build_firewall_call_deps, build_firewall_call_params, build_firewall_call_payload,
    build_firewall_registered_member,
};
use super::test_harness::{
    CapturingTracingSubscriber, LocalTestFirewallPort, TestPortFaultMode, block_on_ready,
    with_captured_telemetry,
};

/// Covers: SI-19, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: invoke_firewall refuses an unregistered FirewallIdentifier ahead of port dispatch with PreEffectFailure/UnselectedIdentifier, recovers any unconsumed FirewallPresenceNonce intact, and emits a secret-free tracing event.
/// Arrange: Linux-only FirewallCallDeps, a Macos FirewallCallParams, a Fresh payload with a 0xD3 presence nonce, and a CapturingTracingSubscriber.
/// Act: invoke invoke_firewall inside tracing::subscriber::with_default and inspect the returned error, recovered nonce, port invoke count, and captured telemetry.
/// Assert: returns exact PreEffectFailure/UnselectedIdentifier(Macos) whole error with CheckConfiguredAdapterSelection, recovers the exact 0xD3 nonce bytes, port was never invoked, and tracing recorded firewall_port.call without raw nonce bytes.
#[test]
fn invoke_firewall_refuses_unselected_identifier_and_recovers_presence_nonce() {
    // Arrange
    let port_impl =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let handle: FirewallPortHandle = port_impl.clone();
    let member = build_firewall_registered_member(
        handle,
        FirewallRegisteredMemberParamsOverrides::default(),
    );
    let deps = build_firewall_call_deps(
        BTreeMap::from([(FirewallIdentifier::Linux, member)]),
        FirewallCallDepsConstructorParamsOverrides,
    );
    let original_bytes = vec![0xD3_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let nonce = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
        nonce_bytes: Some(original_bytes.clone()),
    });
    let expected_err_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(original_bytes.clone()),
        });
    let expected_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(original_bytes),
        });
    let expected_err = FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
        disposition: FirewallPreEffectDisposition::PreEffectFailure,
        detail: FirewallPreEffectRefusalDetail::UnselectedIdentifier {
            identifier: FirewallIdentifier::Macos,
        },
        unconsumed_presence_nonce: Some(expected_err_nonce),
    });
    let params = build_firewall_call_params(FirewallCallParamsOverrides {
        identifier: Some(FirewallIdentifier::Macos),
        ..Default::default()
    });
    let payload = build_firewall_call_payload(FirewallCallPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
            FirewallInputPartsOverrides {
                presence_authorization: Some(Some(nonce)),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let subscriber = CapturingTracingSubscriber::default();
    let call_fn: InvokeFirewallFn = invoke_firewall;

    // Act
    let err = with_captured_telemetry(&subscriber, || {
        block_on_ready(call_fn(&deps, params, payload))
    })
    .expect_err("unselected identifier must be refused");

    // Assert
    assert_eq!(port_impl.invoke_count(), 0);
    assert_eq!(err, expected_err);
    assert_eq!(
        err.recovery_action(),
        FirewallRecoveryAction::CheckConfiguredAdapterSelection
    );
    let recovered = err
        .into_unconsumed_presence_nonce()
        .expect("unselected refusal must preserve unconsumed presence nonce");
    assert_eq!(recovered, expected_nonce);

    let spans = subscriber.spans.lock().expect("spans lock");
    assert!(spans.iter().any(|s| {
        s.name == "firewall_port.call"
            && s.fields.get("member_identifier").map(String::as_str) == Some("macos")
    }));
    let events = subscriber.events.lock().expect("events lock");
    assert!(events.iter().any(|e| {
        e.fields.get("disposition").map(String::as_str) == Some("pre_effect_failure")
            && e.fields.get("refusal_kind").map(String::as_str) == Some("unselected_identifier")
    }));
    let serialized = format!("{spans:?}{events:?}").to_lowercase();
    assert!(!serialized.contains("d3d3d3d3"));
} // invoke_firewall_refuses_unselected_identifier_and_recovers_presence_nonce

struct InvokeRefusalCase {
    case_name: &'static str,
    params: FirewallCallParams,
    payload: FirewallCallPayload,
    expected_error: FirewallError,
    expected_recovered: Option<FirewallPresenceNonce>,
}

/// Covers: SI-19, ST-06, BRANCH-CALL-PAYLOAD-ADMISSION-REFUSED
/// Contract: invoke_firewall short-circuits on FirewallPortPayload::admit_for_params failures (SagaRun key, disallowed execution scope, ResumeByKey on ReadOnlyInspection, cross-slot violation) and surfaces admission_error unchanged with intact nonce recovery.
/// Arrange: Linux FirewallCallDeps and four invalid payloads covering SagaRun key, SagaFinalizer on ApplyRule, ResumeByKey on QueryRule, and ApplyRule without presence nonce.
/// Act: call invoke_firewall on each invalid payload row.
/// Assert: each row returns exact ValueRefusal/ReceiptFormRefusal whole error at its FirewallReceiptSlot, extracts any unconsumed nonce intact, and never invokes the underlying port.
#[test]
fn invoke_firewall_refuses_payload_admission_failures_and_recovers_presence_nonce() {
    // Arrange
    let port_impl =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let handle: FirewallPortHandle = port_impl.clone();
    let member = build_firewall_registered_member(
        handle,
        FirewallRegisteredMemberParamsOverrides::default(),
    );
    let deps = build_firewall_call_deps(
        BTreeMap::from([(FirewallIdentifier::Linux, member)]),
        FirewallCallDepsConstructorParamsOverrides,
    );
    let apply_params = build_firewall_call_params(FirewallCallParamsOverrides::default());
    let query_params = build_firewall_call_params(FirewallCallParamsOverrides {
        plan_params: Some(build_firewall_stage_plan_params(
            FirewallStagePlanParamsConstructorParamsOverrides {
                operation_kind: Some(FirewallOperationKind::QueryRule),
                effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let cases = [
        InvokeRefusalCase {
            case_name: "BRANCH-CALL-PAYLOAD-ADMISSION-REFUSED: saga_run_key",
            params: apply_params,
            payload: build_firewall_call_payload(FirewallCallPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaRun),
                        ..Default::default()
                    },
                )),
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0x31_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                ))),
            }),
            expected_error: FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::StagePlanParameters,
                    },
                    unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                        FirewallPresenceNonceConstructorParamsOverrides {
                            nonce_bytes: Some(vec![0x31_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_recovered: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![0x31_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
        },
        InvokeRefusalCase {
            case_name: "BRANCH-CALL-PAYLOAD-ADMISSION-REFUSED: saga_finalizer_on_apply_rule",
            params: apply_params,
            payload: build_firewall_call_payload(FirewallCallPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                        ..Default::default()
                    },
                )),
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0x32_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                ))),
            }),
            expected_error: FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::StagePlanParameters,
                    },
                    unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                        FirewallPresenceNonceConstructorParamsOverrides {
                            nonce_bytes: Some(vec![0x32_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_recovered: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![0x32_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
        },
        InvokeRefusalCase {
            case_name: "BRANCH-CALL-PAYLOAD-ADMISSION-REFUSED: resume_by_key_on_read_only",
            params: query_params,
            payload: build_firewall_call_payload(FirewallCallPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
                ..Default::default()
            }),
            expected_error: FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::InvocationEnvelope,
                    },
                    unconsumed_presence_nonce: None,
                },
            ),
            expected_recovered: None,
        },
        InvokeRefusalCase {
            case_name: "BRANCH-CALL-PAYLOAD-ADMISSION-REFUSED: missing_mutation_presence",
            params: apply_params,
            payload: build_firewall_call_payload(FirewallCallPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        presence_authorization: Some(None),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            expected_error: FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::CrossSlotRelation,
                    },
                    unconsumed_presence_nonce: None,
                },
            ),
            expected_recovered: None,
        },
    ];

    for case in cases {
        // Act
        let err = block_on_ready(invoke_firewall(&deps, case.params, case.payload))
            .expect_err(case.case_name);

        // Assert
        assert_eq!(err, case.expected_error, "case {}", case.case_name);
        assert_eq!(
            err.into_unconsumed_presence_nonce(),
            case.expected_recovered,
            "case {}",
            case.case_name
        );
    }
    assert_eq!(port_impl.invoke_count(), 0);
} // invoke_firewall_refuses_payload_admission_failures_and_recovers_presence_nonce
