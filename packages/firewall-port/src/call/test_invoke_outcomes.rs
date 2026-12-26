//! Unit tests for [`super::invoke_firewall`] `ResumeByKey` acceptance refusals, opaque port-error propagation with downcasting and single-use recovery, and successful Fresh/ResumeByKey dispatch.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallFinalityMode, FirewallIdentifier,
    FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallPortRangeConstructorParamsOverrides, FirewallPresenceNonceConstructorParamsOverrides,
    FirewallRuleAppliedStatus, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_member_declaration,
    build_firewall_port_range, build_firewall_presence_nonce, build_firewall_stage_plan_params,
};
use crate::error::{
    FirewallError, FirewallPostCustodyDisposition, FirewallPostCustodyMemberParams,
    FirewallPreEffectDisposition, FirewallPreEffectMemberParams, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot, SampleFirewallMemberError,
    SampleFirewallMemberErrorOverrides, build_boxed_firewall_member_error,
    build_sample_firewall_member_error,
};
use crate::port::{FirewallInputPartsOverrides, FirewallInvocationEnvelope, build_firewall_input};

use super::interface::FirewallPortHandle;
use super::invoke_firewall;
use super::mock::{
    FirewallCallDepsConstructorParamsOverrides, FirewallCallParamsOverrides,
    FirewallCallPayloadOverrides, FirewallRegisteredMemberParamsOverrides,
    build_firewall_call_deps, build_firewall_call_params, build_firewall_call_payload,
    build_firewall_registered_member,
};
use super::test_harness::{LocalTestFirewallPort, TestPortFaultMode, block_on_ready};

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CALL-RESUME-ACCEPTANCE-REFUSED@v2
/// Contract: invoke_firewall refuses ResumeByKey when no (PrincipalIdFormDescriptor, FirewallActivePresenceForm) candidate passes ReceiptCheck admit_firewall_composition, mapping the furthest refusal to its exact FirewallReceiptSlot with zero unconsumed nonce.
/// Arrange: Linux member accepting ports 6881..=6900 and strictly Compensable finality, plus ResumeByKey payloads requesting out-of-envelope port 7000 and unsupported Resumable finality.
/// Act: invoke invoke_firewall on both ResumeByKey calls.
/// Assert: both return exact ValueRefusal/ReceiptFormRefusal(StagePlanParameters) whole errors with None unconsumed nonce and zero port calls.
#[test]
fn invoke_firewall_refuses_resume_by_key_when_plan_violates_member_declaration() {
    // Arrange
    let declaration =
        build_firewall_member_declaration(FirewallMemberDeclarationConstructorParamsOverrides {
            admitted_port_envelope: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(6_881),
                    end_port: Some(6_900),
                },
            )),
            max_explicit_range_ports: Some(20),
            supported_finality_modes: Some(BTreeSet::from([FirewallFinalityMode::Compensable])),
            ..Default::default()
        });
    let port_impl =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let handle: FirewallPortHandle = port_impl.clone();
    let member = build_firewall_registered_member(
        handle,
        FirewallRegisteredMemberParamsOverrides {
            declaration: Some(declaration),
        },
    );
    let deps = build_firewall_call_deps(
        BTreeMap::from([(FirewallIdentifier::Linux, member)]),
        FirewallCallDepsConstructorParamsOverrides,
    );

    let out_of_envelope_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(7_000),
                    end_port: Some(7_000),
                },
            )),
            ..Default::default()
        });
    let unsupported_finality_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Resumable,
            }),
            ..Default::default()
        });

    // Act
    let env_err = block_on_ready(invoke_firewall(
        &deps,
        build_firewall_call_params(FirewallCallParamsOverrides {
            plan_params: Some(out_of_envelope_plan),
            ..Default::default()
        }),
        build_firewall_call_payload(FirewallCallPayloadOverrides {
            envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect_err("out-of-envelope ResumeByKey refused");
    let fin_err = block_on_ready(invoke_firewall(
        &deps,
        build_firewall_call_params(FirewallCallParamsOverrides {
            plan_params: Some(unsupported_finality_plan),
            ..Default::default()
        }),
        build_firewall_call_payload(FirewallCallPayloadOverrides {
            envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect_err("unsupported finality ResumeByKey refused");

    // Assert
    assert_eq!(
        env_err,
        FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::StagePlanParameters,
            },
            unconsumed_presence_nonce: None,
        })
    );
    assert!(env_err.into_unconsumed_presence_nonce().is_none());
    assert_eq!(
        fin_err,
        FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::StagePlanParameters,
            },
            unconsumed_presence_nonce: None,
        })
    );
    assert!(fin_err.into_unconsumed_presence_nonce().is_none());
    assert_eq!(port_impl.invoke_count(), 0);
} // invoke_firewall_refuses_resume_by_key_when_plan_violates_member_declaration

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CALL-PORT-ERROR@v2
/// Contract: invoke_firewall propagates port Err(port_error) unchanged without re-wrapping, preserving opaque member error downcasting and unconsumed presence recovery.
/// Arrange: Linux FirewallCallDeps backed by ports returning pre-effect and post-custody SampleFirewallMemberError instances.
/// Act: call invoke_firewall against both ports.
/// Assert: both outer errors equal expected FirewallError values, pre-effect error downcasts to whole expected SampleFirewallMemberError(503, "os_prompt_cancelled") and recovers exact presence nonce, and post-custody error downcasts to whole expected SampleFirewallMemberError(504, "kernel_rule_commit_failed") with None recovery.
#[test]
fn invoke_firewall_propagates_port_error_unchanged_preserving_downcast_and_recovery() {
    // Arrange
    let pre_port: FirewallPortHandle = LocalTestFirewallPort::new(
        FirewallIdentifier::Linux,
        TestPortFaultMode::ReturnPreEffectMemberError {
            reason_code: 503,
            label: "os_prompt_cancelled".to_owned(),
        },
    );
    let pre_deps = build_firewall_call_deps(
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_registered_member(
                pre_port,
                FirewallRegisteredMemberParamsOverrides::default(),
            ),
        )]),
        FirewallCallDepsConstructorParamsOverrides,
    );
    let post_port: FirewallPortHandle = LocalTestFirewallPort::new(
        FirewallIdentifier::Linux,
        TestPortFaultMode::ReturnPostCustodyMemberError {
            reason_code: 504,
            label: "kernel_rule_commit_failed".to_owned(),
        },
    );
    let post_deps = build_firewall_call_deps(
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_registered_member(
                post_port,
                FirewallRegisteredMemberParamsOverrides::default(),
            ),
        )]),
        FirewallCallDepsConstructorParamsOverrides,
    );

    let payload_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0x77_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
            ..Default::default()
        });
    let expected_outer_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0x77_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
            ..Default::default()
        });
    let expected_recovered_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0x77_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
            ..Default::default()
        });
    let expected_pre_member =
        build_sample_firewall_member_error(SampleFirewallMemberErrorOverrides {
            reason_code: Some(503),
            detail_label: Some("os_prompt_cancelled".to_owned()),
        });
    let expected_pre_outer = FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
        disposition: FirewallPreEffectDisposition::PreEffectFailure,
        member_source: build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides {
            reason_code: Some(503),
            detail_label: Some("os_prompt_cancelled".to_owned()),
        }),
        unconsumed_presence_nonce: Some(expected_outer_nonce),
    });
    let expected_post_member =
        build_sample_firewall_member_error(SampleFirewallMemberErrorOverrides {
            reason_code: Some(504),
            detail_label: Some("kernel_rule_commit_failed".to_owned()),
        });
    let expected_post_outer =
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
            member_source: build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides {
                reason_code: Some(504),
                detail_label: Some("kernel_rule_commit_failed".to_owned()),
            }),
        });
    // Act
    let pre_err = block_on_ready(invoke_firewall(
        &pre_deps,
        build_firewall_call_params(FirewallCallParamsOverrides::default()),
        build_firewall_call_payload(FirewallCallPayloadOverrides {
            envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                FirewallInputPartsOverrides {
                    presence_authorization: Some(Some(payload_nonce)),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }),
    ))
    .expect_err("pre-effect port error must propagate");

    let post_err = block_on_ready(invoke_firewall(
        &post_deps,
        build_firewall_call_params(FirewallCallParamsOverrides::default()),
        build_firewall_call_payload(FirewallCallPayloadOverrides::default()),
    ))
    .expect_err("post-custody port error must propagate");

    // Assert
    assert_eq!(pre_err, expected_pre_outer);
    let downcast = pre_err
        .downcast_member_source::<SampleFirewallMemberError>()
        .expect("opaque member error must downcast");
    assert_eq!(downcast, &expected_pre_member);
    assert_eq!(
        pre_err.into_unconsumed_presence_nonce(),
        Some(expected_recovered_nonce)
    );

    assert_eq!(post_err, expected_post_outer);
    let post_downcast = post_err
        .downcast_member_source::<SampleFirewallMemberError>()
        .expect("post-custody opaque error must downcast");
    assert_eq!(post_downcast, &expected_post_member);
    assert!(post_err.into_unconsumed_presence_nonce().is_none());
} // invoke_firewall_propagates_port_error_unchanged_preserving_downcast_and_recovery

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CALL-PORT-SUCCESS@v2
/// Contract: invoke_firewall dispatches admitted Fresh and settled ResumeByKey calls to the selected member port and returns FirewallOutput directly.
/// Arrange: healthy Linux FirewallCallDeps, a shared StageExecution idempotency key, and a Fresh ApplyRule payload.
/// Act: invoke invoke_firewall with Fresh, then invoke invoke_firewall with ResumeByKey under the same key.
/// Assert: both return identical FirewallOutput carrying Provisional status and initial fencing token.
#[test]
fn invoke_firewall_succeeds_for_fresh_and_resume_by_key() {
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
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = build_firewall_call_params(FirewallCallParamsOverrides::default());
    let nonce = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        nonce_bytes: Some(vec![0x9E_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ..Default::default()
    });

    // Act
    let fresh_out = block_on_ready(invoke_firewall(
        &deps,
        params,
        build_firewall_call_payload(FirewallCallPayloadOverrides {
            idempotency_key: Some(key),
            envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                FirewallInputPartsOverrides {
                    presence_authorization: Some(Some(nonce)),
                    ..Default::default()
                },
            ))),
        }),
    ))
    .expect("fresh invoke_firewall succeeds");

    let resume_out = block_on_ready(invoke_firewall(
        &deps,
        params,
        build_firewall_call_payload(FirewallCallPayloadOverrides {
            idempotency_key: Some(key),
            envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect("settled ResumeByKey invoke_firewall succeeds");

    // Assert
    assert_eq!(port_impl.invoke_count(), 2);
    assert_eq!(resume_out, fresh_out);
    assert_eq!(
        fresh_out.applied_status(),
        FirewallRuleAppliedStatus::Provisional
    );
    assert_eq!(
        fresh_out.settled_fencing_token(),
        Some(FencingToken::initial())
    );
} // invoke_firewall_succeeds_for_fresh_and_resume_by_key
