//! Unit tests for [`FirewallPortPayload::admit_for_params`] pre-effect refusal paths and valid `Fresh` / `ResumeByKey` admission.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallConsentPolicy, FirewallFinalityMode, FirewallIdentifier,
    FirewallOperationKind, FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallRuleBaseFormOverrides,
    FirewallRuleFormDescriptor, FirewallRuleSpecConstructorParamsOverrides,
    FirewallStageEffectMode, FirewallStagePlanParamsConstructorParamsOverrides,
    build_firewall_port_range, build_firewall_presence_nonce, build_firewall_rule_base_form,
    build_firewall_rule_spec, build_firewall_stage_plan_params,
};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};

use super::interface::{
    FirewallInput, FirewallInvocationEnvelope, FirewallInvocationEnvelopeKind,
    FirewallPortLeaseContext,
};
use super::mock::{
    FirewallInputPartsOverrides, FirewallPortParamsConstructorParamsOverrides,
    FirewallPortPayloadOverrides, build_firewall_input, build_firewall_port_params,
    build_firewall_port_payload,
};

/// Covers: SI-19, ST-06, BRANCH-PAYLOAD-ADMIT-SAGA-RUN-KEY-REFUSED, BRANCH-PAYLOAD-ADMIT-EXECUTION-SCOPE-REFUSED, BRANCH-PAYLOAD-ADMIT-RESUME-ON-READ-ONLY-REFUSED, BRANCH-PAYLOAD-ADMIT-FRESH-ON-RECLAIMED-LEASE-REFUSED, BRANCH-PAYLOAD-ADMIT-CROSS-SLOT-PRESENCE-REFUSED, BRANCH-PAYLOAD-ADMIT-RULE-FORM-OR-PORT-RANGE-REFUSED
/// Contract: FirewallPortPayload::admit_for_params refuses SagaRun keys, incompatible execution scopes, ResumeByKey on read-only stages, Fresh on reclaimed leases, cross-slot presence violations, and rule-form or port-range mismatches with ValueRefusal + exact FirewallReceiptSlot while recovering any unconsumed FirewallPresenceNonce.
/// Arrange: table of eight refusal cases covering every pre-effect refusal branch (including rule-form mismatch, Random-range escape, and ExplicitPort mismatch).
/// Act: invoke payload.admit_for_params(params) on each case.
/// Assert: every case returns Err(FirewallError) with ValueRefusal, exact ReceiptFormRefusal slot, and intact unconsumed presence nonce recovery parity.
#[test]
fn payload_admit_for_params_refuses_invalid_invocations_and_recovers_presence_nonce() {
    // Arrange
    let apply_params =
        build_firewall_port_params(FirewallPortParamsConstructorParamsOverrides::default());
    let query_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::QueryRule),
            effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
            ..Default::default()
        });
    let query_params = build_firewall_port_params(FirewallPortParamsConstructorParamsOverrides {
        plan_params: Some(query_plan),
        ..Default::default()
    });
    let reclaimed_params =
        build_firewall_port_params(FirewallPortParamsConstructorParamsOverrides {
            plan_params: Some(apply_params.plan_params()),
            lease_context: Some(FirewallPortLeaseContext::ReclaimedLease {
                fencing_token: build_fencing_token(
                    FencingTokenConstructorParamsOverrides::default(),
                ),
            }),
        });
    let random_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_selection_mode: Some(FirewallPortSelectionMode::Random),
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(10_000),
                    end_port: Some(10_050),
                },
            )),
            ..Default::default()
        });
    let random_params = build_firewall_port_params(FirewallPortParamsConstructorParamsOverrides {
        plan_params: Some(random_plan),
        ..Default::default()
    });
    let out_of_range_random_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
            rule_form: Some(random_plan.expected_rule_form(
                FirewallIdentifier::Linux,
                PrincipalIdFormDescriptor::EvmBytes20,
            )),
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(10_051),
                    end_port: Some(10_060),
                },
            )),
            ..Default::default()
        });
    let wrong_explicit_port_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(6_882),
                    end_port: Some(6_882),
                },
            )),
            ..Default::default()
        });
    let wrong_rule_form_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
            rule_form: Some(FirewallRuleFormDescriptor::QueryRuleState {
                base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
                consent_policy: FirewallConsentPolicy::Prompt,
            }),
            ..Default::default()
        });

    let cases = [
        (
            "BRANCH-PAYLOAD-ADMIT-SAGA-RUN-KEY-REFUSED",
            apply_params,
            build_firewall_port_payload(FirewallPortPayloadOverrides {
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
                                nonce_bytes: Some(vec![0xA1_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                ))),
            }),
            FirewallReceiptSlot::StagePlanParameters,
            Some(vec![0xA1_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ),
        (
            "BRANCH-PAYLOAD-ADMIT-EXECUTION-SCOPE-REFUSED",
            apply_params,
            build_firewall_port_payload(FirewallPortPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                        ..Default::default()
                    },
                )),
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0xA2_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                ))),
            }),
            FirewallReceiptSlot::StagePlanParameters,
            Some(vec![0xA2_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ),
        (
            "BRANCH-PAYLOAD-ADMIT-RESUME-ON-READ-ONLY-REFUSED",
            query_params,
            build_firewall_port_payload(FirewallPortPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
                ..Default::default()
            }),
            FirewallReceiptSlot::InvocationEnvelope,
            None,
        ),
        (
            "BRANCH-PAYLOAD-ADMIT-FRESH-ON-RECLAIMED-LEASE-REFUSED",
            reclaimed_params,
            build_firewall_port_payload(FirewallPortPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0xA4_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            FirewallReceiptSlot::InvocationEnvelope,
            Some(vec![0xA4_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ),
        (
            "BRANCH-PAYLOAD-ADMIT-CROSS-SLOT-PRESENCE-REFUSED",
            apply_params,
            build_firewall_port_payload(FirewallPortPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        presence_authorization: Some(None),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            FirewallReceiptSlot::CrossSlotRelation,
            None,
        ),
        (
            "BRANCH-PAYLOAD-ADMIT-RULE-FORM-OR-PORT-RANGE-REFUSED:rule_form_mismatch",
            apply_params,
            build_firewall_port_payload(FirewallPortPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        rule_spec: Some(wrong_rule_form_spec),
                        presence_authorization: Some(None),
                    },
                ))),
                ..Default::default()
            }),
            FirewallReceiptSlot::RuleSpec,
            None,
        ),
        (
            "BRANCH-PAYLOAD-ADMIT-RULE-FORM-OR-PORT-RANGE-REFUSED:random_escape",
            random_params,
            build_firewall_port_payload(FirewallPortPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        rule_spec: Some(out_of_range_random_spec),
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0xA7_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            FirewallReceiptSlot::RuleSpec,
            Some(vec![0xA7_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ),
        (
            "BRANCH-PAYLOAD-ADMIT-RULE-FORM-OR-PORT-RANGE-REFUSED:explicit_port_mismatch",
            apply_params,
            build_firewall_port_payload(FirewallPortPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        rule_spec: Some(wrong_explicit_port_spec),
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0xA8_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            FirewallReceiptSlot::RuleSpec,
            Some(vec![0xA8_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        ),
    ];

    // Act
    let mut evaluated = Vec::with_capacity(cases.len());
    for (case_name, params, payload, expected_slot, expected_nonce_bytes) in cases {
        let result = payload.admit_for_params(params);
        evaluated.push((case_name, result, expected_slot, expected_nonce_bytes));
    }

    // Assert
    for (case_name, result, expected_slot, expected_nonce_bytes) in evaluated {
        let err = result.expect_err("refusal case must return Err(FirewallError)");
        let expected_nonce_for_outer = expected_nonce_bytes.as_ref().map(|bytes| {
            build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(bytes.clone()),
                ..Default::default()
            })
        });
        let expected_recovered_nonce = expected_nonce_bytes.map(|bytes| {
            build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(bytes),
                ..Default::default()
            })
        });
        let expected_err = FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: expected_slot,
            },
            unconsumed_presence_nonce: expected_nonce_for_outer,
        });
        assert_eq!(
            err, expected_err,
            "{case_name}: unexpected outer FirewallError"
        );
        let recovered = err.into_unconsumed_presence_nonce();
        assert_eq!(
            recovered, expected_recovered_nonce,
            "{case_name}: unexpected recovered FirewallPresenceNonce"
        );
    }
} // payload_admit_for_params_refuses_invalid_invocations_and_recovers_presence_nonce

/// Covers: SI-19, ST-06, BRANCH-PAYLOAD-ADMIT-FRESH-VALID, BRANCH-PAYLOAD-ADMIT-RESUME-BY-KEY-VALID
/// Contract: FirewallPortPayload::admit_for_params admits aligned Fresh invocations (both ExplicitPort and Random subset bounds, preserving unconsumed presence nonce) and ResumeByKey invocations on irreversible stages under both StandardExecution and ReclaimedLease.
/// Arrange: valid Fresh ExplicitPort payload, valid Fresh Random-subset payload, valid StandardExecution ResumeByKey payload, and valid ReclaimedLease ResumeByKey payload.
/// Act: invoke admit_for_params on each payload.
/// Assert: every call returns Ok(FirewallAdmittedInvocation) with exact params, narrowed execution_key, and intact envelope.
#[test]
fn payload_admit_for_params_admits_valid_fresh_and_resume_invocations() {
    // Arrange
    let apply_params =
        build_firewall_port_params(FirewallPortParamsConstructorParamsOverrides::default());
    let fresh_payload = build_firewall_port_payload(FirewallPortPayloadOverrides::default());

    let random_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_selection_mode: Some(FirewallPortSelectionMode::Random),
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(10_000),
                    end_port: Some(10_050),
                },
            )),
            ..Default::default()
        });
    let random_params = build_firewall_port_params(FirewallPortParamsConstructorParamsOverrides {
        plan_params: Some(random_plan),
        ..Default::default()
    });
    let random_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(random_plan.expected_rule_form(
            FirewallIdentifier::Linux,
            PrincipalIdFormDescriptor::EvmBytes20,
        )),
        port_range: Some(build_firewall_port_range(
            FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(10_010),
                end_port: Some(10_020),
            },
        )),
        ..Default::default()
    });
    let random_payload = build_firewall_port_payload(FirewallPortPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
            FirewallInputPartsOverrides {
                rule_spec: Some(random_spec),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    let resume_standard_payload = build_firewall_port_payload(FirewallPortPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let reclaimed_params =
        build_firewall_port_params(FirewallPortParamsConstructorParamsOverrides {
            lease_context: Some(FirewallPortLeaseContext::ReclaimedLease {
                fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                    sequence: Some(4),
                }),
            }),
            ..Default::default()
        });
    let resume_reclaimed_payload = build_firewall_port_payload(FirewallPortPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let admitted_fresh = fresh_payload
        .admit_for_params(apply_params)
        .expect("valid Fresh ExplicitPort payload must admit");
    let admitted_random = random_payload
        .admit_for_params(random_params)
        .expect("valid Fresh Random subset payload must admit");
    let admitted_resume_standard = resume_standard_payload
        .admit_for_params(apply_params)
        .expect("valid StandardExecution ResumeByKey payload must admit");
    let admitted_resume_reclaimed = resume_reclaimed_payload
        .admit_for_params(reclaimed_params)
        .expect("valid ReclaimedLease ResumeByKey payload must admit");

    // Assert
    assert_eq!(admitted_fresh.params, apply_params);
    assert_eq!(
        admitted_fresh.execution_key.execution_scope_kind(),
        ExecutionIdempotencyScopeKind::StageExecution
    );
    assert_eq!(
        admitted_fresh.envelope.kind(),
        FirewallInvocationEnvelopeKind::Fresh
    );
    assert!(
        admitted_fresh
            .envelope
            .fresh_input()
            .and_then(FirewallInput::presence_authorization)
            .is_some()
    );
    assert_eq!(admitted_random.params, random_params);
    assert_eq!(
        admitted_resume_standard.envelope.kind(),
        FirewallInvocationEnvelopeKind::ResumeByKey
    );
    assert_eq!(admitted_resume_reclaimed.params, reclaimed_params);
    assert_eq!(
        admitted_resume_reclaimed.envelope.kind(),
        FirewallInvocationEnvelopeKind::ResumeByKey
    );
    assert_eq!(
        admitted_resume_reclaimed.params.effect_mode(),
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        }
    );
} // payload_admit_for_params_admits_valid_fresh_and_resume_invocations
