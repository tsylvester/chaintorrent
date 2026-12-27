//! Contract-runner tests (`run_firewall_producer_contract`, `run_firewall_consumer_contract`, `run_firewall_port_contract`) and `telemetry_capture::capture::arm` instrumentation proofs for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use firewall_port::call::{
    FIREWALL_CONTRACT_DEFAULT_SEED, FirewallCallDeps, FirewallCallDepsConstructorParams,
    FirewallConsumerContractDeps, FirewallConsumerContractParams, FirewallConsumerContractPayload,
    FirewallProducerContractDeps, FirewallProducerContractParams, FirewallProducerContractPayload,
    run_firewall_consumer_contract, run_firewall_producer_contract,
};
use firewall_port::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallFinalityMode, FirewallIdentifier, FirewallInterfaceScope, FirewallInterfaceTarget,
    FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind, FirewallOperationKind,
    FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
    FirewallPortSelectionMode, FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRuleBaseForm,
    FirewallRuleFormDescriptor, FirewallRuleLabel, FirewallRuleLabelConstructorParams,
    FirewallRuleSpec, FirewallRuleSpecConstructorParams, FirewallStageEffectMode,
    FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams, FirewallTransportProtocol,
};
use firewall_port::port::{
    FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallPortParams,
    FirewallPortPayload, FirewallStandardPortParams, IFirewallPort,
};
use firewall_port::port_substitute::{
    FirewallPortContractDeps, FirewallPortContractParams, FirewallPortContractPayload,
    run_firewall_port_contract,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::MACOS_FIREWALL_DECLARATION_IDENTIFIER;
use crate::settings::{MacosFirewallSettingsOverrides, build_macos_firewall_settings};

use super::interface::{
    MACOS_FIREWALL_EVENT_BOUND_REACHED, MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED,
    MACOS_FIREWALL_EVENT_LEASE_STATE, MACOS_FIREWALL_EVENT_OUTCOME, MACOS_FIREWALL_EVENT_RETRY,
    MACOS_FIREWALL_SPAN_INVOKE, MACOS_FIREWALL_TELEMETRY_TARGET, MacosHarnessBehavior,
};
use super::mock::{
    MacosFirewallAdapterOverrides, MacosFirewallContractSubjectFactoryOverrides,
    build_macos_firewall_adapter, build_macos_firewall_contract_subject_factory,
    set_adapter_harness_behavior,
};

const CONTRACT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;

fn current_thread_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("current-thread tokio runtime builds")
}

fn make_stage_key(tag: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(3); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: CONTRACT_INITIAL_UNIX_MILLIS,
    })
    .expect("valid stage key")
}

fn make_apply_plan_and_spec(
    port: u16,
    label: &str,
    principal_byte: u8,
) -> (FirewallStagePlanParams, FirewallRuleSpec) {
    let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port: port,
        end_port: port,
    })
    .expect("valid port range");
    let plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
        operation_kind: FirewallOperationKind::ApplyRule,
        effect_mode: FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        port_range,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping: FirewallPortMappingPolicy::On,
        consent_policy: FirewallConsentPolicy::Prompt,
        privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
    })
    .expect("valid apply plan");
    let base = FirewallRuleBaseForm {
        platform: FirewallIdentifier::Macos,
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping: FirewallPortMappingPolicy::On,
        privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
            label: label.to_owned(),
        })
        .expect("valid label"),
        rule_form: FirewallRuleFormDescriptor::ApplyConsentedRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
        port_range,
        interface_target: FirewallInterfaceTarget::try_new(
            FirewallInterfaceTargetConstructorParams {
                target: FirewallInterfaceTargetKind::AllInterfaces,
            },
        )
        .expect("valid interface target"),
        authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [principal_byte; 20],
            }),
        })
        .expect("valid principal"),
    })
    .expect("valid rule spec");
    (plan, spec)
}

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2, BRANCH-INVOKE-STANDARD-MUTATION-SETTLE-SUCCESS, BRANCH-INVOKE-READ-ONLY-QUERY-SUCCESS
/// Contract: MacosFirewallAdapter passes both run_firewall_producer_contract and run_firewall_consumer_contract for FirewallIdentifier::Macos.
/// Arrange: a MacosFirewallAdapter wrapped into FirewallCallDeps alongside deterministic contract parameters.
/// Act: execute run_firewall_producer_contract and run_firewall_consumer_contract on the current-thread runtime.
/// Assert: both contract runners succeed for FirewallIdentifier::Macos with nonzero verified invocations and cases.
#[test]
fn producer_and_consumer_contracts_pass_for_macos_adapter() {
    // Arrange
    let rt = current_thread_rt();
    let adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides::default());
    let registered = adapter.into_registered_member();
    let call_deps = FirewallCallDeps::try_new(FirewallCallDepsConstructorParams {
        members: BTreeMap::from([(MACOS_FIREWALL_DECLARATION_IDENTIFIER, registered)]),
    })
    .expect("valid FirewallCallDeps");

    // Act
    let (producer_res, consumer_res) = rt.block_on(async {
        let producer = run_firewall_producer_contract(
            &FirewallProducerContractDeps {
                call_deps: call_deps.clone(),
            },
            FirewallProducerContractParams {
                identifier: MACOS_FIREWALL_DECLARATION_IDENTIFIER,
                samples_per_form: 1,
                rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
                verify_settled_resume_by_key: true,
            },
            FirewallProducerContractPayload {
                regression_cases: Vec::new(),
            },
        )
        .await;
        let consumer = run_firewall_consumer_contract(
            &FirewallConsumerContractDeps { call_deps },
            FirewallConsumerContractParams {
                identifier: MACOS_FIREWALL_DECLARATION_IDENTIFIER,
                samples_per_form: 1,
                rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
            },
            FirewallConsumerContractPayload {
                regression_cases: Vec::new(),
            },
        )
        .await;
        (producer, consumer)
    });

    // Assert
    let p_ok = producer_res.expect("producer contract must pass");
    assert_eq!(p_ok.identifier, MACOS_FIREWALL_DECLARATION_IDENTIFIER);
    assert!(p_ok.verified_fresh_invocations > 0);
    assert!(p_ok.verified_resume_replays > 0);

    let c_ok = consumer_res.expect("consumer contract must pass");
    assert_eq!(c_ok.identifier, MACOS_FIREWALL_DECLARATION_IDENTIFIER);
    assert!(c_ok.verified_accepted_cases > 0);
    assert!(c_ok.verified_unaccepted_descriptor_refusals > 0);
    assert!(c_ok.verified_boundary_probes > 0);
    assert!(c_ok.verified_malformed_value_refusals > 0);
}

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2, BRANCH-INVOKE-STANDARD-MUTATION-SETTLE-SUCCESS, BRANCH-INVOKE-STANDARD-STORE-REPLAY-OR-CONFLICT, BRANCH-INVOKE-STANDARD-PRE-EFFECT-MACOS-REFUSAL, BRANCH-INVOKE-STANDARD-POST-CUSTODY-FAILURE, BRANCH-INVOKE-RECLAIMED-LEASE-EXECUTION
/// Contract: MacosFirewallContractSubjectFactory passes all six stateful checks in run_firewall_port_contract including lifecycle, port-mapping fallback, refusal recovery, monotonic fencing, and lapsed-lease reconciliation.
/// Arrange: a MacosFirewallContractSubjectFactory wrapped in FirewallPortContractDeps with deterministic seed and initial timestamp.
/// Act: execute run_firewall_port_contract on the current-thread runtime.
/// Assert: returns Ok with FirewallIdentifier::Macos, all 6 checks verified, and nonzero producer, consumer, and stateful transition counts.
#[test]
fn port_contract_passes_all_six_checks_for_macos_adapter() {
    // Arrange
    let rt = current_thread_rt();
    let factory = build_macos_firewall_contract_subject_factory(
        MacosFirewallContractSubjectFactoryOverrides::default(),
    );
    let deps = FirewallPortContractDeps {
        subject_factory: Arc::new(factory),
    };

    // Act
    let result = rt.block_on(run_firewall_port_contract(
        &deps,
        FirewallPortContractParams {
            samples_per_form: 1,
            rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
            initial_unix_millis: CONTRACT_INITIAL_UNIX_MILLIS,
        },
        FirewallPortContractPayload {
            producer_regressions: Vec::new(),
            consumer_regressions: Vec::new(),
        },
    ));

    // Assert
    let summary = result.expect("full 6-check firewall port contract must pass");
    assert_eq!(summary.identifier, MACOS_FIREWALL_DECLARATION_IDENTIFIER);
    assert_eq!(summary.verified_check_count, 6);
    assert!(summary.verified_producer_invocations > 0);
    assert!(summary.verified_consumer_cases > 0);
    assert!(summary.verified_stateful_transitions > 0);
}

/// Covers: RO-04, RO-05@v2, SI-19, ST-06, XA-03@v2, BRANCH-INVOKE-PAYLOAD-OR-COMPOSITION-REFUSED, BRANCH-INVOKE-READ-ONLY-QUERY-SUCCESS, BRANCH-INVOKE-READ-ONLY-QUERY-FAILURE, BRANCH-INVOKE-STANDARD-MUTATION-SETTLE-SUCCESS, BRANCH-INVOKE-STANDARD-POST-CUSTODY-FAILURE
/// Contract: Direct tracing instrumentation emits MACOS_FIREWALL_SPAN_INVOKE with required closed identifiers, outcome events, bound-reached, retry, deadline-elapsed, and lease-state events naming governing settings, measures zero durations, and leaks zero raw nonce or principal bytes.
/// Arrange: armed telemetry_capture::capture::arm targeting MACOS_FIREWALL_TELEMETRY_TARGET and a MacosFirewallAdapter driven across ok apply, out-of-envelope refusal, transient retry query, deadline query, and ambiguous lease conflict.
/// Act: execute all five scenarios under the armed capture guard on the current-thread runtime and finish the guard.
/// Assert: every span carries required identifier fields, outcome/bound/retry/deadline/lease events name their governing settings and attach to a recorded span, zero span or event contains duration fields, and zero field leaks sentinel hex bytes from nonce or principal.
#[test]
fn telemetry_capture_verifies_spans_events_zero_durations_and_redaction() {
    // Arrange
    let rt = current_thread_rt();
    let settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
        max_retry_attempts: Some(1_u8),
        retry_backoff_millis: Some(100_u64),
        call_deadline_millis: Some(500_u64),
        ..MacosFirewallSettingsOverrides::default()
    });
    let adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides {
        settings: Some(settings),
        ..MacosFirewallAdapterOverrides::default()
    });
    let sentinel_nonce_byte = 0xDE_u8;
    let sentinel_principal_byte = 0xBE_u8;
    let (ok_plan, ok_spec) = make_apply_plan_and_spec(
        50_600,
        "chaintorrent.macos.telemetry_ok",
        sentinel_principal_byte,
    );
    let (oob_plan, oob_spec) = make_apply_plan_and_spec(
        6_881,
        "chaintorrent.macos.telemetry_oob",
        sentinel_principal_byte,
    );
    let query_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port: 50_601,
        end_port: 50_601,
    })
    .expect("valid query range");
    let query_plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
        operation_kind: FirewallOperationKind::QueryRule,
        effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        port_range: query_range,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping: FirewallPortMappingPolicy::Off,
        consent_policy: FirewallConsentPolicy::Prompt,
        privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
    })
    .expect("valid query plan");
    let query_spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
            label: "chaintorrent.macos.telemetry_query".to_owned(),
        })
        .expect("valid label"),
        rule_form: FirewallRuleFormDescriptor::QueryRuleState {
            base: FirewallRuleBaseForm {
                platform: FirewallIdentifier::Macos,
                protocol: FirewallTransportProtocol::TcpAndUdp,
                port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
                interface_scope: FirewallInterfaceScope::All,
                port_mapping: FirewallPortMappingPolicy::Off,
                privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        port_range: query_range,
        interface_target: FirewallInterfaceTarget::try_new(
            FirewallInterfaceTargetConstructorParams {
                target: FirewallInterfaceTargetKind::AllInterfaces,
            },
        )
        .expect("valid target"),
        authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [sentinel_principal_byte; 20],
            }),
        })
        .expect("valid principal"),
    })
    .expect("valid query spec");
    let guard = arm(ArmCaptureParams {
        targets: vec![MACOS_FIREWALL_TELEMETRY_TARGET.to_owned()],
        max_records: 128,
    });

    // Act
    rt.block_on(async {
        tokio::time::pause();
        let _ = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: ok_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x91),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: ok_spec.clone(),
                            presence_authorization: Some(
                                FirewallPresenceNonce::try_new(
                                    FirewallPresenceNonceConstructorParams {
                                        slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                                        nonce_bytes: vec![sentinel_nonce_byte; FIREWALL_PRESENCE_NONCE_BYTES],
                                    },
                                )
                                .expect("valid sentinel nonce"),
                            ),
                        },
                    )),
                },
            )
            .await;

        let _ = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: oob_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x92),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: oob_spec,
                            presence_authorization: Some(
                                FirewallPresenceNonce::try_new(
                                    FirewallPresenceNonceConstructorParams {
                                        slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                                        nonce_bytes: vec![sentinel_nonce_byte; FIREWALL_PRESENCE_NONCE_BYTES],
                                    },
                                )
                                .expect("valid sentinel nonce"),
                            ),
                        },
                    )),
                },
            )
            .await;

        set_adapter_harness_behavior(
            &adapter,
            MacosHarnessBehavior::TransientQueryFailures { remaining: 1 },
        );
        let _ = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: query_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x93),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: query_spec.clone(),
                            presence_authorization: None,
                        },
                    )),
                },
            )
            .await;

        set_adapter_harness_behavior(&adapter, MacosHarnessBehavior::QueryExceedsDeadline);
        let _ = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: query_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x94),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: query_spec,
                            presence_authorization: None,
                        },
                    )),
                },
            )
            .await;

        set_adapter_harness_behavior(
            &adapter,
            MacosHarnessBehavior::AmbiguousAfterLeaseBeforeMutation,
        );
        let _ = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: ok_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x95),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: ok_spec,
                            presence_authorization: Some(
                                FirewallPresenceNonce::try_new(
                                    FirewallPresenceNonceConstructorParams {
                                        slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                                        nonce_bytes: vec![sentinel_nonce_byte; FIREWALL_PRESENCE_NONCE_BYTES],
                                    },
                                )
                                .expect("valid sentinel nonce"),
                            ),
                        },
                    )),
                },
            )
            .await;
    });
    let captured = guard.finish();

    // Assert
    assert_eq!(captured.spans.len(), 5);
    for span in &captured.spans {
        assert_eq!(span.name, MACOS_FIREWALL_SPAN_INVOKE);
        assert_eq!(span.target, MACOS_FIREWALL_TELEMETRY_TARGET);
        assert_eq!(span.field("member_id"), Some("macos"));
        assert!(span.field("operation").is_some());
        assert!(span.field("effect_mode").is_some());
        assert!(span.field("lease_mode").is_some());
        assert!(span.field("envelope_kind").is_some());
        assert!(span.field("stage_key_scope").is_some());
        assert!(span.field("backend_mode").is_some());
        assert!(span.field("privilege_scope").is_some());
        assert!(span.field("consent_policy").is_some());
        assert!(span.field("presence_slot_form").is_some());
        for (key, value) in &span.fields {
            assert!(!key.contains("duration"));
            assert!(!key.contains("elapsed"));
            assert!(!value.contains("dededede"));
            assert!(!value.contains("bebebebe"));
        }
    }
    let has_outcome_ok = captured.events.iter().any(|ev| {
        ev.field("event") == Some(MACOS_FIREWALL_EVENT_OUTCOME)
            && ev.field("outcome") == Some("ok")
            && ev.parent_span_id.is_some()
    });
    let has_outcome_err = captured.events.iter().any(|ev| {
        ev.field("event") == Some(MACOS_FIREWALL_EVENT_OUTCOME)
            && ev.field("outcome") == Some("err")
            && ev.field("disposition").is_some()
            && ev.parent_span_id.is_some()
    });
    let has_bound_event = captured.events.iter().any(|ev| {
        ev.field("event") == Some(MACOS_FIREWALL_EVENT_BOUND_REACHED)
            && ev.field("setting") == Some("admitted_port_range_start")
            && ev.parent_span_id.is_some()
    });
    let has_retry_event = captured.events.iter().any(|ev| {
        ev.field("event") == Some(MACOS_FIREWALL_EVENT_RETRY)
            && ev.field("setting") == Some("max_retry_attempts")
            && ev.field("backoff_setting") == Some("retry_backoff_millis")
            && ev.parent_span_id.is_some()
    });
    let has_deadline_event = captured.events.iter().any(|ev| {
        ev.field("event") == Some(MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED)
            && ev.field("setting") == Some("call_deadline_millis")
            && ev.parent_span_id.is_some()
    });
    let has_lease_event = captured.events.iter().any(|ev| {
        ev.field("event") == Some(MACOS_FIREWALL_EVENT_LEASE_STATE)
            && ev.field("setting") == Some("lease_duration_millis")
            && ev.parent_span_id.is_some()
    });
    assert!(has_outcome_ok);
    assert!(has_outcome_err);
    assert!(has_bound_event);
    assert!(has_retry_event);
    assert!(has_deadline_event);
    assert!(has_lease_event);
    for ev in &captured.events {
        for (key, value) in &ev.fields {
            assert!(!key.contains("duration"));
            assert!(!key.contains("elapsed"));
            assert!(!value.contains("dededede"));
            assert!(!value.contains("bebebebe"));
        }
    }
}
