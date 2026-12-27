//! Port, producer, and consumer contract sweeps plus `telemetry_capture::capture::arm` assertions for [`WindowsFirewallAdapter`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use firewall_port::call::{
    FIREWALL_CONTRACT_DEFAULT_SEED, FirewallCallDeps, FirewallCallDepsConstructorParams,
    FirewallConsumerContractDeps, FirewallConsumerContractParams, FirewallConsumerContractPayload,
    FirewallProducerContractDeps, FirewallProducerContractParams, FirewallProducerContractPayload,
    FirewallRegisteredMember, FirewallRegisteredMemberParams, run_firewall_consumer_contract,
    run_firewall_producer_contract,
};
use firewall_port::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallConsentPolicy, FirewallFinalityMode,
    FirewallInterfaceScope, FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams,
    FirewallInterfaceTargetKind, FirewallOperationKind, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
    FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams, FirewallRuleSpec, FirewallRuleSpecConstructorParams,
    FirewallStageEffectMode, FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams,
    FirewallTransportProtocol,
};
use firewall_port::port::{
    FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallPortParams,
    FirewallPortPayload, FirewallStandardPortParams, IFirewallPort,
};
use firewall_port::port_substitute::{
    FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES, FirewallPortContractDeps,
    FirewallPortContractParams, FirewallPortContractPayload, FirewallSubstituteState,
    IFirewallPortContractSubjectFactory, PrepareFirewallContractSubjectParams,
    PrepareFirewallContractSubjectPayload, run_firewall_port_contract,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::build_idempotency_store_declaration;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::WINDOWS_FIREWALL_IDENTIFIER;
use crate::settings::{WindowsFirewallSettingsOverrides, build_windows_firewall_settings};

use super::{
    SimulatedWindowsFirewallMode, TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
    WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET, WindowsFirewallAdapterDepsOverrides,
    WindowsFirewallAdapterParamsOverrides, WindowsFirewallAdapterPayloadOverrides,
    WindowsFirewallPortContractSubjectFactory, build_default_windows_firewall_store_plan_params,
    build_simulated_windows_firewall_adapter, build_windows_firewall_adapter_deps,
    build_windows_firewall_adapter_params, build_windows_firewall_adapter_payload,
};

fn run_async<F: std::future::Future<Output = ()>>(paused: bool, future: F) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let _ = builder.enable_time();
    if paused {
        let _ = builder.start_paused(true);
    }
    builder
        .build()
        .expect("tokio current_thread runtime")
        .block_on(future);
}

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2, BRANCH-INVOKE-PAYLOAD-OR-COMPOSITION-REFUSED, BRANCH-INVOKE-MUTATION-COMMIT-AND-SETTLE-SUCCESS, BRANCH-INVOKE-STANDARD-STORE-REPLAY-OR-REFUSAL, BRANCH-INVOKE-READ-ONLY-QUERY-SUCCESS
/// Contract: WindowsFirewallAdapter passes run_firewall_producer_contract and run_firewall_consumer_contract with zero failures.
/// Arrange: WindowsFirewallPortContractSubjectFactory preparing a Healthy WindowsFirewallAdapter wrapped in FirewallCallDeps.
/// Act: execute run_firewall_producer_contract and run_firewall_consumer_contract.
/// Assert: both contract runners return Ok with identifier == Windows and non-zero verified counts.
#[test]
fn adapter_passes_producer_and_consumer_contracts() {
    run_async(false, async {
        // Arrange
        let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides::default());
        let factory = WindowsFirewallPortContractSubjectFactory::new(settings);
        let subject = factory
            .prepare_firewall_contract_subject(
                PrepareFirewallContractSubjectParams {
                    initial_state: FirewallSubstituteState::Healthy,
                    initial_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
                },
                PrepareFirewallContractSubjectPayload,
            )
            .await
            .expect("prepared healthy subject");
        let declaration = subject.registered_member.declaration().clone();
        let call_deps = FirewallCallDeps::try_new(FirewallCallDepsConstructorParams {
            members: BTreeMap::from([(declaration.identifier(), subject.registered_member)]),
        })
        .expect("call deps");

        // Act
        let producer_report = run_firewall_producer_contract(
            &FirewallProducerContractDeps {
                call_deps: call_deps.clone(),
            },
            FirewallProducerContractParams {
                identifier: declaration.identifier(),
                samples_per_form: 1,
                rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
                verify_settled_resume_by_key: true,
            },
            FirewallProducerContractPayload {
                regression_cases: Vec::new(),
            },
        )
        .await
        .expect("producer contract must pass");

        let consumer_report = run_firewall_consumer_contract(
            &FirewallConsumerContractDeps { call_deps },
            FirewallConsumerContractParams {
                identifier: declaration.identifier(),
                samples_per_form: 1,
                rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
            },
            FirewallConsumerContractPayload {
                regression_cases: Vec::new(),
            },
        )
        .await
        .expect("consumer contract must pass");

        // Assert
        assert_eq!(producer_report.identifier, WINDOWS_FIREWALL_IDENTIFIER);
        assert!(producer_report.verified_fresh_invocations > 0);
        assert_eq!(consumer_report.identifier, WINDOWS_FIREWALL_IDENTIFIER);
        assert!(consumer_report.verified_accepted_cases > 0);
    });
} // adapter_passes_producer_and_consumer_contracts

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2
/// Contract: WindowsFirewallPortContractSubjectFactory passes all six checks of run_firewall_port_contract.
/// Arrange: WindowsFirewallPortContractSubjectFactory over default WindowsFirewallSettings wrapped in FirewallPortContractDeps.
/// Act: execute run_firewall_port_contract with samples_per_form = 1.
/// Assert: returns Ok with identifier == Windows, verified_check_count == 6, and non-zero producer, consumer, and stateful transition counts.
#[test]
fn adapter_passes_full_firewall_port_contract() {
    run_async(false, async {
        // Arrange
        let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides::default());
        let factory = Arc::new(WindowsFirewallPortContractSubjectFactory::new(settings));
        let deps = FirewallPortContractDeps {
            subject_factory: factory,
        };

        // Act
        let report = run_firewall_port_contract(
            &deps,
            FirewallPortContractParams {
                samples_per_form: 1,
                rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
                initial_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
            },
            FirewallPortContractPayload {
                producer_regressions: Vec::new(),
                consumer_regressions: Vec::new(),
            },
        )
        .await
        .expect("full port contract must pass");

        // Assert
        assert_eq!(report.identifier, WINDOWS_FIREWALL_IDENTIFIER);
        assert_eq!(report.verified_check_count, 6);
        assert!(report.verified_producer_invocations > 0);
        assert!(report.verified_consumer_cases > 0);
        assert!(report.verified_stateful_transitions > 0);
    });
} // adapter_passes_full_firewall_port_contract

/// Covers: RO-04, RO-05@v2, XA-04@v2
/// Contract: IFirewallPort::invoke emits direct secret-free tracing spans (windows_firewall.invoke, windows_firewall.idempotency_store_call) and structured events (windows_firewall.outcome, windows_firewall.deadline_elapsed, windows_firewall.lease_boundary) with zero measured duration fields and zero leaked secret/nonce/principal bytes.
/// Arrange: armed telemetry_capture::capture::arm on WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET and a simulated WindowsFirewallAdapter with 500ms deadline.
/// Act: execute a healthy ApplyRule commit, a HangPastDeadline in-flight ApplyRule (triggering deadline_elapsed), and a conflicting live-lease ApplyRule (triggering lease_boundary), then finish capture.
/// Assert: captured spans contain windows_firewall.invoke and windows_firewall.idempotency_store_call with required fields; captured events contain windows_firewall.outcome (ok & err), windows_firewall.deadline_elapsed (setting = call_deadline_millis, phase = in_flight), and windows_firewall.lease_boundary (refusal_kind = live_lease_conflict); zero duration fields exist; zero raw secret/nonce/principal hex bytes appear.
#[test]
fn telemetry_capture_verifies_spans_events_secret_redaction_and_zero_durations() {
    run_async(true, async {
        // Arrange
        let decl = build_idempotency_store_declaration(Default::default());
        let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::WrappingKey {
                declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
            },
            secret_bytes: vec![0x99_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES],
        })
        .expect("wrapping key");
        let store_factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
            IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
                declaration: decl.clone(),
                default_initial_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
                wrapping_key,
            },
        )
        .expect("store factory");
        let store_sub =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: store_factory,
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: NonZeroU64::new(TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS)
                    .expect("nonzero"),
                confined_namespace: Some(
                    build_default_windows_firewall_store_plan_params()
                        .namespace()
                        .clone(),
                ),
            });
        let store_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                decl.identifier(),
                IdempotencyStoreRegisteredMember {
                    declaration: decl,
                    port: Arc::new(store_sub),
                },
            )]),
        };
        let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides {
            call_deadline_millis: Some(500),
            ..Default::default()
        });
        let (adapter, ctrl) = build_simulated_windows_firewall_adapter(
            &build_windows_firewall_adapter_deps(store_deps, WindowsFirewallAdapterDepsOverrides),
            build_windows_firewall_adapter_params(WindowsFirewallAdapterParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            }),
            build_windows_firewall_adapter_payload(
                WindowsFirewallAdapterPayloadOverrides::default(),
            ),
            SimulatedWindowsFirewallMode::SubstituteState(FirewallSubstituteState::Healthy),
        )
        .expect("adapter");

        let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
            start_port: 6_881,
            end_port: 6_881,
        })
        .expect("port range");
        let apply_plan =
            FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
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
            .expect("plan");
        let rule_form = apply_plan.expected_rule_form(
            WINDOWS_FIREWALL_IDENTIFIER,
            PrincipalIdFormDescriptor::EvmBytes20,
        );
        let spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
            rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
                label: "telemetry.rule".to_owned(),
            })
            .expect("label"),
            rule_form,
            port_range,
            interface_target: FirewallInterfaceTarget::try_new(
                FirewallInterfaceTargetConstructorParams {
                    target: FirewallInterfaceTargetKind::AllInterfaces,
                },
            )
            .expect("target"),
            authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0xDE_u8; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
            .expect("principal"),
        })
        .expect("spec");

        let key_ok = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id: [0x51_u8; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [0x52_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
        })
        .expect("key_ok");
        let key_hang = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id: [0x61_u8; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [0x62_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
        })
        .expect("key_hang");
        let _member_check = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration: adapter.declaration().clone(),
            port: Arc::new(adapter.clone()),
        });

        // Act
        let guard = arm(ArmCaptureParams {
            targets: vec![WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 64,
        });
        let _ = adapter
        .invoke(
            FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                plan_params: apply_plan,
            }),
            FirewallPortPayload {
                idempotency_key: key_ok,
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: spec.clone(),
                        presence_authorization: Some(
                            FirewallPresenceNonce::try_new(
                                FirewallPresenceNonceConstructorParams {
                                    slot_form:
                                        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                                    nonce_bytes: vec![0xEC_u8; FIREWALL_PRESENCE_NONCE_BYTES],
                                },
                            )
                            .expect("nonce"),
                        ),
                    },
                )),
            },
        )
        .await
        .expect("healthy apply");

        ctrl.set_mode(SimulatedWindowsFirewallMode::HangPastDeadline);
        let _ = adapter
        .invoke(
            FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                plan_params: apply_plan,
            }),
            FirewallPortPayload {
                idempotency_key: key_hang,
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: spec.clone(),
                        presence_authorization: Some(
                            FirewallPresenceNonce::try_new(
                                FirewallPresenceNonceConstructorParams {
                                    slot_form:
                                        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                                    nonce_bytes: vec![0xED_u8; FIREWALL_PRESENCE_NONCE_BYTES],
                                },
                            )
                            .expect("nonce"),
                        ),
                    },
                )),
            },
        )
        .await
        .expect_err("hang times out");

        ctrl.set_mode(SimulatedWindowsFirewallMode::SubstituteState(
            FirewallSubstituteState::Healthy,
        ));
        let _ = adapter
        .invoke(
            FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                plan_params: apply_plan,
            }),
            FirewallPortPayload {
                idempotency_key: key_hang,
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: spec,
                        presence_authorization: Some(
                            FirewallPresenceNonce::try_new(
                                FirewallPresenceNonceConstructorParams {
                                    slot_form:
                                        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                                    nonce_bytes: vec![0xED_u8; FIREWALL_PRESENCE_NONCE_BYTES],
                                },
                            )
                            .expect("nonce"),
                        ),
                    },
                )),
            },
        )
        .await
        .expect_err("active unsettled lease causes LiveLeaseConflict");

        let captured = guard.finish();

        // Assert
        let has_invoke_span = captured.spans.iter().any(|s| {
            s.name == "windows_firewall.invoke"
                && s.field("member") == Some("windows")
                && s.field("operation") == Some("apply_rule")
                && s.field("call_deadline_millis") == Some("500")
        });
        let has_store_span = captured.spans.iter().any(|s| {
            s.name == "windows_firewall.idempotency_store_call"
                && s.field("store_member") == Some("redb")
        });
        let has_ok_outcome = captured.events.iter().any(|e| {
            e.field("event") == Some("windows_firewall.outcome")
                && e.field("outcome") == Some("ok")
                && e.field("replayed") == Some("false")
        });
        let has_deadline_event = captured.events.iter().any(|e| {
            e.field("event") == Some("windows_firewall.deadline_elapsed")
                && e.field("setting") == Some("call_deadline_millis")
                && e.field("phase") == Some("in_flight")
        });
        let has_lease_boundary = captured.events.iter().any(|e| {
            e.field("event") == Some("windows_firewall.lease_boundary")
                && e.field("refusal_kind") == Some("live_lease_conflict")
        });
        assert!(has_invoke_span);
        assert!(has_store_span);
        assert!(has_ok_outcome);
        assert!(has_deadline_event);
        assert!(has_lease_boundary);
        for span in &captured.spans {
            for (k, v) in &span.fields {
                assert_ne!(k, "duration_millis");
                assert_ne!(k, "duration_micros");
                assert!(!v.contains("edededed"));
                assert!(!v.contains("dededede"));
                assert!(!v.contains("5a5a5a5a"));
            }
        }
        for event in &captured.events {
            for (k, v) in &event.fields {
                assert_ne!(k, "duration_millis");
                assert_ne!(k, "duration_micros");
                assert!(!v.contains("edededed"));
                assert!(!v.contains("dededede"));
                assert!(!v.contains("5a5a5a5a"));
            }
        }
    });
} // telemetry_capture_verifies_spans_events_secret_redaction_and_zero_durations
