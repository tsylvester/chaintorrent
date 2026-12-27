//! Unit tests covering [`IFirewallPort::invoke`] payload/composition admission, receipt decode refusal, and read-only query retry/timeout/failure branches on [`MacosFirewallAdapter`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use firewall_port::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallFinalityMode, FirewallIdentifier, FirewallInterfaceScope, FirewallInterfaceTarget,
    FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind, FirewallOperationKind,
    FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
    FirewallPortSelectionMode, FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRuleAppliedStatus,
    FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams, FirewallRuleSpec, FirewallRuleSpecConstructorParams,
    FirewallStageEffectMode, FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams,
    FirewallTransportProtocol,
};
use firewall_port::error::{FirewallDisposition, FirewallRefusalKind};
use firewall_port::port::{
    FirewallConsentTraceDisposition, FirewallInput, FirewallInputParts, FirewallInvocationEnvelope,
    FirewallPortParams, FirewallPortPayload, FirewallStandardPortParams, IFirewallPort,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, arb_malformed_principal_id,
};
use subtle::ConstantTimeEq;

use crate::error::{MacosFirewallError, MacosFirewallFailureKind};
use crate::settings::{MacosFirewallSettingsOverrides, build_macos_firewall_settings};

use super::interface::{MacosFirewallAdapterHealthState, MacosHarnessBehavior};
use super::mock::{
    MacosFirewallAdapterOverrides, build_macos_firewall_adapter, set_adapter_harness_behavior,
};

const TEST_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;

pub(super) fn current_thread_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("current-thread tokio runtime builds")
}

pub(super) fn make_stage_key(scope_kind: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: TEST_UNIX_MILLIS,
    })
    .expect("valid stage key")
}

pub(super) fn make_nonce(tag: u8) -> FirewallPresenceNonce {
    FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
        nonce_bytes: vec![tag; FIREWALL_PRESENCE_NONCE_BYTES],
    })
    .expect("valid 32-byte presence nonce")
}

fn make_principal(tag: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [tag; 20] }),
    })
    .expect("valid EvmBytes20 principal")
}

pub(super) fn make_plan_and_spec(
    operation_kind: FirewallOperationKind,
    effect_mode: FirewallStageEffectMode,
    port: u16,
    label: &str,
    port_mapping: FirewallPortMappingPolicy,
) -> (FirewallStagePlanParams, FirewallRuleSpec) {
    let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port: port,
        end_port: port,
    })
    .expect("valid port range");
    let plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
        operation_kind,
        effect_mode,
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        port_range,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping,
        consent_policy: FirewallConsentPolicy::Prompt,
        privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
    })
    .expect("valid stage plan params");
    let base = FirewallRuleBaseForm {
        platform: FirewallIdentifier::Macos,
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping,
        privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let rule_form = match operation_kind {
        FirewallOperationKind::ApplyRule => FirewallRuleFormDescriptor::ApplyConsentedRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
        FirewallOperationKind::FinalizeRule => {
            FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            }
        }
        FirewallOperationKind::QueryRule => FirewallRuleFormDescriptor::QueryRuleState {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        FirewallOperationKind::CompensateRule => FirewallRuleFormDescriptor::CompensateRule {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
    };
    let spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
            label: label.to_owned(),
        })
        .expect("valid rule label"),
        rule_form,
        port_range,
        interface_target: FirewallInterfaceTarget::try_new(
            FirewallInterfaceTargetConstructorParams {
                target: FirewallInterfaceTargetKind::AllInterfaces,
            },
        )
        .expect("valid interface target"),
        authorizing_principal: make_principal(0x2A),
    })
    .expect("valid rule spec");
    (plan, spec)
}

/// Covers: SI-19, ST-06, BRANCH-INVOKE-PAYLOAD-OR-COMPOSITION-REFUSED
/// Contract: IFirewallPort::invoke refuses out-of-envelope ports via ReceiptCheck ahead of store or backend calls and preserves unconsumed FirewallPresenceNonce by move.
/// Arrange: an adapter with default unprivileged envelope 49152..=65535 and an ApplyRule request targeting port 6881 outside the envelope alongside a 32-byte FirewallPresenceNonce.
/// Act: invoke IFirewallPort::invoke on the out-of-envelope request.
/// Assert: returns Err(FirewallError) with ValueRefusal, ReceiptFormRefusal, and recovers the exact unconsumed FirewallPresenceNonce bytes.
#[test]
fn invoke_refuses_out_of_envelope_composition_and_preserves_nonce() {
    // Arrange
    let rt = current_thread_rt();
    let adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides::default());
    let (plan, spec) = make_plan_and_spec(
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        6_881,
        "chaintorrent.macos.oob",
        FirewallPortMappingPolicy::On,
    );
    let expected_nonce = make_nonce(0x41);
    let payload = FirewallPortPayload {
        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x41),
        envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
            FirewallInputParts {
                rule_spec: spec,
                presence_authorization: Some(make_nonce(0x41)),
            },
        )),
    };

    // Act
    let result = rt.block_on(adapter.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: plan,
        }),
        payload,
    ));

    // Assert
    let err = result.expect_err("port outside envelope must be refused");
    assert_eq!(err.disposition(), FirewallDisposition::ValueRefusal);
    assert_eq!(
        err.refusal_kind(),
        Some(FirewallRefusalKind::ReceiptFormRefusal)
    );
    let recovered = err
        .into_unconsumed_presence_nonce()
        .expect("unconsumed presence nonce must be recovered");
    assert!(bool::from(recovered.ct_eq(&expected_nonce)));
}

/// Covers: SI-19, XA-04@v2, BRANCH-INVOKE-RECEIPT-DECODE-REFUSED
/// Contract: IFirewallPort::invoke rejects corrupt PrincipalId receipt bytes ahead of durable custody, lifts MacosFirewallError::from_declaration_error, and recovers the unconsumed FirewallPresenceNonce by move.
/// Arrange: an ApplyRule FirewallRuleSpec carrying a malformed PrincipalId drawn from arb_malformed_principal_id and a 32-byte FirewallPresenceNonce.
/// Act: invoke IFirewallPort::invoke.
/// Assert: returns Err(FirewallError) with ValueRefusal downcastable to MacosFirewallError (DeclarationViolation) and recovers the exact unconsumed FirewallPresenceNonce.
#[test]
fn invoke_refuses_corrupt_principal_receipt_and_recovers_nonce() {
    // Arrange
    let rt = current_thread_rt();
    let adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides::default());
    let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port: 50_100,
        end_port: 50_100,
    })
    .expect("valid port");
    let (plan, _) = make_plan_and_spec(
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        50_100,
        "chaintorrent.macos.corrupt_principal",
        FirewallPortMappingPolicy::On,
    );
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42_u8; 32]),
    );
    let corrupt_principal = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("generates malformed EvmBytes20 PrincipalId")
        .current();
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
            label: "chaintorrent.macos.corrupt_principal".to_owned(),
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
        .expect("valid target"),
        authorizing_principal: corrupt_principal,
    })
    .expect("spec accepts PrincipalId wrapper");
    let expected_nonce = make_nonce(0x42);
    let payload = FirewallPortPayload {
        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x42),
        envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
            FirewallInputParts {
                rule_spec: spec,
                presence_authorization: Some(make_nonce(0x42)),
            },
        )),
    };

    // Act
    let result = rt.block_on(adapter.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: plan,
        }),
        payload,
    ));

    // Assert
    let err = result.expect_err("corrupt principal receipt must fail");
    assert_eq!(err.disposition(), FirewallDisposition::ValueRefusal);
    let macos_err = err
        .downcast_member_source::<MacosFirewallError>()
        .expect("member source must downcast to MacosFirewallError");
    assert_eq!(
        macos_err.failure_kind(),
        MacosFirewallFailureKind::DeclarationViolation
    );
    let recovered = err
        .into_unconsumed_presence_nonce()
        .expect("nonce must be recovered on receipt decode refusal");
    assert!(bool::from(recovered.ct_eq(&expected_nonce)));
}

/// Covers: SI-19, ST-06, RO-05@v2, BRANCH-INVOKE-READ-ONLY-QUERY-SUCCESS, BRANCH-INVOKE-READ-ONLY-QUERY-FAILURE
/// Contract: Read-only QueryRule retries transient backend failures up to max_retry_attempts and succeeds with ObservedRuleStatus/ReadOnlyNoPrompt, and transitions health_state to Unavailable with PreEffectFailure when retries exhaust or call_deadline_millis elapses.
/// Arrange: an adapter configured with max_retry_attempts = 2, retry_backoff_millis = 100, call_deadline_millis = 500, paused tokio clock, and QueryRule inputs under TransientQueryFailures(2), TransientQueryFailures(5), and QueryExceedsDeadline.
/// Act: invoke QueryRule across all three harness behaviors under virtual time.
/// Assert: 2 transient faults recover to Ok(Absent) with Ready health, 5 transient faults exhaust retries to PreEffectFailure/AnchorUnavailable with Unavailable health, and QueryExceedsDeadline returns PreEffectFailure/CallDeadlineElapsed with Unavailable health.
#[test]
fn read_only_query_retries_transient_faults_and_fails_on_exhaustion_or_deadline() {
    // Arrange
    let rt = current_thread_rt();
    let settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
        max_retry_attempts: Some(2_u8),
        retry_backoff_millis: Some(100_u64),
        call_deadline_millis: Some(500_u64),
        ..MacosFirewallSettingsOverrides::default()
    });
    let adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides {
        settings: Some(settings),
        ..MacosFirewallAdapterOverrides::default()
    });
    let (plan, spec) = make_plan_and_spec(
        FirewallOperationKind::QueryRule,
        FirewallStageEffectMode::ReadOnlyInspection,
        50_200,
        "chaintorrent.macos.query_retry",
        FirewallPortMappingPolicy::On,
    );

    // Act
    let (recovered_res, exhausted_res, timeout_res, health_after_recovery, health_after_timeout) =
        rt.block_on(async {
            tokio::time::pause();
            set_adapter_harness_behavior(
                &adapter,
                MacosHarnessBehavior::TransientQueryFailures { remaining: 2 },
            );
            let recovered = adapter
                .invoke(
                    FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                        plan_params: plan,
                    }),
                    FirewallPortPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x51),
                        envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                            FirewallInputParts {
                                rule_spec: spec.clone(),
                                presence_authorization: None,
                            },
                        )),
                    },
                )
                .await;
            let health_ok = adapter.health_snapshot().health_state;

            set_adapter_harness_behavior(
                &adapter,
                MacosHarnessBehavior::TransientQueryFailures { remaining: 5 },
            );
            let exhausted = adapter
                .invoke(
                    FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                        plan_params: plan,
                    }),
                    FirewallPortPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x52),
                        envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                            FirewallInputParts {
                                rule_spec: spec.clone(),
                                presence_authorization: None,
                            },
                        )),
                    },
                )
                .await;

            set_adapter_harness_behavior(&adapter, MacosHarnessBehavior::QueryExceedsDeadline);
            let timed_out = adapter
                .invoke(
                    FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                        plan_params: plan,
                    }),
                    FirewallPortPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 0x53),
                        envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                            FirewallInputParts {
                                rule_spec: spec,
                                presence_authorization: None,
                            },
                        )),
                    },
                )
                .await;
            let health_err = adapter.health_snapshot().health_state;
            (recovered, exhausted, timed_out, health_ok, health_err)
        });

    // Assert
    let output =
        recovered_res.expect("2 transient faults within max_retry_attempts=2 must succeed");
    assert_eq!(output.applied_status(), FirewallRuleAppliedStatus::Absent);
    assert_eq!(
        output.consent_trace_disposition(),
        FirewallConsentTraceDisposition::ReadOnlyNoPrompt
    );
    assert!(output.settled_fencing_token().is_none());
    assert_eq!(
        health_after_recovery,
        MacosFirewallAdapterHealthState::Ready
    );

    let ex_err = exhausted_res.expect_err("5 transient faults must exhaust retries");
    assert_eq!(ex_err.disposition(), FirewallDisposition::PreEffectFailure);
    assert_eq!(
        ex_err
            .downcast_member_source::<MacosFirewallError>()
            .map(MacosFirewallError::failure_kind),
        Some(MacosFirewallFailureKind::AnchorUnavailable)
    );
    assert!(!ex_err.has_unconsumed_presence_nonce());

    let to_err = timeout_res.expect_err("query deadline must fail");
    assert_eq!(to_err.disposition(), FirewallDisposition::PreEffectFailure);
    assert_eq!(
        to_err
            .downcast_member_source::<MacosFirewallError>()
            .map(MacosFirewallError::failure_kind),
        Some(MacosFirewallFailureKind::CallDeadlineElapsed)
    );
    assert_eq!(
        health_after_timeout,
        MacosFirewallAdapterHealthState::Unavailable
    );
}
