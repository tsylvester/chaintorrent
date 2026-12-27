//! Pre-effect OS refusal, post-custody OS/settlement failure, mutation commit-and-settle success, and `telemetry_capture::capture` verification tests for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallOperationKind, FirewallRuleAppliedStatus, FirewallStageEffectMode,
};
use firewall_port::error::{FirewallDisposition, FirewallRefusalKind};
use firewall_port::port::{
    FirewallConsentTraceDisposition, FirewallInput, FirewallInputParts, FirewallInvocationEnvelope,
    FirewallPortLeaseContext, FirewallPortParams, FirewallPortParamsConstructorParams,
    FirewallPortPayload, FirewallStandardPortParams, IFirewallPort,
};
use firewall_port::port_substitute::FirewallSubstituteState;
use idempotency_store_port::error::IdempotencyStoreRefusalKind;
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    IIdempotencyStorePortContractClock,
};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, arm};

use crate::error::{LinuxFirewallError, LinuxFirewallFailureKind, LinuxFirewallOsFailureCategory};

use super::backend_in_memory::InMemoryDriverMode;
use super::interface::{LINUX_FIREWALL_TELEMETRY_TARGET, lock_adapter_state};
use super::test_helpers::{
    TEST_INITIAL_TS, make_adapter_with_mode, make_nonce, make_plan_and_spec, make_stage_key,
    make_stage_key_with_scope, run_async,
};

fn assert_zero_duration_and_no_raw_secret(captured: &CapturedTelemetry, forbidden_hex: &str) {
    for span in &captured.spans {
        assert!(!span.fields.contains_key("duration_millis"));
        assert!(!span.fields.contains_key("duration_micros"));
        assert!(!span.fields.contains_key("elapsed"));
        for value in span.fields.values() {
            assert!(!value.contains(forbidden_hex));
        }
    }
    for event in &captured.events {
        assert!(!event.fields.contains_key("duration_millis"));
        assert!(!event.fields.contains_key("duration_micros"));
        assert!(!event.fields.contains_key("elapsed"));
        for value in event.fields.values() {
            assert!(!value.contains(forbidden_hex));
        }
    }
}

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2, RO-04, RO-05@v2, BRANCH-ADAPTER-INVOKE-DEFINITIVE-PRE-EFFECT-OS-REFUSAL, BRANCH-ADAPTER-INVOKE-STANDARD-STORE-REPLAY-OR-PRE-EFFECT-ERROR
/// Contract: Definitive pre-effect Polkit consent refusal settles NoEffectObserved, recovers FirewallPresenceNonce by move under StandardExecution, replays ReplayedFailure on subsequent retry, and emits secret-free WARN telemetry with zero duration fields.
/// Arrange: An InteractiveConsentDeclined LinuxFirewallAdapter, a Compensable ApplyRule payload with a 32-byte nonce, and an armed telemetry_capture::capture guard.
/// Act: Invoke ApplyRule once to trigger Polkit refusal, retry with the same key and inputs, and finish telemetry capture.
/// Assert: First call returns ValueRefusal/ConsentDenied/PolkitConsentRefused with Some(nonce), retry returns ReplayedFailure with None nonce, and captured spans/events contain required metadata with zero durations and zero raw nonce bytes.
#[test]
fn invoke_pre_effect_polkit_refusal_recovers_nonce_replays_failure_and_emits_warn_telemetry() {
    run_async(false, async {
        // Arrange
        let (adapter, _store, _driver) = make_adapter_with_mode(
            InMemoryDriverMode::Substitute(FirewallSubstituteState::InteractiveConsentDeclined),
            1_000,
        );
        let (apply_plan, apply_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_300,
            "linux.test.polkit_denied",
        );
        let key = make_stage_key(0x51, TEST_INITIAL_TS);
        let params = FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: apply_plan,
        });
        let guard = arm(ArmCaptureParams {
            targets: vec![LINUX_FIREWALL_TELEMETRY_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let first_err = adapter
            .invoke(
                params,
                FirewallPortPayload {
                    idempotency_key: key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0xAB)),
                        },
                    )),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected Polkit consent refusal"));
        let replay_err = adapter
            .invoke(
                params,
                FirewallPortPayload {
                    idempotency_key: key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec,
                            presence_authorization: Some(make_nonce(0xAB)),
                        },
                    )),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected ReplayedFailure on retry"));
        let captured = guard.finish();

        // Assert
        assert_eq!(first_err.disposition(), FirewallDisposition::ValueRefusal);
        let linux_err = first_err
            .downcast_member_source::<LinuxFirewallError>()
            .unwrap_or_else(|| unreachable!("expected LinuxFirewallError"));
        assert_eq!(
            linux_err.failure_kind(),
            LinuxFirewallFailureKind::ConsentDenied
        );
        assert_eq!(
            linux_err.os_detail().map(|d| d.category()),
            Some(LinuxFirewallOsFailureCategory::PolkitConsentRefused)
        );
        assert!(first_err.into_unconsumed_presence_nonce().is_some());
        assert_eq!(
            replay_err.refusal_kind(),
            Some(FirewallRefusalKind::ReplayedFailure)
        );
        assert!(replay_err.into_unconsumed_presence_nonce().is_none());

        assert_eq!(captured.spans.len(), 2);
        assert_eq!(captured.spans[0].name, "linux_firewall.invoke");
        assert_eq!(captured.spans[0].field("member_identifier"), Some("linux"));
        assert_eq!(captured.spans[0].field("backend"), Some("nftables"));
        assert_eq!(
            captured.spans[0].field("chain_name"),
            Some("chaintorrent_ingress")
        );
        assert_eq!(captured.spans[0].field("operation"), Some("apply_rule"));
        assert_eq!(captured.spans[0].field("effect_mode"), Some("compensable"));
        assert_eq!(
            captured.spans[0].field("lease_mode"),
            Some("standard_execution")
        );
        assert_eq!(captured.spans[0].field("envelope_kind"), Some("fresh"));
        assert_eq!(
            captured.spans[0].field("idempotency_scope"),
            Some("stage_execution")
        );
        assert!(captured.spans[0].field("issued_at_unix_millis").is_some());

        assert_eq!(captured.events.len(), 2);
        assert_eq!(captured.events[0].level, tracing::Level::WARN);
        assert_eq!(captured.events[0].field("outcome"), Some("err"));
        assert_eq!(
            captured.events[0].field("disposition"),
            Some("value_refusal")
        );
        assert_eq!(
            captured.events[0].field("failure_kind"),
            Some("consent_denied")
        );
        assert_eq!(captured.events[0].field("os_backend"), Some("nftables"));
        assert_eq!(
            captured.events[0].field("os_category"),
            Some("polkit_consent_refused")
        );
        assert_eq!(
            captured.events[0].field("unconsumed_presence_form"),
            Some("single_use_presence_nonce_32")
        );
        assert_zero_duration_and_no_raw_secret(&captured, "abababab");
    });
} // invoke_pre_effect_polkit_refusal_recovers_nonce_replays_failure_and_emits_warn_telemetry

/// Covers: XA-03@v2, XA-04@v2, RO-04, RO-05@v2, BRANCH-ADAPTER-INVOKE-POST-CUSTODY-OS-OR-SETTLEMENT-FAILURE
/// Contract: In-flight deadline timeouts, uncertain post-mutation states, and reverted rollback failures return post-custody errors with zero unconsumed nonces and emit ERROR outcome plus governing-setting WARN events.
/// Arrange: SimulateDeadlineTimeout, SimulatePostMutationVerificationUncertain, and PostEffectRollbackFailed adapters under a paused Tokio runtime with armed telemetry capture.
/// Act: Invoke Compensable ApplyRule on each adapter and finish telemetry capture.
/// Assert: Timeout and uncertain return AmbiguousInFlightFailure, rollback returns SettledPostEffectFailure, all hold None unconsumed nonce, and captured telemetry includes call_deadline_millis WARN plus 3 ERROR events with zero duration fields.
#[test]
fn invoke_post_custody_timeout_uncertain_and_reverted_failures_emit_error_and_setting_events() {
    run_async(true, async {
        // Arrange
        let (timeout_adapter, _s1, _d1) =
            make_adapter_with_mode(InMemoryDriverMode::SimulateDeadlineTimeout, 250);
        let (uncertain_adapter, _s2, _d2) = make_adapter_with_mode(
            InMemoryDriverMode::SimulatePostMutationVerificationUncertain,
            1_000,
        );
        let (reverted_adapter, _s3, _d3) = make_adapter_with_mode(
            InMemoryDriverMode::Substitute(FirewallSubstituteState::PostEffectRollbackFailed),
            1_000,
        );
        let (apply_plan, apply_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_400,
            "linux.test.post_custody",
        );
        let params = FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: apply_plan,
        });
        let guard = arm(ArmCaptureParams {
            targets: vec![LINUX_FIREWALL_TELEMETRY_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let timeout_err = timeout_adapter
            .invoke(
                params,
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x61, TEST_INITIAL_TS),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0x61)),
                        },
                    )),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected in-flight timeout"));
        let uncertain_err = uncertain_adapter
            .invoke(
                params,
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x62, TEST_INITIAL_TS),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0x62)),
                        },
                    )),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected uncertain failure"));
        let reverted_err = reverted_adapter
            .invoke(
                params,
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x63, TEST_INITIAL_TS),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec,
                            presence_authorization: Some(make_nonce(0x63)),
                        },
                    )),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected reverted post-effect failure"));
        let captured = guard.finish();

        // Assert
        assert_eq!(
            timeout_err.disposition(),
            FirewallDisposition::AmbiguousInFlightFailure
        );
        assert!(timeout_err.into_unconsumed_presence_nonce().is_none());
        assert_eq!(
            uncertain_err.disposition(),
            FirewallDisposition::AmbiguousInFlightFailure
        );
        assert!(uncertain_err.into_unconsumed_presence_nonce().is_none());
        assert_eq!(
            reverted_err.disposition(),
            FirewallDisposition::SettledPostEffectFailure
        );
        assert!(reverted_err.into_unconsumed_presence_nonce().is_none());

        let deadline_event = captured
            .events
            .iter()
            .find(|e| e.field("governing_setting") == Some("call_deadline_millis"))
            .unwrap_or_else(|| unreachable!("expected call_deadline_millis event"));
        assert_eq!(deadline_event.level, tracing::Level::WARN);
        assert_eq!(deadline_event.field("call_deadline_millis"), Some("250"));

        let error_events: Vec<_> = captured
            .events
            .iter()
            .filter(|e| e.level == tracing::Level::ERROR)
            .collect();
        assert_eq!(error_events.len(), 3);
        assert_zero_duration_and_no_raw_secret(&captured, "61616161");
    });
} // invoke_post_custody_timeout_uncertain_and_reverted_failures_emit_error_and_setting_events

/// Covers: SI-19, ST-06, XA-03@v2, RO-04, RO-05@v2, BRANCH-ADAPTER-INVOKE-MUTATION-COMMIT-AND-SETTLE-SUCCESS, BRANCH-ADAPTER-INVOKE-RECLAIMED-LEASE-FENCE-OR-MISSING-STAGED-SPEC
/// Contract: ApplyRule, FinalizeRule, and CompensateRule commit and settle with exact consent traces and fencing tokens, emitting INFO outcome events, while lapsed leases emit lease_duration_millis WARN events.
/// Arrange: Healthy LinuxFirewallAdapter for ApplyRule/FinalizeRule/CompensateRule, a CrashAfterLeaseBeforeHostMutation adapter with virtual store clock, and armed telemetry capture.
/// Act: Execute ApplyRule, FinalizeRule (SagaFinalizer), and CompensateRule, then lapse a crashed lease and attempt ReclaimedLease renewal before finishing capture.
/// Assert: Lifecycle outputs report Provisional/CommittedActive/CompensatedRemoved with exact consent traces, lapsed renewal fails with LeaseLapsed, and telemetry captures 3 INFO ok events plus lease_duration_millis WARN with zero durations.
#[test]
fn invoke_mutation_lifecycle_succeeds_and_emits_info_and_lease_lapsed_telemetry() {
    run_async(false, async {
        // Arrange
        let (adapter, store_sub, _driver) = make_adapter_with_mode(
            InMemoryDriverMode::Substitute(FirewallSubstituteState::Healthy),
            1_000,
        );
        let label = "linux.test.lifecycle";
        let (apply_plan, apply_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_500,
            label,
        );
        let (fin_plan, fin_spec) = make_plan_and_spec(
            FirewallOperationKind::FinalizeRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_500,
            label,
        );
        let (comp_plan, comp_spec) = make_plan_and_spec(
            FirewallOperationKind::CompensateRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_500,
            label,
        );
        let guard = arm(ArmCaptureParams {
            targets: vec![LINUX_FIREWALL_TELEMETRY_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let applied = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: apply_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x71, TEST_INITIAL_TS),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec,
                            presence_authorization: Some(make_nonce(0x71)),
                        },
                    )),
                },
            )
            .await
            .ok()
            .unwrap_or_else(|| unreachable!("apply should succeed"));
        let finalized = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: fin_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key_with_scope(
                        IdempotencyScopeKind::SagaFinalizer,
                        0x72,
                        TEST_INITIAL_TS,
                    ),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: fin_spec,
                            presence_authorization: Some(make_nonce(0x72)),
                        },
                    )),
                },
            )
            .await
            .ok()
            .unwrap_or_else(|| unreachable!("finalize should succeed"));
        let compensated = adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: comp_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x73, TEST_INITIAL_TS),
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: comp_spec,
                            presence_authorization: Some(make_nonce(0x73)),
                        },
                    )),
                },
            )
            .await
            .ok()
            .unwrap_or_else(|| unreachable!("compensate should succeed"));

        // Also trigger a LeaseLapsed event to verify governing_setting = "lease_duration_millis"
        let (crash_adapter, crash_store, _crash_driver) = make_adapter_with_mode(
            InMemoryDriverMode::Substitute(
                FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation,
            ),
            1_000,
        );
        let (crash_plan, crash_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_501,
            "linux.test.lease_telemetry",
        );
        let crash_key = make_stage_key(0x74, TEST_INITIAL_TS);
        let _ = crash_adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: crash_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: crash_key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: crash_spec,
                            presence_authorization: Some(make_nonce(0x74)),
                        },
                    )),
                },
            )
            .await;
        let advanced_ts = crash_store
            .advance_subject_clock(
                AdvancePortContractClockParams {
                    delta_millis: 6_000,
                },
                AdvancePortContractClockPayload,
            )
            .ok()
            .unwrap_or_else(|| unreachable!("clock advance"));
        {
            let mut guard_state = lock_adapter_state(&crash_adapter.shared_state);
            guard_state.current_unix_millis = advanced_ts;
        }
        let lapsed_err = crash_adapter
            .invoke(
                FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                    plan_params: crash_plan,
                    lease_context: FirewallPortLeaseContext::ReclaimedLease {
                        fencing_token: FencingToken::initial(),
                    },
                })
                .ok()
                .unwrap_or_else(|| unreachable!("valid reclaimed params")),
                FirewallPortPayload {
                    idempotency_key: crash_key,
                    envelope: FirewallInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expected LeaseLapsed"));
        let captured = guard.finish();
        let _ = store_sub;

        // Assert
        assert_eq!(
            applied.applied_status(),
            FirewallRuleAppliedStatus::Provisional
        );
        assert_eq!(
            applied.consent_trace_disposition(),
            FirewallConsentTraceDisposition::PromptShownAndApproved
        );
        assert!(applied.settled_fencing_token().is_some());
        assert_eq!(
            finalized.applied_status(),
            FirewallRuleAppliedStatus::CommittedActive
        );
        assert_eq!(
            finalized.consent_trace_disposition(),
            FirewallConsentTraceDisposition::PreConsentedApplied
        );
        assert_eq!(
            compensated.applied_status(),
            FirewallRuleAppliedStatus::CompensatedRemoved
        );
        assert_eq!(
            compensated.consent_trace_disposition(),
            FirewallConsentTraceDisposition::CompensationNoPrompt
        );
        assert_eq!(
            lapsed_err
                .downcast_member_source::<LinuxFirewallError>()
                .and_then(LinuxFirewallError::idempotency_store_refusal_kind),
            Some(IdempotencyStoreRefusalKind::LeaseLapsed)
        );

        let ok_events: Vec<_> = captured
            .events
            .iter()
            .filter(|e| e.field("outcome") == Some("ok"))
            .collect();
        assert_eq!(ok_events.len(), 3);
        assert_eq!(ok_events[0].level, tracing::Level::INFO);
        assert_eq!(ok_events[0].field("applied_status"), Some("provisional"));
        assert_eq!(
            ok_events[0].field("has_settled_fencing_token"),
            Some("true")
        );
        assert_eq!(ok_events[0].field("rule_label"), Some(label));

        let lease_event = captured
            .events
            .iter()
            .find(|e| e.field("governing_setting") == Some("lease_duration_millis"))
            .unwrap_or_else(|| unreachable!("expected lease_duration_millis event"));
        assert_eq!(lease_event.level, tracing::Level::WARN);
        assert_eq!(lease_event.field("lease_duration_millis"), Some("5000"));
        assert_zero_duration_and_no_raw_secret(&captured, "71717171");
    });
} // invoke_mutation_lifecycle_succeeds_and_emits_info_and_lease_lapsed_telemetry
