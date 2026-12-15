//! Unit tests proving `<EntropyPortSubstitute as IEntropyPort>::invoke` across persistent, transient, and healthy-draw-budget fault transitions and fail-closed poisoned-lock, call-history capacity, counter-overflow, and stream/encoding failures.

use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::declaration::{
    EntropyDeclarationError, EntropyDrawFormDescriptorOverrides, build_entropy_draw_form_descriptor,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};
use crate::port::{
    EntropyPortParamsOverrides, EntropyPortPayloadOverrides, IEntropyPort,
    build_entropy_port_params, build_entropy_port_payload,
};

use super::interface::{
    ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION, EntropySubstituteActiveMode,
    EntropySubstituteFaultKind, EntropySubstituteInitialState, EntropySubstituteMemberError,
    EntropySubstituteStreamConfig, MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS,
};
use super::mock::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteCallRecordOverrides,
    build_entropy_port_substitute, build_entropy_substitute_call_record,
};
use super::test::{poison_substitute_lock, poll_future_to_completion};

/// Covers: CR-05, BRANCH-SUBSTITUTE-INVOKE-PERSISTENT-PRE-EFFECT-FAULT, BRANCH-SUBSTITUTE-INVOKE-TRANSIENT-FAULT-COUNTDOWN, BRANCH-SUBSTITUTE-INVOKE-HEALTHY-BUDGET-EXHAUSTED-FAULT
/// Contract: invoke raises PreEffectFailure carrying EntropySubstituteMemberError::InjectedFault { fault, call_index } without advancing next_draw_sequence on PersistentFault, decrements TransientFaultCountdown across remaining_fault_count >= 1 until automatically recovering to Healthy, and decrements HealthyDrawBudgetCountdown on emitted draws while latching PersistentFault when remaining_healthy_draws reaches 0.
/// Arrange: a dedicated AlwaysUnavailable substitute, a TransientFaultsThenHealthy { remaining_fault_count: 2 } substitute, a FailAfterHealthyDraws { healthy_draw_budget: 1 } substitute, an unnormalized HealthyDrawBudgetCountdown { remaining_healthy_draws: 0 } substitute state, and valid 32-byte requests.
/// Act: invoke AlwaysUnavailable twice; invoke TransientFaultsThenHealthy three times; invoke FailAfterHealthyDraws(1) twice; and invoke the zero-budget HealthyDrawBudgetCountdown state once.
/// Assert: AlwaysUnavailable fails both calls at call_index 0 and 1 with OsSourceUnavailable; TransientFaultsThenHealthy fails calls 0 and 1 (transitioning countdown 2 -> 1 -> Healthy) and succeeds on call 2 at draw_sequence 0; FailAfterHealthyDraws(1) succeeds on call 0 and latches KernelReadInterrupted on call 1; and HealthyDrawBudgetCountdown(0) latches PreDrawDeadlineElapsed and fails at call_index 0.
#[test]
fn substitute_invoke_enforces_persistent_transient_and_healthy_budget_exhaustion_fault_transitions()
{
    // Arrange
    let persistent_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
            ..Default::default()
        });
    let transient_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(EntropySubstituteInitialState::TransientFaultsThenHealthy {
                seed: 0x7777,
                remaining_fault_count: 2,
                fault: EntropySubstituteFaultKind::KernelReadInterrupted,
            }),
            ..Default::default()
        });
    let budget_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(EntropySubstituteInitialState::FailAfterHealthyDraws {
                seed: 0x8888,
                healthy_draw_budget: 1,
                fault: EntropySubstituteFaultKind::KernelReadInterrupted,
            }),
            ..Default::default()
        });
    let zero_countdown_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    {
        let mut guard = zero_countdown_sub
            .state
            .lock()
            .expect("unpoisoned state locks cleanly");
        guard.active_mode = EntropySubstituteActiveMode::HealthyDrawBudgetCountdown {
            remaining_healthy_draws: 0,
            fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
        };
    }

    let params = build_entropy_port_params(EntropyPortParamsOverrides::default());
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
    let expected_pre_effect_outer =
        EntropyError::from_member_source(build_entropy_member_source_params(
            EntropySubstituteMemberError::StateLockPoisoned,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
            },
        ));

    // Act
    let persistent_0 = poll_future_to_completion(persistent_sub.invoke(params, payload.clone()))
        .expect_err("persistent fault call 0");
    let persistent_1 = poll_future_to_completion(persistent_sub.invoke(params, payload.clone()))
        .expect_err("persistent fault call 1");

    let transient_0 = poll_future_to_completion(transient_sub.invoke(params, payload.clone()))
        .expect_err("transient fault call 0");
    let transient_mid_snap = transient_sub.snapshot().expect("mid transient snapshot");
    let transient_1 = poll_future_to_completion(transient_sub.invoke(params, payload.clone()))
        .expect_err("transient fault call 1");
    let transient_2 = poll_future_to_completion(transient_sub.invoke(params, payload.clone()))
        .expect("recovered healthy draw on call 2");
    drop(transient_2);
    let transient_end_snap = transient_sub.snapshot().expect("end transient snapshot");

    let budget_0 = poll_future_to_completion(budget_sub.invoke(params, payload.clone()))
        .expect("budget draw 0 succeeds");
    drop(budget_0);
    let budget_1 = poll_future_to_completion(budget_sub.invoke(params, payload.clone()))
        .expect_err("budget exhausted call 1 fails");
    let budget_snap = budget_sub.snapshot().expect("budget snapshot");

    let zero_countdown_err = poll_future_to_completion(zero_countdown_sub.invoke(params, payload))
        .expect_err("zero remaining healthy draws faults and latches");
    let zero_countdown_snap = zero_countdown_sub
        .snapshot()
        .expect("zero countdown snapshot");

    // Assert
    assert_eq!(persistent_0, expected_pre_effect_outer);
    assert_eq!(
        persistent_0.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::InjectedFault {
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
            call_index: 0,
        })
    );
    assert_eq!(persistent_1, expected_pre_effect_outer);
    assert_eq!(
        persistent_1.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::InjectedFault {
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
            call_index: 1,
        })
    );

    assert_eq!(transient_0, expected_pre_effect_outer);
    assert_eq!(
        transient_0.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::InjectedFault {
            fault: EntropySubstituteFaultKind::KernelReadInterrupted,
            call_index: 0,
        })
    );
    assert_eq!(
        transient_mid_snap.active_mode,
        EntropySubstituteActiveMode::TransientFaultCountdown {
            remaining_fault_count: 1,
            fault: EntropySubstituteFaultKind::KernelReadInterrupted,
        }
    );
    assert_eq!(transient_1, expected_pre_effect_outer);
    assert_eq!(
        transient_1.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::InjectedFault {
            fault: EntropySubstituteFaultKind::KernelReadInterrupted,
            call_index: 1,
        })
    );
    assert_eq!(
        transient_end_snap.active_mode,
        EntropySubstituteActiveMode::Healthy
    );
    assert_eq!(transient_end_snap.total_call_count, 3);
    assert_eq!(transient_end_snap.emitted_draw_count, 1);
    assert_eq!(transient_end_snap.next_draw_sequence, 1);

    assert_eq!(budget_1, expected_pre_effect_outer);
    assert_eq!(
        budget_1.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::InjectedFault {
            fault: EntropySubstituteFaultKind::KernelReadInterrupted,
            call_index: 1,
        })
    );
    assert_eq!(
        budget_snap.active_mode,
        EntropySubstituteActiveMode::PersistentFault {
            fault: EntropySubstituteFaultKind::KernelReadInterrupted,
        }
    );

    assert_eq!(zero_countdown_err, expected_pre_effect_outer);
    assert_eq!(
        zero_countdown_err.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::InjectedFault {
            fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
            call_index: 0,
        })
    );
    assert_eq!(
        zero_countdown_snap.active_mode,
        EntropySubstituteActiveMode::PersistentFault {
            fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
        }
    );
    assert_eq!(zero_countdown_snap.next_draw_sequence, 0);
} // substitute_invoke_enforces_persistent_transient_and_healthy_budget_exhaustion_fault_transitions

/// Covers: CR-05, BRANCH-SUBSTITUTE-INVOKE-LOCK-POISONED, BRANCH-SUBSTITUTE-INVOKE-HISTORY-CAPACITY-REACHED, BRANCH-SUBSTITUTE-INVOKE-COUNTER-OVERFLOW, BRANCH-SUBSTITUTE-INVOKE-STREAM-OR-ENCODING-FAILURE
/// Contract: invoke fails closed under PreEffectFailure without partial counter or call-history mutations when the internal Mutex is poisoned (StateLockPoisoned), when recorded_calls reaches MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS (CallHistoryCapacityReached), when total_call_count or next_draw_sequence arithmetic overflows (SequenceCounterOverflow), or when KMAC256 stream derivation or EntropyDrawProduct::encode fails (StreamDerivation or DrawEncoding).
/// Arrange: four isolated SeededHealthy substitutes arranged respectively with a poisoned Mutex, 4096 pre-populated call records, total_call_count or next_draw_sequence at u64::MAX, and invalid stream customization or mismatched draw output form overrides.
/// Act: invoke each substitute with a valid 32-byte request and inspect post-failure snapshot() counters on the non-poisoned substitutes.
/// Assert: poisoned substitute returns StateLockPoisoned; full-history substitute returns CallHistoryCapacityReached { max_recorded_calls: 4096 } without mutating counters; overflow substitutes return SequenceCounterOverflow without partial counter mutations; and stream/encoding failures return StreamDerivation(EmptyDigestCustomization) and DrawEncoding(DrawViewWidthMismatch { descriptor_byte_length: 16, actual_byte_length: 32 }) leaving next_draw_sequence and emitted_draw_count unchanged.
#[test]
fn substitute_invoke_fails_closed_on_poisoned_lock_history_capacity_counter_overflow_and_stream_or_encoding_errors()
 {
    // Arrange
    let params = build_entropy_port_params(EntropyPortParamsOverrides::default());
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
    let expected_pre_effect = EntropyError::from_member_source(build_entropy_member_source_params(
        EntropySubstituteMemberError::StateLockPoisoned,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
        },
    ));

    let poisoned_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    poison_substitute_lock(&poisoned_sub);

    let full_history_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    {
        let sample_record =
            build_entropy_substitute_call_record(EntropySubstituteCallRecordOverrides::default());
        let mut guard = full_history_sub.state.lock().expect("lock succeeds");
        guard.recorded_calls = vec![sample_record; MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS];
        guard.total_call_count = 4096;
    }

    let total_overflow_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    {
        let mut guard = total_overflow_sub.state.lock().expect("lock succeeds");
        guard.total_call_count = u64::MAX;
    }

    let seq_overflow_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    {
        let mut guard = seq_overflow_sub.state.lock().expect("lock succeeds");
        guard.total_call_count = 5;
        guard.emitted_draw_count = 5;
        guard.next_draw_sequence = u64::MAX;
    }

    let stream_err_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());

    // Act
    let poisoned_err = poll_future_to_completion(poisoned_sub.invoke(params, payload.clone()))
        .expect_err("poisoned lock fails closed");
    let capacity_err = poll_future_to_completion(full_history_sub.invoke(params, payload.clone()))
        .expect_err("history capacity ceiling fails closed");
    let total_overflow_err =
        poll_future_to_completion(total_overflow_sub.invoke(params, payload.clone()))
            .expect_err("total_call_count overflow fails closed");
    let seq_overflow_err =
        poll_future_to_completion(seq_overflow_sub.invoke(params, payload.clone()))
            .expect_err("next_draw_sequence overflow fails closed");

    let stream_derivation_err =
        poll_future_to_completion(stream_err_sub.invoke_with_stream_config(
            params,
            payload.clone(),
            EntropySubstituteStreamConfig {
                customization: b"",
                output_form_override: None,
            },
        ))
        .expect_err("empty customization fails KMAC256 stream derivation");

    let draw_encoding_err = poll_future_to_completion(stream_err_sub.invoke_with_stream_config(
        params,
        payload,
        EntropySubstituteStreamConfig {
            customization: ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION,
            output_form_override: Some(build_entropy_draw_form_descriptor(
                EntropyDrawFormDescriptorOverrides {
                    draw_byte_length: Some(16),
                },
            )),
        },
    ))
    .expect_err("mismatched output form fails draw encoding");

    // Assert
    assert_eq!(poisoned_err, expected_pre_effect);
    assert_eq!(
        poisoned_err.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::StateLockPoisoned)
    );

    assert_eq!(capacity_err, expected_pre_effect);
    assert_eq!(
        capacity_err.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::CallHistoryCapacityReached {
            max_recorded_calls: MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS,
        })
    );
    let cap_snap = full_history_sub.snapshot().expect("snapshot succeeds");
    assert_eq!(cap_snap.total_call_count, 4096);
    assert_eq!(
        cap_snap.recorded_calls.len(),
        MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS
    );

    assert_eq!(total_overflow_err, expected_pre_effect);
    assert_eq!(
        total_overflow_err.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::SequenceCounterOverflow)
    );
    let total_snap = total_overflow_sub.snapshot().expect("snapshot succeeds");
    assert_eq!(total_snap.total_call_count, u64::MAX);
    assert!(total_snap.recorded_calls.is_empty());

    assert_eq!(seq_overflow_err, expected_pre_effect);
    assert_eq!(
        seq_overflow_err.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::SequenceCounterOverflow)
    );
    let seq_snap = seq_overflow_sub.snapshot().expect("snapshot succeeds");
    assert_eq!(seq_snap.total_call_count, 5);
    assert_eq!(seq_snap.emitted_draw_count, 5);
    assert_eq!(seq_snap.next_draw_sequence, u64::MAX);
    assert!(seq_snap.recorded_calls.is_empty());

    assert_eq!(stream_derivation_err, expected_pre_effect);
    assert_eq!(
        stream_derivation_err.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::StreamDerivation(
            SecretWrapperError::EmptyDigestCustomization
        ))
    );

    assert_eq!(draw_encoding_err, expected_pre_effect);
    assert_eq!(
        draw_encoding_err.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::DrawEncoding(
            EntropyDeclarationError::DrawViewWidthMismatch {
                descriptor_byte_length: 16,
                actual_byte_length: 32,
            }
        ))
    );

    let stream_snap = stream_err_sub.snapshot().expect("snapshot succeeds");
    assert_eq!(stream_snap.total_call_count, 0);
    assert_eq!(stream_snap.emitted_draw_count, 0);
    assert_eq!(stream_snap.next_draw_sequence, 0);
    assert!(stream_snap.recorded_calls.is_empty());
} // substitute_invoke_fails_closed_on_poisoned_lock_history_capacity_counter_overflow_and_stream_or_encoding_errors
