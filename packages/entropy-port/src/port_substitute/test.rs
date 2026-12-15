//! Unit tests proving [`EntropySubstituteFaultKind`] spellings and [`EntropyPortSubstitute`] construction, inspection, secret-free `Debug`, fault-schedule control, and `snapshot` behavior.

use std::error::Error;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    EncodeEntropyRequestParamsOverrides, EntropyDeclarationConstructorParamsOverrides,
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptorOverrides, EntropyHandleScopeConstructorParamsOverrides,
    EntropyInputOverrides, EntropyPlanParamsOverrides, EntropyRequestFormDescriptorOverrides,
    build_entropy_declaration, build_entropy_draw_bounds, build_entropy_draw_form_descriptor,
    build_entropy_handle_scope, build_entropy_input, build_entropy_plan_params,
    build_entropy_request_form_descriptor, build_entropy_request_product,
};
use crate::port::{
    EntropyInvocationEnvelope, EntropyPortParamsOverrides, EntropyPortPayloadOverrides,
    IEntropyPort, build_entropy_port_params, build_entropy_port_payload,
};

use super::interface::{
    DEFAULT_ENTROPY_SUBSTITUTE_SEED, EntropyPortSubstitute, EntropySubstituteActiveMode,
    EntropySubstituteError, EntropySubstituteFaultDirective, EntropySubstituteFaultKind,
    EntropySubstituteInitialState, EntropySubstituteRecordedOutcome,
};
use super::mock::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteCallRecordOverrides,
    EntropySubstituteSnapshotOverrides, build_entropy_port_substitute,
    build_entropy_port_substitute_constructor_params, build_entropy_substitute_call_record,
    build_entropy_substitute_snapshot,
};

pub(super) const fn assert_send_sync<T: Send + Sync + ?Sized>() {}
pub(super) const fn assert_error_bounds<
    T: std::fmt::Debug + PartialEq + Eq + Error + Send + Sync + 'static,
>() {
}

pub(super) fn poll_future_to_completion<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..32 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
    panic!("sendable test future did not resolve within 32 polls")
}

pub(super) fn poison_substitute_lock(substitute: &EntropyPortSubstitute) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _guard = substitute
            .state
            .lock()
            .expect("unpoisoned mutex locks cleanly before simulated panic");
        panic!("intentional panic to poison substitute mutex");
    }));
}

/// Covers: CR-05, BRANCH-FAULT-KIND-SPELLING, BRANCH-FAULT-KIND-DISPLAY
/// Contract: EntropySubstituteFaultKind::name and std::fmt::Display map OsSourceUnavailable, PreDrawDeadlineElapsed, and KernelReadInterrupted to their exact canonical snake-case spellings.
/// Arrange: table of all three closed EntropySubstituteFaultKind variants paired with independent canonical spelling literals.
/// Act: evaluate EntropySubstituteFaultKind::name and Display formatting on each row.
/// Assert: every variant returns and displays its exact canonical snake-case spelling and preserves distinct ordering.
#[test]
fn fault_kind_maps_all_variants_to_canonical_spellings_and_display() {
    // Arrange
    let cases = [
        (
            "os_source_unavailable",
            EntropySubstituteFaultKind::OsSourceUnavailable,
            "os_source_unavailable",
        ),
        (
            "pre_draw_deadline_elapsed",
            EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
            "pre_draw_deadline_elapsed",
        ),
        (
            "kernel_read_interrupted",
            EntropySubstituteFaultKind::KernelReadInterrupted,
            "kernel_read_interrupted",
        ),
    ];

    // Act / Assert
    for (case_name, variant, expected_spelling) in cases {
        // Act
        let actual_name = variant.name();
        let actual_display = format!("{variant}");

        // Assert
        assert_eq!(actual_name, expected_spelling, "case: {case_name}");
        assert_eq!(actual_display, expected_spelling, "case: {case_name}");
    }
    assert!(
        EntropySubstituteFaultKind::OsSourceUnavailable
            < EntropySubstituteFaultKind::PreDrawDeadlineElapsed
    );
    assert!(
        EntropySubstituteFaultKind::PreDrawDeadlineElapsed
            < EntropySubstituteFaultKind::KernelReadInterrupted
    );
} // fault_kind_maps_all_variants_to_canonical_spellings_and_display

/// Covers: CR-05, BRANCH-SUBSTITUTE-TRY-NEW-HANDLE-SCOPE-EXCEEDS-BOUNDS, BRANCH-SUBSTITUTE-TRY-NEW-SEEDED-HEALTHY, BRANCH-SUBSTITUTE-TRY-NEW-DEDICATED-PERSISTENT-FAULT, BRANCH-SUBSTITUTE-TRY-NEW-FAIL-AFTER-HEALTHY-DRAWS, BRANCH-SUBSTITUTE-TRY-NEW-TRANSIENT-FAULTS-THEN-HEALTHY
/// Contract: EntropyPortSubstitute::try_new refuses holder handle scopes widening beyond declaration bounds with HandleScopeValidation, and constructs SeededHealthy, AlwaysUnavailable, DeadlineAlwaysElapsed, ReadAlwaysInterrupted, FailAfterHealthyDraws (zero and nonzero budgets), and TransientFaultsThenHealthy (zero and nonzero counts) into their exact narrowed effective declaration and normalized active modes.
/// Arrange: narrowed [16, 64] member declaration, widening [8, 64] handle scope, valid [24, 48] handle scope, and a table of all explicit initial service states with expected seeds and normalized EntropySubstituteActiveMode values.
/// Act: invoke EntropyPortSubstitute::try_new on the widening handle scope and on each explicit initial service state, then capture each constructed substitute's snapshot().
/// Assert: widening scope returns Err(HandleScopeValidation(HandleScopeExceedsBounds)), and every admitted initial state narrows effective_declaration to [24, 48] and matches its exact expected EntropySubstituteSnapshot.
#[test]
fn substitute_try_new_refuses_widened_handle_scope_and_initializes_all_explicit_service_states() {
    // Arrange
    assert_send_sync::<EntropyPortSubstitute>();
    let member_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(64),
            ..Default::default()
        });
    let wider_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(8),
        max_draw_byte_length: Some(64),
    });
    let wider_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(build_entropy_draw_bounds(
            EntropyDrawBoundsConstructorParamsOverrides::default(),
        )),
        holder_draw_bounds: Some(wider_bounds),
    });
    let valid_holder_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
            min_draw_byte_length: Some(24),
            max_draw_byte_length: Some(48),
        });
    let valid_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(member_declaration.draw_bounds()),
        holder_draw_bounds: Some(valid_holder_bounds),
    });
    let expected_effective_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(24),
            max_draw_byte_length: Some(48),
            ..Default::default()
        });

    let state_cases = [
        (
            "BRANCH-SUBSTITUTE-TRY-NEW-SEEDED-HEALTHY",
            EntropySubstituteInitialState::SeededHealthy { seed: 0x1234 },
            0x1234_u64,
            EntropySubstituteActiveMode::Healthy,
        ),
        (
            "BRANCH-SUBSTITUTE-TRY-NEW-DEDICATED-PERSISTENT-FAULT:always_unavailable",
            EntropySubstituteInitialState::AlwaysUnavailable,
            0_u64,
            EntropySubstituteActiveMode::PersistentFault {
                fault: EntropySubstituteFaultKind::OsSourceUnavailable,
            },
        ),
        (
            "BRANCH-SUBSTITUTE-TRY-NEW-DEDICATED-PERSISTENT-FAULT:deadline_always_elapsed",
            EntropySubstituteInitialState::DeadlineAlwaysElapsed,
            0_u64,
            EntropySubstituteActiveMode::PersistentFault {
                fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
            },
        ),
        (
            "BRANCH-SUBSTITUTE-TRY-NEW-DEDICATED-PERSISTENT-FAULT:read_always_interrupted",
            EntropySubstituteInitialState::ReadAlwaysInterrupted,
            0_u64,
            EntropySubstituteActiveMode::PersistentFault {
                fault: EntropySubstituteFaultKind::KernelReadInterrupted,
            },
        ),
        (
            "BRANCH-SUBSTITUTE-TRY-NEW-FAIL-AFTER-HEALTHY-DRAWS:zero_budget",
            EntropySubstituteInitialState::FailAfterHealthyDraws {
                seed: 0x2222,
                healthy_draw_budget: 0,
                fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
            },
            0x2222_u64,
            EntropySubstituteActiveMode::PersistentFault {
                fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
            },
        ),
        (
            "BRANCH-SUBSTITUTE-TRY-NEW-FAIL-AFTER-HEALTHY-DRAWS:nonzero_budget",
            EntropySubstituteInitialState::FailAfterHealthyDraws {
                seed: 0x3333,
                healthy_draw_budget: 3,
                fault: EntropySubstituteFaultKind::KernelReadInterrupted,
            },
            0x3333_u64,
            EntropySubstituteActiveMode::HealthyDrawBudgetCountdown {
                remaining_healthy_draws: 3,
                fault: EntropySubstituteFaultKind::KernelReadInterrupted,
            },
        ),
        (
            "BRANCH-SUBSTITUTE-TRY-NEW-TRANSIENT-FAULTS-THEN-HEALTHY:zero_faults",
            EntropySubstituteInitialState::TransientFaultsThenHealthy {
                seed: 0x4444,
                remaining_fault_count: 0,
                fault: EntropySubstituteFaultKind::OsSourceUnavailable,
            },
            0x4444_u64,
            EntropySubstituteActiveMode::Healthy,
        ),
        (
            "BRANCH-SUBSTITUTE-TRY-NEW-TRANSIENT-FAULTS-THEN-HEALTHY:nonzero_faults",
            EntropySubstituteInitialState::TransientFaultsThenHealthy {
                seed: 0x5555,
                remaining_fault_count: 2,
                fault: EntropySubstituteFaultKind::OsSourceUnavailable,
            },
            0x5555_u64,
            EntropySubstituteActiveMode::TransientFaultCountdown {
                remaining_fault_count: 2,
                fault: EntropySubstituteFaultKind::OsSourceUnavailable,
            },
        ),
    ];

    // Act
    let widened_result =
        EntropyPortSubstitute::try_new(build_entropy_port_substitute_constructor_params(
            EntropyPortSubstituteConstructorParamsOverrides {
                declaration: Some(member_declaration),
                handle_scope: Some(wider_scope),
                ..Default::default()
            },
        ));

    // Assert
    assert_eq!(
        widened_result.expect_err("widening handle scope must fail closed"),
        EntropySubstituteError::HandleScopeValidation(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: member_declaration.draw_bounds(),
                requested_bounds: wider_bounds,
            }
        )
    );

    for (case_label, initial_state, expected_seed, expected_mode) in state_cases {
        // Act
        let substitute =
            EntropyPortSubstitute::try_new(build_entropy_port_substitute_constructor_params(
                EntropyPortSubstituteConstructorParamsOverrides {
                    declaration: Some(member_declaration),
                    handle_scope: Some(valid_scope),
                    initial_state: Some(initial_state),
                },
            ))
            .expect("valid scoped constructor params succeed");
        let snapshot = substitute.snapshot().expect("unpoisoned snapshot succeeds");

        // Assert
        assert_eq!(
            snapshot,
            build_entropy_substitute_snapshot(EntropySubstituteSnapshotOverrides {
                effective_declaration: Some(expected_effective_declaration),
                handle_scope: Some(valid_scope),
                seed: Some(expected_seed),
                active_mode: Some(expected_mode),
                ..Default::default()
            }),
            "case: {case_label}"
        );
    }
} // substitute_try_new_refuses_widened_handle_scope_and_initializes_all_explicit_service_states

/// Covers: CR-05, BRANCH-SUBSTITUTE-INSPECT-DECLARATION-AND-SCOPE, BRANCH-SUBSTITUTE-DEBUG-SECRET-FREE
/// Contract: effective_declaration and handle_scope read immutable holder-scoped metadata without locking internal state, and Debug formats non-secret counters when unpoisoned or lock_poisoned: true when poisoned while omitting seed and secret draw bytes.
/// Arrange: a SeededHealthy substitute with distinctive decimal/hex seed 9876543210123456789 over narrowed scope [16, 32], one completed 16-byte draw, and an intentionally poisoned internal Mutex.
/// Act: format Debug after the draw, poison the internal Mutex, inspect effective_declaration and handle_scope while poisoned, and format Debug while poisoned.
/// Assert: healthy Debug reports non-secret counters and recorded_call_count: 1 without containing the seed digits, inspectors succeed while poisoned, and poisoned Debug reports lock_poisoned: true without panicking or containing the seed digits.
#[test]
fn substitute_inspectors_and_debug_omit_seed_and_secrets_across_healthy_and_poisoned_locks() {
    // Arrange
    let distinctive_seed: u64 = 9_876_543_210_123_456_789;
    let declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let holder_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(32),
    });
    let scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(declaration.draw_bounds()),
        holder_draw_bounds: Some(holder_bounds),
    });
    let substitute =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration),
            handle_scope: Some(scope),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy {
                seed: distinctive_seed,
            }),
        });
    let params_16 = build_entropy_port_params(EntropyPortParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(16),
        })),
    });
    let payload_16 = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(build_entropy_request_form_descriptor(
                            EntropyRequestFormDescriptorOverrides {
                                draw_byte_length: Some(16),
                            },
                        )),
                        ..Default::default()
                    },
                )),
            },
        ))),
        ..Default::default()
    });
    let draw_output = poll_future_to_completion(substitute.invoke(params_16, payload_16))
        .expect("admitted 16-byte draw succeeds");
    drop(draw_output);

    // Act
    let healthy_debug = format!("{substitute:?}");
    poison_substitute_lock(&substitute);
    let post_poison_declaration = substitute.effective_declaration();
    let post_poison_scope = substitute.handle_scope();
    let poisoned_debug = format!("{substitute:?}");

    // Assert
    assert!(healthy_debug.contains("total_call_count: 1"));
    assert!(healthy_debug.contains("emitted_draw_count: 1"));
    assert!(healthy_debug.contains("next_draw_sequence: 1"));
    assert!(healthy_debug.contains("recorded_call_count: 1"));
    assert!(!healthy_debug.contains(&distinctive_seed.to_string()));
    assert!(!healthy_debug.contains(&format!("{distinctive_seed:x}")));
    assert_eq!(post_poison_declaration.draw_bounds(), holder_bounds);
    assert_eq!(post_poison_scope, scope);
    assert!(poisoned_debug.contains("lock_poisoned: true"));
    assert!(!poisoned_debug.contains(&distinctive_seed.to_string()));
} // substitute_inspectors_and_debug_omit_seed_and_secrets_across_healthy_and_poisoned_locks

/// Covers: CR-05, BRANCH-SUBSTITUTE-INJECT-FAULT-ZERO-COUNT, BRANCH-SUBSTITUTE-CONTROL-LOCK-POISONED, BRANCH-SUBSTITUTE-INJECT-FAULT-RESTORE-HEALTHY, BRANCH-SUBSTITUTE-INJECT-FAULT-TRANSIENT-COUNTDOWN, BRANCH-SUBSTITUTE-INJECT-FAULT-LATCH-PERSISTENT, BRANCH-SUBSTITUTE-INJECT-FAULT-AFTER-HEALTHY-BUDGET, BRANCH-SUBSTITUTE-SNAPSHOT-SECRET-FREE
/// Contract: inject_fault rejects FailNextDraws { count: 0 } prior to locking state, updates active_mode across transient countdown, persistent latch, zero/nonzero healthy draw budgets, and healthy restoration while preserving seed, draw sequence, and secret-free call history in snapshot(), and both inject_fault and snapshot() return Err(StateLockPoisoned) when the internal Mutex is poisoned.
/// Arrange: a default SeededHealthy substitute with one completed 32-byte draw recorded in history, all EntropySubstituteFaultDirective variants, and a poisoned Mutex state.
/// Act: execute one 32-byte draw, apply FailNextDraws(0), FailNextDraws(2), LatchPersistentFault, FailAfterRemainingHealthyDraws(0 and 4), and RestoreHealthy while inspecting snapshot(), then poison the Mutex and evaluate FailNextDraws(0), RestoreHealthy, and snapshot().
/// Assert: FailNextDraws(0) returns Err(ZeroInjectedFaultCount) even after poisoning; each admitted directive returns its exact normalized EntropySubstituteActiveMode while preserving seed, total_call_count: 1, emitted_draw_count: 1, next_draw_sequence: 1, and the built call record; and poisoned RestoreHealthy and snapshot() return Err(StateLockPoisoned).
#[test]
fn substitute_inject_fault_and_snapshot_update_active_mode_preserve_history_and_refuse_zero_or_poisoned_state()
 {
    // Arrange
    let substitute =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    let default_params = build_entropy_port_params(EntropyPortParamsOverrides::default());
    let default_payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
    let first_draw =
        poll_future_to_completion(substitute.invoke(default_params, default_payload.clone()))
            .expect("initial 32-byte draw succeeds");
    drop(first_draw);

    let expected_record =
        build_entropy_substitute_call_record(EntropySubstituteCallRecordOverrides {
            idempotency_key: Some(default_payload.idempotency_key),
            outcome: Some(EntropySubstituteRecordedOutcome::EmittedDraw {
                draw_sequence: 0,
                output_form: build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides::default(),
                ),
            }),
            ..Default::default()
        });

    // Act
    let zero_count_err = substitute.inject_fault(EntropySubstituteFaultDirective::FailNextDraws {
        count: 0,
        fault: EntropySubstituteFaultKind::OsSourceUnavailable,
    });
    let transient_mode = substitute.inject_fault(EntropySubstituteFaultDirective::FailNextDraws {
        count: 2,
        fault: EntropySubstituteFaultKind::KernelReadInterrupted,
    });
    let persistent_mode =
        substitute.inject_fault(EntropySubstituteFaultDirective::LatchPersistentFault {
            fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
        });
    let zero_budget_mode = substitute.inject_fault(
        EntropySubstituteFaultDirective::FailAfterRemainingHealthyDraws {
            healthy_draw_budget: 0,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
    );
    let nonzero_budget_mode = substitute.inject_fault(
        EntropySubstituteFaultDirective::FailAfterRemainingHealthyDraws {
            healthy_draw_budget: 4,
            fault: EntropySubstituteFaultKind::KernelReadInterrupted,
        },
    );
    let budget_snapshot = substitute.snapshot();
    let restored_mode = substitute.inject_fault(EntropySubstituteFaultDirective::RestoreHealthy);
    let restored_snapshot = substitute.snapshot();

    poison_substitute_lock(&substitute);
    let zero_count_while_poisoned =
        substitute.inject_fault(EntropySubstituteFaultDirective::FailNextDraws {
            count: 0,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        });
    let poisoned_inject = substitute.inject_fault(EntropySubstituteFaultDirective::RestoreHealthy);
    let poisoned_snapshot = substitute.snapshot();

    // Assert
    assert_eq!(
        zero_count_err,
        Err(EntropySubstituteError::ZeroInjectedFaultCount)
    );
    assert_eq!(
        transient_mode,
        Ok(EntropySubstituteActiveMode::TransientFaultCountdown {
            remaining_fault_count: 2,
            fault: EntropySubstituteFaultKind::KernelReadInterrupted,
        })
    );
    assert_eq!(
        persistent_mode,
        Ok(EntropySubstituteActiveMode::PersistentFault {
            fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
        })
    );
    assert_eq!(
        zero_budget_mode,
        Ok(EntropySubstituteActiveMode::PersistentFault {
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        })
    );
    let expected_budget_mode = EntropySubstituteActiveMode::HealthyDrawBudgetCountdown {
        remaining_healthy_draws: 4,
        fault: EntropySubstituteFaultKind::KernelReadInterrupted,
    };
    assert_eq!(nonzero_budget_mode, Ok(expected_budget_mode));
    assert_eq!(
        budget_snapshot,
        Ok(build_entropy_substitute_snapshot(
            EntropySubstituteSnapshotOverrides {
                seed: Some(DEFAULT_ENTROPY_SUBSTITUTE_SEED),
                total_call_count: Some(1),
                emitted_draw_count: Some(1),
                next_draw_sequence: Some(1),
                active_mode: Some(expected_budget_mode),
                recorded_calls: Some(vec![expected_record]),
                ..Default::default()
            }
        ))
    );
    assert_eq!(restored_mode, Ok(EntropySubstituteActiveMode::Healthy));
    assert_eq!(
        restored_snapshot,
        Ok(build_entropy_substitute_snapshot(
            EntropySubstituteSnapshotOverrides {
                seed: Some(DEFAULT_ENTROPY_SUBSTITUTE_SEED),
                total_call_count: Some(1),
                emitted_draw_count: Some(1),
                next_draw_sequence: Some(1),
                active_mode: Some(EntropySubstituteActiveMode::Healthy),
                recorded_calls: Some(vec![expected_record]),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        zero_count_while_poisoned,
        Err(EntropySubstituteError::ZeroInjectedFaultCount)
    );
    assert_eq!(
        poisoned_inject,
        Err(EntropySubstituteError::StateLockPoisoned)
    );
    assert_eq!(
        poisoned_snapshot,
        Err(EntropySubstituteError::StateLockPoisoned)
    );
} // substitute_inject_fault_and_snapshot_update_active_mode_preserve_history_and_refuse_zero_or_poisoned_state

/// Covers: CR-05, BRANCH-CLOSED-SET-ORDER
/// Contract: EntropySubstituteFaultKind, EntropyPortDeterminismMode, EntropyPortFaultContractMode, and parameterized substitute state/directive/mode closed sets derive total Ord matching canonical declaration order.
/// Arrange: ALL slices of EntropySubstituteFaultKind, EntropyPortDeterminismMode, and EntropyPortFaultContractMode plus ascending variant sequences of EntropySubstituteInitialState, EntropySubstituteFaultDirective, and EntropySubstituteActiveMode.
/// Act: verify strict ascending Ord windows and collect reversed slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces canonical ascending order.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use std::collections::BTreeSet;

    use super::interface::{EntropyPortDeterminismMode, EntropyPortFaultContractMode};

    fn assert_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange
    let initial_states = [
        EntropySubstituteInitialState::SeededHealthy { seed: 1 },
        EntropySubstituteInitialState::AlwaysUnavailable,
        EntropySubstituteInitialState::DeadlineAlwaysElapsed,
        EntropySubstituteInitialState::ReadAlwaysInterrupted,
        EntropySubstituteInitialState::FailAfterHealthyDraws {
            seed: 1,
            healthy_draw_budget: 2,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
        EntropySubstituteInitialState::TransientFaultsThenHealthy {
            seed: 1,
            remaining_fault_count: 1,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
    ];
    let directives = [
        EntropySubstituteFaultDirective::RestoreHealthy,
        EntropySubstituteFaultDirective::FailNextDraws {
            count: 1,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
        EntropySubstituteFaultDirective::LatchPersistentFault {
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
        EntropySubstituteFaultDirective::FailAfterRemainingHealthyDraws {
            healthy_draw_budget: 1,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
    ];
    let active_modes = [
        EntropySubstituteActiveMode::Healthy,
        EntropySubstituteActiveMode::PersistentFault {
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
        EntropySubstituteActiveMode::TransientFaultCountdown {
            remaining_fault_count: 1,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
        EntropySubstituteActiveMode::HealthyDrawBudgetCountdown {
            remaining_healthy_draws: 1,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        },
    ];

    // Act / Assert
    assert_ord(&EntropySubstituteFaultKind::ALL);
    assert_ord(&EntropyPortDeterminismMode::ALL);
    assert_ord(&EntropyPortFaultContractMode::ALL);
    assert_ord(&initial_states);
    assert_ord(&directives);
    assert_ord(&active_modes);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
