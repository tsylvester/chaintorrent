//! Unit tests proving substitute closed identifiers, constructor validation, synchronous state controls, secret-free `Debug`, and `ClockSubstituteError` diagnostics and error-chain sources.

use std::collections::BTreeSet;
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    ClockDeclarationError, ClockDeclarationOverrides, ClockOperationKind,
    MAX_REPRESENTABLE_CLOCK_MILLIS, MIN_WALL_CLOCK_UNIX_MILLIS, build_clock_declaration,
};
use crate::error::ClockDisposition;

use super::interface::{
    ClockFaultProbeMode, ClockPortContractViolation, ClockPortSubstitute, ClockSubstituteError,
    ClockSubstituteFault, ClockSubstituteServiceState, DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
    DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS, MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS,
};
use super::mock::{
    AdvanceSubstituteClockParamsOverrides, ClockPortSubstituteConstructorParamsOverrides,
    ClockSubstituteSnapshotOverrides, EnqueueSubstituteFaultParamsOverrides,
    RegressSubstituteWallClockParamsOverrides, SetSubstituteServiceStateParamsOverrides,
    build_advance_substitute_clock_params, build_clock_port_substitute,
    build_clock_port_substitute_constructor_params, build_clock_substitute_snapshot,
    build_enqueue_substitute_fault_params, build_regress_substitute_wall_clock_params,
    build_set_substitute_service_state_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("synchronous clock substitute future must resolve on first poll"),
    }
}

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-FAULT-SPELLING, BRANCH-SUBSTITUTE-FAULT-PRE-EFFECT-DISPOSITION, BRANCH-SUBSTITUTE-FAULT-VALUE-REFUSAL-DISPOSITION, BRANCH-SUBSTITUTE-SERVICE-STATE-OPERATIONAL, BRANCH-SUBSTITUTE-SERVICE-STATE-FAULT-LATCH, BRANCH-FAULT-PROBE-MODE-SPELLING
/// Contract: ClockSubstituteFault, ClockSubstituteServiceState, and ClockFaultProbeMode map every closed variant to its canonical snake-case spelling and single-sourced ClockDisposition.
/// Arrange: all four ClockSubstituteFault variants, all five ClockSubstituteServiceState values, and both ClockFaultProbeMode variants.
/// Act: evaluate name() on every fault, service state, and probe mode alongside disposition() on every fault.
/// Assert: all fault spellings and dispositions match canonical specifications, all five service-state spellings are distinct and match "operational" plus the four fault names, and probe-mode spellings equal "mandatory" and "omitted_for_live_service".
#[test]
fn identifiers_render_canonical_spellings_and_dispositions() {
    assert_send_sync_static::<ClockPortSubstitute>();
    assert_send_sync_static::<ClockSubstituteError>();
    assert_send_sync_static::<ClockPortContractViolation>();

    // Arrange
    let unavailable = ClockSubstituteFault::SourceUnavailable;
    let deadline = ClockSubstituteFault::DeadlineElapsed;
    let cancelled = ClockSubstituteFault::WaitCancelled;
    let corrupted = ClockSubstituteFault::ReadingCorrupted;
    let service_states = [
        ClockSubstituteServiceState::Operational,
        ClockSubstituteServiceState::FaultLatch(unavailable),
        ClockSubstituteServiceState::FaultLatch(deadline),
        ClockSubstituteServiceState::FaultLatch(cancelled),
        ClockSubstituteServiceState::FaultLatch(corrupted),
    ];
    let mandatory = ClockFaultProbeMode::Mandatory;
    let omitted = ClockFaultProbeMode::OmittedForLiveService;

    // Act
    let fault_spellings = [
        unavailable.name(),
        deadline.name(),
        cancelled.name(),
        corrupted.name(),
    ];
    let fault_dispositions = [
        unavailable.disposition(),
        deadline.disposition(),
        cancelled.disposition(),
        corrupted.disposition(),
    ];
    let state_spellings = service_states.map(ClockSubstituteServiceState::name);
    let distinct_state_spellings = BTreeSet::from(state_spellings);
    let probe_spellings = [mandatory.name(), omitted.name()];

    // Assert
    assert_eq!(
        fault_spellings,
        [
            "source_unavailable",
            "deadline_elapsed",
            "wait_cancelled",
            "reading_corrupted",
        ]
    );
    assert_eq!(
        fault_dispositions,
        [
            ClockDisposition::PreEffectFailure,
            ClockDisposition::PreEffectFailure,
            ClockDisposition::PreEffectFailure,
            ClockDisposition::ValueRefusal,
        ]
    );
    assert_eq!(
        state_spellings,
        [
            "operational",
            "source_unavailable",
            "deadline_elapsed",
            "wait_cancelled",
            "reading_corrupted",
        ]
    );
    assert_eq!(distinct_state_spellings.len(), 5_usize);
    assert_eq!(probe_spellings, ["mandatory", "omitted_for_live_service"]);
} // identifiers_render_canonical_spellings_and_dispositions

/// Covers: XA-06, BRANCH-SUBSTITUTE-TRY-NEW-ZERO-WALL-CLOCK
/// Contract: ClockPortSubstitute::try_new rejects initial_wall_unix_millis == 0_u64 below MIN_WALL_CLOCK_UNIX_MILLIS with Err(ClockSubstituteError::ZeroInitialWallClock).
/// Arrange: ClockPortSubstituteConstructorParams built with initial_wall_unix_millis set to 0_u64.
/// Act: invoke ClockPortSubstitute::try_new(params).
/// Assert: returns Err(ClockSubstituteError::ZeroInitialWallClock).
#[test]
fn try_new_rejects_zero_initial_wall_clock() {
    // Arrange
    let params = build_clock_port_substitute_constructor_params(
        ClockPortSubstituteConstructorParamsOverrides {
            initial_wall_unix_millis: Some(0_u64),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        },
    );

    // Act
    let outcome = ClockPortSubstitute::try_new(params);

    // Assert
    assert_eq!(
        outcome.err(),
        Some(ClockSubstituteError::ZeroInitialWallClock)
    );
} // try_new_rejects_zero_initial_wall_clock

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-TRY-NEW-TIMESTAMP-OUT-OF-BOUNDS
/// Contract: ClockPortSubstitute::try_new validates initial_wall_unix_millis, initial_monotonic_millis, and auto_step_millis in field order against MAX_REPRESENTABLE_CLOCK_MILLIS and rejects values exceeding it.
/// Arrange: four ClockPortSubstituteConstructorParams cases exceeding MAX_REPRESENTABLE_CLOCK_MILLIS on wall-clock only, monotonic only, auto-step only, and all three fields simultaneously with distinct excesses.
/// Act: invoke ClockPortSubstitute::try_new on each case.
/// Assert: each case fails with Err(ClockSubstituteError::TimestampOutOfBounds { actual_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS }) carrying the first offending field's value.
#[test]
fn try_new_rejects_out_of_bounds_timestamps_and_auto_step_in_field_order() {
    // Arrange
    let over_one = MAX_REPRESENTABLE_CLOCK_MILLIS + 1_u64;
    let over_two = MAX_REPRESENTABLE_CLOCK_MILLIS + 2_u64;
    let over_three = MAX_REPRESENTABLE_CLOCK_MILLIS + 3_u64;
    let wall_exceeded = build_clock_port_substitute_constructor_params(
        ClockPortSubstituteConstructorParamsOverrides {
            initial_wall_unix_millis: Some(over_one),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let monotonic_exceeded = build_clock_port_substitute_constructor_params(
        ClockPortSubstituteConstructorParamsOverrides {
            initial_monotonic_millis: Some(over_two),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let step_exceeded = build_clock_port_substitute_constructor_params(
        ClockPortSubstituteConstructorParamsOverrides {
            auto_step_millis: Some(over_three),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let all_exceeded = build_clock_port_substitute_constructor_params(
        ClockPortSubstituteConstructorParamsOverrides {
            initial_wall_unix_millis: Some(over_one),
            initial_monotonic_millis: Some(over_two),
            auto_step_millis: Some(over_three),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        },
    );

    // Act
    let wall_err = ClockPortSubstitute::try_new(wall_exceeded).err();
    let monotonic_err = ClockPortSubstitute::try_new(monotonic_exceeded).err();
    let step_err = ClockPortSubstitute::try_new(step_exceeded).err();
    let precedence_err = ClockPortSubstitute::try_new(all_exceeded).err();

    // Assert
    assert_eq!(
        wall_err,
        Some(ClockSubstituteError::TimestampOutOfBounds {
            actual_millis: over_one,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
    assert_eq!(
        monotonic_err,
        Some(ClockSubstituteError::TimestampOutOfBounds {
            actual_millis: over_two,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
    assert_eq!(
        step_err,
        Some(ClockSubstituteError::TimestampOutOfBounds {
            actual_millis: over_three,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
    assert_eq!(
        precedence_err,
        Some(ClockSubstituteError::TimestampOutOfBounds {
            actual_millis: over_one,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
} // try_new_rejects_out_of_bounds_timestamps_and_auto_step_in_field_order

/// Covers: XA-10, BRANCH-SUBSTITUTE-TRY-NEW-FAULT-QUEUE-OVERFLOW
/// Contract: ClockPortSubstitute::try_new rejects initial queued_faults exceeding MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS (64) with FaultQueueOverflow.
/// Arrange: ClockPortSubstituteConstructorParams carrying 65 queued WaitCancelled faults.
/// Act: invoke ClockPortSubstitute::try_new(params).
/// Assert: returns Err(ClockSubstituteError::FaultQueueOverflow { actual_count: 65, max_count: MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS }).
#[test]
fn try_new_rejects_fault_queue_exceeding_max_capacity() {
    // Arrange
    let oversized_count = MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS + 1_usize;
    let params = build_clock_port_substitute_constructor_params(
        ClockPortSubstituteConstructorParamsOverrides {
            queued_faults: Some(vec![ClockSubstituteFault::WaitCancelled; oversized_count]),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        },
    );

    // Act
    let outcome = ClockPortSubstitute::try_new(params);

    // Assert
    assert_eq!(
        outcome.err(),
        Some(ClockSubstituteError::FaultQueueOverflow {
            actual_count: oversized_count,
            max_count: MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS,
        })
    );
} // try_new_rejects_fault_queue_exceeding_max_capacity

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-TRY-NEW-VALID, BRANCH-SUBSTITUTE-INSPECT-DECLARATION, BRANCH-SUBSTITUTE-SNAPSHOT, BRANCH-SUBSTITUTE-DEBUG
/// Contract: ClockPortSubstitute::try_new admits boundary timestamps and full 64-entry fault queues, exposes its immutable declaration and snapshot, and formats secret-free Debug output without raw Arc or Mutex internals.
/// Arrange: ClockPortSubstituteConstructorParams at MIN_WALL_CLOCK_UNIX_MILLIS, MAX_REPRESENTABLE_CLOCK_MILLIS monotonic and auto_step_millis, FaultLatch(SourceUnavailable), couple_retry_wait_to_wall_clock false, and 64 queued faults.
/// Act: construct ClockPortSubstitute via try_new, read declaration() and snapshot(), and format via Debug.
/// Assert: declaration() equals the configured declaration, snapshot() equals the expected ClockSubstituteSnapshot with zero invocation and retry-wait counters, and Debug text includes "ClockPortSubstitute", "declaration", and "snapshot" while omitting "Mutex" and "Arc".
#[test]
fn try_new_initializes_valid_substitute_declaration_snapshot_and_debug() {
    // Arrange
    let expected_declaration = build_clock_declaration(ClockDeclarationOverrides::default());
    let params = build_clock_port_substitute_constructor_params(
        ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(expected_declaration.clone()),
            initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::SourceUnavailable,
            )),
            initial_wall_unix_millis: Some(MIN_WALL_CLOCK_UNIX_MILLIS),
            initial_monotonic_millis: Some(MAX_REPRESENTABLE_CLOCK_MILLIS),
            auto_step_millis: Some(MAX_REPRESENTABLE_CLOCK_MILLIS),
            couple_retry_wait_to_wall_clock: Some(false),
            queued_faults: Some(vec![
                ClockSubstituteFault::DeadlineElapsed;
                MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS
            ]),
        },
    );

    // Act
    let substitute =
        ClockPortSubstitute::try_new(params).expect("boundary substitute params are valid");
    let declaration = substitute.declaration();
    let snapshot = substitute.snapshot();
    let debug_rendered = format!("{substitute:?}");

    // Assert
    assert_eq!(declaration, &expected_declaration);
    assert_eq!(
        snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            service_state: Some(ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::SourceUnavailable,
            )),
            current_wall_unix_millis: Some(MIN_WALL_CLOCK_UNIX_MILLIS),
            current_monotonic_millis: Some(MAX_REPRESENTABLE_CLOCK_MILLIS),
            auto_step_millis: Some(MAX_REPRESENTABLE_CLOCK_MILLIS),
            couple_retry_wait_to_wall_clock: Some(false),
            queued_fault_count: Some(MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS),
            invocation_count: Some(0_u64),
            accumulated_retry_wait_millis: Some(0_u64),
        })
    );
    assert!(debug_rendered.contains("ClockPortSubstitute"));
    assert!(debug_rendered.contains("declaration"));
    assert!(debug_rendered.contains("snapshot"));
    assert!(!debug_rendered.contains("Mutex"));
    assert!(!debug_rendered.contains("Arc"));
} // try_new_initializes_valid_substitute_declaration_snapshot_and_debug

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-ADVANCE-VALID, BRANCH-SUBSTITUTE-ADVANCE-OVERFLOW
/// Contract: advance_clock atomically advances wall-clock and monotonic readings within MAX_REPRESENTABLE_CLOCK_MILLIS and refuses wall-first or monotonic-second overflow without mutating either clock.
/// Arrange: default ClockPortSubstitute advanced by (2_500, 750) ms, then tested with overflowing wall-clock delta (both overflowing together so wall-first precedence is exercised) and overflowing monotonic delta.
/// Act: invoke advance_clock for the valid forward step, the dual-overflow step, and the monotonic-only overflow step, then read snapshot().
/// Assert: valid step updates both timestamps, dual overflow reports the wall-clock base and delta, monotonic overflow reports the monotonic base and delta, and final snapshot matches the valid post-advance timestamps unchanged.
#[test]
fn advance_clock_commits_valid_steps_and_refuses_wall_or_monotonic_overflow_atomically() {
    // Arrange
    let substitute =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides::default());
    let valid_step = build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
        wall_delta_millis: Some(2_500_u64),
        monotonic_delta_millis: Some(750_u64),
    });
    let expected_wall = DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS + 2_500_u64;
    let expected_monotonic = DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 750_u64;
    let wall_overflow_delta = MAX_REPRESENTABLE_CLOCK_MILLIS - expected_wall + 1_u64;
    let monotonic_overflow_delta = MAX_REPRESENTABLE_CLOCK_MILLIS - expected_monotonic + 1_u64;
    let both_overflow_step =
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            wall_delta_millis: Some(wall_overflow_delta),
            monotonic_delta_millis: Some(monotonic_overflow_delta),
        });
    let monotonic_only_overflow_step =
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            wall_delta_millis: Some(5_u64),
            monotonic_delta_millis: Some(monotonic_overflow_delta),
        });

    // Act
    let advanced = substitute.advance_clock(valid_step);
    let wall_overflow = substitute.advance_clock(both_overflow_step);
    let monotonic_overflow = substitute.advance_clock(monotonic_only_overflow_step);
    let preserved_snapshot = substitute.snapshot();

    // Assert
    let expected_snapshot = build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
        current_wall_unix_millis: Some(expected_wall),
        current_monotonic_millis: Some(expected_monotonic),
        ..ClockSubstituteSnapshotOverrides::default()
    });
    assert_eq!(advanced, Ok(expected_snapshot));
    assert_eq!(
        wall_overflow,
        Err(ClockSubstituteError::ClockStepOverflow {
            base_millis: expected_wall,
            delta_millis: wall_overflow_delta,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
    assert_eq!(
        monotonic_overflow,
        Err(ClockSubstituteError::ClockStepOverflow {
            base_millis: expected_monotonic,
            delta_millis: monotonic_overflow_delta,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
    assert_eq!(preserved_snapshot, expected_snapshot);
} // advance_clock_commits_valid_steps_and_refuses_wall_or_monotonic_overflow_atomically

/// Covers: XA-06, BRANCH-SUBSTITUTE-REGRESS-ZERO-DELTA, BRANCH-SUBSTITUTE-REGRESS-BELOW-FLOOR, BRANCH-SUBSTITUTE-REGRESS-VALID
/// Contract: regress_wall_clock refuses zero delta and steps dropping below MIN_WALL_CLOCK_UNIX_MILLIS while committing valid backward wall-clock steps without altering current_monotonic_millis.
/// Arrange: ClockPortSubstitute initialized at current_wall_unix_millis 500 and current_monotonic_millis 10_000, with 0 ms, 500 ms (landing at 0 < MIN_WALL_CLOCK_UNIX_MILLIS), and 499 ms (landing at MIN_WALL_CLOCK_UNIX_MILLIS) regression requests.
/// Act: invoke regress_wall_clock with 0 ms, 500 ms, and 499 ms backward deltas.
/// Assert: 0 ms returns Err(ZeroWallRegressionDelta), 500 ms returns Err(WallRegressionBelowFloor) leaving clocks unchanged, and 499 ms returns Ok(snapshot) at wall 1 ms and monotonic 10_000 ms.
#[test]
fn regress_wall_clock_refuses_zero_delta_and_below_floor_and_steps_wall_backward_only() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        initial_wall_unix_millis: Some(500_u64),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let zero_delta =
        build_regress_substitute_wall_clock_params(RegressSubstituteWallClockParamsOverrides {
            backward_delta_millis: Some(0_u64),
        });
    let below_floor_delta =
        build_regress_substitute_wall_clock_params(RegressSubstituteWallClockParamsOverrides {
            backward_delta_millis: Some(500_u64),
        });
    let valid_floor_delta =
        build_regress_substitute_wall_clock_params(RegressSubstituteWallClockParamsOverrides {
            backward_delta_millis: Some(499_u64),
        });

    // Act
    let zero_outcome = substitute.regress_wall_clock(zero_delta);
    let below_floor_outcome = substitute.regress_wall_clock(below_floor_delta);
    let snapshot_after_refusals = substitute.snapshot();
    let valid_outcome = substitute.regress_wall_clock(valid_floor_delta);

    // Assert
    assert_eq!(
        zero_outcome,
        Err(ClockSubstituteError::ZeroWallRegressionDelta)
    );
    assert_eq!(
        below_floor_outcome,
        Err(ClockSubstituteError::WallRegressionBelowFloor {
            current_wall_unix_millis: 500_u64,
            backward_delta_millis: 500_u64,
            min_wall_unix_millis: MIN_WALL_CLOCK_UNIX_MILLIS,
        })
    );
    assert_eq!(
        snapshot_after_refusals,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            current_wall_unix_millis: Some(500_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
    assert_eq!(
        valid_outcome,
        Ok(build_clock_substitute_snapshot(
            ClockSubstituteSnapshotOverrides {
                current_wall_unix_millis: Some(MIN_WALL_CLOCK_UNIX_MILLIS),
                current_monotonic_millis: Some(DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS),
                ..ClockSubstituteSnapshotOverrides::default()
            }
        ))
    );
} // regress_wall_clock_refuses_zero_delta_and_below_floor_and_steps_wall_backward_only

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-SET-SERVICE-STATE, BRANCH-SUBSTITUTE-ENQUEUE-FAULT-VALID, BRANCH-SUBSTITUTE-ENQUEUE-FAULT-OVERFLOW
/// Contract: set_service_state replaces service_state without altering clocks or queued_faults, and enqueue_fault appends FIFO faults up to MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS while refusing the 65th fault with FaultQueueOverflow.
/// Arrange: ClockPortSubstitute initialized with 63 queued faults, one additional EnqueueSubstituteFaultParams, a 65th overflow EnqueueSubstituteFaultParams, and a SetSubstituteServiceStateParams latching WaitCancelled.
/// Act: enqueue the 64th fault, attempt the 65th fault, and latch WaitCancelled via set_service_state.
/// Assert: 64th enqueue succeeds with queued_fault_count 64, 65th returns Err(FaultQueueOverflow { actual_count: 65, max_count: 64 }) preserving queued_fault_count 64, and set_service_state returns a snapshot with FaultLatch(WaitCancelled) and unchanged clocks and queue depth.
#[test]
fn set_service_state_and_enqueue_fault_update_state_and_enforce_queue_cap() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        queued_faults: Some(vec![
            ClockSubstituteFault::SourceUnavailable;
            MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS - 1_usize
        ]),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let enqueue_params =
        build_enqueue_substitute_fault_params(EnqueueSubstituteFaultParamsOverrides::default());
    let latch_params =
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides {
            service_state: Some(ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::WaitCancelled,
            )),
        });

    // Act
    let enqueued_64th = substitute.enqueue_fault(enqueue_params);
    let overflow_65th = substitute.enqueue_fault(enqueue_params);
    let latched_snapshot = substitute.set_service_state(latch_params);

    // Assert
    assert_eq!(
        enqueued_64th,
        Ok(build_clock_substitute_snapshot(
            ClockSubstituteSnapshotOverrides {
                queued_fault_count: Some(MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS),
                ..ClockSubstituteSnapshotOverrides::default()
            }
        ))
    );
    assert_eq!(
        overflow_65th,
        Err(ClockSubstituteError::FaultQueueOverflow {
            actual_count: MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS + 1_usize,
            max_count: MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS,
        })
    );
    assert_eq!(
        latched_snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            service_state: Some(ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::WaitCancelled,
            )),
            queued_fault_count: Some(MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // set_service_state_and_enqueue_fault_update_state_and_enforce_queue_cap

/// Covers: XA-06, XA-10, BRANCH-SUBSTITUTE-ERROR-DISPLAY, BRANCH-SUBSTITUTE-ERROR-SOURCE-DECLARATION, BRANCH-SUBSTITUTE-ERROR-SOURCE-NONE
/// Contract: ClockSubstituteError renders secret-free Display diagnostics using canonical .name() identifiers and numeric bounds without Debug tokens and exposes Some(&ClockDeclarationError) on declaration-backed variants and None on local variants.
/// Arrange: all nine closed ClockSubstituteError variants.
/// Act: format each variant via Display and inspect std::error::Error::source() on each variant.
/// Assert: Display strings contain canonical fault, disposition, and operation spellings alongside numeric bounds, MalformedRequestReceipt and TimestampEncodingRejected downcast Error::source() to their exact ClockDeclarationError values, and the seven local variants return None from Error::source().
#[test]
fn substitute_error_formats_canonical_names_and_exposes_declaration_error_sources() {
    // Arrange
    let local_variants = [
        ClockSubstituteError::ZeroInitialWallClock,
        ClockSubstituteError::TimestampOutOfBounds {
            actual_millis: MAX_REPRESENTABLE_CLOCK_MILLIS + 9_u64,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        },
        ClockSubstituteError::FaultQueueOverflow {
            actual_count: 65_usize,
            max_count: 64_usize,
        },
        ClockSubstituteError::ClockStepOverflow {
            base_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            delta_millis: 5_u64,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        },
        ClockSubstituteError::ZeroWallRegressionDelta,
        ClockSubstituteError::WallRegressionBelowFloor {
            current_wall_unix_millis: 10_u64,
            backward_delta_millis: 10_u64,
            min_wall_unix_millis: MIN_WALL_CLOCK_UNIX_MILLIS,
        },
        ClockSubstituteError::InjectedFaultTriggered {
            fault: ClockSubstituteFault::WaitCancelled,
            operation: ClockOperationKind::RetryBackoffWait,
        },
    ];
    let malformed_err = ClockSubstituteError::MalformedRequestReceipt {
        source: ClockDeclarationError::TruncatedProductHeader {
            actual_byte_length: 2_usize,
        },
    };
    let encoding_err = ClockSubstituteError::TimestampEncodingRejected {
        source: ClockDeclarationError::ZeroWallClockTimestamp,
    };

    // Act
    let local_texts: Vec<String> = local_variants.iter().map(ToString::to_string).collect();
    let local_sources_all_none = local_variants.iter().all(|err| err.source().is_none());
    let malformed_text = malformed_err.to_string();
    let encoding_text = encoding_err.to_string();
    let malformed_source = malformed_err
        .source()
        .and_then(|src| src.downcast_ref::<ClockDeclarationError>());
    let encoding_source = encoding_err
        .source()
        .and_then(|src| src.downcast_ref::<ClockDeclarationError>());

    // Assert
    assert!(local_texts.iter().all(|text| !text.is_empty()));
    assert!(local_texts[1].contains(&(MAX_REPRESENTABLE_CLOCK_MILLIS + 9_u64).to_string()));
    assert!(local_texts[2].contains("65") && local_texts[2].contains("64"));
    assert!(local_texts[3].contains("5"));
    assert!(local_texts[5].contains("10"));
    assert!(local_texts[6].contains("wait_cancelled"));
    assert!(local_texts[6].contains("pre_effect_failure"));
    assert!(local_texts[6].contains("retry_backoff_wait"));
    assert!(!local_texts[6].contains("WaitCancelled"));
    assert!(!local_texts[6].contains("RetryBackoffWait"));
    assert!(local_sources_all_none);
    assert!(
        malformed_text.contains(
            &ClockDeclarationError::TruncatedProductHeader {
                actual_byte_length: 2_usize,
            }
            .to_string()
        )
    );
    assert!(encoding_text.contains(&ClockDeclarationError::ZeroWallClockTimestamp.to_string()));
    assert_eq!(
        malformed_source,
        Some(&ClockDeclarationError::TruncatedProductHeader {
            actual_byte_length: 2_usize,
        })
    );
    assert_eq!(
        encoding_source,
        Some(&ClockDeclarationError::ZeroWallClockTimestamp)
    );
} // substitute_error_formats_canonical_names_and_exposes_declaration_error_sources

/// Covers: XA-06, XA-10, BRANCH-CLOSED-SET-ORDER
/// Contract: ClockSubstituteFault, ClockSubstituteServiceState, and ClockFaultProbeMode derive total Ord matching their ALL slices.
/// Arrange: ALL slices of ClockSubstituteFault, ClockSubstituteServiceState, and ClockFaultProbeMode.
/// Act: verify strict ascending Ord windows across each ALL slice and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    fn assert_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_ord(&ClockSubstituteFault::ALL);
    assert_ord(&ClockSubstituteServiceState::ALL);
    assert_ord(&ClockFaultProbeMode::ALL);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
