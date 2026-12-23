//! Unit tests proving crate-internal OS syscall diagnostic confinement, `PartialEq` diagnostic invariance, confined `Debug`/`Display` formatting, and `std::error::Error::source` chaining for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::time::{Duration, UNIX_EPOCH};

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockOperationKind, ClockRequestForm,
};
use clock_port::error::ClockDisposition;

use crate::declaration::{OS_CLOCK_MAX_REPRESENTABLE_MILLIS, OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS};

use super::interface::{OsClockDomain, OsClockError, OsClockErrorDetail, OsClockSyscallDiagnostic};
use super::mock::{
    OsClockErrorConstructorParamsOverrides, OsClockSystemTimeErrorParamsOverrides,
    build_os_clock_error, build_os_clock_system_time_error_params,
};

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-FROM-SYSTEM-TIME-UNDERFLOW, BRANCH-OS-CLOCK-ERROR-SYSCALL-DIAGNOSTIC-SOME
/// Contract: OsClockError::from_system_time_error confines SystemTimeError::duration() milliseconds inside private OsClockSyscallDiagnostic::SystemTimeUnderflow with WallClockBeforeUnixEpoch detail and PreEffectFailure disposition.
/// Arrange: default and overridden OsClockSystemTimeErrorParams covering sub-millisecond, exact millisecond, and multi-year representable SystemTimeError deltas.
/// Act: construct OsClockError via OsClockError::from_system_time_error and inspect detail, disposition, syscall_diagnostic, and Error::source.
/// Assert: every row reports WallClockBeforeUnixEpoch, PreEffectFailure, Some(SystemTimeUnderflow { underflow_millis }), and None Error::source.
#[test]
fn from_system_time_error_confines_underflow_millis_without_leaking_stdlib_type() {
    // Arrange
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-SYSTEM-TIME-UNDERFLOW: default WallClockSample sub-millisecond delta",
            Duration::from_nanos(500),
            OsClockSystemTimeErrorParamsOverrides::default(),
            ClockOperationKind::WallClockSample,
            0_u64,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-SYSTEM-TIME-UNDERFLOW: FreshnessWindowCheck exact millisecond delta",
            Duration::from_millis(250),
            OsClockSystemTimeErrorParamsOverrides {
                operation: Some(ClockOperationKind::FreshnessWindowCheck),
            },
            ClockOperationKind::FreshnessWindowCheck,
            250_u64,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-SYSTEM-TIME-UNDERFLOW: multi-year millisecond delta",
            Duration::from_secs(1_576_800_000_u64),
            OsClockSystemTimeErrorParamsOverrides {
                operation: Some(ClockOperationKind::WallClockSample),
            },
            ClockOperationKind::WallClockSample,
            1_576_800_000_000_u64,
        ),
    ];

    for (case_name, delta, overrides, expected_operation, expected_underflow_millis) in cases {
        let later = UNIX_EPOCH
            .checked_add(delta)
            .expect("representable positive offset above UNIX_EPOCH");
        let system_time_err = UNIX_EPOCH
            .duration_since(later)
            .expect_err("UNIX_EPOCH precedes later SystemTime");
        let params = build_os_clock_system_time_error_params(&system_time_err, overrides);

        // Act
        let error = OsClockError::from_system_time_error(params);

        // Assert
        assert_eq!(
            error.detail(),
            OsClockErrorDetail::WallClockBeforeUnixEpoch {
                operation: expected_operation,
            },
            "{case_name}"
        );
        assert_eq!(
            error.disposition(),
            ClockDisposition::PreEffectFailure,
            "{case_name}"
        );
        assert_eq!(
            error.syscall_diagnostic(),
            Some(OsClockSyscallDiagnostic::SystemTimeUnderflow {
                underflow_millis: expected_underflow_millis,
            }),
            "{case_name}"
        );
        assert!(error.source().is_none(), "{case_name}");
    }
} // from_system_time_error_confines_underflow_millis_without_leaking_stdlib_type

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-EQ
/// Contract: OsClockError PartialEq compares self.detail == other.detail while excluding private syscall_diagnostic.
/// Arrange: table of OsClockError pairs comparing identical details with differing or absent syscall_diagnostic against differing detail fields and variants.
/// Act: evaluate left == right across every row.
/// Assert: identical details compare equal regardless of syscall_diagnostic, and any detail mismatch compares unequal.
#[test]
fn os_clock_error_partial_eq_compares_detail_and_ignores_private_syscall_diagnostic() {
    // Arrange
    let underflow_short = UNIX_EPOCH
        .duration_since(
            UNIX_EPOCH
                .checked_add(Duration::from_millis(10))
                .expect("representable positive offset above UNIX_EPOCH"),
        )
        .expect_err("UNIX_EPOCH precedes later SystemTime");
    let underflow_long = UNIX_EPOCH
        .duration_since(
            UNIX_EPOCH
                .checked_add(Duration::from_millis(9_000))
                .expect("representable positive offset above UNIX_EPOCH"),
        )
        .expect_err("UNIX_EPOCH precedes later SystemTime");

    let wall_from_sys_short =
        OsClockError::from_system_time_error(build_os_clock_system_time_error_params(
            &underflow_short,
            OsClockSystemTimeErrorParamsOverrides::default(),
        ));
    let wall_from_sys_long =
        OsClockError::from_system_time_error(build_os_clock_system_time_error_params(
            &underflow_long,
            OsClockSystemTimeErrorParamsOverrides::default(),
        ));
    let wall_without_diag = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::WallClockBeforeUnixEpoch {
            operation: ClockOperationKind::WallClockSample,
        }),
    });
    let wall_freshness = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::WallClockBeforeUnixEpoch {
            operation: ClockOperationKind::FreshnessWindowCheck,
        }),
    });
    let timer_without_diag = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::TimerUnavailable {
            domain: OsClockDomain::RetryTimer,
            operation: ClockOperationKind::RetryBackoffWait,
        }),
    });
    let timer_other_domain = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::TimerUnavailable {
            domain: OsClockDomain::Monotonic,
            operation: ClockOperationKind::RetryBackoffWait,
        }),
    });

    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-EQ: SystemTimeUnderflow matches None diagnostic on same detail",
            wall_from_sys_short,
            wall_without_diag,
            true,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-EQ: distinct SystemTimeUnderflow deltas compare equal",
            wall_from_sys_short,
            wall_from_sys_long,
            true,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-EQ: differing WallClockBeforeUnixEpoch operations compare unequal",
            wall_from_sys_short,
            wall_freshness,
            false,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-EQ: differing TimerUnavailable domains compare unequal",
            timer_without_diag,
            timer_other_domain,
            false,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-EQ: differing detail variants compare unequal",
            wall_without_diag,
            timer_without_diag,
            false,
        ),
    ];

    for (case_name, left, right, expected_equal) in cases {
        // Act
        let actual_equal = left == right;

        // Assert
        assert_eq!(actual_equal, expected_equal, "{case_name}");
    }
} // os_clock_error_partial_eq_compares_detail_and_ignores_private_syscall_diagnostic

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-DEBUG@v2
/// Contract: OsClockError::fmt (Debug) formats struct OsClockError with disposition, kind, and detail while omitting private syscall_diagnostic.
/// Arrange: pair of OsClockError values with identical WallClockBeforeUnixEpoch details where one carries sentinel SystemTimeUnderflow (888_456) diagnostic and the other carries None.
/// Act: format both values via std::fmt::Debug.
/// Assert: diagnostic-bearing and diagnostic-free Debug strings match identically, name OsClockError/disposition/kind/detail, and omit syscall_diagnostic and the sentinel underflow number.
#[test]
fn os_clock_error_debug_formats_public_fields_and_omits_private_syscall_diagnostic() {
    // Arrange
    let sentinel_underflow = UNIX_EPOCH
        .duration_since(
            UNIX_EPOCH
                .checked_add(Duration::from_millis(888_456))
                .expect("representable positive offset above UNIX_EPOCH"),
        )
        .expect_err("UNIX_EPOCH precedes later SystemTime");
    let with_diag = OsClockError::from_system_time_error(build_os_clock_system_time_error_params(
        &sentinel_underflow,
        OsClockSystemTimeErrorParamsOverrides::default(),
    ));
    let without_diag = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::WallClockBeforeUnixEpoch {
            operation: ClockOperationKind::WallClockSample,
        }),
    });

    // Act
    let with_diag_text = format!("{with_diag:?}");
    let without_diag_text = format!("{without_diag:?}");

    // Assert
    assert_eq!(with_diag_text, without_diag_text);
    assert!(with_diag_text.contains("OsClockError"));
    assert!(with_diag_text.contains("disposition"));
    assert!(with_diag_text.contains("kind"));
    assert!(with_diag_text.contains("detail"));
    assert!(!with_diag_text.contains("syscall_diagnostic"));
    assert!(!with_diag_text.contains("888456"));
} // os_clock_error_debug_formats_public_fields_and_omits_private_syscall_diagnostic

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-DISPLAY
/// Contract: OsClockError::fmt (Display) renders secret-free diagnostics with os_clock, disposition.name(), kind.name(), closed identifier spellings, declared timestamp bounds, and ClockDeclarationError::fmt while omitting private syscall_diagnostic.
/// Arrange: table covering all eight OsClockErrorDetail variants including a diagnostic-bearing SystemTimeUnderflow (888_456) instance paired with exact expected Display strings.
/// Act: format each OsClockError via std::fmt::Display (to_string()).
/// Assert: every formatted string equals its exact independent diagnostic string and omits private syscall_diagnostic and the sentinel underflow number.
#[test]
fn os_clock_error_display_renders_canonical_names_bounds_and_omits_syscall_diagnostic() {
    // Arrange
    let sentinel_underflow = UNIX_EPOCH
        .duration_since(
            UNIX_EPOCH
                .checked_add(Duration::from_millis(888_456))
                .expect("representable positive offset above UNIX_EPOCH"),
        )
        .expect_err("UNIX_EPOCH precedes later SystemTime");
    let upstream_declaration = ClockDeclarationError::ZeroWallClockTimestamp;
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: AuthorityScopeExceeded",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::AuthorityScopeExceeded {
                    granted_scope: ClockAuthorityScope::WallClockReadOnly,
                    requested_operation: ClockOperationKind::RetryBackoffWait,
                }),
            }),
            "os_clock error (value_refusal, authority_scope_exceeded): granted_scope=wall_clock_read_only does not permit operation=retry_backoff_wait"
                .to_owned(),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: UnacceptedRequestForm",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::UnacceptedRequestForm {
                    rejected_form: ClockRequestForm::MonotonicSample,
                }),
            }),
            "os_clock error (value_refusal, unaccepted_request_form): operation=monotonic_sample request form is not accepted"
                .to_owned(),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: ClockDeclaration",
            OsClockError::from(upstream_declaration),
            format!("os_clock error (value_refusal, clock_declaration): {upstream_declaration}"),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: CallDeadlineExceeded",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::CallDeadlineExceeded {
                    operation: ClockOperationKind::RetryBackoffWait,
                    deadline_millis: 5_000_u64,
                }),
            }),
            "os_clock error (pre_effect_failure, call_deadline_exceeded): operation=retry_backoff_wait exceeded deadline_millis=5000"
                .to_owned(),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: OperationCancelled",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::OperationCancelled {
                    operation: ClockOperationKind::RetryBackoffWait,
                }),
            }),
            "os_clock error (pre_effect_failure, operation_cancelled): operation=retry_backoff_wait cancelled before completion"
                .to_owned(),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: WallClockBeforeUnixEpoch with confined SystemTimeUnderflow",
            OsClockError::from_system_time_error(build_os_clock_system_time_error_params(
                &sentinel_underflow,
                OsClockSystemTimeErrorParamsOverrides::default(),
            )),
            format!(
                "os_clock error (pre_effect_failure, wall_clock_before_unix_epoch): operation=wall_clock_sample returned wall clock below min_unix_millis={OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS}"
            ),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: ReadingOutOfRange",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::ReadingOutOfRange {
                    domain: OsClockDomain::Monotonic,
                    operation: ClockOperationKind::MonotonicSample,
                }),
            }),
            format!(
                "os_clock error (pre_effect_failure, reading_out_of_range): domain=monotonic operation=monotonic_sample exceeded max_representable_millis={OS_CLOCK_MAX_REPRESENTABLE_MILLIS}"
            ),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: TimerUnavailable",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::TimerUnavailable {
                    domain: OsClockDomain::RetryTimer,
                    operation: ClockOperationKind::RetryBackoffWait,
                }),
            }),
            "os_clock error (pre_effect_failure, timer_unavailable): domain=retry_timer operation=retry_backoff_wait timer subsystem unavailable"
                .to_owned(),
        ),
    ];

    for (case_name, error, expected_display) in cases {
        // Act
        let actual_display = error.to_string();

        // Assert
        assert_eq!(actual_display, expected_display, "{case_name}");
        assert!(
            !actual_display.contains("syscall_diagnostic"),
            "{case_name}"
        );
        assert!(!actual_display.contains("888456"), "{case_name}");
    }
} // os_clock_error_display_renders_canonical_names_bounds_and_omits_syscall_diagnostic

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-SOURCE-CLOCK-DECLARATION, BRANCH-OS-CLOCK-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source exposes Some(&source) solely for OsClockErrorDetail::ClockDeclaration and returns None for all seven local operational and confined OS failure variants.
/// Arrange: table covering ClockDeclaration plus all seven local OsClockErrorDetail variants (including a confined SystemTimeUnderflow instance).
/// Act: inspect std::error::Error::source on each OsClockError and downcast any present source to ClockDeclarationError.
/// Assert: ClockDeclaration recovers Some(ClockDeclarationError::ZeroRetryDelay), and all seven local variants return None.
#[test]
fn os_clock_error_source_exposes_only_clock_declaration_and_returns_none_for_local_variants() {
    // Arrange
    let underflow = UNIX_EPOCH
        .duration_since(
            UNIX_EPOCH
                .checked_add(Duration::from_millis(50))
                .expect("representable positive offset above UNIX_EPOCH"),
        )
        .expect_err("UNIX_EPOCH precedes later SystemTime");
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-SOURCE-CLOCK-DECLARATION: ClockDeclaration exposes upstream source",
            OsClockError::from(ClockDeclarationError::ZeroRetryDelay),
            Some(ClockDeclarationError::ZeroRetryDelay),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-SOURCE-NONE: AuthorityScopeExceeded returns None",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::AuthorityScopeExceeded {
                    granted_scope: ClockAuthorityScope::WallClockReadOnly,
                    requested_operation: ClockOperationKind::MonotonicSample,
                }),
            }),
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-SOURCE-NONE: UnacceptedRequestForm returns None",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::UnacceptedRequestForm {
                    rejected_form: ClockRequestForm::WallClockSample,
                }),
            }),
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-SOURCE-NONE: CallDeadlineExceeded returns None",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::CallDeadlineExceeded {
                    operation: ClockOperationKind::RetryBackoffWait,
                    deadline_millis: 1_000_u64,
                }),
            }),
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-SOURCE-NONE: OperationCancelled returns None",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::OperationCancelled {
                    operation: ClockOperationKind::RetryBackoffWait,
                }),
            }),
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-SOURCE-NONE: WallClockBeforeUnixEpoch returns None even with SystemTimeError",
            OsClockError::from_system_time_error(build_os_clock_system_time_error_params(
                &underflow,
                OsClockSystemTimeErrorParamsOverrides::default(),
            )),
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-SOURCE-NONE: ReadingOutOfRange returns None",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::ReadingOutOfRange {
                    domain: OsClockDomain::Wall,
                    operation: ClockOperationKind::WallClockSample,
                }),
            }),
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-SOURCE-NONE: TimerUnavailable returns None",
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::TimerUnavailable {
                    domain: OsClockDomain::RetryTimer,
                    operation: ClockOperationKind::RetryBackoffWait,
                }),
            }),
            None,
        ),
    ];

    for (case_name, error, expected_source) in cases {
        // Act
        let raw_source = error.source();
        let recovered = raw_source
            .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
            .copied();

        // Assert
        assert_eq!(
            raw_source.is_some(),
            expected_source.is_some(),
            "{case_name}"
        );
        assert_eq!(recovered, expected_source, "{case_name}");
    }
} // os_clock_error_source_exposes_only_clock_declaration_and_returns_none_for_local_variants
