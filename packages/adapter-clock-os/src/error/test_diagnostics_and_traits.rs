//! Unit tests proving crate-internal OS syscall diagnostic confinement, `PartialEq` diagnostic invariance, confined `Debug`/`Display` formatting, and `std::error::Error::source` chaining for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::io;
use std::time::{Duration, UNIX_EPOCH};

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockOperationKind, ClockRequestForm,
};
use clock_port::error::ClockDisposition;

use crate::declaration::{OS_CLOCK_MAX_REPRESENTABLE_MILLIS, OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS};

use super::interface::{OsClockDomain, OsClockError, OsClockErrorDetail, OsClockSyscallDiagnostic};
use super::mock::{
    OsClockErrorConstructorParamsOverrides, OsClockIoErrorParamsOverrides,
    OsClockSystemTimeErrorParamsOverrides, build_os_clock_error, build_os_clock_io_error_params,
    build_os_clock_system_time_error_params,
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

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-FROM-OS-IO-ERROR, BRANCH-OS-CLOCK-ERROR-SYSCALL-DIAGNOSTIC-SOME
/// Contract: OsClockError::from_os_io_error confines std::io::Error::raw_os_error() inside private OsClockSyscallDiagnostic::OsIo with TimerUnavailable detail and PreEffectFailure disposition.
/// Arrange: default and overridden OsClockIoErrorParams paired with raw-errno io::Error and custom non-errno io::Error values.
/// Act: construct OsClockError via OsClockError::from_os_io_error and inspect detail, disposition, syscall_diagnostic, and Error::source.
/// Assert: every row reports TimerUnavailable, PreEffectFailure, Some(OsIo { raw_os_error }), and None Error::source.
#[test]
fn from_os_io_error_confines_raw_os_error_for_some_and_none_errnos() {
    // Arrange
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-OS-IO-ERROR: default RetryTimer with raw_os_error Some(22)",
            io::Error::from_raw_os_error(22),
            OsClockIoErrorParamsOverrides::default(),
            OsClockDomain::RetryTimer,
            ClockOperationKind::RetryBackoffWait,
            Some(22_i32),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-OS-IO-ERROR: Monotonic domain with raw_os_error None",
            io::Error::other("confined-io-error"),
            OsClockIoErrorParamsOverrides {
                domain: Some(OsClockDomain::Monotonic),
                operation: Some(ClockOperationKind::MonotonicSample),
            },
            OsClockDomain::Monotonic,
            ClockOperationKind::MonotonicSample,
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-OS-IO-ERROR: Wall domain with raw_os_error Some(1)",
            io::Error::from_raw_os_error(1),
            OsClockIoErrorParamsOverrides {
                domain: Some(OsClockDomain::Wall),
                operation: Some(ClockOperationKind::WallClockSample),
            },
            OsClockDomain::Wall,
            ClockOperationKind::WallClockSample,
            Some(1_i32),
        ),
    ];

    for (case_name, io_err, overrides, expected_domain, expected_operation, expected_raw_errno) in
        cases
    {
        let params = build_os_clock_io_error_params(&io_err, overrides);

        // Act
        let error = OsClockError::from_os_io_error(params);

        // Assert
        assert_eq!(
            error.detail(),
            OsClockErrorDetail::TimerUnavailable {
                domain: expected_domain,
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
            Some(OsClockSyscallDiagnostic::OsIo {
                raw_os_error: expected_raw_errno,
            }),
            "{case_name}"
        );
        assert!(error.source().is_none(), "{case_name}");
    }
} // from_os_io_error_confines_raw_os_error_for_some_and_none_errnos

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
    let io_errno_22 = io::Error::from_raw_os_error(22);
    let io_errno_11 = io::Error::from_raw_os_error(11);
    let io_none = io::Error::other("confined-io");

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
    let io_err_22 = OsClockError::from_os_io_error(build_os_clock_io_error_params(
        &io_errno_22,
        OsClockIoErrorParamsOverrides::default(),
    ));
    let io_err_11 = OsClockError::from_os_io_error(build_os_clock_io_error_params(
        &io_errno_11,
        OsClockIoErrorParamsOverrides::default(),
    ));
    let io_err_none = OsClockError::from_os_io_error(build_os_clock_io_error_params(
        &io_none,
        OsClockIoErrorParamsOverrides::default(),
    ));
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
            "BRANCH-OS-CLOCK-ERROR-EQ: OsIo Some(22) matches None diagnostic on same detail",
            io_err_22,
            timer_without_diag,
            true,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-EQ: OsIo Some(22) matches OsIo Some(11) on same detail",
            io_err_22,
            io_err_11,
            true,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-EQ: OsIo Some(22) matches OsIo None on same detail",
            io_err_22,
            io_err_none,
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
            io_err_22,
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

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-DEBUG
/// Contract: OsClockError::fmt (Debug) formats struct OsClockError with disposition, kind, and detail while omitting private syscall_diagnostic.
/// Arrange: pairs of OsClockError values with identical details where one carries sentinel SystemTimeUnderflow (888_456) or OsIo (999_123) diagnostic and the other carries None.
/// Act: format each pair via std::fmt::Debug.
/// Assert: diagnostic-bearing and diagnostic-free Debug strings match identically, name OsClockError/disposition/kind/detail, and omit syscall_diagnostic and sentinel diagnostic numbers.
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
    let sentinel_io = io::Error::from_raw_os_error(999_123);
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-DEBUG: SystemTimeUnderflow omitted from Debug",
            OsClockError::from_system_time_error(build_os_clock_system_time_error_params(
                &sentinel_underflow,
                OsClockSystemTimeErrorParamsOverrides::default(),
            )),
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::WallClockBeforeUnixEpoch {
                    operation: ClockOperationKind::WallClockSample,
                }),
            }),
            "888456",
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DEBUG: OsIo errno omitted from Debug",
            OsClockError::from_os_io_error(build_os_clock_io_error_params(
                &sentinel_io,
                OsClockIoErrorParamsOverrides::default(),
            )),
            build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::TimerUnavailable {
                    domain: OsClockDomain::RetryTimer,
                    operation: ClockOperationKind::RetryBackoffWait,
                }),
            }),
            "999123",
        ),
    ];

    for (case_name, with_diag, without_diag, forbidden_sentinel) in cases {
        // Act
        let with_diag_text = format!("{with_diag:?}");
        let without_diag_text = format!("{without_diag:?}");

        // Assert
        assert_eq!(with_diag_text, without_diag_text, "{case_name}");
        assert!(with_diag_text.contains("OsClockError"), "{case_name}");
        assert!(with_diag_text.contains("disposition"), "{case_name}");
        assert!(with_diag_text.contains("kind"), "{case_name}");
        assert!(with_diag_text.contains("detail"), "{case_name}");
        assert!(
            !with_diag_text.contains("syscall_diagnostic"),
            "{case_name}"
        );
        assert!(!with_diag_text.contains(forbidden_sentinel), "{case_name}");
    }
} // os_clock_error_debug_formats_public_fields_and_omits_private_syscall_diagnostic

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-DISPLAY
/// Contract: OsClockError::fmt (Display) renders secret-free diagnostics with os_clock, disposition.name(), kind.name(), closed identifier spellings, declared timestamp bounds, and ClockDeclarationError::fmt while omitting private syscall_diagnostic.
/// Arrange: table covering all eight OsClockErrorDetail variants including diagnostic-bearing SystemTimeUnderflow (888_456) and OsIo (999_123) instances paired with exact expected Display strings.
/// Act: format each OsClockError via std::fmt::Display (to_string()).
/// Assert: every formatted string equals its exact independent diagnostic string and omits private syscall_diagnostic and sentinel errno/underflow numbers.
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
    let sentinel_io = io::Error::from_raw_os_error(999_123);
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
            "BRANCH-OS-CLOCK-ERROR-DISPLAY: TimerUnavailable with confined OsIo errno",
            OsClockError::from_os_io_error(build_os_clock_io_error_params(
                &sentinel_io,
                OsClockIoErrorParamsOverrides::default(),
            )),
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
        assert!(!actual_display.contains("999123"), "{case_name}");
    }
} // os_clock_error_display_renders_canonical_names_bounds_and_omits_syscall_diagnostic

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-SOURCE-CLOCK-DECLARATION, BRANCH-OS-CLOCK-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source exposes Some(&source) solely for OsClockErrorDetail::ClockDeclaration and returns None for all seven local operational and confined OS failure variants.
/// Arrange: table covering ClockDeclaration plus all seven local OsClockErrorDetail variants (including confined SystemTimeUnderflow and OsIo instances).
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
    let io_err = io::Error::from_raw_os_error(22);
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
            "BRANCH-OS-CLOCK-ERROR-SOURCE-NONE: TimerUnavailable returns None even with io::Error",
            OsClockError::from_os_io_error(build_os_clock_io_error_params(
                &io_err,
                OsClockIoErrorParamsOverrides::default(),
            )),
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
