//! Unit tests proving `OsClockError` construction, read-only accessors, operation extraction, `From<ClockDeclarationError>`, and lossless `ClockError` conversion for [`super`].

use std::error::Error;

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    build_clock_error,
};

use crate::declaration::OS_CLOCK_IDENTIFIER;

use super::interface::{
    OsClockDomain, OsClockError, OsClockErrorConstructorParams, OsClockErrorDetail,
    OsClockFailureKind, OsClockSyscallDiagnostic,
};
use super::mock::{
    OsClockErrorConstructorParamsOverrides, build_os_clock_error,
    build_os_clock_error_constructor_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
const fn assert_copy<T: Copy>() {}

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-NEW, BRANCH-OS-CLOCK-ERROR-MEMBER-IDENTIFIER, BRANCH-OS-CLOCK-ERROR-INSPECT-DETAIL, BRANCH-OS-CLOCK-ERROR-INSPECT-KIND, BRANCH-OS-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-OS-CLOCK-ERROR-SYSCALL-DIAGNOSTIC-NONE
/// Contract: OsClockError::new constructs a uniquely owned Copy Send+Sync+'static member error storing detail with syscall_diagnostic == None and exposing member_identifier, detail, kind, and disposition accessors.
/// Arrange: default builder params plus table of OsClockErrorDetail variants covering ValueRefusal and PreEffectFailure classes.
/// Act: verify Send+Sync+'static and Copy bounds, construct OsClockError via OsClockError::new and build_os_clock_error, and inspect every read-only accessor.
/// Assert: default builder params carry WallClockBeforeUnixEpoch for WallClockSample, default_error matches OsClockError::new(default_params), every built error matches OsClockError::new(params), member_identifier is OS_CLOCK_IDENTIFIER (ClockIdentifier::OsClock), detail/kind/disposition match expected values, and syscall_diagnostic is None.
#[test]
fn os_clock_error_new_and_accessors_report_identifier_detail_kind_disposition_and_none_diagnostic()
{
    // Arrange
    assert_send_sync_static::<OsClockError>();
    assert_copy::<OsClockError>();
    assert_send_sync_static::<OsClockSyscallDiagnostic>();
    assert_copy::<OsClockSyscallDiagnostic>();
    let default_params =
        build_os_clock_error_constructor_params(OsClockErrorConstructorParamsOverrides::default());
    let default_error = build_os_clock_error(OsClockErrorConstructorParamsOverrides::default());
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-NEW: AuthorityScopeExceeded",
            OsClockErrorDetail::AuthorityScopeExceeded {
                granted_scope: ClockAuthorityScope::MonotonicReadOnly,
                requested_operation: ClockOperationKind::FreshnessWindowCheck,
            },
            OsClockFailureKind::AuthorityScopeExceeded,
            ClockDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-NEW: UnacceptedRequestForm",
            OsClockErrorDetail::UnacceptedRequestForm {
                rejected_form: ClockRequestForm::WallClockSample,
            },
            OsClockFailureKind::UnacceptedRequestForm,
            ClockDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-NEW: ClockDeclaration",
            OsClockErrorDetail::ClockDeclaration(ClockDeclarationError::ZeroRetryDelay),
            OsClockFailureKind::ClockDeclaration,
            ClockDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-NEW: CallDeadlineExceeded",
            OsClockErrorDetail::CallDeadlineExceeded {
                operation: ClockOperationKind::FreshnessWindowCheck,
                deadline_millis: 750_u64,
            },
            OsClockFailureKind::CallDeadlineExceeded,
            ClockDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-NEW: OperationCancelled",
            OsClockErrorDetail::OperationCancelled {
                operation: ClockOperationKind::RetryBackoffWait,
            },
            OsClockFailureKind::OperationCancelled,
            ClockDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-NEW: WallClockBeforeUnixEpoch",
            OsClockErrorDetail::WallClockBeforeUnixEpoch {
                operation: ClockOperationKind::WallClockSample,
            },
            OsClockFailureKind::WallClockBeforeUnixEpoch,
            ClockDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-NEW: ReadingOutOfRange",
            OsClockErrorDetail::ReadingOutOfRange {
                domain: OsClockDomain::Wall,
                operation: ClockOperationKind::WallClockSample,
            },
            OsClockFailureKind::ReadingOutOfRange,
            ClockDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-NEW: TimerUnavailable",
            OsClockErrorDetail::TimerUnavailable {
                domain: OsClockDomain::RetryTimer,
                operation: ClockOperationKind::RetryBackoffWait,
            },
            OsClockFailureKind::TimerUnavailable,
            ClockDisposition::PreEffectFailure,
        ),
    ];

    // Act
    let default_from_new = OsClockError::new(default_params);

    // Assert
    assert_eq!(
        default_params,
        OsClockErrorConstructorParams {
            detail: OsClockErrorDetail::WallClockBeforeUnixEpoch {
                operation: ClockOperationKind::WallClockSample,
            },
        }
    );
    assert_eq!(default_error, default_from_new);
    for (case_name, detail, expected_kind, expected_disposition) in cases {
        let params =
            build_os_clock_error_constructor_params(OsClockErrorConstructorParamsOverrides {
                detail: Some(detail),
            });

        // Act
        let error = OsClockError::new(params);
        let built = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
            detail: Some(detail),
        });

        // Assert
        assert_eq!(error, built, "{case_name}");
        assert_eq!(
            error.member_identifier(),
            OS_CLOCK_IDENTIFIER,
            "{case_name}"
        );
        assert_eq!(
            error.member_identifier(),
            ClockIdentifier::OsClock,
            "{case_name}"
        );
        assert_eq!(error.detail(), detail, "{case_name}");
        assert_eq!(error.kind(), expected_kind, "{case_name}");
        assert_eq!(error.disposition(), expected_disposition, "{case_name}");
        assert_eq!(error.syscall_diagnostic(), None, "{case_name}");
    }
} // os_clock_error_new_and_accessors_report_identifier_detail_kind_disposition_and_none_diagnostic

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-OPERATION-SOME, BRANCH-OS-CLOCK-ERROR-OPERATION-NONE
/// Contract: OsClockError::operation extracts Some(ClockOperationKind) for all local operational/OS variants and UnacceptedRequestForm (via rejected_form.operation_kind()) and returns None for ClockDeclaration.
/// Arrange: table covering all eight OsClockErrorDetail variants including all four ClockRequestForm variants under UnacceptedRequestForm.
/// Act: invoke OsClockError::operation on each built error.
/// Assert: every row matches its expected Option<ClockOperationKind>.
#[test]
fn os_clock_error_operation_returns_some_for_local_and_form_variants_and_none_for_clock_declaration()
 {
    // Arrange
    let freshness_form = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: AuthorityScopeExceeded",
            OsClockErrorDetail::AuthorityScopeExceeded {
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_operation: ClockOperationKind::RetryBackoffWait,
            },
            Some(ClockOperationKind::RetryBackoffWait),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: UnacceptedRequestForm WallClockSample",
            OsClockErrorDetail::UnacceptedRequestForm {
                rejected_form: ClockRequestForm::WallClockSample,
            },
            Some(ClockOperationKind::WallClockSample),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: UnacceptedRequestForm MonotonicSample",
            OsClockErrorDetail::UnacceptedRequestForm {
                rejected_form: ClockRequestForm::MonotonicSample,
            },
            Some(ClockOperationKind::MonotonicSample),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: UnacceptedRequestForm FreshnessWindowCheck",
            OsClockErrorDetail::UnacceptedRequestForm {
                rejected_form: freshness_form,
            },
            Some(ClockOperationKind::FreshnessWindowCheck),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: UnacceptedRequestForm RetryBackoffWait",
            OsClockErrorDetail::UnacceptedRequestForm {
                rejected_form: retry_form,
            },
            Some(ClockOperationKind::RetryBackoffWait),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-NONE: ClockDeclaration",
            OsClockErrorDetail::ClockDeclaration(
                ClockDeclarationError::TimestampArithmeticOverflow,
            ),
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: CallDeadlineExceeded",
            OsClockErrorDetail::CallDeadlineExceeded {
                operation: ClockOperationKind::FreshnessWindowCheck,
                deadline_millis: 1_200_u64,
            },
            Some(ClockOperationKind::FreshnessWindowCheck),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: OperationCancelled",
            OsClockErrorDetail::OperationCancelled {
                operation: ClockOperationKind::RetryBackoffWait,
            },
            Some(ClockOperationKind::RetryBackoffWait),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: WallClockBeforeUnixEpoch",
            OsClockErrorDetail::WallClockBeforeUnixEpoch {
                operation: ClockOperationKind::WallClockSample,
            },
            Some(ClockOperationKind::WallClockSample),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: ReadingOutOfRange",
            OsClockErrorDetail::ReadingOutOfRange {
                domain: OsClockDomain::Monotonic,
                operation: ClockOperationKind::MonotonicSample,
            },
            Some(ClockOperationKind::MonotonicSample),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-OPERATION-SOME: TimerUnavailable",
            OsClockErrorDetail::TimerUnavailable {
                domain: OsClockDomain::Wall,
                operation: ClockOperationKind::FreshnessWindowCheck,
            },
            Some(ClockOperationKind::FreshnessWindowCheck),
        ),
    ];

    for (case_name, detail, expected_operation) in cases {
        let error = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
            detail: Some(detail),
        });

        // Act
        let actual_operation = error.operation();

        // Assert
        assert_eq!(actual_operation, expected_operation, "{case_name}");
    }
} // os_clock_error_operation_returns_some_for_local_and_form_variants_and_none_for_clock_declaration

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-FROM-CLOCK-DECLARATION, BRANCH-OS-CLOCK-ERROR-SYSCALL-DIAGNOSTIC-NONE
/// Contract: From<ClockDeclarationError> wraps upstream declaration errors unchanged inside OsClockErrorDetail::ClockDeclaration with ValueRefusal disposition, None operation, None syscall_diagnostic, and Error::source returning Some(&source).
/// Arrange: table of distinct ClockDeclarationError values.
/// Act: convert each error via OsClockError::from and inspect detail, disposition, operation, syscall_diagnostic, and Error::source.
/// Assert: each converted error equals build_os_clock_error with ClockDeclaration(source), has ValueRefusal disposition, None operation, and None syscall_diagnostic, and exposes Some(&source) via Error::source.
#[test]
fn os_clock_error_from_clock_declaration_wraps_upstream_refusal_unchanged() {
    // Arrange
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-CLOCK-DECLARATION: ZeroWallClockTimestamp",
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-CLOCK-DECLARATION: ZeroRetryDelay",
            ClockDeclarationError::ZeroRetryDelay,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-FROM-CLOCK-DECLARATION: TimestampArithmeticOverflow",
            ClockDeclarationError::TimestampArithmeticOverflow,
        ),
    ];

    for (case_name, upstream) in cases {
        let expected = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
            detail: Some(OsClockErrorDetail::ClockDeclaration(upstream)),
        });

        // Act
        let actual = OsClockError::from(upstream);
        let recovered_source = actual
            .source()
            .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
            .copied();

        // Assert
        assert_eq!(actual, expected, "{case_name}");
        assert_eq!(
            actual.disposition(),
            ClockDisposition::ValueRefusal,
            "{case_name}"
        );
        assert_eq!(actual.operation(), None, "{case_name}");
        assert_eq!(actual.syscall_diagnostic(), None, "{case_name}");
        assert_eq!(recovered_source, Some(upstream), "{case_name}");
    }
} // os_clock_error_from_clock_declaration_wraps_upstream_refusal_unchanged

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR, BRANCH-CLOCK-ERROR-FROM-OS-CLOCK-ERROR
/// Contract: OsClockError::into_clock_error and From<OsClockError> for ClockError box self unchanged behind ClockErrorCause::from_member_error with matching disposition, None refusal_detail, and intact downcast_member_source::<OsClockError> recovery.
/// Arrange: table of ValueRefusal and PreEffectFailure OsClockError values paired with expected outer ClockError fixtures.
/// Act: convert each OsClockError via into_clock_error() and ClockError::from(), then downcast member source and traverse Error::source.
/// Assert: both conversions equal expected outer ClockError, refusal_detail is None, downcast_member_source::<OsClockError> recovers &error unchanged, mismatched downcast returns None, and Error::source downcasts to &error (plus inner ClockDeclarationError where present).
#[test]
fn os_clock_error_into_clock_error_and_from_preserve_disposition_and_opaque_member_source() {
    // Arrange
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR, BRANCH-CLOCK-ERROR-FROM-OS-CLOCK-ERROR: ValueRefusal AuthorityScopeExceeded",
            OsClockErrorDetail::AuthorityScopeExceeded {
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_operation: ClockOperationKind::RetryBackoffWait,
            },
            ClockDisposition::ValueRefusal,
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR, BRANCH-CLOCK-ERROR-FROM-OS-CLOCK-ERROR: ValueRefusal ClockDeclaration",
            OsClockErrorDetail::ClockDeclaration(ClockDeclarationError::ZeroWallClockTimestamp),
            ClockDisposition::ValueRefusal,
            Some(ClockDeclarationError::ZeroWallClockTimestamp),
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR, BRANCH-CLOCK-ERROR-FROM-OS-CLOCK-ERROR: PreEffectFailure CallDeadlineExceeded",
            OsClockErrorDetail::CallDeadlineExceeded {
                operation: ClockOperationKind::RetryBackoffWait,
                deadline_millis: 5_000_u64,
            },
            ClockDisposition::PreEffectFailure,
            None,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR, BRANCH-CLOCK-ERROR-FROM-OS-CLOCK-ERROR: PreEffectFailure TimerUnavailable",
            OsClockErrorDetail::TimerUnavailable {
                domain: OsClockDomain::RetryTimer,
                operation: ClockOperationKind::RetryBackoffWait,
            },
            ClockDisposition::PreEffectFailure,
            None,
        ),
    ];

    for (case_name, detail, expected_disposition, expected_nested_declaration) in cases {
        let member = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
            detail: Some(detail),
        });
        let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(expected_disposition),
            cause: Some(ClockErrorCause::from_member_error(member)),
        });

        // Act
        let via_method = member.into_clock_error();
        let via_from = ClockError::from(member);
        let recovered_method = via_method.downcast_member_source::<OsClockError>();
        let recovered_from = via_from.downcast_member_source::<OsClockError>();
        let mismatched_downcast = via_method.downcast_member_source::<std::io::Error>();
        let std_source_member = via_method
            .source()
            .and_then(|source| source.downcast_ref::<OsClockError>());
        let nested_declaration = std_source_member
            .and_then(Error::source)
            .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
            .copied();

        // Assert
        assert_eq!(via_method, expected_outer, "{case_name}");
        assert_eq!(via_from, expected_outer, "{case_name}");
        assert_eq!(
            via_method.disposition(),
            expected_disposition,
            "{case_name}"
        );
        assert_eq!(via_from.disposition(), expected_disposition, "{case_name}");
        assert_eq!(via_method.refusal_detail(), None, "{case_name}");
        assert_eq!(via_from.refusal_detail(), None, "{case_name}");
        assert_eq!(recovered_method, Some(&member), "{case_name}");
        assert_eq!(recovered_from, Some(&member), "{case_name}");
        assert!(mismatched_downcast.is_none(), "{case_name}");
        assert_eq!(std_source_member, Some(&member), "{case_name}");
        assert_eq!(
            nested_declaration, expected_nested_declaration,
            "{case_name}"
        );
    }
} // os_clock_error_into_clock_error_and_from_preserve_disposition_and_opaque_member_source
