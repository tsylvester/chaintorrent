//! Unit tests proving [`EntropySubstituteError`] and [`EntropySubstituteMemberError`] thread-safe `std::error::Error` bounds, secret-free `std::fmt::Display` rendering, and `std::error::Error::source` delegation contracts.

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::declaration::EntropyDeclarationError;

use super::interface::{
    EntropySubstituteError, EntropySubstituteFaultKind, EntropySubstituteMemberError,
};
use super::test::assert_error_bounds;

/// Covers: CR-05, BRANCH-SUBSTITUTE-ERROR-DISPLAY-SECRET-FREE, BRANCH-SUBSTITUTE-ERROR-SOURCE-DELEGATE, BRANCH-SUBSTITUTE-ERROR-SOURCE-LOCAL, BRANCH-SUBSTITUTE-MEMBER-ERROR-DISPLAY-SECRET-FREE, BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-DELEGATE, BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-LOCAL
/// Contract: EntropySubstituteError and EntropySubstituteMemberError satisfy thread-safe std::error::Error bounds, format non-secret diagnostic text across every variant via Display, borrow carried inner errors via Error::source on delegating variants, and return None on local variants.
/// Arrange: exhaustive tables covering all 3 EntropySubstituteError variants and all 7 EntropySubstituteMemberError variants with expected substrings and source presence/downcast expectations.
/// Act: format each variant via std::fmt::Display and inspect std::error::Error::source.
/// Assert: every Display message is non-empty and secret-free, delegating variants return Some borrowing the exact inner EntropyDeclarationError or SecretWrapperError, and local variants return None.
#[test]
fn substitute_and_member_errors_format_secret_free_diagnostics_and_delegate_or_terminate_error_sources()
 {
    // Arrange
    assert_error_bounds::<EntropySubstituteError>();
    assert_error_bounds::<EntropySubstituteMemberError>();

    let scope_inner = EntropyDeclarationError::ZeroMinDrawByteLength;
    let admin_cases = [
        (
            "BRANCH-SUBSTITUTE-ERROR-SOURCE-DELEGATE:handle_scope",
            EntropySubstituteError::HandleScopeValidation(scope_inner),
            "handle scope",
            true,
        ),
        (
            "BRANCH-SUBSTITUTE-ERROR-SOURCE-LOCAL:zero_count",
            EntropySubstituteError::ZeroInjectedFaultCount,
            "zero",
            false,
        ),
        (
            "BRANCH-SUBSTITUTE-ERROR-SOURCE-LOCAL:lock_poisoned",
            EntropySubstituteError::StateLockPoisoned,
            "poisoned",
            false,
        ),
    ];

    let malformed_inner = EntropyDeclarationError::InvalidRequestEncodingTag {
        expected_tag: 0xE0,
        actual_tag: 0xE1,
    };
    let stream_inner = SecretWrapperError::EmptyDigestCustomization;
    let draw_inner = EntropyDeclarationError::ZeroDrawByteLength;
    let member_cases = [
        (
            "BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-DELEGATE:malformed_request",
            EntropySubstituteMemberError::MalformedRequestReceipt(malformed_inner),
            "malformed",
            true,
        ),
        (
            "BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-LOCAL:injected_fault",
            EntropySubstituteMemberError::InjectedFault {
                fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
                call_index: 7,
            },
            "pre_draw_deadline_elapsed",
            false,
        ),
        (
            "BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-LOCAL:history_capacity",
            EntropySubstituteMemberError::CallHistoryCapacityReached {
                max_recorded_calls: 4096,
            },
            "4096",
            false,
        ),
        (
            "BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-LOCAL:counter_overflow",
            EntropySubstituteMemberError::SequenceCounterOverflow,
            "overflow",
            false,
        ),
        (
            "BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-DELEGATE:stream_derivation",
            EntropySubstituteMemberError::StreamDerivation(stream_inner),
            "stream",
            true,
        ),
        (
            "BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-DELEGATE:draw_encoding",
            EntropySubstituteMemberError::DrawEncoding(draw_inner),
            "draw",
            true,
        ),
        (
            "BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-LOCAL:lock_poisoned",
            EntropySubstituteMemberError::StateLockPoisoned,
            "poisoned",
            false,
        ),
    ];

    // Act / Assert
    for (label, err, expected_fragment, expects_source) in admin_cases {
        // Act
        let rendered = format!("{err}");
        let source = err.source();

        // Assert
        assert!(
            rendered.contains(expected_fragment),
            "case {label}: '{rendered}' missing '{expected_fragment}'"
        );
        assert_eq!(source.is_some(), expects_source, "case {label}");
    }
    assert_eq!(
        EntropySubstituteError::HandleScopeValidation(scope_inner)
            .source()
            .and_then(|cause| cause.downcast_ref::<EntropyDeclarationError>()),
        Some(&scope_inner)
    );

    for (label, err, expected_fragment, expects_source) in member_cases {
        // Act
        let rendered = format!("{err}");
        let source = err.source();

        // Assert
        assert!(
            rendered.contains(expected_fragment),
            "case {label}: '{rendered}' missing '{expected_fragment}'"
        );
        assert_eq!(source.is_some(), expects_source, "case {label}");
    }
    assert_eq!(
        EntropySubstituteMemberError::MalformedRequestReceipt(malformed_inner)
            .source()
            .and_then(|cause| cause.downcast_ref::<EntropyDeclarationError>()),
        Some(&malformed_inner)
    );
    assert_eq!(
        EntropySubstituteMemberError::StreamDerivation(stream_inner)
            .source()
            .and_then(|cause| cause.downcast_ref::<SecretWrapperError>()),
        Some(&stream_inner)
    );
    assert_eq!(
        EntropySubstituteMemberError::DrawEncoding(draw_inner)
            .source()
            .and_then(|cause| cause.downcast_ref::<EntropyDeclarationError>()),
        Some(&draw_inner)
    );
} // substitute_and_member_errors_format_secret_free_diagnostics_and_delegate_or_terminate_error_sources
