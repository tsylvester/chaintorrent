//! Unit tests proving [`EntropyPortContractErrorReturn`] thread-safe `std::error::Error` bounds, secret-free `std::fmt::Display` rendering across all 34 variants, and `std::error::Error::source` delegation across all 17 delegating and 17 local variants.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};

use crate::call::{EntropyConsumerContractErrorReturn, EntropyProducerContractErrorReturn};
use crate::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptorOverrides, EntropyIdentifier, EntropyOutputFormsOverrides,
    EntropyRequestFormDescriptorOverrides, build_entropy_draw_bounds,
    build_entropy_draw_form_descriptor, build_entropy_output_forms,
    build_entropy_request_form_descriptor,
};
use crate::error::{EntropyErrorConstructorParamsOverrides, build_entropy_error};

use super::interface::EntropyPortContractErrorReturn;
use super::test::assert_error_bounds;

/// Covers: CR-05, BRANCH-PORT-CONTRACT-ERROR-DISPLAY-SECRET-FREE, BRANCH-PORT-CONTRACT-ERROR-SOURCE-DELEGATE, BRANCH-PORT-CONTRACT-ERROR-SOURCE-LOCAL
/// Contract: EntropyPortContractErrorReturn satisfies Send + Sync + 'static + std::error::Error without Clone, formats non-secret diagnostic text across every one of its 34 variants via Display, returns Some(&(dyn Error + 'static)) on all 17 delegating variants, and returns None on all 17 local variants.
/// Arrange: exhaustive tables holding all 17 delegating variants and all 17 local variants of EntropyPortContractErrorReturn constructed from secret-free builders and typed errors.
/// Act: format each variant via std::fmt::Display and inspect std::error::Error::source.
/// Assert: every variant produces non-empty secret-free diagnostic text, all 17 delegating variants return Some from Error::source, and all 17 local variants return None from Error::source.
#[test]
fn port_contract_error_return_formats_secret_free_diagnostics_and_delegates_or_terminates_error_sources_exhaustively()
 {
    // Arrange
    assert_error_bounds::<EntropyPortContractErrorReturn>();
    let bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let req_form =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides::default());
    let draw_form =
        build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides::default());
    let out_forms = build_entropy_output_forms(EntropyOutputFormsOverrides::default());
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 32,
    };

    let delegating_cases = [
        (
            "InvalidNarrowedHandleScope",
            EntropyPortContractErrorReturn::InvalidNarrowedHandleScope(
                EntropyDeclarationError::ZeroMinDrawByteLength,
            ),
            "narrowed handle scope",
        ),
        (
            "UnexpectedUnselectedDispatchError",
            EntropyPortContractErrorReturn::UnexpectedUnselectedDispatchError {
                identifier: EntropyIdentifier::Os,
                error: build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            },
            "os",
        ),
        (
            "ReplayPeerCall",
            EntropyPortContractErrorReturn::ReplayPeerCall {
                draw_byte_length: 32,
                error: build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            },
            "32",
        ),
        (
            "ProducerContract",
            EntropyPortContractErrorReturn::ProducerContract(
                EntropyProducerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                    requested_count: 70,
                    max_count: 64,
                },
            ),
            "producer contract",
        ),
        (
            "ConsumerContract",
            EntropyPortContractErrorReturn::ConsumerContract(
                EntropyConsumerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                    requested_count: 70,
                    max_count: 64,
                },
            ),
            "consumer contract",
        ),
        (
            "ProbeFixtureEncoding",
            EntropyPortContractErrorReturn::ProbeFixtureEncoding(
                EntropyDeclarationError::ZeroDrawByteLength,
            ),
            "probe",
        ),
        (
            "ChildKeyDerivation",
            EntropyPortContractErrorReturn::ChildKeyDerivation(
                IdempotencyPrimitiveError::EmptyChildIdentityLabel,
            ),
            "child",
        ),
        (
            "ActiveMemberProbeCall",
            EntropyPortContractErrorReturn::ActiveMemberProbeCall {
                draw_byte_length: 32,
                error: build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            },
            "32",
        ),
        (
            "ActiveMemberReceiptDecode",
            EntropyPortContractErrorReturn::ActiveMemberReceiptDecode {
                expected_form: draw_form,
                error: EntropyDeclarationError::ZeroDrawByteLength,
            },
            "receipt",
        ),
        (
            "UnexpectedMemoryOnlyCustodyError",
            EntropyPortContractErrorReturn::UnexpectedMemoryOnlyCustodyError {
                form_descriptor: secret_form,
                error: SecretWrapperError::EmptyDigestKey,
            },
            "custody",
        ),
        (
            "DrawKeyedDigest",
            EntropyPortContractErrorReturn::DrawKeyedDigest(
                EntropyDeclarationError::ZeroDrawByteLength,
            ),
            "keyed digest",
        ),
        (
            "DrawInputFingerprint",
            EntropyPortContractErrorReturn::DrawInputFingerprint(
                IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
            ),
            "fingerprint",
        ),
        (
            "NarrowedScopeInBoundsCall",
            EntropyPortContractErrorReturn::NarrowedScopeInBoundsCall {
                draw_byte_length: 24,
                error: build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            },
            "24",
        ),
        (
            "NarrowedScopeInBoundsReceiptDecode",
            EntropyPortContractErrorReturn::NarrowedScopeInBoundsReceiptDecode {
                expected_form: draw_form,
                error: EntropyDeclarationError::ZeroDrawByteLength,
            },
            "narrowed",
        ),
        (
            "UnexpectedNarrowedScopeRefusal",
            EntropyPortContractErrorReturn::UnexpectedNarrowedScopeRefusal {
                excluded_draw_byte_length: 16,
                allowed_bounds: bounds,
                error: build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            },
            "16",
        ),
        (
            "UnexpectedFaultMemberBoundaryError",
            EntropyPortContractErrorReturn::UnexpectedFaultMemberBoundaryError {
                request_form: req_form,
                error: build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            },
            "boundary",
        ),
        (
            "UnexpectedPreEffectFaultError",
            EntropyPortContractErrorReturn::UnexpectedPreEffectFaultError {
                request_form: req_form,
                error: build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            },
            "pre-effect",
        ),
    ];

    let local_cases = [
        (
            "InteriorSampleCountExceedsMaximum",
            EntropyPortContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: 65,
                max_count: 64,
            },
            "65",
        ),
        (
            "NarrowedScopeDoesNotRestrictDeclaration",
            EntropyPortContractErrorReturn::NarrowedScopeDoesNotRestrictDeclaration {
                declaration_bounds: bounds,
            },
            "restrict",
        ),
        (
            "MissingNarrowedScopeMember",
            EntropyPortContractErrorReturn::MissingNarrowedScopeMember,
            "narrowed",
        ),
        (
            "UnexpectedNarrowedScopeMember",
            EntropyPortContractErrorReturn::UnexpectedNarrowedScopeMember,
            "narrowed",
        ),
        (
            "MissingReplayPeerMember",
            EntropyPortContractErrorReturn::MissingReplayPeerMember,
            "replay peer",
        ),
        (
            "UnexpectedReplayPeerForLiveMode",
            EntropyPortContractErrorReturn::UnexpectedReplayPeerForLiveMode,
            "live",
        ),
        (
            "AliasedReplayPeerHandle",
            EntropyPortContractErrorReturn::AliasedReplayPeerHandle,
            "alias",
        ),
        (
            "MissingPreEffectFaultMember",
            EntropyPortContractErrorReturn::MissingPreEffectFaultMember,
            "fault",
        ),
        (
            "UnexpectedFaultMemberWhenOmitted",
            EntropyPortContractErrorReturn::UnexpectedFaultMemberWhenOmitted,
            "omitted",
        ),
        (
            "UnselectedDispatchAccepted",
            EntropyPortContractErrorReturn::UnselectedDispatchAccepted {
                identifier: EntropyIdentifier::Os,
                output_forms: out_forms,
            },
            "os",
        ),
        (
            "ReplayPeerOutputMismatch",
            EntropyPortContractErrorReturn::ReplayPeerOutputMismatch {
                draw_index: 1,
                expected_form: draw_form,
                actual_form: draw_form,
            },
            "replay",
        ),
        (
            "MemoryOnlyCustodyUnexpectedlyAdmitted",
            EntropyPortContractErrorReturn::MemoryOnlyCustodyUnexpectedlyAdmitted {
                form_descriptor: secret_form,
            },
            "memory-only",
        ),
        (
            "RepeatedConsecutiveDrawWindow",
            EntropyPortContractErrorReturn::RepeatedConsecutiveDrawWindow {
                window_byte_length: 16,
                draws_per_window: 16,
            },
            "16",
        ),
        (
            "NarrowedScopeOutOfScopeAccepted",
            EntropyPortContractErrorReturn::NarrowedScopeOutOfScopeAccepted {
                excluded_draw_byte_length: 8,
                allowed_bounds: bounds,
                output_forms: out_forms,
            },
            "8",
        ),
        (
            "FaultMemberBoundaryAccepted",
            EntropyPortContractErrorReturn::FaultMemberBoundaryAccepted {
                request_form: req_form,
                output_forms: out_forms,
            },
            "boundary",
        ),
        (
            "PreEffectFaultUnexpectedlySucceeded",
            EntropyPortContractErrorReturn::PreEffectFaultUnexpectedlySucceeded {
                request_form: req_form,
                output_forms: out_forms,
            },
            "pre-effect",
        ),
        (
            "SampleCounterOverflow",
            EntropyPortContractErrorReturn::SampleCounterOverflow,
            "overflow",
        ),
    ];

    // Act / Assert
    assert_eq!(delegating_cases.len(), 17);
    assert_eq!(local_cases.len(), 17);

    for (name, variant, expected_fragment) in delegating_cases {
        // Act
        let message = format!("{variant}");
        let source = variant.source();

        // Assert
        assert!(
            message.contains(expected_fragment),
            "delegating variant {name}: '{message}' missing '{expected_fragment}'"
        );
        assert!(
            source.is_some(),
            "delegating variant {name} must have source"
        );
    }

    for (name, variant, expected_fragment) in local_cases {
        // Act
        let message = format!("{variant}");
        let source = variant.source();

        // Assert
        assert!(
            message.contains(expected_fragment),
            "local variant {name}: '{message}' missing '{expected_fragment}'"
        );
        assert!(source.is_none(), "local variant {name} must return None");
    }
} // port_contract_error_return_formats_secret_free_diagnostics_and_delegates_or_terminates_error_sources_exhaustively
