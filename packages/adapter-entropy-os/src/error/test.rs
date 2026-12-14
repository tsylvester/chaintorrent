//! Unit tests proving [`OsCsprngFailure`] capture, requested-width inspection, secret-free `Debug` and `Display` diagnostics, [`OsEntropyError`] classification, and [`std::error::Error::source`] vendor-error confinement.

use std::collections::BTreeSet;
use std::error::Error;

use entropy_port::declaration::{
    ENTROPY_DRAW_ENCODING_TAG, ENTROPY_REQUEST_ENCODING_TAG, EntropyDeclarationError,
    EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier, build_entropy_draw_bounds,
};
use entropy_port::error::EntropyDisposition;

use crate::declaration::OsEntropyDeclarationError;

use super::interface::{OsCsprngFailure, OsEntropyError};
use super::mock::{
    DEFAULT_CSPRNG_CUSTOM_ERROR_CODE, DEFAULT_ERROR_DRAW_BYTE_LENGTH, OsCsprngFailureOverrides,
    OsCsprngFailureParamsOverrides, build_os_csprng_failure, build_os_csprng_failure_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05, BRANCH-CSPRNG-FAILURE-CAPTURE, BRANCH-CSPRNG-FAILURE-INSPECT-WIDTH
/// Contract: OsCsprngFailure::from_getrandom_error stores requested_byte_length and live getrandom::Error unchanged inside thread-safe private fields and exposes requested_byte_length() by copy.
/// Arrange: crate-internal OsCsprngFailureParams built for 48 bytes and custom error code 7 alongside matching (48, 7), differing-code (48, 9), and default (32, 1) built failures.
/// Act: construct OsCsprngFailure via OsCsprngFailure::from_getrandom_error and inspect requested_byte_length() across captured and counterfactual failures.
/// Assert: OsCsprngFailure is Send + Sync + 'static, builder default constants equal 32 and 1, requested_byte_length() returns 48 vs 32, and PartialEq matches (48, 7) while distinguishing (48, 9) and (32, 1).
#[test]
fn os_csprng_failure_from_getrandom_error_captures_width_and_live_vendor_error() {
    // Arrange
    assert_send_sync_static::<OsCsprngFailure>();
    let params = build_os_csprng_failure_params(OsCsprngFailureParamsOverrides {
        requested_byte_length: Some(48),
        vendor_error: Some(getrandom::Error::new_custom(7)),
    });
    let matching_built = build_os_csprng_failure(OsCsprngFailureOverrides {
        requested_byte_length: Some(48),
        custom_error_code: Some(7),
    });
    let different_vendor_code = build_os_csprng_failure(OsCsprngFailureOverrides {
        requested_byte_length: Some(48),
        custom_error_code: Some(9),
    });
    let default_failure = build_os_csprng_failure(OsCsprngFailureOverrides::default());

    // Act
    let captured = OsCsprngFailure::from_getrandom_error(params);
    let captured_width = captured.requested_byte_length();
    let default_width = default_failure.requested_byte_length();

    // Assert
    assert_eq!(DEFAULT_ERROR_DRAW_BYTE_LENGTH, 32);
    assert_eq!(DEFAULT_CSPRNG_CUSTOM_ERROR_CODE, 1);
    assert_eq!(captured_width, 48);
    assert_eq!(default_width, 32);
    assert_eq!(captured, matching_built);
    assert_ne!(captured, different_vendor_code);
    assert_ne!(captured, default_failure);
} // os_csprng_failure_from_getrandom_error_captures_width_and_live_vendor_error

/// Covers: CR-05, BRANCH-CSPRNG-FAILURE-DEBUG-SECRET-FREE, BRANCH-CSPRNG-FAILURE-DISPLAY-SECRET-FREE
/// Contract: OsCsprngFailure::fmt formats Debug with requested_byte_length and Display-derived diagnostic (omitting private vendor_error layout) and formats Display with requested_byte_length and vendor Display text.
/// Arrange: 64-byte OsCsprngFailure with custom error code 19 alongside expected Display text of getrandom::Error::new_custom(19) and counterfactual default 32-byte failure.
/// Act: format Debug and Display on both the 64-byte failure and the default 32-byte failure.
/// Assert: Debug matches exact structured "OsCsprngFailure" output with requested_byte_length and diagnostic without "vendor_error", Display matches exact secret-free message, and both differ from the default failure outputs.
#[test]
fn os_csprng_failure_debug_and_display_emit_secret_free_diagnostics_without_vendor_field_layout() {
    // Arrange
    let vendor_display = getrandom::Error::new_custom(19).to_string();
    let failure = build_os_csprng_failure(OsCsprngFailureOverrides {
        requested_byte_length: Some(64),
        custom_error_code: Some(19),
    });
    let default_failure = build_os_csprng_failure(OsCsprngFailureOverrides::default());
    let expected_debug =
        format!("OsCsprngFailure {{ requested_byte_length: 64, diagnostic: {vendor_display:?} }}");
    let expected_display = format!("OS CSPRNG draw of 64 bytes failed: {vendor_display}");

    // Act
    let debug_output = format!("{failure:?}");
    let display_output = format!("{failure}");
    let default_debug_output = format!("{default_failure:?}");
    let default_display_output = format!("{default_failure}");

    // Assert
    assert_eq!(debug_output, expected_debug);
    assert!(!debug_output.contains("vendor_error"));
    assert_eq!(display_output, expected_display);
    assert_ne!(debug_output, default_debug_output);
    assert_ne!(display_output, default_display_output);
} // os_csprng_failure_debug_and_display_emit_secret_free_diagnostics_without_vendor_field_layout

/// Covers: CR-05, BRANCH-OS-ERROR-IDENTIFIER, BRANCH-OS-ERROR-KIND-SPELLING, BRANCH-OS-ERROR-DISPOSITION-PRE-EFFECT, BRANCH-OS-ERROR-DISPOSITION-VALUE-REFUSAL
/// Contract: OsEntropyError is Send + Sync + 'static, returns EntropyIdentifier::Os from identifier(), maps all four closed variants to distinct snake-case kind_name() spellings, and classifies KernelCsprng and OutputProduct as PreEffectFailure and RequestReceipt and DeclarationScope as ValueRefusal.
/// Arrange: table of all four closed OsEntropyError variants paired with independent expected kind spellings and EntropyDisposition values.
/// Act: evaluate identifier(), kind_name(), and disposition() across every row.
/// Assert: every row reports EntropyIdentifier::Os, matches its canonical kind spelling and disposition, and all four kind spellings are pairwise distinct.
#[test]
fn os_entropy_error_identifier_kind_name_and_disposition_classify_all_closed_variants() {
    // Arrange
    assert_send_sync_static::<OsEntropyError>();
    let cases = [
        (
            "BRANCH-OS-ERROR-DISPOSITION-PRE-EFFECT:kernel_csprng",
            OsEntropyError::KernelCsprng(build_os_csprng_failure(
                OsCsprngFailureOverrides::default(),
            )),
            "kernel_csprng",
            EntropyDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-ERROR-DISPOSITION-VALUE-REFUSAL:request_receipt",
            OsEntropyError::RequestReceipt(EntropyDeclarationError::ZeroDrawByteLength),
            "request_receipt",
            EntropyDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-ERROR-DISPOSITION-VALUE-REFUSAL:declaration_scope",
            OsEntropyError::DeclarationScope(OsEntropyDeclarationError::ZeroRequestedDrawWidth),
            "declaration_scope",
            EntropyDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-ERROR-DISPOSITION-PRE-EFFECT:output_product",
            OsEntropyError::OutputProduct(EntropyDeclarationError::ZeroDrawByteLength),
            "output_product",
            EntropyDisposition::PreEffectFailure,
        ),
    ];
    let mut distinct_kinds = BTreeSet::new();

    for (case_name, error, expected_kind, expected_disposition) in cases {
        // Act
        let identifier = error.identifier();
        let kind_name = error.kind_name();
        let disposition = error.disposition();

        // Assert
        assert_eq!(identifier, EntropyIdentifier::Os, "{case_name}");
        assert_eq!(kind_name, expected_kind, "{case_name}");
        assert_eq!(disposition, expected_disposition, "{case_name}");
        distinct_kinds.insert(kind_name);
    }
    assert_eq!(distinct_kinds.len(), 4);
} // os_entropy_error_identifier_kind_name_and_disposition_classify_all_closed_variants

/// Covers: CR-05, BRANCH-OS-ERROR-FROM-GETRANDOM
/// Contract: OsEntropyError::kernel_csprng_from_getrandom confines OsCsprngFailureParams inside OsCsprngFailure and wraps it in OsEntropyError::KernelCsprng.
/// Arrange: OsCsprngFailureParams built for 96 bytes and custom error code 13 alongside matching expected KernelCsprng(96, 13) and counterfactual default KernelCsprng(32, 1).
/// Act: invoke OsEntropyError::kernel_csprng_from_getrandom(params).
/// Assert: returned OsEntropyError equals KernelCsprng(expected_failure) and differs from the default KernelCsprng variant.
#[test]
fn os_entropy_error_kernel_csprng_from_getrandom_wraps_confined_failure() {
    // Arrange
    let params = build_os_csprng_failure_params(OsCsprngFailureParamsOverrides {
        requested_byte_length: Some(96),
        vendor_error: Some(getrandom::Error::new_custom(13)),
    });
    let expected_failure = build_os_csprng_failure(OsCsprngFailureOverrides {
        requested_byte_length: Some(96),
        custom_error_code: Some(13),
    });
    let counterfactual_default =
        OsEntropyError::KernelCsprng(build_os_csprng_failure(OsCsprngFailureOverrides::default()));

    // Act
    let actual = OsEntropyError::kernel_csprng_from_getrandom(params);

    // Assert
    assert_eq!(actual, OsEntropyError::KernelCsprng(expected_failure));
    assert_ne!(actual, counterfactual_default);
} // os_entropy_error_kernel_csprng_from_getrandom_wraps_confined_failure

/// Covers: CR-05, BRANCH-OS-ERROR-DISPLAY-SECRET-FREE, BRANCH-OS-ERROR-SOURCE-CONFINED-CSPRNG, BRANCH-OS-ERROR-SOURCE-PORT-DECLARATION, BRANCH-OS-ERROR-SOURCE-ADAPTER-DECLARATION
/// Contract: OsEntropyError::fmt writes distinct secret-free diagnostic prefixes across all four closed variants, Error::source returns None on KernelCsprng to confine getrandom::Error, and Error::source borrows &EntropyDeclarationError on RequestReceipt and OutputProduct and &OsEntropyDeclarationError on DeclarationScope.
/// Arrange: KernelCsprng(40, 5), RequestReceipt(InvalidRequestEncodingTag), DeclarationScope(DrawByteLengthOutsideHandleScope 16 vs 32..=64), and OutputProduct(InvalidDrawEncodingTag).
/// Act: format each variant via Display and evaluate std::error::Error::source and typed reference downcasts across all four variants.
/// Assert: every variant matches its exact secret-free diagnostic message with all four messages distinct, KernelCsprng has source() == None, RequestReceipt and OutputProduct downcast source() to their exact EntropyDeclarationError values, and DeclarationScope downcasts source() to its exact OsEntropyDeclarationError value.
#[test]
fn os_entropy_error_display_and_error_source_format_diagnostics_and_confine_vendor_error() {
    // Arrange
    let kernel_failure = build_os_csprng_failure(OsCsprngFailureOverrides {
        requested_byte_length: Some(40),
        custom_error_code: Some(5),
    });
    let receipt_inner = EntropyDeclarationError::InvalidRequestEncodingTag {
        expected_tag: ENTROPY_REQUEST_ENCODING_TAG,
        actual_tag: 0xFF,
    };
    let allowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(64),
    });
    let scope_inner = OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
        draw_byte_length: 16,
        allowed_bounds,
    };
    let output_inner = EntropyDeclarationError::InvalidDrawEncodingTag {
        expected_tag: ENTROPY_DRAW_ENCODING_TAG,
        actual_tag: 0x00,
    };
    let kernel_error = OsEntropyError::KernelCsprng(kernel_failure);
    let receipt_error = OsEntropyError::RequestReceipt(receipt_inner);
    let scope_error = OsEntropyError::DeclarationScope(scope_inner);
    let output_error = OsEntropyError::OutputProduct(output_inner);

    // Act
    let kernel_display = format!("{kernel_error}");
    let receipt_display = format!("{receipt_error}");
    let scope_display = format!("{scope_error}");
    let output_display = format!("{output_error}");
    let kernel_source = kernel_error.source();
    let recovered_receipt = receipt_error
        .source()
        .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
        .copied();
    let recovered_scope = scope_error
        .source()
        .and_then(|source| source.downcast_ref::<OsEntropyDeclarationError>())
        .copied();
    let recovered_output = output_error
        .source()
        .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
        .copied();

    // Assert
    assert_eq!(
        kernel_display,
        format!("OS entropy kernel CSPRNG failure: {kernel_failure}")
    );
    assert_eq!(
        receipt_display,
        format!("OS entropy request receipt decode refused: {receipt_inner}")
    );
    assert_eq!(
        scope_display,
        format!("OS entropy declaration scope refused: {scope_inner}")
    );
    assert_eq!(
        output_display,
        format!("OS entropy output product encoding failed: {output_inner}")
    );
    let distinct_messages = BTreeSet::from([
        kernel_display.as_str(),
        receipt_display.as_str(),
        scope_display.as_str(),
        output_display.as_str(),
    ]);
    assert_eq!(distinct_messages.len(), 4);
    assert!(kernel_source.is_none());
    assert_eq!(recovered_receipt, Some(receipt_inner));
    assert_eq!(recovered_scope, Some(scope_inner));
    assert_eq!(recovered_output, Some(output_inner));
} // os_entropy_error_display_and_error_source_format_diagnostics_and_confine_vendor_error
