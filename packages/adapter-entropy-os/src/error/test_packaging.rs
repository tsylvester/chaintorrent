//! Unit tests proving [`OsEntropyError`] conversions, packaging constructors into [`EntropyError`], and typed opaque-source reference recovery via [`OsEntropyError::recover_from_entropy_error`].

use entropy_port::declaration::{EntropyDeclarationError, MAX_ENTROPY_DRAW_BYTE_LENGTH};
use entropy_port::error::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyErrorCause,
    EntropyErrorConstructorParamsOverrides, EntropyMemberSourceParamsOverrides,
    EntropyRefusalDetail, EntropyRefusalParamsOverrides, EntropySlot, build_entropy_error,
    build_entropy_member_source_params, build_entropy_refusal_params,
};

use crate::declaration::OsEntropyDeclarationError;

use super::interface::{OsEntropyError, RecoveredOsEntropyError};
use super::mock::{
    OsCsprngFailureOverrides, OsCsprngFailureParamsOverrides, build_os_csprng_failure,
    build_os_csprng_failure_params,
};

/// Covers: CR-05, BRANCH-OS-ERROR-INTO-ENTROPY-ERROR, BRANCH-RECOVER-OS-ERROR-MATCH
/// Contract: OsEntropyError::into_entropy_error and From<OsEntropyError> for EntropyError package every variant as a uniquely owned EntropyCauseKind::MemberSource paired with self.disposition() and recoverable via recover_from_entropy_error.
/// Arrange: table of all four closed OsEntropyError variants paired with independent expected PreEffectFailure or ValueRefusal dispositions.
/// Act: convert each variant via into_entropy_error() and EntropyError::from() and recover the typed member error reference from both outer errors.
/// Assert: both conversions equal the whole expected outer EntropyError, carry EntropyCauseKind::MemberSource and expected disposition, and recover Some(&variant).
#[test]
fn os_entropy_error_into_entropy_error_and_from_package_all_variants_with_matching_dispositions() {
    // Arrange
    let cases = [
        (
            "BRANCH-OS-ERROR-INTO-ENTROPY-ERROR:kernel_csprng",
            OsEntropyError::KernelCsprng(build_os_csprng_failure(OsCsprngFailureOverrides {
                requested_byte_length: Some(44),
                custom_error_code: Some(3),
            })),
            EntropyDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-ERROR-INTO-ENTROPY-ERROR:request_receipt",
            OsEntropyError::RequestReceipt(EntropyDeclarationError::ZeroDrawByteLength),
            EntropyDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-ERROR-INTO-ENTROPY-ERROR:declaration_scope",
            OsEntropyError::DeclarationScope(OsEntropyDeclarationError::ZeroRequestedDrawWidth),
            EntropyDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-ERROR-INTO-ENTROPY-ERROR:output_product",
            OsEntropyError::OutputProduct(EntropyDeclarationError::UnknownIdentifierSpelling),
            EntropyDisposition::PreEffectFailure,
        ),
    ];

    for (case_name, member_error, expected_disposition) in cases {
        let expected_outer = build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(expected_disposition),
            cause: Some(EntropyErrorCause::member_source(member_error)),
        });

        // Act
        let via_into_method = member_error.into_entropy_error();
        let via_from_trait = EntropyError::from(member_error);
        let recovered_method: RecoveredOsEntropyError<'_> =
            OsEntropyError::recover_from_entropy_error(&via_into_method);
        let recovered_from = OsEntropyError::recover_from_entropy_error(&via_from_trait);

        // Assert
        assert_eq!(via_into_method, expected_outer, "{case_name}");
        assert_eq!(via_from_trait, expected_outer, "{case_name}");
        assert_eq!(
            via_into_method.disposition(),
            expected_disposition,
            "{case_name}"
        );
        assert_eq!(
            via_into_method.cause_kind(),
            EntropyCauseKind::MemberSource,
            "{case_name}"
        );
        assert_eq!(recovered_method, Some(&member_error), "{case_name}");
        assert_eq!(recovered_from, Some(&member_error), "{case_name}");
    }
} // os_entropy_error_into_entropy_error_and_from_package_all_variants_with_matching_dispositions

/// Covers: CR-05, BRANCH-PACKAGE-GETRANDOM-FAILURE, BRANCH-PACKAGE-KERNEL-CSPRNG-FAILURE, BRANCH-RECOVER-OS-ERROR-MATCH
/// Contract: OsEntropyError::package_getrandom_failure and OsEntropyError::package_kernel_csprng_failure emit PreEffectFailure EntropyError opaque member sources carrying distinct KernelCsprng failures recoverable via recover_from_entropy_error.
/// Arrange: crate-internal OsCsprngFailureParams (52 bytes, custom code 11), built OsCsprngFailure (72 bytes, custom code 23), expected PreEffectFailure MemberSource outer error, and counterfactual ValueRefusal outer error.
/// Act: package both failures into EntropyError and recover their typed OsEntropyError references.
/// Assert: both outer errors equal expected PreEffectFailure MemberSource error and differ from ValueRefusal, and recovered references equal Some(&KernelCsprng(52, 11)) and Some(&KernelCsprng(72, 23)).
#[test]
fn os_entropy_error_package_getrandom_and_kernel_csprng_failures_preserve_pre_effect_member_sources()
 {
    // Arrange
    let getrandom_params = build_os_csprng_failure_params(OsCsprngFailureParamsOverrides {
        requested_byte_length: Some(52),
        vendor_error: Some(getrandom::Error::new_custom(11)),
    });
    let expected_getrandom_member =
        OsEntropyError::KernelCsprng(build_os_csprng_failure(OsCsprngFailureOverrides {
            requested_byte_length: Some(52),
            custom_error_code: Some(11),
        }));
    let explicit_failure = build_os_csprng_failure(OsCsprngFailureOverrides {
        requested_byte_length: Some(72),
        custom_error_code: Some(23),
    });
    let expected_explicit_member = OsEntropyError::KernelCsprng(explicit_failure);
    let expected_pre_effect_outer = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: Some(EntropyErrorCause::member_source(expected_getrandom_member)),
    });
    let counterfactual_refusal_outer =
        build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            cause: Some(EntropyErrorCause::member_source(expected_getrandom_member)),
        });

    // Act
    let packaged_getrandom = OsEntropyError::package_getrandom_failure(getrandom_params);
    let packaged_kernel = OsEntropyError::package_kernel_csprng_failure(explicit_failure);
    let recovered_getrandom = OsEntropyError::recover_from_entropy_error(&packaged_getrandom);
    let recovered_kernel = OsEntropyError::recover_from_entropy_error(&packaged_kernel);

    // Assert
    assert_eq!(packaged_getrandom, expected_pre_effect_outer);
    assert_eq!(packaged_kernel, expected_pre_effect_outer);
    assert_ne!(packaged_getrandom, counterfactual_refusal_outer);
    assert_eq!(
        packaged_getrandom.disposition(),
        EntropyDisposition::PreEffectFailure
    );
    assert_eq!(
        packaged_kernel.disposition(),
        EntropyDisposition::PreEffectFailure
    );
    assert_eq!(recovered_getrandom, Some(&expected_getrandom_member));
    assert_eq!(recovered_kernel, Some(&expected_explicit_member));
    assert_ne!(recovered_getrandom, recovered_kernel);
} // os_entropy_error_package_getrandom_and_kernel_csprng_failures_preserve_pre_effect_member_sources

/// Covers: CR-05, BRANCH-PACKAGE-REQUEST-RECEIPT-ERROR, BRANCH-PACKAGE-DECLARATION-SCOPE-ERROR, BRANCH-PACKAGE-OUTPUT-PRODUCT-ERROR, BRANCH-RECOVER-OS-ERROR-MATCH
/// Contract: package_request_receipt_error and package_declaration_scope_error emit ValueRefusal member-source EntropyError values while package_output_product_error emits a PreEffectFailure member-source EntropyError preserving identical EntropyDeclarationError inputs in distinct boundary-role arms.
/// Arrange: UnsupportedRequestEncodingVersion(9), DrawByteLengthExceedsCeiling(5000, 4096), UnsupportedDrawEncodingVersion(9), and shared ZeroDrawByteLength passed to both request-receipt and output-product packagers.
/// Act: package all four errors into EntropyError and recover each typed OsEntropyError reference.
/// Assert: request-receipt and declaration-scope outer errors match expected ValueRefusal outer error, output-product outer errors match expected PreEffectFailure outer error, recovered references match exact RequestReceipt, DeclarationScope, and OutputProduct variants, and identical ZeroDrawByteLength inputs produce unequal outer and inner errors across request-receipt vs output-product roles.
#[test]
fn os_entropy_error_package_request_receipt_declaration_scope_and_output_product_separate_dispositions()
 {
    // Arrange
    let receipt_inner =
        EntropyDeclarationError::UnsupportedRequestEncodingVersion { actual_version: 9 };
    let scope_inner = OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
        draw_byte_length: 5000,
        ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
    };
    let output_inner =
        EntropyDeclarationError::UnsupportedDrawEncodingVersion { actual_version: 9 };
    let shared_inner = EntropyDeclarationError::ZeroDrawByteLength;
    let expected_value_refusal_outer =
        build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            cause: Some(EntropyErrorCause::member_source(
                OsEntropyError::RequestReceipt(receipt_inner),
            )),
        });
    let expected_pre_effect_outer = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: Some(EntropyErrorCause::member_source(
            OsEntropyError::OutputProduct(output_inner),
        )),
    });

    // Act
    let packaged_receipt = OsEntropyError::package_request_receipt_error(receipt_inner);
    let packaged_scope = OsEntropyError::package_declaration_scope_error(scope_inner);
    let packaged_output = OsEntropyError::package_output_product_error(output_inner);
    let shared_as_receipt = OsEntropyError::package_request_receipt_error(shared_inner);
    let shared_as_output = OsEntropyError::package_output_product_error(shared_inner);

    // Assert
    assert_eq!(packaged_receipt, expected_value_refusal_outer);
    assert_eq!(packaged_scope, expected_value_refusal_outer);
    assert_eq!(packaged_output, expected_pre_effect_outer);
    assert_ne!(shared_as_receipt, shared_as_output);
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&packaged_receipt),
        Some(&OsEntropyError::RequestReceipt(receipt_inner))
    );
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&packaged_scope),
        Some(&OsEntropyError::DeclarationScope(scope_inner))
    );
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&packaged_output),
        Some(&OsEntropyError::OutputProduct(output_inner))
    );
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&shared_as_receipt),
        Some(&OsEntropyError::RequestReceipt(shared_inner))
    );
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&shared_as_output),
        Some(&OsEntropyError::OutputProduct(shared_inner))
    );
    assert_ne!(
        OsEntropyError::recover_from_entropy_error(&shared_as_receipt),
        OsEntropyError::recover_from_entropy_error(&shared_as_output)
    );
} // os_entropy_error_package_request_receipt_declaration_scope_and_output_product_separate_dispositions

/// Covers: CR-05, BRANCH-RECOVER-OS-ERROR-NONE
/// Contract: OsEntropyError::recover_from_entropy_error returns None without altering the inspected EntropyError when cause_kind is RefusalDetail or when MemberSource boxes a runtime error type other than OsEntropyError.
/// Arrange: RefusalDetail EntropyError (ReceiptFormRefusal on Request), MemberSource EntropyError boxing EntropyDeclarationError::ZeroDrawByteLength, and MemberSource EntropyError boxing OsEntropyDeclarationError::ZeroRequestedDrawWidth.
/// Act: evaluate OsEntropyError::recover_from_entropy_error across all three errors and re-inspect refusal_detail() and foreign downcast_member_source references.
/// Assert: recover_from_entropy_error returns None for all three errors while preserving ReceiptFormRefusal, ZeroDrawByteLength, and ZeroRequestedDrawWidth intact.
#[test]
fn os_entropy_error_recover_from_entropy_error_returns_none_on_refusal_details_and_foreign_member_sources()
 {
    // Arrange
    let refusal_error = EntropyError::from_refusal_detail(build_entropy_refusal_params(
        EntropyRefusalParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            }),
        },
    ));
    let foreign_port_member = EntropyError::from_member_source(build_entropy_member_source_params(
        EntropyDeclarationError::ZeroDrawByteLength,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
        },
    ));
    let foreign_declaration_member =
        EntropyError::from_member_source(build_entropy_member_source_params(
            OsEntropyDeclarationError::ZeroRequestedDrawWidth,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
            },
        ));

    // Act
    let recovered_from_refusal: RecoveredOsEntropyError<'_> =
        OsEntropyError::recover_from_entropy_error(&refusal_error);
    let recovered_from_port_member =
        OsEntropyError::recover_from_entropy_error(&foreign_port_member);
    let recovered_from_declaration_member =
        OsEntropyError::recover_from_entropy_error(&foreign_declaration_member);

    // Assert
    assert_eq!(recovered_from_refusal, None);
    assert_eq!(recovered_from_port_member, None);
    assert_eq!(recovered_from_declaration_member, None);
    assert_eq!(
        refusal_error.refusal_detail(),
        Some(&EntropyRefusalDetail::ReceiptFormRefusal {
            expected_slot: EntropySlot::Request,
        })
    );
    assert_eq!(
        foreign_port_member.downcast_member_source::<EntropyDeclarationError>(),
        Some(&EntropyDeclarationError::ZeroDrawByteLength)
    );
    assert_eq!(
        foreign_declaration_member.downcast_member_source::<OsEntropyDeclarationError>(),
        Some(&OsEntropyDeclarationError::ZeroRequestedDrawWidth)
    );
} // os_entropy_error_recover_from_entropy_error_returns_none_on_refusal_details_and_foreign_member_sources
