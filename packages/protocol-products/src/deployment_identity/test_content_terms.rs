//! Unit tests for `ContentTermsProduct` form encoder and receipt decoder.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use super::mock_malformed::encode_versioned_raw_evm_frame;
use super::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, ContentTermsPolicyIdentifier,
    ContentTermsProduct, ContentTermsProductConstructorParamsOverrides,
    ContentTermsProductReceiptParamsOverrides, ContentTermsViewOverrides, DeploymentIdentityDomain,
    DeploymentIdentityEncodingVersion, DeploymentIdentityError, MAX_CONTENT_TERMS_TEXT_BYTES,
    MAX_LICENSE_IDENTIFIER_BYTES, MIN_CONTENT_TERMS_TEXT_BYTES, MIN_LICENSE_IDENTIFIER_BYTES,
    build_content_terms_product_constructor_params, build_content_terms_product_receipt_params,
    build_content_terms_view,
};

/// Covers: LI-01@v2, XA-01@v2, BRANCH-CONTENT-TERMS-ENCODE-POLICY-MISMATCH@v2, BRANCH-CONTENT-TERMS-ENCODE-INVALID-LICENSE-ID@v2, BRANCH-CONTENT-TERMS-ENCODE-ZERO-DIGEST-REFUSAL@v2, BRANCH-CONTENT-TERMS-ENCODE-INVALID-TERMS-TEXT@v2, BRANCH-CONTENT-TERMS-ENCODE-MISSING-PROJECT-OBLIGATIONS@v2, BRANCH-CONTENT-TERMS-ENCODE-VALID@v2, BRANCH-CONTENT-TERMS-DECODE-FORM-MISMATCH@v2, BRANCH-CONTENT-TERMS-DECODE-EMPTY-ENCODING, BRANCH-CONTENT-TERMS-DECODE-UNSUPPORTED-VERSION, BRANCH-CONTENT-TERMS-DECODE-CODEC-REFUSAL@v2, BRANCH-CONTENT-TERMS-DECODE-UNKNOWN-POLICY-WIRE-CODE@v2, BRANCH-CONTENT-TERMS-DECODE-POLICY-MISMATCH@v2, BRANCH-CONTENT-TERMS-DECODE-INVALID-LICENSE-ID@v2, BRANCH-CONTENT-TERMS-DECODE-ZERO-DIGEST-REFUSAL@v2, BRANCH-CONTENT-TERMS-DECODE-INVALID-TERMS-TEXT@v2, BRANCH-CONTENT-TERMS-DECODE-MISSING-PROJECT-OBLIGATIONS@v2, BRANCH-CONTENT-TERMS-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: ContentTermsProduct enforces policy agreement, empty/unsupported-version refusals, printable-ASCII license identifier bounds, non-zero terms_digest, non-empty UTF-8 terms_text, and mandatory ProjectPackage obligation flags across both try_new and decode_receipt.
/// Arrange: policy-mismatched, invalid-license, zero-digest, invalid-terms, and missing-obligation constructor params and raw V1 ABI wire frames, empty and bad-version wrappers, alongside valid min RightsHolder and max ProjectPackage views and receipt params.
/// Act: invoke ContentTermsProduct::try_new, form_descriptor, and decode_receipt across all seventeen content-terms branches.
/// Assert: every refusal returns its exact typed DeploymentIdentityError variant and both RightsHolder and ProjectPackage round-trip cleanly.
#[test]
fn content_terms_product_enforces_li01_policy_license_digest_text_and_project_obligations() {
    // Arrange
    let zero_digest = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let valid_digest = [0x99_u8; BYTES64_IDENTIFIER_BYTES];
    let ok_code = ContentTermsPolicyIdentifier::ProjectPackage.wire_code();
    let terms_schema = ContentTermsFormDescriptor::ProjectPackage
        .schema()
        .expect("content terms schema");

    let rights_min_view = build_content_terms_view(ContentTermsViewOverrides {
        policy: Some(ContentTermsPolicyIdentifier::RightsHolder),
        spdx_or_license_id: Some("X".repeat(MIN_LICENSE_IDENTIFIER_BYTES)),
        terms_digest: Some(valid_digest),
        terms_text: Some("T".repeat(MIN_CONTENT_TERMS_TEXT_BYTES)),
        obligates_entitlement_for_use: Some(false),
        obligates_license_per_distributed_copy: Some(false),
    });
    let project_max_view = build_content_terms_view(ContentTermsViewOverrides {
        policy: Some(ContentTermsPolicyIdentifier::ProjectPackage),
        spdx_or_license_id: Some(format!(
            "MIT OR {}",
            "A".repeat(MAX_LICENSE_IDENTIFIER_BYTES - 7)
        )),
        terms_digest: Some(valid_digest),
        terms_text: Some("P".repeat(MAX_CONTENT_TERMS_TEXT_BYTES)),
        obligates_entitlement_for_use: Some(true),
        obligates_license_per_distributed_copy: Some(true),
    });

    let over_max_lic = "L".repeat(MAX_LICENSE_IDENTIFIER_BYTES + 1);
    let bad_license_inputs = [
        "",
        "   ",
        " MIT",
        "MIT ",
        "MIT\n1.0",
        "MIT-©",
        over_max_lic.as_str(),
    ];
    let over_max_text = "R".repeat(MAX_CONTENT_TERMS_TEXT_BYTES + 1);
    let bad_text_inputs = ["", "  \t\n ", over_max_text.as_str()];
    let missing_obligation_flags = [[false, false], [true, false], [false, true]];

    let rights_receipt = build_content_terms_product_receipt_params(
        ContentTermsProductReceiptParamsOverrides::default(),
    );
    let project_receipt =
        build_content_terms_product_receipt_params(ContentTermsProductReceiptParamsOverrides {
            accepted_form: Some(ContentTermsFormDescriptor::ProjectPackage),
        });

    let raw_empty_project = ContentTermsProduct {
        form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
        encoding: Vec::new(),
    };
    let raw_bad_ver_project = ContentTermsProduct {
        form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
        encoding: vec![0_u8, 0xAA],
    };
    let raw_v1_empty_project = ContentTermsProduct {
        form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
        encoding: vec![DeploymentIdentityEncodingVersion::V1.wire_code()],
    };
    let raw_decode_cases = [
        // BRANCH-CONTENT-TERMS-DECODE-UNKNOWN-POLICY-WIRE-CODE@v2
        (
            "unknown_policy_wire_code",
            ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
                encoding: encode_versioned_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(7),
                        FieldValue::Bytes(b"MIT".to_vec()),
                        FieldValue::Bytes64(valid_digest),
                        FieldValue::Bytes(b"Terms".to_vec()),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                    ],
                ),
            },
            Err(DeploymentIdentityError::UnknownWireCode {
                domain: DeploymentIdentityDomain::ContentTermsPolicy,
                wire_code: 7,
            }),
        ),
        // BRANCH-CONTENT-TERMS-DECODE-POLICY-MISMATCH@v2
        (
            "policy_wire_code_mismatch",
            ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
                encoding: encode_versioned_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(ContentTermsPolicyIdentifier::RightsHolder.wire_code()),
                        FieldValue::Bytes(b"MIT".to_vec()),
                        FieldValue::Bytes64(valid_digest),
                        FieldValue::Bytes(b"Terms".to_vec()),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                    ],
                ),
            },
            Err(DeploymentIdentityError::ContentTermsPolicyMismatch {
                expected_policy: ContentTermsPolicyIdentifier::ProjectPackage,
                actual_policy: ContentTermsPolicyIdentifier::RightsHolder,
            }),
        ),
        // BRANCH-CONTENT-TERMS-DECODE-INVALID-LICENSE-ID@v2
        (
            "invalid_utf8_license_identifier",
            ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
                encoding: encode_versioned_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(ok_code),
                        FieldValue::Bytes(vec![0xFF_u8; 3]),
                        FieldValue::Bytes64(valid_digest),
                        FieldValue::Bytes(b"Terms".to_vec()),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                    ],
                ),
            },
            Err(DeploymentIdentityError::InvalidLicenseIdentifier { byte_length: 3 }),
        ),
        // BRANCH-CONTENT-TERMS-DECODE-ZERO-DIGEST-REFUSAL@v2
        (
            "zero_terms_digest",
            ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
                encoding: encode_versioned_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(ok_code),
                        FieldValue::Bytes(b"MIT".to_vec()),
                        FieldValue::Bytes64(zero_digest),
                        FieldValue::Bytes(b"Terms".to_vec()),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                    ],
                ),
            },
            Err(DeploymentIdentityError::ZeroContentTermsDigest),
        ),
        // BRANCH-CONTENT-TERMS-DECODE-INVALID-TERMS-TEXT@v2
        (
            "invalid_utf8_terms_text",
            ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
                encoding: encode_versioned_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(ok_code),
                        FieldValue::Bytes(b"MIT".to_vec()),
                        FieldValue::Bytes64(valid_digest),
                        FieldValue::Bytes(vec![0xFF_u8; 5]),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                    ],
                ),
            },
            Err(DeploymentIdentityError::InvalidContentTermsText { byte_length: 5 }),
        ),
        // BRANCH-CONTENT-TERMS-DECODE-MISSING-PROJECT-OBLIGATIONS@v2
        (
            "missing_project_package_obligation_flag",
            ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
                encoding: encode_versioned_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(ok_code),
                        FieldValue::Bytes(b"MIT".to_vec()),
                        FieldValue::Bytes64(valid_digest),
                        FieldValue::Bytes(b"Terms".to_vec()),
                        FieldValue::Bool(true),
                        FieldValue::Bool(false),
                    ],
                ),
            },
            Err(
                DeploymentIdentityError::ProjectContentTermsMissingObligations {
                    obligates_entitlement_for_use: true,
                    obligates_license_per_distributed_copy: false,
                },
            ),
        ),
    ];

    // Act
    let encode_policy_mismatch_err =
        ContentTermsProduct::try_new(build_content_terms_product_constructor_params(
            ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackage),
                view: Some(rights_min_view.clone()),
            },
        ));
    let encode_bad_license_outcomes = bad_license_inputs.map(|bad_lic| {
        (
            bad_lic.len(),
            ContentTermsProduct::try_new(build_content_terms_product_constructor_params(
                ContentTermsProductConstructorParamsOverrides {
                    form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                    view: Some(build_content_terms_view(ContentTermsViewOverrides {
                        spdx_or_license_id: Some(bad_lic.to_owned()),
                        ..ContentTermsViewOverrides::default()
                    })),
                },
            )),
        )
    });
    let encode_zero_digest_err =
        ContentTermsProduct::try_new(build_content_terms_product_constructor_params(
            ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                view: Some(build_content_terms_view(ContentTermsViewOverrides {
                    terms_digest: Some(zero_digest),
                    ..ContentTermsViewOverrides::default()
                })),
            },
        ));
    let encode_bad_text_outcomes = bad_text_inputs.map(|bad_text| {
        (
            bad_text.len(),
            ContentTermsProduct::try_new(build_content_terms_product_constructor_params(
                ContentTermsProductConstructorParamsOverrides {
                    form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                    view: Some(build_content_terms_view(ContentTermsViewOverrides {
                        terms_text: Some(bad_text.to_owned()),
                        ..ContentTermsViewOverrides::default()
                    })),
                },
            )),
        )
    });
    let encode_missing_obligation_outcomes =
        missing_obligation_flags.map(|[ent_flag, copy_flag]| {
            (
                ent_flag,
                copy_flag,
                ContentTermsProduct::try_new(build_content_terms_product_constructor_params(
                    ContentTermsProductConstructorParamsOverrides {
                        form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackage),
                        view: Some(build_content_terms_view(ContentTermsViewOverrides {
                            policy: Some(ContentTermsPolicyIdentifier::ProjectPackage),
                            obligates_entitlement_for_use: Some(ent_flag),
                            obligates_license_per_distributed_copy: Some(copy_flag),
                            ..ContentTermsViewOverrides::default()
                        })),
                    },
                )),
            )
        });

    let rights_product =
        ContentTermsProduct::try_new(build_content_terms_product_constructor_params(
            ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                view: Some(rights_min_view.clone()),
            },
        ))
        .expect("valid rights-holder terms");
    let project_product =
        ContentTermsProduct::try_new(build_content_terms_product_constructor_params(
            ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackage),
                view: Some(project_max_view.clone()),
            },
        ))
        .expect("valid project-package terms");

    let rights_form = rights_product.form_descriptor();
    let project_form = project_product.form_descriptor();

    let decode_form_mismatch_err = rights_product.decode_receipt(project_receipt);
    let decode_empty_err = raw_empty_project.decode_receipt(project_receipt);
    let decode_bad_ver_err = raw_bad_ver_project.decode_receipt(project_receipt);
    let decode_truncated_err = raw_v1_empty_project.decode_receipt(project_receipt);
    let raw_decode_outcomes = raw_decode_cases.map(|(case_name, raw_product, expected_err)| {
        (
            case_name,
            raw_product.decode_receipt(project_receipt),
            expected_err,
        )
    });
    let decoded_rights = rights_product.decode_receipt(rights_receipt);
    let decoded_project = project_product.decode_receipt(project_receipt);

    // Assert
    assert_eq!(
        encode_policy_mismatch_err,
        Err(DeploymentIdentityError::ContentTermsPolicyMismatch {
            expected_policy: ContentTermsPolicyIdentifier::ProjectPackage,
            actual_policy: ContentTermsPolicyIdentifier::RightsHolder,
        })
    );
    for (byte_length, outcome) in encode_bad_license_outcomes {
        assert_eq!(
            outcome,
            Err(DeploymentIdentityError::InvalidLicenseIdentifier { byte_length })
        );
    }
    assert_eq!(
        encode_zero_digest_err,
        Err(DeploymentIdentityError::ZeroContentTermsDigest)
    );
    for (byte_length, outcome) in encode_bad_text_outcomes {
        assert_eq!(
            outcome,
            Err(DeploymentIdentityError::InvalidContentTermsText { byte_length })
        );
    }
    for (ent_flag, copy_flag, outcome) in encode_missing_obligation_outcomes {
        assert_eq!(
            outcome,
            Err(
                DeploymentIdentityError::ProjectContentTermsMissingObligations {
                    obligates_entitlement_for_use: ent_flag,
                    obligates_license_per_distributed_copy: copy_flag,
                }
            )
        );
    }
    assert_eq!(rights_form, ContentTermsFormDescriptor::RightsHolder);
    assert_eq!(project_form, ContentTermsFormDescriptor::ProjectPackage);
    assert_eq!(
        decode_form_mismatch_err,
        Err(DeploymentIdentityError::ContentTermsFormMismatch {
            expected_form: ContentTermsFormDescriptor::ProjectPackage,
            actual_form: ContentTermsFormDescriptor::RightsHolder,
        })
    );
    assert_eq!(
        decode_empty_err,
        Err(DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        decode_bad_ver_err,
        Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        decode_truncated_err,
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 224,
                actual_bytes: 0,
            }
        ))
    );
    for (case_name, actual, expected_err) in raw_decode_outcomes {
        assert_eq!(actual, expected_err, "case failed: {case_name}");
    }
    assert_eq!(decoded_rights, Ok(rights_min_view));
    assert_eq!(decoded_project, Ok(project_max_view));
} // content_terms_product_enforces_li01_policy_license_digest_text_and_project_obligations
