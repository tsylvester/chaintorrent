//! Unit tests for [`KeyedVerificationSidecarEntry`] construction, `V1` canonical framing, `KeyedVerificationSidecarEntryView` projections, and `decode_receipt` conformance checks.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, CapsuleFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::VERIFICATION_SECRET_BYTE_LENGTH;

use super::{
    DecodeKeyedVerificationSidecarEntryParamsOverrides, KeyedVerificationSidecarEntry,
    KeyedVerificationSidecarEntryConstructorParams,
    KeyedVerificationSidecarEntryConstructorParamsOverrides,
    KeyedVerificationSidecarEntryViewOverrides, MAX_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES,
    SidecarObjectEncodingVersion, SidecarStageDeclarationError,
    build_decode_keyed_verification_sidecar_entry_params, build_keyed_verification_sidecar_entry,
    build_keyed_verification_sidecar_entry_constructor_params,
    build_keyed_verification_sidecar_entry_view,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-KEYED-ENTRY-TRY-NEW-OR-RECEIPT-REFUSAL
/// Contract: KeyedVerificationSidecarEntryView::form, KeyedVerificationSidecarEntry::try_new, and decode_receipt refuse Option H1 violations, mismatched forms, mismatched ParameterSetDigests, zero masks, empty/unsupported/oversized/truncated frames, and corrupted embedded sub-frames.
/// Arrange: disallowed (C12MpCat5Asset, Blake3KeyedClassical) view, mismatched form/digest/zero-mask constructor params, and empty, unsupported-version, oversized, trailing-byte, and zero-DeploymentId mutated encodings.
/// Act: invoke view.form(), try_new(), and decode_receipt() across every defective candidate.
/// Assert: each refusal equals the exact expected CapsuleAndKeyFormsError or SidecarStageDeclarationError variant.
#[test]
fn keyed_verification_entry_refuses_option_h1_digest_mask_and_receipt_corruptions() {
    // Arrange
    let disallowed_view =
        build_keyed_verification_sidecar_entry_view(KeyedVerificationSidecarEntryViewOverrides {
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            ..KeyedVerificationSidecarEntryViewOverrides::default()
        });
    let disallowed_params = KeyedVerificationSidecarEntryConstructorParams {
        form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        view: disallowed_view.clone(),
    };
    let default_entry_view = build_keyed_verification_sidecar_entry_view(
        KeyedVerificationSidecarEntryViewOverrides::default(),
    );
    let mismatched_form_params = KeyedVerificationSidecarEntryConstructorParams {
        form: SidecarEntryFormDescriptor::C12MpCat3AssetKmac256,
        view: default_entry_view.clone(),
    };
    let other_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    });
    let mismatched_digest_params = build_keyed_verification_sidecar_entry_constructor_params(
        KeyedVerificationSidecarEntryConstructorParamsOverrides {
            form: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
            view: Some(build_keyed_verification_sidecar_entry_view(
                KeyedVerificationSidecarEntryViewOverrides {
                    parameter_set_digest: Some(other_digest),
                    capsule: Some(default_entry_view.capsule),
                    ..KeyedVerificationSidecarEntryViewOverrides::default()
                },
            )),
        },
    );
    let zero_mask_params = build_keyed_verification_sidecar_entry_constructor_params(
        KeyedVerificationSidecarEntryConstructorParamsOverrides {
            form: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
            view: Some(build_keyed_verification_sidecar_entry_view(
                KeyedVerificationSidecarEntryViewOverrides {
                    wrapped_verification_secret_bytes: Some(
                        [0_u8; VERIFICATION_SECRET_BYTE_LENGTH],
                    ),
                    ..KeyedVerificationSidecarEntryViewOverrides::default()
                },
            )),
        },
    );

    let valid = build_keyed_verification_sidecar_entry(
        KeyedVerificationSidecarEntryConstructorParamsOverrides::default(),
    );
    let empty_entry = KeyedVerificationSidecarEntry {
        form: valid.form(),
        encoding: Vec::new(),
    };
    let bad_ver_entry = KeyedVerificationSidecarEntry {
        form: valid.form(),
        encoding: vec![2_u8, 0, 0, 0, 0],
    };
    let oversized_entry = KeyedVerificationSidecarEntry {
        form: valid.form(),
        encoding: vec![1_u8; MAX_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES + 1],
    };
    let mut trailing_bytes = valid.encoding.clone();
    trailing_bytes.push(0_u8);
    let trailing_entry = KeyedVerificationSidecarEntry {
        form: valid.form(),
        encoding: trailing_bytes,
    };
    let mut zero_dep_bytes = valid.encoding.clone();
    zero_dep_bytes[11..75].fill(0_u8);
    let zero_dep_entry = KeyedVerificationSidecarEntry {
        form: valid.form(),
        encoding: zero_dep_bytes,
    };

    // Act
    let view_form_err = disallowed_view.form();
    let r_disallowed = KeyedVerificationSidecarEntry::try_new(disallowed_params);
    let r_form_mismatch = KeyedVerificationSidecarEntry::try_new(mismatched_form_params);
    let r_digest_mismatch = KeyedVerificationSidecarEntry::try_new(mismatched_digest_params);
    let r_zero_mask = KeyedVerificationSidecarEntry::try_new(zero_mask_params);
    let r_receipt_form =
        valid.decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
            DecodeKeyedVerificationSidecarEntryParamsOverrides {
                accepted_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
            },
        ));
    let r_empty = empty_entry.decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
        DecodeKeyedVerificationSidecarEntryParamsOverrides::default(),
    ));
    let r_bad_ver =
        bad_ver_entry.decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
            DecodeKeyedVerificationSidecarEntryParamsOverrides::default(),
        ));
    let r_oversized =
        oversized_entry.decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
            DecodeKeyedVerificationSidecarEntryParamsOverrides::default(),
        ));
    let r_trailing =
        trailing_entry.decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
            DecodeKeyedVerificationSidecarEntryParamsOverrides::default(),
        ));
    let r_zero_dep =
        zero_dep_entry.decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
            DecodeKeyedVerificationSidecarEntryParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        view_form_err,
        Err(
            CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            }
        )
    );
    assert_eq!(
        r_disallowed,
        Err(SidecarStageDeclarationError::DisallowedOptionH1WrapSuite {
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );
    assert_eq!(
        r_form_mismatch,
        Err(
            SidecarStageDeclarationError::KeyedVerificationReceiptFormDisagreement {
                expected_form: SidecarEntryFormDescriptor::C12MpCat3AssetKmac256,
                actual_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            }
        )
    );
    assert_eq!(
        r_digest_mismatch,
        Err(SidecarStageDeclarationError::KeyedVerificationParameterSetDisagreement)
    );
    assert_eq!(
        r_zero_mask,
        Err(SidecarStageDeclarationError::ZeroKeyedVerificationWrappedMask)
    );
    assert_eq!(
        r_receipt_form,
        Err(
            SidecarStageDeclarationError::KeyedVerificationReceiptFormDisagreement {
                expected_form: SidecarEntryFormDescriptor::C12MpCat3AssetKmac256,
                actual_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            }
        )
    );
    assert_eq!(
        r_empty,
        Err(SidecarStageDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        r_bad_ver,
        Err(SidecarStageDeclarationError::UnsupportedEncodingVersion { wire_tag: 2_u8 })
    );
    assert_eq!(
        r_oversized,
        Err(SidecarStageDeclarationError::MalformedCanonicalFrame)
    );
    assert_eq!(
        r_trailing,
        Err(SidecarStageDeclarationError::MalformedCanonicalFrame)
    );
    assert_eq!(
        r_zero_dep,
        Err(SidecarStageDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::ZeroDeploymentId
        ))
    );
} // keyed_verification_entry_refuses_option_h1_digest_mask_and_receipt_corruptions

/// Covers: CR-06, CR-11, BRANCH-KEYED-ENTRY-VALID-AND-PROJECTIONS
/// Contract: KeyedVerificationSidecarEntry::try_new encodes a V1-prefixed canonical frame, projects form(), and round-trips KeyedVerificationSidecarEntryView with form(), credential_form(), and capsule_form() projections.
/// Arrange: KeyedVerificationSidecarEntryConstructorParams for AlternativeDDualEntitlementKmac256.
/// Act: construct KeyedVerificationSidecarEntry via try_new, inspect form(), decode via decode_receipt, and inspect view projections.
/// Assert: entry.form() equals AlternativeDDualEntitlementKmac256, decoded view equals input view, and view projections return AlternativeDDualEntitlementKmac256 / AlternativeDDualEntitlement / CapsuleFormDescriptor::AlternativeDDualEntitlement.
#[test]
fn keyed_verification_entry_round_trips_v1_encoding_and_projects_metadata() {
    // Arrange
    let params = build_keyed_verification_sidecar_entry_constructor_params(
        KeyedVerificationSidecarEntryConstructorParamsOverrides {
            form: Some(SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256),
            view: None,
        },
    );
    let expected_view = params.view.clone();

    // Act
    let entry = KeyedVerificationSidecarEntry::try_new(params).expect("valid entry constructs");
    let decoded = entry
        .decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
            DecodeKeyedVerificationSidecarEntryParamsOverrides {
                accepted_form: Some(SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256),
            },
        ))
        .expect("valid entry decodes");

    // Assert
    assert_eq!(
        entry.form(),
        SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256
    );
    assert_eq!(
        entry.encoding[0],
        SidecarObjectEncodingVersion::V1.wire_tag()
    );
    assert_eq!(decoded, expected_view);
    assert_eq!(
        decoded.form(),
        Ok(SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256)
    );
    assert_eq!(
        decoded.credential_form(),
        CredentialForm::AlternativeDDualEntitlement
    );
    assert_eq!(
        decoded.capsule_form(),
        CapsuleFormDescriptor::AlternativeDDualEntitlement
    );
} // keyed_verification_entry_round_trips_v1_encoding_and_projects_metadata
