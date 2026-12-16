//! Unit tests for `CustomDomainLabel`, `BoundedStreamWidth`, `KdfOutputWidthDescriptor`, and `KdfKeyInputFormDescriptor`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES, BN254_GT_ENCAPSULATED_KEY_BYTES,
    EncapsulatedKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};

use super::{
    BoundedStreamWidth, BoundedStreamWidthConstructorParamsOverrides, CustomDomainLabel,
    CustomDomainLabelConstructorParamsOverrides, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES,
    KDF_OUTPUT_512_BYTES, KdfDeclarationError, KdfKeyInputFormDescriptor, KdfKeyInputKind,
    KdfOutputWidthDescriptor, KdfOutputWidthKind, MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_KEY_BYTES,
    MAX_KDF_OUTPUT_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
    PLAINTEXT_ROOT_KEY_CUSTOMIZATION, build_bounded_stream_width_constructor_params,
    build_custom_domain_label_constructor_params,
};

/// Covers: CR-05, CR-11, BRANCH-CUSTOM-DOMAIN-EMPTY, BRANCH-CUSTOM-DOMAIN-EXCEEDS-MAXIMUM, BRANCH-CUSTOM-DOMAIN-INVALID-ASCII, BRANCH-CUSTOM-DOMAIN-RESERVED-PROTOCOL, BRANCH-CUSTOM-DOMAIN-VALID
/// Contract: CustomDomainLabel::try_new refuses empty, over-256-byte, non-printable or space-padded ASCII, and reserved protocol labels, and admits valid printable non-reserved labels.
/// Arrange: CustomDomainLabelConstructorParams built across empty, 257-byte, control/non-ASCII/space-padded, "ct.*"/plaintext-root-v1 reserved, and valid 1-byte and 256-byte cases.
/// Act: invoke CustomDomainLabel::try_new and inspect as_str and as_bytes on valid outputs.
/// Assert: each invalid case returns its exact KdfDeclarationError variant and valid labels expose exact str and byte slices.
#[test]
fn custom_domain_label_enforces_bounds_ascii_hygiene_and_reserved_prefixes() {
    // Arrange
    let empty_params =
        build_custom_domain_label_constructor_params(CustomDomainLabelConstructorParamsOverrides {
            label: Some(String::new()),
        });
    let oversized_params =
        build_custom_domain_label_constructor_params(CustomDomainLabelConstructorParamsOverrides {
            label: Some("x".repeat(MAX_KDF_CUSTOMIZATION_BYTES + 1)),
        });
    let ascii_invalid_labels = [
        " leading-space",
        "trailing-space ",
        " ",
        "control\nchar",
        "del\x7fchar",
        "non-ascii-\u{00E9}",
    ];
    let reserved_labels = [
        "ct.",
        "ct.publisher-root.v1",
        "ct.custom-spoof.v1",
        PLAINTEXT_ROOT_KEY_CUSTOMIZATION,
    ];
    let max_valid_str = "a".repeat(MAX_KDF_CUSTOMIZATION_BYTES);
    let valid_min_params =
        build_custom_domain_label_constructor_params(CustomDomainLabelConstructorParamsOverrides {
            label: Some("v".to_owned()),
        });
    let valid_interior_space_params =
        build_custom_domain_label_constructor_params(CustomDomainLabelConstructorParamsOverrides {
            label: Some("app.custom label.v1".to_owned()),
        });
    let valid_max_params =
        build_custom_domain_label_constructor_params(CustomDomainLabelConstructorParamsOverrides {
            label: Some(max_valid_str.clone()),
        });

    // Act
    let empty_res = CustomDomainLabel::try_new(empty_params);
    let oversized_res = CustomDomainLabel::try_new(oversized_params);
    let valid_min = CustomDomainLabel::try_new(valid_min_params).expect("1-byte label is valid");
    let valid_interior = CustomDomainLabel::try_new(valid_interior_space_params)
        .expect("interior ASCII space is valid");
    let valid_max = CustomDomainLabel::try_new(valid_max_params).expect("256-byte label is valid");

    // Assert
    assert_eq!(empty_res, Err(KdfDeclarationError::EmptyCustomDomainLabel));
    assert_eq!(
        oversized_res,
        Err(KdfDeclarationError::CustomDomainLabelExceedsMaximum {
            actual_bytes: MAX_KDF_CUSTOMIZATION_BYTES + 1,
            max_bytes: MAX_KDF_CUSTOMIZATION_BYTES,
        })
    );
    for bad_ascii in ascii_invalid_labels {
        let params = build_custom_domain_label_constructor_params(
            CustomDomainLabelConstructorParamsOverrides {
                label: Some(bad_ascii.to_owned()),
            },
        );
        assert_eq!(
            CustomDomainLabel::try_new(params),
            Err(KdfDeclarationError::InvalidCustomDomainLabelAscii),
            "bad ASCII case {bad_ascii:?}"
        );
    }
    for reserved in reserved_labels {
        let params = build_custom_domain_label_constructor_params(
            CustomDomainLabelConstructorParamsOverrides {
                label: Some(reserved.to_owned()),
            },
        );
        assert_eq!(
            CustomDomainLabel::try_new(params),
            Err(KdfDeclarationError::ReservedProtocolDomainLabel {
                attempted_label: reserved.to_owned(),
            }),
            "reserved case {reserved:?}"
        );
    }
    assert_eq!(valid_min.as_str(), "v");
    assert_eq!(valid_min.as_bytes(), b"v");
    assert_eq!(valid_interior.as_str(), "app.custom label.v1");
    assert_eq!(valid_max.as_str(), max_valid_str.as_str());
    assert_eq!(valid_max.as_bytes().len(), MAX_KDF_CUSTOMIZATION_BYTES);
} // custom_domain_label_enforces_bounds_ascii_hygiene_and_reserved_prefixes

/// Covers: CR-05, CR-11, BRANCH-STREAM-WIDTH-BELOW-MINIMUM, BRANCH-STREAM-WIDTH-BIT-OVERFLOW, BRANCH-STREAM-WIDTH-EXCEEDS-MAXIMUM, BRANCH-STREAM-WIDTH-VALID-AND-DESCRIPTOR-PROJECTIONS
/// Contract: BoundedStreamWidth::try_new refuses sub-32-byte widths, checked_mul(8) bit overflows, and over-262144-byte widths, and KdfOutputWidthDescriptor projects kind, byte_length, and bit_length deterministically.
/// Arrange: BoundedStreamWidthConstructorParams across 0, 31, usize::MAX, 262_145, 32, and 262_144 bytes alongside Bits256, Bits384, Bits512, and BoundedStream descriptors.
/// Act: invoke BoundedStreamWidth::try_new and evaluate kind, byte_length, and bit_length across all four KdfOutputWidthDescriptor variants.
/// Assert: under-minimum, bit-overflow, and over-maximum cases return exact KdfDeclarationError variants and valid descriptors return exact byte and bit lengths.
#[test]
fn bounded_stream_width_and_output_width_descriptors_enforce_bounds_and_projections() {
    // Arrange
    let zero_width = build_bounded_stream_width_constructor_params(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(0),
        },
    );
    let below_min = build_bounded_stream_width_constructor_params(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(MIN_KDF_OUTPUT_BYTES - 1),
        },
    );
    let bit_overflow = build_bounded_stream_width_constructor_params(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(usize::MAX),
        },
    );
    let exceeds_max = build_bounded_stream_width_constructor_params(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(MAX_KDF_OUTPUT_BYTES + 1),
        },
    );
    let min_valid_params = build_bounded_stream_width_constructor_params(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(MIN_KDF_OUTPUT_BYTES),
        },
    );
    let max_valid_params = build_bounded_stream_width_constructor_params(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(MAX_KDF_OUTPUT_BYTES),
        },
    );

    // Act
    let zero_res = BoundedStreamWidth::try_new(zero_width);
    let below_res = BoundedStreamWidth::try_new(below_min);
    let overflow_res = BoundedStreamWidth::try_new(bit_overflow);
    let exceeds_res = BoundedStreamWidth::try_new(exceeds_max);
    let min_width = BoundedStreamWidth::try_new(min_valid_params).expect("32-byte floor valid");
    let max_width = BoundedStreamWidth::try_new(max_valid_params).expect("256 KiB ceiling valid");
    let stream_desc = KdfOutputWidthDescriptor::BoundedStream(max_width);

    // Assert
    assert_eq!(
        zero_res,
        Err(KdfDeclarationError::OutputWidthBelowMinimum {
            actual_bytes: 0,
            min_bytes: MIN_KDF_OUTPUT_BYTES,
        })
    );
    assert_eq!(
        below_res,
        Err(KdfDeclarationError::OutputWidthBelowMinimum {
            actual_bytes: MIN_KDF_OUTPUT_BYTES - 1,
            min_bytes: MIN_KDF_OUTPUT_BYTES,
        })
    );
    assert_eq!(
        overflow_res,
        Err(KdfDeclarationError::OutputBitLengthOverflow {
            actual_bytes: usize::MAX,
        })
    );
    assert_eq!(
        exceeds_res,
        Err(KdfDeclarationError::OutputWidthExceedsMaximum {
            actual_bytes: MAX_KDF_OUTPUT_BYTES + 1,
            max_bytes: MAX_KDF_OUTPUT_BYTES,
        })
    );
    assert_eq!(min_width.byte_length(), 32);
    assert_eq!(min_width.bit_length(), 256);
    assert_eq!(max_width.byte_length(), MAX_KDF_OUTPUT_BYTES);
    assert_eq!(max_width.bit_length(), MAX_KDF_OUTPUT_BYTES * 8);
    assert_eq!(
        KdfOutputWidthDescriptor::Bits256.kind(),
        KdfOutputWidthKind::Bits256
    );
    assert_eq!(
        KdfOutputWidthDescriptor::Bits256.byte_length(),
        KDF_OUTPUT_256_BYTES
    );
    assert_eq!(KdfOutputWidthDescriptor::Bits256.bit_length(), 256);
    assert_eq!(
        KdfOutputWidthDescriptor::Bits384.kind(),
        KdfOutputWidthKind::Bits384
    );
    assert_eq!(
        KdfOutputWidthDescriptor::Bits384.byte_length(),
        KDF_OUTPUT_384_BYTES
    );
    assert_eq!(KdfOutputWidthDescriptor::Bits384.bit_length(), 384);
    assert_eq!(
        KdfOutputWidthDescriptor::Bits512.kind(),
        KdfOutputWidthKind::Bits512
    );
    assert_eq!(
        KdfOutputWidthDescriptor::Bits512.byte_length(),
        KDF_OUTPUT_512_BYTES
    );
    assert_eq!(KdfOutputWidthDescriptor::Bits512.bit_length(), 512);
    assert_eq!(stream_desc.kind(), KdfOutputWidthKind::BoundedStream);
    assert_eq!(stream_desc.byte_length(), MAX_KDF_OUTPUT_BYTES);
    assert_eq!(stream_desc.bit_length(), MAX_KDF_OUTPUT_BYTES * 8);
} // bounded_stream_width_and_output_width_descriptors_enforce_bounds_and_projections

/// Covers: CR-05, CR-11, BRANCH-KEY-INPUT-PUBLIC-SINGLE-USE-FORBIDDEN, BRANCH-KEY-INPUT-LENGTH-OUT-OF-BOUNDS, BRANCH-KEY-INPUT-VALID-AND-PROJECTIONS
/// Contract: KdfKeyInputFormDescriptor::validate refuses PublicUnscoped single-use material and out-of-bounds key lengths (< 16 or > 1024), and valid forms project kind, single-use flag, byte length, credential form, capability choice, and identity scope.
/// Arrange: public single-use key form, 15-byte and 1025-byte secret key forms, and valid 16-byte, 1024-byte, scoped single-use, and encapsulated-key forms.
/// Act: evaluate validate and metadata projections across each KdfKeyInputFormDescriptor variant.
/// Assert: public and out-of-bounds forms return exact KdfDeclarationError variants and valid forms return Ok(self) with exact metadata projections.
#[test]
fn key_input_form_descriptor_validates_confidentiality_bounds_and_projections() {
    // Arrange
    let public_single_use = KdfKeyInputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
    };
    let short_key = KdfKeyInputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: MIN_KDF_KEY_BYTES - 1,
        },
    };
    let long_key = KdfKeyInputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: MAX_KDF_KEY_BYTES + 1,
            },
        },
    };
    let min_secret = KdfKeyInputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: MIN_KDF_KEY_BYTES,
        },
    };
    let max_single_use_asset = KdfKeyInputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::HolderSeed {
                declared_byte_length: MAX_KDF_KEY_BYTES,
            },
        },
    };
    let unscoped_single_use = KdfKeyInputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            },
        },
    };
    let multi_encaps = KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
    };
    let single_encaps = KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
    };

    // Act
    let public_res = public_single_use.validate();
    let short_res = short_key.validate();
    let long_res = long_key.validate();
    let min_res = min_secret.validate();
    let max_asset_res = max_single_use_asset.validate();
    let unscoped_res = unscoped_single_use.validate();
    let multi_encaps_res = multi_encaps.validate();
    let single_encaps_res = single_encaps.validate();

    // Assert
    assert_eq!(
        public_res,
        Err(KdfDeclarationError::PublicSingleUseKeyMaterialForbidden {
            slot_kind: KdfKeyInputKind::SingleUseSecret,
        })
    );
    assert_eq!(
        short_res,
        Err(KdfDeclarationError::KeyLengthOutOfBounds {
            actual_bytes: MIN_KDF_KEY_BYTES - 1,
            min_bytes: MIN_KDF_KEY_BYTES,
            max_bytes: MAX_KDF_KEY_BYTES,
        })
    );
    assert_eq!(
        long_res,
        Err(KdfDeclarationError::KeyLengthOutOfBounds {
            actual_bytes: MAX_KDF_KEY_BYTES + 1,
            min_bytes: MIN_KDF_KEY_BYTES,
            max_bytes: MAX_KDF_KEY_BYTES,
        })
    );

    assert_eq!(min_res, Ok(min_secret));
    assert_eq!(min_secret.kind(), KdfKeyInputKind::MultiUseSecret);
    assert!(!min_secret.is_single_use());
    assert_eq!(min_secret.declared_key_byte_length(), MIN_KDF_KEY_BYTES);
    assert_eq!(min_secret.credential_form(), None);
    assert_eq!(min_secret.capability_choice(), None);
    assert_eq!(min_secret.identity_scope(), None);

    assert_eq!(max_asset_res, Ok(max_single_use_asset));
    assert_eq!(
        max_single_use_asset.kind(),
        KdfKeyInputKind::SingleUseSecret
    );
    assert!(max_single_use_asset.is_single_use());
    assert_eq!(
        max_single_use_asset.declared_key_byte_length(),
        MAX_KDF_KEY_BYTES
    );
    assert_eq!(
        max_single_use_asset.identity_scope(),
        Some(IdentityScope::Asset)
    );
    assert_eq!(unscoped_res, Ok(unscoped_single_use));
    assert_eq!(unscoped_single_use.identity_scope(), None);

    assert_eq!(multi_encaps_res, Ok(multi_encaps));
    assert_eq!(
        multi_encaps.kind(),
        KdfKeyInputKind::MultiUseEncapsulatedKey
    );
    assert!(!multi_encaps.is_single_use());
    assert_eq!(
        multi_encaps.declared_key_byte_length(),
        BN254_GT_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(
        multi_encaps.credential_form(),
        Some(CredentialForm::BonehBoyenBn254Asset)
    );
    assert_eq!(
        multi_encaps.capability_choice(),
        Some(AlgebraicCapabilityChoice::Bn254)
    );
    assert_eq!(multi_encaps.identity_scope(), Some(IdentityScope::Asset));

    assert_eq!(single_encaps_res, Ok(single_encaps));
    assert_eq!(
        single_encaps.kind(),
        KdfKeyInputKind::SingleUseEncapsulatedKey
    );
    assert!(single_encaps.is_single_use());
    assert_eq!(
        single_encaps.declared_key_byte_length(),
        ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(
        single_encaps.credential_form(),
        Some(CredentialForm::AlternativeDDualEntitlement)
    );
    assert_eq!(
        single_encaps.capability_choice(),
        Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381)
    );
    assert_eq!(
        single_encaps.identity_scope(),
        Some(IdentityScope::Entitlement)
    );
} // key_input_form_descriptor_validates_confidentiality_bounds_and_projections
