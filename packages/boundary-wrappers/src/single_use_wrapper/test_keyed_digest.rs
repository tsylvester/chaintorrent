//! Unit tests for [`super`] domain-separated `NIST SP 800-185` `KMAC256` fingerprinting across secret-backed and `PublicUnscoped` wrappers.

use tiny_keccak::{Hasher, Kmac};

use crate::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, KeyedDigestParamsOverrides,
    MAX_DIGEST_CONTEXT_BYTE_LENGTH, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_keyed_digest, build_keyed_digest_params, build_secret_wrapper,
};

use super::interface::{
    MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH, PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG,
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperError,
};
use super::mock::{
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

/// Covers: CR-07@v2, FF-04, BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2
/// Contract: SingleUseWrapper::keyed_digest refuses context exceeding MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH (65_535) and empty or oversized digest_key or customization slices on both secret-backed and PublicUnscoped wrappers without consuming self.
/// Arrange: one secret-backed and one PublicUnscoped SingleUseWrapper alongside a 5-row case table of KeyedDigestParams covering oversized 65_536-byte context, empty digest key, oversized digest key, empty customization, and oversized customization.
/// Act: invoke SingleUseWrapper::keyed_digest on both wrappers once per row.
/// Assert: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH equals MAX_DIGEST_CONTEXT_BYTE_LENGTH - 1, both calls return Err(expected_error) for every row, and both wrappers preserve their unconsumed form_descriptor.
#[test]
fn keyed_digest_refuses_invalid_parameter_bounds() {
    // Arrange
    let wrapper = build_single_use_wrapper(Default::default());
    let public_wrapper = build_public_single_use_wrapper(Default::default());
    let expected_form = wrapper.form_descriptor();
    let expected_public_form = public_wrapper.form_descriptor();
    let oversized_context = vec![0xAB_u8; MAX_DIGEST_CONTEXT_BYTE_LENGTH];
    let oversized_key = vec![0x11_u8; MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1)];
    let oversized_customization =
        vec![0x22_u8; MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH.saturating_add(1)];
    let cases = [
        (
            "BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                context: Some(&oversized_context),
                ..Default::default()
            }),
            SingleUseWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: MAX_DIGEST_CONTEXT_BYTE_LENGTH,
                max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2 (empty digest key)",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                digest_key: Some(&[]),
                ..Default::default()
            }),
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        ),
        (
            "BRANCH-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2 (oversized digest key)",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                digest_key: Some(&oversized_key),
                ..Default::default()
            }),
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1),
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }),
        ),
        (
            "BRANCH-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2 (empty customization)",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                customization: Some(&[]),
                ..Default::default()
            }),
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestCustomization),
        ),
        (
            "BRANCH-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2 (oversized customization)",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                customization: Some(&oversized_customization),
                ..Default::default()
            }),
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::DigestCustomizationExceedsMaximum {
                    actual_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH.saturating_add(1),
                    max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
                },
            ),
        ),
    ];

    assert_eq!(
        MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
        MAX_DIGEST_CONTEXT_BYTE_LENGTH.saturating_sub(1)
    );

    for (case_name, params, expected_error) in cases {
        // Act
        let refusal = wrapper.keyed_digest(params);
        let public_refusal = public_wrapper.keyed_digest(params);

        // Assert
        assert_eq!(refusal, Err(expected_error), "{case_name}");
        assert_eq!(public_refusal, Err(expected_error), "{case_name}");
        assert_eq!(wrapper.form_descriptor(), expected_form, "{case_name}");
        assert_eq!(
            public_wrapper.form_descriptor(),
            expected_public_form,
            "{case_name}"
        );
    }
} // keyed_digest_refuses_invalid_parameter_bounds

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-KEYED-DIGEST-SUCCESS@v2
/// Contract: SingleUseWrapper::keyed_digest prepends [scope.tag()] to context, delegating secret wrappers to SecretWrapper::keyed_digest and framing PublicUnscoped wrappers under PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG (0x80).
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped secret wrappers, SignedIntent and ClaimVoucher PublicUnscoped wrappers, and a reference SecretWrapper sharing an identical 8-byte payload, with explicit key "kmac-test-key", customization "kmac-test-domain", short context [0x10, 0x20, 0x30], 22-byte literal public KMAC frame, and 65_535-byte boundary context.
/// Act: compute keyed_digest across all three secret scopes, both public material kinds, and the 65_535-byte context boundary alongside independent reference digests.
/// Assert: PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG equals 0x80, asset_digest carries KEYED_DIGEST_BYTE_LENGTH bytes, secret digests match literal-framed SecretWrapper digests (including at the 65_535-byte boundary) and pairwise separate scopes, and public SignedIntent digest matches independent KMAC256 over the 22-byte literal public frame, separates material kinds, and differs from secret Unscoped digest.
#[test]
fn keyed_digest_frames_scope_tag_and_public_domain_tag_up_to_maximum_length() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 8,
    };
    let raw_bytes = vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let unscoped_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(raw_bytes.clone()),
            },
        ))),
    });
    let asset_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(raw_bytes.clone()),
            },
        ))),
    });
    let entitlement_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(raw_bytes.clone()),
                },
            ))),
        });
    let public_intent_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 8,
            }),
            material: Some(SingleUseMaterial::Public(raw_bytes.clone())),
        });
    let public_voucher_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 8,
            }),
            material: Some(SingleUseMaterial::Public(raw_bytes.clone())),
        });
    let reference_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(raw_bytes),
    });

    let short_context = &[0x10_u8, 0x20_u8, 0x30_u8];
    let params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(b"kmac-test-key"),
        customization: Some(b"kmac-test-domain"),
        context: Some(short_context),
    });
    let expected_framed_short: [u8; 4] = [2_u8, 0x10, 0x20, 0x30];

    let literal_public_frame: [u8; 22] = [
        0x80, 3, 8, 0, 0, 0, 4, 0, 0, 0, 1, 0x10, 0x20, 0x30, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB,
        0xCD, 0xEF,
    ];
    let mut expected_public_kmac = Kmac::v256(b"kmac-test-key", b"kmac-test-domain");
    expected_public_kmac.update(&literal_public_frame);
    let mut expected_public_digest_bytes = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    expected_public_kmac.finalize(&mut expected_public_digest_bytes);

    let max_context = vec![0x3C_u8; MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH];
    let mut expected_framed_max = vec![2_u8];
    expected_framed_max.extend_from_slice(&max_context);

    // Act
    let unscoped_digest = unscoped_wrapper
        .keyed_digest(params)
        .expect("valid unscoped keyed_digest succeeds");
    let asset_digest = asset_wrapper
        .keyed_digest(params)
        .expect("valid asset-scoped keyed_digest succeeds");
    let entitlement_digest = entitlement_wrapper
        .keyed_digest(params)
        .expect("valid entitlement-scoped keyed_digest succeeds");
    let public_intent_digest = public_intent_wrapper
        .keyed_digest(params)
        .expect("valid PublicUnscoped SignedIntent keyed_digest succeeds");
    let public_voucher_digest = public_voucher_wrapper
        .keyed_digest(params)
        .expect("valid PublicUnscoped ClaimVoucher keyed_digest succeeds");
    let reference_short_digest = reference_secret
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            digest_key: Some(b"kmac-test-key"),
            customization: Some(b"kmac-test-domain"),
            context: Some(&expected_framed_short),
        }))
        .expect("framed SecretWrapper reference digest succeeds");
    let boundary_digest = asset_wrapper
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            digest_key: Some(b"kmac-test-key"),
            customization: Some(b"kmac-test-domain"),
            context: Some(&max_context),
        }))
        .expect("65_535-byte context at MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH succeeds");
    let reference_max_digest = reference_secret
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            digest_key: Some(b"kmac-test-key"),
            customization: Some(b"kmac-test-domain"),
            context: Some(&expected_framed_max),
        }))
        .expect("65_536-byte framed SecretWrapper digest succeeds");

    // Assert
    assert_eq!(PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG, 0x80_u8);
    assert_eq!(asset_digest.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(
        asset_digest,
        build_keyed_digest(KeyedDigestOverrides {
            bytes: Some(reference_short_digest.bytes),
        })
    );
    assert_ne!(unscoped_digest, asset_digest);
    assert_ne!(asset_digest, entitlement_digest);
    assert_ne!(unscoped_digest, entitlement_digest);
    assert_eq!(
        public_intent_digest,
        build_keyed_digest(KeyedDigestOverrides {
            bytes: Some(expected_public_digest_bytes),
        })
    );
    assert_ne!(public_intent_digest, public_voucher_digest);
    assert_ne!(public_intent_digest, unscoped_digest);
    assert_eq!(boundary_digest, reference_max_digest);
} // keyed_digest_frames_scope_tag_and_public_domain_tag_up_to_maximum_length
