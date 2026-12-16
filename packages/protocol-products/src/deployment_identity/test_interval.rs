//! Unit tests for `IntervalIndex` form encoder and receipt decoder and secret-free `DeploymentIdentityError` rendering.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use canonical_codec::field_frame::{CanonicalCodecError, FieldKind};

use super::mock_malformed::prepend_v1_tag;
use super::{
    ContentTermsFormDescriptor, ContentTermsPolicyIdentifier, DeploymentIdentityDomain,
    DeploymentIdentityEncodingVersion, DeploymentIdentityError, EntitlementIdFormDescriptor,
    IntervalIndex, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    IntervalIndexReceiptParamsOverrides, IntervalIndexView, IntervalIndexViewOverrides,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PaymentAssetIdFormDescriptor, PaymentAssetKindIdentifier,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
    VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES, build_interval_index_constructor_params,
    build_interval_index_receipt_params, build_interval_index_view,
};

/// Covers: IC-05@v3, XA-01@v2, BRANCH-INTERVAL-INDEX-ENCODE-NONZERO-GENESIS-REFUSAL, BRANCH-INTERVAL-INDEX-ENCODE-ZERO-POST-GENESIS-REFUSAL, BRANCH-INTERVAL-INDEX-ENCODE-VALID@v2, BRANCH-INTERVAL-INDEX-DECODE-FORM-MISMATCH, BRANCH-INTERVAL-INDEX-DECODE-EMPTY-ENCODING, BRANCH-INTERVAL-INDEX-DECODE-UNSUPPORTED-VERSION, BRANCH-INTERVAL-INDEX-DECODE-CODEC-REFUSAL@v2, BRANCH-INTERVAL-INDEX-DECODE-NONZERO-GENESIS-REFUSAL@v2, BRANCH-INTERVAL-INDEX-DECODE-ZERO-POST-GENESIS-REFUSAL@v2, BRANCH-INTERVAL-INDEX-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: IntervalIndex enforces GenesisZero (interval == 0) and PostGenesisPositive (interval >= 1) on encode and decode, refuses empty and unsupported-version encodings, rejects dirty upper 24-byte padding on Uint64 words, refuses form mismatches, and round-trips all three interval forms.
/// Arrange: invalid (GenesisZero, 5) and (PostGenesisPositive, 0) constructor params and raw V1 ABI words, empty/bad-version wrappers, dirty upper-padded 32B word, and valid boundary intervals across GenesisZero, PostGenesisPositive, and UnconstrainedU64.
/// Act: invoke IntervalIndex::try_new, form_descriptor, and decode_receipt across all branches.
/// Assert: refusals return exact NonZeroGenesisInterval, ZeroPostGenesisInterval, IntervalIndexFormMismatch, EmptyProductEncoding, UnsupportedEncodingVersion, or CanonicalCodec(NonCanonicalEncoding), and valid intervals round-trip cleanly.
#[test]
fn interval_index_enforces_genesis_and_post_genesis_bounds_canonical_uint64_padding_and_round_trip()
{
    // Arrange
    let bad_genesis =
        build_interval_index_constructor_params(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(5),
            })),
        });
    let bad_post =
        build_interval_index_constructor_params(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(0),
            })),
        });

    let empty_interval = IntervalIndex {
        form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
        encoding: Vec::new(),
    };
    let bad_ver_interval = IntervalIndex {
        form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
        encoding: vec![4_u8; VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES],
    };
    let mut dirty_upper_word = [0_u8; 32];
    dirty_upper_word[0] = 1_u8;
    let dirty_interval = IntervalIndex {
        form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
        encoding: prepend_v1_tag(dirty_upper_word.to_vec()),
    };
    let mut non_zero_word = [0_u8; 32];
    non_zero_word[31] = 9_u8;
    let raw_nonzero_genesis = IntervalIndex {
        form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
        encoding: prepend_v1_tag(non_zero_word.to_vec()),
    };
    let raw_zero_post = IntervalIndex {
        form_descriptor: IntervalIndexFormDescriptor::PostGenesisPositive,
        encoding: prepend_v1_tag(vec![0_u8; 32]),
    };

    // Act
    let genesis_ok = IntervalIndex::try_new(build_interval_index_constructor_params(
        IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(0),
            })),
        },
    ))
    .expect("valid genesis interval");
    let post_max_ok = IntervalIndex::try_new(build_interval_index_constructor_params(
        IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(u64::MAX),
            })),
        },
    ))
    .expect("valid post-genesis max interval");
    let unconstrained_zero_ok = IntervalIndex::try_new(build_interval_index_constructor_params(
        IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(0),
            })),
        },
    ))
    .expect("valid unconstrained zero interval");
    let genesis_receipt =
        build_interval_index_receipt_params(IntervalIndexReceiptParamsOverrides {
            accepted_form: Some(IntervalIndexFormDescriptor::GenesisZero),
        });

    // Assert
    assert_eq!(
        IntervalIndex::try_new(bad_genesis),
        Err(DeploymentIdentityError::NonZeroGenesisInterval { actual_interval: 5 })
    );
    assert_eq!(
        IntervalIndex::try_new(bad_post),
        Err(DeploymentIdentityError::ZeroPostGenesisInterval)
    );
    assert_eq!(
        genesis_ok.form_descriptor(),
        IntervalIndexFormDescriptor::GenesisZero
    );
    let mut expected_genesis_wire = vec![DeploymentIdentityEncodingVersion::V1.wire_code()];
    expected_genesis_wire.extend_from_slice(&[0_u8; 32]);
    assert_eq!(genesis_ok.encoding, expected_genesis_wire);

    assert_eq!(
        genesis_ok.decode_receipt(build_interval_index_receipt_params(
            IntervalIndexReceiptParamsOverrides {
                accepted_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            }
        )),
        Err(DeploymentIdentityError::IntervalIndexFormMismatch {
            expected_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            actual_form: IntervalIndexFormDescriptor::GenesisZero,
        })
    );
    assert_eq!(
        empty_interval.decode_receipt(genesis_receipt),
        Err(DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        bad_ver_interval.decode_receipt(genesis_receipt),
        Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 4 })
    );
    assert_eq!(
        dirty_interval.decode_receipt(genesis_receipt),
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::NonCanonicalEncoding {
                index: 0,
                kind: FieldKind::Uint64,
            }
        ))
    );
    assert_eq!(
        raw_nonzero_genesis.decode_receipt(genesis_receipt),
        Err(DeploymentIdentityError::NonZeroGenesisInterval { actual_interval: 9 })
    );
    assert_eq!(
        raw_zero_post.decode_receipt(build_interval_index_receipt_params(
            IntervalIndexReceiptParamsOverrides {
                accepted_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            }
        )),
        Err(DeploymentIdentityError::ZeroPostGenesisInterval)
    );
    assert_eq!(
        genesis_ok.decode_receipt(genesis_receipt),
        Ok(IntervalIndexView { interval: 0 })
    );
    assert_eq!(
        post_max_ok.decode_receipt(build_interval_index_receipt_params(
            IntervalIndexReceiptParamsOverrides {
                accepted_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            }
        )),
        Ok(IntervalIndexView { interval: u64::MAX })
    );
    assert_eq!(
        unconstrained_zero_ok.decode_receipt(build_interval_index_receipt_params(
            IntervalIndexReceiptParamsOverrides {
                accepted_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
            }
        )),
        Ok(IntervalIndexView { interval: 0 })
    );
} // interval_index_enforces_genesis_and_post_genesis_bounds_canonical_uint64_padding_and_round_trip

fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

/// Covers: IC-05@v3, FF-04, LC-04@v2, LC-10@v2, LI-01@v2, XA-01@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE@v2, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: Display on every DeploymentIdentityError variant renders secret-free diagnostics using canonical identifier spellings, wire codes, lengths, or inner error messages without echoing raw payload or secret bytes, and Error::source delegates exclusively on CanonicalCodec, SecretWrapper, and SingleUseWrapper.
/// Arrange: all 30 DeploymentIdentityError variants including UnknownIdentifierName populated with sensitive sentinel "SECRET_TOKEN_DO_NOT_ECHO".
/// Act: format each variant via std::fmt::Display and inspect std::error::Error::source across all 30 variants.
/// Assert: DeploymentIdentityError implements Error + Send + Sync + 'static, every formatted message is non-empty, UnknownIdentifierName reports byte length 24 without echoing "SECRET_TOKEN_DO_NOT_ECHO", and source() downcasts on the 3 callee variants while returning None on all 27 local variants.
#[test]
fn deployment_identity_error_display_is_secret_free_and_thread_safe_across_all_thirty_variants() {
    // Arrange
    assert_send_sync_static_error::<DeploymentIdentityError>();
    let secret_sentinel = "SECRET_TOKEN_DO_NOT_ECHO";
    let expected_codec_err = CanonicalCodecError::TrailingBytes { trailing_bytes: 32 };
    let expected_secret_err = SecretWrapperError::EmptyDigestKey;
    let expected_su_err = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let variants = vec![
        DeploymentIdentityError::CanonicalCodec(expected_codec_err.clone()),
        DeploymentIdentityError::SecretWrapper(expected_secret_err),
        DeploymentIdentityError::SingleUseWrapper(expected_su_err),
        DeploymentIdentityError::EmptyProductEncoding,
        DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 9 },
        DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::SettlementTier,
            unrecognized_name: secret_sentinel.to_owned(),
        },
        DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::PaymentAssetKind,
            wire_code: 99,
        },
        DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
            attempted_tier: SettlementTierIdentifier::Included,
        },
        DeploymentIdentityError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        },
        DeploymentIdentityError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: usize::MAX,
        },
        DeploymentIdentityError::ZeroDeploymentId,
        DeploymentIdentityError::ZeroCompatibilitySuiteId,
        DeploymentIdentityError::ZeroParameterSetDigest,
        DeploymentIdentityError::PrincipalIdFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        DeploymentIdentityError::ZeroPrincipalId {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        },
        DeploymentIdentityError::EntitlementIdFormMismatch {
            expected_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        },
        DeploymentIdentityError::ZeroEntitlementId {
            form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
        },
        DeploymentIdentityError::IntervalIndexFormMismatch {
            expected_form: IntervalIndexFormDescriptor::GenesisZero,
            actual_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        },
        DeploymentIdentityError::NonZeroGenesisInterval { actual_interval: 9 },
        DeploymentIdentityError::ZeroPostGenesisInterval,
        DeploymentIdentityError::PaymentAssetIdFormMismatch {
            expected_form: PaymentAssetIdFormDescriptor::Digest,
            actual_form: PaymentAssetIdFormDescriptor::Caip19Native,
        },
        DeploymentIdentityError::PaymentAssetKindMismatch {
            expected_kind: PaymentAssetKindIdentifier::Native,
            actual_kind: PaymentAssetKindIdentifier::ContractAsset,
        },
        DeploymentIdentityError::ZeroPaymentAssetId,
        DeploymentIdentityError::InvalidCaip19AssetType { byte_length: 10 },
        DeploymentIdentityError::ContentTermsFormMismatch {
            expected_form: ContentTermsFormDescriptor::RightsHolder,
            actual_form: ContentTermsFormDescriptor::ProjectPackage,
        },
        DeploymentIdentityError::ContentTermsPolicyMismatch {
            expected_policy: ContentTermsPolicyIdentifier::ProjectPackage,
            actual_policy: ContentTermsPolicyIdentifier::RightsHolder,
        },
        DeploymentIdentityError::InvalidLicenseIdentifier { byte_length: 0 },
        DeploymentIdentityError::ZeroContentTermsDigest,
        DeploymentIdentityError::InvalidContentTermsText { byte_length: 4 },
        DeploymentIdentityError::ProjectContentTermsMissingObligations {
            obligates_entitlement_for_use: true,
            obligates_license_per_distributed_copy: false,
        },
    ];

    // Act
    let rendered: Vec<String> = variants.iter().map(ToString::to_string).collect();

    // Assert
    assert_eq!(rendered.len(), 30);
    for msg in &rendered {
        assert!(!msg.is_empty());
        assert!(!msg.contains(secret_sentinel));
    }
    assert!(rendered[5].contains("settlement_tier"));
    assert!(rendered[5].contains("24"));
    assert_eq!(
        variants[0]
            .source()
            .and_then(|s| s.downcast_ref::<CanonicalCodecError>()),
        Some(&expected_codec_err)
    );
    assert_eq!(
        variants[1]
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&expected_secret_err)
    );
    assert_eq!(
        variants[2]
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_su_err)
    );
    for local_variant in &variants[3..] {
        assert!(local_variant.source().is_none());
    }
} // deployment_identity_error_display_is_secret_free_and_thread_safe_across_all_thirty_variants
