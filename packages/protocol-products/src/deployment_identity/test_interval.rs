//! Unit tests for `IntervalIndex` form encoder and receipt decoder and secret-free `DeploymentIdentityError` rendering.

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use canonical_codec::field_frame::{CanonicalCodecError, FieldKind};

use super::{
    ContentTermsFormDescriptor, ContentTermsPolicyIdentifier, DeploymentIdentityDomain,
    DeploymentIdentityError, EntitlementIdFormDescriptor, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    IntervalIndexReceiptParamsOverrides, IntervalIndexView, IntervalIndexViewOverrides,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PaymentAssetIdFormDescriptor, PaymentAssetKindIdentifier,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_interval_index_constructor_params,
    build_interval_index_receipt_params, build_interval_index_view,
};

/// Covers: IC-05, XA-01, BRANCH-INTERVAL-INDEX-ENCODE-NONZERO-GENESIS-REFUSAL, BRANCH-INTERVAL-INDEX-ENCODE-ZERO-POST-GENESIS-REFUSAL, BRANCH-INTERVAL-INDEX-ENCODE-VALID, BRANCH-INTERVAL-INDEX-DECODE-FORM-MISMATCH, BRANCH-INTERVAL-INDEX-DECODE-CODEC-REFUSAL, BRANCH-INTERVAL-INDEX-DECODE-NONZERO-GENESIS-REFUSAL, BRANCH-INTERVAL-INDEX-DECODE-ZERO-POST-GENESIS-REFUSAL, BRANCH-INTERVAL-INDEX-DECODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: IntervalIndex enforces GenesisZero (interval == 0) and PostGenesisPositive (interval >= 1) on encode and decode, rejects dirty upper 24-byte padding on Uint64 words, refuses form mismatches, and round-trips all three interval forms.
/// Arrange: invalid (GenesisZero, 5) and (PostGenesisPositive, 0) constructor params and raw ABI words, dirty upper-padded 32B word, and valid boundary intervals across GenesisZero, PostGenesisPositive, and UnconstrainedU64.
/// Act: invoke IntervalIndex::try_new, form_descriptor, and decode_receipt across all branches.
/// Assert: refusals return exact NonZeroGenesisInterval, ZeroPostGenesisInterval, IntervalIndexFormMismatch, or CanonicalCodec(NonCanonicalEncoding), and valid intervals round-trip cleanly.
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

    let mut dirty_upper_word = [0_u8; 32];
    dirty_upper_word[0] = 1_u8;
    let dirty_interval = IntervalIndex {
        form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
        encoding: dirty_upper_word.to_vec(),
    };
    let mut non_zero_word = [0_u8; 32];
    non_zero_word[31] = 9_u8;
    let raw_nonzero_genesis = IntervalIndex {
        form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
        encoding: non_zero_word.to_vec(),
    };
    let raw_zero_post = IntervalIndex {
        form_descriptor: IntervalIndexFormDescriptor::PostGenesisPositive,
        encoding: vec![0_u8; 32],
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
    assert_eq!(genesis_ok.encoding, vec![0_u8; 32]);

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
        dirty_interval.decode_receipt(build_interval_index_receipt_params(
            IntervalIndexReceiptParamsOverrides {
                accepted_form: Some(IntervalIndexFormDescriptor::GenesisZero),
            }
        )),
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::NonCanonicalEncoding {
                index: 0,
                kind: FieldKind::Uint64,
            }
        ))
    );
    assert_eq!(
        raw_nonzero_genesis.decode_receipt(build_interval_index_receipt_params(
            IntervalIndexReceiptParamsOverrides {
                accepted_form: Some(IntervalIndexFormDescriptor::GenesisZero),
            }
        )),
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
        genesis_ok.decode_receipt(build_interval_index_receipt_params(
            IntervalIndexReceiptParamsOverrides {
                accepted_form: Some(IntervalIndexFormDescriptor::GenesisZero),
            }
        )),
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

/// Covers: IC-05, LC-04, LC-10, LI-01, XA-01, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display on every DeploymentIdentityError variant renders secret-free diagnostics using canonical identifier spellings, wire codes, lengths, or inner error messages without echoing raw payload or secret bytes.
/// Arrange: all 26 DeploymentIdentityError variants including UnknownIdentifierName populated with sensitive sentinel "SECRET_TOKEN_DO_NOT_ECHO".
/// Act: format each variant via std::fmt::Display and inspect std::error::Error::source on callee variants.
/// Assert: DeploymentIdentityError implements Error + Send + Sync + 'static, every formatted message is non-empty, UnknownIdentifierName reports byte length 24 without echoing "SECRET_TOKEN_DO_NOT_ECHO", and CanonicalCodec/SecretWrapper expose inner sources.
#[test]
fn deployment_identity_error_display_is_secret_free_and_thread_safe_across_all_twenty_six_variants()
{
    // Arrange
    assert_send_sync_static_error::<DeploymentIdentityError>();
    let secret_sentinel = "SECRET_TOKEN_DO_NOT_ECHO";
    let variants = vec![
        DeploymentIdentityError::CanonicalCodec(CanonicalCodecError::TrailingBytes {
            trailing_bytes: 32,
        }),
        DeploymentIdentityError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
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
            expected_form: PaymentAssetIdFormDescriptor::DigestBytes64,
            actual_form: PaymentAssetIdFormDescriptor::Caip19NativeBytes64,
        },
        DeploymentIdentityError::PaymentAssetKindMismatch {
            expected_kind: PaymentAssetKindIdentifier::Native,
            actual_kind: PaymentAssetKindIdentifier::ContractAsset,
        },
        DeploymentIdentityError::ZeroPaymentAssetId,
        DeploymentIdentityError::InvalidCaip19AssetType { byte_length: 10 },
        DeploymentIdentityError::ContentTermsFormMismatch {
            expected_form: ContentTermsFormDescriptor::RightsHolderTerms,
            actual_form: ContentTermsFormDescriptor::ProjectPackageTerms,
        },
        DeploymentIdentityError::ContentTermsPolicyMismatch {
            expected_policy: ContentTermsPolicyIdentifier::ProjectPackageTerms,
            actual_policy: ContentTermsPolicyIdentifier::RightsHolderTerms,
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
    assert_eq!(rendered.len(), 26);
    for msg in &rendered {
        assert!(!msg.is_empty());
        assert!(!msg.contains(secret_sentinel));
    }
    assert!(rendered[2].contains("settlement_tier"));
    assert!(rendered[2].contains("24"));
    assert!(variants[0].source().is_some());
    assert!(variants[1].source().is_some());
    assert!(variants[2].source().is_none());
} // deployment_identity_error_display_is_secret_free_and_thread_safe_across_all_twenty_six_variants
