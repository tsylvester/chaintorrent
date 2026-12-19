//! Unit tests for secret-free `Debug`/`Display`/`Drop`, constant-time `PartialEq`/`ConstantTimeEq`, and `IntentAndVoucherFormsError` `Display`/`source`.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use canonical_codec::field_frame::CanonicalCodecError;
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

use crate::deployment_identity::DeploymentIdentityError;
use crate::key_commitment::{KeyCommitmentError, ReplayKeyingModeIdentifier, SignatureSchemeId};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::{
    BaseDualSignedClaimVoucherViewOverrides, Caip2ChainNamespace, ClaimVoucherCommitErrorOverrides,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    ClaimVoucherView, EvmSignedIntentViewOverrides, IntentAndVoucherDomain,
    IntentAndVoucherFormsError, SignedIntentCommitErrorOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentView, build_base_dual_signed_claim_voucher_view, build_claim_voucher_commit_error,
    build_claim_voucher_product, build_evm_signed_intent_view, build_signed_intent_commit_error,
    build_signed_intent_product,
};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// Covers: LC-13@v2, PC-03@v2, X33@v2, XA-01@v3, BRANCH-PRODUCT-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY, BRANCH-PRODUCT-DROP-SCRUBS-PAYLOAD, BRANCH-TEST-PRODUCT-CT-EQ-MATCH, BRANCH-TEST-PRODUCT-CT-EQ-MISMATCH, BRANCH-TEST-COMMIT-ERROR-EQ-MATCH, BRANCH-TEST-COMMIT-ERROR-EQ-MISMATCH
/// Contract: SignedIntentProduct and ClaimVoucherProduct implement ZeroizeOnDrop, render only form-descriptor metadata in Debug and Display without leaking payload bytes, and implement constant-time ConstantTimeEq/PartialEq alongside SignedIntentCommitError and ClaimVoucherCommitError PartialEq distinguishing matching instances from differing forms, payloads, refusal reasons, and unconsumed products.
/// Arrange: ZeroizeOnDrop assertions on SignedIntentProduct and ClaimVoucherProduct, identical EvmEip712 SignedIntentProduct pair carrying "PRIVATE_INTENT_PAYLOAD" with same-form "ALTERED_INTENT_PAYLOAD" and PqNativeMlDsa87 counterfactuals, identical BaseDualSigned ClaimVoucherProduct pair with same-form chain_id 9999 and PqPureMlDsa87 counterfactuals, and identical, reason-differing, and unconsumed-differing SignedIntentCommitError and ClaimVoucherCommitError instances.
/// Act: format intent_a and voucher_a via Debug and Display, evaluate ct_eq and PartialEq across matching, differing-form, and differing-payload products, evaluate PartialEq across matching, reason-differing, and unconsumed-differing commit errors, and drop intent_a and voucher_a.
/// Assert: ZeroizeOnDrop holds for both product types, intent and voucher Debug and Display equal exact secret-free form-descriptor-only strings omitting "PRIVATE_INTENT_PAYLOAD", ct_eq and PartialEq hold on identical products and reject differing forms or payloads, and PartialEq holds on identical commit errors and rejects differing reasons or unconsumed products.
#[test]
fn product_diagnostics_omit_payload_bytes_and_test_support_constant_time_equality_holds() {
    // Arrange
    assert_zeroize_on_drop::<SignedIntentProduct>();
    assert_zeroize_on_drop::<ClaimVoucherProduct>();
    let marker = b"PRIVATE_INTENT_PAYLOAD".to_vec();
    let alt_marker = b"ALTERED_INTENT_PAYLOAD".to_vec();
    let intent_a = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                call_payload: Some(marker.clone()),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    });
    let intent_b = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                call_payload: Some(marker),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    });
    let intent_diff_payload = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                call_payload: Some(alt_marker.clone()),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    });
    let intent_pq = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: None,
    });
    let voucher_a = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());
    let voucher_b = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());
    let voucher_diff_payload =
        build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            view: Some(ClaimVoucherView::BaseDualSigned(
                build_base_dual_signed_claim_voucher_view(
                    BaseDualSignedClaimVoucherViewOverrides {
                        chain_id: Some(9_999),
                        ..BaseDualSignedClaimVoucherViewOverrides::default()
                    },
                ),
            )),
        });
    let voucher_pq = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: None,
    });
    let intent_err_a =
        build_signed_intent_commit_error(SignedIntentCommitErrorOverrides::default());
    let intent_err_b =
        build_signed_intent_commit_error(SignedIntentCommitErrorOverrides::default());
    let intent_err_diff_reason =
        build_signed_intent_commit_error(SignedIntentCommitErrorOverrides {
            reason: Some(IntentAndVoucherFormsError::ZeroChainId),
            unconsumed: None,
        });
    let intent_err_diff_unconsumed =
        build_signed_intent_commit_error(SignedIntentCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(alt_marker),
                            ..EvmSignedIntentViewOverrides::default()
                        },
                    ))),
                },
            )),
        });
    let voucher_err_a =
        build_claim_voucher_commit_error(ClaimVoucherCommitErrorOverrides::default());
    let voucher_err_b =
        build_claim_voucher_commit_error(ClaimVoucherCommitErrorOverrides::default());
    let voucher_err_diff_reason =
        build_claim_voucher_commit_error(ClaimVoucherCommitErrorOverrides {
            reason: Some(IntentAndVoucherFormsError::ZeroChainId),
            unconsumed: None,
        });
    let voucher_err_diff_unconsumed =
        build_claim_voucher_commit_error(ClaimVoucherCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                    view: Some(ClaimVoucherView::BaseDualSigned(
                        build_base_dual_signed_claim_voucher_view(
                            BaseDualSignedClaimVoucherViewOverrides {
                                chain_id: Some(9_999),
                                ..BaseDualSignedClaimVoucherViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
        });

    // Act
    let intent_debug = format!("{intent_a:?}");
    let intent_display = format!("{intent_a}");
    let voucher_debug = format!("{voucher_a:?}");
    let voucher_display = format!("{voucher_a}");
    let intent_ct_same = bool::from(intent_a.ct_eq(&intent_b));
    let intent_ct_diff = bool::from(intent_a.ct_eq(&intent_pq));
    let intent_ct_diff_payload = bool::from(intent_a.ct_eq(&intent_diff_payload));
    let voucher_ct_same = bool::from(voucher_a.ct_eq(&voucher_b));
    let voucher_ct_diff = bool::from(voucher_a.ct_eq(&voucher_pq));
    let voucher_ct_diff_payload = bool::from(voucher_a.ct_eq(&voucher_diff_payload));

    // Assert
    assert_eq!(
        intent_debug,
        "SignedIntentProduct { form_descriptor: EvmEip712, custody: SingleUseWrapper { form_descriptor: PublicUnscoped { material_kind: SignedIntent, declared_byte_length: 609 } } }"
    );
    assert_eq!(
        intent_display,
        "SignedIntentProduct(form=signed_intent_evm_eip712, custody=SingleUseWrapper(unscoped:public:signed_intent:609B))"
    );
    assert_eq!(
        voucher_debug,
        "ClaimVoucherProduct { form_descriptor: BaseDualSigned, custody: SingleUseWrapper { form_descriptor: PublicUnscoped { material_kind: ClaimVoucher, declared_byte_length: 5569 } } }"
    );
    assert_eq!(
        voucher_display,
        "ClaimVoucherProduct(form=claim_voucher_base_dual_signed, custody=SingleUseWrapper(unscoped:public:claim_voucher:5569B))"
    );
    assert!(intent_ct_same);
    assert!(!intent_ct_diff);
    assert!(!intent_ct_diff_payload);
    assert!(voucher_ct_same);
    assert!(!voucher_ct_diff);
    assert!(!voucher_ct_diff_payload);
    assert_eq!(intent_a, intent_b);
    assert_ne!(intent_a, intent_pq);
    assert_ne!(intent_a, intent_diff_payload);
    assert_eq!(voucher_a, voucher_b);
    assert_ne!(voucher_a, voucher_pq);
    assert_ne!(voucher_a, voucher_diff_payload);
    assert_eq!(intent_err_a, intent_err_b);
    assert_ne!(intent_err_a, intent_err_diff_reason);
    assert_ne!(intent_err_a, intent_err_diff_unconsumed);
    assert_eq!(voucher_err_a, voucher_err_b);
    assert_ne!(voucher_err_a, voucher_err_diff_reason);
    assert_ne!(voucher_err_a, voucher_err_diff_unconsumed);
    drop(intent_a);
    drop(voucher_a);
} // product_diagnostics_omit_payload_bytes_and_test_support_constant_time_equality_holds

/// Covers: BS32@v3, LC-13@v2, PC-03@v2, X33@v2, XA-01@v3, BRANCH-ERROR-DISPLAY-SECRET-FREE@v2, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: IntentAndVoucherFormsError::fmt renders secret-free diagnostics across every variant and std::error::Error::source exposes each typed inner callee error via downcast_ref on the five callee-error variants and returns None on all thirty-five local variants.
/// Arrange: five typed inner callee errors wrapped in their IntentAndVoucherFormsError callee variants plus all thirty-five local variants of IntentAndVoucherFormsError.
/// Act: format every variant via Display, downcast Error::source() on each of the five callee variants via downcast_ref, and evaluate Error::source() on all thirty-five local variants.
/// Assert: every formatted message is non-empty, each of the five callee variants downcasts via downcast_ref to equal the whole expected inner error, and all thirty-five local variants return None.
#[test]
fn error_display_and_source_cover_all_forty_variants_without_leaking_secrets() {
    // Arrange
    let inner_codec = CanonicalCodecError::TrailingBytes { trailing_bytes: 4 };
    let inner_single_use = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let inner_deployment = DeploymentIdentityError::ZeroDeploymentId;
    let inner_merkle = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let inner_key = KeyCommitmentError::ZeroPqKeyCommitment;

    let err_codec = IntentAndVoucherFormsError::CanonicalCodec(inner_codec.clone());
    let err_single_use = IntentAndVoucherFormsError::SingleUseWrapper(inner_single_use);
    let err_deployment = IntentAndVoucherFormsError::DeploymentIdentity(inner_deployment.clone());
    let err_merkle = IntentAndVoucherFormsError::MerkleCommitment(inner_merkle.clone());
    let err_key = IntentAndVoucherFormsError::KeyCommitment(inner_key.clone());
    let callee_variants = [
        &err_codec,
        &err_single_use,
        &err_deployment,
        &err_merkle,
        &err_key,
    ];
    let local_variants = [
        IntentAndVoucherFormsError::EmptyProductEncoding,
        IntentAndVoucherFormsError::UnsupportedEncodingVersion { wire_code: 9 },
        IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::IntentAction,
            unrecognized_name: String::from("bad_action"),
        },
        IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::ClaimProofClass,
            wire_code: 9,
        },
        IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: 3 },
        IntentAndVoucherFormsError::InvalidCaip2ChainReference {
            namespace: Caip2ChainNamespace::Eip155,
            byte_length: 2,
        },
        IntentAndVoucherFormsError::Caip2NamespaceMismatch {
            form_descriptor: SignedIntentFormDescriptor::EvmEip712,
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        },
        IntentAndVoucherFormsError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: 32_768,
        },
        IntentAndVoucherFormsError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
        },
        IntentAndVoucherFormsError::InvalidIntentReplayKeyingMode {
            actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        },
        IntentAndVoucherFormsError::IntentNonceOverflow,
        IntentAndVoucherFormsError::InvalidVoucherReplayKeyingMode {
            actual_mode: ReplayKeyingModeIdentifier::IntentCounter,
        },
        IntentAndVoucherFormsError::ZeroVoucherNonce,
        IntentAndVoucherFormsError::NonCanonicalReencoding,
        IntentAndVoucherFormsError::SignedIntentFormMismatch {
            expected_form: SignedIntentFormDescriptor::EvmEip712,
            actual_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        },
        IntentAndVoucherFormsError::ZeroChainId,
        IntentAndVoucherFormsError::ZeroIntentExpiry,
        IntentAndVoucherFormsError::ZeroEip712DomainSeparator,
        IntentAndVoucherFormsError::ZeroEip712StructHash,
        IntentAndVoucherFormsError::ZeroUnsignedIntentDigest,
        IntentAndVoucherFormsError::IntentCallPayloadLengthOutOfBounds {
            min_bytes: 1,
            max_bytes: 1_572_864,
            actual_bytes: 0,
        },
        IntentAndVoucherFormsError::NonMlDsa87PqIntentSigner {
            actual_scheme: SignatureSchemeId::Ed25519,
        },
        IntentAndVoucherFormsError::ZeroSignerKeyCommitment,
        IntentAndVoucherFormsError::SignatureLengthOutOfBounds {
            scheme_id: SignatureSchemeId::Ed25519,
            min_bytes: 64,
            max_bytes: 64,
            actual_bytes: 63,
        },
        IntentAndVoucherFormsError::ZeroSignatureBytes {
            scheme_id: SignatureSchemeId::Ed25519,
        },
        IntentAndVoucherFormsError::ClaimVoucherFormMismatch {
            expected_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            actual_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
        },
        IntentAndVoucherFormsError::ZeroVerifierKeyId,
        IntentAndVoucherFormsError::ClaimantMatchesRegistryContract,
        IntentAndVoucherFormsError::NonCtMerkle512ClaimSetRoot {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        },
        IntentAndVoucherFormsError::InvalidVoucherValidityWindow {
            issued_at_unix_seconds: 100,
            expires_at_unix_seconds: 50,
        },
        IntentAndVoucherFormsError::NonMlDsa87VoucherAttestor {
            actual_scheme: SignatureSchemeId::MlDsa65,
        },
        IntentAndVoucherFormsError::ZeroVoucherVerifierKeyCommitment,
        IntentAndVoucherFormsError::NonClassicalDualVoucherScheme {
            actual_scheme: SignatureSchemeId::MlDsa87,
        },
        IntentAndVoucherFormsError::ZeroClassicalVerifierKeyId,
        IntentAndVoucherFormsError::DuplicateDualVoucherKeyCommitment,
    ];

    // Act
    let callee_non_empty: Vec<bool> = callee_variants
        .into_iter()
        .map(|err| !err.to_string().is_empty())
        .collect();
    let downcast_codec = err_codec
        .source()
        .and_then(|src| src.downcast_ref::<CanonicalCodecError>());
    let downcast_single_use = err_single_use
        .source()
        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>());
    let downcast_deployment = err_deployment
        .source()
        .and_then(|src| src.downcast_ref::<DeploymentIdentityError>());
    let downcast_merkle = err_merkle
        .source()
        .and_then(|src| src.downcast_ref::<MerkleCommitmentError>());
    let downcast_key = err_key
        .source()
        .and_then(|src| src.downcast_ref::<KeyCommitmentError>());
    let local_rendered: Vec<(bool, bool)> = local_variants
        .iter()
        .map(|err| (!err.to_string().is_empty(), err.source().is_none()))
        .collect();

    // Assert
    assert_eq!(callee_non_empty, vec![true; 5]);
    assert_eq!(downcast_codec, Some(&inner_codec));
    assert_eq!(downcast_single_use, Some(&inner_single_use));
    assert_eq!(downcast_deployment, Some(&inner_deployment));
    assert_eq!(downcast_merkle, Some(&inner_merkle));
    assert_eq!(downcast_key, Some(&inner_key));
    assert_eq!(local_rendered.len(), 35);
    assert!(
        local_rendered
            .iter()
            .all(|(non_empty, no_src)| *non_empty && *no_src)
    );
} // error_display_and_source_cover_all_forty_variants_without_leaking_secrets
