//! Unit tests for move-only custody, single-use commit and pre-effect move recovery, and domain-separated `keyed_digest`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParamsOverrides, MAX_DIGEST_KEY_BYTE_LENGTH,
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_keyed_digest_params, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_commit_params,
    build_single_use_commit_receipt, build_single_use_wrapper,
};

use crate::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES;

use super::mock_malformed::{wrap_malformed_claim_voucher, wrap_malformed_signed_intent};
use super::products_custody::checked_digest_context_dimensions;
use super::{
    ClaimVoucherCommitErrorOverrides, ClaimVoucherConstructorParamsOverrides,
    ClaimVoucherFormDescriptor, ClaimVoucherProductOverrides, EvmSignedIntentViewOverrides,
    INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION, IntentAndVoucherFormsError,
    IntentVoucherKeyedDigestParamsOverrides, SignedIntentCommitErrorOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentProductOverrides, SignedIntentView, build_claim_voucher_commit_error,
    build_claim_voucher_product, build_claim_voucher_product_from_custody,
    build_evm_signed_intent_view, build_intent_voucher_keyed_digest_params,
    build_signed_intent_commit_error, build_signed_intent_product,
    build_signed_intent_product_from_custody,
};

/// Covers: LC-13@v2, PC-03@v2, X33@v2, XA-01@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR, BRANCH-PRODUCT-EXPOSE-FOR-CUSTODY@v2, BRANCH-PRODUCT-EXPOSE-FOR-CUSTODY-REFUSED, BRANCH-PRODUCT-COMMIT-ADMITTED@v2, BRANCH-PRODUCT-COMMIT-REFUSED-WITH-RECOVERY@v2, BRANCH-PRODUCT-COMMIT-ERROR-INTO-UNCONSUMED, BRANCH-PRODUCT-COMMIT-ERROR-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY, BRANCH-PRODUCT-COMMIT-ERROR-SOURCE
/// Contract: SignedIntentProduct and ClaimVoucherProduct inspect form_descriptor and expose_for_custody by shared reference, refuse persistent custody exposure on MemoryOnly secret wrappers, refuse HolderAssistedGrantEmission with whole commit-error equality, reason() borrow, downcastable Error::source(), secret-free diagnostics, and constant-time-equal into_unconsumed move recovery, and commit under DurableStoreCustody and OutputEmission with exact SingleUseCommitReceipt values.
/// Arrange: built PublicUnscoped SignedIntentProduct carrying ASCII call-payload marker "SECRET_CALL_MARKER" and built ClaimVoucherProduct, MemoryOnly DecryptedCredential-wrapped SignedIntentProduct and ClaimVoucherProduct instances, alongside expected unconsumed baselines, commit errors, and SingleUseCommitReceipt values.
/// Act: read form_descriptor and expose_for_custody across PublicUnscoped and MemoryOnly products, attempt HolderAssistedGrantEmission commit, inspect reason(), format commit-error Debug/Display and downcast Error::source(), recover via into_unconsumed, and commit under DurableStoreCustody and OutputEmission.
/// Assert: form_descriptor returns EvmEip712 and BaseDualSigned, custody byte lengths match V1-prefixed canonical encodings (609 and 5569), MemoryOnly custody refuses expose_for_custody with MemoryOnlySecretPersistenceRefused, refused commit errors equal whole expected SignedIntentCommitError and ClaimVoucherCommitError with reason() and downcasted Error::source() equal to expected reason and exact secret-free Debug and Display strings, recovered products equal expected unconsumed baselines in constant time, and final commit receipts equal whole expected SingleUseCommitReceipt values.
#[test]
fn single_use_products_expose_custody_refuse_grant_commit_with_move_recovery_and_commit_once() {
    // Arrange
    let marker = b"SECRET_CALL_MARKER".to_vec();
    let expected_refusal_reason = IntentAndVoucherFormsError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );
    let mem_only_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 16,
    };
    let mem_only_intent = build_signed_intent_product_from_custody(SignedIntentProductOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        custody: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: mem_only_secret_form,
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(mem_only_secret_form),
                        secret_bytes: Some(vec![0xAA_u8; 16]),
                    },
                ))),
            },
        )),
    });
    let mem_only_voucher = build_claim_voucher_product_from_custody(ClaimVoucherProductOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
        custody: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: mem_only_secret_form,
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(mem_only_secret_form),
                        secret_bytes: Some(vec![0xBB_u8; 16]),
                    },
                ))),
            },
        )),
    });
    let expected_mem_only_err =
        IntentAndVoucherFormsError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        ));
    let intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                call_payload: Some(marker.clone()),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    });
    let expected_intent_in_err =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides {
                    call_payload: Some(marker.clone()),
                    ..EvmSignedIntentViewOverrides::default()
                },
            ))),
        });
    let expected_intent_unconsumed =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides {
                    call_payload: Some(marker),
                    ..EvmSignedIntentViewOverrides::default()
                },
            ))),
        });
    let expected_intent_refusal =
        build_signed_intent_commit_error(SignedIntentCommitErrorOverrides {
            reason: Some(expected_refusal_reason.clone()),
            unconsumed: Some(expected_intent_in_err),
        });
    let voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());
    let expected_voucher_unconsumed =
        build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());
    let expected_voucher_refusal =
        build_claim_voucher_commit_error(ClaimVoucherCommitErrorOverrides::default());
    let expected_intent_receipt =
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 609,
            }),
            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
        });
    let expected_voucher_receipt =
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 5_569,
            }),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        });

    // Act
    let intent_form = intent.form_descriptor();
    let voucher_form = voucher.form_descriptor();
    let intent_custody_len = intent.expose_for_custody().expect("intent custody").len();
    let voucher_custody_len = voucher.expose_for_custody().expect("voucher custody").len();
    let mem_only_intent_custody = mem_only_intent.expose_for_custody();
    let mem_only_voucher_custody = mem_only_voucher.expose_for_custody();

    let intent_refusal = intent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("unscoped signed intent refuses holder-assisted grant emission");
    let intent_reason_borrow = intent_refusal.reason().clone();
    let intent_err_debug = format!("{intent_refusal:?}");
    let intent_err_display = format!("{intent_refusal}");
    let intent_downcast_source = intent_refusal
        .source()
        .and_then(|src| src.downcast_ref::<IntentAndVoucherFormsError>())
        .cloned();

    let voucher_refusal = voucher
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("unscoped claim voucher refuses holder-assisted grant emission");
    let voucher_reason_borrow = voucher_refusal.reason().clone();
    let voucher_err_debug = format!("{voucher_refusal:?}");
    let voucher_err_display = format!("{voucher_refusal}");
    let voucher_downcast_source = voucher_refusal
        .source()
        .and_then(|src| src.downcast_ref::<IntentAndVoucherFormsError>())
        .cloned();

    // Assert
    assert_eq!(intent_form, SignedIntentFormDescriptor::EvmEip712);
    assert_eq!(voucher_form, ClaimVoucherFormDescriptor::BaseDualSigned);
    assert_eq!(intent_custody_len, 609);
    assert_eq!(voucher_custody_len, 5_569);
    assert_eq!(mem_only_intent_custody, Err(expected_mem_only_err.clone()));
    assert_eq!(mem_only_voucher_custody, Err(expected_mem_only_err));
    assert_eq!(intent_refusal, expected_intent_refusal);
    assert_eq!(voucher_refusal, expected_voucher_refusal);
    assert_eq!(intent_reason_borrow, expected_refusal_reason);
    assert_eq!(voucher_reason_borrow, expected_refusal_reason);
    assert_eq!(
        intent_downcast_source.as_ref(),
        Some(&expected_refusal_reason)
    );
    assert_eq!(
        voucher_downcast_source.as_ref(),
        Some(&expected_refusal_reason)
    );
    assert_eq!(
        intent_err_debug,
        "SignedIntentCommitError { reason: SingleUseWrapper(HolderAssistedGrantRefusedForScope { scope: Unscoped }), unconsumed: SignedIntentProduct { form_descriptor: EvmEip712, custody: SingleUseWrapper { form_descriptor: PublicUnscoped { material_kind: SignedIntent, declared_byte_length: 609 } } } }"
    );
    assert_eq!(
        intent_err_display,
        "signed-intent commit refused for signed_intent_evm_eip712: holder-assisted grant emission is refused for single-use scope unscoped"
    );
    assert_eq!(
        voucher_err_debug,
        "ClaimVoucherCommitError { reason: SingleUseWrapper(HolderAssistedGrantRefusedForScope { scope: Unscoped }), unconsumed: ClaimVoucherProduct { form_descriptor: BaseDualSigned, custody: SingleUseWrapper { form_descriptor: PublicUnscoped { material_kind: ClaimVoucher, declared_byte_length: 5569 } } } }"
    );
    assert_eq!(
        voucher_err_display,
        "claim-voucher commit refused for claim_voucher_base_dual_signed: holder-assisted grant emission is refused for single-use scope unscoped"
    );

    let recovered_intent = intent_refusal.into_unconsumed();
    assert_eq!(recovered_intent, expected_intent_unconsumed);
    let recovered_voucher = voucher_refusal.into_unconsumed();
    assert_eq!(recovered_voucher, expected_voucher_unconsumed);

    let intent_receipt = recovered_intent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect("recovered intent commits to durable store custody");
    let voucher_receipt = recovered_voucher
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("recovered voucher commits to output emission");
    assert_eq!(intent_receipt, expected_intent_receipt);
    assert_eq!(voucher_receipt, expected_voucher_receipt);
} // single_use_products_expose_custody_refuse_grant_commit_with_move_recovery_and_commit_once

/// Covers: LC-13@v2, PC-03@v2, X33@v2, XA-01@v2, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-WRAPPER-REFUSAL@v2, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS@v2
/// Contract: keyed_digest on SignedIntentProduct and ClaimVoucherProduct rejects context > MAX_PRODUCT_DIGEST_CONTEXT_BYTES, refuses overflowing transcript dimensions via checked u32::try_from and usize::checked_add, surfaces SingleUseWrapperError key-bound refusals unchanged, and produces deterministic 64-byte KMAC256 digests framing [product_kind_tag, form_descriptor.wire_code()] || context_len_u32.to_le_bytes() || context under INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION.
/// Arrange: built EvmEip712 and PqNativeMlDsa87 SignedIntentProduct instances, BaseDualSigned and PqPureMlDsa87 ClaimVoucherProduct instances, shared_raw_bytes ([0x5A; 64]) wrapped across all four forms alongside reference PublicUnscoped SingleUseWrapper instances with [1, 1] || len_le- and [2, 1] || len_le-prefixed contexts, valid digest key and context, 32768B and 32769B contexts, usize::MAX overflow context dimension, and empty/1025B digest keys.
/// Act: invoke checked_digest_context_dimensions(usize::MAX) and keyed_digest across oversized-context, invalid-key, 32768B max-context, repeated EvmEip712, all four built product/form pairs, and all four identical-payload wrapped forms plus their reference SingleUseWrapper baselines.
/// Assert: usize::MAX context returns DigestTranscriptLengthOverflow, 32769B context returns DigestContextExceedsMaximum, empty/1025B keys return EmptyDigestKey and DigestKeyExceedsMaximum inside SingleUseWrapper(SecretWrapper(...)), 32768B context emits a 64-byte digest, repeated EvmEip712 calls return equal digests, all four built product/form combinations yield 4 distinct digests, d_same_evm equals expected_same_evm and differs from d_same_pq, and d_same_dual equals expected_same_dual and differs from d_same_pq_v.
#[test]
fn product_keyed_digest_enforces_context_and_key_bounds_and_domain_separates_products_and_forms() {
    // Arrange
    let evm_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: None,
    });
    let pq_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: None,
    });
    let dual_voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
        view: None,
    });
    let pq_voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: None,
    });

    let valid_key = b"intent-voucher-kmac256-key";
    let valid_ctx = b"stage-idempotency-ctx";
    let max_ctx = vec![0xAA_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES];
    let over_ctx = vec![0xAA_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let over_key = vec![0xBB_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];

    let shared_raw_bytes = vec![0x5A_u8; 64];
    let same_bytes_evm = wrap_malformed_signed_intent(
        SignedIntentFormDescriptor::EvmEip712,
        shared_raw_bytes.clone(),
    );
    let same_bytes_pq = wrap_malformed_signed_intent(
        SignedIntentFormDescriptor::PqNativeMlDsa87,
        shared_raw_bytes.clone(),
    );
    let same_bytes_dual = wrap_malformed_claim_voucher(
        ClaimVoucherFormDescriptor::BaseDualSigned,
        shared_raw_bytes.clone(),
    );
    let same_bytes_pq_v = wrap_malformed_claim_voucher(
        ClaimVoucherFormDescriptor::PqPureMlDsa87,
        shared_raw_bytes.clone(),
    );
    let ref_intent_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: shared_raw_bytes.len(),
            }),
            material: Some(SingleUseMaterial::Public(shared_raw_bytes.clone())),
        });
    let ref_voucher_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: shared_raw_bytes.len(),
            }),
            material: Some(SingleUseMaterial::Public(shared_raw_bytes)),
        });
    let ctx_len_le = u32::try_from(valid_ctx.len())
        .expect("valid_ctx fits u32")
        .to_le_bytes();
    let mut expected_intent_ctx = vec![1_u8, 1_u8];
    expected_intent_ctx.extend_from_slice(&ctx_len_le);
    expected_intent_ctx.extend_from_slice(valid_ctx);
    let mut expected_voucher_ctx = vec![2_u8, 1_u8];
    expected_voucher_ctx.extend_from_slice(&ctx_len_le);
    expected_voucher_ctx.extend_from_slice(valid_ctx);

    // Act
    let overflow_dims_err = checked_digest_context_dimensions(usize::MAX);
    let over_ctx_err = evm_intent.keyed_digest(build_intent_voucher_keyed_digest_params(
        valid_key,
        &over_ctx,
        IntentVoucherKeyedDigestParamsOverrides,
    ));
    let empty_key_err = dual_voucher.keyed_digest(build_intent_voucher_keyed_digest_params(
        b"",
        valid_ctx,
        IntentVoucherKeyedDigestParamsOverrides,
    ));
    let over_key_err = pq_voucher.keyed_digest(build_intent_voucher_keyed_digest_params(
        &over_key,
        valid_ctx,
        IntentVoucherKeyedDigestParamsOverrides,
    ));
    let max_ctx_ok = evm_intent
        .keyed_digest(build_intent_voucher_keyed_digest_params(
            valid_key,
            &max_ctx,
            IntentVoucherKeyedDigestParamsOverrides,
        ))
        .expect("exact max context succeeds");

    let params = build_intent_voucher_keyed_digest_params(
        valid_key,
        valid_ctx,
        IntentVoucherKeyedDigestParamsOverrides,
    );
    let d_evm = evm_intent.keyed_digest(params).expect("evm digest");
    let d_evm_repeat = evm_intent.keyed_digest(params).expect("evm repeat");
    let d_pq_i = pq_intent.keyed_digest(params).expect("pq intent digest");
    let d_dual = dual_voucher.keyed_digest(params).expect("dual digest");
    let d_pq_v = pq_voucher.keyed_digest(params).expect("pq voucher digest");

    let d_same_evm = same_bytes_evm
        .keyed_digest(params)
        .expect("same bytes evm digest");
    let d_same_pq = same_bytes_pq
        .keyed_digest(params)
        .expect("same bytes pq intent digest");
    let d_same_dual = same_bytes_dual
        .keyed_digest(params)
        .expect("same bytes dual voucher digest");
    let d_same_pq_v = same_bytes_pq_v
        .keyed_digest(params)
        .expect("same bytes pq voucher digest");
    let expected_same_evm = ref_intent_wrapper
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            digest_key: Some(valid_key),
            customization: Some(INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION),
            context: Some(&expected_intent_ctx),
        }))
        .expect("reference intent wrapper digest");
    let expected_same_dual = ref_voucher_wrapper
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            digest_key: Some(valid_key),
            customization: Some(INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION),
            context: Some(&expected_voucher_ctx),
        }))
        .expect("reference voucher wrapper digest");

    // Assert
    assert_eq!(
        overflow_dims_err,
        Err(IntentAndVoucherFormsError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
        })
    );
    assert_eq!(
        over_ctx_err,
        Err(IntentAndVoucherFormsError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_err,
        Err(IntentAndVoucherFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
    assert_eq!(
        over_key_err,
        Err(IntentAndVoucherFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            })
        ))
    );
    assert_eq!(max_ctx_ok.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d_evm, d_evm_repeat);
    let distinct: BTreeSet<_> = [d_evm, d_pq_i, d_dual, d_pq_v].into_iter().collect();
    assert_eq!(distinct.len(), 4);
    assert_eq!(d_same_evm, expected_same_evm);
    assert_ne!(d_same_evm, d_same_pq);
    assert_eq!(d_same_dual, expected_same_dual);
    assert_ne!(d_same_dual, d_same_pq_v);
} // product_keyed_digest_enforces_context_and_key_bounds_and_domain_separates_products_and_forms
