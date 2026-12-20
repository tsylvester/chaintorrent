//! Unit tests for move-only FirewallPresenceNonce and FirewallPresenceNonceCommitError.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseCommitMode,
    SingleUseCommitParams, SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseScope,
    SingleUseWrapperError,
};
use subtle::ConstantTimeEq;

use super::interface::{
    FIREWALL_PRESENCE_NONCE_BYTES, FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FirewallActivePresenceForm,
    FirewallDeclarationError, FirewallPresenceNonce, FirewallPresenceSlotFormDescriptor,
};
use super::mock::{
    FirewallPresenceNonceCommitErrorOverrides, FirewallPresenceNonceConstructorParamsOverrides,
    build_firewall_presence_nonce, build_firewall_presence_nonce_commit_error,
    build_firewall_presence_nonce_constructor_params,
};

/// Covers: SI-19, BRANCH-PRESENCE-NONCE-TRY-NEW-ABSENT-FORM, BRANCH-PRESENCE-NONCE-TRY-NEW-WRAPPER-REFUSAL, BRANCH-PRESENCE-NONCE-TRY-NEW-ALL-ZERO, BRANCH-PRESENCE-NONCE-TRY-NEW-VALID
/// Contract: FirewallPresenceNonce::try_new refuses AbsentForReadOnlyQuery, wrong byte length (via SingleUseWrapper), and all-zero buffers, and admits nonzero 32- and 64-byte buffers with exact form accessors.
/// Arrange: absent-form, wrong-length, all-zero 32-byte, valid 32-byte, and valid 64-byte FirewallPresenceNonceConstructorParams.
/// Act: invoke FirewallPresenceNonce::try_new across all five inputs and inspect active_form, slot_form, and single_use_form_descriptor on valid values.
/// Assert: refusals return exact expected FirewallDeclarationError variants and valid nonces expose exact active_form, slot_form, and PublicUnscoped descriptors.
#[test]
fn presence_nonce_try_new_validates_form_length_and_nonzero_material() {
    // Arrange
    let absent_params = build_firewall_presence_nonce_constructor_params(
        FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery),
            nonce_bytes: Some(vec![0x11_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        },
    );
    let wrong_len_params = build_firewall_presence_nonce_constructor_params(
        FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0x22_u8; 16]),
        },
    );
    let all_zero_params = build_firewall_presence_nonce_constructor_params(
        FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        },
    );
    let valid_32_params = build_firewall_presence_nonce_constructor_params(
        FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0x33_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        },
    );
    let valid_64_params = build_firewall_presence_nonce_constructor_params(
        FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64),
            nonce_bytes: Some(vec![0x44_u8; FIREWALL_PRESENCE_NONCE_WIDE_BYTES]),
        },
    );

    // Act
    let absent_err = FirewallPresenceNonce::try_new(absent_params);
    let wrong_len_err = FirewallPresenceNonce::try_new(wrong_len_params);
    let all_zero_err = FirewallPresenceNonce::try_new(all_zero_params);
    let nonce_32 = FirewallPresenceNonce::try_new(valid_32_params).expect("32-byte nonce valid");
    let nonce_64 = FirewallPresenceNonce::try_new(valid_64_params).expect("64-byte nonce valid");

    // Assert
    assert_eq!(
        absent_err,
        Err(FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)
    );
    assert_eq!(
        wrong_len_err,
        Err(FirewallDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ByteLengthMismatch {
                declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
                actual_byte_length: 16,
            }
        ))
    );
    assert_eq!(
        all_zero_err,
        Err(FirewallDeclarationError::AllZeroPresenceNonce {
            declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
        })
    );
    assert_eq!(
        nonce_32.active_form(),
        FirewallActivePresenceForm::SingleUsePresenceNonce32
    );
    assert_eq!(
        nonce_32.slot_form(),
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32
    );
    assert_eq!(
        nonce_32.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
        }
    );
    assert_eq!(
        nonce_64.active_form(),
        FirewallActivePresenceForm::SingleUsePresenceNonce64
    );
    assert_eq!(
        nonce_64.slot_form(),
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64
    );
    assert_eq!(
        nonce_64.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: FIREWALL_PRESENCE_NONCE_WIDE_BYTES,
        }
    );
} // presence_nonce_try_new_validates_form_length_and_nonzero_material

/// Covers: SI-19, BRANCH-PRESENCE-NONCE-INSPECT-ABSENT-FORM, BRANCH-PRESENCE-NONCE-INSPECT-FORM-MISMATCH, BRANCH-PRESENCE-NONCE-INSPECT-VALID
/// Contract: inspect_for_receipt refuses AbsentForReadOnlyQuery and mismatched nonce widths without consuming self, and borrows exact bytes on a matching slot form.
/// Arrange: a 32-byte FirewallPresenceNonce built with distinct bytes.
/// Act: call inspect_for_receipt with AbsentForReadOnlyQuery, SingleUsePresenceNonce64, and SingleUsePresenceNonce32 in sequence.
/// Assert: absent returns AbsentPresenceFormCarriesNoNonce, 64-byte returns SingleUseWrapper(ReceiptFormMismatch), and 32-byte returns Ok borrowing the exact 32-byte slice.
#[test]
fn presence_nonce_inspect_for_receipt_checks_form_without_consuming() {
    // Arrange
    let expected_bytes = vec![0x7C_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let nonce = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
        nonce_bytes: Some(expected_bytes.clone()),
    });

    // Act
    let absent_res =
        nonce.inspect_for_receipt(FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery);
    let mismatch_res =
        nonce.inspect_for_receipt(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64);
    let matched_res =
        nonce.inspect_for_receipt(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32);

    // Assert
    assert_eq!(
        absent_res,
        Err(FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)
    );
    assert_eq!(
        mismatch_res,
        Err(FirewallDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: FirewallActivePresenceForm::SingleUsePresenceNonce64
                    .single_use_form_descriptor(),
                actual_form: FirewallActivePresenceForm::SingleUsePresenceNonce32
                    .single_use_form_descriptor(),
            }
        ))
    );
    assert_eq!(matched_res, Ok(expected_bytes.as_slice()));
} // presence_nonce_inspect_for_receipt_checks_form_without_consuming

/// Covers: SI-19, BRANCH-PRESENCE-NONCE-KEYED-DIGEST-REFUSAL, BRANCH-PRESENCE-NONCE-KEYED-DIGEST-VALID
/// Contract: FirewallPresenceNonce::keyed_digest surfaces SingleUseWrapperError on bound violations without consuming self, and returns deterministic 64-byte KMAC256 digests on valid key and context.
/// Arrange: a 32-byte FirewallPresenceNonce, empty digest key, oversized context, and valid key/context pairs.
/// Act: invoke keyed_digest for invalid key, oversized context, and valid inputs twice plus a second distinct context.
/// Assert: bound violations return exact SingleUseWrapperError variants, valid calls return deterministic 64-byte KeyedDigest, and distinct context changes the digest.
#[test]
fn presence_nonce_keyed_digest_enforces_bounds_and_is_deterministic() {
    // Arrange
    let nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides::default());
    let oversized_len = MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH.saturating_add(1);
    let oversized_ctx = vec![0xAA_u8; oversized_len];

    // Act
    let empty_key_err = nonce.keyed_digest(b"", b"ctx");
    let over_ctx_err = nonce.keyed_digest(b"presence-digest-key", &oversized_ctx);
    let d1 = nonce
        .keyed_digest(b"presence-digest-key", b"ctx-1")
        .expect("valid keyed digest");
    let d2 = nonce
        .keyed_digest(b"presence-digest-key", b"ctx-1")
        .expect("deterministic keyed digest");
    let d3 = nonce
        .keyed_digest(b"presence-digest-key", b"ctx-2")
        .expect("distinct context digest");

    // Assert
    assert_eq!(
        empty_key_err,
        Err(FirewallDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
    assert_eq!(
        over_ctx_err,
        Err(FirewallDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: oversized_len,
                max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(d1.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
} // presence_nonce_keyed_digest_enforces_bounds_and_is_deterministic

/// Covers: SI-19, BRANCH-PRESENCE-NONCE-COMMIT-REFUSAL, BRANCH-PRESENCE-NONCE-COMMIT-VALID, BRANCH-PRESENCE-COMMIT-ERROR-ACCESSORS
/// Contract: commit refuses HolderAssistedGrantEmission while returning intact unconsumed FirewallPresenceNonce via FirewallPresenceNonceCommitError, and consumes once under DurableStoreCustody or OutputEmission.
/// Arrange: two 32-byte FirewallPresenceNonce instances with identical bytes and one extra 64-byte nonce.
/// Act: attempt HolderAssistedGrantEmission commit on the first nonce, inspect reason() and Error::source(), recover via into_unconsumed(), then commit both DurableStoreCustody and OutputEmission.
/// Assert: refused commit preserves exact reason, source, and unconsumed bytes equal to the reference nonce, and valid commits return exact SingleUseCommitReceipt values.
#[test]
fn presence_nonce_commit_recovers_on_pre_effect_refusal_and_consumes_on_admitted_modes() {
    // Arrange
    let bytes = vec![0x9B_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let nonce = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
        nonce_bytes: Some(bytes.clone()),
    });
    let reference =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(bytes),
        });
    let nonce_for_output =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64),
            ..Default::default()
        });

    // Act
    let commit_err = nonce
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        })
        .expect_err("unscoped presence nonce refuses HolderAssistedGrantEmission");
    let expected_reason = FirewallDeclarationError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );
    let actual_reason = commit_err.reason().clone();
    let source_reason = commit_err
        .source()
        .and_then(|src| src.downcast_ref::<FirewallDeclarationError>())
        .cloned();
    let recovered = commit_err.into_unconsumed();
    let recovered_matches = recovered == reference;
    let custody_receipt = recovered
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .expect("DurableStoreCustody commit succeeds");
    let output_receipt = nonce_for_output
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("OutputEmission commit succeeds");

    // Assert
    assert_eq!(actual_reason, expected_reason);
    assert_eq!(source_reason, Some(expected_reason));
    assert!(recovered_matches);
    assert_eq!(
        custody_receipt,
        SingleUseCommitReceipt {
            form_descriptor: FirewallActivePresenceForm::SingleUsePresenceNonce32
                .single_use_form_descriptor(),
            commit_mode: SingleUseCommitMode::DurableStoreCustody,
        }
    );
    assert_eq!(
        output_receipt,
        SingleUseCommitReceipt {
            form_descriptor: FirewallActivePresenceForm::SingleUsePresenceNonce64
                .single_use_form_descriptor(),
            commit_mode: SingleUseCommitMode::OutputEmission,
        }
    );
} // presence_nonce_commit_recovers_on_pre_effect_refusal_and_consumes_on_admitted_modes

/// Covers: SI-19, BRANCH-PRESENCE-NONCE-DESCRIPTOR-ONLY-FORMAT
/// Contract: Debug and Display on FirewallPresenceNonce and FirewallPresenceNonceCommitError emit form-descriptor and error metadata alone without exposing wrapped nonce bytes.
/// Arrange: a FirewallPresenceNonce carrying ASCII marker bytes "SECRET_NONCE_MARKER_0123456789!!" and a FirewallPresenceNonceCommitError wrapping it.
/// Act: format both values with Debug and Display.
/// Assert: formatted outputs include "single_use_presence_nonce_32" (or variant descriptor) and omit "SECRET_NONCE_MARKER".
#[test]
fn presence_nonce_and_commit_error_format_descriptor_only_without_nonce_bytes() {
    // Arrange
    let marker = b"SECRET_NONCE_MARKER_0123456789!!".to_vec();
    let nonce = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
        nonce_bytes: Some(marker.clone()),
    });
    let commit_err =
        build_firewall_presence_nonce_commit_error(FirewallPresenceNonceCommitErrorOverrides {
            unconsumed: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
                    nonce_bytes: Some(marker),
                },
            )),
            ..Default::default()
        });

    // Act
    let nonce_debug = format!("{nonce:?}");
    let nonce_display = format!("{nonce}");
    let err_debug = format!("{commit_err:?}");
    let err_display = format!("{commit_err}");

    // Assert
    assert!(nonce_display.contains("single_use_presence_nonce_32"));
    assert!(nonce_debug.contains("single_use_presence_nonce_32"));
    assert!(err_display.contains("single_use_presence_nonce_32"));
    assert!(err_debug.contains("single_use_presence_nonce_32"));
    assert!(!nonce_debug.contains("SECRET_NONCE_MARKER"));
    assert!(!nonce_display.contains("SECRET_NONCE_MARKER"));
    assert!(!err_debug.contains("SECRET_NONCE_MARKER"));
    assert!(!err_display.contains("SECRET_NONCE_MARKER"));
} // presence_nonce_and_commit_error_format_descriptor_only_without_nonce_bytes

/// Covers: SI-19, BRANCH-PRESENCE-NONCE-TEST-CT-EQ
/// Contract: test-support ConstantTimeEq and PartialEq compare FirewallPresenceNonce in constant time across form and bytes and compare FirewallPresenceNonceCommitError across reason and unconsumed nonce.
/// Arrange: matching 32-byte nonces, a byte-differing 32-byte nonce, a 64-byte nonce, and matching, reason-differing, and unconsumed-nonce-differing FirewallPresenceNonceCommitError values.
/// Act: evaluate ct_eq and == on FirewallPresenceNonce pairs and == on FirewallPresenceNonceCommitError pairs.
/// Assert: identical form and bytes yield Choice(1)/true while differing bytes, forms, reasons, or unconsumed nonces yield Choice(0)/false.
#[test]
fn presence_nonce_and_commit_error_support_constant_time_test_equality() {
    // Arrange
    let a = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
        nonce_bytes: Some(vec![0x55_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
    });
    let b = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
        nonce_bytes: Some(vec![0x55_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
    });
    let diff_bytes =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0x56_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
        });
    let diff_form =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64),
            nonce_bytes: Some(vec![0x55_u8; FIREWALL_PRESENCE_NONCE_WIDE_BYTES]),
        });
    let err_a = build_firewall_presence_nonce_commit_error(
        FirewallPresenceNonceCommitErrorOverrides::default(),
    );
    let err_b = build_firewall_presence_nonce_commit_error(
        FirewallPresenceNonceCommitErrorOverrides::default(),
    );
    let err_diff_reason =
        build_firewall_presence_nonce_commit_error(FirewallPresenceNonceCommitErrorOverrides {
            reason: Some(FirewallDeclarationError::EmptyRuleLabel),
            ..Default::default()
        });
    let err_diff_unconsumed =
        build_firewall_presence_nonce_commit_error(FirewallPresenceNonceCommitErrorOverrides {
            unconsumed: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![0x66_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let same_ct = bool::from(a.ct_eq(&b));
    let diff_bytes_ct = bool::from(a.ct_eq(&diff_bytes));
    let diff_form_ct = bool::from(a.ct_eq(&diff_form));

    // Assert
    assert!(same_ct);
    assert_eq!(a, b);
    assert!(!diff_bytes_ct);
    assert_ne!(a, diff_bytes);
    assert!(!diff_form_ct);
    assert_ne!(a, diff_form);
    assert_eq!(err_a, err_b);
    assert_ne!(err_a, err_diff_reason);
    assert_ne!(err_a, err_diff_unconsumed);
} // presence_nonce_and_commit_error_support_constant_time_test_equality
