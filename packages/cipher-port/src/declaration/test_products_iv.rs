//! Unit tests for `CipherIvProduct`, `SingleUseCipherIvProduct`, and `SingleUseCipherIvCommitError` (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError, build_single_use_wrapper,
};
use protocol_products::compatibility_suite::{
    CompatibilitySuiteError, PayloadCipherIvOverrides, build_payload_cipher_iv,
};
use protocol_products::deployment_identity::{DeploymentId, DeploymentIdentityError};
use protocol_products::piece_geometry::{CounterLayout, PieceGeometryError};
use subtle::ConstantTimeEq;

use super::interface::{
    CIPHER_IV_64_ENCODED_BYTES, CIPHER_IV_96_ENCODED_BYTES, CipherDeclarationDomain,
    CipherDeclarationError, CipherIvFormDescriptor, CipherIvProduct,
    CipherIvProductConstructorParams, CipherIvReceiptParams, SingleUseCipherIvCommitError,
    SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
};
use super::mock::{
    CipherIvProductConstructorParamsOverrides, CipherIvViewOverrides,
    SingleUseCipherIvCommitErrorOverrides, SingleUseCipherIvProductConstructorParamsOverrides,
    build_cipher_iv_product, build_cipher_iv_view, build_single_use_cipher_iv_commit_error,
    build_single_use_cipher_iv_product,
};

/// Covers: CR-01, BRANCH-CIPHER-IV-ENCODE-FORM-MISMATCH, BRANCH-CIPHER-IV-ENCODE-DEPLOYMENT-ID-REFUSAL, BRANCH-CIPHER-IV-ENCODE-VALID
/// Contract: `CipherIvProduct::try_new` refuses form-descriptor mismatches and invalid `DeploymentId` inputs and canonically serializes `75`-byte (`64/64`) and `79`-byte (`96/32`) `V1` encodings.
/// Arrange: `64/64` and `96/32` `CipherIvView` fixtures alongside a malformed `0`-byte `DeploymentId` obtained from `protocol_products::deployment_identity::arb_malformed_deployment_id`.
/// Act: invoke `CipherIvProduct::try_new` with mismatched form, malformed `DeploymentId`, and valid `SixtyFourBit` and `NinetySixBit` inputs.
/// Assert: mismatched form returns `Err(IvFormMismatch)`, malformed `DeploymentId` surfaces `Err(DeploymentIdentity(...))` unchanged, and valid inputs produce `75`-byte and `79`-byte `V1`-prefixed products.
#[test]
fn cipher_iv_product_try_new_validates_form_and_deployment_id_and_encodes_v1_frames() {
    // Arrange
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner;
    use protocol_products::deployment_identity::{
        DeploymentIdFormDescriptor, DeploymentIdReceiptParams, arb_malformed_deployment_id,
    };

    let view_64 = build_cipher_iv_view(CipherIvViewOverrides::default());
    let iv_96 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        bytes: Some(vec![0x9B_u8; 12]),
    });
    let view_96 = build_cipher_iv_view(CipherIvViewOverrides {
        deployment_id: None,
        initialization_vector: Some(iv_96),
    });
    let mut runner = TestRunner::deterministic();
    let malformed_dep_id: DeploymentId =
        arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .expect("malformed deployment_id tree builds")
            .current();
    let dep_err = malformed_dep_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .expect_err("malformed deployment_id fails decode_receipt");
    let bad_dep_view = build_cipher_iv_view(CipherIvViewOverrides {
        deployment_id: Some(malformed_dep_id),
        initialization_vector: None,
    });

    // Act
    let form_mismatch = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::NinetySixBit,
        view: view_64.clone(),
    });
    let dep_refusal = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: bad_dep_view,
    });
    let encoded_64 = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: view_64,
    })
    .expect("valid 64-bit IV encodes");
    let encoded_96 = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::NinetySixBit,
        view: view_96,
    })
    .expect("valid 96-bit IV encodes");

    // Assert
    assert_eq!(
        form_mismatch,
        Err(CipherDeclarationError::IvFormMismatch {
            expected_form: CipherIvFormDescriptor::NinetySixBit,
            actual_form: CipherIvFormDescriptor::SixtyFourBit,
        })
    );
    assert_eq!(
        dep_refusal,
        Err(CipherDeclarationError::DeploymentIdentity(dep_err))
    );
    assert_eq!(
        encoded_64.form_descriptor(),
        CipherIvFormDescriptor::SixtyFourBit
    );
    assert_eq!(encoded_64.encoding.len(), CIPHER_IV_64_ENCODED_BYTES);
    assert_eq!(encoded_64.encoding[0], 1_u8);
    assert_eq!(
        encoded_96.form_descriptor(),
        CipherIvFormDescriptor::NinetySixBit
    );
    assert_eq!(encoded_96.encoding.len(), CIPHER_IV_96_ENCODED_BYTES);
    assert_eq!(encoded_96.encoding[0], 1_u8);
} // cipher_iv_product_try_new_validates_form_and_deployment_id_and_encodes_v1_frames

/// Covers: CR-01, BRANCH-CIPHER-IV-DECODE-FORM-MISMATCH, BRANCH-CIPHER-IV-DECODE-EMPTY-OR-UNSUPPORTED-VERSION, BRANCH-CIPHER-IV-DECODE-FRAMING-OR-DOMAIN-REFUSAL, BRANCH-CIPHER-IV-DECODE-VALID
/// Contract: `CipherIvProduct::decode_receipt` enforces accepted form, non-empty `V1` version tag, exact `75`/`79`-byte length, wire header agreement, non-zero `DeploymentId`, and non-zero `PayloadCipherIv`.
/// Arrange: valid `SixtyFourBit` `CipherIvProduct` and corrupted clones exercising empty buffer, unsupported version, wrong length, unknown/mismatched wire form and layout codes, all-zero `DeploymentId`, and all-zero `PayloadCipherIv`.
/// Act: invoke `CipherIvProduct::decode_receipt` on each candidate.
/// Assert: valid product round-trips to the exact `CipherIvView`, and every corrupt candidate fails with its exact `CipherDeclarationError`.
#[test]
fn cipher_iv_product_decode_receipt_enforces_framing_and_domain_invariants() {
    // Arrange
    let expected_view = build_cipher_iv_view(CipherIvViewOverrides::default());
    let valid = build_cipher_iv_product(CipherIvProductConstructorParamsOverrides {
        form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
        view: Some(expected_view.clone()),
    });
    let receipt_64 = CipherIvReceiptParams {
        accepted_form: CipherIvFormDescriptor::SixtyFourBit,
    };

    let empty = CipherIvProduct {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        encoding: Vec::new(),
    };
    let mut bad_ver = valid.clone();
    bad_ver.encoding[0] = 2_u8;
    let mut bad_len = valid.clone();
    bad_len.encoding.push(0_u8);
    let mut unknown_form = valid.clone();
    unknown_form.encoding[1] = 0_u8;
    let mut mismatch_form = valid.clone();
    mismatch_form.encoding[1] = CipherIvFormDescriptor::NinetySixBit.wire_code();
    let mut unknown_layout = valid.clone();
    unknown_layout.encoding[2] = 9_u8;
    let mut mismatch_layout = valid.clone();
    mismatch_layout.encoding[2] = CounterLayout::NinetySixIvThirtyTwo.wire_code();
    let mut zero_dep = valid.clone();
    zero_dep.encoding[3..67].fill(0_u8);
    let mut zero_iv = valid.clone();
    zero_iv.encoding[67..].fill(0_u8);

    // Act
    let valid_res = valid.decode_receipt(receipt_64);
    let wrong_accepted_res = valid.decode_receipt(CipherIvReceiptParams {
        accepted_form: CipherIvFormDescriptor::NinetySixBit,
    });
    let empty_res = empty.decode_receipt(receipt_64);
    let bad_ver_res = bad_ver.decode_receipt(receipt_64);
    let bad_len_res = bad_len.decode_receipt(receipt_64);
    let unknown_form_res = unknown_form.decode_receipt(receipt_64);
    let mismatch_form_res = mismatch_form.decode_receipt(receipt_64);
    let unknown_layout_res = unknown_layout.decode_receipt(receipt_64);
    let mismatch_layout_res = mismatch_layout.decode_receipt(receipt_64);
    let zero_dep_res = zero_dep.decode_receipt(receipt_64);
    let zero_iv_res = zero_iv.decode_receipt(receipt_64);

    // Assert
    assert_eq!(valid_res, Ok(expected_view));
    assert_eq!(
        wrong_accepted_res,
        Err(CipherDeclarationError::IvFormMismatch {
            expected_form: CipherIvFormDescriptor::NinetySixBit,
            actual_form: CipherIvFormDescriptor::SixtyFourBit,
        })
    );
    assert_eq!(empty_res, Err(CipherDeclarationError::EmptyProductEncoding));
    assert_eq!(
        bad_ver_res,
        Err(CipherDeclarationError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );
    assert_eq!(
        bad_len_res,
        Err(CipherDeclarationError::InvalidProductEncodingLength {
            expected_bytes: CIPHER_IV_64_ENCODED_BYTES,
            actual_bytes: CIPHER_IV_64_ENCODED_BYTES + 1,
        })
    );
    assert_eq!(
        unknown_form_res,
        Err(CipherDeclarationError::UnknownWireCode {
            domain: CipherDeclarationDomain::IvForm,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        mismatch_form_res,
        Err(CipherDeclarationError::IvFormMismatch {
            expected_form: CipherIvFormDescriptor::SixtyFourBit,
            actual_form: CipherIvFormDescriptor::NinetySixBit,
        })
    );
    assert_eq!(
        unknown_layout_res,
        Err(CipherDeclarationError::PieceGeometry(
            PieceGeometryError::UnknownCounterLayoutWireCode { wire_code: 9_u8 }
        ))
    );
    assert_eq!(
        mismatch_layout_res,
        Err(CipherDeclarationError::CounterLayoutMismatch {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            actual_layout: CounterLayout::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(
        zero_dep_res,
        Err(CipherDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::ZeroDeploymentId
        ))
    );
    assert_eq!(
        zero_iv_res,
        Err(CipherDeclarationError::CompatibilitySuite(
            CompatibilitySuiteError::ZeroInitializationVector
        ))
    );
} // cipher_iv_product_decode_receipt_enforces_framing_and_domain_invariants

/// Covers: CR-01, BRANCH-SINGLE-USE-IV-ENCODE-REFUSAL, BRANCH-SINGLE-USE-IV-ENCODE-VALID, BRANCH-SINGLE-USE-IV-DECODE-REFUSAL, BRANCH-SINGLE-USE-IV-DECODE-VALID
/// Contract: `SingleUseCipherIvProduct::try_new` refuses form mismatches and encodes valid views under `PublicSingleUseMaterialKind::PayloadCipherIv`, while `decode_receipt` borrows without consuming `self` and refuses form, wrapper, and wire mismatches.
/// Arrange: `SixtyFourBit` `CipherIvView` carrying distinct ASCII IV bytes `b"NONCE_64"` and a `SingleUseCipherIvProduct` with a corrupted inner `SingleUseWrapper`.
/// Act: test `try_new` form mismatch and valid creation, then invoke `decode_receipt` twice on the valid single-use product and on mismatched-form and corrupted-wrapper products.
/// Assert: `try_new` mismatch returns `Err(IvFormMismatch)`, `form_descriptor()` and `single_use_form_descriptor()` report `SixtyFourBit` and `PayloadCipherIv` (`75` bytes), valid `decode_receipt` succeeds twice without consuming `self`, and mismatched/corrupted calls return `Err` without consuming `self`.
#[test]
fn single_use_cipher_iv_encode_and_borrow_decode_preserve_move_only_custody() {
    // Arrange
    let iv_ascii = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        bytes: Some(b"NONCE_64".to_vec()),
    });
    let view = build_cipher_iv_view(CipherIvViewOverrides {
        deployment_id: None,
        initialization_vector: Some(iv_ascii),
    });

    let su_form_64 = CipherIvFormDescriptor::SixtyFourBit.single_use_form_descriptor();
    let mut corrupt_bytes = build_cipher_iv_product(CipherIvProductConstructorParamsOverrides {
        form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
        view: Some(view.clone()),
    })
    .encoding;
    corrupt_bytes[67..].fill(0_u8);
    let corrupt_single_use = SingleUseCipherIvProduct {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form_64),
            material: Some(SingleUseMaterial::Public(corrupt_bytes)),
        }),
    };

    // Act
    let encode_refusal =
        SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
            form_descriptor: CipherIvFormDescriptor::NinetySixBit,
            view: view.clone(),
        });
    let valid_su = SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: view.clone(),
    })
    .expect("valid SingleUseCipherIvProduct constructs");

    let wrong_form_decode = valid_su.decode_receipt(CipherIvReceiptParams {
        accepted_form: CipherIvFormDescriptor::NinetySixBit,
    });
    let first_borrow = valid_su.decode_receipt(CipherIvReceiptParams {
        accepted_form: CipherIvFormDescriptor::SixtyFourBit,
    });
    let second_borrow = valid_su.decode_receipt(CipherIvReceiptParams {
        accepted_form: CipherIvFormDescriptor::SixtyFourBit,
    });
    let corrupt_decode = corrupt_single_use.decode_receipt(CipherIvReceiptParams {
        accepted_form: CipherIvFormDescriptor::SixtyFourBit,
    });

    // Assert
    assert_eq!(
        encode_refusal,
        Err(CipherDeclarationError::IvFormMismatch {
            expected_form: CipherIvFormDescriptor::NinetySixBit,
            actual_form: CipherIvFormDescriptor::SixtyFourBit,
        })
    );
    assert_eq!(
        valid_su.form_descriptor(),
        CipherIvFormDescriptor::SixtyFourBit
    );
    assert_eq!(
        valid_su.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
            declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
        }
    );
    assert_eq!(
        wrong_form_decode,
        Err(CipherDeclarationError::IvFormMismatch {
            expected_form: CipherIvFormDescriptor::NinetySixBit,
            actual_form: CipherIvFormDescriptor::SixtyFourBit,
        })
    );
    assert_eq!(first_borrow, Ok(view.clone()));
    assert_eq!(second_borrow, Ok(view));
    assert_eq!(
        corrupt_decode,
        Err(CipherDeclarationError::CompatibilitySuite(
            CompatibilitySuiteError::ZeroInitializationVector
        ))
    );
} // single_use_cipher_iv_encode_and_borrow_decode_preserve_move_only_custody

/// Covers: CR-01, BRANCH-SINGLE-USE-IV-COMMIT-REFUSED, BRANCH-SINGLE-USE-IV-COMMIT-SUCCESS, BRANCH-SINGLE-USE-IV-ERROR-AND-DIAGNOSTICS
/// Contract: `SingleUseCipherIvProduct::commit` preserves unconsumed `self` inside `SingleUseCipherIvCommitError` on pre-effect decode or `HolderAssistedGrantEmission` refusal, consumes once under `OutputEmission` or `DurableStoreCustody`, and renders descriptor-only `Debug`/`Display` and constant-time test equality.
/// Arrange: valid `SingleUseCipherIvProduct` carrying ASCII IV marker `b"SECRETIV"`, an identical second instance, a distinct `NinetySixBit` instance, and a corrupt-inner `SingleUseCipherIvProduct`.
/// Act: format diagnostics, check `ct_eq`/`eq`, refuse `commit(HolderAssistedGrantEmission)`, inspect `reason()` and `Error::source()`, recover via `into_unconsumed()`, commit under `OutputEmission` and `DurableStoreCustody`, and test pre-commit decode refusal on the corrupt instance.
/// Assert: diagnostics omit `"SECRETIV"`, `HolderAssistedGrantEmission` refusal preserves the unconsumed wrapper equal in constant time to the second instance, recovered wrapper commits cleanly into `CipherIvProduct`, and `SingleUseCipherIvCommitError::source` returns `Some(reason)`.
#[test]
fn single_use_cipher_iv_commit_recovers_unconsumed_on_refusal_and_omits_payload_in_diagnostics() {
    // Arrange
    let iv_marker = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        bytes: Some(b"SECRETIV".to_vec()),
    });
    let view = build_cipher_iv_view(CipherIvViewOverrides {
        deployment_id: None,
        initialization_vector: Some(iv_marker),
    });
    let first =
        build_single_use_cipher_iv_product(SingleUseCipherIvProductConstructorParamsOverrides {
            form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
            view: Some(view.clone()),
        });
    let twin =
        build_single_use_cipher_iv_product(SingleUseCipherIvProductConstructorParamsOverrides {
            form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
            view: Some(view.clone()),
        });
    let twin_check =
        build_single_use_cipher_iv_product(SingleUseCipherIvProductConstructorParamsOverrides {
            form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
            view: Some(view.clone()),
        });
    let other_form =
        build_single_use_cipher_iv_product(SingleUseCipherIvProductConstructorParamsOverrides {
            form_descriptor: Some(CipherIvFormDescriptor::NinetySixBit),
            view: None,
        });
    let expected_cipher_iv = build_cipher_iv_product(CipherIvProductConstructorParamsOverrides {
        form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
        view: Some(view),
    });

    let corrupt = SingleUseCipherIvProduct {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(
                CipherIvFormDescriptor::SixtyFourBit.single_use_form_descriptor(),
            ),
            material: Some(SingleUseMaterial::Public(vec![
                0_u8;
                CIPHER_IV_64_ENCODED_BYTES
            ])),
        }),
    };
    let built_err: SingleUseCipherIvCommitError =
        build_single_use_cipher_iv_commit_error(SingleUseCipherIvCommitErrorOverrides::default());

    // Act
    let prod_debug = format!("{first:?}");
    let prod_display = format!("{first}");
    let ct_same = bool::from(first.ct_eq(&twin));
    let ct_diff = bool::from(first.ct_eq(&other_form));

    let grant_refusal = first
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        })
        .expect_err("Unscoped PayloadCipherIv refuses HolderAssistedGrantEmission");
    let err_debug = format!("{grant_refusal:?}");
    let err_display = format!("{grant_refusal}");
    let err_reason = grant_refusal.reason().clone();
    let down_grant_src = grant_refusal
        .source()
        .and_then(|s| s.downcast_ref::<CipherDeclarationError>())
        .cloned();
    let down_built_src = built_err
        .source()
        .and_then(|s| s.downcast_ref::<CipherDeclarationError>())
        .cloned();
    let recovered = grant_refusal.into_unconsumed();
    let recovered_eq_twin = recovered == twin_check;
    let recovered_ne_other = recovered != other_form;
    let committed_emission = recovered
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered SingleUseCipherIvProduct commits under OutputEmission");
    let committed_custody = twin
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .expect("twin SingleUseCipherIvProduct commits under DurableStoreCustody");

    let corrupt_refusal = corrupt
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect_err("corrupt inner frame fails pre-commit decode_receipt");
    let corrupt_reason = corrupt_refusal.reason().clone();
    let corrupt_recovered = corrupt_refusal.into_unconsumed();

    // Assert
    assert!(!prod_debug.contains("SECRETIV"));
    assert!(!prod_display.contains("SECRETIV"));
    assert!(!err_debug.contains("SECRETIV"));
    assert!(!err_display.contains("SECRETIV"));
    assert!(prod_display.contains("cipher_iv_64_bit"));
    assert!(ct_same);
    assert!(!ct_diff);
    assert!(recovered_eq_twin);
    assert!(recovered_ne_other);
    assert_eq!(down_grant_src, Some(err_reason.clone()));
    assert_eq!(down_built_src, Some(built_err.reason().clone()));
    assert_eq!(
        err_reason,
        CipherDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            }
        )
    );
    assert_eq!(
        corrupt_reason,
        CipherDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 }
    );
    assert_eq!(
        corrupt_recovered.form_descriptor(),
        CipherIvFormDescriptor::SixtyFourBit
    );
    assert_eq!(
        committed_emission.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(committed_emission.cipher_iv, expected_cipher_iv);
    assert_eq!(
        committed_custody.commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(committed_custody.cipher_iv, expected_cipher_iv);
} // single_use_cipher_iv_commit_recovers_unconsumed_on_refusal_and_omits_payload_in_diagnostics
