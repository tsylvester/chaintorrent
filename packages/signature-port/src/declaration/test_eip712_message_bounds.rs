//! Unit tests proving `BaseChainEip712DigestIntent` exact `32`-byte `EIP712_HASH_BYTES` product validation, default builder, and `proptest` valid/malformed generator invariants (`CR-03@v4`, `X33@v2`).

#![allow(clippy::expect_used)]

use std::cell::Cell;

use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};
use protocol_products::intent_and_voucher_forms::EIP712_HASH_BYTES;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use super::{
    SignatureContextPolicy, SignatureDeclarationError, SignatureEncodingVersion,
    SignatureLayerRole, SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureMessageReceiptParamsOverrides, SignatureMessageViewOverrides,
    SignatureReplayBindingKind, arb_malformed_signature_message_product,
    arb_signature_message_product_for_form, build_signature_message_constructor_params,
    build_signature_message_product, build_signature_message_receipt_params,
    build_signature_message_view,
};

fn raw_eip712_message_frame(payload: &[u8]) -> SignatureMessageProduct {
    let mut encoding = vec![
        SignatureEncodingVersion::V1.wire_code(),
        SignatureLayerRole::BaseChainAccountAndIntent.wire_code(),
        SignatureContextPolicy::EmptyExternalStandard.wire_code(),
    ];
    encoding.extend_from_slice(&0_u32.to_be_bytes());
    encoding.push(SignatureReplayBindingKind::ExplicitIntentCounter.wire_code());
    encoding.push(ReplayKeyingModeIdentifier::IntentCounter.wire_code());
    encoding.extend_from_slice(&1_u64.to_be_bytes());
    encoding.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("test payload length fits in u32")
            .to_be_bytes(),
    );
    encoding.extend_from_slice(payload);
    SignatureMessageProduct {
        form_descriptor: SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
        encoding,
    }
}

/// Covers: CR-03@v4, X33@v2, BRANCH-PUBLIC-PRODUCT-TRY-NEW-INVARIANT-REFUSAL@v2, BRANCH-PUBLIC-PRODUCT-TRY-NEW-VALID@v2, BRANCH-PUBLIC-PRODUCT-DECODE-VALID@v2, BRANCH-PUBLIC-PRODUCT-DECODE-MALFORMED-OR-INVARIANT-REFUSAL@v2
/// Contract: SignatureMessageProduct under BaseChainEip712DigestIntent admits exact 32-byte EIP712_HASH_BYTES digests with a 53-byte canonical frame and refuses 0-, 1-, 31-, and 33-byte payloads on both try_new and decode_receipt with MessageLengthOutOfBounds { min_bytes: 32, max_bytes: 32, actual_bytes }.
/// Arrange: valid 32-byte BaseChainEip712DigestIntent constructor view, invalid 0/1/31/33-byte constructor views, and raw V1 wire frames carrying 0-, 31-, and 33-byte payloads.
/// Act: invoke SignatureMessageProduct::try_new on each view and decode_receipt on the valid product and raw malformed frames.
/// Assert: the 32-byte digest encodes to 53 bytes and round-trips identically while every non-32-byte construction and wire decode returns exact MessageLengthOutOfBounds { min_bytes: 32, max_bytes: 32, actual_bytes }.
#[test]
fn eip712_digest_message_product_enforces_exact_32_byte_width_on_try_new_and_decode() {
    // Arrange
    let form = SignatureMessageFormDescriptor::BaseChainEip712DigestIntent;
    let receipt_params =
        build_signature_message_receipt_params(SignatureMessageReceiptParamsOverrides {
            accepted_form: Some(form),
        });
    let valid_view = build_signature_message_view(SignatureMessageViewOverrides {
        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
        domain_context: Some(Vec::new()),
        replay_binding: None,
        message_bytes: Some(vec![0xAB_u8; EIP712_HASH_BYTES]),
    });
    let valid_params =
        build_signature_message_constructor_params(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(valid_view.clone()),
        });
    let invalid_lengths: [usize; 4] = [0, 1, 31, 33];
    let invalid_params: Vec<_> = invalid_lengths
        .into_iter()
        .map(|len| {
            let params = build_signature_message_constructor_params(
                SignatureMessageConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(build_signature_message_view(
                        SignatureMessageViewOverrides {
                            layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                            context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                            domain_context: Some(Vec::new()),
                            replay_binding: None,
                            message_bytes: Some(vec![0xCD_u8; len]),
                        },
                    )),
                },
            );
            (len, params)
        })
        .collect();
    let raw_frames = [
        (0_usize, raw_eip712_message_frame(&[])),
        (31_usize, raw_eip712_message_frame(&[0xEF_u8; 31])),
        (33_usize, raw_eip712_message_frame(&[0xEF_u8; 33])),
    ];

    // Act
    let encoded = SignatureMessageProduct::try_new(valid_params)
        .expect("exact 32-byte BaseChainEip712DigestIntent payload must succeed");
    let decoded = encoded.decode_receipt(receipt_params);
    let try_new_results: Vec<_> = invalid_params
        .into_iter()
        .map(|(len, params)| (len, SignatureMessageProduct::try_new(params)))
        .collect();
    let decode_results: Vec<_> = raw_frames
        .into_iter()
        .map(|(len, product)| (len, product.decode_receipt(receipt_params)))
        .collect();

    // Assert
    assert_eq!(encoded.encoding.len(), form.max_encoded_bytes());
    assert_eq!(encoded.encoding.len(), 53);
    assert_eq!(decoded, Ok(valid_view));
    for (len, result) in try_new_results {
        assert_eq!(
            result,
            Err(SignatureDeclarationError::MessageLengthOutOfBounds {
                min_bytes: EIP712_HASH_BYTES,
                max_bytes: EIP712_HASH_BYTES,
                actual_bytes: len,
            })
        );
    }
    for (len, result) in decode_results {
        assert_eq!(
            result,
            Err(SignatureDeclarationError::MessageLengthOutOfBounds {
                min_bytes: EIP712_HASH_BYTES,
                max_bytes: EIP712_HASH_BYTES,
                actual_bytes: len,
            })
        );
    }
} // eip712_digest_message_product_enforces_exact_32_byte_width_on_try_new_and_decode

/// Covers: CR-03@v4, X33@v2, BRANCH-CONFORMANCE-ALL-CHECKS-PASS@v3
/// Contract: build_signature_message_product succeeds across all ten SignatureMessageFormDescriptor variants without panicking, arb_signature_message_product_for_form(BaseChainEip712DigestIntent) draws exact 32-byte digests, and arb_malformed_signature_message_product(BaseChainEip712DigestIntent) isolates single-fault context/replay corruptions with 32-byte payloads alongside 0-, 1..=31-, and 33+-byte MessageLengthOutOfBounds refusals.
/// Arrange: all ten SignatureMessageFormDescriptor::ALL variants and deterministic ChaCha-seeded proptest runners for valid and malformed BaseChainEip712DigestIntent strategies.
/// Act: build default SignatureMessageProduct instances across ALL, run valid strategy draws, and run malformed strategy draws recording observed refusal kinds.
/// Assert: every default build decodes within form.message_byte_bounds() (exact 32 bytes / 53-byte frame for BaseChainEip712DigestIntent), every valid proptest sample has 32-byte message_bytes, and every malformed sample fails decode_receipt while exercising zero, short (1..=31), long (33+), single-fault context, and single-fault replay refusals.
#[test]
fn eip712_default_builder_and_proptest_generators_cover_exact_32_byte_and_single_fault_bounds() {
    // Arrange
    let eip712_form = SignatureMessageFormDescriptor::BaseChainEip712DigestIntent;
    let eip712_receipt =
        build_signature_message_receipt_params(SignatureMessageReceiptParamsOverrides {
            accepted_form: Some(eip712_form),
        });
    let mut valid_runner = TestRunner::new_with_rng(
        Config {
            cases: 48,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x51_u8; 32]),
    );
    let mut malformed_runner = TestRunner::new_with_rng(
        Config {
            cases: 160,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x62_u8; 32]),
    );
    let saw_zero_len = Cell::new(false);
    let saw_short_len = Cell::new(false);
    let saw_long_len = Cell::new(false);
    let saw_single_fault_ctx = Cell::new(false);
    let saw_single_fault_replay = Cell::new(false);

    // Act
    let default_views: Vec<_> = SignatureMessageFormDescriptor::ALL
        .into_iter()
        .map(|form| {
            let built =
                build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                });
            let encoded_len = built.encoding.len();
            let decoded = built
                .decode_receipt(build_signature_message_receipt_params(
                    SignatureMessageReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .expect("default built SignatureMessageProduct must decode cleanly");
            (form, encoded_len, decoded)
        })
        .collect();

    let valid_ok = valid_runner
        .run(
            &arb_signature_message_product_for_form(eip712_form),
            |sample| {
                let view = sample
                    .decode_receipt(eip712_receipt)
                    .map_err(|err| TestCaseError::fail(err.to_string()))?;
                if view.message_bytes.len() != EIP712_HASH_BYTES {
                    return Err(TestCaseError::fail("expected exact 32-byte EIP-712 digest"));
                }
                if sample.encoding.len() != eip712_form.max_encoded_bytes() {
                    return Err(TestCaseError::fail("expected exact 53-byte EIP-712 frame"));
                }
                Ok(())
            },
        )
        .is_ok();

    let malformed_ok = malformed_runner
        .run(
            &arb_malformed_signature_message_product(eip712_form),
            |sample| {
                let Err(err) = sample.decode_receipt(eip712_receipt) else {
                    return Err(TestCaseError::fail(
                        "malformed BaseChainEip712DigestIntent unexpectedly decoded",
                    ));
                };
                if let SignatureDeclarationError::MessageLengthOutOfBounds {
                    min_bytes: EIP712_HASH_BYTES,
                    max_bytes: EIP712_HASH_BYTES,
                    actual_bytes,
                } = err
                {
                    if actual_bytes == 0 {
                        saw_zero_len.set(true);
                    } else if actual_bytes < EIP712_HASH_BYTES {
                        saw_short_len.set(true);
                    } else if actual_bytes > EIP712_HASH_BYTES {
                        saw_long_len.set(true);
                    }
                } else if matches!(
                    err,
                    SignatureDeclarationError::DomainContextLengthOutOfBounds { .. }
                ) {
                    saw_single_fault_ctx.set(true);
                } else if matches!(
                    err,
                    SignatureDeclarationError::ReplayBindingDisallowedForLayer { .. }
                        | SignatureDeclarationError::ZeroExplicitRotationNonce
                        | SignatureDeclarationError::IntentAndVoucherForms(_)
                ) {
                    saw_single_fault_replay.set(true);
                }
                Ok(())
            },
        )
        .is_ok();

    // Assert
    for (form, encoded_len, decoded) in default_views {
        assert!(
            form.message_byte_bounds()
                .contains(decoded.message_bytes.len())
        );
        assert!(encoded_len <= form.max_encoded_bytes());
        if form == eip712_form {
            assert_eq!(decoded.message_bytes.len(), EIP712_HASH_BYTES);
            assert_eq!(encoded_len, 53);
        }
    }
    assert!(valid_ok);
    assert!(malformed_ok);
    assert!(saw_zero_len.get());
    assert!(saw_short_len.get());
    assert!(saw_long_len.get());
    assert!(saw_single_fault_ctx.get());
    assert!(saw_single_fault_replay.get());
} // eip712_default_builder_and_proptest_generators_cover_exact_32_byte_and_single_fault_bounds
