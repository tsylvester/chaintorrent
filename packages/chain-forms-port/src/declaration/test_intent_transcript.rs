//! Unit tests for [`ChainIntentTranscriptProduct`] form encoding, single-use form projection, receipt-decoder conformance, and chunk-folded `KMAC256` [`ChainStatementTranscriptProduct::keyed_digest`] / [`ChainIntentTranscriptProduct::keyed_digest`] (`LC-13`, `LC04`, `BS32`, `BS33`, `X33`).

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    ProductKeyedDigestParamsOverrides, build_principal_id, build_product_keyed_digest_params,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES, build_caip2_chain_id,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use super::mock_malformed::wrap_raw_intent_transcript_encoding;
use super::{
    CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG, ChainDeliveryTranscriptFormDescriptor,
    ChainFormsDeclarationError, ChainFormsEncodingVersion,
    ChainIntentTranscriptConstructorParamsOverrides, ChainIntentTranscriptFormDescriptor,
    ChainIntentTranscriptProduct, ChainIntentTranscriptReceiptParamsOverrides,
    ChainIntentTranscriptView, ChainStatementTranscriptConstructorParamsOverrides,
    ChainStatementTranscriptFormDescriptor, ChainStatementTranscriptView, ChainWordLayout,
    EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES, EvmIntentTranscriptViewOverrides,
    EvmStandardDeliveryTranscriptViewOverrides, MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES,
    MAX_INTENT_TRANSCRIPT_WIRE_BYTES, MIN_INTENT_TRANSCRIPT_WIRE_BYTES, PQ_QRVM_WORD_BYTES,
    PQ_TRANSCRIPT_DIGEST_BYTES, PqIntentTranscriptViewOverrides,
    build_chain_intent_transcript_constructor_params, build_chain_intent_transcript_product,
    build_chain_intent_transcript_receipt_params, build_chain_statement_transcript_product,
    build_evm_intent_transcript_view, build_evm_standard_delivery_transcript_view,
    build_pq_intent_transcript_view,
};

/// Covers: BS32, BRANCH-INTENT-TRANSCRIPT-ENCODE-FORM-OR-NAMESPACE-REFUSAL
/// Contract: ChainIntentTranscriptProduct::try_new refuses mismatched outer/view form descriptors and cross-namespace CAIP-2 chain identifiers ahead of serialization.
/// Arrange: PqMlDsa87 outer descriptor paired with EvmEip712 view, and EvmEip712 view carrying a ChainPq CAIP-2 chain ID.
/// Act: invoke ChainIntentTranscriptProduct::try_new on both parameter objects.
/// Assert: mismatched descriptor returns IntentTranscriptFormMismatch and cross-namespace CAIP-2 ID returns Caip2NamespaceMismatch(Eip155, ChainPq).
#[test]
fn intent_transcript_try_new_refuses_form_and_caip2_namespace_mismatches() {
    // Arrange
    let mismatch_params = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
            view: Some(ChainIntentTranscriptView::EvmEip712(
                build_evm_intent_transcript_view(EvmIntentTranscriptViewOverrides::default()),
            )),
        },
    );
    let cross_namespace_caip2 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let cross_namespace_params = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainIntentTranscriptView::EvmEip712(
                build_evm_intent_transcript_view(EvmIntentTranscriptViewOverrides {
                    caip2_chain_id: Some(cross_namespace_caip2),
                    ..EvmIntentTranscriptViewOverrides::default()
                }),
            )),
        },
    );

    // Act
    let mismatch_result = ChainIntentTranscriptProduct::try_new(mismatch_params);
    let cross_namespace_result = ChainIntentTranscriptProduct::try_new(cross_namespace_params);

    // Assert
    assert_eq!(
        mismatch_result,
        Err(ChainFormsDeclarationError::IntentTranscriptFormMismatch {
            expected_form: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
            actual_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
        })
    );
    assert_eq!(
        cross_namespace_result,
        Err(ChainFormsDeclarationError::Caip2NamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
} // intent_transcript_try_new_refuses_form_and_caip2_namespace_mismatches

/// Covers: LC-13, LC04, BS32, BS33, X33, BRANCH-INTENT-TRANSCRIPT-ENCODE-FIELD-OR-ALIGNMENT-REFUSAL
/// Contract: ChainIntentTranscriptProduct::try_new refuses wrong principal widths, zero expiry, out-of-bounds call_payload, zero signing or unsigned_txid digests, out-of-bounds wire lengths, and unaligned canonical_unsigned_transcript_bytes.
/// Arrange: EvmEip712 and PqMlDsa87 views violating principal width, expiry, call_payload bounds, non-zero digests, wire length bounds, and 32B/64B word alignment.
/// Act: invoke ChainIntentTranscriptProduct::try_new on each invalid parameter set.
/// Assert: each call fails closed with the exact typed ChainFormsDeclarationError variant.
#[test]
fn intent_transcript_try_new_refuses_invalid_fields_digests_bounds_and_unaligned_wire_bytes() {
    // Arrange
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: None,
    });
    let wrong_principal = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainIntentTranscriptView::PqMlDsa87(
                build_pq_intent_transcript_view(PqIntentTranscriptViewOverrides {
                    acting_identity: Some(evm_principal),
                    ..PqIntentTranscriptViewOverrides::default()
                }),
            )),
        },
    );
    let zero_expiry = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainIntentTranscriptView::EvmEip712(
                build_evm_intent_transcript_view(EvmIntentTranscriptViewOverrides {
                    expires_at_unix_seconds: Some(0),
                    ..EvmIntentTranscriptViewOverrides::default()
                }),
            )),
        },
    );
    let empty_call_payload = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainIntentTranscriptView::EvmEip712(
                build_evm_intent_transcript_view(EvmIntentTranscriptViewOverrides {
                    call_payload: Some(Vec::new()),
                    ..EvmIntentTranscriptViewOverrides::default()
                }),
            )),
        },
    );
    let zero_txid = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainIntentTranscriptView::EvmEip712(
                build_evm_intent_transcript_view(EvmIntentTranscriptViewOverrides {
                    unsigned_txid: Some([0_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
                    ..EvmIntentTranscriptViewOverrides::default()
                }),
            )),
        },
    );
    let zero_pq_digest = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainIntentTranscriptView::PqMlDsa87(
                build_pq_intent_transcript_view(PqIntentTranscriptViewOverrides {
                    unsigned_intent_digest: Some([0_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
                    ..PqIntentTranscriptViewOverrides::default()
                }),
            )),
        },
    );
    let short_wire = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainIntentTranscriptView::EvmEip712(
                build_evm_intent_transcript_view(EvmIntentTranscriptViewOverrides {
                    canonical_unsigned_transcript_bytes: Some(vec![0x55_u8; EVM_WORD_BYTES]),
                    ..EvmIntentTranscriptViewOverrides::default()
                }),
            )),
        },
    );
    let unaligned_pq = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(ChainIntentTranscriptView::PqMlDsa87(
                build_pq_intent_transcript_view(PqIntentTranscriptViewOverrides {
                    canonical_unsigned_transcript_bytes: Some(vec![0x77_u8; 96]),
                    ..PqIntentTranscriptViewOverrides::default()
                }),
            )),
        },
    );

    // Act
    let wrong_principal_result = ChainIntentTranscriptProduct::try_new(wrong_principal);

    // Assert
    assert_eq!(
        wrong_principal_result,
        Err(ChainFormsDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PrincipalIdFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            }
        ))
    );
    assert_eq!(
        ChainIntentTranscriptProduct::try_new(zero_expiry),
        Err(ChainFormsDeclarationError::ZeroIntentExpiry)
    );
    assert_eq!(
        ChainIntentTranscriptProduct::try_new(empty_call_payload),
        Err(
            ChainFormsDeclarationError::IntentCallPayloadLengthOutOfBounds {
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                actual_bytes: 0,
            }
        )
    );
    assert_eq!(
        ChainIntentTranscriptProduct::try_new(zero_txid),
        Err(ChainFormsDeclarationError::ZeroIntentDigest)
    );
    assert_eq!(
        ChainIntentTranscriptProduct::try_new(zero_pq_digest),
        Err(ChainFormsDeclarationError::ZeroIntentDigest)
    );
    assert_eq!(
        ChainIntentTranscriptProduct::try_new(short_wire),
        Err(
            ChainFormsDeclarationError::IntentTranscriptWireLengthOutOfBounds {
                min_bytes: MIN_INTENT_TRANSCRIPT_WIRE_BYTES,
                max_bytes: MAX_INTENT_TRANSCRIPT_WIRE_BYTES,
                actual_bytes: EVM_WORD_BYTES,
            }
        )
    );
    assert_eq!(
        ChainIntentTranscriptProduct::try_new(unaligned_pq),
        Err(ChainFormsDeclarationError::TranscriptNotWordAligned {
            word_layout: ChainWordLayout::PqWords512,
            word_bytes: PQ_QRVM_WORD_BYTES,
            actual_bytes: 96,
        })
    );
} // intent_transcript_try_new_refuses_invalid_fields_digests_bounds_and_unaligned_wire_bytes

/// Covers: LC-13, LC04, BS32, BS33, X33, BRANCH-INTENT-TRANSCRIPT-ENCODE-VALID, BRANCH-INTENT-TRANSCRIPT-INSPECT-AND-SINGLE-USE-PROJECTION, BRANCH-INTENT-TRANSCRIPT-DECODE-VALID, BRANCH-INTENT-TRANSCRIPT-DECODE-FORM-OR-VERSION-REFUSAL, BRANCH-INTENT-TRANSCRIPT-DECODE-WIRE-OR-INVARIANT-REFUSAL
/// Contract: ChainIntentTranscriptProduct round-trips EvmEip712 and PqMlDsa87 unsigned transcripts, projects PublicUnscoped SignedIntent single-use forms without decoding, and refuses mismatched forms, empty/bad-version buffers, cross-namespace wire tags, bad replay modes, trailing bytes, and oversized buffers.
/// Arrange: valid EvmEip712 and PqMlDsa87 products plus malformed wire encodings mutating version, domain tag, namespace, replay mode, trailing bytes, and byte ceiling.
/// Act: inspect form_descriptor and target_signed_intent_single_use_form, round-trip valid products via decode_receipt, and decode malformed encodings.
/// Assert: valid forms round-trip identically and project PublicSingleUseMaterialKind::SignedIntent, while malformed encodings return their exact typed refusal.
#[test]
fn intent_transcript_round_trips_both_forms_projects_single_use_and_refuses_malformed_wire_frames()
{
    // Arrange
    let evm_form = ChainIntentTranscriptFormDescriptor::EvmEip712;
    let pq_form = ChainIntentTranscriptFormDescriptor::PqMlDsa87;
    let valid_evm =
        build_chain_intent_transcript_product(ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: Some(evm_form),
            view: None,
        });
    let evm_receipt =
        build_chain_intent_transcript_receipt_params(ChainIntentTranscriptReceiptParamsOverrides {
            accepted_form: Some(evm_form),
        });
    let pq_receipt =
        build_chain_intent_transcript_receipt_params(ChainIntentTranscriptReceiptParamsOverrides {
            accepted_form: Some(pq_form),
        });
    let domain_end = 1 + CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG.len();
    let mut wrong_ns = valid_evm.encoding.clone();
    wrong_ns[domain_end + 1] = Caip2ChainNamespace::ChainPq.wire_code();
    let replay_offset = domain_end + 1 + 1 + 8 + 1 + 20 + 20 + 1;
    let mut wrong_replay = valid_evm.encoding.clone();
    wrong_replay[replay_offset] = ReplayKeyingModeIdentifier::RotationCounter.wire_code();
    let mut trailing = valid_evm.encoding.clone();
    trailing.extend_from_slice(&[0xAA, 0xBB]);
    let mut oversized = vec![0_u8; MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES + 1];
    oversized[0] = ChainFormsEncodingVersion::V1.wire_code();

    // Act
    let mismatch_result = valid_evm.decode_receipt(pq_receipt);

    // Assert
    for form in ChainIntentTranscriptFormDescriptor::ALL {
        let params = build_chain_intent_transcript_constructor_params(
            ChainIntentTranscriptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let product =
            ChainIntentTranscriptProduct::try_new(params).expect("valid intent transcript encodes");
        assert_eq!(product.form_descriptor(), form);
        assert_eq!(
            product.target_signed_intent_single_use_form(5_120),
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 5_120,
            }
        );
        let decoded = product
            .decode_receipt(build_chain_intent_transcript_receipt_params(
                ChainIntentTranscriptReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid intent transcript decodes");
        assert_eq!(decoded, expected_view);
    }
    assert_eq!(
        mismatch_result,
        Err(ChainFormsDeclarationError::IntentTranscriptFormMismatch {
            expected_form: pq_form,
            actual_form: evm_form,
        })
    );
    assert_eq!(
        wrap_raw_intent_transcript_encoding(evm_form, Vec::new()).decode_receipt(evm_receipt),
        Err(ChainFormsDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        wrap_raw_intent_transcript_encoding(evm_form, vec![0_u8]).decode_receipt(evm_receipt),
        Err(ChainFormsDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        wrap_raw_intent_transcript_encoding(evm_form, wrong_ns).decode_receipt(evm_receipt),
        Err(ChainFormsDeclarationError::Caip2NamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        wrap_raw_intent_transcript_encoding(evm_form, wrong_replay).decode_receipt(evm_receipt),
        Err(ChainFormsDeclarationError::InvalidIntentReplayKeyingMode {
            actual_mode: ReplayKeyingModeIdentifier::RotationCounter,
        })
    );
    assert_eq!(
        wrap_raw_intent_transcript_encoding(evm_form, trailing).decode_receipt(evm_receipt),
        Err(ChainFormsDeclarationError::TrailingBytesAfterFrame { trailing_bytes: 2 })
    );
    assert_eq!(
        wrap_raw_intent_transcript_encoding(evm_form, oversized).decode_receipt(evm_receipt),
        Err(ChainFormsDeclarationError::EncodedLengthExceedsCeiling {
            actual_bytes: MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES + 1,
            max_bytes: MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES,
        })
    );
} // intent_transcript_round_trips_both_forms_projects_single_use_and_refuses_malformed_wire_frames

/// Covers: BS33, X33, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-OR-OVERFLOW-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS
/// Contract: keyed_digest on ChainStatementTranscriptProduct and ChainIntentTranscriptProduct refuses oversized context (> 32,768 B), propagates SecretWrapperError on invalid digest_key, and produces deterministic domain-separated 64-byte KMAC256 digests including > 32,768-byte multi-chunk folding.
/// Arrange: valid SecretWrapper, oversized 32,769-byte context, empty digest_key, multi-chunk (> 65,536 B) statement transcript, and valid intent transcript.
/// Act: invoke keyed_digest across valid, multi-chunk, oversized-context, and empty-key inputs.
/// Assert: oversized context returns DigestContextExceedsMaximum, empty key returns SecretWrapper(EmptyDigestKey), and valid inputs produce deterministic distinct 64-byte KeyedDigest values across product tags and contexts.
#[test]
fn transcript_products_compute_chunk_folded_keyed_digests_and_enforce_context_and_key_bounds() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let big_statement = build_chain_statement_transcript_product(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: Some(ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            )),
            view: Some(ChainStatementTranscriptView::EvmChainedSchnorr(
                build_evm_standard_delivery_transcript_view(
                    EvmStandardDeliveryTranscriptViewOverrides {
                        canonical_transcript_bytes: Some(vec![0x7E_u8; 65_536]),
                        ..EvmStandardDeliveryTranscriptViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let intent = build_chain_intent_transcript_product(
        ChainIntentTranscriptConstructorParamsOverrides::default(),
    );
    let valid_params = build_product_keyed_digest_params(
        &secret,
        b"chain-forms-idempotency-key",
        b"stage-settlement-ctx",
        ProductKeyedDigestParamsOverrides,
    );
    let alt_ctx_params = build_product_keyed_digest_params(
        &secret,
        b"chain-forms-idempotency-key",
        b"stage-settlement-ctx-2",
        ProductKeyedDigestParamsOverrides,
    );
    let oversized_ctx = vec![0x11_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let oversized_params = build_product_keyed_digest_params(
        &secret,
        b"chain-forms-idempotency-key",
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    );
    let empty_key_params =
        build_product_keyed_digest_params(&secret, b"", b"ctx", ProductKeyedDigestParamsOverrides);

    // Act
    let stmt_d1 = big_statement
        .keyed_digest(valid_params)
        .expect("multi-chunk statement digest succeeds");
    let stmt_d2 = big_statement
        .keyed_digest(valid_params)
        .expect("deterministic statement digest succeeds");
    let stmt_alt = big_statement
        .keyed_digest(alt_ctx_params)
        .expect("alternate context digest succeeds");
    let intent_d1 = intent
        .keyed_digest(valid_params)
        .expect("intent digest succeeds");

    // Assert
    assert_eq!(stmt_d1.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(stmt_d1, stmt_d2);
    assert_ne!(stmt_d1, stmt_alt);
    assert_ne!(stmt_d1, intent_d1);

    assert_eq!(
        big_statement.keyed_digest(oversized_params),
        Err(ChainFormsDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        intent.keyed_digest(oversized_params),
        Err(ChainFormsDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        intent.keyed_digest(empty_key_params),
        Err(ChainFormsDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
} // transcript_products_compute_chunk_folded_keyed_digests_and_enforce_context_and_key_bounds
