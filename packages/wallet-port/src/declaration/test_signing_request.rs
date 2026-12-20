//! Unit tests for `WalletSigningRequest`, chunk-folded `keyed_digest`, and `WalletSigningRequestView::assemble_signed_intent`.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    ProductKeyedDigestParamsOverrides, build_product_keyed_digest_params,
};
use protocol_products::intent_and_voucher_forms::{
    EIP712_HASH_BYTES, Eip155Caip2ChainIdConstructorParamsOverrides, EvmSignedIntentView,
    IntentActionKind, IntentAndVoucherDomain, IntentAndVoucherFormsError,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, PqSignedIntentView,
    SignedIntentFormDescriptor, SignedIntentReceiptParamsOverrides, SignedIntentView,
    build_eip155_caip2_chain_id, build_signed_intent_receipt_params,
};
use protocol_products::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::{
    AssembleSignedIntentParamsOverrides, BaseEip712SigningRequestViewOverrides,
    ChainPqSigningRequestViewOverrides, MalformedWalletSigningRequestParamsOverrides,
    UntrustedWalletSigningRequestDecodeParamsOverrides, WALLET_DIGEST_ENCODING_CHUNK_BYTES,
    WalletDeclarationError, WalletSigningProtocol, WalletSigningRequest,
    WalletSigningRequestConstructorParamsOverrides, WalletSigningRequestFormDescriptor,
    WalletSigningRequestReceiptParamsOverrides, WalletSigningRequestView,
    build_assemble_signed_intent_params, build_base_eip712_signing_request_view,
    build_chain_pq_signing_request_view, build_malformed_wallet_signing_request,
    build_untrusted_wallet_signing_request_decode_params, build_wallet_signing_request,
    build_wallet_signing_request_constructor_params, build_wallet_signing_request_receipt_params,
};

/// Covers: IW-07, BS32, BRANCH-REQUEST-ENCODE-FORM-OR-ACCOUNT-MISMATCH, BRANCH-REQUEST-ENCODE-ZERO-FIELD-OR-PAYLOAD-BOUNDS-REFUSED, BRANCH-REQUEST-ENCODE-DISALLOWED-SIGNER-SCHEME-REFUSED, BRANCH-REQUEST-ENCODE-VALID
/// Contract: WalletSigningRequest::try_new refuses descriptor/view mismatch, account chain mismatch, all zero fields, out-of-bounds payloads, and non-ML-DSA-87 PQ/rotation schemes while encoding valid requests.
/// Arrange: signing-request views triggering each refusal plus valid Base and Chain_PQ views.
/// Act: call WalletSigningRequest::try_new on each case.
/// Assert: every invalid view fails with its exact typed WalletDeclarationError and valid views encode cleanly.
#[test]
fn signing_request_try_new_refuses_invalid_fields_and_disallowed_schemes() {
    // Arrange
    let base_view =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides::default());
    let pq_view =
        build_chain_pq_signing_request_view(ChainPqSigningRequestViewOverrides::default());
    let wrong_chain_base =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            chain_id: Some(build_eip155_caip2_chain_id(
                Eip155Caip2ChainIdConstructorParamsOverrides { chain_id: Some(1) },
            )),
            expected_signer_account: Some(base_view.expected_signer_account.clone()),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let zero_contract =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            target_contract: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let zero_identity =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            acting_identity: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let zero_expiry =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            expires_at_unix_seconds: Some(0),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let zero_domain =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            eip712_domain_separator: Some([0_u8; EIP712_HASH_BYTES]),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let zero_struct =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            eip712_struct_hash: Some([0_u8; EIP712_HASH_BYTES]),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let zero_pq_digest = build_chain_pq_signing_request_view(ChainPqSigningRequestViewOverrides {
        unsigned_intent_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
        ..ChainPqSigningRequestViewOverrides::default()
    });
    let zero_commitment =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            expected_signer_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let empty_payload =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            call_payload: Some(Vec::new()),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let oversized_payload =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            call_payload: Some(vec![0xAA_u8; MAX_INTENT_CALL_PAYLOAD_BYTES + 1]),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let bad_rotation_scheme =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
            expected_signer_scheme: Some(SignatureSchemeId::Secp256k1),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let expected_wrong_chain_err = WalletDeclarationError::AccountChainIdMismatch {
        expected_chain_id: Box::new(wrong_chain_base.chain_id.as_caip2_chain_id().clone()),
        actual_chain_id: Box::new(
            wrong_chain_base
                .expected_signer_account
                .as_caip10_account_id()
                .chain_id()
                .clone(),
        ),
    };
    let refusal_cases = [
        (
            "form_mismatch",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
                    view: Some(WalletSigningRequestView::BaseEip712(base_view)),
                },
            ),
            WalletDeclarationError::SigningRequestFormMismatch {
                expected_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
                actual_form: WalletSigningRequestFormDescriptor::BaseEip712,
            },
        ),
        (
            "account_chain_mismatch",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(wrong_chain_base)),
                },
            ),
            expected_wrong_chain_err,
        ),
        (
            "zero_contract",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(zero_contract)),
                },
            ),
            WalletDeclarationError::ZeroTargetContract,
        ),
        (
            "zero_identity",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(zero_identity)),
                },
            ),
            WalletDeclarationError::ZeroActingIdentity,
        ),
        (
            "zero_expiry",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(zero_expiry)),
                },
            ),
            WalletDeclarationError::ZeroIntentExpiry,
        ),
        (
            "zero_domain",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(zero_domain)),
                },
            ),
            WalletDeclarationError::ZeroEip712DomainSeparator,
        ),
        (
            "zero_struct",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(zero_struct)),
                },
            ),
            WalletDeclarationError::ZeroEip712StructHash,
        ),
        (
            "zero_pq_digest",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
                    view: Some(WalletSigningRequestView::ChainPqSignIntent(zero_pq_digest)),
                },
            ),
            WalletDeclarationError::ZeroUnsignedIntentDigest,
        ),
        (
            "zero_commitment",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(zero_commitment)),
                },
            ),
            WalletDeclarationError::ZeroSignerKeyCommitment,
        ),
        (
            "empty_payload",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(empty_payload)),
                },
            ),
            WalletDeclarationError::CallPayloadLengthOutOfBounds {
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            "oversized_payload",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(oversized_payload)),
                },
            ),
            WalletDeclarationError::CallPayloadLengthOutOfBounds {
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                actual_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES + 1,
            },
        ),
        (
            "bad_rotation_scheme",
            build_wallet_signing_request_constructor_params(
                WalletSigningRequestConstructorParamsOverrides {
                    form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
                    view: Some(WalletSigningRequestView::BaseEip712(bad_rotation_scheme)),
                },
            ),
            WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction {
                protocol: WalletSigningProtocol::Eip712TypedDataV4,
                action_kind: IntentActionKind::RotatePqKeyCommitment,
                actual_scheme: SignatureSchemeId::Secp256k1,
            },
        ),
    ];
    let valid_pq_params = build_wallet_signing_request_constructor_params(
        WalletSigningRequestConstructorParamsOverrides {
            form_descriptor: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
            view: Some(WalletSigningRequestView::ChainPqSignIntent(pq_view)),
        },
    );

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(label, params, expected)| (label, WalletSigningRequest::try_new(params), expected))
        .collect();
    let valid_pq = WalletSigningRequest::try_new(valid_pq_params)
        .expect("valid ChainPqSignIntent encodes cleanly");

    // Assert
    for (label, outcome, expected) in refusal_outcomes {
        assert_eq!(outcome, Err(expected), "case {label}");
    }
    assert_eq!(
        valid_pq.form_descriptor(),
        WalletSigningRequestFormDescriptor::ChainPqSignIntent
    );
} // signing_request_try_new_refuses_invalid_fields_and_disallowed_schemes

/// Covers: IW-07, BS32, BRANCH-REQUEST-DECODE-RECEIPT-FORM-MISMATCH, BRANCH-REQUEST-DECODE-UNTRUSTED-FRAMING-OR-VERSION-REFUSED, BRANCH-REQUEST-DECODE-WIRE-CODE-OR-INVARIANT-REFUSED, BRANCH-REQUEST-DECODE-VALID, BRANCH-REQUEST-CHUNK-FOLDED-KEYED-DIGEST, BRANCH-ASSEMBLE-SIGNED-INTENT-SIGNATURE-REFUSED, BRANCH-ASSEMBLE-SIGNED-INTENT-PRESERVES-UNSIGNED-FIELDS
/// Contract: WalletSigningRequest decode_receipt/decode_untrusted_bytes enforce framing and wire codes, multi-chunk keyed_digest enforces context bounds and folds large payloads deterministically, and assemble_signed_intent refuses invalid signatures while preserving all unsigned fields byte-for-byte.
/// Arrange: valid multi-chunk Base and Chain_PQ signing requests, malformed frames (empty, bad version, truncated, trailing, unknown action code), oversized digest context, and invalid vs valid signature bytes.
/// Act: invoke decode_receipt, decode_untrusted_bytes, keyed_digest, and assemble_signed_intent.
/// Assert: every malformed frame and oversized context fails with its exact error, multi-chunk keyed_digest succeeds deterministically, invalid signature surfaces IntentAndVoucherFormsError, and valid assembly preserves all unsigned fields.
#[test]
fn signing_request_decode_chunk_digest_and_signed_intent_assembly_match_contract() {
    // Arrange
    let multi_chunk_payload = vec![0xAB_u8; WALLET_DIGEST_ENCODING_CHUNK_BYTES + 128];
    let expected_base_view =
        build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
            call_payload: Some(multi_chunk_payload),
            ..BaseEip712SigningRequestViewOverrides::default()
        });
    let large_request =
        build_wallet_signing_request(WalletSigningRequestConstructorParamsOverrides {
            form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
            view: Some(WalletSigningRequestView::BaseEip712(
                expected_base_view.clone(),
            )),
        });
    let valid_bytes = large_request.raw_encoding_for_test().to_vec();
    let mut trailing_bytes = valid_bytes.clone();
    trailing_bytes.push(0x99);
    let mut bad_action_bytes = valid_bytes.clone();
    bad_action_bytes[69] = 0_u8;
    let malformed_ver =
        build_malformed_wallet_signing_request(MalformedWalletSigningRequestParamsOverrides {
            form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
            raw_bytes: Some(vec![9_u8; 225]),
        });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let oversized_ctx = vec![0xAA_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let expected_pq_view =
        build_chain_pq_signing_request_view(ChainPqSigningRequestViewOverrides::default());
    let pq_request = build_wallet_signing_request(WalletSigningRequestConstructorParamsOverrides {
        form_descriptor: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
        view: Some(WalletSigningRequestView::ChainPqSignIntent(
            expected_pq_view.clone(),
        )),
    });

    // Act
    let form_mismatch = large_request.decode_receipt(build_wallet_signing_request_receipt_params(
        WalletSigningRequestReceiptParamsOverrides {
            accepted_form: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
        },
    ));
    let empty_err = WalletSigningRequest::decode_untrusted_bytes(
        build_untrusted_wallet_signing_request_decode_params(
            &[],
            UntrustedWalletSigningRequestDecodeParamsOverrides::default(),
        ),
    );
    let ver_err = malformed_ver.decode_receipt(build_wallet_signing_request_receipt_params(
        WalletSigningRequestReceiptParamsOverrides::default(),
    ));
    let trunc_err = WalletSigningRequest::decode_untrusted_bytes(
        build_untrusted_wallet_signing_request_decode_params(
            &valid_bytes[..100],
            UntrustedWalletSigningRequestDecodeParamsOverrides::default(),
        ),
    );
    let trailing_err = WalletSigningRequest::decode_untrusted_bytes(
        build_untrusted_wallet_signing_request_decode_params(
            &trailing_bytes,
            UntrustedWalletSigningRequestDecodeParamsOverrides::default(),
        ),
    );
    let wire_err = WalletSigningRequest::decode_untrusted_bytes(
        build_untrusted_wallet_signing_request_decode_params(
            &bad_action_bytes,
            UntrustedWalletSigningRequestDecodeParamsOverrides::default(),
        ),
    );
    let decoded_req = WalletSigningRequest::decode_untrusted_bytes(
        build_untrusted_wallet_signing_request_decode_params(
            &valid_bytes,
            UntrustedWalletSigningRequestDecodeParamsOverrides::default(),
        ),
    )
    .expect("valid request decodes cleanly");
    let decoded_view = decoded_req
        .decode_receipt(build_wallet_signing_request_receipt_params(
            WalletSigningRequestReceiptParamsOverrides::default(),
        ))
        .expect("receipt decode succeeds");
    let ctx_err = large_request.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"chunk-key",
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let digest_1 = large_request
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"chunk-key",
            b"ctx",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("chunk-folded keyed_digest succeeds");
    let digest_2 = large_request
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"chunk-key",
            b"ctx",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("chunk-folded keyed_digest is deterministic");
    let bad_sig_err = decoded_view.assemble_signed_intent(build_assemble_signed_intent_params(
        AssembleSignedIntentParamsOverrides {
            signature_bytes: Some(vec![0_u8; 65]),
        },
    ));
    let base_sig_params =
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides::default());
    let expected_base_sig = base_sig_params.signature_bytes.clone();
    let signed_base = decoded_view
        .assemble_signed_intent(base_sig_params)
        .expect("valid signature assembles SignedIntentProduct");
    let pq_view = pq_request
        .decode_receipt(build_wallet_signing_request_receipt_params(
            WalletSigningRequestReceiptParamsOverrides {
                accepted_form: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
            },
        ))
        .expect("pq request decodes");
    let expected_pq_sig = vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES];
    let signed_pq = pq_view
        .assemble_signed_intent(build_assemble_signed_intent_params(
            AssembleSignedIntentParamsOverrides {
                signature_bytes: Some(expected_pq_sig.clone()),
            },
        ))
        .expect("valid ML-DSA-87 signature assembles PqNativeMlDsa87 SignedIntentProduct");
    let decoded_signed_base = signed_base
        .decode_receipt(build_signed_intent_receipt_params(
            SignedIntentReceiptParamsOverrides {
                accepted_form: Some(SignedIntentFormDescriptor::EvmEip712),
            },
        ))
        .expect("assembled Base SignedIntentProduct passes receipt decode");
    let decoded_signed_pq = signed_pq
        .decode_receipt(build_signed_intent_receipt_params(
            SignedIntentReceiptParamsOverrides {
                accepted_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            },
        ))
        .expect("assembled PQ SignedIntentProduct passes receipt decode");

    // Assert
    assert_eq!(
        form_mismatch,
        Err(WalletDeclarationError::SigningRequestFormMismatch {
            expected_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
            actual_form: WalletSigningRequestFormDescriptor::BaseEip712,
        })
    );
    assert_eq!(empty_err, Err(WalletDeclarationError::EmptyProductEncoding));
    assert_eq!(
        ver_err,
        Err(WalletDeclarationError::UnsupportedEncodingVersion { wire_code: 9 })
    );
    assert_eq!(
        trunc_err,
        Err(WalletDeclarationError::TruncatedEncodingFrame {
            expected_min_bytes: WalletSigningRequestFormDescriptor::BaseEip712.header_byte_length(),
            actual_bytes: 100,
        })
    );
    assert_eq!(
        trailing_err,
        Err(WalletDeclarationError::TrailingEncodingBytes {
            expected_bytes: valid_bytes.len(),
            actual_bytes: trailing_bytes.len(),
        })
    );
    let expected_wire_inner = IntentAndVoucherFormsError::UnknownU8WireCode {
        domain: IntentAndVoucherDomain::IntentAction,
        wire_code: 0,
    };
    let wire_err_val = wire_err.expect_err("unknown action wire code must fail");
    assert_eq!(
        wire_err_val,
        WalletDeclarationError::IntentAndVoucherForms(expected_wire_inner.clone())
    );
    assert_eq!(
        wire_err_val
            .source()
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&expected_wire_inner)
    );
    assert_eq!(
        ctx_err,
        Err(WalletDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(digest_1, digest_2);
    assert_eq!(
        bad_sig_err,
        Err(WalletDeclarationError::IntentAndVoucherForms(
            IntentAndVoucherFormsError::ZeroSignatureBytes {
                scheme_id: SignatureSchemeId::Secp256k1,
            }
        ))
    );
    assert_eq!(
        decoded_signed_base,
        SignedIntentView::EvmEip712(EvmSignedIntentView {
            chain_id: expected_base_view.chain_id.chain_id(),
            target_contract: expected_base_view.target_contract,
            acting_identity: expected_base_view.acting_identity,
            action_kind: expected_base_view.action_kind,
            intent_nonce: expected_base_view.intent_nonce,
            expires_at_unix_seconds: expected_base_view.expires_at_unix_seconds,
            eip712_domain_separator: expected_base_view.eip712_domain_separator,
            eip712_struct_hash: expected_base_view.eip712_struct_hash,
            call_payload: expected_base_view.call_payload,
            signer_scheme: expected_base_view.expected_signer_scheme,
            signer_key_commitment: expected_base_view.expected_signer_key_commitment,
            signature_bytes: expected_base_sig,
        })
    );
    assert_eq!(
        decoded_signed_pq,
        SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
            chain_id: expected_pq_view.chain_id.chain_id(),
            target_contract: expected_pq_view.target_contract,
            acting_identity: expected_pq_view.acting_identity,
            action_kind: expected_pq_view.action_kind,
            intent_nonce: expected_pq_view.intent_nonce,
            expires_at_unix_seconds: expected_pq_view.expires_at_unix_seconds,
            unsigned_intent_digest: expected_pq_view.unsigned_intent_digest,
            call_payload: expected_pq_view.call_payload,
            signer_scheme: expected_pq_view.expected_signer_scheme,
            signer_key_commitment: expected_pq_view.expected_signer_key_commitment,
            signature_bytes: expected_pq_sig,
        })
    );
} // signing_request_decode_chunk_digest_and_signed_intent_assembly_match_contract
