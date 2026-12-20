//! Unit tests for `WalletSessionBinding` encoding, decoding, and `keyed_digest`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ProductKeyedDigestParamsOverrides,
    build_product_keyed_digest_params,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::{
    MAX_WALLET_SESSION_BINDING_ENCODED_BYTES, MalformedWalletSessionBindingParamsOverrides,
    UntrustedWalletSessionDecodeParamsOverrides, WALLET_SESSION_BINDING_EVM_ENCODED_BYTES,
    WalletDeclarationDomain, WalletDeclarationError, WalletIdentifier, WalletSessionBinding,
    WalletSessionBindingConstructorParamsOverrides, WalletSessionBindingReceiptParamsOverrides,
    WalletSessionBindingViewOverrides, WalletSessionFormDescriptor, WalletSigningProtocol,
    build_malformed_wallet_session_binding, build_untrusted_wallet_session_decode_params,
    build_wallet_session_binding, build_wallet_session_binding_constructor_params,
    build_wallet_session_binding_receipt_params, build_wallet_session_binding_view,
};

/// Covers: IW-07, BS32, BRANCH-SESSION-ENCODE-MEMBER-NAMESPACE-OR-PROTOCOL-MISMATCH, BRANCH-SESSION-ENCODE-ACCOUNT-SCHEME-OR-COMMITMENT-REFUSED, BRANCH-SESSION-ENCODE-VALID
/// Contract: WalletSessionBinding::try_new refuses member, namespace, protocol, account-chain, Chain_PQ non-ML-DSA-87 scheme, and zero key-commitment errors while encoding valid Base and Chain_PQ sessions.
/// Arrange: session constructor params targeting each refusal path plus valid Base and Chain_PQ views.
/// Act: invoke WalletSessionBinding::try_new across all refusal and valid cases.
/// Assert: every invalid view yields its exact typed error and valid bindings carry their declared form_descriptor.
#[test]
fn session_binding_try_new_enforces_bs32_and_commitment_invariants() {
    // Arrange
    let wrong_member_view = build_wallet_session_binding_view(WalletSessionBindingViewOverrides {
        wallet_identifier: Some(WalletIdentifier::WalletConnect),
        ..WalletSessionBindingViewOverrides::default()
    });
    let wrong_protocol_view =
        build_wallet_session_binding_view(WalletSessionBindingViewOverrides {
            signing_protocol: Some(WalletSigningProtocol::ChainPqCtSignIntent),
            ..WalletSessionBindingViewOverrides::default()
        });
    let other_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(1),
    });
    let wrong_account_chain =
        build_wallet_session_binding_view(WalletSessionBindingViewOverrides {
            active_chain_id: Some(other_chain.clone()),
            active_account: Some(
                build_wallet_session_binding_view(WalletSessionBindingViewOverrides::default())
                    .active_account,
            ),
            ..WalletSessionBindingViewOverrides::default()
        });
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let wrong_namespace_view =
        build_wallet_session_binding_view(WalletSessionBindingViewOverrides {
            wallet_identifier: Some(WalletIdentifier::WalletConnect),
            active_chain_id: Some(pq_chain.clone()),
            ..WalletSessionBindingViewOverrides::default()
        });
    let pq_bad_scheme = build_wallet_session_binding_view(WalletSessionBindingViewOverrides {
        wallet_identifier: Some(WalletIdentifier::WalletConnect),
        active_chain_id: Some(pq_chain),
        signer_scheme: Some(SignatureSchemeId::Secp256k1),
        ..WalletSessionBindingViewOverrides::default()
    });
    let zero_commitment = build_wallet_session_binding_view(WalletSessionBindingViewOverrides {
        signer_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
        ..WalletSessionBindingViewOverrides::default()
    });
    let valid_base =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default());
    let valid_pq = build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
        form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
        view: None,
    });

    let refusal_cases = [
        (
            "wrong_member",
            build_wallet_session_binding_constructor_params(
                WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
                    view: Some(wrong_member_view),
                },
            ),
            WalletDeclarationError::SessionWalletMemberMismatch {
                expected_member: WalletIdentifier::Eip1193,
                actual_member: WalletIdentifier::WalletConnect,
            },
        ),
        (
            "wrong_namespace",
            build_wallet_session_binding_constructor_params(
                WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
                    view: Some(wrong_namespace_view),
                },
            ),
            WalletDeclarationError::NamespaceUnsupportedByWalletMember {
                wallet_identifier: WalletIdentifier::WalletConnect,
                namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "wrong_protocol",
            build_wallet_session_binding_constructor_params(
                WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
                    view: Some(wrong_protocol_view),
                },
            ),
            WalletDeclarationError::SessionProtocolMismatch {
                expected_protocol: WalletSigningProtocol::Eip712TypedDataV4,
                actual_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
            },
        ),
        (
            "wrong_account_chain",
            build_wallet_session_binding_constructor_params(
                WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
                    view: Some(wrong_account_chain.clone()),
                },
            ),
            WalletDeclarationError::AccountChainIdMismatch {
                expected_chain_id: Box::new(other_chain),
                actual_chain_id: Box::new(wrong_account_chain.active_account.chain_id().clone()),
            },
        ),
        (
            "pq_bad_scheme",
            build_wallet_session_binding_constructor_params(
                WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(
                        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                    ),
                    view: Some(pq_bad_scheme),
                },
            ),
            WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction {
                protocol: WalletSigningProtocol::ChainPqCtSignIntent,
                action_kind: IntentActionKind::BindHandshakeKey,
                actual_scheme: SignatureSchemeId::Secp256k1,
            },
        ),
        (
            "zero_commitment",
            build_wallet_session_binding_constructor_params(
                WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
                    view: Some(zero_commitment),
                },
            ),
            WalletDeclarationError::ZeroSignerKeyCommitment,
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(label, params, expected)| (label, WalletSessionBinding::try_new(params), expected))
        .collect();

    // Assert
    for (label, outcome, expected) in refusal_outcomes {
        assert_eq!(outcome, Err(expected), "case {label}");
    }
    assert_eq!(
        valid_base.form_descriptor(),
        WalletSessionFormDescriptor::Eip1193BaseEip712
    );
    assert_eq!(
        valid_pq.form_descriptor(),
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent
    );
} // session_binding_try_new_enforces_bs32_and_commitment_invariants

/// Covers: IW-07, BS32, BRANCH-SESSION-DECODE-RECEIPT-FORM-MISMATCH, BRANCH-SESSION-DECODE-UNTRUSTED-FRAMING-OR-VERSION-REFUSED, BRANCH-SESSION-DECODE-WIRE-CODE-OR-INVARIANT-REFUSED, BRANCH-SESSION-DECODE-VALID, BRANCH-SESSION-KEYED-DIGEST
/// Contract: WalletSessionBinding decode_receipt and decode_untrusted_bytes refuse form mismatches, bad framing/versions, and invalid wire codes while round-tripping valid frames and computing bounded keyed_digest.
/// Arrange: valid session binding, malformed raw frames (empty, oversized, version 0, wrong length, unknown wire code), and digest secrets/contexts.
/// Act: invoke decode_receipt, decode_untrusted_bytes, and keyed_digest across refusal and success paths.
/// Assert: every refusal matches its exact error variant, valid frames round-trip, and keyed_digest is deterministic and domain-sensitive.
#[test]
fn session_binding_decode_and_keyed_digest_enforce_framing_and_bounds() {
    // Arrange
    let binding =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default());
    let valid_bytes = binding.raw_encoding_for_test().to_vec();
    let mut bad_member_wire = valid_bytes.clone();
    bad_member_wire[1] = 0_u8;
    let wrapped_bad_version =
        build_malformed_wallet_session_binding(MalformedWalletSessionBindingParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
            raw_bytes: Some(vec![2_u8; WALLET_SESSION_BINDING_EVM_ENCODED_BYTES]),
        });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let oversized_ctx = vec![0xAA_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];

    // Act
    let form_mismatch = binding.decode_receipt(build_wallet_session_binding_receipt_params(
        WalletSessionBindingReceiptParamsOverrides {
            accepted_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
        },
    ));
    let empty_err =
        WalletSessionBinding::decode_untrusted_bytes(build_untrusted_wallet_session_decode_params(
            &[],
            UntrustedWalletSessionDecodeParamsOverrides::default(),
        ));
    let oversized_err =
        WalletSessionBinding::decode_untrusted_bytes(build_untrusted_wallet_session_decode_params(
            &[1_u8; MAX_WALLET_SESSION_BINDING_ENCODED_BYTES + 1],
            UntrustedWalletSessionDecodeParamsOverrides::default(),
        ));
    let bad_ver_err =
        wrapped_bad_version.decode_receipt(build_wallet_session_binding_receipt_params(
            WalletSessionBindingReceiptParamsOverrides::default(),
        ));
    let wrong_len_err =
        WalletSessionBinding::decode_untrusted_bytes(build_untrusted_wallet_session_decode_params(
            &[1_u8; 20],
            UntrustedWalletSessionDecodeParamsOverrides::default(),
        ));
    let bad_wire_err =
        WalletSessionBinding::decode_untrusted_bytes(build_untrusted_wallet_session_decode_params(
            &bad_member_wire,
            UntrustedWalletSessionDecodeParamsOverrides::default(),
        ));
    let decoded_untrusted =
        WalletSessionBinding::decode_untrusted_bytes(build_untrusted_wallet_session_decode_params(
            &valid_bytes,
            UntrustedWalletSessionDecodeParamsOverrides::default(),
        ))
        .expect("valid canonical bytes decode cleanly");
    let decoded_view = decoded_untrusted
        .decode_receipt(build_wallet_session_binding_receipt_params(
            WalletSessionBindingReceiptParamsOverrides::default(),
        ))
        .expect("decoded session passes receipt decode");
    let ctx_err = binding.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"digest-key",
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let digest_a = binding
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"digest-key",
            b"ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("valid keyed_digest succeeds");
    let digest_a_repeat = binding
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"digest-key",
            b"ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("repeated keyed_digest succeeds");
    let digest_b = binding
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            b"digest-key",
            b"ctx-b",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("distinct context keyed_digest succeeds");

    // Assert
    assert_eq!(
        form_mismatch,
        Err(WalletDeclarationError::SessionFormMismatch {
            expected_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
            actual_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        })
    );
    assert_eq!(empty_err, Err(WalletDeclarationError::EmptyProductEncoding));
    assert_eq!(
        oversized_err,
        Err(WalletDeclarationError::ProductEncodingExceedsMaximum {
            max_bytes: MAX_WALLET_SESSION_BINDING_ENCODED_BYTES,
            actual_bytes: MAX_WALLET_SESSION_BINDING_ENCODED_BYTES + 1,
        })
    );
    assert_eq!(
        bad_ver_err,
        Err(WalletDeclarationError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        wrong_len_err,
        Err(WalletDeclarationError::InvalidFixedEncodingLength {
            expected_bytes: WALLET_SESSION_BINDING_EVM_ENCODED_BYTES,
            actual_bytes: 20,
        })
    );
    assert_eq!(
        bad_wire_err,
        Err(WalletDeclarationError::UnknownWireCode {
            domain: WalletDeclarationDomain::MemberIdentifier,
            wire_code: 0,
        })
    );
    assert_eq!(decoded_untrusted, binding);
    assert_eq!(decoded_view.wallet_identifier, WalletIdentifier::Eip1193);
    assert_eq!(
        ctx_err,
        Err(WalletDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(digest_a, digest_a_repeat);
    assert_ne!(digest_a, digest_b);
} // session_binding_decode_and_keyed_digest_enforce_framing_and_bounds
