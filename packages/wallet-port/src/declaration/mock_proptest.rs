//! Multi-sample seeded `proptest` form builders for `Caip10AccountId`, `WalletSessionBinding`, and `WalletSigningRequest`.

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams,
    EIP712_HASH_BYTES, Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind,
    IntentNonce, IntentNonceConstructorParams, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    WALLET_DIGEST_ENCODING_CHUNK_BYTES, WalletCustodyIsolationPosture, WalletSessionFormDescriptor,
    WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::{
    ChainPqCaip10AccountId, ChainPqCaip10AccountIdConstructorParams, Eip155Caip10AccountId,
    Eip155Caip10AccountIdConstructorParams,
};
use super::interface_error::{
    Caip10AccountIdStrategy, WalletSessionBindingStrategy, WalletSigningRequestStrategy,
};
use super::interface_products::{
    BaseEip712SigningRequestView, ChainPqSigningRequestView, WalletSessionBinding,
    WalletSessionBindingConstructorParams, WalletSessionBindingView, WalletSigningRequest,
    WalletSigningRequestConstructorParams, WalletSigningRequestView,
};

fn non_zero_bytes_20() -> impl Strategy<Value = [u8; EVM_PRINCIPAL_ID_BYTES]> {
    (
        any::<[u8; EVM_PRINCIPAL_ID_BYTES]>(),
        0usize..EVM_PRINCIPAL_ID_BYTES,
        1u8..=u8::MAX,
    )
        .prop_map(|(mut bytes, idx, non_zero)| {
            if bytes.iter().all(|&b| b == 0) {
                bytes[idx] = non_zero;
            }
            bytes
        })
}

fn non_zero_bytes_32() -> impl Strategy<Value = [u8; EIP712_HASH_BYTES]> {
    (
        any::<[u8; EIP712_HASH_BYTES]>(),
        0usize..EIP712_HASH_BYTES,
        1u8..=u8::MAX,
    )
        .prop_map(|(mut bytes, idx, non_zero)| {
            if bytes.iter().all(|&b| b == 0) {
                bytes[idx] = non_zero;
            }
            bytes
        })
}

fn non_zero_bytes_64() -> impl Strategy<Value = [u8; BYTES64_IDENTIFIER_BYTES]> {
    (
        proptest::collection::vec(any::<u8>(), BYTES64_IDENTIFIER_BYTES),
        0usize..BYTES64_IDENTIFIER_BYTES,
        1u8..=u8::MAX,
    )
        .prop_map(|(vec, idx, non_zero)| {
            let mut bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
            bytes.copy_from_slice(&vec);
            if bytes.iter().all(|&b| b == 0) {
                bytes[idx] = non_zero;
            }
            bytes
        })
}

fn arb_eip155_account() -> impl Strategy<Value = Eip155Caip10AccountId> {
    (
        prop_oneof![
            Just(1_u64),
            Just(8_453_u64),
            Just(u64::MAX),
            1_u64..=u64::MAX
        ],
        non_zero_bytes_20(),
    )
        .prop_map(|(chain_id_num, address_bytes)| {
            let chain_id = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams {
                chain_id: chain_id_num,
            })
            .expect("non-zero u64 produces valid Eip155Caip2ChainId");
            Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
                chain_id,
                address_bytes,
            })
            .expect("non-zero 20-byte EVM address produces valid Eip155Caip10AccountId")
        })
}

fn arb_chain_pq_account() -> impl Strategy<Value = ChainPqCaip10AccountId> {
    (
        prop_oneof![
            Just(1_u64),
            Just(512_001_u64),
            Just(u64::MAX),
            1_u64..=u64::MAX
        ],
        non_zero_bytes_64(),
    )
        .prop_map(|(chain_id_num, address_bytes)| {
            let chain_id = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
                chain_id: chain_id_num,
            })
            .expect("non-zero u64 produces valid ChainPqCaip2ChainId");
            ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
                chain_id,
                address_bytes,
            })
            .expect("non-zero 64-byte principal produces valid ChainPqCaip10AccountId")
        })
}

/// Multi-sample seeded `proptest` form builder emitting valid [`super::Caip10AccountId`] values for `namespace`.
pub fn arb_caip10_account_id_for_namespace(
    namespace: Caip2ChainNamespace,
) -> Caip10AccountIdStrategy {
    match namespace {
        Caip2ChainNamespace::Eip155 => arb_eip155_account()
            .prop_map(Eip155Caip10AccountId::into_caip10_account_id)
            .boxed(),
        Caip2ChainNamespace::ChainPq => arb_chain_pq_account()
            .prop_map(ChainPqCaip10AccountId::into_caip10_account_id)
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder emitting valid [`super::Caip10AccountId`] values across all `CAIP-2` namespaces.
pub fn arb_caip10_account_id() -> Caip10AccountIdStrategy {
    select(Caip2ChainNamespace::ALL.to_vec())
        .prop_flat_map(arb_caip10_account_id_for_namespace)
        .boxed()
}

/// Multi-sample seeded `proptest` form builder emitting valid [`WalletSessionBinding`] values for `form_descriptor`.
pub fn arb_wallet_session_binding_for_form(
    form_descriptor: WalletSessionFormDescriptor,
) -> WalletSessionBindingStrategy {
    let scheme_strategy = match form_descriptor.caip2_namespace() {
        Caip2ChainNamespace::Eip155 => select(SignatureSchemeId::ALL.to_vec()).boxed(),
        Caip2ChainNamespace::ChainPq => Just(SignatureSchemeId::MlDsa87).boxed(),
    };
    (
        arb_caip10_account_id_for_namespace(form_descriptor.caip2_namespace()),
        scheme_strategy,
        non_zero_bytes_64(),
    )
        .prop_map(
            move |(active_account, signer_scheme, signer_key_commitment)| {
                let view = WalletSessionBindingView {
                    wallet_identifier: form_descriptor.wallet_identifier(),
                    active_chain_id: active_account.chain_id().clone(),
                    active_account,
                    signing_protocol: form_descriptor.signing_protocol(),
                    signer_scheme,
                    signer_key_commitment,
                    isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
                };
                WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("generated WalletSessionBinding satisfies form_descriptor invariants")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder emitting valid [`WalletSessionBinding`] values across all `3` closed session forms.
pub fn arb_wallet_session_binding() -> WalletSessionBindingStrategy {
    select(WalletSessionFormDescriptor::ALL.to_vec())
        .prop_flat_map(arb_wallet_session_binding_for_form)
        .boxed()
}

/// Multi-sample seeded `proptest` form builder emitting valid [`WalletSigningRequest`] values for `form_descriptor`.
pub fn arb_wallet_signing_request_for_form(
    form_descriptor: WalletSigningRequestFormDescriptor,
) -> WalletSigningRequestStrategy {
    let second_chunk_min = WALLET_DIGEST_ENCODING_CHUNK_BYTES
        .checked_add(1)
        .expect("WALLET_DIGEST_ENCODING_CHUNK_BYTES + 1 fits usize");
    let second_chunk_interior_start = second_chunk_min
        .checked_add(1)
        .expect("WALLET_DIGEST_ENCODING_CHUNK_BYTES + 2 fits usize");
    let payload_strategy = (
        prop_oneof![
            Just(MIN_INTENT_CALL_PAYLOAD_BYTES),
            2_usize..=256_usize,
            257_usize..=1_024_usize,
            1_025_usize..WALLET_DIGEST_ENCODING_CHUNK_BYTES,
            Just(WALLET_DIGEST_ENCODING_CHUNK_BYTES),
            Just(second_chunk_min),
            second_chunk_interior_start..MAX_INTENT_CALL_PAYLOAD_BYTES,
            Just(MAX_INTENT_CALL_PAYLOAD_BYTES),
        ],
        1_u8..=u8::MAX,
    )
        .prop_map(|(len, fill)| vec![fill; len])
        .boxed();
    let nonce_strategy =
        prop_oneof![Just(0_u64), Just(1_u64), Just(u64::MAX), 2_u64..u64::MAX].boxed();
    let expiry_strategy = prop_oneof![Just(1_u64), Just(u64::MAX), 2_u64..u64::MAX].boxed();
    match form_descriptor {
        WalletSigningRequestFormDescriptor::BaseEip712 => (
            arb_eip155_account(),
            non_zero_bytes_20(),
            non_zero_bytes_20(),
            select(IntentActionKind::ALL.to_vec()),
            nonce_strategy,
            expiry_strategy,
            non_zero_bytes_32(),
            non_zero_bytes_32(),
            payload_strategy,
            select(SignatureSchemeId::ALL.to_vec()),
            non_zero_bytes_64(),
        )
            .prop_map(
                |(
                    expected_signer_account,
                    target_contract,
                    acting_identity,
                    action_kind,
                    nonce_counter,
                    expires_at_unix_seconds,
                    eip712_domain_separator,
                    eip712_struct_hash,
                    call_payload,
                    raw_scheme,
                    expected_signer_key_commitment,
                )| {
                    let expected_signer_scheme =
                        if action_kind == IntentActionKind::RotatePqKeyCommitment {
                            SignatureSchemeId::MlDsa87
                        } else {
                            raw_scheme
                        };
                    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        counter: nonce_counter,
                    })
                    .expect("IntentCounter nonce always succeeds");
                    let view = WalletSigningRequestView::BaseEip712(BaseEip712SigningRequestView {
                        chain_id: expected_signer_account.chain_id().clone(),
                        target_contract,
                        acting_identity,
                        expected_signer_account,
                        action_kind,
                        intent_nonce,
                        expires_at_unix_seconds,
                        eip712_domain_separator,
                        eip712_struct_hash,
                        call_payload,
                        expected_signer_scheme,
                        expected_signer_key_commitment,
                    });
                    WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
                        form_descriptor: WalletSigningRequestFormDescriptor::BaseEip712,
                        view,
                    })
                    .expect("generated BaseEip712 WalletSigningRequest satisfies invariants")
                },
            )
            .boxed(),
        WalletSigningRequestFormDescriptor::ChainPqSignIntent => (
            arb_chain_pq_account(),
            non_zero_bytes_64(),
            non_zero_bytes_64(),
            select(IntentActionKind::ALL.to_vec()),
            nonce_strategy,
            expiry_strategy,
            non_zero_bytes_64(),
            payload_strategy,
            non_zero_bytes_64(),
        )
            .prop_map(
                |(
                    expected_signer_account,
                    target_contract,
                    acting_identity,
                    action_kind,
                    nonce_counter,
                    expires_at_unix_seconds,
                    unsigned_intent_digest,
                    call_payload,
                    expected_signer_key_commitment,
                )| {
                    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        counter: nonce_counter,
                    })
                    .expect("IntentCounter nonce always succeeds");
                    let view =
                        WalletSigningRequestView::ChainPqSignIntent(ChainPqSigningRequestView {
                            chain_id: expected_signer_account.chain_id().clone(),
                            target_contract,
                            acting_identity,
                            expected_signer_account,
                            action_kind,
                            intent_nonce,
                            expires_at_unix_seconds,
                            unsigned_intent_digest,
                            call_payload,
                            expected_signer_scheme: SignatureSchemeId::MlDsa87,
                            expected_signer_key_commitment,
                        });
                    WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
                        form_descriptor: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
                        view,
                    })
                    .expect("generated ChainPqSignIntent WalletSigningRequest satisfies invariants")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder emitting valid [`WalletSigningRequest`] values across both closed forms.
pub fn arb_wallet_signing_request() -> WalletSigningRequestStrategy {
    select(WalletSigningRequestFormDescriptor::ALL.to_vec())
        .prop_flat_map(arb_wallet_signing_request_for_form)
        .boxed()
}
