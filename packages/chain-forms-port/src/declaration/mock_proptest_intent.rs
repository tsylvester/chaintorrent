//! Multi-sample seeded `proptest` valid-form builders across both [`ChainIntentTranscriptFormDescriptor`] variants and declared bounds.

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy, prop_oneof};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, EIP712_HASH_BYTES, IntentActionKind,
    IntentNonceConstructorParamsOverrides, build_caip2_chain_id, build_intent_nonce,
};

use super::interface::{
    ChainIntentTranscriptFormDescriptor, EVM_TRANSCRIPT_DIGEST_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES,
};
use super::interface_error::ChainIntentTranscriptProductStrategy;
use super::interface_products::{
    ChainIntentTranscriptConstructorParams, ChainIntentTranscriptProduct,
    ChainIntentTranscriptView, EvmIntentTranscriptView, PqIntentTranscriptView,
};
use super::mock::default_principal_for_chain;
use super::mock_proptest::{
    arb_call_payload_bytes, arb_nonzero_fixed_bytes, arb_word_aligned_wire_bytes,
};

/// Multi-sample `proptest` valid-form builder for a specific [`ChainIntentTranscriptFormDescriptor`] variant.
pub fn arb_chain_intent_transcript_product_for_form(
    form: ChainIntentTranscriptFormDescriptor,
) -> ChainIntentTranscriptProductStrategy {
    let layout = form.word_layout();
    let namespace = form.caip2_namespace();
    let actions = IntentActionKind::ALL;
    match form {
        ChainIntentTranscriptFormDescriptor::EvmEip712 => (
            1_u64..=10_000_000_u64,
            1_u8..=250_u8,
            0_usize..actions.len(),
            prop_oneof![
                Just(0_u64),
                Just(1_u64),
                Just(u64::MAX),
                2_u64..=1_000_000_u64
            ],
            1_u64..=4_102_444_800_u64,
            arb_call_payload_bytes(),
            arb_nonzero_fixed_bytes::<EIP712_HASH_BYTES>(),
            arb_nonzero_fixed_bytes::<EIP712_HASH_BYTES>(),
            arb_nonzero_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>(),
            arb_nonzero_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>(),
            arb_word_aligned_wire_bytes(layout, 32),
        )
            .prop_map(
                move |(
                    chain_id,
                    seed_byte,
                    action_idx,
                    nonce_counter,
                    expires_at_unix_seconds,
                    call_payload,
                    domain_sep,
                    struct_hash,
                    evm_sig_digest,
                    evm_txid,
                    wire_bytes,
                )| {
                    let b1 = seed_byte.max(1);
                    let b2 = b1.wrapping_add(1).max(1);
                    let caip2_chain_id =
                        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(namespace),
                            chain_id: Some(chain_id),
                        });
                    let intent_nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
                        replay_mode: None,
                        counter: Some(nonce_counter),
                    });
                    let view = ChainIntentTranscriptView::EvmEip712(EvmIntentTranscriptView {
                        caip2_chain_id,
                        target_contract: default_principal_for_chain(
                            form.chain_forms_identifier(),
                            b1,
                        ),
                        acting_identity: default_principal_for_chain(
                            form.chain_forms_identifier(),
                            b2,
                        ),
                        action_kind: actions[action_idx],
                        intent_nonce,
                        expires_at_unix_seconds,
                        call_payload,
                        eip712_domain_separator: domain_sep,
                        eip712_struct_hash: struct_hash,
                        eip712_signing_digest: evm_sig_digest,
                        unsigned_txid: evm_txid,
                        canonical_unsigned_transcript_bytes: wire_bytes,
                    });
                    ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
                        form_descriptor: form,
                        view,
                    })
                    .expect("seeded valid EVM intent transcript form sample encodes cleanly")
                },
            )
            .boxed(),
        ChainIntentTranscriptFormDescriptor::PqMlDsa87 => (
            1_u64..=10_000_000_u64,
            1_u8..=250_u8,
            0_usize..actions.len(),
            prop_oneof![
                Just(0_u64),
                Just(1_u64),
                Just(u64::MAX),
                2_u64..=1_000_000_u64
            ],
            1_u64..=4_102_444_800_u64,
            arb_call_payload_bytes(),
            arb_nonzero_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>(),
            arb_nonzero_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>(),
            arb_word_aligned_wire_bytes(layout, 32),
        )
            .prop_map(
                move |(
                    chain_id,
                    seed_byte,
                    action_idx,
                    nonce_counter,
                    expires_at_unix_seconds,
                    call_payload,
                    pq_sig_digest,
                    pq_txid,
                    wire_bytes,
                )| {
                    let b1 = seed_byte.max(1);
                    let b2 = b1.wrapping_add(1).max(1);
                    let caip2_chain_id =
                        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(namespace),
                            chain_id: Some(chain_id),
                        });
                    let intent_nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
                        replay_mode: None,
                        counter: Some(nonce_counter),
                    });
                    let view = ChainIntentTranscriptView::PqMlDsa87(PqIntentTranscriptView {
                        caip2_chain_id,
                        target_contract: default_principal_for_chain(
                            form.chain_forms_identifier(),
                            b1,
                        ),
                        acting_identity: default_principal_for_chain(
                            form.chain_forms_identifier(),
                            b2,
                        ),
                        action_kind: actions[action_idx],
                        intent_nonce,
                        expires_at_unix_seconds,
                        call_payload,
                        unsigned_intent_digest: pq_sig_digest,
                        unsigned_txid: pq_txid,
                        canonical_unsigned_transcript_bytes: wire_bytes,
                    });
                    ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
                        form_descriptor: form,
                        view,
                    })
                    .expect("seeded valid PQ intent transcript form sample encodes cleanly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample `proptest` valid-form builder spanning both [`ChainIntentTranscriptFormDescriptor`] variants.
pub fn arb_chain_intent_transcript_product() -> ChainIntentTranscriptProductStrategy {
    let all = ChainIntentTranscriptFormDescriptor::ALL;
    (0_usize..all.len())
        .prop_flat_map(move |idx| arb_chain_intent_transcript_product_for_form(all[idx]))
        .boxed()
}
