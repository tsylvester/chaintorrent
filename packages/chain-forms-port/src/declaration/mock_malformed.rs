//! Shrinking malformed-encoding `proptest` generators wrapping invalid wire frames under valid [`ChainStatementTranscriptFormDescriptor`] and [`ChainIntentTranscriptFormDescriptor`] descriptors.

#![allow(clippy::expect_used)]

use proptest::collection::vec;
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use super::interface::{
    CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG, CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG,
    ChainFormsEncodingVersion, ChainIntentTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES,
    MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES,
};
use super::interface_error::{
    ChainIntentTranscriptProductStrategy, ChainStatementTranscriptProductStrategy,
};
use super::interface_products::{ChainIntentTranscriptProduct, ChainStatementTranscriptProduct};
use super::mock::{
    ChainStatementTranscriptConstructorParamsOverrides, build_chain_statement_transcript_product,
};
use super::mock_intent::{
    ChainIntentTranscriptConstructorParamsOverrides, build_chain_intent_transcript_product,
};

pub(super) fn wrap_raw_statement_transcript_encoding(
    form_descriptor: ChainStatementTranscriptFormDescriptor,
    encoding: Vec<u8>,
) -> ChainStatementTranscriptProduct {
    ChainStatementTranscriptProduct {
        form_descriptor,
        encoding,
    }
}

pub(super) fn wrap_raw_intent_transcript_encoding(
    form_descriptor: ChainIntentTranscriptFormDescriptor,
    encoding: Vec<u8>,
) -> ChainIntentTranscriptProduct {
    ChainIntentTranscriptProduct {
        form_descriptor,
        encoding,
    }
}

/// Generates shrinking malformed [`ChainStatementTranscriptProduct`] instances wrapped under `form`.
pub fn arb_malformed_chain_statement_transcript_product(
    form: ChainStatementTranscriptFormDescriptor,
) -> ChainStatementTranscriptProductStrategy {
    let valid_base = build_chain_statement_transcript_product(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        },
    )
    .encoding;
    let base_len = valid_base.len();
    let domain_offset_end = CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG
        .len()
        .saturating_add(1);
    let other_wire_code = if form.wire_code() == 1 { 2_u8 } else { 1_u8 };

    let empty_strategy = Just(Vec::new());
    let zero_version_strategy = {
        let sample = valid_base.clone();
        Just({
            let mut mutated = sample;
            mutated[0] = 0_u8;
            mutated
        })
    };
    let unsupported_version_strategy = {
        let sample = valid_base.clone();
        (2_u8..=u8::MAX).prop_map(move |bad_ver| {
            let mut mutated = sample.clone();
            mutated[0] = bad_ver;
            mutated
        })
    };
    let bad_domain_tag_strategy = {
        let sample = valid_base.clone();
        (1_usize..domain_offset_end).prop_map(move |idx| {
            let mut mutated = sample.clone();
            mutated[idx] ^= 0xFF_u8;
            mutated
        })
    };
    let mismatched_form_code_strategy = {
        let mut mutated = valid_base.clone();
        mutated[domain_offset_end] = other_wire_code;
        Just(mutated)
    };
    let truncated_strategy = {
        let sample = valid_base.clone();
        (1_usize..base_len).prop_map(move |cut_len| sample[..cut_len].to_vec())
    };
    let trailing_bytes_strategy = {
        let sample = valid_base.clone();
        vec(any::<u8>(), 1..=32).prop_map(move |extra| {
            let mut mutated = sample.clone();
            mutated.extend_from_slice(&extra);
            mutated
        })
    };
    let unaligned_tail_strategy = {
        let mut mutated = valid_base.clone();
        let word_bytes = form.word_layout().word_bytes();
        let tail_wire_len = word_bytes.saturating_mul(2).min(64);
        let wire_len_offset = base_len.saturating_sub(tail_wire_len).saturating_sub(4);
        let unaligned_len = word_bytes.saturating_add(1);
        let bad_wire_len = u32::try_from(unaligned_len).expect("word_bytes + 1 fits in u32");
        if wire_len_offset.saturating_add(4) <= mutated.len() {
            mutated.truncate(wire_len_offset);
            mutated.extend_from_slice(&bad_wire_len.to_be_bytes());
            mutated.extend(std::iter::repeat_n(0xAA_u8, unaligned_len));
        } else {
            mutated.push(0xEE_u8);
        }
        Just(mutated)
    };
    let zeroed_tail_strategy = {
        let mut mutated = valid_base;
        let tail_start = mutated.len().saturating_sub(64);
        for byte in &mut mutated[tail_start..] {
            *byte = 0_u8;
        }
        Just(mutated)
    };
    let oversized_strategy = Just({
        let mut huge = vec![0_u8; MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES + 1];
        huge[0] = ChainFormsEncodingVersion::V1.wire_code();
        huge
    });

    prop_oneof![
        empty_strategy,
        zero_version_strategy,
        unsupported_version_strategy,
        bad_domain_tag_strategy,
        mismatched_form_code_strategy,
        truncated_strategy,
        trailing_bytes_strategy,
        unaligned_tail_strategy,
        zeroed_tail_strategy,
        oversized_strategy,
    ]
    .prop_map(move |raw| wrap_raw_statement_transcript_encoding(form, raw))
    .boxed()
}

/// Generates shrinking malformed [`ChainIntentTranscriptProduct`] instances wrapped under `form`.
pub fn arb_malformed_chain_intent_transcript_product(
    form: ChainIntentTranscriptFormDescriptor,
) -> ChainIntentTranscriptProductStrategy {
    let valid_base =
        build_chain_intent_transcript_product(ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        })
        .encoding;
    let base_len = valid_base.len();
    let domain_offset_end = CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG.len().saturating_add(1);
    let namespace_offset = domain_offset_end.saturating_add(1);
    let principal_width = form.principal_form();
    let p_bytes: usize = match principal_width {
        protocol_products::deployment_identity::PrincipalIdFormDescriptor::EvmBytes20 => 20,
        protocol_products::deployment_identity::PrincipalIdFormDescriptor::ProtocolBytes64 => 64,
    };
    let replay_offset = namespace_offset
        .saturating_add(11)
        .saturating_add(p_bytes)
        .saturating_add(p_bytes);
    let wrong_namespace_code = match form.caip2_namespace() {
        Caip2ChainNamespace::Eip155 => Caip2ChainNamespace::ChainPq.wire_code(),
        Caip2ChainNamespace::ChainPq => Caip2ChainNamespace::Eip155.wire_code(),
    };
    let other_form_code = match form {
        ChainIntentTranscriptFormDescriptor::EvmEip712 => {
            ChainIntentTranscriptFormDescriptor::PqMlDsa87.wire_code()
        }
        ChainIntentTranscriptFormDescriptor::PqMlDsa87 => {
            ChainIntentTranscriptFormDescriptor::EvmEip712.wire_code()
        }
    };

    let empty_strategy = Just(Vec::new());
    let zero_version_strategy = {
        let mut mutated = valid_base.clone();
        mutated[0] = 0_u8;
        Just(mutated)
    };
    let unsupported_version_strategy = {
        let sample = valid_base.clone();
        (2_u8..=u8::MAX).prop_map(move |bad_ver| {
            let mut mutated = sample.clone();
            mutated[0] = bad_ver;
            mutated
        })
    };
    let bad_domain_tag_strategy = {
        let sample = valid_base.clone();
        (1_usize..domain_offset_end).prop_map(move |idx| {
            let mut mutated = sample.clone();
            mutated[idx] ^= 0xFF_u8;
            mutated
        })
    };
    let mismatched_form_code_strategy = {
        let mut mutated = valid_base.clone();
        mutated[domain_offset_end] = other_form_code;
        Just(mutated)
    };
    let cross_namespace_strategy = {
        let mut mutated = valid_base.clone();
        mutated[namespace_offset] = wrong_namespace_code;
        Just(mutated)
    };
    let bad_replay_mode_strategy = {
        let mut mutated = valid_base.clone();
        mutated[replay_offset] = ReplayKeyingModeIdentifier::VoucherIdentifier.wire_code();
        Just(mutated)
    };
    let truncated_strategy = {
        let sample = valid_base.clone();
        (1_usize..base_len).prop_map(move |cut_len| sample[..cut_len].to_vec())
    };
    let trailing_bytes_strategy = {
        let sample = valid_base.clone();
        vec(any::<u8>(), 1..=32).prop_map(move |extra| {
            let mut mutated = sample.clone();
            mutated.extend_from_slice(&extra);
            mutated
        })
    };
    let zeroed_tail_strategy = {
        let mut mutated = valid_base;
        let tail_start = mutated.len().saturating_sub(64);
        for byte in &mut mutated[tail_start..] {
            *byte = 0_u8;
        }
        Just(mutated)
    };
    let oversized_strategy = Just({
        let mut huge = vec![0_u8; MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES + 1];
        huge[0] = ChainFormsEncodingVersion::V1.wire_code();
        huge
    });

    prop_oneof![
        empty_strategy,
        zero_version_strategy,
        unsupported_version_strategy,
        bad_domain_tag_strategy,
        mismatched_form_code_strategy,
        cross_namespace_strategy,
        bad_replay_mode_strategy,
        truncated_strategy,
        trailing_bytes_strategy,
        zeroed_tail_strategy,
        oversized_strategy,
    ]
    .prop_map(move |raw| wrap_raw_intent_transcript_encoding(form, raw))
    .boxed()
}
