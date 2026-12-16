//! Multi-sample seeded `proptest` valid-form builders across all `10` [`ChainStatementTranscriptFormDescriptor`] variants and declared bounds.

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, IntervalIndexViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_compatibility_suite_id, build_compatibility_suite_id_view, build_interval_index,
    build_interval_index_view, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::MIN_INTENT_CALL_PAYLOAD_BYTES;
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentViewOverrides, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, build_initial_pq_key_commitment_view,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    AdmittedDeliveryStatementPurpose, ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptor, ChainWordLayout,
    EVM_TRANSCRIPT_DIGEST_BYTES, FixedBytesStrategy, PQ_TRANSCRIPT_DIGEST_BYTES, RawBytesStrategy,
};
use super::interface_error::ChainStatementTranscriptProductStrategy;
use super::interface_products::{
    ChainStatementTranscriptConstructorParams, ChainStatementTranscriptProduct,
    ChainStatementTranscriptView, DeliveryTranscriptMetadataView,
    EvmConjunctiveDeliveryTranscriptView, EvmRecipientPopTranscriptView,
    EvmStandardDeliveryTranscriptView, PqConjunctiveDeliveryTranscriptView,
    PqRecipientPopTranscriptView, PqUnchainedDeliveryTranscriptView,
};
use super::mock::{default_entitlement_for_chain, default_principal_for_chain};

pub(super) fn arb_nonzero_fixed_bytes<const N: usize>() -> FixedBytesStrategy<N> {
    (1_u8..=u8::MAX, any::<u8>())
        .prop_map(|(lead, step)| {
            let mut out = [lead; N];
            for (idx, slot) in out.iter_mut().enumerate().skip(1) {
                let offset = u8::try_from(idx & 0xFF).unwrap_or(0);
                *slot = lead.wrapping_add(step.wrapping_mul(offset));
            }
            out
        })
        .boxed()
}

pub(super) fn arb_word_aligned_wire_bytes(
    word_layout: ChainWordLayout,
    max_words: usize,
) -> RawBytesStrategy {
    let word_bytes = word_layout.word_bytes();
    let min_words = if word_bytes == 32 { 2_usize } else { 1_usize };
    let mid_words = min_words.midpoint(max_words);
    let word_count_strategy = prop_oneof![
        Just(min_words),
        Just(max_words),
        min_words..=mid_words.max(min_words),
        min_words..=max_words,
    ];
    (word_count_strategy, 1_u8..=u8::MAX, any::<u8>())
        .prop_map(move |(words, lead, stride)| {
            let len = words.saturating_mul(word_bytes);
            let mut buf = vec![0_u8; len];
            for (idx, slot) in buf.iter_mut().enumerate() {
                let low = u8::try_from(idx & 0xFF).unwrap_or(0);
                *slot = lead.wrapping_add(stride.wrapping_mul(low));
            }
            if buf.iter().all(|&b| b == 0) {
                buf[0] = lead;
            }
            buf
        })
        .boxed()
}

pub(super) fn arb_call_payload_bytes() -> RawBytesStrategy {
    let length_strategy = prop_oneof![
        Just(MIN_INTENT_CALL_PAYLOAD_BYTES),
        Just(32_usize),
        Just(64_usize),
        Just(4_096_usize),
        2_usize..=512_usize,
    ];
    (length_strategy, any::<u8>(), any::<u8>())
        .prop_map(|(len, base, stride)| {
            let mut payload = vec![0_u8; len];
            for (idx, slot) in payload.iter_mut().enumerate() {
                let low = u8::try_from(idx & 0xFF).unwrap_or(0);
                *slot = base.wrapping_add(stride.wrapping_mul(low));
            }
            payload
        })
        .boxed()
}

const fn statement_forms_for_delivery_descriptor(
    form: ChainDeliveryTranscriptFormDescriptor,
) -> &'static [AdmittedDeliveryStatementPurpose] {
    match form {
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr => &[
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                purpose: DeliveryPurpose::Mint,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                purpose: DeliveryPurpose::Replacement,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                purpose: DeliveryPurpose::Resale,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                purpose: DeliveryPurpose::Grant,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint,
                purpose: DeliveryPurpose::Mint,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer,
                purpose: DeliveryPurpose::Resale,
            },
        ],
        ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22
        | ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22 => &[
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                purpose: DeliveryPurpose::Mint,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
                purpose: DeliveryPurpose::Resale,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
                purpose: DeliveryPurpose::Grant,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
                purpose: DeliveryPurpose::Replacement,
            },
        ],
        ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive
        | ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive => &[
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                purpose: DeliveryPurpose::Mint,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint,
                purpose: DeliveryPurpose::Replacement,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form:
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                purpose: DeliveryPurpose::Resale,
            },
            AdmittedDeliveryStatementPurpose {
                statement_form:
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
                purpose: DeliveryPurpose::Resale,
            },
        ],
    }
}

fn build_seeded_delivery_metadata(
    chain_forms: ChainFormsIdentifier,
    statement_form: DeliveryStatementFormDescriptor,
    purpose: DeliveryPurpose,
    chain_id: u64,
    seed_byte: u8,
    base_old_interval: u64,
    expiry_unix_seconds: u64,
) -> DeliveryTranscriptMetadataView {
    let b1 = seed_byte.max(1);
    let b2 = b1.wrapping_add(1).max(1);
    let b3 = if b2 == b1 {
        b1.wrapping_add(2).max(1)
    } else {
        b2
    };
    let source_entitlement = default_entitlement_for_chain(chain_forms, b1);
    let target_entitlement = if purpose.requires_distinct_entitlements() {
        default_entitlement_for_chain(chain_forms, b3)
    } else {
        source_entitlement.clone()
    };
    let (old_val, new_val) = match purpose {
        DeliveryPurpose::Mint => (0_u64, 0_u64),
        DeliveryPurpose::Grant => (base_old_interval, 0_u64),
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
            let safe_old = base_old_interval.min(u64::MAX - 1);
            (safe_old, safe_old.saturating_add(1))
        }
    };
    let make_interval = |v: u64| {
        let form = if v == 0 {
            IntervalIndexFormDescriptor::GenesisZero
        } else {
            IntervalIndexFormDescriptor::PostGenesisPositive
        };
        build_interval_index(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(v),
            })),
        })
    };
    let author_principal = default_principal_for_chain(chain_forms, b1);
    let recipient_principal = if purpose.requires_distinct_principals() {
        default_principal_for_chain(chain_forms, b3)
    } else {
        author_principal.clone()
    };
    let entitlement_contract = default_principal_for_chain(chain_forms, b3.wrapping_add(3).max(1));
    let asset_root_scheme = match chain_forms {
        ChainFormsIdentifier::Evm if (seed_byte & 1) == 1 => CommitmentSchemeId::Blake3Bao1k,
        ChainFormsIdentifier::Evm | ChainFormsIdentifier::Pq => {
            CommitmentSchemeId::CtMerkle512_4kV1
        }
    };
    let mut root_bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
    match asset_root_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => {
            root_bytes = [b1; BYTES64_IDENTIFIER_BYTES];
        }
        CommitmentSchemeId::Blake3Bao1k => {
            root_bytes[..32].copy_from_slice(&[b1; 32]);
        }
    }
    DeliveryTranscriptMetadataView {
        chain_id,
        suite_id: build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_compatibility_suite_id_view(
                CompatibilitySuiteIdViewOverrides {
                    bytes: Some([b1; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        }),
        statement_form,
        verifier_form: statement_form.verifier_form(),
        credential_form: statement_form.credential_form(),
        identity_scope: statement_form.identity_scope(),
        purpose,
        entitlement_contract,
        asset_root_scheme,
        asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(asset_root_scheme),
            bytes: Some(root_bytes),
        }),
        parameter_set_digest: build_parameter_set_digest(
            ParameterSetDigestConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_parameter_set_digest_view(
                    ParameterSetDigestViewOverrides {
                        bytes: Some([b3; BYTES64_IDENTIFIER_BYTES]),
                    },
                )),
            },
        ),
        source_entitlement,
        target_entitlement,
        old_interval: make_interval(old_val),
        new_interval: make_interval(new_val),
        author_principal,
        recipient_principal,
        recipient_pq_key_commitment: build_pq_key_commitment(
            PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: Some(PqKeyCommitmentView::InitialAnchor(
                    build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                        scheme_id: None,
                        commitment: Some([b1; BYTES64_IDENTIFIER_BYTES]),
                    }),
                )),
            },
        ),
        expiry_unix_seconds,
    }
}

fn pop_forms_for_descriptor(
    pop_form: ChainPopTranscriptFormDescriptor,
) -> Vec<PopStatementFormDescriptor> {
    match pop_form {
        ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr => vec![
            PopStatementFormDescriptor::SchnorrBls12_381Pop,
            PopStatementFormDescriptor::SchnorrBn254Pop,
        ],
        ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
        | ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey => vec![
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
        ],
        ChainPopTranscriptFormDescriptor::EvmAlternativeDDual
        | ChainPopTranscriptFormDescriptor::PqAlternativeDDual => {
            vec![PopStatementFormDescriptor::AlternativeDDualPop]
        }
    }
}

/// Multi-sample `proptest` valid-form builder for a specific [`ChainStatementTranscriptFormDescriptor`] variant.
pub fn arb_chain_statement_transcript_product_for_form(
    form: ChainStatementTranscriptFormDescriptor,
) -> ChainStatementTranscriptProductStrategy {
    let layout = form.word_layout();
    match form {
        ChainStatementTranscriptFormDescriptor::Delivery(delivery_form) => {
            let pairs = statement_forms_for_delivery_descriptor(delivery_form);
            let pair_count = pairs.len();
            (
                0_usize..pair_count,
                1_u64..=10_000_000_u64,
                1_u8..=250_u8,
                0_u64..=512_u64,
                1_u64..=4_102_444_800_u64,
                arb_nonzero_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>(),
                arb_nonzero_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>(),
                arb_nonzero_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>(),
                arb_word_aligned_wire_bytes(layout, 32),
            )
                .prop_map(
                    move |(
                        pair_idx,
                        chain_id,
                        seed_byte,
                        base_old_interval,
                        expiry,
                        evm_digest,
                        pq_digest,
                        shared_t3,
                        wire_bytes,
                    )| {
                        let pair = pairs[pair_idx];
                        let metadata = build_seeded_delivery_metadata(
                            delivery_form.chain_forms_identifier(),
                            pair.statement_form,
                            pair.purpose,
                            chain_id,
                            seed_byte,
                            base_old_interval,
                            expiry,
                        );
                        let view = match delivery_form {
                            ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr => {
                                ChainStatementTranscriptView::EvmChainedSchnorr(
                                    EvmStandardDeliveryTranscriptView {
                                        metadata,
                                        transcript_digest: evm_digest,
                                        canonical_transcript_bytes: wire_bytes,
                                    },
                                )
                            }
                            ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22 => {
                                ChainStatementTranscriptView::EvmUnchainedLnp22(
                                    EvmStandardDeliveryTranscriptView {
                                        metadata,
                                        transcript_digest: evm_digest,
                                        canonical_transcript_bytes: wire_bytes,
                                    },
                                )
                            }
                            ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive => {
                                ChainStatementTranscriptView::EvmAlternativeDConjunctive(
                                    EvmConjunctiveDeliveryTranscriptView {
                                        metadata,
                                        shared_t3_context_digest: shared_t3,
                                        transcript_digest: evm_digest,
                                        canonical_transcript_bytes: wire_bytes,
                                    },
                                )
                            }
                            ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22 => {
                                ChainStatementTranscriptView::PqUnchainedLnp22(
                                    PqUnchainedDeliveryTranscriptView {
                                        metadata,
                                        transcript_digest: pq_digest,
                                        canonical_transcript_bytes: wire_bytes,
                                    },
                                )
                            }
                            ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive => {
                                ChainStatementTranscriptView::PqAlternativeDConjunctive(
                                    PqConjunctiveDeliveryTranscriptView {
                                        metadata,
                                        shared_t3_context_digest: shared_t3,
                                        transcript_digest: pq_digest,
                                        canonical_transcript_bytes: wire_bytes,
                                    },
                                )
                            }
                        };
                        ChainStatementTranscriptProduct::try_new(
                            ChainStatementTranscriptConstructorParams {
                                form_descriptor: form,
                                view,
                            },
                        )
                        .expect("seeded valid statement transcript form sample encodes cleanly")
                    },
                )
                .boxed()
        }
        ChainStatementTranscriptFormDescriptor::RecipientPop(pop_form) => {
            let sources = pop_forms_for_descriptor(pop_form);
            let source_count = sources.len();
            let chain_forms = pop_form.chain_forms_identifier();
            (
                0_usize..source_count,
                1_u64..=10_000_000_u64,
                1_u8..=250_u8,
                arb_nonzero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
                arb_nonzero_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>(),
                arb_nonzero_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>(),
                arb_word_aligned_wire_bytes(layout, 32),
            )
                .prop_map(
                    move |(
                        src_idx,
                        chain_id,
                        seed_byte,
                        pk_digest,
                        evm_digest,
                        pq_digest,
                        wire_bytes,
                    )| {
                        let source_pop_form = sources[src_idx];
                        let b1 = seed_byte.max(1);
                        let b2 = b1.wrapping_add(1).max(1);
                        let suite_id = build_compatibility_suite_id(
                            CompatibilitySuiteIdConstructorParamsOverrides {
                                form_descriptor: None,
                                view: Some(build_compatibility_suite_id_view(
                                    CompatibilitySuiteIdViewOverrides {
                                        bytes: Some([b1; BYTES64_IDENTIFIER_BYTES]),
                                    },
                                )),
                            },
                        );
                        let pq_anchor =
                            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                                form_descriptor: Some(
                                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                                ),
                                view: Some(PqKeyCommitmentView::InitialAnchor(
                                    build_initial_pq_key_commitment_view(
                                        InitialPqKeyCommitmentViewOverrides {
                                            scheme_id: None,
                                            commitment: Some([b2; BYTES64_IDENTIFIER_BYTES]),
                                        },
                                    ),
                                )),
                            });
                        let reg = default_principal_for_chain(chain_forms, b1);
                        let rec = default_principal_for_chain(chain_forms, b2);
                        let view = match chain_forms {
                            ChainFormsIdentifier::Evm => {
                                ChainStatementTranscriptView::EvmRecipientPop(
                                    EvmRecipientPopTranscriptView {
                                        pop_form,
                                        source_pop_form,
                                        chain_id,
                                        suite_id,
                                        registry_contract: reg,
                                        recipient_principal: rec,
                                        recipient_pq_key_commitment: pq_anchor,
                                        public_key_digest: pk_digest,
                                        transcript_digest: evm_digest,
                                        canonical_transcript_bytes: wire_bytes,
                                    },
                                )
                            }
                            ChainFormsIdentifier::Pq => {
                                ChainStatementTranscriptView::PqRecipientPop(
                                    PqRecipientPopTranscriptView {
                                        pop_form,
                                        source_pop_form,
                                        chain_id,
                                        suite_id,
                                        registry_contract: reg,
                                        recipient_principal: rec,
                                        recipient_pq_key_commitment: pq_anchor,
                                        public_key_digest: pk_digest,
                                        transcript_digest: pq_digest,
                                        canonical_transcript_bytes: wire_bytes,
                                    },
                                )
                            }
                        };
                        ChainStatementTranscriptProduct::try_new(
                            ChainStatementTranscriptConstructorParams {
                                form_descriptor: form,
                                view,
                            },
                        )
                        .expect("seeded valid PoP transcript form sample encodes cleanly")
                    },
                )
                .boxed()
        }
    }
}

/// Multi-sample `proptest` valid-form builder spanning all `10` [`ChainStatementTranscriptFormDescriptor`] variants.
pub fn arb_chain_statement_transcript_product() -> ChainStatementTranscriptProductStrategy {
    let all = ChainStatementTranscriptFormDescriptor::ALL;
    (0_usize..all.len())
        .prop_flat_map(move |idx| arb_chain_statement_transcript_product_for_form(all[idx]))
        .boxed()
}
