//! Multi-sample seeded `proptest` valid and shrinking malformed call-case generators (`arb_valid_*`, `arb_malformed_*`) for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use proptest::bool::ANY;
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::strategy::Union;
use protocol_products::credential_forms::{
    arb_malformed_parameter_set_product, arb_malformed_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    arb_malformed_delivery_proof_product, arb_malformed_delivery_statement_product,
    arb_mismatched_delivery_statement_proof_pair,
};
use protocol_products::envelope_and_pop_forms::{
    arb_malformed_envelope_secret_key_product, arb_malformed_wrap_coins_product,
};

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofOperationKind, DeliveryProofStagePlanParams,
    arb_delivery_proof_identifier, arb_delivery_proof_stage_plan_params_for_member,
};
use crate::port::{DeliveryProofExecutionContext, DeliveryProofInvocationEnvelope};

use super::interface::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallCase,
    DeliveryProofCallCaseStrategy, DeliveryProofCallParams, DeliveryProofCallPayload,
    IDeliveryProofValidSampleSource, ProtocolProductsValidSampleSource,
};
use super::mock_sample_source::{
    SeedCursor, build_digest_with_byte, build_parameter_set_for_form,
    canonical_declaration_for_member,
};

pub(super) fn execution_context_from_seed(
    seed: u64,
    include_fingerprint: bool,
) -> DeliveryProofExecutionContext {
    let mut cursor = SeedCursor::new(seed);
    let corr_byte = cursor.next_non_zero_byte();
    let stage_byte = cursor.next_non_zero_byte();
    let fp_byte = cursor.next_non_zero_byte();
    let issued_at =
        (cursor.next_u64() % 1_000_000_000_000_u64).saturating_add(1_700_000_000_000_u64);
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([stage_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(issued_at),
        });
    let input_fingerprint = if include_fingerprint {
        Some(build_input_fingerprint(
            InputFingerprintConstructorParamsOverrides {
                digest: Some(KeyedDigest {
                    bytes: [fp_byte; boundary_wrappers::secret_wrapper::KEYED_DIGEST_BYTE_LENGTH],
                }),
            },
        ))
    } else {
        None
    };
    DeliveryProofExecutionContext {
        idempotency_key,
        input_fingerprint,
    }
}

/// Seeded `proptest` strategy generating valid [`DeliveryProofCallCase`] fixtures for `(identifier, plan_params)`.
pub fn arb_valid_delivery_proof_call_case_for_stage(
    identifier: DeliveryProofIdentifier,
    plan_params: DeliveryProofStagePlanParams,
) -> DeliveryProofCallCaseStrategy {
    let sample_seed_strategy = prop_oneof![
        Just(0_u64),
        Just(1_u64),
        Just(2_u64),
        Just(3_u64),
        Just(4_u64),
        any::<u64>(),
    ];
    (sample_seed_strategy, ANY)
        .prop_map(move |(sample_seed, include_fingerprint)| {
            let envelope = ProtocolProductsValidSampleSource.build_valid_envelope(
                BuildValidEnvelopeParams {
                    identifier,
                    plan_params,
                },
                BuildValidEnvelopePayload { sample_seed },
            );
            DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier,
                    plan_params,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(sample_seed, include_fingerprint),
                    envelope,
                },
            }
        })
        .boxed()
}

/// Seeded `proptest` strategy generating valid [`DeliveryProofCallCase`] fixtures across every admitted stage of `identifier`.
pub fn arb_valid_delivery_proof_call_case_for_member(
    identifier: DeliveryProofIdentifier,
) -> DeliveryProofCallCaseStrategy {
    arb_delivery_proof_stage_plan_params_for_member(identifier)
        .prop_flat_map(move |plan_params| {
            arb_valid_delivery_proof_call_case_for_stage(identifier, plan_params)
        })
        .boxed()
}

/// Seeded `proptest` strategy generating valid [`DeliveryProofCallCase`] fixtures across all seven [`DeliveryProofIdentifier`] members.
pub fn arb_valid_delivery_proof_call_case() -> DeliveryProofCallCaseStrategy {
    arb_delivery_proof_identifier()
        .prop_flat_map(arb_valid_delivery_proof_call_case_for_member)
        .boxed()
}

fn replace_envelope_parameter_set(
    envelope: DeliveryProofInvocationEnvelope,
    parameter_set: protocol_products::credential_forms::ParameterSetProduct,
) -> DeliveryProofInvocationEnvelope {
    match envelope {
        DeliveryProofInvocationEnvelope::ProveMint(mut input) => {
            input.parameter_set = parameter_set;
            DeliveryProofInvocationEnvelope::ProveMint(input)
        }
        DeliveryProofInvocationEnvelope::ProveTransfer(mut input) => {
            input.parameter_set = parameter_set;
            DeliveryProofInvocationEnvelope::ProveTransfer(input)
        }
        DeliveryProofInvocationEnvelope::Verify(mut input) => {
            input.parameter_set = parameter_set;
            DeliveryProofInvocationEnvelope::Verify(input)
        }
    }
}

fn replace_envelope_statement(
    envelope: DeliveryProofInvocationEnvelope,
    statement: protocol_products::delivery_statements::DeliveryStatementProduct,
) -> DeliveryProofInvocationEnvelope {
    match envelope {
        DeliveryProofInvocationEnvelope::ProveMint(mut input) => {
            input.statement = statement;
            DeliveryProofInvocationEnvelope::ProveMint(input)
        }
        DeliveryProofInvocationEnvelope::ProveTransfer(mut input) => {
            input.statement = statement;
            DeliveryProofInvocationEnvelope::ProveTransfer(input)
        }
        DeliveryProofInvocationEnvelope::Verify(mut input) => {
            input.statement = statement;
            DeliveryProofInvocationEnvelope::Verify(input)
        }
    }
}

fn statement_digest_first_byte(envelope: &DeliveryProofInvocationEnvelope) -> u8 {
    let stmt = match envelope {
        DeliveryProofInvocationEnvelope::ProveMint(i) => &i.statement,
        DeliveryProofInvocationEnvelope::ProveTransfer(i) => &i.statement,
        DeliveryProofInvocationEnvelope::Verify(i) => &i.statement,
    };
    let view = stmt
        .decode_receipt(
            protocol_products::delivery_statements::DeliveryStatementReceiptParams {
                accepted_form: stmt.form_descriptor(),
            },
        )
        .expect("valid base statement decodes cleanly");
    let digest_view = view
        .common()
        .parameter_set_digest
        .decode_receipt(
            protocol_products::deployment_identity::ParameterSetDigestReceiptParams {
                accepted_form: view.common().parameter_set_digest.form_descriptor(),
            },
        )
        .expect("valid ParameterSetDigest decodes cleanly");
    digest_view.bytes[0]
}

/// Shrinking malformed and cross-slot-mismatched [`DeliveryProofCallCase`] strategy across admitted stages of `identifier`.
pub fn arb_malformed_delivery_proof_call_case_for_member(
    identifier: DeliveryProofIdentifier,
) -> DeliveryProofCallCaseStrategy {
    let declaration = canonical_declaration_for_member(identifier);
    arb_delivery_proof_stage_plan_params_for_member(identifier)
        .prop_flat_map(move |plan_params| {
            let profile = declaration
                .resolve_slot_profile(plan_params)
                .expect("admitted stage plan resolves cleanly");
            let base_params = BuildValidEnvelopeParams {
                identifier,
                plan_params,
            };
            let base_payload = BuildValidEnvelopePayload { sample_seed: 0_u64 };
            let wrap_case =
                move |seed: u64, envelope: DeliveryProofInvocationEnvelope| DeliveryProofCallCase {
                    params: DeliveryProofCallParams {
                        identifier,
                        plan_params,
                    },
                    payload: DeliveryProofCallPayload {
                        context: execution_context_from_seed(seed, true),
                        envelope,
                    },
                };

            let mut arms: Vec<DeliveryProofCallCaseStrategy> = Vec::new();
            let ps_form = profile.parameter_set_form;
            arms.push(
                arb_malformed_parameter_set_product(ps_form)
                    .prop_map(move |bad_ps| {
                        let base = ProtocolProductsValidSampleSource
                            .build_valid_envelope(base_params, base_payload);
                        wrap_case(1_u64, replace_envelope_parameter_set(base, bad_ps))
                    })
                    .boxed(),
            );
            arms.push(
                arb_malformed_delivery_statement_product(profile.statement_form)
                    .prop_map(move |bad_stmt| {
                        let base = ProtocolProductsValidSampleSource
                            .build_valid_envelope(base_params, base_payload);
                        wrap_case(2_u64, replace_envelope_statement(base, bad_stmt))
                    })
                    .boxed(),
            );
            arms.push(
                (1_u8..=250_u8)
                    .prop_map(move |candidate_byte| {
                        let base = ProtocolProductsValidSampleSource
                            .build_valid_envelope(base_params, base_payload);
                        let stmt_byte = statement_digest_first_byte(&base);
                        let wrong_byte = if candidate_byte == stmt_byte {
                            candidate_byte.saturating_add(1_u8)
                        } else {
                            candidate_byte
                        };
                        let mut cursor = SeedCursor::new(u64::from(wrong_byte));
                        let mismatched_ps = build_parameter_set_for_form(
                            ps_form,
                            &build_digest_with_byte(wrong_byte),
                            0_u64,
                            &mut cursor,
                        );
                        wrap_case(3_u64, replace_envelope_parameter_set(base, mismatched_ps))
                    })
                    .boxed(),
            );

            match plan_params.operation {
                DeliveryProofOperationKind::ProveMint
                | DeliveryProofOperationKind::ProveTransfer => {
                    let witness_slot = profile
                        .witness_slot
                        .expect("prove profile carries witness_slot");
                    let wrap_slot = profile
                        .wrap_coins_slot
                        .expect("prove profile carries wrap_coins_slot");
                    arms.push(
                        arb_malformed_reissue_witness_product(witness_slot.witness_form)
                            .prop_map(move |bad_witness| {
                                let base = ProtocolProductsValidSampleSource
                                    .build_valid_envelope(base_params, base_payload);
                                let env = match base {
                                    DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                                        i.witness = bad_witness;
                                        DeliveryProofInvocationEnvelope::ProveMint(i)
                                    }
                                    DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                                        i.witness = bad_witness;
                                        DeliveryProofInvocationEnvelope::ProveTransfer(i)
                                    }
                                    DeliveryProofInvocationEnvelope::Verify(i) => {
                                        DeliveryProofInvocationEnvelope::Verify(i)
                                    }
                                };
                                wrap_case(4_u64, env)
                            })
                            .boxed(),
                    );
                    arms.push(
                        arb_malformed_wrap_coins_product(wrap_slot.wrap_coins_form)
                            .prop_map(move |bad_wrap| {
                                let base = ProtocolProductsValidSampleSource
                                    .build_valid_envelope(base_params, base_payload);
                                let env = match base {
                                    DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                                        i.wrap_coins = bad_wrap;
                                        DeliveryProofInvocationEnvelope::ProveMint(i)
                                    }
                                    DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                                        i.wrap_coins = bad_wrap;
                                        DeliveryProofInvocationEnvelope::ProveTransfer(i)
                                    }
                                    DeliveryProofInvocationEnvelope::Verify(i) => {
                                        DeliveryProofInvocationEnvelope::Verify(i)
                                    }
                                };
                                wrap_case(5_u64, env)
                            })
                            .boxed(),
                    );
                    let max_witness_plus_one = witness_slot.max_encoded_bytes.saturating_add(1);
                    let bad_witness_descs = prop_oneof![
                        Just(witness_slot.expected_single_use_form(0_usize)),
                        Just(witness_slot.expected_single_use_form(max_witness_plus_one)),
                        Just(SingleUseFormDescriptor::Unscoped {
                            secret_form: SecretFormDescriptor::ProtocolWitness {
                                declared_byte_length: 1_usize,
                            },
                        }),
                    ];
                    arms.push(
                        bad_witness_descs
                            .prop_map(move |bad_desc| {
                                let base = ProtocolProductsValidSampleSource
                                    .build_valid_envelope(base_params, base_payload);
                                let env = match base {
                                    DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                                        i.witness_single_use_descriptor = Some(bad_desc);
                                        DeliveryProofInvocationEnvelope::ProveMint(i)
                                    }
                                    DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                                        i.witness_single_use_descriptor = Some(bad_desc);
                                        DeliveryProofInvocationEnvelope::ProveTransfer(i)
                                    }
                                    DeliveryProofInvocationEnvelope::Verify(i) => {
                                        DeliveryProofInvocationEnvelope::Verify(i)
                                    }
                                };
                                wrap_case(6_u64, env)
                            })
                            .boxed(),
                    );
                    if let Some(author_slot) = profile.author_secret_key_slot {
                        arms.push(
                            arb_malformed_envelope_secret_key_product(author_slot.secret_key_form)
                                .prop_map(move |bad_sk| {
                                    let base = ProtocolProductsValidSampleSource
                                        .build_valid_envelope(base_params, base_payload);
                                    let env = match base {
                                        DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                                            i.author_envelope_secret_key = Some(bad_sk);
                                            DeliveryProofInvocationEnvelope::ProveTransfer(i)
                                        }
                                        DeliveryProofInvocationEnvelope::ProveMint(i) => {
                                            DeliveryProofInvocationEnvelope::ProveMint(i)
                                        }
                                        DeliveryProofInvocationEnvelope::Verify(i) => {
                                            DeliveryProofInvocationEnvelope::Verify(i)
                                        }
                                    };
                                    wrap_case(7_u64, env)
                                })
                                .boxed(),
                        );
                        let max_sk_plus_one = author_slot.max_encoded_bytes.saturating_add(1);
                        let bad_sk_descs = prop_oneof![
                            Just(author_slot.expected_secret_form(0_usize)),
                            Just(author_slot.expected_secret_form(max_sk_plus_one)),
                            Just(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 1_usize,
                            }),
                        ];
                        arms.push(
                            bad_sk_descs
                                .prop_map(move |bad_desc| {
                                    let base = ProtocolProductsValidSampleSource
                                        .build_valid_envelope(base_params, base_payload);
                                    let env = match base {
                                        DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                                            i.author_secret_descriptor = Some(bad_desc);
                                            DeliveryProofInvocationEnvelope::ProveTransfer(i)
                                        }
                                        DeliveryProofInvocationEnvelope::ProveMint(i) => {
                                            DeliveryProofInvocationEnvelope::ProveMint(i)
                                        }
                                        DeliveryProofInvocationEnvelope::Verify(i) => {
                                            DeliveryProofInvocationEnvelope::Verify(i)
                                        }
                                    };
                                    wrap_case(8_u64, env)
                                })
                                .boxed(),
                        );
                    }
                }
                DeliveryProofOperationKind::Verify => {
                    let proof_form = profile
                        .delivery_proof_input_form
                        .expect("Verify profile carries delivery_proof_input_form");
                    arms.push(
                        arb_malformed_delivery_proof_product(proof_form)
                            .prop_map(move |bad_proof| {
                                let base = ProtocolProductsValidSampleSource
                                    .build_valid_envelope(base_params, base_payload);
                                let env = match base {
                                    DeliveryProofInvocationEnvelope::Verify(mut i) => {
                                        i.proof = bad_proof;
                                        DeliveryProofInvocationEnvelope::Verify(i)
                                    }
                                    DeliveryProofInvocationEnvelope::ProveMint(i) => {
                                        DeliveryProofInvocationEnvelope::ProveMint(i)
                                    }
                                    DeliveryProofInvocationEnvelope::ProveTransfer(i) => {
                                        DeliveryProofInvocationEnvelope::ProveTransfer(i)
                                    }
                                };
                                wrap_case(9_u64, env)
                            })
                            .boxed(),
                    );
                    arms.push(
                        arb_mismatched_delivery_statement_proof_pair(profile.statement_form)
                            .prop_map(move |pair| {
                                let base = ProtocolProductsValidSampleSource
                                    .build_valid_envelope(base_params, base_payload);
                                let env = match base {
                                    DeliveryProofInvocationEnvelope::Verify(mut i) => {
                                        i.statement = pair.statement;
                                        i.proof = pair.proof;
                                        DeliveryProofInvocationEnvelope::Verify(i)
                                    }
                                    DeliveryProofInvocationEnvelope::ProveMint(i) => {
                                        DeliveryProofInvocationEnvelope::ProveMint(i)
                                    }
                                    DeliveryProofInvocationEnvelope::ProveTransfer(i) => {
                                        DeliveryProofInvocationEnvelope::ProveTransfer(i)
                                    }
                                };
                                wrap_case(10_u64, env)
                            })
                            .boxed(),
                    );
                }
            }

            Union::new(arms).boxed()
        })
        .boxed()
}

/// Shrinking malformed and cross-slot-mismatched [`DeliveryProofCallCase`] strategy across all seven [`DeliveryProofIdentifier`] members.
pub fn arb_malformed_delivery_proof_call_case() -> DeliveryProofCallCaseStrategy {
    arb_delivery_proof_identifier()
        .prop_flat_map(arb_malformed_delivery_proof_call_case_for_member)
        .boxed()
}
