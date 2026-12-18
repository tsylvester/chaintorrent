//! Wrapper byte-bound extreme verification and persisted regression replay helpers for [`super::run_delivery_proof_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::MIN_SECRET_BYTE_LENGTH;
use boundary_wrappers::single_use_wrapper::MIN_SINGLE_USE_BYTE_LENGTH;

use crate::declaration::{DeliveryProofInputSlot, DeliveryProofSlotProfile};
use crate::port::DeliveryProofInvocationEnvelope;

use super::interface::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallCase,
    DeliveryProofCallParams, DeliveryProofCallPayload, DeliveryProofConsumerContractCheck,
    DeliveryProofConsumerContractDeps, DeliveryProofContractRegressionCase,
    InternalConsumerCheckCountReturn, InternalConsumerCheckUnitReturn,
};
use super::mock_consumer_contract::{
    NegativeOutcomeKind, verify_accepted_sample, verify_negative_call_case,
};
use super::mock_proptest::execution_context_from_seed;
use super::mock_sample_source::{SeedCursor, build_digest_with_byte, build_parameter_set_for_form};

pub(super) fn verify_wrapper_bounds_for_stage(
    deps: &DeliveryProofConsumerContractDeps,
    profile: &DeliveryProofSlotProfile,
) -> InternalConsumerCheckCountReturn {
    let identifier = profile.member_identifier;
    let plan_params = profile.plan_params;
    let check = DeliveryProofConsumerContractCheck::WrapperBoundsEnforced;
    let req_params = BuildValidEnvelopeParams {
        identifier,
        plan_params,
    };
    let req_payload = BuildValidEnvelopePayload { sample_seed: 0_u64 };
    let mut verified = 0_usize;

    if let Some(witness_slot) = profile.witness_slot {
        for valid_bytes in [MIN_SINGLE_USE_BYTE_LENGTH, witness_slot.max_encoded_bytes] {
            let env = match deps
                .sample_source
                .build_valid_envelope(req_params, req_payload)
            {
                DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                    i.witness_single_use_descriptor =
                        Some(witness_slot.expected_single_use_form(valid_bytes));
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.witness_single_use_descriptor =
                        Some(witness_slot.expected_single_use_form(valid_bytes));
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::Verify(i) => {
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            verify_accepted_sample(
                deps,
                check,
                DeliveryProofContractRegressionCase {
                    identifier,
                    plan_params,
                    sample_seed: 0_u64,
                    corrupted_slot: None,
                },
                env,
            )?;
            verified = verified.saturating_add(1_usize);
        }

        for bad_bytes in [
            0_usize,
            witness_slot.max_encoded_bytes.saturating_add(1_usize),
        ] {
            let env = match deps
                .sample_source
                .build_valid_envelope(req_params, req_payload)
            {
                DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                    i.witness_single_use_descriptor =
                        Some(witness_slot.expected_single_use_form(bad_bytes));
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.witness_single_use_descriptor =
                        Some(witness_slot.expected_single_use_form(bad_bytes));
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::Verify(i) => {
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            let reg = DeliveryProofContractRegressionCase {
                identifier,
                plan_params,
                sample_seed: 0_u64,
                corrupted_slot: Some(DeliveryProofInputSlot::SingleUseWitness),
            };
            let case = DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier,
                    plan_params,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(0_u64, true),
                    envelope: env,
                },
            };
            verify_negative_call_case(
                deps,
                check,
                reg,
                NegativeOutcomeKind::OutOfBoundsWrapper(DeliveryProofInputSlot::SingleUseWitness),
                case,
            )?;
            verified = verified.saturating_add(1_usize);
        }
    }

    if let Some(wrap_slot) = profile.wrap_coins_slot {
        for valid_bytes in [MIN_SINGLE_USE_BYTE_LENGTH, wrap_slot.max_encoded_bytes] {
            let env = match deps
                .sample_source
                .build_valid_envelope(req_params, req_payload)
            {
                DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                    i.wrap_coins_single_use_descriptor =
                        Some(wrap_slot.expected_single_use_form(valid_bytes));
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.wrap_coins_single_use_descriptor =
                        Some(wrap_slot.expected_single_use_form(valid_bytes));
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::Verify(i) => {
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            verify_accepted_sample(
                deps,
                check,
                DeliveryProofContractRegressionCase {
                    identifier,
                    plan_params,
                    sample_seed: 0_u64,
                    corrupted_slot: None,
                },
                env,
            )?;
            verified = verified.saturating_add(1_usize);
        }

        for bad_bytes in [0_usize, wrap_slot.max_encoded_bytes.saturating_add(1_usize)] {
            let env = match deps
                .sample_source
                .build_valid_envelope(req_params, req_payload)
            {
                DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                    i.wrap_coins_single_use_descriptor =
                        Some(wrap_slot.expected_single_use_form(bad_bytes));
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.wrap_coins_single_use_descriptor =
                        Some(wrap_slot.expected_single_use_form(bad_bytes));
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::Verify(i) => {
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            let reg = DeliveryProofContractRegressionCase {
                identifier,
                plan_params,
                sample_seed: 0_u64,
                corrupted_slot: Some(DeliveryProofInputSlot::SingleUseWrapCoins),
            };
            let case = DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier,
                    plan_params,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(0_u64, true),
                    envelope: env,
                },
            };
            verify_negative_call_case(
                deps,
                check,
                reg,
                NegativeOutcomeKind::OutOfBoundsWrapper(DeliveryProofInputSlot::SingleUseWrapCoins),
                case,
            )?;
            verified = verified.saturating_add(1_usize);
        }
    }

    if let Some(author_slot) = profile.author_secret_key_slot {
        for valid_bytes in [MIN_SECRET_BYTE_LENGTH, author_slot.max_encoded_bytes] {
            let env = match deps
                .sample_source
                .build_valid_envelope(req_params, req_payload)
            {
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.author_secret_descriptor =
                        Some(author_slot.expected_secret_form(valid_bytes));
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::ProveMint(i) => {
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::Verify(i) => {
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            verify_accepted_sample(
                deps,
                check,
                DeliveryProofContractRegressionCase {
                    identifier,
                    plan_params,
                    sample_seed: 0_u64,
                    corrupted_slot: None,
                },
                env,
            )?;
            verified = verified.saturating_add(1_usize);
        }

        for bad_bytes in [
            0_usize,
            author_slot.max_encoded_bytes.saturating_add(1_usize),
        ] {
            let env = match deps
                .sample_source
                .build_valid_envelope(req_params, req_payload)
            {
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.author_secret_descriptor = Some(author_slot.expected_secret_form(bad_bytes));
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::ProveMint(i) => {
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::Verify(i) => {
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            let reg = DeliveryProofContractRegressionCase {
                identifier,
                plan_params,
                sample_seed: 0_u64,
                corrupted_slot: Some(DeliveryProofInputSlot::AuthorEnvelopeSecretKey),
            };
            let case = DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier,
                    plan_params,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(0_u64, true),
                    envelope: env,
                },
            };
            verify_negative_call_case(
                deps,
                check,
                reg,
                NegativeOutcomeKind::OutOfBoundsWrapper(
                    DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                ),
                case,
            )?;
            verified = verified.saturating_add(1_usize);
        }
    }

    Ok(verified)
}

pub(super) fn replay_consumer_regression(
    deps: &DeliveryProofConsumerContractDeps,
    regression: DeliveryProofContractRegressionCase,
) -> InternalConsumerCheckUnitReturn {
    let check = DeliveryProofConsumerContractCheck::PersistedRegressionReplay;
    let base_env = deps.sample_source.build_valid_envelope(
        BuildValidEnvelopeParams {
            identifier: regression.identifier,
            plan_params: regression.plan_params,
        },
        BuildValidEnvelopePayload {
            sample_seed: regression.sample_seed,
        },
    );
    match regression.corrupted_slot {
        None => verify_accepted_sample(deps, check, regression, base_env),
        Some(slot) => {
            let mut cursor = SeedCursor::new(regression.sample_seed.wrapping_add(0xBAD_u64));
            let wrong_ps = build_parameter_set_for_form(
                base_env.input_form_set().parameter_set_form,
                &build_digest_with_byte(0xFE_u8),
                0_u64,
                &mut cursor,
            );
            let corrupted_env = match base_env {
                DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                    i.parameter_set = wrong_ps;
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.parameter_set = wrong_ps;
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::Verify(mut i) => {
                    i.parameter_set = wrong_ps;
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            let case = DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier: regression.identifier,
                    plan_params: regression.plan_params,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(regression.sample_seed, true),
                    envelope: corrupted_env,
                },
            };
            verify_negative_call_case(
                deps,
                check,
                regression,
                NegativeOutcomeKind::MalformedOrMismatched(slot),
                case,
            )
        }
    }
}
