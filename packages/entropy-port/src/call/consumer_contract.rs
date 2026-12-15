//! `test-support` consumer contract runner [`run_entropy_consumer_contract`] and secret-free error formatting for [`EntropyConsumerContractErrorReturn`].

use std::future::ready;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use crate::declaration::{
    ENTROPY_DRAW_ENCODING_TAG, ENTROPY_ENCODING_VERSION_V1, ENTROPY_REQUEST_ENCODING_TAG,
    EncodeEntropyRequestParams, EntropyDrawBounds, EntropyInput, EntropyPlanParams,
    EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestProductReturn,
    EntropyRequestView, MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH,
    MalformedEntropyRequestCase, malformed_entropy_request_product_strategy,
    persisted_malformed_entropy_request_regressions, wrap_malformed_entropy_request_product,
};
use crate::error::{EntropyDisposition, EntropyRefusalDetail, EntropySlot};
use crate::port::{EntropyInvocationEnvelope, EntropyPortPayload};

use super::call_entropy;
use super::interface::{
    EntropyCallDeps, EntropyCallParams, EntropyConsumerContractErrorReturn,
    EntropyConsumerContractFuture, EntropyConsumerContractSuccessReturn, EntropyContractParams,
    EntropyContractPayload, MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
};
use super::interface_contract::{
    BoundaryRefusalFixture, ConsumerBoundaryFixturesReturn, ConsumerContractExecutionPayload,
};
use super::producer_contract::{collect_seeded_draw_widths, encode_request_products};

const MIN_SEEDED_MALFORMED_CASE_COUNT: usize = 4;

fn build_seeded_test_runner(seed: u64) -> TestRunner {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = seed.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0xC3, 0x3C, 0x5A, 0xA5, s1, s4, s6, s7,
    ];
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    TestRunner::new_with_rng(Config::default(), rng)
}

fn build_request_product_for_boundary_width(
    draw_byte_length: usize,
) -> EntropyRequestProductReturn {
    if (MIN_ENTROPY_DRAW_BYTE_LENGTH..=MAX_ENTROPY_DRAW_BYTE_LENGTH).contains(&draw_byte_length) {
        EntropyRequestProduct::encode(EncodeEntropyRequestParams {
            form_descriptor: EntropyRequestFormDescriptor::FreshDraw { draw_byte_length },
            view: EntropyRequestView { draw_byte_length },
        })
    } else {
        let encoded_u32 = u32::try_from(draw_byte_length).unwrap_or(u32::MAX);
        let [b0, b1, b2, b3] = encoded_u32.to_le_bytes();
        Ok(wrap_malformed_entropy_request_product(
            EntropyRequestFormDescriptor::FreshDraw { draw_byte_length },
            vec![
                ENTROPY_REQUEST_ENCODING_TAG,
                ENTROPY_ENCODING_VERSION_V1,
                b0,
                b1,
                b2,
                b3,
            ],
        ))
    }
}

fn prepare_boundary_fixtures(bounds: EntropyDrawBounds) -> ConsumerBoundaryFixturesReturn {
    let min_width = bounds.min_draw_byte_length();
    let max_width = bounds.max_draw_byte_length();
    let below_min = if min_width > MIN_ENTROPY_DRAW_BYTE_LENGTH {
        min_width
            .checked_sub(1)
            .ok_or(crate::declaration::EntropyDeclarationError::ZeroDrawByteLength)?
    } else {
        0
    };
    let above_max = if max_width < MAX_ENTROPY_DRAW_BYTE_LENGTH {
        max_width.checked_add(1).ok_or(
            crate::declaration::EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length: max_width,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        )?
    } else {
        MAX_ENTROPY_DRAW_BYTE_LENGTH.saturating_add(1)
    };

    let mut fixtures = Vec::with_capacity(3);
    fixtures.push(BoundaryRefusalFixture {
        plan_draw_byte_length: below_min,
        request_product: build_request_product_for_boundary_width(below_min)?,
    });
    fixtures.push(BoundaryRefusalFixture {
        plan_draw_byte_length: above_max,
        request_product: build_request_product_for_boundary_width(above_max)?,
    });
    if min_width < max_width {
        fixtures.push(BoundaryRefusalFixture {
            plan_draw_byte_length: min_width,
            request_product: build_request_product_for_boundary_width(max_width)?,
        });
    }
    Ok(fixtures)
}

fn build_scoped_malformed_case(
    accepted_width: usize,
    selector: usize,
    seed: u64,
) -> MalformedEntropyRequestCase {
    let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
        draw_byte_length: accepted_width,
    };
    let width_u32 = u32::try_from(accepted_width).unwrap_or(16_u32);
    let [w0, w1, w2, w3] = width_u32.to_le_bytes();
    let seed_byte = u8::try_from(seed & 0x7F_u64).unwrap_or(0x2A_u8);
    let raw_bytes = match selector.checked_rem(5).unwrap_or(0) {
        0 => vec![ENTROPY_REQUEST_ENCODING_TAG],
        1 => vec![
            ENTROPY_DRAW_ENCODING_TAG,
            ENTROPY_ENCODING_VERSION_V1,
            w0,
            w1,
            w2,
            w3,
        ],
        2 => vec![ENTROPY_REQUEST_ENCODING_TAG, 0_u8, w0, w1, w2, w3],
        3 => vec![
            ENTROPY_REQUEST_ENCODING_TAG,
            seed_byte.saturating_add(2),
            w0,
            w1,
            w2,
            w3,
        ],
        _ => {
            let mismatched_u32 = width_u32.wrapping_add(17);
            let [m0, m1, m2, m3] = mismatched_u32.to_le_bytes();
            vec![
                ENTROPY_REQUEST_ENCODING_TAG,
                ENTROPY_ENCODING_VERSION_V1,
                m0,
                m1,
                m2,
                m3,
            ]
        }
    };
    MalformedEntropyRequestCase {
        accepted_form,
        product: wrap_malformed_entropy_request_product(accepted_form, raw_bytes),
    }
}

fn prepare_malformed_cases(
    bounds: EntropyDrawBounds,
    seed: u64,
    interior_sample_count: usize,
) -> Vec<MalformedEntropyRequestCase> {
    let seeded_target = interior_sample_count.max(MIN_SEEDED_MALFORMED_CASE_COUNT);
    let mut cases: Vec<MalformedEntropyRequestCase> =
        persisted_malformed_entropy_request_regressions()
            .into_iter()
            .filter(|case| bounds.admits_draw_byte_length(case.accepted_form.draw_byte_length()))
            .collect();
    if cases.is_empty() {
        let min_width = bounds.min_draw_byte_length();
        for index in 0..5_usize {
            cases.push(build_scoped_malformed_case(min_width, index, seed));
        }
    }

    let mut runner = build_seeded_test_runner(seed);
    let strategy = malformed_entropy_request_product_strategy();
    let max_attempts = seeded_target.saturating_mul(8);
    let mut seeded_collected: usize = 0;
    for _ in 0..max_attempts {
        if seeded_collected >= seeded_target {
            break;
        }
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            let candidate = tree.current();
            if bounds.admits_draw_byte_length(candidate.accepted_form.draw_byte_length()) {
                cases.push(candidate);
                seeded_collected = seeded_collected.saturating_add(1);
            }
        }
    }
    let min_width = bounds.min_draw_byte_length();
    while seeded_collected < seeded_target {
        let mixed_seed = seed.wrapping_add(u64::try_from(seeded_collected).unwrap_or(0));
        cases.push(build_scoped_malformed_case(
            min_width,
            seeded_collected,
            mixed_seed,
        ));
        seeded_collected = seeded_collected.saturating_add(1);
    }
    cases
}

pub(super) fn execute_entropy_consumer_contract<'a>(
    deps: &'a EntropyCallDeps,
    params: EntropyContractParams,
    exec_payload: ConsumerContractExecutionPayload,
) -> EntropyConsumerContractFuture<'a> {
    Box::pin(async move {
        let encoded_accepted = encode_request_products(&exec_payload.accepted_widths)
            .map_err(EntropyConsumerContractErrorReturn::FixturePreparation)?;

        let mut verified_accepted_sample_count: usize = 0;
        for request_product in encoded_accepted {
            let draw_byte_length = request_product.form_descriptor().draw_byte_length();
            let input = EntropyInput {
                request: request_product,
            };
            let expected_output_forms = accept_entropy(
                &EntropyAcceptanceDeps,
                EntropyAcceptanceParams {
                    declaration: params.declaration,
                    plan_params: EntropyPlanParams { draw_byte_length },
                },
                EntropyAcceptancePayload {
                    input_forms: input.input_forms(),
                },
            )
            .map_err(EntropyConsumerContractErrorReturn::UnexpectedCompositionRefusal)?;

            let output = call_entropy(
                deps,
                EntropyCallParams {
                    identifier: params.declaration.identifier(),
                    plan_params: EntropyPlanParams { draw_byte_length },
                },
                EntropyPortPayload {
                    idempotency_key: exec_payload.idempotency_key,
                    envelope: EntropyInvocationEnvelope::Fresh(input),
                },
            )
            .await
            .map_err(|error| {
                EntropyConsumerContractErrorReturn::AcceptedSampleCall {
                    draw_byte_length,
                    error,
                }
            })?;

            let actual_output_forms = output.output_forms();
            if actual_output_forms != expected_output_forms {
                drop(output);
                return Err(
                    EntropyConsumerContractErrorReturn::AcceptedSampleOutputFormMismatch {
                        expected: expected_output_forms,
                        actual: actual_output_forms,
                    },
                );
            }

            let expected_form = expected_output_forms.random_bytes;
            match output.random_bytes.decode_receipt(expected_form) {
                Ok(view) => {
                    drop(view);
                    drop(output);
                }
                Err(error) => {
                    drop(output);
                    return Err(
                        EntropyConsumerContractErrorReturn::AcceptedSampleReceiptDecode {
                            expected_form,
                            error,
                        },
                    );
                }
            }
            verified_accepted_sample_count = verified_accepted_sample_count.checked_add(1).ok_or(
                EntropyConsumerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                    requested_count: params.interior_sample_count,
                    max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
                },
            )?;
        }

        let mut verified_boundary_refusal_count: usize = 0;
        for fixture in exec_payload.boundary_fixtures {
            let plan_draw_byte_length = fixture.plan_draw_byte_length;
            let input = EntropyInput {
                request: fixture.request_product,
            };
            let request_form = input.input_forms().request;
            if let Ok(computed_output) = accept_entropy(
                &EntropyAcceptanceDeps,
                EntropyAcceptanceParams {
                    declaration: params.declaration,
                    plan_params: EntropyPlanParams {
                        draw_byte_length: plan_draw_byte_length,
                    },
                },
                EntropyAcceptancePayload {
                    input_forms: input.input_forms(),
                },
            ) {
                return Err(EntropyConsumerContractErrorReturn::BoundaryAcceptedByFold {
                    plan_draw_byte_length,
                    request_form,
                    computed_output,
                });
            }

            match call_entropy(
                deps,
                EntropyCallParams {
                    identifier: params.declaration.identifier(),
                    plan_params: EntropyPlanParams {
                        draw_byte_length: plan_draw_byte_length,
                    },
                },
                EntropyPortPayload {
                    idempotency_key: exec_payload.idempotency_key,
                    envelope: EntropyInvocationEnvelope::Fresh(input),
                },
            )
            .await
            {
                Ok(output) => {
                    let output_forms = output.output_forms();
                    drop(output);
                    return Err(
                        EntropyConsumerContractErrorReturn::BoundaryAcceptedByMember {
                            plan_draw_byte_length,
                            request_form,
                            output_forms,
                        },
                    );
                }
                Err(error) => {
                    let expected_detail = EntropyRefusalDetail::ReceiptFormRefusal {
                        expected_slot: EntropySlot::Request,
                    };
                    if error.disposition() != EntropyDisposition::ValueRefusal
                        || error.refusal_detail() != Some(&expected_detail)
                    {
                        return Err(
                            EntropyConsumerContractErrorReturn::UnexpectedBoundaryError {
                                plan_draw_byte_length,
                                request_form,
                                error,
                            },
                        );
                    }
                }
            }
            verified_boundary_refusal_count =
                verified_boundary_refusal_count.checked_add(1).ok_or(
                    EntropyConsumerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                        requested_count: params.interior_sample_count,
                        max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
                    },
                )?;
        }

        let mut verified_malformed_refusal_count: usize = 0;
        for malformed_case in exec_payload.malformed_cases {
            let accepted_form = malformed_case.accepted_form;
            let plan_draw_byte_length = accepted_form.draw_byte_length();
            let input = EntropyInput {
                request: malformed_case.product,
            };
            match call_entropy(
                deps,
                EntropyCallParams {
                    identifier: params.declaration.identifier(),
                    plan_params: EntropyPlanParams {
                        draw_byte_length: plan_draw_byte_length,
                    },
                },
                EntropyPortPayload {
                    idempotency_key: exec_payload.idempotency_key,
                    envelope: EntropyInvocationEnvelope::Fresh(input),
                },
            )
            .await
            {
                Ok(output) => {
                    let output_forms = output.output_forms();
                    drop(output);
                    return Err(
                        EntropyConsumerContractErrorReturn::MalformedEncodingAccepted {
                            accepted_form,
                            output_forms,
                        },
                    );
                }
                Err(error) => {
                    if error.disposition() != EntropyDisposition::ValueRefusal {
                        return Err(
                            EntropyConsumerContractErrorReturn::UnexpectedMalformedDisposition {
                                accepted_form,
                                error,
                            },
                        );
                    }
                }
            }
            verified_malformed_refusal_count =
                verified_malformed_refusal_count.checked_add(1).ok_or(
                    EntropyConsumerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                        requested_count: params.interior_sample_count,
                        max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
                    },
                )?;
        }

        Ok(EntropyConsumerContractSuccessReturn {
            verified_accepted_sample_count,
            verified_boundary_refusal_count,
            verified_malformed_refusal_count,
        })
    })
}

/// Executes the reusable `entropy-port` consumer contract runner over accepted boundary/interior samples, out-of-bounds and cross-slot receipt refusals, and persisted + seeded malformed canonical request encodings.
#[must_use]
pub fn run_entropy_consumer_contract<'a>(
    deps: &'a EntropyCallDeps,
    params: EntropyContractParams,
    payload: EntropyContractPayload,
) -> EntropyConsumerContractFuture<'a> {
    if params.interior_sample_count > MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT {
        return Box::pin(ready(Err(
            EntropyConsumerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: params.interior_sample_count,
                max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
            },
        )));
    }
    let bounds = params.declaration.draw_bounds();
    let boundary_fixtures = match prepare_boundary_fixtures(bounds) {
        Ok(fixtures) => fixtures,
        Err(error) => {
            return Box::pin(ready(Err(
                EntropyConsumerContractErrorReturn::FixturePreparation(error),
            )));
        }
    };
    let accepted_widths =
        collect_seeded_draw_widths(bounds, params.seed, params.interior_sample_count);
    let malformed_cases =
        prepare_malformed_cases(bounds, params.seed, params.interior_sample_count);
    execute_entropy_consumer_contract(
        deps,
        params,
        ConsumerContractExecutionPayload {
            idempotency_key: payload.idempotency_key,
            accepted_widths,
            boundary_fixtures,
            malformed_cases,
        },
    )
}

impl std::fmt::Display for EntropyConsumerContractErrorReturn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InteriorSampleCountExceedsMaximum {
                requested_count,
                max_count,
            } => write!(
                f,
                "entropy consumer contract interior sample count {requested_count} exceeds maximum {max_count}"
            ),
            Self::FixturePreparation(inner) => write!(
                f,
                "entropy consumer contract fixture preparation failed: {inner}"
            ),
            Self::UnexpectedCompositionRefusal(inner) => write!(
                f,
                "entropy consumer contract encountered unexpected composition refusal: {inner}"
            ),
            Self::AcceptedSampleCall {
                draw_byte_length,
                error,
            } => write!(
                f,
                "entropy consumer contract call failed on accepted draw width {draw_byte_length}B: {error}"
            ),
            Self::AcceptedSampleOutputFormMismatch { expected, actual } => write!(
                f,
                "entropy consumer contract output form {} disagreed with expected {}",
                actual.random_bytes, expected.random_bytes
            ),
            Self::AcceptedSampleReceiptDecode {
                expected_form,
                error,
            } => write!(
                f,
                "entropy consumer contract draw receipt decode failed for {expected_form}: {error}"
            ),
            Self::BoundaryAcceptedByFold {
                plan_draw_byte_length,
                request_form,
                computed_output,
            } => write!(
                f,
                "entropy consumer contract boundary plan {plan_draw_byte_length}B and {request_form} accepted by fold as {}",
                computed_output.random_bytes
            ),
            Self::BoundaryAcceptedByMember {
                plan_draw_byte_length,
                request_form,
                output_forms,
            } => write!(
                f,
                "entropy consumer contract boundary plan {plan_draw_byte_length}B and {request_form} accepted by member as {}",
                output_forms.random_bytes
            ),
            Self::UnexpectedBoundaryError {
                plan_draw_byte_length,
                request_form,
                error,
            } => write!(
                f,
                "entropy consumer contract unexpected boundary error for plan {plan_draw_byte_length}B and {request_form}: {error}"
            ),
            Self::MalformedEncodingAccepted {
                accepted_form,
                output_forms,
            } => write!(
                f,
                "entropy consumer contract malformed request encoding accepted under {accepted_form} as {}",
                output_forms.random_bytes
            ),
            Self::UnexpectedMalformedDisposition {
                accepted_form,
                error,
            } => write!(
                f,
                "entropy consumer contract unexpected malformed encoding error under {accepted_form}: {error}"
            ),
        }
    }
}

impl std::error::Error for EntropyConsumerContractErrorReturn {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FixturePreparation(inner) => Some(inner),
            Self::UnexpectedCompositionRefusal(inner) => Some(inner),
            Self::AcceptedSampleCall { error, .. } => Some(error),
            Self::AcceptedSampleReceiptDecode { error, .. } => Some(error),
            Self::UnexpectedBoundaryError { error, .. } => Some(error),
            Self::UnexpectedMalformedDisposition { error, .. } => Some(error),
            Self::InteriorSampleCountExceedsMaximum { .. }
            | Self::AcceptedSampleOutputFormMismatch { .. }
            | Self::BoundaryAcceptedByFold { .. }
            | Self::BoundaryAcceptedByMember { .. }
            | Self::MalformedEncodingAccepted { .. } => None,
        }
    }
}
