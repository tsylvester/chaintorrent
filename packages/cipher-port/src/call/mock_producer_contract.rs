//! Reusable four-slot producer contract test runner `run_cipher_producer_contract` (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AddressableExtent, AddressableExtentConstructorParams,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, ExtentWireWidth, GroupIndex,
    GroupIndexConstructorParams, MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES, PieceGeometry,
    PieceGeometryConstructorParams, PieceGeometryForm, PieceGroupSize,
    PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};

use crate::declaration::{
    CIPHER_BLOCK_BYTES, CipherIdentifier, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvProduct, CipherIvProductConstructorParams, CipherIvView, CipherOperation,
    CipherPlanParams,
};
use crate::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherPortParams, CipherPortPayload,
};

use super::interface::{
    CipherCallDeps, CipherCallParams, CipherPortHandle, CipherProducerContractCheck,
    CipherProducerContractDeps, CipherProducerContractError, CipherProducerContractParams,
    CipherProducerContractPayload, CipherProducerContractReturn,
    CipherProducerContractSuccessReturn, RelatedCipherCallSampleSpec,
};
use super::mock::{RelatedCipherCallSampleSpecOverrides, build_related_cipher_call_sample_spec};
use super::mock_producer_verifiers::{
    classify_plan_check, regression_box, single_member_call_deps, verify_emitted_output,
};
use super::mock_proptest::{
    admitted_plan_params_for_identifier, arb_related_cipher_call_sample_spec_for_plan,
    build_key_slot_from_spec, derive_stream_slice_bytes, materialize_related_cipher_call_sample,
};

const PRODUCER_SEED: [u8; 32] = [0x61_u8; 32];

fn verify_round_trip_for_spec(
    call_deps: &CipherCallDeps,
    member: &CipherPortHandle,
    spec: &RelatedCipherCallSampleSpec,
) -> Result<(), CipherProducerContractError> {
    let check = CipherProducerContractCheck::EncryptDecryptRoundTrip;
    let encrypt_spec = match spec.plan_params.operation {
        CipherOperation::Encrypt => spec.clone(),
        CipherOperation::Decrypt => {
            let mut copy = spec.clone();
            copy.plan_params = CipherPlanParams {
                operation: CipherOperation::Encrypt,
                counter_layout: spec.plan_params.counter_layout,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: spec.plan_params.key_custody_mode,
            };
            copy
        }
    };
    let expected_plaintext = derive_stream_slice_bytes(
        encrypt_spec.sample_seed,
        encrypt_spec.starting_block_index,
        encrypt_spec.slice_byte_length,
    );
    let encrypt_sample = materialize_related_cipher_call_sample(&encrypt_spec);
    let encrypted = super::call_cipher(call_deps, encrypt_sample.params, encrypt_sample.payload)
        .map_err(|error| CipherProducerContractError::UnexpectedCallRefusal {
            check,
            minimized_regression: regression_box(&encrypt_spec),
            error,
        })?;
    let _ = verify_emitted_output(
        check,
        &encrypt_spec,
        &encrypted,
        &encrypt_sample.counter_window,
    )?;

    let decrypt_plan = CipherPlanParams {
        operation: CipherOperation::Decrypt,
        counter_layout: encrypt_spec.plan_params.counter_layout,
        iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
        key_custody_mode: encrypt_spec.plan_params.key_custody_mode,
    };
    let mut decrypt_spec = encrypt_spec.clone();
    decrypt_spec.plan_params = decrypt_plan;

    let reusable_iv = match encrypted.committed_cipher_iv {
        Some(committed) => committed,
        None => CipherIvProduct::try_new(CipherIvProductConstructorParams {
            form_descriptor: CipherIvFormDescriptor::from_counter_layout(
                decrypt_plan.counter_layout,
            ),
            view: CipherIvView {
                deployment_id: decrypt_spec.deployment_id.clone(),
                initialization_vector: decrypt_spec.initialization_vector,
            },
        })
        .expect("reusable CipherIvProduct encodes cleanly for round-trip decrypt"),
    };

    let decrypt_geometry = protocol_products::piece_geometry::PieceGeometryProduct::encode(
        protocol_products::piece_geometry::EncodePieceGeometryParams {
            form: decrypt_spec.piece_geometry_form,
            view: protocol_products::piece_geometry::PieceGeometryView {
                geometry: decrypt_spec.piece_geometry,
            },
        },
    )
    .expect("PieceGeometryProduct encodes cleanly for round-trip decrypt");

    let decrypt_payload_via_call = CipherPortPayload {
        idempotency_key: decrypt_spec.idempotency_key,
        envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
            piece_geometry: decrypt_geometry.clone(),
            initialization_vector: CipherIvSlotInput::MultiUseDeployment(reusable_iv.clone()),
            piece_group_key: build_key_slot_from_spec(&decrypt_spec),
            input_slice: encrypted.output_slice.clone(),
        })),
    };
    let decrypted_via_call = super::call_cipher(
        call_deps,
        CipherCallParams {
            identifier: decrypt_spec.identifier,
            plan_params: decrypt_plan,
        },
        decrypt_payload_via_call,
    )
    .map_err(|error| CipherProducerContractError::UnexpectedCallRefusal {
        check,
        minimized_regression: regression_box(&decrypt_spec),
        error,
    })?;
    let call_plaintext = verify_emitted_output(
        check,
        &decrypt_spec,
        &decrypted_via_call,
        &encrypt_sample.counter_window,
    )?;

    let decrypt_payload_direct = CipherPortPayload {
        idempotency_key: decrypt_spec.idempotency_key,
        envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
            piece_geometry: decrypt_geometry,
            initialization_vector: CipherIvSlotInput::MultiUseDeployment(reusable_iv),
            piece_group_key: build_key_slot_from_spec(&decrypt_spec),
            input_slice: encrypted.output_slice,
        })),
    };
    let decrypted_direct = member
        .invoke(
            CipherPortParams {
                plan_params: decrypt_plan,
            },
            decrypt_payload_direct,
        )
        .map_err(|error| CipherProducerContractError::UnexpectedCallRefusal {
            check,
            minimized_regression: regression_box(&decrypt_spec),
            error,
        })?;
    let direct_plaintext = verify_emitted_output(
        check,
        &decrypt_spec,
        &decrypted_direct,
        &encrypt_sample.counter_window,
    )?;

    if call_plaintext != expected_plaintext || direct_plaintext != expected_plaintext {
        return Err(CipherProducerContractError::RoundTripOrSeekableMismatch {
            check,
            minimized_regression: regression_box(&encrypt_spec),
            starting_block_index: encrypt_spec.starting_block_index,
            slice_byte_length: encrypt_spec.slice_byte_length,
        });
    }
    Ok(())
}

fn verify_seekable_sub_slice_for_spec(
    call_deps: &CipherCallDeps,
    member: &CipherPortHandle,
    spec: &RelatedCipherCallSampleSpec,
    full_output_bytes: &[u8],
) -> Result<(), CipherProducerContractError> {
    if spec.slice_byte_length <= CIPHER_BLOCK_BYTES {
        return Ok(());
    }
    let check = CipherProducerContractCheck::SeekableSubSliceConsistency;
    let mut sub_spec = spec.clone();
    sub_spec.group_byte_offset = spec.group_byte_offset + CIPHER_BLOCK_BYTES;
    sub_spec.starting_block_index = spec.starting_block_index + 1;
    sub_spec.slice_byte_length = spec.slice_byte_length - CIPHER_BLOCK_BYTES;

    let sub_sample_call = materialize_related_cipher_call_sample(&sub_spec);
    let sub_output_call =
        super::call_cipher(call_deps, sub_sample_call.params, sub_sample_call.payload).map_err(
            |error| CipherProducerContractError::UnexpectedCallRefusal {
                check,
                minimized_regression: regression_box(&sub_spec),
                error,
            },
        )?;
    let sub_bytes_call = verify_emitted_output(
        check,
        &sub_spec,
        &sub_output_call,
        &sub_sample_call.counter_window,
    )?;

    let sub_sample_direct = materialize_related_cipher_call_sample(&sub_spec);
    let sub_output_direct = member
        .invoke(
            CipherPortParams {
                plan_params: sub_spec.plan_params,
            },
            sub_sample_direct.payload,
        )
        .map_err(|error| CipherProducerContractError::UnexpectedCallRefusal {
            check,
            minimized_regression: regression_box(&sub_spec),
            error,
        })?;
    let sub_bytes_direct = verify_emitted_output(
        check,
        &sub_spec,
        &sub_output_direct,
        &sub_sample_direct.counter_window,
    )?;

    let expected_sub_slice = &full_output_bytes[16..];
    if sub_bytes_call.as_slice() != expected_sub_slice
        || sub_bytes_direct.as_slice() != expected_sub_slice
    {
        return Err(CipherProducerContractError::RoundTripOrSeekableMismatch {
            check,
            minimized_regression: regression_box(&sub_spec),
            starting_block_index: sub_spec.starting_block_index,
            slice_byte_length: sub_spec.slice_byte_length,
        });
    }
    Ok(())
}

fn verify_full_producer_spec(
    call_deps: &CipherCallDeps,
    member: &CipherPortHandle,
    spec: &RelatedCipherCallSampleSpec,
) -> Result<u64, CipherProducerContractError> {
    let check = classify_plan_check(spec.plan_params);
    let sample = materialize_related_cipher_call_sample(spec);
    let output = super::call_cipher(call_deps, sample.params, sample.payload).map_err(|error| {
        CipherProducerContractError::UnexpectedCallRefusal {
            check,
            minimized_regression: regression_box(spec),
            error,
        }
    })?;
    let full_output_bytes = verify_emitted_output(check, spec, &output, &sample.counter_window)?;

    let direct_sample = materialize_related_cipher_call_sample(spec);
    let direct_output = member
        .invoke(
            CipherPortParams {
                plan_params: spec.plan_params,
            },
            direct_sample.payload,
        )
        .map_err(|error| CipherProducerContractError::UnexpectedCallRefusal {
            check,
            minimized_regression: regression_box(spec),
            error,
        })?;
    let direct_bytes =
        verify_emitted_output(check, spec, &direct_output, &direct_sample.counter_window)?;
    if direct_bytes != full_output_bytes {
        return Err(CipherProducerContractError::RoundTripOrSeekableMismatch {
            check,
            minimized_regression: regression_box(spec),
            starting_block_index: spec.starting_block_index,
            slice_byte_length: spec.slice_byte_length,
        });
    }

    verify_round_trip_for_spec(call_deps, member, spec)?;
    verify_seekable_sub_slice_for_spec(call_deps, member, spec, &full_output_bytes)?;
    Ok(1)
}

fn producer_boundary_specs(identifier: CipherIdentifier) -> Vec<RelatedCipherCallSampleSpec> {
    let plans = admitted_plan_params_for_identifier(identifier);
    let layout = identifier.declaration().counter_layout();
    let accepted_forms: Vec<PieceGeometryForm> = PieceGeometryForm::ALL
        .into_iter()
        .filter(|form| form.counter_layout() == layout)
        .collect();
    let mut specs = Vec::new();

    for (plan_idx, &plan_params) in plans.iter().enumerate() {
        let seed_base = u64::try_from(plan_idx).expect("plan_idx fits in u64") * 1_003 + 17;
        for (form_idx, &piece_geometry_form) in accepted_forms.iter().enumerate() {
            let sample_seed =
                seed_base + u64::try_from(form_idx).expect("form_idx fits in u64") * 37;
            // Multi-block 32-byte aligned classical slice (exercises seekable sub-slice consistency too).
            specs.push(build_related_cipher_call_sample_spec(
                RelatedCipherCallSampleSpecOverrides {
                    identifier: Some(identifier),
                    plan_params: Some(plan_params),
                    piece_geometry_form: Some(piece_geometry_form),
                    slice_byte_length: Some(CIPHER_BLOCK_BYTES * 2),
                    sample_seed: Some(sample_seed),
                    ..RelatedCipherCallSampleSpecOverrides::default()
                },
            ));
        }

        // 17-byte (1 full block + 1-byte truncated tail) final deployment slice.
        let truncated_geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
            piece_size: PieceSize::try_new(PieceSizeConstructorParams {
                bytes: MIN_PIECE_SIZE_BYTES,
            })
            .expect("valid MIN_PIECE_SIZE_BYTES"),
            piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
                bytes: CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
            })
            .expect("valid CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES"),
            addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
                counter_layout: layout,
                total_bytes: 17_u128,
            })
            .expect("valid 17-byte extent"),
        })
        .expect("valid truncated PieceGeometry");
        specs.push(build_related_cipher_call_sample_spec(
            RelatedCipherCallSampleSpecOverrides {
                identifier: Some(identifier),
                plan_params: Some(plan_params),
                piece_geometry: Some(truncated_geometry),
                slice_byte_length: Some(17),
                sample_seed: Some(seed_base + 501),
                ..RelatedCipherCallSampleSpecOverrides::default()
            },
        ));

        // Maximum-valid u64::MAX block counter at 2^68 bytes (under TwoFiftySix geometry form).
        if layout == CounterLayout::SixtyFourIvSixtyFour {
            let max_geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
                piece_size: PieceSize::try_new(PieceSizeConstructorParams {
                    bytes: MAX_PIECE_SIZE_BYTES,
                })
                .expect("valid MAX_PIECE_SIZE_BYTES"),
                piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
                    bytes: MAX_PIECE_SIZE_BYTES,
                })
                .expect("valid MAX_PIECE_SIZE_BYTES group"),
                addressable_extent: AddressableExtent::try_new(
                    AddressableExtentConstructorParams {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        total_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
                    },
                )
                .expect("valid 2^68 extent"),
            })
            .expect("valid max counter PieceGeometry");
            let last_group = GroupIndex::try_new(GroupIndexConstructorParams {
                index: max_geometry.group_count() - 1,
            })
            .expect("valid highest GroupIndex");
            specs.push(build_related_cipher_call_sample_spec(
                RelatedCipherCallSampleSpecOverrides {
                    identifier: Some(identifier),
                    plan_params: Some(plan_params),
                    piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        extent_width: ExtentWireWidth::TwoFiftySix,
                    }),
                    piece_geometry: Some(max_geometry),
                    group_index: Some(last_group),
                    group_byte_offset: Some(MAX_PIECE_SIZE_BYTES - CIPHER_BLOCK_BYTES),
                    slice_byte_length: Some(CIPHER_BLOCK_BYTES),
                    sample_seed: Some(seed_base + 901),
                    ..RelatedCipherCallSampleSpecOverrides::default()
                },
            ));
        }
    }

    specs
}

/// Executes persisted regression replay, boundary-extreme checks, and seeded `proptest` output-form, receipt-decoder, commit-receipt, round-trip, and seekable sub-slice conformance across [`CipherProducerContractCheck::ALL`] (`CR-01`).
pub fn run_cipher_producer_contract(
    deps: &CipherProducerContractDeps,
    params: CipherProducerContractParams,
    payload: CipherProducerContractPayload,
) -> CipherProducerContractReturn {
    let call_deps = single_member_call_deps(params.identifier, &deps.member);
    let mut cases_verified: u64 = 0;

    for regression in payload.regression_cases {
        cases_verified += verify_full_producer_spec(&call_deps, &deps.member, &regression.spec)?;
    }

    for boundary_spec in producer_boundary_specs(params.identifier) {
        cases_verified += verify_full_producer_spec(&call_deps, &deps.member, &boundary_spec)?;
    }

    if params.proptest_cases > 0 {
        for (idx, plan_params) in admitted_plan_params_for_identifier(params.identifier)
            .into_iter()
            .enumerate()
        {
            let strategy = arb_related_cipher_call_sample_spec_for_plan(CipherCallParams {
                identifier: params.identifier,
                plan_params,
            });
            let config = Config {
                cases: params.proptest_cases,
                failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                    "proptest-regressions",
                ))),
                source_file: Some(file!()),
                ..Config::default()
            };
            let mut seed = PRODUCER_SEED;
            seed[0] = seed[0].wrapping_add(u8::try_from(idx).unwrap_or(0));
            let mut runner =
                TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
            let run_result = runner.run(&strategy, |spec| {
                verify_full_producer_spec(&call_deps, &deps.member, &spec)
                    .map_err(|err| TestCaseError::fail(err.to_string()))?;
                Ok(())
            });
            match run_result {
                Ok(()) => {
                    cases_verified += u64::from(params.proptest_cases);
                }
                Err(TestError::Fail(_reason, shrunk_spec)) => {
                    verify_full_producer_spec(&call_deps, &deps.member, &shrunk_spec)?;
                }
                Err(TestError::Abort(_reason)) => {
                    let fallback = build_related_cipher_call_sample_spec(
                        RelatedCipherCallSampleSpecOverrides {
                            identifier: Some(params.identifier),
                            plan_params: Some(plan_params),
                            ..RelatedCipherCallSampleSpecOverrides::default()
                        },
                    );
                    return Err(CipherProducerContractError::RoundTripOrSeekableMismatch {
                        check: classify_plan_check(plan_params),
                        minimized_regression: regression_box(&fallback),
                        starting_block_index: fallback.starting_block_index,
                        slice_byte_length: fallback.slice_byte_length,
                    });
                }
            }
        }
    }

    Ok(CipherProducerContractSuccessReturn { cases_verified })
}
