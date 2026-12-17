//! Helper refusal/recovery verifiers, deterministic corrupted-slot materialization, and boundary/mismatch fixture builders for [`super::mock_consumer_contract`] (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, arb_malformed_piece_group_key_product,
    arb_malformed_single_use_piece_group_key_product,
};
use protocol_products::piece_geometry::{
    MalformedPieceGeometryStrategyParams, arb_malformed_piece_geometry_product,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CipherIdentifier, CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherKeyCustodyMode, arb_malformed_cipher_iv_product, arb_malformed_cipher_slice_product,
    arb_malformed_single_use_cipher_iv_product,
};
use crate::error::{
    CipherCause, CipherDisposition, CipherRecoveredSingleUseInputs, CipherRefusalKind,
};
use crate::port::{
    CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortPayload,
    CipherPortReturn,
};

use super::interface::{
    CipherConsumerContractCheck, CipherConsumerContractError, CipherContractRegressionCase,
    RelatedCipherCallSampleSpec,
};
use super::mock_proptest::{
    materialize_fresh_cipher_input, materialize_related_cipher_call_sample,
};

pub(super) struct CorruptedCallAttempt {
    pub(super) payload: CipherPortPayload,
    pub(super) expected_recovered: CipherRecoveredSingleUseInputs,
}

pub(super) fn expected_recovered_from_spec(
    spec: &RelatedCipherCallSampleSpec,
) -> CipherRecoveredSingleUseInputs {
    let sample = materialize_related_cipher_call_sample(spec);
    extract_expected_single_use(sample.payload)
}

pub(super) fn extract_expected_single_use(
    payload: CipherPortPayload,
) -> CipherRecoveredSingleUseInputs {
    match payload.envelope {
        CipherInvocationEnvelope::ResumeByKey => CipherRecoveredSingleUseInputs {
            piece_group_key: None,
            initialization_vector: None,
        },
        CipherInvocationEnvelope::Fresh(boxed_input) => {
            let input = *boxed_input;
            let initialization_vector = match input.initialization_vector {
                CipherIvSlotInput::MultiUseDeployment(_) => None,
                CipherIvSlotInput::SingleUseAllocation(iv) => Some(iv),
            };
            let piece_group_key = match input.piece_group_key {
                CipherKeySlotInput::MultiUseInMemory(_) => None,
                CipherKeySlotInput::SingleUseMoveOnly(key) => Some(key),
            };
            CipherRecoveredSingleUseInputs {
                piece_group_key,
                initialization_vector,
            }
        }
    }
}

pub(super) fn verify_refusal_and_recovery(
    check: CipherConsumerContractCheck,
    regression: &CipherContractRegressionCase,
    identifier: CipherIdentifier,
    require_exact_family_kind: Option<CipherRefusalKind>,
    allowed_family_kinds: &[CipherRefusalKind],
    outcome: CipherPortReturn,
    expected_recovered: &CipherRecoveredSingleUseInputs,
) -> Result<(), CipherConsumerContractError> {
    let error = match outcome {
        Ok(output) => {
            return Err(CipherConsumerContractError::InvalidSampleAccepted {
                check,
                minimized_regression: Box::new(regression.clone()),
                emitted_form: output.output_slice.form_descriptor(),
            });
        }
        Err(err) => err,
    };

    if error.disposition() != CipherDisposition::ValueRefusal {
        return Err(CipherConsumerContractError::UnexpectedDisposition {
            check,
            minimized_regression: Box::new(regression.clone()),
            expected_disposition: CipherDisposition::ValueRefusal,
            actual_disposition: error.disposition(),
        });
    }

    let primary_expected_kind = require_exact_family_kind
        .or_else(|| allowed_family_kinds.first().copied())
        .unwrap_or(CipherRefusalKind::ReceiptFormRefusal);

    match (require_exact_family_kind, error.cause()) {
        (Some(exact_kind), _) => {
            if error.refusal_kind() != Some(exact_kind) {
                return Err(CipherConsumerContractError::UnexpectedRefusalKind {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                    expected_refusal_kind: exact_kind,
                    actual_refusal_kind: error.refusal_kind(),
                });
            }
        }
        (None, CipherCause::FamilyRefusal(detail)) => {
            if !allowed_family_kinds.contains(&detail.kind()) {
                return Err(CipherConsumerContractError::UnexpectedRefusalKind {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                    expected_refusal_kind: primary_expected_kind,
                    actual_refusal_kind: Some(detail.kind()),
                });
            }
        }
        (
            None,
            CipherCause::MemberSource {
                member_identifier, ..
            },
        ) => {
            if *member_identifier != identifier {
                return Err(CipherConsumerContractError::UnexpectedRefusalKind {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                    expected_refusal_kind: primary_expected_kind,
                    actual_refusal_kind: None,
                });
            }
        }
    }

    let recovered = error.into_unconsumed_single_use_inputs();
    let ct_matches = bool::from(recovered.ct_eq(expected_recovered));
    if !ct_matches || &recovered != expected_recovered {
        let recovery_check = if !expected_recovered.is_empty() || !recovered.is_empty() {
            CipherConsumerContractCheck::SingleUsePreEffectMoveRecovery
        } else {
            check
        };
        return Err(CipherConsumerContractError::SingleUseRecoveryMismatch {
            check: recovery_check,
            minimized_regression: Box::new(regression.clone()),
            expected_key_form: expected_recovered.piece_group_key_form(),
            actual_key_form: recovered.piece_group_key_form(),
            expected_iv_form: expected_recovered.initialization_vector_form(),
            actual_iv_form: recovered.initialization_vector_form(),
        });
    }

    Ok(())
}

pub(super) fn seeded_runner_from_u64(corruption_seed: u64) -> TestRunner {
    let mut seed_bytes = [0_u8; 32];
    for chunk in seed_bytes.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&corruption_seed.to_le_bytes());
    }
    seed_bytes[31] ^= 0xA7;
    TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    )
}

pub(super) fn materialize_corrupted_slot_attempt(
    spec: &RelatedCipherCallSampleSpec,
    slot: CipherInputSlot,
    corruption_seed: u64,
) -> CorruptedCallAttempt {
    let build_once = || {
        let mut input = materialize_fresh_cipher_input(spec);
        let mut runner = seeded_runner_from_u64(corruption_seed);
        let layout = spec.plan_params.counter_layout;

        match slot {
            CipherInputSlot::PieceGeometry => {
                let bad_geom =
                    arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
                        form: spec.piece_geometry_form,
                    })
                    .new_tree(&mut runner)
                    .expect("malformed PieceGeometryProduct tree")
                    .current();
                input.piece_geometry = bad_geom;
            }
            CipherInputSlot::InitializationVector => {
                let iv_form = CipherIvFormDescriptor::from_counter_layout(layout);
                input.initialization_vector = match spec.plan_params.iv_custody_mode {
                    CipherIvCustodyMode::MultiUseDeployment => {
                        let bad_iv = arb_malformed_cipher_iv_product(iv_form)
                            .new_tree(&mut runner)
                            .expect("malformed CipherIvProduct tree")
                            .current();
                        CipherIvSlotInput::MultiUseDeployment(bad_iv)
                    }
                    CipherIvCustodyMode::SingleUseAllocation => {
                        let bad_su_iv = arb_malformed_single_use_cipher_iv_product(iv_form)
                            .new_tree(&mut runner)
                            .expect("malformed SingleUseCipherIvProduct tree")
                            .current();
                        CipherIvSlotInput::SingleUseAllocation(bad_su_iv)
                    }
                };
            }
            CipherInputSlot::PieceGroupKey => {
                let key_form = PieceGroupKeyFormDescriptor::from_counter_layout(layout);
                input.piece_group_key = match spec.plan_params.key_custody_mode {
                    CipherKeyCustodyMode::MultiUseInMemory => {
                        let bad_key = arb_malformed_piece_group_key_product(key_form)
                            .new_tree(&mut runner)
                            .expect("malformed PieceGroupKeyProduct tree")
                            .current();
                        CipherKeySlotInput::MultiUseInMemory(bad_key)
                    }
                    CipherKeyCustodyMode::SingleUseMoveOnly => {
                        let bad_su_key = arb_malformed_single_use_piece_group_key_product(key_form)
                            .new_tree(&mut runner)
                            .expect("malformed SingleUsePieceGroupKeyProduct tree")
                            .current();
                        CipherKeySlotInput::SingleUseMoveOnly(bad_su_key)
                    }
                };
            }
            CipherInputSlot::InputSlice => {
                let slice_form = spec.plan_params.expected_input_slice_form();
                let bad_slice = arb_malformed_cipher_slice_product(slice_form)
                    .new_tree(&mut runner)
                    .expect("malformed CipherSliceProduct tree")
                    .current();
                input.input_slice = bad_slice;
            }
        }

        CipherPortPayload {
            idempotency_key: spec.idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(input)),
        }
    };

    let payload = build_once();
    let expected_recovered = extract_expected_single_use(build_once());
    CorruptedCallAttempt {
        payload,
        expected_recovered,
    }
}

pub(super) fn exact_bound_valid_specs(
    identifier: CipherIdentifier,
) -> Vec<RelatedCipherCallSampleSpec> {
    use super::mock::{
        RelatedCipherCallSampleSpecOverrides, build_related_cipher_call_sample_spec,
    };
    use crate::declaration::{
        CIPHER_BLOCK_BYTES, CipherOperation, CipherPlanParams, MAX_CIPHER_SLICE_BYTES,
    };
    use protocol_products::piece_geometry::{
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AddressableExtent, AddressableExtentConstructorParams,
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, ExtentWireWidth, GroupIndex,
        GroupIndexConstructorParams, MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
        PieceGeometryForm, PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize,
        PieceSizeConstructorParams,
    };

    let layout = identifier.declaration().counter_layout();
    let single_use_encrypt_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: layout,
        iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let single_use_decrypt_plan = CipherPlanParams {
        operation: CipherOperation::Decrypt,
        counter_layout: layout,
        iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };

    let make_geom = |piece_bytes: u32, group_bytes: u32, total_bytes: u128| {
        PieceGeometry::try_new(PieceGeometryConstructorParams {
            piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: piece_bytes })
                .expect("valid PieceSize"),
            piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
                bytes: group_bytes,
            })
            .expect("valid PieceGroupSize"),
            addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
                counter_layout: layout,
                total_bytes,
            })
            .expect("valid AddressableExtent"),
        })
        .expect("valid PieceGeometry")
    };

    let mut specs = vec![
        // 1-byte final deployment slice.
        build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
            identifier: Some(identifier),
            plan_params: Some(single_use_encrypt_plan),
            piece_geometry: Some(make_geom(
                MIN_PIECE_SIZE_BYTES,
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
            )),
            slice_byte_length: Some(1),
            sample_seed: Some(101),
            ..RelatedCipherCallSampleSpecOverrides::default()
        }),
        // 15-byte (1..=15) truncated final deployment slice.
        build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
            identifier: Some(identifier),
            plan_params: Some(single_use_decrypt_plan),
            piece_geometry: Some(make_geom(
                MIN_PIECE_SIZE_BYTES,
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                15,
            )),
            slice_byte_length: Some(15),
            sample_seed: Some(102),
            ..RelatedCipherCallSampleSpecOverrides::default()
        }),
        // 16-byte aligned group start block (offset 0) and group end block (offset 16_368).
        build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
            identifier: Some(identifier),
            plan_params: Some(single_use_encrypt_plan),
            piece_geometry: Some(make_geom(
                MIN_PIECE_SIZE_BYTES,
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            )),
            group_byte_offset: Some(0),
            slice_byte_length: Some(CIPHER_BLOCK_BYTES),
            sample_seed: Some(103),
            ..RelatedCipherCallSampleSpecOverrides::default()
        }),
        build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
            identifier: Some(identifier),
            plan_params: Some(single_use_decrypt_plan),
            piece_geometry: Some(make_geom(
                MIN_PIECE_SIZE_BYTES,
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            )),
            group_byte_offset: Some(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES - CIPHER_BLOCK_BYTES),
            slice_byte_length: Some(CIPHER_BLOCK_BYTES),
            sample_seed: Some(104),
            ..RelatedCipherCallSampleSpecOverrides::default()
        }),
        // 4 MiB MAX_CIPHER_SLICE_BYTES exact upper bound.
        build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
            identifier: Some(identifier),
            plan_params: Some(single_use_encrypt_plan),
            piece_geometry: Some(make_geom(
                MIN_PIECE_SIZE_BYTES * 4,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                u128::from(MAX_CIPHER_SLICE_BYTES),
            )),
            group_byte_offset: Some(0),
            slice_byte_length: Some(MAX_CIPHER_SLICE_BYTES),
            sample_seed: Some(105),
            ..RelatedCipherCallSampleSpecOverrides::default()
        }),
    ];

    // u64::MAX maximum-valid block counter at 2^68 bytes.
    if layout == CounterLayout::SixtyFourIvSixtyFour {
        let max_geom = make_geom(
            MAX_PIECE_SIZE_BYTES,
            MAX_PIECE_SIZE_BYTES,
            AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
        );
        let last_group = GroupIndex::try_new(GroupIndexConstructorParams {
            index: max_geom.group_count() - 1,
        })
        .expect("valid last group");
        specs.push(build_related_cipher_call_sample_spec(
            RelatedCipherCallSampleSpecOverrides {
                identifier: Some(identifier),
                plan_params: Some(single_use_encrypt_plan),
                piece_geometry_form: Some(PieceGeometryForm::FieldFrame {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::TwoFiftySix,
                }),
                piece_geometry: Some(max_geom),
                group_index: Some(last_group),
                group_byte_offset: Some(MAX_PIECE_SIZE_BYTES - CIPHER_BLOCK_BYTES),
                slice_byte_length: Some(CIPHER_BLOCK_BYTES),
                sample_seed: Some(106),
                ..RelatedCipherCallSampleSpecOverrides::default()
            },
        ));
    }

    specs
}
