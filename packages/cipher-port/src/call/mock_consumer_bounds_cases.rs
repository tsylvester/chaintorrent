//! Cross-slot `DeploymentId`/`GroupIndex` mismatch and out-of-bounds alignment/counter-overflow cases for [`super::mock_consumer_contract`] (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::strategy::{Strategy, ValueTree};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyViewOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    build_deployment_id, build_deployment_id_view,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    EncodePieceGeometryParams, GroupIndexConstructorParamsOverrides, MIN_PIECE_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryProduct, PieceGeometryView,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_group_index, build_piece_geometry, build_piece_group_size,
    build_piece_size,
};

use crate::declaration::{
    CipherDeclarationError, CipherIvFormDescriptor, CipherIvViewOverrides, CipherSliceProduct,
    CipherSliceProductConstructorParams, CipherSliceReceiptParams, CipherSliceView,
    SingleUseCipherIvProductConstructorParamsOverrides, arb_malformed_cipher_slice_product,
    build_cipher_iv_view, build_single_use_cipher_iv_product,
};
use crate::error::CipherRefusalKind;
use crate::port::{
    CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortPayload,
};

use super::interface::{CipherConsumerContractCheck, RelatedCipherCallSampleSpec};
use super::mock_consumer_cases::seeded_runner_from_u64;
use super::mock_proptest::materialize_fresh_cipher_input;

pub(super) struct CrossSlotAndBoundsCase {
    pub(super) check: CipherConsumerContractCheck,
    pub(super) allowed_kinds: &'static [CipherRefusalKind],
    pub(super) make_payload: Box<dyn Fn() -> CipherPortPayload>,
}

pub(super) fn cross_slot_and_bounds_cases(
    base_spec: &RelatedCipherCallSampleSpec,
) -> Vec<CrossSlotAndBoundsCase> {
    let layout = base_spec.plan_params.counter_layout;
    let iv_form = CipherIvFormDescriptor::from_counter_layout(layout);
    let key_form = PieceGroupKeyFormDescriptor::from_counter_layout(layout);
    let slice_form = base_spec.plan_params.expected_input_slice_form();
    let alt_deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });

    let spec_iv_dep = base_spec.clone();
    let alt_dep_iv = alt_deployment_id.clone();
    let iv_dep_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::CrossSlotIdentityAndGroupMismatch,
        allowed_kinds: &[CipherRefusalKind::ReceiptFormRefusal],
        make_payload: Box::new(move || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_iv_dep));
            boxed.initialization_vector =
                CipherIvSlotInput::SingleUseAllocation(build_single_use_cipher_iv_product(
                    SingleUseCipherIvProductConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                            deployment_id: Some(alt_dep_iv.clone()),
                            initialization_vector: Some(spec_iv_dep.initialization_vector),
                        })),
                    },
                ));
            CipherPortPayload {
                idempotency_key: spec_iv_dep.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    let spec_key_dep = base_spec.clone();
    let alt_dep_key = alt_deployment_id.clone();
    let key_dep_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::CrossSlotIdentityAndGroupMismatch,
        allowed_kinds: &[CipherRefusalKind::ReceiptFormRefusal],
        make_payload: Box::new(move || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_key_dep));
            boxed.piece_group_key =
                CipherKeySlotInput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            deployment_id: Some(alt_dep_key.clone()),
                            group_index: Some(spec_key_dep.group_index),
                            counter_layout: Some(layout),
                            key_material: None,
                        })),
                    },
                ));
            CipherPortPayload {
                idempotency_key: spec_key_dep.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    let spec_slice_dep = base_spec.clone();
    let alt_dep_slice = alt_deployment_id;
    let slice_dep_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::CrossSlotIdentityAndGroupMismatch,
        allowed_kinds: &[CipherRefusalKind::ReceiptFormRefusal],
        make_payload: Box::new(move || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_slice_dep));
            boxed.input_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
                form_descriptor: slice_form,
                view: CipherSliceView {
                    payload_kind: slice_form.payload_kind(),
                    counter_layout: layout,
                    deployment_id: alt_dep_slice.clone(),
                    group_index: spec_slice_dep.group_index,
                    group_byte_offset: 0,
                    starting_block_index: 0,
                    is_final_deployment_slice: false,
                    slice_bytes: vec![0xAB_u8; 32],
                },
            })
            .expect("valid mismatched-deployment CipherSliceProduct");
            CipherPortPayload {
                idempotency_key: spec_slice_dep.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    let spec_group_mismatch = base_spec.clone();
    let group_mismatch_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::CrossSlotIdentityAndGroupMismatch,
        allowed_kinds: &[CipherRefusalKind::ReceiptFormRefusal],
        make_payload: Box::new(move || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_group_mismatch));
            let group_one =
                build_group_index(GroupIndexConstructorParamsOverrides { index: Some(1) });
            boxed.piece_group_key =
                CipherKeySlotInput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            deployment_id: Some(spec_group_mismatch.deployment_id.clone()),
                            group_index: Some(group_one),
                            counter_layout: Some(layout),
                            key_material: None,
                        })),
                    },
                ));
            CipherPortPayload {
                idempotency_key: spec_group_mismatch.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    let spec_oob_group = base_spec.clone();
    let oob_group_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::OutOfBoundsAlignmentAndCounterOverflow,
        allowed_kinds: &[
            CipherRefusalKind::AlignmentRefusal,
            CipherRefusalKind::ReceiptFormRefusal,
        ],
        make_payload: Box::new(move || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_oob_group));
            let one_group_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
                piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
                    bytes: Some(MIN_PIECE_SIZE_BYTES),
                })),
                piece_group_size: Some(build_piece_group_size(
                    PieceGroupSizeConstructorParamsOverrides {
                        bytes: Some(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
                    },
                )),
                addressable_extent: Some(build_addressable_extent(
                    AddressableExtentConstructorParamsOverrides {
                        counter_layout: Some(layout),
                        total_bytes: Some(u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES)),
                    },
                )),
            });
            boxed.piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
                form: spec_oob_group.piece_geometry_form,
                view: PieceGeometryView {
                    geometry: one_group_geom,
                },
            })
            .expect("valid 1-group PieceGeometryProduct");
            let group_one =
                build_group_index(GroupIndexConstructorParamsOverrides { index: Some(1) });
            boxed.piece_group_key =
                CipherKeySlotInput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            deployment_id: Some(spec_oob_group.deployment_id.clone()),
                            group_index: Some(group_one),
                            counter_layout: Some(layout),
                            key_material: None,
                        })),
                    },
                ));
            boxed.input_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
                form_descriptor: slice_form,
                view: CipherSliceView {
                    payload_kind: slice_form.payload_kind(),
                    counter_layout: layout,
                    deployment_id: spec_oob_group.deployment_id.clone(),
                    group_index: group_one,
                    group_byte_offset: 0,
                    starting_block_index: 1_024,
                    is_final_deployment_slice: false,
                    slice_bytes: vec![0xBB_u8; 16],
                },
            })
            .expect("valid group-1 CipherSliceProduct");
            CipherPortPayload {
                idempotency_key: spec_oob_group.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    let spec_straddle = base_spec.clone();
    let straddle_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::OutOfBoundsAlignmentAndCounterOverflow,
        allowed_kinds: &[
            CipherRefusalKind::AlignmentRefusal,
            CipherRefusalKind::ReceiptFormRefusal,
        ],
        make_payload: Box::new(move || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_straddle));
            let classical_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
                piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
                    bytes: Some(MIN_PIECE_SIZE_BYTES),
                })),
                piece_group_size: Some(build_piece_group_size(
                    PieceGroupSizeConstructorParamsOverrides {
                        bytes: Some(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
                    },
                )),
                addressable_extent: Some(build_addressable_extent(
                    AddressableExtentConstructorParamsOverrides {
                        counter_layout: Some(layout),
                        total_bytes: Some(u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES) * 2),
                    },
                )),
            });
            boxed.piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
                form: spec_straddle.piece_geometry_form,
                view: PieceGeometryView {
                    geometry: classical_geom,
                },
            })
            .expect("valid 2-group classical PieceGeometryProduct");
            boxed.input_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
                form_descriptor: slice_form,
                view: CipherSliceView {
                    payload_kind: slice_form.payload_kind(),
                    counter_layout: layout,
                    deployment_id: spec_straddle.deployment_id.clone(),
                    group_index: spec_straddle.group_index,
                    group_byte_offset: 16_368,
                    starting_block_index: 1_023,
                    is_final_deployment_slice: false,
                    slice_bytes: vec![0xCC_u8; 32],
                },
            })
            .expect("valid straddling CipherSliceProduct against wider group ceiling");
            CipherPortPayload {
                idempotency_key: spec_straddle.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    let spec_non_terminal_partial = base_spec.clone();
    let non_terminal_partial_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::OutOfBoundsAlignmentAndCounterOverflow,
        allowed_kinds: &[
            CipherRefusalKind::AlignmentRefusal,
            CipherRefusalKind::ReceiptFormRefusal,
        ],
        make_payload: Box::new(move || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_non_terminal_partial));
            boxed.input_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
                form_descriptor: slice_form,
                view: CipherSliceView {
                    payload_kind: slice_form.payload_kind(),
                    counter_layout: layout,
                    deployment_id: spec_non_terminal_partial.deployment_id.clone(),
                    group_index: spec_non_terminal_partial.group_index,
                    group_byte_offset: 0,
                    starting_block_index: 0,
                    is_final_deployment_slice: true,
                    slice_bytes: vec![0xDD_u8; 15],
                },
            })
            .expect("valid 15B slice claiming final flag");
            CipherPortPayload {
                idempotency_key: spec_non_terminal_partial.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    let spec_window_mismatch = base_spec.clone();
    let window_mismatch_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::OutOfBoundsAlignmentAndCounterOverflow,
        allowed_kinds: &[
            CipherRefusalKind::AlignmentRefusal,
            CipherRefusalKind::ReceiptFormRefusal,
        ],
        make_payload: Box::new(move || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_window_mismatch));
            let group_one =
                build_group_index(GroupIndexConstructorParamsOverrides { index: Some(1) });
            boxed.piece_group_key =
                CipherKeySlotInput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            deployment_id: Some(spec_window_mismatch.deployment_id.clone()),
                            group_index: Some(group_one),
                            counter_layout: Some(layout),
                            key_material: None,
                        })),
                    },
                ));
            boxed.input_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
                form_descriptor: slice_form,
                view: CipherSliceView {
                    payload_kind: slice_form.payload_kind(),
                    counter_layout: layout,
                    deployment_id: spec_window_mismatch.deployment_id.clone(),
                    group_index: group_one,
                    group_byte_offset: 0,
                    starting_block_index: 1_024,
                    is_final_deployment_slice: false,
                    slice_bytes: vec![0xEE_u8; 16],
                },
            })
            .expect("valid group-1 slice for 16 KiB group");
            CipherPortPayload {
                idempotency_key: spec_window_mismatch.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    let spec_overflow = base_spec.clone();
    let overflow_case = CrossSlotAndBoundsCase {
        check: CipherConsumerContractCheck::OutOfBoundsAlignmentAndCounterOverflow,
        allowed_kinds: &[
            CipherRefusalKind::CounterOverflow,
            CipherRefusalKind::AlignmentRefusal,
            CipherRefusalKind::ReceiptFormRefusal,
        ],
        make_payload: Box::new(move || {
            let mut overflow_slice = None;
            let mut runner = seeded_runner_from_u64(0xDEAD_BEEF_6464);
            let strat = arb_malformed_cipher_slice_product(slice_form);
            for _ in 0..128 {
                let candidate = strat
                    .new_tree(&mut runner)
                    .expect("malformed slice tree")
                    .current();
                if let Err(
                    CipherDeclarationError::CounterBlockOverflow { .. }
                    | CipherDeclarationError::ExtentExceedsMaxAddressableBytes { .. },
                ) = candidate.decode_receipt(CipherSliceReceiptParams {
                    accepted_form: slice_form,
                }) {
                    overflow_slice = Some(candidate);
                    break;
                }
            }
            let bad_slice = overflow_slice.unwrap_or_else(|| {
                strat
                    .new_tree(&mut runner)
                    .expect("fallback malformed slice")
                    .current()
            });
            let mut boxed = Box::new(materialize_fresh_cipher_input(&spec_overflow));
            boxed.input_slice = bad_slice;
            CipherPortPayload {
                idempotency_key: spec_overflow.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        }),
    };

    vec![
        iv_dep_case,
        key_dep_case,
        slice_dep_case,
        group_mismatch_case,
        oob_group_case,
        straddle_case,
        non_terminal_partial_case,
        window_mismatch_case,
        overflow_case,
    ]
}
