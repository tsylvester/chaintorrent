//! Unaccepted `NinetySixIvThirtyTwo` descriptor, operation slice-kind, and IV/key custody refusal checks for [`super::mock_consumer_contract`] (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    PieceGroupKeyViewOverrides, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_piece_group_key_product, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    AES_CTR_96_IV_BYTES, PayloadCipherIvOverrides, build_payload_cipher_iv,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, EncodePieceGeometryParams,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryView, build_addressable_extent, build_piece_geometry,
};

use crate::declaration::{
    CipherIdentifier, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvProductConstructorParamsOverrides, CipherIvViewOverrides, CipherKeyCustodyMode,
    CipherOperation, CipherPlanParams, CipherSliceFormDescriptor, CipherSlicePayloadKind,
    CipherSliceProduct, CipherSliceProductConstructorParams, CipherSliceView,
    SingleUseCipherIvProductConstructorParamsOverrides, build_cipher_iv_product,
    build_cipher_iv_view, build_single_use_cipher_iv_product,
};
use crate::error::CipherRefusalKind;
use crate::port::{
    CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortPayload,
};

use super::interface::{
    CipherCallDeps, CipherCallParams, CipherConsumerContractCheck, CipherConsumerContractError,
    CipherContractRegressionCase, CipherPortHandle,
};
use super::mock::{RelatedCipherCallSampleSpecOverrides, build_related_cipher_call_sample_spec};
use super::mock_consumer_contract::{DualRefusalTarget, verify_both_call_and_direct_refusal};
use super::mock_proptest::{
    materialize_fresh_cipher_input, materialize_related_cipher_call_sample,
};

pub(super) fn verify_unaccepted_descriptors_and_custody(
    call_deps: &CipherCallDeps,
    member: &CipherPortHandle,
    identifier: CipherIdentifier,
) -> Result<u64, CipherConsumerContractError> {
    let check = CipherConsumerContractCheck::UnacceptedDescriptorAndCustodyRefusal;
    let layout = identifier.declaration().counter_layout();
    let other_layout = match layout {
        CounterLayout::SixtyFourIvSixtyFour => CounterLayout::NinetySixIvThirtyTwo,
        CounterLayout::NinetySixIvThirtyTwo => CounterLayout::SixtyFourIvSixtyFour,
    };
    let su_encrypt_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: layout,
        iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let base_spec = build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
        identifier: Some(identifier),
        plan_params: Some(su_encrypt_plan),
        sample_seed: Some(301),
        ..RelatedCipherCallSampleSpecOverrides::default()
    });
    let regression = CipherContractRegressionCase {
        spec: base_spec.clone(),
        corrupted_slot: None,
        corruption_seed: 0,
    };
    let target_for = |plan_params: CipherPlanParams,
                      allowed_member_kinds: &'static [CipherRefusalKind]| {
        DualRefusalTarget {
            check,
            call_deps,
            member,
            params: CipherCallParams {
                identifier,
                plan_params,
            },
            regression: &regression,
            exact_call_kind: Some(CipherRefusalKind::ReceiptFormRefusal),
            allowed_member_kinds,
        }
    };
    let receipt_only: &[CipherRefusalKind] = &[CipherRefusalKind::ReceiptFormRefusal];
    let receipt_or_align: &[CipherRefusalKind] = &[
        CipherRefusalKind::ReceiptFormRefusal,
        CipherRefusalKind::AlignmentRefusal,
    ];
    let mut count = 0_u64;

    count += verify_both_call_and_direct_refusal(
        target_for(
            CipherPlanParams {
                counter_layout: other_layout,
                ..su_encrypt_plan
            },
            receipt_or_align,
        ),
        || materialize_related_cipher_call_sample(&base_spec).payload,
    )?;

    let unaccepted_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: None,
        piece_group_size: None,
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(other_layout),
                total_bytes: None,
            },
        )),
    });
    for form in PieceGeometryForm::ALL
        .into_iter()
        .filter(|f| f.counter_layout() == other_layout)
    {
        count += verify_both_call_and_direct_refusal(
            target_for(su_encrypt_plan, receipt_or_align),
            || {
                let mut boxed = Box::new(materialize_fresh_cipher_input(&base_spec));
                boxed.piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
                    form,
                    view: PieceGeometryView {
                        geometry: unaccepted_geom,
                    },
                })
                .expect("unaccepted layout PieceGeometryProduct encodes cleanly");
                CipherPortPayload {
                    idempotency_key: base_spec.idempotency_key,
                    envelope: CipherInvocationEnvelope::Fresh(boxed),
                }
            },
        )?;
    }

    let iv_96 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(other_layout),
        bytes: Some(vec![0x4D_u8; AES_CTR_96_IV_BYTES]),
    });
    let multi_encrypt_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: layout,
        iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
        key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
    };
    let multi_spec = build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
        identifier: Some(identifier),
        plan_params: Some(multi_encrypt_plan),
        sample_seed: Some(302),
        ..RelatedCipherCallSampleSpecOverrides::default()
    });
    count +=
        verify_both_call_and_direct_refusal(target_for(multi_encrypt_plan, receipt_only), || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&multi_spec));
            boxed.initialization_vector = CipherIvSlotInput::MultiUseDeployment(
                build_cipher_iv_product(CipherIvProductConstructorParamsOverrides {
                    form_descriptor: Some(CipherIvFormDescriptor::from_counter_layout(
                        other_layout,
                    )),
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        deployment_id: Some(multi_spec.deployment_id.clone()),
                        initialization_vector: Some(iv_96),
                    })),
                }),
            );
            CipherPortPayload {
                idempotency_key: multi_spec.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        })?;
    count +=
        verify_both_call_and_direct_refusal(target_for(multi_encrypt_plan, receipt_only), || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&multi_spec));
            boxed.piece_group_key = CipherKeySlotInput::MultiUseInMemory(
                build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::from_counter_layout(
                        other_layout,
                    )),
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        deployment_id: Some(multi_spec.deployment_id.clone()),
                        group_index: Some(multi_spec.group_index),
                        counter_layout: Some(other_layout),
                        key_material: None,
                    })),
                }),
            );
            CipherPortPayload {
                idempotency_key: multi_spec.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        })?;
    count +=
        verify_both_call_and_direct_refusal(target_for(su_encrypt_plan, receipt_only), || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&base_spec));
            boxed.initialization_vector =
                CipherIvSlotInput::SingleUseAllocation(build_single_use_cipher_iv_product(
                    SingleUseCipherIvProductConstructorParamsOverrides {
                        form_descriptor: Some(CipherIvFormDescriptor::from_counter_layout(
                            other_layout,
                        )),
                        view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                            deployment_id: Some(base_spec.deployment_id.clone()),
                            initialization_vector: Some(iv_96),
                        })),
                    },
                ));
            CipherPortPayload {
                idempotency_key: base_spec.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        })?;

    count +=
        verify_both_call_and_direct_refusal(target_for(su_encrypt_plan, receipt_only), || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&base_spec));
            boxed.piece_group_key =
                CipherKeySlotInput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::from_counter_layout(
                            other_layout,
                        )),
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            deployment_id: Some(base_spec.deployment_id.clone()),
                            group_index: Some(base_spec.group_index),
                            counter_layout: Some(other_layout),
                            key_material: None,
                        })),
                    },
                ));
            CipherPortPayload {
                idempotency_key: base_spec.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        })?;

    for bad_slice_form in [
        CipherSliceFormDescriptor::resolve(CipherSlicePayloadKind::Plaintext, other_layout),
        CipherSliceFormDescriptor::resolve(CipherSlicePayloadKind::Ciphertext, layout),
    ] {
        count +=
            verify_both_call_and_direct_refusal(target_for(su_encrypt_plan, receipt_only), || {
                let mut boxed = Box::new(materialize_fresh_cipher_input(&base_spec));
                boxed.input_slice =
                    CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
                        form_descriptor: bad_slice_form,
                        view: CipherSliceView {
                            payload_kind: bad_slice_form.payload_kind(),
                            counter_layout: bad_slice_form.counter_layout(),
                            deployment_id: base_spec.deployment_id.clone(),
                            group_index: base_spec.group_index,
                            group_byte_offset: 0,
                            starting_block_index: 0,
                            is_final_deployment_slice: false,
                            slice_bytes: vec![0xAB_u8; 16],
                        },
                    })
                    .expect("valid test CipherSliceProduct");
                CipherPortPayload {
                    idempotency_key: base_spec.idempotency_key,
                    envelope: CipherInvocationEnvelope::Fresh(boxed),
                }
            })?;
    }

    let decrypt_multi_iv_plan = CipherPlanParams {
        operation: CipherOperation::Decrypt,
        counter_layout: layout,
        iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    count += verify_both_call_and_direct_refusal(
        target_for(decrypt_multi_iv_plan, receipt_only),
        || {
            let decrypt_spec =
                build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
                    identifier: Some(identifier),
                    plan_params: Some(decrypt_multi_iv_plan),
                    sample_seed: Some(309),
                    ..RelatedCipherCallSampleSpecOverrides::default()
                });
            let mut boxed = Box::new(materialize_fresh_cipher_input(&decrypt_spec));
            boxed.initialization_vector =
                CipherIvSlotInput::SingleUseAllocation(build_single_use_cipher_iv_product(
                    SingleUseCipherIvProductConstructorParamsOverrides {
                        form_descriptor: Some(CipherIvFormDescriptor::from_counter_layout(layout)),
                        view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                            deployment_id: Some(decrypt_spec.deployment_id),
                            initialization_vector: Some(decrypt_spec.initialization_vector),
                        })),
                    },
                ));
            CipherPortPayload {
                idempotency_key: decrypt_spec.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        },
    )?;

    count +=
        verify_both_call_and_direct_refusal(target_for(su_encrypt_plan, receipt_only), || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&base_spec));
            boxed.initialization_vector = CipherIvSlotInput::MultiUseDeployment(
                build_cipher_iv_product(CipherIvProductConstructorParamsOverrides {
                    form_descriptor: Some(CipherIvFormDescriptor::from_counter_layout(layout)),
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        deployment_id: Some(base_spec.deployment_id.clone()),
                        initialization_vector: Some(base_spec.initialization_vector),
                    })),
                }),
            );
            CipherPortPayload {
                idempotency_key: base_spec.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        })?;

    count +=
        verify_both_call_and_direct_refusal(target_for(su_encrypt_plan, receipt_only), || {
            let mut boxed = Box::new(materialize_fresh_cipher_input(&base_spec));
            boxed.piece_group_key = CipherKeySlotInput::MultiUseInMemory(
                build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::from_counter_layout(layout)),
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        deployment_id: Some(base_spec.deployment_id.clone()),
                        group_index: Some(base_spec.group_index),
                        counter_layout: Some(layout),
                        key_material: None,
                    })),
                }),
            );
            CipherPortPayload {
                idempotency_key: base_spec.idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(boxed),
            }
        })?;

    Ok(count)
}
