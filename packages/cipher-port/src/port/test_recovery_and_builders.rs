//! Unit tests verifying `ResumeByKey` fail-closed refusal, pre-effect single-use move recovery, secret-free `Debug` rendering, `CipherPortParams` total ordering, and `mock.rs` builder cross-slot consistency (`CR-01`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProductReceiptParams,
    PieceGroupKeyViewOverrides, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_piece_group_key_view, build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{PayloadCipherIvOverrides, build_payload_cipher_iv};
use protocol_products::piece_geometry::{CounterLayout, DecodePieceGeometryReceiptParams};

use crate::declaration::{
    CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvReceiptParams,
    CipherIvViewOverrides, CipherKeyCustodyMode, CipherOperation, CipherPlanParamsOverrides,
    CipherSliceFormDescriptor, CipherSliceReceiptParams,
    SingleUseCipherIvProductConstructorParamsOverrides, build_cipher_iv_view,
    build_cipher_plan_params, build_single_use_cipher_iv_product,
};
use crate::error::{
    CipherCause, CipherDisposition, CipherError, CipherErrorConstructorParams,
    CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs, CipherRefusalDetail,
};

use super::test::TestCheckedCtrCipherPort;
use super::{
    CipherInputOverrides, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput,
    CipherOutputOverrides, CipherPortParams, CipherPortParamsOverrides, CipherPortPayloadOverrides,
    ICipherPort, build_cipher_input, build_cipher_output, build_cipher_port_params,
    build_cipher_port_payload,
};

/// Covers: CR-01
/// Contract: CipherInvocationEnvelope::ResumeByKey refuses fail-closed with ValueRefusal and KeyPayloadMismatch, and pre-effect refusals on Fresh inputs return unconsumed SingleUsePieceGroupKeyProduct and SingleUseCipherIvProduct wrappers intact by move through CipherPortReturn's Err(CipherError) arm.
/// Arrange: ResumeByKey CipherPortPayload and Fresh Decrypt CipherPortPayload carrying SingleUseCipherIvProduct and SingleUsePieceGroupKeyProduct alongside independent expected single-use wrappers.
/// Act: invoke &dyn ICipherPort on ResumeByKey and on the disallowed Decrypt + SingleUseAllocation payload, then extract unconsumed single-use inputs by move from the pre-effect Err(CipherError).
/// Assert: ResumeByKey equals whole outer CipherError(ValueRefusal, KeyPayloadMismatch, empty unconsumed inputs), Decrypt refusal equals whole outer CipherError(ValueRefusal, OperationIvCustodyDisallowed, present unconsumed inputs), and both moved-out single-use wrappers equal their expected single-use wrappers in constant time and commit cleanly.
#[test]
fn dyn_cipher_port_refuses_resume_by_key_and_recovers_single_use_inputs_on_pre_effect_refusal() {
    // Arrange
    let port: &dyn ICipherPort = &TestCheckedCtrCipherPort;
    let resume_payload = build_cipher_port_payload(CipherPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CipherInvocationEnvelope::ResumeByKey),
    });
    let single_use_iv = build_single_use_cipher_iv_product(
        SingleUseCipherIvProductConstructorParamsOverrides::default(),
    );
    let expected_single_use_iv = build_single_use_cipher_iv_product(
        SingleUseCipherIvProductConstructorParamsOverrides::default(),
    );
    let single_use_key = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let expected_single_use_key = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let disallowed_decrypt_payload = build_cipher_port_payload(CipherPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
            build_cipher_input(CipherInputOverrides {
                initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(single_use_iv)),
                piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(single_use_key)),
                ..CipherInputOverrides::default()
            }),
        ))),
    });

    // Act
    let resume_result = port.invoke(
        build_cipher_port_params(CipherPortParamsOverrides::default()),
        resume_payload,
    );
    let decrypt_refusal = port
        .invoke(
            build_cipher_port_params(CipherPortParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Decrypt),
                    iv_custody_mode: Some(CipherIvCustodyMode::MultiUseDeployment),
                    key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
                    ..CipherPlanParamsOverrides::default()
                })),
            }),
            disallowed_decrypt_payload,
        )
        .expect_err("Decrypt refuses SingleUseAllocation IV pre-effect");

    // Assert
    let expected_resume_err = CipherError::try_new(CipherErrorConstructorParams {
        disposition: CipherDisposition::ValueRefusal,
        cause: CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch),
        unconsumed_inputs: CipherRecoveredSingleUseInputs {
            piece_group_key: None,
            initialization_vector: None,
        },
    })
    .expect("expected ResumeByKey refusal is valid");
    assert_eq!(resume_result, Err(expected_resume_err));

    let expected_decrypt_err = CipherError::try_new(CipherErrorConstructorParams {
        disposition: CipherDisposition::ValueRefusal,
        cause: CipherCause::FamilyRefusal(CipherRefusalDetail::ReceiptFormRefusal {
            slot: CipherInputSlot::InitializationVector,
            reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
                operation: CipherOperation::Decrypt,
                received_mode: CipherIvCustodyMode::SingleUseAllocation,
            },
        }),
        unconsumed_inputs: CipherRecoveredSingleUseInputs {
            piece_group_key: Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
            )),
            initialization_vector: Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides::default(),
            )),
        },
    })
    .expect("expected Decrypt refusal is valid");
    assert_eq!(decrypt_refusal, expected_decrypt_err);
    let recovered = decrypt_refusal.into_unconsumed_single_use_inputs();
    let recovered_key = recovered
        .piece_group_key
        .expect("unconsumed SingleUsePieceGroupKeyProduct recovered by move");
    let recovered_iv = recovered
        .initialization_vector
        .expect("unconsumed SingleUseCipherIvProduct recovered by move");
    assert_eq!(recovered_key, expected_single_use_key);
    assert_eq!(recovered_iv, expected_single_use_iv);
    assert_eq!(
        recovered_key
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("recovered key commits")
            .commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        recovered_iv
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("recovered IV commits")
            .commit_receipt
            .commit_mode,
        SingleUseCommitMode::OutputEmission
    );
} // dyn_cipher_port_refuses_resume_by_key_and_recovers_single_use_inputs_on_pre_effect_refusal

/// Covers: CR-01
/// Contract: CipherPortPayload formats secret-free form-descriptor-only Debug output, CipherPortParams orders deterministically in BTreeSet, and mock.rs builders emit cross-slot consistent default objects and accept explicit single-use commit-receipt overrides.
/// Arrange: CipherPortPayload carrying recognizable ASCII key bytes b"SECRET_32B_PIECE_GROUP_KEY_VALUE" and single-use IV bytes b"ONCE_IV!", two distinct CipherPortParams values, default-built CipherInput and CipherOutput, and an overridden CipherOutput carrying SingleUseCommitReceipt values.
/// Act: format Debug on the secret-bearing payload, insert both CipherPortParams values in reverse order into a BTreeSet, and decode default-built input and output slot products.
/// Assert: Debug text names closed form descriptors while omitting "SECRET_32B_PIECE_GROUP_KEY_VALUE" and "ONCE_IV!", BTreeSet orders Encrypt ahead of Decrypt, default input and output slots share CounterLayout::SixtyFourIvSixtyFour, DeploymentId, GroupIndex(0), and memory-only PieceGroupKey metadata, and overridden CipherOutput preserves explicit commit receipts.
#[test]
fn port_payload_and_builders_preserve_secret_free_debug_and_cross_slot_consistency() {
    // Arrange
    let marker_iv =
        build_single_use_cipher_iv_product(SingleUseCipherIvProductConstructorParamsOverrides {
            form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
            view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                deployment_id: None,
                initialization_vector: Some(build_payload_cipher_iv(PayloadCipherIvOverrides {
                    counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                    bytes: Some(b"ONCE_IV!".to_vec()),
                })),
            })),
        });
    let marker_key = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                            declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                        }),
                        secret_bytes: Some(b"SECRET_32B_PIECE_GROUP_KEY_VALUE".to_vec()),
                    },
                )),
                ..PieceGroupKeyViewOverrides::default()
            })),
        },
    );
    let marker_payload = build_cipher_port_payload(CipherPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
            build_cipher_input(CipherInputOverrides {
                initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(marker_iv)),
                piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(marker_key)),
                ..CipherInputOverrides::default()
            }),
        ))),
    });
    let encrypt_params = build_cipher_port_params(CipherPortParamsOverrides::default());
    let decrypt_params = build_cipher_port_params(CipherPortParamsOverrides {
        plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
            operation: Some(CipherOperation::Decrypt),
            ..CipherPlanParamsOverrides::default()
        })),
    });
    let default_input = build_cipher_input(CipherInputOverrides::default());
    let default_output = build_cipher_output(CipherOutputOverrides::default());
    let custom_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: None,
        commit_mode: Some(SingleUseCommitMode::OutputEmission),
    });
    let overridden_output = build_cipher_output(CipherOutputOverrides {
        output_slice: None,
        committed_cipher_iv: None,
        piece_group_key_commit_receipt: Some(Some(custom_receipt)),
        initialization_vector_commit_receipt: Some(Some(custom_receipt)),
    });

    // Act
    let debug_text = format!("{marker_payload:?}");
    let ordered_params: Vec<CipherPortParams> = BTreeSet::from([decrypt_params, encrypt_params])
        .into_iter()
        .collect();
    let geometry_view = default_input
        .piece_geometry
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: default_input.piece_geometry.form(),
        })
        .expect("default piece_geometry decodes");
    let CipherIvSlotInput::MultiUseDeployment(default_iv_product) =
        default_input.initialization_vector
    else {
        panic!("default initialization_vector must be MultiUseDeployment");
    };
    let iv_view = default_iv_product
        .decode_receipt(CipherIvReceiptParams {
            accepted_form: CipherIvFormDescriptor::SixtyFourBit,
        })
        .expect("default IV decodes");
    let CipherKeySlotInput::MultiUseInMemory(default_key_product) = default_input.piece_group_key
    else {
        panic!("default piece_group_key must be MultiUseInMemory");
    };
    let key_view = default_key_product
        .decode_receipt(PieceGroupKeyProductReceiptParams {
            accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        })
        .expect("default key decodes");
    let in_slice_view = default_input
        .input_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        })
        .expect("default input_slice decodes");
    let out_slice_view = default_output
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })
        .expect("default output_slice decodes");

    // Assert
    assert!(!debug_text.contains("SECRET_32B_PIECE_GROUP_KEY_VALUE"));
    assert!(!debug_text.contains("ONCE_IV!"));
    assert!(debug_text.contains("SixtyFourIvSixtyFour"));
    assert!(debug_text.contains("SixtyFourBit"));
    assert_eq!(ordered_params, vec![encrypt_params, decrypt_params]);
    assert_eq!(
        geometry_view.geometry.counter_layout(),
        CounterLayout::SixtyFourIvSixtyFour
    );
    assert_eq!(iv_view.deployment_id, key_view.deployment_id);
    assert_eq!(iv_view.deployment_id, in_slice_view.deployment_id);
    assert_eq!(in_slice_view.deployment_id, out_slice_view.deployment_id);
    assert_eq!(key_view.group_index.index(), 0);
    assert_eq!(key_view.group_index, in_slice_view.group_index);
    assert_eq!(in_slice_view.group_index, out_slice_view.group_index);
    assert_eq!(
        key_view.key_material.form_descriptor().material_kind(),
        SecretMaterialKind::PieceGroupKey
    );
    assert_eq!(
        key_view.key_material.form_descriptor().custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    assert_eq!(
        overridden_output.piece_group_key_commit_receipt,
        Some(custom_receipt)
    );
    assert_eq!(
        overridden_output.initialization_vector_commit_receipt,
        Some(custom_receipt)
    );
} // port_payload_and_builders_preserve_secret_free_debug_and_cross_slot_consistency
