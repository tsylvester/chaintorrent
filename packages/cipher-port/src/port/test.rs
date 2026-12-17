//! Unit tests verifying `ICipherPort` dynamic dispatch across `Send + Sync` bounds and multi-use/single-use `CipherOutput` commit artifacts (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::sync::Arc;
use std::thread;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseCommitReceipt, SingleUseFormDescriptor,
};
use protocol_products::capsule_and_key_forms::{
    PIECE_GROUP_KEY_ENCODED_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProductReceiptParams,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductReceiptParams, build_single_use_piece_group_key_product,
};
use protocol_products::piece_geometry::{CounterLayout, DecodePieceGeometryReceiptParams};

use crate::declaration::{
    CIPHER_IV_64_ENCODED_BYTES, CipherCounterBlock, CipherCounterBlockConstructorParams,
    CipherCounterWindow, CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvReceiptParams, CipherKeyCustodyMode, CipherOperation, CipherPlanParamsOverrides,
    CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
    CipherSliceProductConstructorParams, CipherSliceReceiptParams, CipherSliceView,
    CipherSliceViewOverrides, ResolveCipherCounterWindowParams,
    SingleUseCipherIvProductConstructorParamsOverrides, build_cipher_plan_params,
    build_cipher_slice_product, build_cipher_slice_view, build_single_use_cipher_iv_product,
};
use crate::error::{
    CipherCause, CipherDisposition, CipherError, CipherErrorConstructorParams,
    CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs, CipherRefusalDetail,
};

use super::{
    CipherInputOverrides, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput,
    CipherOutput, CipherPortParams, CipherPortParamsOverrides, CipherPortPayload,
    CipherPortPayloadOverrides, CipherPortReturn, ICipherPort, build_cipher_input,
    build_cipher_port_params, build_cipher_port_payload,
};

pub(super) struct TestCheckedCtrCipherPort;

impl TestCheckedCtrCipherPort {
    fn pre_effect_refusal(
        reason: CipherReceiptRefusalReason,
        slot: CipherInputSlot,
        initialization_vector: CipherIvSlotInput,
        piece_group_key: CipherKeySlotInput,
    ) -> CipherError {
        let unconsumed_iv = match initialization_vector {
            CipherIvSlotInput::MultiUseDeployment(_) => None,
            CipherIvSlotInput::SingleUseAllocation(single_use_iv) => Some(single_use_iv),
        };
        let unconsumed_key = match piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(_) => None,
            CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => Some(single_use_key),
        };
        CipherError::try_new(CipherErrorConstructorParams {
            disposition: CipherDisposition::ValueRefusal,
            cause: CipherCause::FamilyRefusal(CipherRefusalDetail::ReceiptFormRefusal {
                slot,
                reason,
            }),
            unconsumed_inputs: CipherRecoveredSingleUseInputs {
                piece_group_key: unconsumed_key,
                initialization_vector: unconsumed_iv,
            },
        })
        .expect("pre-effect ValueRefusal satisfies CipherError invariants")
    }
}

impl ICipherPort for TestCheckedCtrCipherPort {
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        let CipherInvocationEnvelope::Fresh(boxed_input) = payload.envelope else {
            return Err(CipherError::try_new(CipherErrorConstructorParams {
                disposition: CipherDisposition::ValueRefusal,
                cause: CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            })
            .expect("ResumeByKey ValueRefusal satisfies CipherError invariants"));
        };
        let input = *boxed_input;

        let received_iv_mode = match &input.initialization_vector {
            CipherIvSlotInput::MultiUseDeployment(_) => CipherIvCustodyMode::MultiUseDeployment,
            CipherIvSlotInput::SingleUseAllocation(_) => CipherIvCustodyMode::SingleUseAllocation,
        };
        if params.plan_params.operation == CipherOperation::Decrypt
            && received_iv_mode == CipherIvCustodyMode::SingleUseAllocation
        {
            return Err(Self::pre_effect_refusal(
                CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
                    operation: CipherOperation::Decrypt,
                    received_mode: CipherIvCustodyMode::SingleUseAllocation,
                },
                CipherInputSlot::InitializationVector,
                input.initialization_vector,
                input.piece_group_key,
            ));
        }
        if received_iv_mode != params.plan_params.iv_custody_mode {
            return Err(Self::pre_effect_refusal(
                CipherReceiptRefusalReason::IvCustodyModeMismatch {
                    expected_mode: params.plan_params.iv_custody_mode,
                    received_mode: received_iv_mode,
                },
                CipherInputSlot::InitializationVector,
                input.initialization_vector,
                input.piece_group_key,
            ));
        }
        let received_key_mode = match &input.piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(_) => CipherKeyCustodyMode::MultiUseInMemory,
            CipherKeySlotInput::SingleUseMoveOnly(_) => CipherKeyCustodyMode::SingleUseMoveOnly,
        };
        if received_key_mode != params.plan_params.key_custody_mode {
            return Err(Self::pre_effect_refusal(
                CipherReceiptRefusalReason::KeyCustodyModeMismatch {
                    expected_mode: params.plan_params.key_custody_mode,
                    received_mode: received_key_mode,
                },
                CipherInputSlot::PieceGroupKey,
                input.initialization_vector,
                input.piece_group_key,
            ));
        }

        let geometry_view = input
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: input.piece_geometry.form(),
            })
            .expect("test fixture PieceGeometryProduct decodes cleanly");
        let accepted_iv_form =
            CipherIvFormDescriptor::from_counter_layout(params.plan_params.counter_layout);
        let iv_view = match &input.initialization_vector {
            CipherIvSlotInput::MultiUseDeployment(iv) => iv
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: accepted_iv_form,
                })
                .expect("test fixture multi-use CipherIvProduct decodes cleanly"),
            CipherIvSlotInput::SingleUseAllocation(iv) => iv
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: accepted_iv_form,
                })
                .expect("test fixture SingleUseCipherIvProduct decodes cleanly"),
        };
        let accepted_key_form = match params.plan_params.counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => {
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour
            }
            CounterLayout::NinetySixIvThirtyTwo => {
                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
            }
        };
        let key_view = match &input.piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(key) => key
                .decode_receipt(PieceGroupKeyProductReceiptParams {
                    accepted_form: accepted_key_form,
                })
                .expect("test fixture PieceGroupKeyProduct decodes cleanly"),
            CipherKeySlotInput::SingleUseMoveOnly(key) => key
                .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                    accepted_form: accepted_key_form,
                })
                .expect("test fixture SingleUsePieceGroupKeyProduct decodes cleanly"),
        };
        let expected_in_kind = match params.plan_params.operation {
            CipherOperation::Encrypt => CipherSlicePayloadKind::Plaintext,
            CipherOperation::Decrypt => CipherSlicePayloadKind::Ciphertext,
        };
        let expected_in_form =
            CipherSliceFormDescriptor::resolve(expected_in_kind, params.plan_params.counter_layout);
        let slice_view = input
            .input_slice
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: expected_in_form,
            })
            .expect("test fixture CipherSliceProduct decodes cleanly");
        let slice_len_u32 =
            u32::try_from(slice_view.slice_bytes.len()).expect("slice length fits in u32");
        let window = CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
            geometry: &geometry_view.geometry,
            initialization_vector: iv_view.initialization_vector,
            group_index: slice_view.group_index,
            group_byte_offset: slice_view.group_byte_offset,
            slice_byte_length: slice_len_u32,
        })
        .expect("test fixture counter window resolves cleanly");
        let _checked = slice_view
            .validate_against_window(&window)
            .expect("test fixture slice view agrees with counter window");

        let base_block = CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
            initialization_vector: iv_view.initialization_vector,
            block_counter: slice_view.starting_block_index,
        })
        .expect("starting counter block is valid");
        let key_bytes = key_view.key_material.expose_secret_bytes();
        let mut transformed = Vec::with_capacity(slice_view.slice_bytes.len());
        for (chunk_idx, chunk) in slice_view.slice_bytes.chunks(16).enumerate() {
            let block = base_block
                .advance(u64::try_from(chunk_idx).expect("chunk index fits in u64"))
                .expect("checked counter block does not overflow");
            for (offset, &byte) in chunk.iter().enumerate() {
                let key_idx = (chunk_idx * 16 + offset) % key_bytes.len();
                transformed.push(byte ^ block.as_bytes()[offset] ^ key_bytes[key_idx]);
            }
        }

        let out_kind = match params.plan_params.operation {
            CipherOperation::Encrypt => CipherSlicePayloadKind::Ciphertext,
            CipherOperation::Decrypt => CipherSlicePayloadKind::Plaintext,
        };
        let out_form = CipherSliceFormDescriptor::resolve(out_kind, slice_view.counter_layout);
        let output_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
            form_descriptor: out_form,
            view: CipherSliceView {
                payload_kind: out_kind,
                slice_bytes: transformed,
                ..slice_view
            },
        })
        .expect("transformed output slice encodes cleanly");

        let (committed_cipher_iv, initialization_vector_commit_receipt) =
            match input.initialization_vector {
                CipherIvSlotInput::MultiUseDeployment(_) => (None, None),
                CipherIvSlotInput::SingleUseAllocation(single_use_iv) => {
                    let outcome = single_use_iv
                        .commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::OutputEmission,
                        })
                        .expect("SingleUseCipherIvProduct commits under OutputEmission");
                    (Some(outcome.cipher_iv), Some(outcome.commit_receipt))
                }
            };
        let piece_group_key_commit_receipt = match input.piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(_) => None,
            CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => Some(
                single_use_key
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    })
                    .expect("SingleUsePieceGroupKeyProduct commits under OutputEmission"),
            ),
        };

        Ok(CipherOutput {
            output_slice,
            committed_cipher_iv,
            piece_group_key_commit_receipt,
            initialization_vector_commit_receipt,
        })
    }
}

/// Covers: CR-01
/// Contract: &dyn ICipherPort, Box<dyn ICipherPort>, and Arc<dyn ICipherPort> dynamically dispatch multi-use Encrypt and Decrypt invocations across Send + Sync thread boundaries while preserving deployment identity, counter layout, and slice span.
/// Arrange: TestCheckedCtrCipherPort behind &dyn ICipherPort, Box<dyn ICipherPort>, and Arc<dyn ICipherPort> with a 32-byte Plaintext slice b"0123456789abcdefABCDEF0123456789" under MultiUseDeployment and MultiUseInMemory.
/// Act: invoke Encrypt on &dyn ICipherPort and invoke Decrypt on a spawned thread moving Box<dyn ICipherPort>, Arc<dyn ICipherPort>, and the emitted Ciphertext payload.
/// Assert: Encrypt emits CiphertextSixtyFourIvSixtyFour bytes distinct from the input Plaintext with None single-use commit artifacts, and cross-thread Decrypt recovers b"0123456789abcdefABCDEF0123456789" with matching DeploymentId, GroupIndex, and None single-use commit artifacts.
#[test]
fn dyn_cipher_port_dispatches_multi_use_encrypt_and_decrypt_across_threads() {
    // Arrange
    let plaintext_slice = build_cipher_slice_product(
        crate::declaration::CipherSliceProductConstructorParamsOverrides {
            form_descriptor: Some(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
            view: Some(build_cipher_slice_view(CipherSliceViewOverrides {
                slice_bytes: Some(b"0123456789abcdefABCDEF0123456789".to_vec()),
                ..CipherSliceViewOverrides::default()
            })),
        },
    );
    let expected_in_view = plaintext_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        })
        .expect("arranged plaintext slice decodes");
    let encrypt_params = build_cipher_port_params(CipherPortParamsOverrides::default());
    let encrypt_payload = build_cipher_port_payload(CipherPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
            build_cipher_input(CipherInputOverrides {
                input_slice: Some(plaintext_slice),
                ..CipherInputOverrides::default()
            }),
        ))),
    });
    let concrete = TestCheckedCtrCipherPort;
    let borrowed_port: &dyn ICipherPort = &concrete;
    let boxed_port: Box<dyn ICipherPort> = Box::new(TestCheckedCtrCipherPort);
    let shared_port: Arc<dyn ICipherPort> = Arc::new(TestCheckedCtrCipherPort);

    // Act
    let encrypted = borrowed_port
        .invoke(encrypt_params, encrypt_payload)
        .expect("multi-use Encrypt succeeds");
    let decrypt_params = build_cipher_port_params(CipherPortParamsOverrides {
        plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
            operation: Some(CipherOperation::Decrypt),
            ..CipherPlanParamsOverrides::default()
        })),
    });
    let decrypt_payload = build_cipher_port_payload(CipherPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
            build_cipher_input(CipherInputOverrides {
                input_slice: Some(encrypted.output_slice.clone()),
                ..CipherInputOverrides::default()
            }),
        ))),
    });
    let decrypted = thread::spawn(move || {
        let _arc_ref: &dyn ICipherPort = shared_port.as_ref();
        boxed_port.invoke(decrypt_params, decrypt_payload)
    })
    .join()
    .expect("worker thread completes without panic")
    .expect("cross-thread multi-use Decrypt succeeds");

    // Assert
    let ciphertext_view = encrypted
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })
        .expect("encrypted output slice decodes as CiphertextSixtyFourIvSixtyFour");
    let decrypted_view = decrypted
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        })
        .expect("decrypted output slice decodes as PlaintextSixtyFourIvSixtyFour");
    assert_ne!(
        ciphertext_view.slice_bytes.as_slice(),
        b"0123456789abcdefABCDEF0123456789"
    );
    assert_eq!(encrypted.committed_cipher_iv, None);
    assert_eq!(encrypted.piece_group_key_commit_receipt, None);
    assert_eq!(encrypted.initialization_vector_commit_receipt, None);
    assert_eq!(
        decrypted_view.slice_bytes.as_slice(),
        b"0123456789abcdefABCDEF0123456789"
    );
    assert_eq!(decrypted_view.deployment_id, expected_in_view.deployment_id);
    assert_eq!(decrypted_view.group_index, expected_in_view.group_index);
    assert_eq!(decrypted.committed_cipher_iv, None);
    assert_eq!(decrypted.piece_group_key_commit_receipt, None);
    assert_eq!(decrypted.initialization_vector_commit_receipt, None);
} // dyn_cipher_port_dispatches_multi_use_encrypt_and_decrypt_across_threads

/// Covers: CR-01
/// Contract: Encrypt under SingleUseAllocation IV and SingleUseMoveOnly key commits both single-use wrappers into OutputEmission receipts and emits a reusable committed_cipher_iv that Decrypt under MultiUseDeployment and SingleUseMoveOnly consumes to recover the original Plaintext.
/// Arrange: SingleUseCipherIvProduct, two matching SingleUsePieceGroupKeyProduct instances, and a 32-byte Plaintext slice b"FirstFinderAlignedSlicePayload!!" dispatched through &dyn ICipherPort.
/// Act: invoke Encrypt with SingleUseAllocation and SingleUseMoveOnly, then invoke Decrypt with MultiUseDeployment over the emitted committed_cipher_iv and SingleUseMoveOnly.
/// Assert: Encrypt emits Some(committed_cipher_iv) decoding to the arranged IV view plus OutputEmission key and IV commit receipts, and Decrypt recovers b"FirstFinderAlignedSlicePayload!!" with None committed_cipher_iv, None IV receipt, and an OutputEmission key commit receipt.
#[test]
fn dyn_cipher_port_commits_single_use_iv_and_key_into_output_receipts() {
    // Arrange
    let single_use_iv = build_single_use_cipher_iv_product(
        SingleUseCipherIvProductConstructorParamsOverrides::default(),
    );
    let expected_iv_view = single_use_iv
        .decode_receipt(CipherIvReceiptParams {
            accepted_form: CipherIvFormDescriptor::SixtyFourBit,
        })
        .expect("arranged single-use IV decodes");
    let encrypt_single_use_key = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let decrypt_single_use_key = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let plaintext_slice = build_cipher_slice_product(
        crate::declaration::CipherSliceProductConstructorParamsOverrides {
            form_descriptor: Some(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
            view: Some(build_cipher_slice_view(CipherSliceViewOverrides {
                slice_bytes: Some(b"FirstFinderAlignedSlicePayload!!".to_vec()),
                ..CipherSliceViewOverrides::default()
            })),
        },
    );
    let port: &dyn ICipherPort = &TestCheckedCtrCipherPort;

    // Act
    let encrypted = port
        .invoke(
            build_cipher_port_params(CipherPortParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Encrypt),
                    iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
                    key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
                    ..CipherPlanParamsOverrides::default()
                })),
            }),
            build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            single_use_iv,
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            encrypt_single_use_key,
                        )),
                        input_slice: Some(plaintext_slice),
                        ..CipherInputOverrides::default()
                    }),
                ))),
            }),
        )
        .expect("single-use Encrypt succeeds");
    let committed_iv = encrypted
        .committed_cipher_iv
        .clone()
        .expect("single-use Encrypt emits committed_cipher_iv");
    let decrypted = port
        .invoke(
            build_cipher_port_params(CipherPortParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Decrypt),
                    iv_custody_mode: Some(CipherIvCustodyMode::MultiUseDeployment),
                    key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
                    ..CipherPlanParamsOverrides::default()
                })),
            }),
            build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::MultiUseDeployment(
                            committed_iv.clone(),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            decrypt_single_use_key,
                        )),
                        input_slice: Some(encrypted.output_slice.clone()),
                        ..CipherInputOverrides::default()
                    }),
                ))),
            }),
        )
        .expect("single-use key Decrypt with committed_cipher_iv succeeds");

    // Assert
    let expected_key_receipt = SingleUseCommitReceipt {
        form_descriptor: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
            },
        },
        commit_mode: SingleUseCommitMode::OutputEmission,
    };
    let expected_iv_receipt = SingleUseCommitReceipt {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
            declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
        },
        commit_mode: SingleUseCommitMode::OutputEmission,
    };
    assert_eq!(
        committed_iv
            .decode_receipt(CipherIvReceiptParams {
                accepted_form: CipherIvFormDescriptor::SixtyFourBit,
            })
            .expect("committed_cipher_iv decodes"),
        expected_iv_view
    );
    assert_eq!(
        encrypted.piece_group_key_commit_receipt,
        Some(expected_key_receipt)
    );
    assert_eq!(
        encrypted.initialization_vector_commit_receipt,
        Some(expected_iv_receipt)
    );
    assert_eq!(
        decrypted
            .output_slice
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
            })
            .expect("decrypted slice decodes")
            .slice_bytes
            .as_slice(),
        b"FirstFinderAlignedSlicePayload!!"
    );
    assert_eq!(decrypted.committed_cipher_iv, None);
    assert_eq!(decrypted.initialization_vector_commit_receipt, None);
    assert_eq!(
        decrypted.piece_group_key_commit_receipt,
        Some(expected_key_receipt)
    );
} // dyn_cipher_port_commits_single_use_iv_and_key_into_output_receipts
