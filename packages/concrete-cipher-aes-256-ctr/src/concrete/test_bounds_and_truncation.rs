//! Unit tests proving `1..=15`-byte keystream-truncated final deployment slices across piece-group
//! boundaries and exact `u64::MAX` `2^68`-byte maximum-valid counter acceptance for [`super`]
//! (`CR-01`, `CR-07`).

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use cipher_port::declaration::{
    CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvProduct, CipherIvProductConstructorParams,
    CipherIvReceiptParams, CipherKeyCustodyMode, CipherOperation, CipherPlanParams,
    CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceReceiptParams,
    SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
};
use cipher_port::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortParams,
    CipherPortPayload,
};
use protocol_products::capsule_and_key_forms::AES_256_PIECE_GROUP_KEY_BYTES;
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout,
    ExtentWireWidth, MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
};

use super::test::{
    SliceFixtureParams, make_deployment_id, make_geometry_product, make_idempotency_key,
    make_iv_view, make_key_product, make_slice_product,
};
use super::{Aes256CtrConcreteOverrides, build_aes_256_ctr_port_handle};

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS@v2
/// Contract: final deployment slices across 1..=15 bytes truncate the AES-256-CTR keystream to the exact byte length across piece-group boundaries and commit single-use IV and single-use key wrappers strictly under SingleUseCommitMode::OutputEmission.
/// Arrange: a 2-group deployment (16 KiB group 0 + final 1..=15-byte group 1), single-use IV allocation, and single-use piece-group key for each partial length 1..=15.
/// Act: encrypt a full 16-byte reference block at group 1 block 1024, then for every partial length 1..=15 encrypt with SingleUseAllocation IV + SingleUseMoveOnly key and decrypt with committed_cipher_iv + SingleUseMoveOnly key.
/// Assert: every truncated ciphertext equals the exact prefix of the 16-byte reference block, every decrypt recovers the exact partial plaintext, committed_cipher_iv decodes to the original IV, and all commit receipts record OutputEmission.
#[test]
fn final_deployment_slices_truncate_keystream_across_1_to_15_bytes_and_piece_group_boundaries()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let deployment_id = make_deployment_id(0x31)?;
    let iv_view = make_iv_view(deployment_id.clone(), b"TRUNCIV8")?;
    let key_bytes = vec![0x47_u8; AES_256_PIECE_GROUP_KEY_BYTES];
    let group_size = CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES;
    let group_one_start_block: u64 = 1_024;
    let key_product = make_key_product(deployment_id.clone(), 1, key_bytes)?;
    let full_plaintext: Vec<u8> = (0_u8..16_u8).collect();
    let idempotency_key = make_idempotency_key(0x2A, 0x3B)?;

    let full_ref_geom = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        group_size,
        u128::from(group_size)
            .checked_add(16)
            .ok_or("extent overflow")?,
        ExtentWireWidth::SixtyFour,
    )?;
    let reusable_iv = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: iv_view.clone(),
    })?;
    let full_ref_out = port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Encrypt,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: full_ref_geom,
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(reusable_iv),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: make_slice_product(SliceFixtureParams {
                    payload_kind: CipherSlicePayloadKind::Plaintext,
                    deployment_id: deployment_id.clone(),
                    group_index: 1,
                    group_byte_offset: 0,
                    starting_block_index: group_one_start_block,
                    is_final_deployment_slice: true,
                    slice_bytes: full_plaintext.clone(),
                })?,
            })),
        },
    )?;
    let full_ref_ct = full_ref_out
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })?
        .slice_bytes;

    // Act & Assert
    for partial_len in 1_usize..=15_usize {
        let partial_u128 = u128::try_from(partial_len)?;
        let geometry = make_geometry_product(
            MIN_PIECE_SIZE_BYTES,
            group_size,
            u128::from(group_size)
                .checked_add(partial_u128)
                .ok_or("partial extent overflow")?,
            ExtentWireWidth::SixtyFour,
        )?;
        let single_use_iv =
            SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
                form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
                view: iv_view.clone(),
            })?;
        let partial_pt = full_plaintext[..partial_len].to_vec();
        let encrypted = port.invoke(
            CipherPortParams {
                plan_params: CipherPlanParams {
                    operation: CipherOperation::Encrypt,
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
                    key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
                },
            },
            CipherPortPayload {
                idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                    piece_geometry: geometry.clone(),
                    initialization_vector: CipherIvSlotInput::SingleUseAllocation(single_use_iv),
                    piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                        key_product.clone().into_single_use()?,
                    ),
                    input_slice: make_slice_product(SliceFixtureParams {
                        payload_kind: CipherSlicePayloadKind::Plaintext,
                        deployment_id: deployment_id.clone(),
                        group_index: 1,
                        group_byte_offset: 0,
                        starting_block_index: group_one_start_block,
                        is_final_deployment_slice: true,
                        slice_bytes: partial_pt.clone(),
                    })?,
                })),
            },
        )?;
        let committed_iv = encrypted
            .committed_cipher_iv
            .clone()
            .ok_or("missing committed_cipher_iv")?;
        let decrypted = port.invoke(
            CipherPortParams {
                plan_params: CipherPlanParams {
                    operation: CipherOperation::Decrypt,
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                    key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
                },
            },
            CipherPortPayload {
                idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                    piece_geometry: geometry,
                    initialization_vector: CipherIvSlotInput::MultiUseDeployment(
                        committed_iv.clone(),
                    ),
                    piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                        key_product.clone().into_single_use()?,
                    ),
                    input_slice: encrypted.output_slice.clone(),
                })),
            },
        )?;

        let ct_bytes = encrypted
            .output_slice
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            })?
            .slice_bytes;
        let pt_bytes = decrypted
            .output_slice
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
            })?
            .slice_bytes;
        assert_eq!(ct_bytes, full_ref_ct[..partial_len]);
        assert_eq!(pt_bytes, partial_pt);
        assert_eq!(
            committed_iv.decode_receipt(CipherIvReceiptParams {
                accepted_form: CipherIvFormDescriptor::SixtyFourBit,
            })?,
            iv_view
        );
        assert_eq!(
            encrypted
                .initialization_vector_commit_receipt
                .map(|r| r.commit_mode),
            Some(SingleUseCommitMode::OutputEmission)
        );
        assert_eq!(
            encrypted
                .piece_group_key_commit_receipt
                .map(|r| r.commit_mode),
            Some(SingleUseCommitMode::OutputEmission)
        );
        assert!(decrypted.committed_cipher_iv.is_none());
        assert_eq!(
            decrypted
                .piece_group_key_commit_receipt
                .map(|r| r.commit_mode),
            Some(SingleUseCommitMode::OutputEmission)
        );
    }
    Ok(())
} // final_deployment_slices_truncate_keystream_across_1_to_15_bytes_and_piece_group_boundaries

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS@v2
/// Contract: the exact u64::MAX terminal block at 2^68 addressable bytes encrypts and decrypts cleanly for single-block, multi-block (u64::MAX - 1..=u64::MAX), and truncated partial (7-byte) final slices with zero wraparound or carry into the high 64-bit IV.
/// Arrange: 2^68-byte deployment with 2 GiB piece groups (last group index 0x1f_ffff_ffff), 64-bit IV, and 256-bit key.
/// Act: encrypt and decrypt (1) single 16-byte block at u64::MAX, (2) 32-byte slice spanning u64::MAX - 1 and u64::MAX, and (3) truncated 7-byte final slice at u64::MAX (deployment extent 2^68 - 9).
/// Assert: multi-block tail bytes match single-block u64::MAX ciphertext identically, truncated 7-byte ciphertext matches the 7-byte prefix of single-block u64::MAX ciphertext, and every Decrypt recovers original plaintext bit-for-bit.
#[test]
fn exact_u64_max_terminal_block_at_2_pow_68_bytes_encrypts_and_decrypts_without_wrap()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let deployment_id = make_deployment_id(0x7F)?;
    let iv_product = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: make_iv_view(deployment_id.clone(), b"MAXCTR64")?,
    })?;
    let last_group_index: u64 = u64::MAX >> 27;
    let last_block_offset_in_group: u32 = MAX_PIECE_SIZE_BYTES
        .checked_sub(16)
        .ok_or("last block offset underflow")?;
    let prev_block_offset_in_group: u32 = MAX_PIECE_SIZE_BYTES
        .checked_sub(32)
        .ok_or("prev block offset underflow")?;
    let key_product = make_key_product(
        deployment_id.clone(),
        last_group_index,
        vec![0x9C_u8; AES_256_PIECE_GROUP_KEY_BYTES],
    )?;
    let full_extent_geom = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        MAX_PIECE_SIZE_BYTES,
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
        ExtentWireWidth::TwoFiftySix,
    )?;
    let partial_extent_geom = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        MAX_PIECE_SIZE_BYTES,
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES
            .checked_sub(9)
            .ok_or("partial extent underflow")?,
        ExtentWireWidth::TwoFiftySix,
    )?;
    let idempotency_key = make_idempotency_key(0x71, 0x72)?;
    let two_block_pt: Vec<u8> = (0xA0_u8..0xC0_u8).collect();
    let last_block_pt = two_block_pt[16..32].to_vec();
    let partial_last_pt = two_block_pt[16..23].to_vec();

    let enc_params = CipherPortParams {
        plan_params: CipherPlanParams {
            operation: CipherOperation::Encrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
        },
    };
    let dec_params = CipherPortParams {
        plan_params: CipherPlanParams {
            operation: CipherOperation::Decrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
        },
    };

    // Act
    let single_ct_out = port.invoke(
        enc_params,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: full_extent_geom.clone(),
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product.clone()),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: make_slice_product(SliceFixtureParams {
                    payload_kind: CipherSlicePayloadKind::Plaintext,
                    deployment_id: deployment_id.clone(),
                    group_index: last_group_index,
                    group_byte_offset: last_block_offset_in_group,
                    starting_block_index: u64::MAX,
                    is_final_deployment_slice: true,
                    slice_bytes: last_block_pt.clone(),
                })?,
            })),
        },
    )?;
    let two_block_ct_out = port.invoke(
        enc_params,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: full_extent_geom.clone(),
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product.clone()),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: make_slice_product(SliceFixtureParams {
                    payload_kind: CipherSlicePayloadKind::Plaintext,
                    deployment_id: deployment_id.clone(),
                    group_index: last_group_index,
                    group_byte_offset: prev_block_offset_in_group,
                    starting_block_index: u64::MAX
                        .checked_sub(1)
                        .ok_or("u64::MAX - 1 underflow")?,
                    is_final_deployment_slice: true,
                    slice_bytes: two_block_pt.clone(),
                })?,
            })),
        },
    )?;
    let two_block_dec_out = port.invoke(
        dec_params,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: full_extent_geom,
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product.clone()),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: two_block_ct_out.output_slice.clone(),
            })),
        },
    )?;
    let partial_ct_out = port.invoke(
        enc_params,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: partial_extent_geom.clone(),
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product.clone()),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: make_slice_product(SliceFixtureParams {
                    payload_kind: CipherSlicePayloadKind::Plaintext,
                    deployment_id,
                    group_index: last_group_index,
                    group_byte_offset: last_block_offset_in_group,
                    starting_block_index: u64::MAX,
                    is_final_deployment_slice: true,
                    slice_bytes: partial_last_pt.clone(),
                })?,
            })),
        },
    )?;
    let partial_dec_out = port.invoke(
        dec_params,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: partial_extent_geom,
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product),
                input_slice: partial_ct_out.output_slice.clone(),
            })),
        },
    )?;

    // Assert
    let single_ct = single_ct_out
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })?
        .slice_bytes;
    let two_block_ct = two_block_ct_out
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })?
        .slice_bytes;
    let two_block_pt_recovered = two_block_dec_out
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        })?
        .slice_bytes;
    let partial_ct = partial_ct_out
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })?
        .slice_bytes;
    let partial_pt_recovered = partial_dec_out
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        })?
        .slice_bytes;

    assert_ne!(single_ct, last_block_pt);
    assert_eq!(two_block_ct[16..32], single_ct);
    assert_eq!(two_block_pt_recovered, two_block_pt);
    assert_eq!(partial_ct, single_ct[..7]);
    assert_eq!(partial_pt_recovered, partial_last_pt);
    Ok(())
} // exact_u64_max_terminal_block_at_2_pow_68_bytes_encrypts_and_decrypts_without_wrap

/// Covers: CR-01, CR-07@v3, E93, BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS@v2
/// Contract: full aligned 16 KiB (CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES) and 4 MiB (PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES) piece-group slices encrypt to distinct ciphertext and decrypt back bit-for-bit over the public ICipherPort handle exercised by the E93 benchmark.
/// Arrange: deterministic 16 KiB and 4 MiB plaintext payloads with matching 64/64 piece geometry, IV, and piece-group key.
/// Act: invoke Encrypt then Decrypt for both 16 KiB and 4 MiB aligned piece groups.
/// Assert: ciphertext differs from plaintext and matches length, and Decrypt recovers every byte of the original 16 KiB and 4 MiB payloads identically.
#[test]
fn aligned_16kib_and_4mib_piece_group_encrypt_decrypt_round_trip()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let deployment_id = make_deployment_id(0xE9)?;
    let iv_product = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: make_iv_view(deployment_id.clone(), b"BENCH_IV")?,
    })?;
    let key_product = make_key_product(
        deployment_id.clone(),
        0,
        vec![0x5E_u8; AES_256_PIECE_GROUP_KEY_BYTES],
    )?;
    let idempotency_key = make_idempotency_key(0x93, 0x94)?;
    let enc_params = CipherPortParams {
        plan_params: CipherPlanParams {
            operation: CipherOperation::Encrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
        },
    };
    let dec_params = CipherPortParams {
        plan_params: CipherPlanParams {
            operation: CipherOperation::Decrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
        },
    };

    // Act & Assert
    for group_bytes in [
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    ] {
        let len = usize::try_from(group_bytes)?;
        let plaintext: Vec<u8> = (0..len)
            .map(|idx| u8::try_from((idx.wrapping_mul(29)) & 0xFF).unwrap_or(0))
            .collect();
        let geometry = make_geometry_product(
            MIN_PIECE_SIZE_BYTES,
            group_bytes,
            u128::from(group_bytes),
            ExtentWireWidth::SixtyFour,
        )?;
        let encrypted = port.invoke(
            enc_params,
            CipherPortPayload {
                idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                    piece_geometry: geometry.clone(),
                    initialization_vector: CipherIvSlotInput::MultiUseDeployment(
                        iv_product.clone(),
                    ),
                    piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                    input_slice: make_slice_product(SliceFixtureParams {
                        payload_kind: CipherSlicePayloadKind::Plaintext,
                        deployment_id: deployment_id.clone(),
                        group_index: 0,
                        group_byte_offset: 0,
                        starting_block_index: 0,
                        is_final_deployment_slice: true,
                        slice_bytes: plaintext.clone(),
                    })?,
                })),
            },
        )?;
        let decrypted = port.invoke(
            dec_params,
            CipherPortPayload {
                idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                    piece_geometry: geometry,
                    initialization_vector: CipherIvSlotInput::MultiUseDeployment(
                        iv_product.clone(),
                    ),
                    piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                    input_slice: encrypted.output_slice.clone(),
                })),
            },
        )?;
        let ct_bytes = encrypted
            .output_slice
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            })?
            .slice_bytes;
        let pt_bytes = decrypted
            .output_slice
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
            })?
            .slice_bytes;
        assert_eq!(ct_bytes.len(), len);
        assert_ne!(ct_bytes, plaintext);
        assert_eq!(pt_bytes, plaintext);
    }
    Ok(())
} // aligned_16kib_and_4mib_piece_group_encrypt_decrypt_round_trip
