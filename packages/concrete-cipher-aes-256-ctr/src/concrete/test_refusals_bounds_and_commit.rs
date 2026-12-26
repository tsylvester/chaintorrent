//! Unit tests proving cross-slot identity/group mismatches, window alignment and counter-overflow
//! refusals, private `ctr` keystream exhaustion confinement, and post-encode single-use commit
//! refusal recovery for [`super`] (`CR-01`, `CR-07`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseScope, SingleUseWrapperError,
};
use cipher_port::declaration::{
    CipherDeclarationError, CipherIdentifier, CipherInputSlot, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvProduct, CipherIvProductConstructorParams,
    CipherKeyCustodyMode, CipherOperation, CipherPlanParams, CipherSlicePayloadKind,
    SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
};
use cipher_port::error::{
    CipherAlignmentRefusalReason, CipherCounterOverflowReason, CipherError,
    CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs, CipherValidErrorParams,
    CipherValueRefusalCause,
};
use cipher_port::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortParams,
    CipherPortPayload,
};
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, ExtentWireWidth, GroupIndex,
    GroupIndexConstructorParams, MIN_PIECE_SIZE_BYTES,
};

use crate::error::{
    Aes256CtrDeclarationErrorParams, Aes256CtrError, Aes256CtrErrorKind, Aes256CtrErrorReason,
};

use super::cipher_core::map_stream_cipher_error;
use super::test::{
    SliceFixtureParams, make_deployment_id, make_geometry_product, make_idempotency_key,
    make_iv_view, make_key_product, make_slice_product,
};
use super::{
    Aes256CtrConcreteOverrides, build_aes_256_ctr_port_handle, commit_single_use_inputs_with_mode,
};

fn assert_member_value_refusal(
    actual: CipherError,
    expected_reason: Aes256CtrErrorReason,
    expected_recovered_for_outer: CipherRecoveredSingleUseInputs,
    expected_recovered_for_extract: CipherRecoveredSingleUseInputs,
) {
    let expected_member = Aes256CtrError::from_reason(expected_reason.clone());
    let expected_outer = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
        cause: CipherValueRefusalCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(Aes256CtrError::from_reason(expected_reason)),
        },
        unconsumed_inputs: expected_recovered_for_outer,
    });
    assert_eq!(actual, expected_outer);
    assert_eq!(
        actual.downcast_member_source_ref::<Aes256CtrError>(),
        Some(&expected_member)
    );
    assert_eq!(
        actual
            .source()
            .and_then(|s| s.downcast_ref::<Aes256CtrError>()),
        Some(&expected_member)
    );
    assert_eq!(
        actual.into_unconsumed_single_use_inputs(),
        expected_recovered_for_extract
    );
}

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-CROSS-SLOT-IDENTITY-OR-GROUP-MISMATCH@v2
/// Contract: disagreeing DeploymentId between IV and key, between IV and slice, or disagreeing GroupIndex between key and slice fail closed with downcastable Aes256CtrError ReceiptRefusal and intact single-use move recovery.
/// Arrange: valid 64/64 four-slot fixtures with (1) mismatched key DeploymentId, (2) mismatched slice DeploymentId, and (3) mismatched key GroupIndex.
/// Act: invoke ICipherPort::invoke on all three mismatch cases.
/// Assert: each returns ValueRefusal with Aes256CtrError downcast matching exact CrossSlotDeploymentIdMismatch or CrossSlotGroupIndexMismatch and recovers both single-use wrappers intact.
#[test]
fn cross_slot_deployment_id_and_group_index_mismatches_refuse_and_recover_single_use()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let dep_a = make_deployment_id(0x61)?;
    let dep_b = make_deployment_id(0x62)?;
    let geometry = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES)
            .checked_mul(2)
            .ok_or("extent mul")?,
        ExtentWireWidth::SixtyFour,
    )?;
    let iv_view = make_iv_view(dep_a.clone(), b"XSLOT_IV")?;
    let key_a_g0 = make_key_product(dep_a.clone(), 0, vec![0x88_u8; 32])?;
    let key_b_g0 = make_key_product(dep_b.clone(), 0, vec![0x88_u8; 32])?;
    let key_a_g1 = make_key_product(dep_a.clone(), 1, vec![0x88_u8; 32])?;
    let slice_a_g0 = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Plaintext,
        deployment_id: dep_a.clone(),
        group_index: 0,
        group_byte_offset: 0,
        starting_block_index: 0,
        is_final_deployment_slice: false,
        slice_bytes: vec![0xDD_u8; 16],
    })?;
    let slice_b_g0 = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Plaintext,
        deployment_id: dep_b.clone(),
        group_index: 0,
        group_byte_offset: 0,
        starting_block_index: 0,
        is_final_deployment_slice: false,
        slice_bytes: vec![0xDD_u8; 16],
    })?;
    let idempotency_key = make_idempotency_key(0x63, 0x64)?;
    let plan = CipherPortParams {
        plan_params: CipherPlanParams {
            operation: CipherOperation::Encrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
            key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
        },
    };
    let su_iv = || {
        SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
            form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
            view: iv_view.clone(),
        })
    };

    // Act
    let err_key_dep = match port.invoke(
        plan,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry.clone(),
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_b_g0.clone().into_single_use()?,
                ),
                input_slice: slice_a_g0.clone(),
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("key DeploymentId mismatch must be refused".into()),
    };
    let err_slice_dep = match port.invoke(
        plan,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry.clone(),
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_a_g0.clone().into_single_use()?,
                ),
                input_slice: slice_b_g0,
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("slice DeploymentId mismatch must be refused".into()),
    };
    let err_group_idx = match port.invoke(
        plan,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry,
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_a_g1.clone().into_single_use()?,
                ),
                input_slice: slice_a_g0,
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("GroupIndex mismatch must be refused".into()),
    };

    // Assert
    assert_member_value_refusal(
        err_key_dep,
        Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::PieceGroupKey,
            reason: CipherReceiptRefusalReason::CrossSlotDeploymentIdMismatch {
                reference_slot: CipherInputSlot::InitializationVector,
                mismatched_slot: CipherInputSlot::PieceGroupKey,
                expected_deployment_id: dep_a.clone(),
                received_deployment_id: dep_b.clone(),
            },
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_b_g0.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_b_g0.into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    );
    assert_member_value_refusal(
        err_slice_dep,
        Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::InputSlice,
            reason: CipherReceiptRefusalReason::CrossSlotDeploymentIdMismatch {
                reference_slot: CipherInputSlot::InitializationVector,
                mismatched_slot: CipherInputSlot::InputSlice,
                expected_deployment_id: dep_a,
                received_deployment_id: dep_b,
            },
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_a_g0.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_a_g0.into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    );
    assert_member_value_refusal(
        err_group_idx,
        Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::InputSlice,
            reason: CipherReceiptRefusalReason::CrossSlotGroupIndexMismatch {
                key_group_index: GroupIndex::try_new(GroupIndexConstructorParams { index: 1 })?,
                slice_group_index: GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })?,
            },
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_a_g1.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_a_g1.into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    );
    Ok(())
} // cross_slot_deployment_id_and_group_index_mismatches_refuse_and_recover_single_use

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-WINDOW-ALIGNMENT-OR-COUNTER-OVERFLOW-REFUSED@v2
/// Contract: out-of-range GroupIndex, slice straddling piece-group boundary, slice counter-window disagreement, and checked 64-bit counter wraparound fail closed ahead of keystream initialization with classified Aes256CtrError (AlignmentRefusal / CounterOverflow) and intact single-use move recovery.
/// Arrange: 1-group 16 KiB deployment with (1) group_index 1 out-of-range, (2) 32-byte slice at offset 16_368 straddling the 16 KiB group boundary, (3) final flag mismatch against non-final window, and (4) checked counter-block wraparound classification at u64::MAX.
/// Act: invoke ICipherPort::invoke on all three invalid window cases and classify CounterBlockOverflow via Aes256CtrError::from_declaration_error.
/// Assert: each returns ValueRefusal with Aes256CtrError carrying exact AlignmentRefusal or CounterOverflow reason, downcastable via downcast_member_source_ref and Error::source, recovering both single-use wrappers intact.
#[test]
fn window_alignment_and_counter_overflow_refusals_classify_member_error_and_recover_single_use()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let dep = make_deployment_id(0x71)?;
    let group_size = CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES;
    let one_group_geom = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        group_size,
        u128::from(group_size),
        ExtentWireWidth::SixtyFour,
    )?;
    let iv_view = make_iv_view(dep.clone(), b"WINREF64")?;
    let key_g0 = make_key_product(dep.clone(), 0, vec![0x91_u8; 32])?;
    let key_g1 = make_key_product(dep.clone(), 1, vec![0x92_u8; 32])?;
    let idempotency_key = make_idempotency_key(0x73, 0x74)?;
    let plan = CipherPortParams {
        plan_params: CipherPlanParams {
            operation: CipherOperation::Encrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
            key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
        },
    };
    let su_iv = || {
        SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
            form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
            view: iv_view.clone(),
        })
    };

    // Act 1: GroupIndex out of bounds
    let err_oob = match port.invoke(
        plan,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: one_group_geom.clone(),
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_g1.clone().into_single_use()?,
                ),
                input_slice: make_slice_product(SliceFixtureParams {
                    payload_kind: CipherSlicePayloadKind::Plaintext,
                    deployment_id: dep.clone(),
                    group_index: 1,
                    group_byte_offset: 0,
                    starting_block_index: 1_024,
                    is_final_deployment_slice: false,
                    slice_bytes: vec![0x11_u8; 16],
                })?,
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("out-of-range group_index must be refused".into()),
    };

    // Act 2: Slice straddles 16 KiB group boundary
    let straddle_offset = group_size.checked_sub(16).ok_or("offset underflow")?;
    let err_straddle = match port.invoke(
        plan,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: one_group_geom.clone(),
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_g0.clone().into_single_use()?,
                ),
                input_slice: make_slice_product(SliceFixtureParams {
                    payload_kind: CipherSlicePayloadKind::Plaintext,
                    deployment_id: dep.clone(),
                    group_index: 0,
                    group_byte_offset: straddle_offset,
                    starting_block_index: 1_023,
                    is_final_deployment_slice: false,
                    slice_bytes: vec![0x22_u8; 32],
                })?,
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("group boundary straddle must be refused".into()),
    };

    // Act 3: Counter-window is_final_deployment_slice mismatch
    let err_window = match port.invoke(
        plan,
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: one_group_geom,
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_g0.clone().into_single_use()?,
                ),
                input_slice: make_slice_product(SliceFixtureParams {
                    payload_kind: CipherSlicePayloadKind::Plaintext,
                    deployment_id: dep,
                    group_index: 0,
                    group_byte_offset: 0,
                    starting_block_index: 0,
                    is_final_deployment_slice: true,
                    slice_bytes: vec![0x33_u8; 16],
                })?,
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("window descriptor disagreement must be refused".into()),
    };

    // Act 4: Checked 64-bit counter wraparound at u64::MAX across 2 blocks
    let err_overflow = Aes256CtrError::from_declaration_error(Aes256CtrDeclarationErrorParams {
        error: CipherDeclarationError::CounterBlockOverflow {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            starting_block_index: u64::MAX,
            block_count: 2,
        },
        unconsumed_inputs: CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g0.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    })
    .into_cipher_error();

    // Assert
    assert_member_value_refusal(
        err_oob,
        Aes256CtrErrorReason::AlignmentRefusal(
            CipherAlignmentRefusalReason::GroupIndexOutOfBounds {
                group_index: 1,
                group_count: 1,
            },
        ),
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g1.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g1.into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    );
    assert_member_value_refusal(
        err_straddle,
        Aes256CtrErrorReason::AlignmentRefusal(
            CipherAlignmentRefusalReason::SliceStraddlesGroupBoundary {
                group_index: 0,
                group_byte_length: group_size,
                group_byte_offset: straddle_offset,
                slice_byte_length: 32,
            },
        ),
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g0.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g0.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    );
    assert_member_value_refusal(
        err_window,
        Aes256CtrErrorReason::AlignmentRefusal(
            CipherAlignmentRefusalReason::WindowDescriptorDisagreement {
                expected_starting_block_index: 0,
                actual_starting_block_index: 0,
                expected_byte_length: 16,
                actual_byte_length: 16,
                expected_is_final: false,
                actual_is_final: true,
            },
        ),
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g0.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g0.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    );
    assert_member_value_refusal(
        err_overflow,
        Aes256CtrErrorReason::CounterOverflow(
            CipherCounterOverflowReason::BlockCounterWraparound {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                starting_block_index: u64::MAX,
                block_count: 2,
            },
        ),
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g0.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_g0.into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    );
    Ok(())
} // window_alignment_and_counter_overflow_refusals_classify_member_error_and_recover_single_use

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-KEYSTREAM-EXHAUSTION-OR-ENCODE-COMMIT-REFUSED@v2
/// Contract: private ctr stream exhaustion confines cleanly into Aes256CtrErrorReason::KeystreamExhausted with zero vendor type leakage, and post-encode single-use IV or key commit refusals return downcastable Aes256CtrError recovering commit_error.into_unconsumed() paired with any uncommitted sibling wrapper by move.
/// Arrange: stream-exhaustion metadata, a single-use IV + single-use key pair committed under disallowed HolderAssistedGrantEmission, and a multi-use IV + single-use key pair committed under disallowed DurableStoreCustody.
/// Act: call map_stream_cipher_error and commit_single_use_inputs_with_mode on both disallowed commit modes, and lift into CipherError.
/// Assert: KeystreamExhausted carries exact operation/starting_block_index/slice_byte_length with zero vendor error names; IV commit refusal returns whole ValueRefusal with HolderAssistedGrantRefusedForScope(Unscoped) recovering both IV and untouched sibling key; key commit refusal returns whole ValueRefusal with MemoryOnlySecretPersistenceRefused(PieceGroupKey) recovering unconsumed key intact.
#[test]
fn keystream_exhaustion_and_post_encode_commit_refusal_confine_error_and_recover_single_use()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let dep = make_deployment_id(0x81)?;
    let iv_view = make_iv_view(dep.clone(), b"COMMITIV")?;
    let reusable_iv = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: iv_view.clone(),
    })?;
    let key_product = make_key_product(dep, 0, vec![0x99_u8; 32])?;
    let su_iv = || {
        SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
            form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
            view: iv_view.clone(),
        })
    };

    // Act 1: Stream exhaustion confinement
    let exhausted_reason = map_stream_cipher_error(CipherOperation::Encrypt, u64::MAX, 16);
    let exhausted_err = Aes256CtrError::from_reason(exhausted_reason.clone());
    let exhausted_display = exhausted_err.to_string();

    // Act 2: SingleUseCipherIvProduct::commit refused under HolderAssistedGrantEmission with sibling key intact
    let iv_commit_refusal = match commit_single_use_inputs_with_mode(
        CipherIvSlotInput::SingleUseAllocation(su_iv()?),
        CipherKeySlotInput::SingleUseMoveOnly(key_product.clone().into_single_use()?),
        SingleUseCommitMode::HolderAssistedGrantEmission,
    ) {
        Err(err) => err.into_cipher_error(),
        Ok(_) => {
            return Err("HolderAssistedGrantEmission must refuse PublicUnscoped IV commit".into());
        }
    };

    // Act 3: SingleUsePieceGroupKeyProduct::commit refused under DurableStoreCustody (MemoryOnly)
    let key_commit_refusal = match commit_single_use_inputs_with_mode(
        CipherIvSlotInput::MultiUseDeployment(reusable_iv),
        CipherKeySlotInput::SingleUseMoveOnly(key_product.clone().into_single_use()?),
        SingleUseCommitMode::DurableStoreCustody,
    ) {
        Err(err) => err.into_cipher_error(),
        Ok(_) => return Err("DurableStoreCustody must refuse MemoryOnly key commit".into()),
    };

    // Assert
    assert_eq!(
        exhausted_reason,
        Aes256CtrErrorReason::KeystreamExhausted {
            operation: CipherOperation::Encrypt,
            starting_block_index: u64::MAX,
            slice_byte_length: 16,
        }
    );
    assert_eq!(exhausted_err.kind(), Aes256CtrErrorKind::KeystreamExhausted);
    assert!(!exhausted_display.contains("StreamCipherError"));
    assert!(!exhausted_display.contains("Ctr64BE"));

    assert_member_value_refusal(
        iv_commit_refusal,
        Aes256CtrErrorReason::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ),
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_product.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_product.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        },
    );
    assert_member_value_refusal(
        key_commit_refusal,
        Aes256CtrErrorReason::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
        )),
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_product.clone().into_single_use()?),
            initialization_vector: None,
        },
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_product.into_single_use()?),
            initialization_vector: None,
        },
    );
    Ok(())
} // keystream_exhaustion_and_post_encode_commit_refusal_confine_error_and_recover_single_use
