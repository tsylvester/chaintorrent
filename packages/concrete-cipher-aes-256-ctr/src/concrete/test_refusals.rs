//! Unit tests proving every fail-closed refusal branch of `Aes256CtrConcrete` with whole-error
//! equality, opaque `CipherError::downcast_member_source_ref::<Aes256CtrError>()` and
//! `std::error::Error::source()` recovery, and constant-time single-use key and IV move recovery
//! for [`super`] (`CR-01`, `CR-07`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParams,
};
use cipher_port::declaration::{
    CipherDeclarationError, CipherIdentifier, CipherInputSlot, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvReceiptParams, CipherKeyCustodyMode, CipherOperation,
    CipherPlanParams, CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceReceiptParams,
    SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
    arb_malformed_cipher_slice_product, arb_malformed_single_use_cipher_iv_product,
};
use cipher_port::error::{
    CipherError, CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs,
    CipherValidErrorParams, CipherValueRefusalCause,
};
use cipher_port::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortParams,
    CipherPortPayload,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor,
    SingleUsePieceGroupKeyProductReceiptParams, arb_malformed_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, DecodePieceGeometryReceiptParams,
    ExtentWireWidth, MIN_PIECE_SIZE_BYTES, MalformedPieceGeometryStrategyParams,
    arb_malformed_piece_geometry_product,
};

use crate::declaration::{Aes256CtrDeclarationOverrides, build_aes_256_ctr_declaration};
use crate::error::{Aes256CtrError, Aes256CtrErrorReason};

use super::test::{
    SliceFixtureParams, make_deployment_id, make_geometry_product, make_idempotency_key,
    make_iv_view, make_key_product, make_slice_product,
};
use super::{
    Aes256CtrConcreteOverrides, build_aes_256_ctr_port_handle, validate_decoded_key_and_iv_metadata,
};

fn seeded_runner(seed_byte: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
    )
}

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2
/// Contract: ICipherPort::invoke refuses CipherInvocationEnvelope::ResumeByKey fail-closed as ValueRefusal with KeyPayloadMismatch and empty CipherRecoveredSingleUseInputs.
/// Arrange: constructed Aes256CtrConcrete port handle and a ResumeByKey CipherPortPayload.
/// Act: invoke ICipherPort::invoke on ResumeByKey.
/// Assert: returns whole-error Err equal to CipherError::from_valid(ValueRefusal, KeyPayloadMismatch, empty unconsumed inputs).
#[test]
fn resume_by_key_refused_fail_closed_with_key_payload_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let key = make_idempotency_key(0x10, 0x20)?;

    // Act
    let outcome = port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Encrypt,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key: key,
            envelope: CipherInvocationEnvelope::ResumeByKey,
        },
    );

    // Assert
    let expected = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
        cause: CipherValueRefusalCause::KeyPayloadMismatch,
        unconsumed_inputs: CipherRecoveredSingleUseInputs {
            piece_group_key: None,
            initialization_vector: None,
        },
    });
    assert_eq!(outcome, Err(expected));
    Ok(())
} // resume_by_key_refused_fail_closed_with_key_payload_mismatch

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED@v2
/// Contract: pre-decode accept_cipher_forms refuses CounterLayout::NinetySixIvThirtyTwo, SingleUseAllocation IV on Decrypt, IV/key custody conflicts, and input-slice payload-kind conflicts ahead of receipt decoding while recovering every unconsumed single-use key and IV wrapper intact by move.
/// Arrange: valid 64/64 single-use IV and single-use key products paired with mismatched plan parameters (NinetySixIvThirtyTwo layout, Decrypt + SingleUseAllocation IV, and Encrypt + Ciphertext input slice).
/// Act: invoke ICipherPort::invoke on each unaccepted combination and extract recovered single-use wrappers via into_unconsumed_single_use_inputs.
/// Assert: every case returns exact ValueRefusal ReceiptFormRefusal matching expected whole CipherError and recovers both SingleUsePieceGroupKeyProduct and SingleUseCipherIvProduct equal under constant-time equality.
#[test]
fn pre_decode_acceptance_refuses_96_32_custody_and_slice_kind_conflicts_recovering_single_use()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let deployment_id = make_deployment_id(0x41)?;
    let geometry = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
        ExtentWireWidth::SixtyFour,
    )?;
    let iv_view = make_iv_view(deployment_id.clone(), b"PREDEC64")?;
    let key_product = make_key_product(
        deployment_id.clone(),
        0,
        b"SECRET_KEY_FOR_PREDECODE_RECOVERY"
            .get(..32)
            .ok_or("key literal length")?
            .to_vec(),
    )?;
    let plaintext_slice = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Plaintext,
        deployment_id: deployment_id.clone(),
        group_index: 0,
        group_byte_offset: 0,
        starting_block_index: 0,
        is_final_deployment_slice: false,
        slice_bytes: vec![0xAA_u8; 16],
    })?;
    let ciphertext_slice = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Ciphertext,
        deployment_id,
        group_index: 0,
        group_byte_offset: 0,
        starting_block_index: 0,
        is_final_deployment_slice: false,
        slice_bytes: vec![0xBB_u8; 16],
    })?;
    let idempotency_key = make_idempotency_key(0x31, 0x32)?;

    let make_su_iv = || {
        SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
            form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
            view: iv_view.clone(),
        })
    };

    // Act 1: CounterLayout::NinetySixIvThirtyTwo refused pre-decode
    let err_96_32 = match port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Encrypt,
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
                key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
            },
        },
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry.clone(),
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(make_su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_product.clone().into_single_use()?,
                ),
                input_slice: plaintext_slice.clone(),
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("96/32 plan layout must be refused".into()),
    };

    // Act 2: SingleUseAllocation IV on Decrypt refused pre-decode
    let err_decrypt_su_iv = match port.invoke(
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
                piece_geometry: geometry.clone(),
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(make_su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_product.clone().into_single_use()?,
                ),
                input_slice: ciphertext_slice.clone(),
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("Decrypt + SingleUseAllocation IV must be refused".into()),
    };

    // Act 3: Ciphertext slice on Encrypt refused pre-decode
    let err_slice_kind = match port.invoke(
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
                piece_geometry: geometry,
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(make_su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_product.clone().into_single_use()?,
                ),
                input_slice: ciphertext_slice,
            })),
        },
    ) {
        Err(err) => err,
        Ok(_) => return Err("Encrypt + Ciphertext slice must be refused".into()),
    };

    // Assert
    let expected_recovered =
        || -> Result<CipherRecoveredSingleUseInputs, Box<dyn std::error::Error>> {
            Ok(CipherRecoveredSingleUseInputs {
                piece_group_key: Some(key_product.clone().into_single_use()?),
                initialization_vector: Some(make_su_iv()?),
            })
        };

    assert_eq!(
        err_96_32,
        CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
            cause: CipherValueRefusalCause::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGeometry,
                reason: CipherReceiptRefusalReason::Declaration(
                    CipherDeclarationError::CounterLayoutMismatch {
                        expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                        actual_layout: CounterLayout::NinetySixIvThirtyTwo,
                    },
                ),
            },
            unconsumed_inputs: expected_recovered()?,
        })
    );
    assert_eq!(
        err_96_32.into_unconsumed_single_use_inputs(),
        expected_recovered()?
    );

    assert_eq!(
        err_decrypt_su_iv,
        CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
            cause: CipherValueRefusalCause::ReceiptFormRefusal {
                slot: CipherInputSlot::InitializationVector,
                reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
                    operation: CipherOperation::Decrypt,
                    received_mode: CipherIvCustodyMode::SingleUseAllocation,
                },
            },
            unconsumed_inputs: expected_recovered()?,
        })
    );
    assert_eq!(
        err_decrypt_su_iv.into_unconsumed_single_use_inputs(),
        expected_recovered()?
    );

    assert_eq!(
        err_slice_kind,
        CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
            cause: CipherValueRefusalCause::ReceiptFormRefusal {
                slot: CipherInputSlot::InputSlice,
                reason: CipherReceiptRefusalReason::OperationSliceKindMismatch {
                    operation: CipherOperation::Encrypt,
                    expected_kind: CipherSlicePayloadKind::Plaintext,
                    received_kind: CipherSlicePayloadKind::Ciphertext,
                },
            },
            unconsumed_inputs: expected_recovered()?,
        })
    );
    assert_eq!(
        err_slice_kind.into_unconsumed_single_use_inputs(),
        expected_recovered()?
    );
    Ok(())
} // pre_decode_acceptance_refuses_96_32_custody_and_slice_kind_conflicts_recovering_single_use

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-RECEIPT-DECODE-REFUSED@v2
/// Contract: malformed slot receipts fail closed before counter-window resolution with downcastable Aes256CtrError MemberSource while recovering single-use inputs, and key-custody/key-length/IV-length guards refuse non-MemoryOnly, non-32-byte key, and non-8-byte IV views.
/// Arrange: deterministic malformed products for each of the four slots plus custody/length test inputs for validate_decoded_key_and_iv_metadata.
/// Act: invoke ICipherPort::invoke on each malformed slot payload and call validate_decoded_key_and_iv_metadata on custody-protected, 16-byte key, and 12-byte IV inputs.
/// Assert: every malformed slot returns ValueRefusal with downcastable Aes256CtrError (via both downcast_member_source_ref and Error::source) and recovers single-use inputs intact; custody/length guards emit PieceGroupKeySecretMetadataMismatch, KeyLengthMismatch, and IvLengthMismatch.
#[test]
fn receipt_decode_refusals_and_key_iv_custody_length_checks_recover_single_use()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let deployment_id = make_deployment_id(0x51)?;
    let geometry = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
        ExtentWireWidth::SixtyFour,
    )?;
    let iv_view = make_iv_view(deployment_id.clone(), b"DECODEIV")?;
    let key_product = make_key_product(
        deployment_id.clone(),
        0,
        vec![0x77_u8; AES_256_PIECE_GROUP_KEY_BYTES],
    )?;
    let slice_product = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Plaintext,
        deployment_id,
        group_index: 0,
        group_byte_offset: 0,
        starting_block_index: 0,
        is_final_deployment_slice: false,
        slice_bytes: vec![0xCC_u8; 16],
    })?;
    let idempotency_key = make_idempotency_key(0x41, 0x42)?;
    let plan = CipherPortParams {
        plan_params: CipherPlanParams {
            operation: CipherOperation::Encrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
            key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
        },
    };

    let mut runner = seeded_runner(0x5A);
    let bad_geom = arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
        form: geometry.form(),
    })
    .new_tree(&mut runner)
    .map_err(|_| "malformed geometry tree")?
    .current();
    let expected_geom_reason = match bad_geom.decode_receipt(DecodePieceGeometryReceiptParams {
        accepted_form: geometry.form(),
    }) {
        Err(err) => Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::PieceGeometry,
            reason: CipherReceiptRefusalReason::PieceGeometry(err),
        },
        Ok(_) => return Err("malformed geometry decoded unexpectedly".into()),
    };
    let bad_iv = arb_malformed_single_use_cipher_iv_product(CipherIvFormDescriptor::SixtyFourBit)
        .new_tree(&mut runner)
        .map_err(|_| "malformed single-use IV tree")?
        .current();
    let expected_iv_err = match bad_iv.decode_receipt(CipherIvReceiptParams {
        accepted_form: CipherIvFormDescriptor::SixtyFourBit,
    }) {
        Err(err) => err,
        Ok(_) => return Err("malformed single-use IV decoded unexpectedly".into()),
    };
    let expected_iv_reason = Aes256CtrErrorReason::ReceiptRefusal {
        slot: CipherInputSlot::InitializationVector,
        reason: CipherReceiptRefusalReason::Declaration(expected_iv_err.clone()),
    };
    let bad_key = arb_malformed_single_use_piece_group_key_product(
        PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
    )
    .new_tree(&mut runner)
    .map_err(|_| "malformed single-use key tree")?
    .current();
    let expected_key_err =
        match bad_key.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
            accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        }) {
            Err(err) => err,
            Ok(_) => return Err("malformed single-use key decoded unexpectedly".into()),
        };
    let expected_key_reason = Aes256CtrErrorReason::ReceiptRefusal {
        slot: CipherInputSlot::PieceGroupKey,
        reason: CipherReceiptRefusalReason::CapsuleAndKeyForms(expected_key_err.clone()),
    };
    let bad_slice = arb_malformed_cipher_slice_product(
        CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
    )
    .new_tree(&mut runner)
    .map_err(|_| "malformed slice tree")?
    .current();
    let expected_slice_reason = match bad_slice.decode_receipt(CipherSliceReceiptParams {
        accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
    }) {
        Err(err) => Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::InputSlice,
            reason: CipherReceiptRefusalReason::Declaration(err),
        },
        Ok(_) => return Err("malformed slice decoded unexpectedly".into()),
    };

    let su_iv = || {
        SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
            form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
            view: iv_view.clone(),
        })
    };

    let invoke_err = |input: CipherInput, msg: &str| -> Result<CipherError, Box<dyn Error>> {
        match port.invoke(
            plan,
            CipherPortPayload {
                idempotency_key,
                envelope: CipherInvocationEnvelope::Fresh(Box::new(input)),
            },
        ) {
            Err(err) => Ok(err),
            Ok(_) => Err(msg.into()),
        }
    };

    // Act: malformed geometry, IV, key, and slice
    let bad_geom_err = invoke_err(
        CipherInput {
            piece_geometry: bad_geom,
            initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
            piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                key_product.clone().into_single_use()?,
            ),
            input_slice: slice_product.clone(),
        },
        "malformed geometry must fail decode_receipt",
    )?;
    let bad_iv_err = invoke_err(
        CipherInput {
            piece_geometry: geometry.clone(),
            initialization_vector: CipherIvSlotInput::SingleUseAllocation(bad_iv),
            piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                key_product.clone().into_single_use()?,
            ),
            input_slice: slice_product.clone(),
        },
        "malformed single-use IV must fail decode_receipt",
    )?;
    let bad_key_err = invoke_err(
        CipherInput {
            piece_geometry: geometry.clone(),
            initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
            piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(bad_key),
            input_slice: slice_product,
        },
        "malformed single-use key must fail decode_receipt",
    )?;
    let bad_slice_err = invoke_err(
        CipherInput {
            piece_geometry: geometry,
            initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
            piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                key_product.clone().into_single_use()?,
            ),
            input_slice: bad_slice,
        },
        "malformed slice must fail decode_receipt",
    )?;

    // Direct custody / length guard checks
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let protected_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x11_u8; 32],
    })?;
    let short_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 16,
        },
        secret_bytes: vec![0x22_u8; 16],
    })?;
    let valid_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x33_u8; 32],
    })?;
    let iv_64 = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        bytes: &[0x44_u8; 8],
    })?;
    let iv_96 = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        bytes: &[0x55_u8; 12],
    })?;
    let custody_res = validate_decoded_key_and_iv_metadata(&declaration, &protected_secret, iv_64);
    let key_len_res = validate_decoded_key_and_iv_metadata(&declaration, &short_key, iv_64);
    let iv_len_res = validate_decoded_key_and_iv_metadata(&declaration, &valid_key, iv_96);

    // Assert
    for (err, expected_reason) in [
        (&bad_geom_err, expected_geom_reason),
        (&bad_iv_err, expected_iv_reason),
        (&bad_key_err, expected_key_reason),
        (&bad_slice_err, expected_slice_reason),
    ] {
        let expected_member = Aes256CtrError::from_reason(expected_reason.clone());
        let expected_outer = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
            cause: CipherValueRefusalCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(Aes256CtrError::from_reason(expected_reason)),
            },
            unconsumed_inputs: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(key_product.clone().into_single_use()?),
                initialization_vector: Some(su_iv()?),
            },
        });
        assert_eq!(err, &expected_outer);
        assert_eq!(
            err.downcast_member_source_ref::<Aes256CtrError>(),
            Some(&expected_member)
        );
        assert_eq!(
            err.source()
                .and_then(|s| s.downcast_ref::<Aes256CtrError>()),
            Some(&expected_member)
        );
    }
    assert_eq!(
        bad_geom_err.into_unconsumed_single_use_inputs(),
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_product.clone().into_single_use()?),
            initialization_vector: Some(su_iv()?),
        }
    );
    let recovered_bad_iv = bad_iv_err.into_unconsumed_single_use_inputs();
    assert_eq!(
        recovered_bad_iv.piece_group_key,
        Some(key_product.clone().into_single_use()?)
    );
    assert_eq!(
        recovered_bad_iv
            .initialization_vector
            .ok_or("missing recovered malformed IV")?
            .decode_receipt(CipherIvReceiptParams {
                accepted_form: CipherIvFormDescriptor::SixtyFourBit,
            }),
        Err(expected_iv_err)
    );
    let recovered_bad_key = bad_key_err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered_bad_key.initialization_vector, Some(su_iv()?));
    assert_eq!(
        recovered_bad_key
            .piece_group_key
            .ok_or("missing recovered malformed key")?
            .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            }),
        Err(expected_key_err)
    );
    assert_eq!(
        bad_slice_err.into_unconsumed_single_use_inputs(),
        CipherRecoveredSingleUseInputs {
            piece_group_key: Some(key_product.into_single_use()?),
            initialization_vector: Some(su_iv()?),
        }
    );
    assert_eq!(
        custody_res,
        Err(Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::PieceGroupKey,
            reason: CipherReceiptRefusalReason::PieceGroupKeySecretMetadataMismatch {
                expected_material_kind: SecretMaterialKind::PieceGroupKey,
                received_material_kind: SecretMaterialKind::WrappingKey,
                expected_custody_class: SecretCustodyClass::MemoryOnly,
                received_custody_class: SecretCustodyClass::CustodyProtected,
            },
        })
    );
    assert_eq!(
        key_len_res,
        Err(Aes256CtrErrorReason::KeyLengthMismatch {
            expected_bytes: 32,
            actual_bytes: 16,
        })
    );
    assert_eq!(
        iv_len_res,
        Err(Aes256CtrErrorReason::IvLengthMismatch {
            expected_bytes: 8,
            actual_bytes: 12,
        })
    );
    Ok(())
} // receipt_decode_refusals_and_key_iv_custody_length_checks_recover_single_use
