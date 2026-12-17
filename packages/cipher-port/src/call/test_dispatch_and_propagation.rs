//! Unit tests for `call_cipher` member refusal propagation (`BRANCH-CALL-MEMBER-REFUSAL-PROPAGATED`) and successful dispatch (`BRANCH-CALL-DISPATCH-SUCCESS`) (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::piece_geometry::CounterLayout;
use subtle::ConstantTimeEq;

use crate::declaration::{
    CipherIdentifier, CipherIvCustodyMode, CipherIvReceiptParams, CipherKeyCustodyMode,
    CipherOperation, CipherPlanParams, CipherSliceFormDescriptor, CipherSliceReceiptParams,
};
use crate::error::{
    CipherCounterOverflowReason, CipherError, CipherRecoveredSingleUseInputs,
    CipherValidErrorParams, CipherValueRefusalCause, SampleCipherMemberError,
    SampleCipherMemberErrorOverrides, build_sample_cipher_member_error,
};
use crate::port::{
    CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortParams,
    CipherPortPayload, CipherPortPayloadOverrides, CipherPortReturn, ICipherPort,
    build_cipher_port_payload,
};

use super::mock_proptest::{
    build_key_slot_from_spec, derive_key_secret_wrapper, derive_stream_slice_bytes,
};
use super::test_reference_port::{ReferenceSeekableCtrPort, TracingCaptureSubscriber};
use super::{
    CipherCallDepsOverrides, CipherCallFn, CipherCallParams, CipherCallParamsOverrides,
    CipherMemberMap, RelatedCipherCallSampleOverrides, RelatedCipherCallSampleSpecOverrides,
    build_cipher_call_deps, build_cipher_call_params, build_related_cipher_call_sample,
    build_related_cipher_call_sample_spec, call_cipher, mock_call_cipher,
};

struct OpaqueMemberErrorPort {
    failure_sequence: u32,
}

impl ICipherPort for OpaqueMemberErrorPort {
    fn invoke(&self, _params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        let unconsumed_inputs = match payload.envelope {
            CipherInvocationEnvelope::ResumeByKey => CipherRecoveredSingleUseInputs {
                piece_group_key: None,
                initialization_vector: None,
            },
            CipherInvocationEnvelope::Fresh(boxed) => {
                let input = *boxed;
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
        };
        Err(CipherError::from_valid(
            CipherValidErrorParams::ValueRefusal {
                cause: CipherValueRefusalCause::MemberSource {
                    member_identifier: CipherIdentifier::Aes256Ctr,
                    source: Box::new(build_sample_cipher_member_error(
                        SampleCipherMemberErrorOverrides {
                            failure_sequence: Some(self.failure_sequence),
                        },
                    )),
                },
                unconsumed_inputs,
            },
        ))
    }
}

struct FamilyCounterOverflowPort;

impl ICipherPort for FamilyCounterOverflowPort {
    fn invoke(&self, _params: CipherPortParams, _payload: CipherPortPayload) -> CipherPortReturn {
        Err(CipherError::from_valid(
            CipherValidErrorParams::ValueRefusal {
                cause: CipherValueRefusalCause::CounterOverflow {
                    reason: CipherCounterOverflowReason::BlockCounterWraparound {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        starting_block_index: u64::MAX,
                        block_count: 2,
                    },
                },
                unconsumed_inputs: CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            },
        ))
    }
}

/// Covers: CR-01, BRANCH-CALL-MEMBER-REFUSAL-PROPAGATED
/// Contract: when pre-decode `accept_cipher_forms` succeeds and `member.invoke` returns `Err(error)`, `call_cipher` surfaces `error` completely unchanged—preserving opaque `MemberSource` downcasting, `FamilyRefusal` details, and unconsumed single-use recovery—and emits secret-free error telemetry.
/// Arrange: `OpaqueMemberErrorPort` (`failure_sequence = 42`) with a `SingleUseAllocation` + `SingleUseMoveOnly` sample, plus `FamilyCounterOverflowPort` with a multi-use sample, inside `TracingCaptureSubscriber`.
/// Act: invoke `call_cipher` against both ports, downcast the opaque `SampleCipherMemberError`, and extract unconsumed single-use inputs by move.
/// Assert: both errors equal their whole expected outer `CipherError` values, `downcast_member_source_ref::<SampleCipherMemberError>()` equals `Some(&SampleCipherMemberError { failure_sequence: 42 })`, recovered single-use inputs match expected inputs under constant-time equality, and trace telemetry records `member_source` and `counter_overflow` with zero raw secrets.
#[test]
fn call_cipher_propagates_member_refusal_unchanged_preserving_opaque_source_and_recovery() {
    // Arrange
    let su_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let su_spec = build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
        plan_params: Some(su_plan),
        sample_seed: Some(901),
        ..RelatedCipherCallSampleSpecOverrides::default()
    });
    let sample = build_related_cipher_call_sample(RelatedCipherCallSampleOverrides {
        spec: Some(su_spec.clone()),
        ..RelatedCipherCallSampleOverrides::default()
    });
    let expected_su = build_related_cipher_call_sample(RelatedCipherCallSampleOverrides {
        spec: Some(su_spec),
        ..RelatedCipherCallSampleOverrides::default()
    })
    .payload
    .envelope
    .pipe_recover();

    let mut opaque_members = CipherMemberMap::new();
    opaque_members.insert(
        CipherIdentifier::Aes256Ctr,
        Arc::new(OpaqueMemberErrorPort {
            failure_sequence: 42,
        }),
    );
    let opaque_deps = build_cipher_call_deps(CipherCallDepsOverrides {
        members: Some(opaque_members),
    });

    let mut overflow_members = CipherMemberMap::new();
    overflow_members.insert(
        CipherIdentifier::Aes256Ctr,
        Arc::new(FamilyCounterOverflowPort),
    );
    let overflow_deps = build_cipher_call_deps(CipherCallDepsOverrides {
        members: Some(overflow_members),
    });
    let multi_params = build_cipher_call_params(CipherCallParamsOverrides::default());
    let multi_payload = build_cipher_port_payload(CipherPortPayloadOverrides::default());
    let (subscriber, captured) = TracingCaptureSubscriber::new();

    // Act
    let (opaque_err, overflow_err) = tracing::subscriber::with_default(subscriber, || {
        let e1 = call_cipher(&opaque_deps, sample.params, sample.payload)
            .expect_err("opaque member error must propagate");
        let e2 = call_cipher(&overflow_deps, multi_params, multi_payload)
            .expect_err("counter overflow member error must propagate");
        (e1, e2)
    });

    // Assert
    let sample_key = derive_key_secret_wrapper(sample.spec.sample_seed, sample.spec.group_index);
    let expected_opaque_outer = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
        cause: CipherValueRefusalCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(build_sample_cipher_member_error(
                SampleCipherMemberErrorOverrides {
                    failure_sequence: Some(999),
                },
            )),
        },
        unconsumed_inputs: build_related_cipher_call_sample(RelatedCipherCallSampleOverrides {
            spec: Some(sample.spec),
            ..RelatedCipherCallSampleOverrides::default()
        })
        .payload
        .envelope
        .pipe_recover(),
    });
    assert_eq!(opaque_err, expected_opaque_outer);
    assert_eq!(
        opaque_err.downcast_member_source_ref::<SampleCipherMemberError>(),
        Some(&SampleCipherMemberError {
            failure_sequence: 42,
        })
    );
    let recovered = opaque_err.into_unconsumed_single_use_inputs();
    assert!(bool::from(recovered.ct_eq(&expected_su)));

    let expected_overflow_err = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
        cause: CipherValueRefusalCause::CounterOverflow {
            reason: CipherCounterOverflowReason::BlockCounterWraparound {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                starting_block_index: u64::MAX,
                block_count: 2,
            },
        },
        unconsumed_inputs: CipherRecoveredSingleUseInputs {
            piece_group_key: None,
            initialization_vector: None,
        },
    });
    assert_eq!(overflow_err, expected_overflow_err);

    let rendered_trace = format!("{:?}", captured.lock().expect("trace mutex"));
    assert!(rendered_trace.contains("member_source"));
    assert!(rendered_trace.contains("counter_overflow"));
    assert!(!rendered_trace.contains(&format!("{:?}", sample_key.expose_secret_bytes())));
} // call_cipher_propagates_member_refusal_unchanged_preserving_opaque_source_and_recovery

trait EnvelopeTestRecover {
    fn pipe_recover(self) -> CipherRecoveredSingleUseInputs;
}

impl EnvelopeTestRecover for CipherInvocationEnvelope {
    fn pipe_recover(self) -> CipherRecoveredSingleUseInputs {
        match self {
            Self::ResumeByKey => CipherRecoveredSingleUseInputs {
                piece_group_key: None,
                initialization_vector: None,
            },
            Self::Fresh(boxed) => {
                let input = *boxed;
                CipherRecoveredSingleUseInputs {
                    piece_group_key: match input.piece_group_key {
                        CipherKeySlotInput::MultiUseInMemory(_) => None,
                        CipherKeySlotInput::SingleUseMoveOnly(k) => Some(k),
                    },
                    initialization_vector: match input.initialization_vector {
                        CipherIvSlotInput::MultiUseDeployment(_) => None,
                        CipherIvSlotInput::SingleUseAllocation(iv) => Some(iv),
                    },
                }
            }
        }
    }
}

/// Covers: CR-01, BRANCH-CALL-DISPATCH-SUCCESS
/// Contract: when member selection and pre-decode `accept_cipher_forms` succeed and `member.invoke` returns `Ok(output)`, `call_cipher` emits a secret-free structured success event inside its span and returns `Ok(output)` directly without post-commit rejection.
/// Arrange: `CipherCallDeps` registering `ReferenceSeekableCtrPort`, a `32`-byte `Encrypt` sample with `(SingleUseAllocation, SingleUseMoveOnly)`, a follow-up `Decrypt` call consuming the emitted `committed_cipher_iv`, and `mock_call_cipher` assigned to `CipherCallFn`.
/// Act: invoke `call_cipher` for `Encrypt` and `Decrypt` under `TracingCaptureSubscriber`, plus invoke `mock_call_cipher`.
/// Assert: `Encrypt` emits `CiphertextSixtyFourIvSixtyFour`, `Some(committed_cipher_iv)` matching input `DeploymentId` and `PayloadCipherIv`, and both `OutputEmission` commit receipts; `Decrypt` recovers exact original `32`-byte plaintext; `mock_call_cipher` returns `Ok`; and captured telemetry records emitted form-descriptor spellings with zero raw secret or slice bytes.
#[test]
fn call_cipher_dispatches_registered_member_and_emits_secret_free_success_telemetry() {
    // Arrange
    let mut members = CipherMemberMap::new();
    members.insert(
        CipherIdentifier::Aes256Ctr,
        Arc::new(ReferenceSeekableCtrPort::new()),
    );
    let deps = build_cipher_call_deps(CipherCallDepsOverrides {
        members: Some(members),
    });
    let encrypt_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let encrypt_spec =
        build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
            plan_params: Some(encrypt_plan),
            sample_seed: Some(777),
            ..RelatedCipherCallSampleSpecOverrides::default()
        });
    let expected_plaintext = derive_stream_slice_bytes(
        encrypt_spec.sample_seed,
        encrypt_spec.starting_block_index,
        encrypt_spec.slice_byte_length,
    );
    let encrypt_sample = build_related_cipher_call_sample(RelatedCipherCallSampleOverrides {
        spec: Some(encrypt_spec.clone()),
        ..RelatedCipherCallSampleOverrides::default()
    });
    let mock_fn: CipherCallFn = mock_call_cipher;
    let (subscriber, captured) = TracingCaptureSubscriber::new();

    // Act
    let (encrypted, decrypted, mock_out) = tracing::subscriber::with_default(subscriber, || {
        let enc = call_cipher(&deps, encrypt_sample.params, encrypt_sample.payload)
            .expect("Encrypt dispatch must succeed");
        let committed_iv = enc
            .committed_cipher_iv
            .clone()
            .expect("SingleUseAllocation Encrypt emits committed_cipher_iv");
        let decrypt_plan = CipherPlanParams {
            operation: CipherOperation::Decrypt,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
        };
        let mut decrypt_spec = encrypt_spec.clone();
        decrypt_spec.plan_params = decrypt_plan;
        let decrypt_geom = protocol_products::piece_geometry::PieceGeometryProduct::encode(
            protocol_products::piece_geometry::EncodePieceGeometryParams {
                form: decrypt_spec.piece_geometry_form,
                view: protocol_products::piece_geometry::PieceGeometryView {
                    geometry: decrypt_spec.piece_geometry,
                },
            },
        )
        .expect("valid decrypt PieceGeometryProduct");
        let decrypt_payload = CipherPortPayload {
            idempotency_key: decrypt_spec.idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(crate::port::CipherInput {
                piece_geometry: decrypt_geom,
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(committed_iv),
                piece_group_key: build_key_slot_from_spec(&decrypt_spec),
                input_slice: enc.output_slice.clone(),
            })),
        };
        let dec = call_cipher(
            &deps,
            CipherCallParams {
                identifier: CipherIdentifier::Aes256Ctr,
                plan_params: decrypt_plan,
            },
            decrypt_payload,
        )
        .expect("Decrypt dispatch must succeed");
        let mocked = mock_fn(
            &deps,
            build_cipher_call_params(CipherCallParamsOverrides::default()),
            build_cipher_port_payload(CipherPortPayloadOverrides::default()),
        )
        .expect("mock_call_cipher returns Ok");
        (enc, dec, mocked)
    });

    // Assert
    assert_eq!(
        encrypted.output_slice.form_descriptor(),
        CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour
    );
    assert_eq!(
        encrypted
            .piece_group_key_commit_receipt
            .map(|r| r.commit_mode),
        Some(SingleUseCommitMode::OutputEmission)
    );
    assert_eq!(
        encrypted
            .initialization_vector_commit_receipt
            .map(|r| r.commit_mode),
        Some(SingleUseCommitMode::OutputEmission)
    );
    let committed_iv_view = encrypted
        .committed_cipher_iv
        .expect("committed IV")
        .decode_receipt(CipherIvReceiptParams {
            accepted_form: crate::declaration::CipherIvFormDescriptor::SixtyFourBit,
        })
        .expect("committed IV decodes cleanly");
    assert_eq!(committed_iv_view.deployment_id, encrypt_spec.deployment_id);
    assert_eq!(
        committed_iv_view.initialization_vector,
        encrypt_spec.initialization_vector
    );

    let ciphertext_view = encrypted
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })
        .expect("ciphertext slice decodes");
    assert_ne!(ciphertext_view.slice_bytes, expected_plaintext);

    let plaintext_view = decrypted
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        })
        .expect("plaintext slice decodes");
    assert_eq!(plaintext_view.slice_bytes, expected_plaintext);
    assert!(decrypted.committed_cipher_iv.is_none());
    assert_eq!(
        mock_out.output_slice.form_descriptor(),
        CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour
    );

    let encrypt_secret_key =
        derive_key_secret_wrapper(encrypt_spec.sample_seed, encrypt_spec.group_index);
    let rendered_trace = format!("{:?}", captured.lock().expect("trace mutex"));
    assert!(rendered_trace.contains("cipher_slice_ciphertext_aes_ctr_64_iv_64_block"));
    assert!(rendered_trace.contains("cipher_slice_plaintext_aes_ctr_64_iv_64_block"));
    assert!(rendered_trace.contains("cipher_iv_64_bit"));
    assert!(!rendered_trace.contains(&format!("{:?}", encrypt_secret_key.expose_secret_bytes())));
    assert!(!rendered_trace.contains(&format!("{expected_plaintext:?}")));
    assert!(!rendered_trace.contains(&format!("{:?}", ciphertext_view.slice_bytes)));
} // call_cipher_dispatches_registered_member_and_emits_secret_free_success_telemetry
