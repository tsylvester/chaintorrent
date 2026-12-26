//! Unit tests executing `run_cipher_producer_contract` (`BRANCH-PRODUCER-CONTRACT-RUNNER`) and `run_cipher_consumer_contract` (`BRANCH-CONSUMER-CONTRACT-RUNNER`) over conforming and defective `ICipherPort` test doubles (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::sync::Arc;

use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    CounterLayout, MIN_PIECE_SIZE_BYTES, PieceGeometryConstructorParamsOverrides,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_piece_geometry, build_piece_group_size, build_piece_size,
};

use crate::declaration::{
    CIPHER_BLOCK_BYTES, CipherIdentifier, CipherInputSlot, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherKeyCustodyMode, CipherOperation, CipherPlanParams,
    CipherSliceFormDescriptor, CipherSliceProductConstructorParamsOverrides,
    CipherSliceReceiptParams, CipherSliceViewOverrides, build_cipher_slice_product,
    build_cipher_slice_view,
};
use crate::error::{
    CipherDisposition, CipherError, CipherRecoveredSingleUseInputs, CipherRefusalKind,
    CipherSettledPostEffectCause, CipherValidErrorParams, CipherValueRefusalCause,
};
use crate::port::{
    CipherInvocationEnvelope, CipherOutput, CipherOutputOverrides, CipherPortParams,
    CipherPortPayload, CipherPortReturn, ICipherPort, build_cipher_output,
};

use super::test_reference_port::ReferenceSeekableCtrPort;
use super::{
    CipherConsumerContractCheck, CipherConsumerContractDepsOverrides, CipherConsumerContractError,
    CipherConsumerContractFn, CipherConsumerContractParamsOverrides,
    CipherConsumerContractPayloadOverrides, CipherConsumerContractSuccessReturnOverrides,
    CipherContractRegressionCaseOverrides, CipherProducerContractCheck,
    CipherProducerContractDepsOverrides, CipherProducerContractError, CipherProducerContractFn,
    CipherProducerContractParamsOverrides, CipherProducerContractPayloadOverrides,
    CipherProducerContractSuccessReturnOverrides, RelatedCipherCallSampleSpecOverrides,
    build_cipher_consumer_contract_deps, build_cipher_consumer_contract_params,
    build_cipher_consumer_contract_payload, build_cipher_consumer_contract_success_return,
    build_cipher_contract_regression_case, build_cipher_producer_contract_deps,
    build_cipher_producer_contract_params, build_cipher_producer_contract_payload,
    build_cipher_producer_contract_success_return, build_related_cipher_call_sample_spec,
    mock_run_cipher_consumer_contract, mock_run_cipher_producer_contract,
    run_cipher_consumer_contract, run_cipher_producer_contract,
};

struct WrongEmittedFormPort;

impl ICipherPort for WrongEmittedFormPort {
    fn invoke(&self, _params: CipherPortParams, _payload: CipherPortPayload) -> CipherPortReturn {
        Ok(build_cipher_output(CipherOutputOverrides {
            output_slice: Some(build_cipher_slice_product(
                CipherSliceProductConstructorParamsOverrides {
                    form_descriptor: Some(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
                    view: Some(build_cipher_slice_view(CipherSliceViewOverrides {
                        payload_kind: Some(crate::declaration::CipherSlicePayloadKind::Plaintext),
                        ..CipherSliceViewOverrides::default()
                    })),
                },
            )),
            ..CipherOutputOverrides::default()
        }))
    }
}

struct NonSeekableChunkDependentPort {
    inner: ReferenceSeekableCtrPort,
}

impl ICipherPort for NonSeekableChunkDependentPort {
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        let mut out = self.inner.invoke(params, payload)?;
        let accepted_form = out.output_slice.form_descriptor();
        let mut view = out
            .output_slice
            .decode_receipt(CipherSliceReceiptParams { accepted_form })
            .expect("valid output slice");
        // Corrupt bytes past the first 16B block with a chunk-relative bias so seekable sub-slices disagree!
        if view.slice_bytes.len() > 16 {
            view.slice_bytes[16] ^= 0xFF;
        }
        out.output_slice = crate::declaration::CipherSliceProduct::try_new(
            crate::declaration::CipherSliceProductConstructorParams {
                form_descriptor: accepted_form,
                view,
            },
        )
        .expect("re-encoded slice");
        Ok(out)
    }
}

struct MissingCommitReceiptsPort {
    inner: ReferenceSeekableCtrPort,
}

impl ICipherPort for MissingCommitReceiptsPort {
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        let out = self.inner.invoke(params, payload)?;
        Ok(CipherOutput {
            output_slice: out.output_slice,
            committed_cipher_iv: None,
            piece_group_key_commit_receipt: None,
            initialization_vector_commit_receipt: None,
        })
    }
}

/// Covers: CR-01@v2, BRANCH-PRODUCER-CONTRACT-RUNNER
/// Contract: `run_cipher_producer_contract` passes over a conforming seekable checked-overflow `ICipherPort` concrete across regression replay, boundary extremes, and seeded `proptest` samples, and fails with the matching `CipherProducerContractError` variant when an implementation emits the wrong slice form, omits single-use commit artifacts, or violates seekable random-access sub-slice consistency.
/// Arrange: `ReferenceSeekableCtrPort`, a persisted regression case, `mock_run_cipher_producer_contract` typed as `CipherProducerContractFn`, and defective `WrongEmittedFormPort`, `MissingCommitReceiptsPort`, and `NonSeekableChunkDependentPort` concretes.
/// Act: invoke `run_cipher_producer_contract` on the conforming port and on each defective port, plus invoke `mock_run_cipher_producer_contract`.
/// Assert: conforming port returns `Ok` with `cases_verified > 24`, mock returns `Ok` matching `build_cipher_producer_contract_success_return`, `WrongEmittedFormPort` fails with `EmittedFormMismatch`, `MissingCommitReceiptsPort` fails with `SingleUseCommitOrCommittedIvViolation`, and `NonSeekableChunkDependentPort` fails with `RoundTripOrSeekableMismatch`.
#[test]
fn producer_contract_runner_accepts_conforming_member_and_detects_each_violation_kind() {
    // Arrange
    let conforming_deps = build_cipher_producer_contract_deps(
        Arc::new(ReferenceSeekableCtrPort::new()),
        CipherProducerContractDepsOverrides::default(),
    );
    let params = build_cipher_producer_contract_params(CipherProducerContractParamsOverrides {
        identifier: Some(CipherIdentifier::Aes256Ctr),
        proptest_cases: Some(4),
    });
    let payload = build_cipher_producer_contract_payload(CipherProducerContractPayloadOverrides {
        regression_cases: Some(vec![build_cipher_contract_regression_case(
            CipherContractRegressionCaseOverrides::default(),
        )]),
    });
    let mock_fn: CipherProducerContractFn = mock_run_cipher_producer_contract;

    // Act
    let conforming_result = run_cipher_producer_contract(&conforming_deps, params, payload.clone())
        .expect("ReferenceSeekableCtrPort must satisfy producer contract");
    let mock_result = mock_fn(
        &conforming_deps,
        params,
        build_cipher_producer_contract_payload(CipherProducerContractPayloadOverrides::default()),
    )
    .expect("mock_run_cipher_producer_contract returns Ok");

    let wrong_form_err = run_cipher_producer_contract(
        &build_cipher_producer_contract_deps(
            Arc::new(WrongEmittedFormPort),
            CipherProducerContractDepsOverrides::default(),
        ),
        params,
        payload.clone(),
    )
    .expect_err("WrongEmittedFormPort must fail producer contract");

    let missing_commit_err = run_cipher_producer_contract(
        &build_cipher_producer_contract_deps(
            Arc::new(MissingCommitReceiptsPort {
                inner: ReferenceSeekableCtrPort::new(),
            }),
            CipherProducerContractDepsOverrides::default(),
        ),
        params,
        build_cipher_producer_contract_payload(CipherProducerContractPayloadOverrides::default()),
    )
    .expect_err("MissingCommitReceiptsPort must fail producer contract");

    let non_seekable_err = run_cipher_producer_contract(
        &build_cipher_producer_contract_deps(
            Arc::new(NonSeekableChunkDependentPort {
                inner: ReferenceSeekableCtrPort::new(),
            }),
            CipherProducerContractDepsOverrides::default(),
        ),
        params,
        payload,
    )
    .expect_err("NonSeekableChunkDependentPort must fail producer contract");

    // Assert
    assert!(conforming_result.cases_verified > 24);
    assert_eq!(
        mock_result,
        build_cipher_producer_contract_success_return(
            CipherProducerContractSuccessReturnOverrides::default()
        )
    );
    assert_eq!(
        wrong_form_err,
        CipherProducerContractError::EmittedFormMismatch {
            check: CipherProducerContractCheck::MultiUseEncryptOutputConformance,
            minimized_regression: Box::new(build_cipher_contract_regression_case(
                CipherContractRegressionCaseOverrides::default(),
            )),
            expected_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            actual_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        }
    );
    assert_eq!(
        missing_commit_err,
        CipherProducerContractError::SingleUseCommitOrCommittedIvViolation {
            check: CipherProducerContractCheck::SingleUseKeyEncryptCommit,
            minimized_regression: Box::new(build_cipher_contract_regression_case(
                CipherContractRegressionCaseOverrides {
                    spec: Some(build_related_cipher_call_sample_spec(
                        RelatedCipherCallSampleSpecOverrides {
                            plan_params: Some(CipherPlanParams {
                                operation: CipherOperation::Encrypt,
                                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                                key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
                            }),
                            slice_byte_length: Some(CIPHER_BLOCK_BYTES * 2),
                            sample_seed: Some(1_020),
                            ..RelatedCipherCallSampleSpecOverrides::default()
                        },
                    )),
                    ..CipherContractRegressionCaseOverrides::default()
                },
            )),
            expected_key_commit: true,
            actual_key_commit: false,
            expected_iv_commit: false,
            actual_iv_commit: false,
        }
    );
    assert_eq!(
        non_seekable_err,
        CipherProducerContractError::RoundTripOrSeekableMismatch {
            check: CipherProducerContractCheck::SeekableSubSliceConsistency,
            minimized_regression: Box::new(build_cipher_contract_regression_case(
                CipherContractRegressionCaseOverrides {
                    spec: Some(build_related_cipher_call_sample_spec(
                        RelatedCipherCallSampleSpecOverrides {
                            group_byte_offset: Some(CIPHER_BLOCK_BYTES),
                            slice_byte_length: Some(CIPHER_BLOCK_BYTES),
                            ..RelatedCipherCallSampleSpecOverrides::default()
                        },
                    )),
                    ..CipherContractRegressionCaseOverrides::default()
                },
            )),
            starting_block_index: 1,
            slice_byte_length: CIPHER_BLOCK_BYTES,
        }
    );
} // producer_contract_runner_accepts_conforming_member_and_detects_each_violation_kind

struct AlwaysRefusingPort;

impl ICipherPort for AlwaysRefusingPort {
    fn invoke(&self, _params: CipherPortParams, _payload: CipherPortPayload) -> CipherPortReturn {
        Err(CipherError::from_valid(
            CipherValidErrorParams::ValueRefusal {
                cause: CipherValueRefusalCause::KeyPayloadMismatch,
                unconsumed_inputs: CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            },
        ))
    }
}

struct AlwaysAcceptingPort;

impl ICipherPort for AlwaysAcceptingPort {
    fn invoke(&self, _params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        let _ = payload;
        Ok(build_cipher_output(CipherOutputOverrides::default()))
    }
}

struct WrongDispositionOnResumePort {
    inner: ReferenceSeekableCtrPort,
}

impl ICipherPort for WrongDispositionOnResumePort {
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        if matches!(payload.envelope, CipherInvocationEnvelope::ResumeByKey) {
            return Err(CipherError::from_valid(
                CipherValidErrorParams::SettledPostEffectFailure {
                    cause: CipherSettledPostEffectCause::AlreadyClaimedSingleUseOutput,
                },
            ));
        }
        self.inner.invoke(params, payload)
    }
}

struct WrongRefusalKindOnResumePort {
    inner: ReferenceSeekableCtrPort,
}

impl ICipherPort for WrongRefusalKindOnResumePort {
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        if matches!(payload.envelope, CipherInvocationEnvelope::ResumeByKey) {
            return Err(CipherError::from_valid(
                CipherValidErrorParams::ValueRefusal {
                    cause: CipherValueRefusalCause::UnselectedIdentifier {
                        identifier: CipherIdentifier::Aes256Ctr,
                    },
                    unconsumed_inputs: CipherRecoveredSingleUseInputs {
                        piece_group_key: None,
                        initialization_vector: None,
                    },
                },
            ));
        }
        self.inner.invoke(params, payload)
    }
}

struct DroppingSingleUseOnRefusalPort {
    inner: ReferenceSeekableCtrPort,
}

impl ICipherPort for DroppingSingleUseOnRefusalPort {
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        match self.inner.invoke(params, payload) {
            Ok(out) => Ok(out),
            Err(err) => {
                let parts = err.into_parts();
                Err(
                    CipherError::try_new(crate::error::CipherErrorConstructorParams {
                        disposition: parts.disposition,
                        cause: parts.cause,
                        unconsumed_inputs: CipherRecoveredSingleUseInputs {
                            piece_group_key: None,
                            initialization_vector: None,
                        },
                    })
                    .expect("valid stripped refusal"),
                )
            }
        }
    }
}

/// Covers: CR-01@v2, BRANCH-CONSUMER-CONTRACT-RUNNER
/// Contract: `run_cipher_consumer_contract` passes over conforming `ICipherPort` implementations (both `FamilyRefusal` and `MemberSource` refusal styles) across persisted regression replay, exact bounds (`1`-byte/`15`-byte truncated final slices, `16`-byte aligned group boundaries, `4 MiB` `MAX_CIPHER_SLICE_BYTES`, `u64::MAX` `2^68`-byte counter), unaccepted descriptors, cross-slot mismatches, out-of-bounds alignment/counter overflow, and shrinking malformed products, and returns the exact `CipherConsumerContractError` variant on each class of contract violation.
/// Arrange: `ReferenceSeekableCtrPort::new()` and `ReferenceSeekableCtrPort::with_member_source()`, persisted valid and corrupted-slot regression cases, `mock_run_cipher_consumer_contract` typed as `CipherConsumerContractFn`, and five defective `ICipherPort` test doubles.
/// Act: invoke `run_cipher_consumer_contract` on both conforming concretes and all five defective concretes, plus invoke `mock_run_cipher_consumer_contract`.
/// Assert: both conforming concretes return `Ok` with `cases_verified > 40`, mock returns `Ok` matching `build_cipher_consumer_contract_success_return`, and the five defective concretes fail with `AcceptedSampleRefused`, `InvalidSampleAccepted`, `UnexpectedDisposition`, `UnexpectedRefusalKind`, and `SingleUseRecoveryMismatch` respectively.
#[test]
fn consumer_contract_runner_accepts_conforming_member_and_detects_violations() {
    // Arrange
    let params = build_cipher_consumer_contract_params(CipherConsumerContractParamsOverrides {
        identifier: Some(CipherIdentifier::Aes256Ctr),
        proptest_cases: Some(4),
    });
    let payload = build_cipher_consumer_contract_payload(CipherConsumerContractPayloadOverrides {
        regression_cases: Some(vec![
            build_cipher_contract_regression_case(CipherContractRegressionCaseOverrides::default()),
            build_cipher_contract_regression_case(CipherContractRegressionCaseOverrides {
                corrupted_slot: Some(Some(CipherInputSlot::InputSlice)),
                corruption_seed: Some(7),
                ..CipherContractRegressionCaseOverrides::default()
            }),
        ]),
    });
    let family_refusal_deps = build_cipher_consumer_contract_deps(
        Arc::new(ReferenceSeekableCtrPort::new()),
        CipherConsumerContractDepsOverrides::default(),
    );
    let member_source_deps = build_cipher_consumer_contract_deps(
        Arc::new(ReferenceSeekableCtrPort::with_member_source()),
        CipherConsumerContractDepsOverrides::default(),
    );
    let mock_fn: CipherConsumerContractFn = mock_run_cipher_consumer_contract;

    // Act
    let ok_family = run_cipher_consumer_contract(&family_refusal_deps, params, payload.clone())
        .expect("FamilyRefusal ReferenceSeekableCtrPort must satisfy consumer contract");
    let ok_member_source =
        run_cipher_consumer_contract(&member_source_deps, params, payload.clone())
            .expect("MemberSource ReferenceSeekableCtrPort must satisfy consumer contract");
    let mock_out = mock_fn(
        &family_refusal_deps,
        params,
        build_cipher_consumer_contract_payload(CipherConsumerContractPayloadOverrides::default()),
    )
    .expect("mock_run_cipher_consumer_contract returns Ok");

    let empty_payload =
        build_cipher_consumer_contract_payload(CipherConsumerContractPayloadOverrides::default());
    let zero_proptest_params =
        build_cipher_consumer_contract_params(CipherConsumerContractParamsOverrides {
            identifier: Some(CipherIdentifier::Aes256Ctr),
            proptest_cases: Some(0),
        });

    let refused_valid_err = run_cipher_consumer_contract(
        &build_cipher_consumer_contract_deps(
            Arc::new(AlwaysRefusingPort),
            CipherConsumerContractDepsOverrides::default(),
        ),
        zero_proptest_params,
        empty_payload.clone(),
    )
    .expect_err("AlwaysRefusingPort must fail consumer contract");

    let accepted_invalid_err = run_cipher_consumer_contract(
        &build_cipher_consumer_contract_deps(
            Arc::new(AlwaysAcceptingPort),
            CipherConsumerContractDepsOverrides::default(),
        ),
        zero_proptest_params,
        empty_payload.clone(),
    )
    .expect_err("AlwaysAcceptingPort must fail consumer contract");

    let wrong_disp_err = run_cipher_consumer_contract(
        &build_cipher_consumer_contract_deps(
            Arc::new(WrongDispositionOnResumePort {
                inner: ReferenceSeekableCtrPort::new(),
            }),
            CipherConsumerContractDepsOverrides::default(),
        ),
        zero_proptest_params,
        empty_payload.clone(),
    )
    .expect_err("WrongDispositionOnResumePort must fail consumer contract");

    let wrong_kind_err = run_cipher_consumer_contract(
        &build_cipher_consumer_contract_deps(
            Arc::new(WrongRefusalKindOnResumePort {
                inner: ReferenceSeekableCtrPort::new(),
            }),
            CipherConsumerContractDepsOverrides::default(),
        ),
        zero_proptest_params,
        empty_payload.clone(),
    )
    .expect_err("WrongRefusalKindOnResumePort must fail consumer contract");

    let dropped_su_err = run_cipher_consumer_contract(
        &build_cipher_consumer_contract_deps(
            Arc::new(DroppingSingleUseOnRefusalPort {
                inner: ReferenceSeekableCtrPort::new(),
            }),
            CipherConsumerContractDepsOverrides::default(),
        ),
        zero_proptest_params,
        empty_payload,
    )
    .expect_err("DroppingSingleUseOnRefusalPort must fail consumer contract");

    // Assert
    let su_encrypt_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let expected_resume_regression = Box::new(build_cipher_contract_regression_case(
        CipherContractRegressionCaseOverrides {
            spec: Some(build_related_cipher_call_sample_spec(
                RelatedCipherCallSampleSpecOverrides {
                    plan_params: Some(su_encrypt_plan),
                    sample_seed: Some(201),
                    ..RelatedCipherCallSampleSpecOverrides::default()
                },
            )),
            ..CipherContractRegressionCaseOverrides::default()
        },
    ));
    assert!(ok_family.cases_verified > 40);
    assert!(ok_member_source.cases_verified > 40);
    assert_eq!(
        mock_out,
        build_cipher_consumer_contract_success_return(
            CipherConsumerContractSuccessReturnOverrides::default()
        )
    );
    assert_eq!(
        refused_valid_err,
        CipherConsumerContractError::AcceptedSampleRefused {
            check: CipherConsumerContractCheck::AcceptedFormsAndExactBounds,
            minimized_regression: Box::new(build_cipher_contract_regression_case(
                CipherContractRegressionCaseOverrides {
                    spec: Some(build_related_cipher_call_sample_spec(
                        RelatedCipherCallSampleSpecOverrides {
                            plan_params: Some(su_encrypt_plan),
                            piece_geometry: Some(build_piece_geometry(
                                PieceGeometryConstructorParamsOverrides {
                                    piece_size: Some(build_piece_size(
                                        PieceSizeConstructorParamsOverrides {
                                            bytes: Some(MIN_PIECE_SIZE_BYTES),
                                        },
                                    )),
                                    piece_group_size: Some(build_piece_group_size(
                                        PieceGroupSizeConstructorParamsOverrides {
                                            bytes: Some(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
                                        },
                                    )),
                                    addressable_extent: Some(build_addressable_extent(
                                        AddressableExtentConstructorParamsOverrides {
                                            counter_layout: Some(
                                                CounterLayout::SixtyFourIvSixtyFour,
                                            ),
                                            total_bytes: Some(1),
                                        },
                                    )),
                                },
                            )),
                            slice_byte_length: Some(1),
                            sample_seed: Some(101),
                            ..RelatedCipherCallSampleSpecOverrides::default()
                        },
                    )),
                    ..CipherContractRegressionCaseOverrides::default()
                },
            )),
            error: CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
                cause: CipherValueRefusalCause::KeyPayloadMismatch,
                unconsumed_inputs: CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            }),
        }
    );
    assert_eq!(
        accepted_invalid_err,
        CipherConsumerContractError::InvalidSampleAccepted {
            check: CipherConsumerContractCheck::ResumeByKeyEnvelopeRefusal,
            minimized_regression: expected_resume_regression.clone(),
            emitted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        }
    );
    assert_eq!(
        wrong_disp_err,
        CipherConsumerContractError::UnexpectedDisposition {
            check: CipherConsumerContractCheck::ResumeByKeyEnvelopeRefusal,
            minimized_regression: expected_resume_regression.clone(),
            expected_disposition: CipherDisposition::ValueRefusal,
            actual_disposition: CipherDisposition::SettledPostEffectFailure,
        }
    );
    assert_eq!(
        wrong_kind_err,
        CipherConsumerContractError::UnexpectedRefusalKind {
            check: CipherConsumerContractCheck::ResumeByKeyEnvelopeRefusal,
            minimized_regression: expected_resume_regression,
            expected_refusal_kind: CipherRefusalKind::KeyPayloadMismatch,
            actual_refusal_kind: Some(CipherRefusalKind::UnselectedIdentifier),
        }
    );
    assert_eq!(
        dropped_su_err,
        CipherConsumerContractError::SingleUseRecoveryMismatch {
            check: CipherConsumerContractCheck::SingleUsePreEffectMoveRecovery,
            minimized_regression: Box::new(build_cipher_contract_regression_case(
                CipherContractRegressionCaseOverrides {
                    spec: Some(build_related_cipher_call_sample_spec(
                        RelatedCipherCallSampleSpecOverrides {
                            plan_params: Some(su_encrypt_plan),
                            sample_seed: Some(301),
                            ..RelatedCipherCallSampleSpecOverrides::default()
                        },
                    )),
                    ..CipherContractRegressionCaseOverrides::default()
                },
            )),
            expected_key_form: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            actual_key_form: None,
            expected_iv_form: Some(CipherIvFormDescriptor::SixtyFourBit),
            actual_iv_form: None,
        }
    );
} // consumer_contract_runner_accepts_conforming_member_and_detects_violations
