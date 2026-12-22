//! Unit tests covering pre-dispatch validation, single-use move recovery, overflow bound trimming, and telemetry of [`super::call_consumption_stage`].

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use std::sync::atomic::Ordering;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};

use crate::declaration::{
    AuthorizeAttemptInputOverrides, ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot,
    ConsumptionOperationKind, ConsumptionStageIdentifier, ConsumptionStageInput,
    ConsumptionStagePayloadOverrides, ConsumptionStagePlanParamsConstructorParamsOverrides,
    EvaluateIntervalZeroizationInputOverrides, MAX_DECRYPT_PIECE_RANGE_COUNT,
    MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretParams,
    UnwrapAndDecryptGroupInputOverrides, build_authorize_attempt_input,
    build_consumption_stage_payload, build_consumption_stage_plan_params,
    build_evaluate_interval_zeroization_input, build_memory_only_single_use_decrypt_secret,
    build_unwrap_and_decrypt_group_input,
};
use crate::error::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageError, ConsumptionStageRefusalDetail, ConsumptionStageRefusalErrorParams,
};

use super::mock::{
    ConsumptionStageCallDepsOverrides, ConsumptionStageCallParamsOverrides,
    build_consumption_stage_call_deps, build_consumption_stage_call_params,
};
use super::test_support_port::{
    ReferenceConsumptionStagePort, capture_call_telemetry, make_deps_with_port,
    plan_aligned_attempt_context,
};

pub(super) fn canary_single_use_secret(bytes: [u8; 32]) -> ConsumptionDecryptSingleUseInputs {
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: bytes.len(),
    };
    let form_descriptor = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: bytes.to_vec(),
    })
    .expect("valid 32-byte canary secret");
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor,
        material: SingleUseMaterial::Secret(secret),
    })
    .expect("valid single-use wrapper");
    ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        MemoryOnlySingleUseDecryptSecret::try_new(MemoryOnlySingleUseDecryptSecretParams {
            wrapper,
        })
        .expect("MemoryOnly PieceGroupKey admitted"),
    )
}

fn make_expected_refusal_error(
    operation: ConsumptionOperationKind,
    failed_capability: ConsumptionFailedCapability,
    recovery_action: ConsumptionRecoveryAction,
    detail: ConsumptionStageRefusalDetail,
    unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
) -> ConsumptionStageError {
    ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
        disposition: ConsumptionStageDisposition::ValueRefusal,
        operation,
        failed_capability,
        recovery_action,
        detail,
        unconsumed_single_use_inputs,
    })
    .expect("valid expected refusal error")
}

/// Covers: EC-03, CR-07, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: call_consumption_stage refuses unregistered ConsumptionStageIdentifier ahead of member dispatch, moves carried single-use inputs up to MAX_DECRYPT_PIECE_RANGE_COUNT, zeroizes any overflow tail while emitting a bound event, and records secret-free telemetry.
/// Arrange: empty ConsumptionStageCallDeps and an UnwrapCredentialAndDecryptGroup payload carrying MAX_DECRYPT_PIECE_RANGE_COUNT + 2 single-use inputs with a secret canary.
/// Act: invoke call_consumption_stage under the telemetry harness.
/// Assert: returns whole-error ValueRefusal with FamilyDispatch, AlignPlanDeclarationAndRetry, UnselectedIdentifier(ReadPath), exactly 1024 recovered inputs starting with the canary, consumption_stage_call span, MAX_DECRYPT_PIECE_RANGE_COUNT bound event, duration_micros, and zero secret leak.
#[test]
fn call_refuses_unselected_identifier_bounds_overflow_and_emits_telemetry() {
    // Arrange
    let deps = build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides::default());
    let params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let canary_bytes = *b"SECRET_UNSELECTED_CANARY_32BYTES";
    let max_count = usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT).expect("fits");
    let mut single_use = Vec::with_capacity(max_count + 2);
    single_use.push(canary_single_use_secret(canary_bytes));
    for _ in 1..(max_count + 2) {
        single_use.push(ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(Default::default()),
        ));
    }
    let payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(build_unwrap_and_decrypt_group_input(
                UnwrapAndDecryptGroupInputOverrides {
                    attempt_context: Some(plan_aligned_attempt_context()),
                    single_use_decrypt_inputs: Some(single_use),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });

    // Act
    let captured = capture_call_telemetry(&deps, params, payload);

    // Assert
    let err = captured
        .value
        .expect_err("unselected identifier must refuse");
    let mut expected_single_use = Vec::with_capacity(max_count);
    expected_single_use.push(canary_single_use_secret(canary_bytes));
    for _ in 1..max_count {
        expected_single_use.push(ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(Default::default()),
        ));
    }
    let expected = make_expected_refusal_error(
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
        ConsumptionFailedCapability::FamilyDispatch,
        ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
        ConsumptionStageRefusalDetail::UnselectedIdentifier {
            identifier: ConsumptionStageIdentifier::ReadPath,
        },
        expected_single_use,
    );
    assert_eq!(err, expected);
    assert_eq!(err.unconsumed_single_use_input_count(), max_count);
    let recovered = err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.len(), max_count);
    assert_eq!(recovered[0], canary_single_use_secret(canary_bytes));
    assert!(
        captured
            .telemetry
            .spans
            .iter()
            .any(|s| s.name == "consumption_stage_call"
                && s.fields.get("member_id").map(String::as_str) == Some("read_path"))
    );
    assert!(captured.telemetry.events.iter().any(|e| {
        e.fields.get("governing_setting").map(String::as_str)
            == Some("MAX_DECRYPT_PIECE_RANGE_COUNT")
    }));
    assert!(
        captured
            .telemetry
            .events
            .iter()
            .any(|e| e.fields.contains_key("duration_micros"))
    );
    let all_telemetry = format!("{:?}", captured.telemetry);
    assert!(!all_telemetry.contains("SECRET_UNSELECTED_CANARY"));
} // call_refuses_unselected_identifier_bounds_overflow_and_emits_telemetry

/// Covers: EC-03, CR-07, BRANCH-CALL-OPERATION-INPUT-MISMATCH
/// Contract: call_consumption_stage refuses mismatched (plan_params.operation(), payload.input) pairs before member invocation using AttemptContext for AuthorizeAttempt/EvaluateIntervalZeroization and HashCard for UnwrapCredentialAndDecryptGroup while recovering single-use inputs by move.
/// Arrange: registered ReferenceConsumptionStagePort and mismatched payloads for both AuthorizeAttempt (with Unwrap input carrying canary) and UnwrapCredentialAndDecryptGroup (with AuthorizeAttempt input).
/// Act: invoke call_consumption_stage for both mismatched pairs.
/// Assert: member invoke_count stays 0, both return ValueRefusal + ReceiptValidation + AlignPlanDeclarationAndRetry with exact expected_slot, and canary single-use input returns unchanged by move.
#[test]
fn call_refuses_operation_input_mismatch_with_expected_slot_and_move_recovery() {
    // Arrange
    let port = ReferenceConsumptionStagePort::new_conforming();
    let invoke_count = std::sync::Arc::clone(&port.invoke_count);
    let deps = make_deps_with_port(port);
    let canary_bytes = *b"SECRET_MISMATCH_CANARY_32_BYTES!";
    let auth_params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let unwrap_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(build_unwrap_and_decrypt_group_input(
                UnwrapAndDecryptGroupInputOverrides {
                    attempt_context: Some(plan_aligned_attempt_context()),
                    single_use_decrypt_inputs: Some(vec![canary_single_use_secret(canary_bytes)]),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });
    let unwrap_params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let auth_payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::AuthorizeAttempt(
            build_authorize_attempt_input(AuthorizeAttemptInputOverrides {
                attempt_contexts: Some(vec![plan_aligned_attempt_context()]),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let res_auth = capture_call_telemetry(&deps, auth_params, unwrap_payload);
    let res_unwrap = capture_call_telemetry(&deps, unwrap_params, auth_payload);

    // Assert
    assert_eq!(invoke_count.load(Ordering::SeqCst), 0);
    let err_auth = res_auth.value.expect_err("auth mismatch must refuse");
    let expected_auth = make_expected_refusal_error(
        ConsumptionOperationKind::AuthorizeAttempt,
        ConsumptionFailedCapability::ReceiptValidation,
        ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
        ConsumptionStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: ConsumptionInputSlot::AttemptContext,
        },
        vec![canary_single_use_secret(canary_bytes)],
    );
    assert_eq!(err_auth, expected_auth);
    let recovered = err_auth.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, vec![canary_single_use_secret(canary_bytes)]);

    let err_unwrap = res_unwrap.value.expect_err("unwrap mismatch must refuse");
    let expected_unwrap = make_expected_refusal_error(
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
        ConsumptionFailedCapability::ReceiptValidation,
        ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
        ConsumptionStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: ConsumptionInputSlot::HashCard,
        },
        Vec::new(),
    );
    assert_eq!(err_unwrap, expected_unwrap);
} // call_refuses_operation_input_mismatch_with_expected_slot_and_move_recovery

/// Covers: EC-08, CR-07, BRANCH-CALL-SINGLE-USE-BATCH-EXCEEDS-MAX
/// Contract: call_consumption_stage refuses single-use batches exceeding MAX_DECRYPT_PIECE_RANGE_COUNT ahead of member invocation, preserves the leading 1024 inputs by move, and emits a MAX_DECRYPT_PIECE_RANGE_COUNT bound event.
/// Arrange: registered port and an EvaluateIntervalZeroization payload carrying 1025 live single-use inputs.
/// Act: invoke call_consumption_stage under telemetry capture.
/// Assert: member invoke_count stays 0, returns ValueRefusal with ReceiptFormRefusal(SingleUseDecryptInput), recovers 1024 leading inputs, and emits MAX_DECRYPT_PIECE_RANGE_COUNT bound event.
#[test]
fn call_refuses_single_use_batch_exceeding_max_and_preserves_leading_entries() {
    // Arrange
    let port = ReferenceConsumptionStagePort::new_conforming();
    let invoke_count = std::sync::Arc::clone(&port.invoke_count);
    let deps = make_deps_with_port(port);
    let params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let max_count = usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT).expect("fits");
    let items: Vec<_> = (0..(max_count + 1))
        .map(|_| {
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(Default::default()),
            )
        })
        .collect();
    let payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::EvaluateIntervalZeroization(
            Box::new(build_evaluate_interval_zeroization_input(
                EvaluateIntervalZeroizationInputOverrides {
                    attempt_context: Some(plan_aligned_attempt_context()),
                    live_single_use_inputs: Some(items),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });

    // Act
    let captured = capture_call_telemetry(&deps, params, payload);

    // Assert
    assert_eq!(invoke_count.load(Ordering::SeqCst), 0);
    let err = captured
        .value
        .expect_err("oversized single-use batch must refuse");
    let expected_items: Vec<_> = (0..max_count)
        .map(|_| {
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(Default::default()),
            )
        })
        .collect();
    let expected = make_expected_refusal_error(
        ConsumptionOperationKind::EvaluateIntervalZeroization,
        ConsumptionFailedCapability::ReceiptValidation,
        ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
        ConsumptionStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: ConsumptionInputSlot::SingleUseDecryptInput,
        },
        expected_items,
    );
    assert_eq!(err, expected);
    assert_eq!(err.into_unconsumed_single_use_inputs().len(), max_count);
    assert!(captured.telemetry.events.iter().any(|e| {
        e.fields.get("governing_setting").map(String::as_str)
            == Some("MAX_DECRYPT_PIECE_RANGE_COUNT")
    }));
} // call_refuses_single_use_batch_exceeding_max_and_preserves_leading_entries

/// Covers: EC-05, EC-07, CR-01, CR-07, BRANCH-CALL-BATCH-OR-RANGE-OUT-OF-BOUNDS
/// Contract: call_consumption_stage refuses empty/oversized AuthorizeAttempt batches, zero/oversized page_limit, and out-of-range UnwrapAndDecryptGroup piece_range_count ahead of member invocation while emitting bound events and returning unconsumed single-use inputs unchanged.
/// Arrange: registered port, plan_params with max_batch_size=2, empty/oversized AuthorizeAttempt inputs, and piece_range_count 0 and 1025 Unwrap inputs.
/// Act: invoke call_consumption_stage on each out-of-bounds input.
/// Assert: member invoke_count stays 0, AuthorizeAttempt refusals report AttemptContext + max_batch_size event, and Unwrap refusals report PieceGeometry + MAX_DECRYPT_PIECE_RANGE_COUNT event with intact single-use recovery.
#[test]
fn call_refuses_batch_size_and_piece_range_out_of_bounds() {
    // Arrange
    let port = ReferenceConsumptionStagePort::new_conforming();
    let invoke_count = std::sync::Arc::clone(&port.invoke_count);
    let deps = make_deps_with_port(port);
    let auth_params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                max_batch_size: Some(2),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let empty_auth = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::AuthorizeAttempt(
            build_authorize_attempt_input(AuthorizeAttemptInputOverrides {
                attempt_contexts: Some(Vec::new()),
                page_limit: Some(1),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let over_page_auth = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::AuthorizeAttempt(
            build_authorize_attempt_input(AuthorizeAttemptInputOverrides {
                attempt_contexts: Some(vec![plan_aligned_attempt_context()]),
                page_limit: Some(3),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let unwrap_params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let canary_bytes = *b"SECRET_RANGE_BOUND_CANARY_32BYTE";
    let zero_range = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(build_unwrap_and_decrypt_group_input(
                UnwrapAndDecryptGroupInputOverrides {
                    attempt_context: Some(plan_aligned_attempt_context()),
                    single_use_decrypt_inputs: Some(vec![canary_single_use_secret(canary_bytes)]),
                    piece_range_count: Some(0),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });
    let over_range = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(build_unwrap_and_decrypt_group_input(
                UnwrapAndDecryptGroupInputOverrides {
                    attempt_context: Some(plan_aligned_attempt_context()),
                    single_use_decrypt_inputs: Some(vec![canary_single_use_secret(canary_bytes)]),
                    piece_range_count: Some(MAX_DECRYPT_PIECE_RANGE_COUNT + 1),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });

    // Act
    let r_empty = capture_call_telemetry(&deps, auth_params.clone(), empty_auth);
    let r_page = capture_call_telemetry(&deps, auth_params, over_page_auth);
    let r_zero = capture_call_telemetry(&deps, unwrap_params.clone(), zero_range);
    let r_over = capture_call_telemetry(&deps, unwrap_params, over_range);

    // Assert
    assert_eq!(invoke_count.load(Ordering::SeqCst), 0);
    let expected_auth = make_expected_refusal_error(
        ConsumptionOperationKind::AuthorizeAttempt,
        ConsumptionFailedCapability::ReceiptValidation,
        ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
        ConsumptionStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: ConsumptionInputSlot::AttemptContext,
        },
        Vec::new(),
    );
    for cap in [r_empty, r_page] {
        let err = cap.value.expect_err("auth bound violation must refuse");
        assert_eq!(err, expected_auth);
        assert!(cap.telemetry.events.iter().any(|e| {
            e.fields.get("governing_setting").map(String::as_str) == Some("max_batch_size")
        }));
    }
    let expected_range = make_expected_refusal_error(
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
        ConsumptionFailedCapability::ReceiptValidation,
        ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
        ConsumptionStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: ConsumptionInputSlot::PieceGeometry,
        },
        vec![canary_single_use_secret(canary_bytes)],
    );
    for cap in [r_zero, r_over] {
        let err = cap
            .value
            .expect_err("piece range bound violation must refuse");
        assert_eq!(err, expected_range);
        assert_eq!(
            err.into_unconsumed_single_use_inputs(),
            vec![canary_single_use_secret(canary_bytes)]
        );
        assert!(cap.telemetry.events.iter().any(|e| {
            e.fields.get("governing_setting").map(String::as_str)
                == Some("MAX_DECRYPT_PIECE_RANGE_COUNT")
        }));
    }
} // call_refuses_batch_size_and_piece_range_out_of_bounds
