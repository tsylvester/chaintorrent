//! Contract-runner verification (`run_cipher_producer_contract`, `run_cipher_consumer_contract`)
//! and direct `tracing` telemetry-capture verification exclusively via
//! [`telemetry_capture::capture`] for [`super`] (`CR-01`, `CR-07`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use cipher_port::call::{
    CipherConsumerContractDepsOverrides, CipherConsumerContractParamsOverrides,
    CipherConsumerContractPayloadOverrides, CipherProducerContractDepsOverrides,
    CipherProducerContractParamsOverrides, CipherProducerContractPayloadOverrides,
    build_cipher_consumer_contract_deps, build_cipher_consumer_contract_params,
    build_cipher_consumer_contract_payload, build_cipher_producer_contract_deps,
    build_cipher_producer_contract_params, build_cipher_producer_contract_payload,
    run_cipher_consumer_contract, run_cipher_producer_contract,
};
use cipher_port::declaration::{
    CipherIvCustodyMode, CipherIvFormDescriptor, CipherKeyCustodyMode, CipherOperation,
    CipherPlanParams, CipherSlicePayloadKind, SingleUseCipherIvProduct,
    SingleUseCipherIvProductConstructorParams,
};
use cipher_port::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortParams,
    CipherPortPayload,
};
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, ExtentWireWidth, MIN_PIECE_SIZE_BYTES,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::test::{
    SliceFixtureParams, make_deployment_id, make_geometry_product, make_idempotency_key,
    make_iv_view, make_key_product, make_slice_product,
};
use super::{Aes256CtrConcreteOverrides, build_aes_256_ctr_port_handle};

/// Covers: CR-01, CR-07, BRANCH-CONCRETE-CONSTRUCT, BRANCH-CONCRETE-ACCESSORS-AND-HANDLE, BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS
/// Contract: build_aes_256_ctr_port_handle passes cipher_port::call::run_cipher_producer_contract across every admitted custody mode, round-trip, boundary extreme, and seekable interior sub-slice check.
/// Arrange: CipherPortHandle from build_aes_256_ctr_port_handle and CipherProducerContractParams for CipherIdentifier::Aes256Ctr.
/// Act: run run_cipher_producer_contract(&deps, params, payload).
/// Assert: returns Ok with non-zero verified cases covering all producer contract checks.
#[test]
fn concrete_passes_cipher_port_producer_contract_runner() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let deps = build_cipher_producer_contract_deps(
        build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default()),
        CipherProducerContractDepsOverrides::default(),
    );
    let params =
        build_cipher_producer_contract_params(CipherProducerContractParamsOverrides::default());
    let payload =
        build_cipher_producer_contract_payload(CipherProducerContractPayloadOverrides::default());

    // Act
    let summary = run_cipher_producer_contract(&deps, params, payload)?;

    // Assert
    assert!(summary.cases_verified >= 10);
    Ok(())
} // concrete_passes_cipher_port_producer_contract_runner

/// Covers: CR-01, CR-07, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED, BRANCH-INVOKE-RECEIPT-DECODE-REFUSED, BRANCH-INVOKE-CROSS-SLOT-IDENTITY-OR-GROUP-MISMATCH, BRANCH-INVOKE-WINDOW-ALIGNMENT-OR-COUNTER-OVERFLOW-REFUSED
/// Contract: build_aes_256_ctr_port_handle passes cipher_port::call::run_cipher_consumer_contract across accepted forms, exact bounds, unaccepted 96/32 and custody mismatches, cross-slot mismatches, alignment/overflow refusals, malformed encodings, and constant-time single-use recovery.
/// Arrange: CipherPortHandle from build_aes_256_ctr_port_handle and CipherConsumerContractParams for CipherIdentifier::Aes256Ctr.
/// Act: run run_cipher_consumer_contract(&deps, params, payload).
/// Assert: returns Ok with non-zero verified cases covering all consumer contract checks.
#[test]
fn concrete_passes_cipher_port_consumer_contract_runner() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let deps = build_cipher_consumer_contract_deps(
        build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default()),
        CipherConsumerContractDepsOverrides::default(),
    );
    let params =
        build_cipher_consumer_contract_params(CipherConsumerContractParamsOverrides::default());
    let payload =
        build_cipher_consumer_contract_payload(CipherConsumerContractPayloadOverrides::default());

    // Act
    let summary = run_cipher_consumer_contract(&deps, params, payload)?;

    // Assert
    assert!(summary.cases_verified >= 10);
    Ok(())
} // concrete_passes_cipher_port_consumer_contract_runner

/// Covers: CR-01, CR-07, BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED, BRANCH-INVOKE-CROSS-SLOT-IDENTITY-OR-GROUP-MISMATCH
/// Contract: ICipherPort::invoke enters an INFO span carrying secret-free hex correlation_id, scope_kind, hex stage_identity_digest, member ("aes_256_ctr"), and operation, emits secret-free INFO Ok and WARN Err outcome events carrying elapsed_nanos and closed form/error/recovery metadata, and leaks zero key, IV, or plaintext sentinel bytes.
/// Arrange: armed telemetry_capture::capture targeting "concrete_cipher_aes_256_ctr::concrete" and sentinel-bearing Encrypt, Decrypt, ResumeByKey, pre-decode refusal, and cross-slot member-source refusal payloads.
/// Act: execute all five invocations while armed and finish the CaptureGuard.
/// Assert: five INFO spans and five parented outcome events are recorded with exact required fields, enter_count == 1, exit_count == 1, and zero sentinel substrings in any span or event field.
#[test]
fn invoke_emits_direct_tracing_spans_and_secret_free_outcome_events()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let dep_a = make_deployment_id(0x19)?;
    let dep_b = make_deployment_id(0x29)?;
    let geometry = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
        ExtentWireWidth::SixtyFour,
    )?;
    let iv_sentinel = "IV64_SNT";
    let key_sentinel = "KEY_SECRET_SENTINEL_32_BYTE_VAL!";
    let pt_sentinel = "PLAINTEXT_SNT_16";
    let iv_view = make_iv_view(dep_a.clone(), iv_sentinel.as_bytes())?;
    let key_a = make_key_product(dep_a.clone(), 0, key_sentinel.as_bytes().to_vec())?;
    let key_b = make_key_product(dep_b, 0, key_sentinel.as_bytes().to_vec())?;
    let pt_slice = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Plaintext,
        deployment_id: dep_a,
        group_index: 0,
        group_byte_offset: 0,
        starting_block_index: 0,
        is_final_deployment_slice: false,
        slice_bytes: pt_sentinel.as_bytes().to_vec(),
    })?;
    let idempotency_key = make_idempotency_key(0xAB, 0xCD)?;
    let expected_corr_hex = "ab".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_digest_hex = "cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH);

    let su_iv = || {
        SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
            form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
            view: iv_view.clone(),
        })
    };

    let guard = arm(ArmCaptureParams {
        targets: vec!["concrete_cipher_aes_256_ctr::concrete".to_owned()],
        max_records: 32,
    });

    // Act 1: Encrypt success with SingleUseAllocation IV + SingleUseMoveOnly key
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
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_a.clone().into_single_use()?,
                ),
                input_slice: pt_slice.clone(),
            })),
        },
    )?;
    let committed_iv = encrypted
        .committed_cipher_iv
        .clone()
        .ok_or("missing committed_cipher_iv")?;

    // Act 2: Decrypt success with MultiUseDeployment IV + MultiUseInMemory key
    let _decrypted = port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Decrypt,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry.clone(),
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(committed_iv),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_a),
                input_slice: encrypted.output_slice.clone(),
            })),
        },
    )?;

    // Act 3: ResumeByKey refusal
    let _resume_err = port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Decrypt,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::ResumeByKey,
        },
    );

    // Act 4: Pre-decode acceptance refusal (Decrypt + SingleUseAllocation IV)
    let _pre_decode_err = port.invoke(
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
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
                    key_b.clone().into_single_use()?,
                ),
                input_slice: encrypted.output_slice,
            })),
        },
    );

    // Act 5: Cross-slot DeploymentId mismatch (member_source refusal)
    let _member_err = port.invoke(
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
                initialization_vector: CipherIvSlotInput::SingleUseAllocation(su_iv()?),
                piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(key_b.into_single_use()?),
                input_slice: pt_slice,
            })),
        },
    );

    let captured = guard.finish();

    // Assert
    assert_eq!(captured.spans.len(), 5);
    assert_eq!(captured.events.len(), 5);

    let expected_ops = ["encrypt", "decrypt", "decrypt", "decrypt", "encrypt"];
    for (span, expected_op) in captured.spans.iter().zip(expected_ops) {
        assert_eq!(span.level, tracing::Level::INFO);
        assert_eq!(span.enter_count, 1);
        assert_eq!(span.exit_count, 1);
        assert_eq!(
            span.field("correlation_id"),
            Some(expected_corr_hex.as_str())
        );
        assert_eq!(span.field("scope_kind"), Some("stage_execution"));
        assert_eq!(
            span.field("stage_identity_digest"),
            Some(expected_digest_hex.as_str())
        );
        assert_eq!(span.field("member"), Some("aes_256_ctr"));
        assert_eq!(span.field("operation"), Some(expected_op));
    }

    // Event 0: Encrypt Ok
    let ev0 = &captured.events[0];
    assert_eq!(ev0.level, tracing::Level::INFO);
    assert_eq!(ev0.parent_span_id, Some(captured.spans[0].id));
    assert!(ev0.field("elapsed_nanos").is_some());
    assert_eq!(
        ev0.field("output_slice_form"),
        Some("cipher_slice_ciphertext_aes_ctr_64_iv_64_block")
    );
    assert_eq!(ev0.field("committed_iv_form"), Some("cipher_iv_64_bit"));
    assert_eq!(
        ev0.field("has_piece_group_key_commit_receipt"),
        Some("true")
    );
    assert_eq!(
        ev0.field("has_initialization_vector_commit_receipt"),
        Some("true")
    );

    // Event 1: Decrypt Ok (no committed IV, no single-use commits)
    let ev1 = &captured.events[1];
    assert_eq!(ev1.level, tracing::Level::INFO);
    assert_eq!(ev1.parent_span_id, Some(captured.spans[1].id));
    assert!(ev1.field("elapsed_nanos").is_some());
    assert_eq!(
        ev1.field("output_slice_form"),
        Some("cipher_slice_plaintext_aes_ctr_64_iv_64_block")
    );
    assert!(ev1.field("committed_iv_form").is_none());
    assert_eq!(
        ev1.field("has_piece_group_key_commit_receipt"),
        Some("false")
    );
    assert_eq!(
        ev1.field("has_initialization_vector_commit_receipt"),
        Some("false")
    );

    // Event 2: ResumeByKey Err
    let ev2 = &captured.events[2];
    assert_eq!(ev2.level, tracing::Level::WARN);
    assert_eq!(ev2.parent_span_id, Some(captured.spans[2].id));
    assert!(ev2.field("elapsed_nanos").is_some());
    assert_eq!(ev2.field("disposition"), Some("value_refusal"));
    assert_eq!(ev2.field("cause_kind"), Some("family_refusal"));
    assert_eq!(ev2.field("refusal_kind"), Some("key_payload_mismatch"));

    // Event 3: Pre-decode Err with unconsumed single-use forms
    let ev3 = &captured.events[3];
    assert_eq!(ev3.level, tracing::Level::WARN);
    assert_eq!(ev3.parent_span_id, Some(captured.spans[3].id));
    assert!(ev3.field("elapsed_nanos").is_some());
    assert_eq!(ev3.field("disposition"), Some("value_refusal"));
    assert_eq!(ev3.field("cause_kind"), Some("family_refusal"));
    assert_eq!(ev3.field("refusal_kind"), Some("receipt_form_refusal"));
    assert_eq!(
        ev3.field("unconsumed_key_form"),
        Some("piece_group_key_aes256_ctr_64_iv_64_block")
    );
    assert_eq!(ev3.field("unconsumed_iv_form"), Some("cipher_iv_64_bit"));

    // Event 4: Member-source Err with member_error_kind and unconsumed single-use forms
    let ev4 = &captured.events[4];
    assert_eq!(ev4.level, tracing::Level::WARN);
    assert_eq!(ev4.parent_span_id, Some(captured.spans[4].id));
    assert!(ev4.field("elapsed_nanos").is_some());
    assert_eq!(ev4.field("disposition"), Some("value_refusal"));
    assert_eq!(ev4.field("cause_kind"), Some("member_source"));
    assert_eq!(ev4.field("member_error_kind"), Some("receipt_refusal"));
    assert_eq!(
        ev4.field("unconsumed_key_form"),
        Some("piece_group_key_aes256_ctr_64_iv_64_block")
    );
    assert_eq!(ev4.field("unconsumed_iv_form"), Some("cipher_iv_64_bit"));

    // Secret-free verification across EVERY recorded span and event field
    let sentinels = [iv_sentinel, key_sentinel, pt_sentinel, "SECRET", "SENTINEL"];
    for span in &captured.spans {
        for value in span.fields.values() {
            for sentinel in sentinels {
                assert!(
                    !value.contains(sentinel),
                    "span field leaked sentinel {sentinel}: {value}"
                );
            }
        }
    }
    for event in &captured.events {
        for value in event.fields.values() {
            for sentinel in sentinels {
                assert!(
                    !value.contains(sentinel),
                    "event field leaked sentinel {sentinel}: {value}"
                );
            }
        }
    }
    Ok(())
} // invoke_emits_direct_tracing_spans_and_secret_free_outcome_events
