//! Thread-isolated `tracing` `"sidecar_stage_port.call"` span, secret-free `INFO` outcome-event, and `.await` suspension unit tests for [`super::call_sidecar_stage`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, EncapsulatedKeyFormDescriptor, PieceGroupKeyViewOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_view,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::piece_geometry::{MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES};
use tracing::Level;

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarEncapsulatedKeyInput, SidecarPieceGroupKeyInput,
    SidecarStageIdentifier, SidecarStageOperationKind, SidecarStagePlanParams,
    SidecarWrapPlanParamsOverrides, build_sidecar_build_plan_params,
    build_sidecar_unwrap_plan_params, build_sidecar_validate_plan_params,
    build_sidecar_wrap_plan_params,
};
use crate::port::{
    SidecarStageInput, SidecarStageOutput, WrapPieceGroupKeyInputOverrides,
    build_unwrap_piece_group_key_input, build_wrap_piece_group_key_input,
};

use super::call_sidecar_stage;
use super::interface::{
    SidecarStageCallParams, SidecarStageCallPayload, SidecarStageInvocationEnvelope,
};
use super::mock::{
    SidecarStageCallDepsOverrides, SidecarStageCallParamsOverrides,
    SidecarStageCallPayloadOverrides, build_sidecar_stage_call_deps,
    build_sidecar_stage_call_params, build_sidecar_stage_call_payload,
    build_sidecar_stage_registered_member,
};
use super::mock_fixtures_ops::{BuildInputFixtureOptions, build_aligned_build_input};
use super::mock_fixtures_validate::build_aligned_validate_input;
use super::test_harness::{FaultMode, ReferenceSidecarStagePort};
use super::test_telemetry_harness::{
    CallTelemetrySubscriber, SENTINEL_SECRET_KEY_BYTES, TELEMETRY_CAPTURE_LOCK,
    TELEMETRY_TEST_CORRELATION_ID, TELEMETRY_TEST_ISSUED_AT_MILLIS, TELEMETRY_TEST_STAGE_DIGEST,
    YieldOnceSidecarStagePort, assert_common_span_and_event_identity,
    ensure_telemetry_dispatch_anchor,
};

/// Covers: CR-06, CR-11, BRANCH-CALL-DISPATCH-SUCCESS
/// Contract: call_sidecar_stage executes every successful operation inside a "sidecar_stage_port.call" span carrying run_key, stage_id, and member_id and emits one secret-free INFO outcome event carrying monotonic duration_micros, disposition="ok", and exact closed output form descriptors.
/// Arrange: conformant registered member, deterministic non-default execution StageIdempotencyKey overrides, and a four-row case table covering WrapPieceGroupKey (with sentinel single-use piece-group key), UnwrapPieceGroupKey, BuildHeaderSidecar, and ValidateManifestAndSidecar.
/// Act: invoke call_sidecar_stage per table row under CallTelemetrySubscriber.
/// Assert: each row returns its matching SidecarStageOutput operation kind and records one INFO "sidecar_stage_port.call" span with exact hex run_key, hex stage_id, and member_id="sidecar_stage", plus one child INFO event with duration_micros, disposition="ok", refusal_detail absent, exact expected output descriptor spellings, zero Debug fields, and zero leaked sentinel secret bytes.
#[test]
fn call_emits_span_and_secret_free_ok_outcome_events_across_all_operations() {
    struct OkTelemetryCase {
        name: &'static str,
        branch: &'static str,
        expected_op: SidecarStageOperationKind,
        expected_op_name: &'static str,
        params: SidecarStageCallParams,
        payload: SidecarStageCallPayload,
        expected_str_fields: &'static [(&'static str, &'static str)],
    }

    // Arrange
    let deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            SidecarStageIdentifier::SidecarStage,
            build_sidecar_stage_registered_member(
                ReferenceSidecarStagePort::shared(FaultMode::Conformant),
                Default::default(),
            ),
        )])),
    });
    let telemetry_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some(TELEMETRY_TEST_CORRELATION_ID),
            stage_identity_digest: Some(TELEMETRY_TEST_STAGE_DIGEST),
            issued_at_unix_millis: Some(TELEMETRY_TEST_ISSUED_AT_MILLIS),
            ..Default::default()
        },
    )
    .into_stage_idempotency_key();
    let su_wrap_plan = build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
        encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        ..Default::default()
    });
    let unwrap_plan = build_sidecar_unwrap_plan_params(Default::default());
    let build_plan = build_sidecar_build_plan_params(Default::default());
    let val_plan = build_sidecar_validate_plan_params(Default::default());

    let cases = [
        OkTelemetryCase {
            name: "wrap_piece_group_key_ok",
            branch: "BRANCH-CALL-DISPATCH-SUCCESS",
            expected_op: SidecarStageOperationKind::WrapPieceGroupKey,
            expected_op_name: "wrap_piece_group_key",
            params: build_sidecar_stage_call_params(SidecarStageCallParamsOverrides {
                plan_params: Some(SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan)),
                ..Default::default()
            }),
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(
                    SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(
                        WrapPieceGroupKeyInputOverrides {
                            encapsulated_key: Some(SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                                build_single_use_encapsulated_key_product(
                                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                                        ),
                                        ..Default::default()
                                    },
                                ),
                            )),
                            piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(
                                build_single_use_piece_group_key_product(
                                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                        view: Some(build_piece_group_key_view(
                                            PieceGroupKeyViewOverrides {
                                                key_material: Some(build_secret_wrapper(
                                                    SecretWrapperConstructorParamsOverrides {
                                                        form_descriptor: Some(
                                                            SecretFormDescriptor::PieceGroupKey {
                                                                declared_byte_length:
                                                                    AES_256_PIECE_GROUP_KEY_BYTES,
                                                            },
                                                        ),
                                                        secret_bytes: Some(
                                                            SENTINEL_SECRET_KEY_BYTES.to_vec(),
                                                        ),
                                                    },
                                                )),
                                                ..Default::default()
                                            },
                                        )),
                                        ..Default::default()
                                    },
                                ),
                            )),
                            ..Default::default()
                        },
                    )),
                ))),
            }),
            expected_str_fields: &[
                (
                    "wrapped_piece_group_key_form",
                    "wrapped_piece_group_key_kmac256_aes256_ctr_64_iv_64_block",
                ),
                (
                    "sidecar_entry_form",
                    "sidecar_entry_c12_mp_cat5_asset_kmac256",
                ),
            ],
        },
        OkTelemetryCase {
            name: "unwrap_piece_group_key_ok",
            branch: "BRANCH-CALL-DISPATCH-SUCCESS",
            expected_op: SidecarStageOperationKind::UnwrapPieceGroupKey,
            expected_op_name: "unwrap_piece_group_key",
            params: build_sidecar_stage_call_params(SidecarStageCallParamsOverrides {
                plan_params: Some(SidecarStagePlanParams::UnwrapPieceGroupKey(unwrap_plan)),
                ..Default::default()
            }),
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(
                    SidecarStageInput::UnwrapPieceGroupKey(build_unwrap_piece_group_key_input(
                        Default::default(),
                    )),
                ))),
            }),
            expected_str_fields: &[
                ("emitted_counter_layout", "aes_ctr_64_iv_64_block"),
                ("emitted_custody_mode", "single_use_move_only"),
            ],
        },
        OkTelemetryCase {
            name: "build_header_sidecar_ok",
            branch: "BRANCH-CALL-DISPATCH-SUCCESS",
            expected_op: SidecarStageOperationKind::BuildHeaderSidecar,
            expected_op_name: "build_header_sidecar",
            params: build_sidecar_stage_call_params(SidecarStageCallParamsOverrides {
                plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(build_plan)),
                ..Default::default()
            }),
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(
                    SidecarStageInput::BuildHeaderSidecar(build_aligned_build_input(
                        build_plan,
                        BuildInputFixtureOptions {
                            piece_bytes: MIN_PIECE_SIZE_BYTES,
                            group_bytes: PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                            group_count: 1,
                            single_use_deployment_id: false,
                            attach_single_use_coins: false,
                            seed: 0x83,
                        },
                    )),
                ))),
            }),
            expected_str_fields: &[
                ("authority_posture", "first_finder_escrow"),
                ("entry_form", "sidecar_entry_c12_mp_cat5_asset_kmac256"),
                ("counter_layout", "aes_ctr_64_iv_64_block"),
                ("commitment_scheme", "ct_merkle_512_4k_v1"),
                ("merkle_codec_kind", "evm_abi"),
                ("plaintext_disclosure_mode", "public"),
            ],
        },
        OkTelemetryCase {
            name: "validate_manifest_and_sidecar_ok",
            branch: "BRANCH-CALL-DISPATCH-SUCCESS",
            expected_op: SidecarStageOperationKind::ValidateManifestAndSidecar,
            expected_op_name: "validate_manifest_and_sidecar",
            params: build_sidecar_stage_call_params(SidecarStageCallParamsOverrides {
                plan_params: Some(SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan)),
                ..Default::default()
            }),
            payload: build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: Some(telemetry_key),
                envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(
                    SidecarStageInput::ValidateManifestAndSidecar(build_aligned_validate_input(
                        val_plan,
                        MIN_PIECE_SIZE_BYTES,
                        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                        1,
                        0,
                        0x84,
                    )),
                ))),
            }),
            expected_str_fields: &[
                (
                    "hash_card_form",
                    "deployment_hash_card_first_finder_escrow_public",
                ),
                ("entry_form", "sidecar_entry_c12_mp_cat5_asset_kmac256"),
                ("commitment_scheme", "ct_merkle_512_4k_v1"),
                ("merkle_codec_kind", "evm_abi"),
                ("swarm_codec_kind", "evm_abi"),
                ("plaintext_disclosure_mode", "public"),
                ("locator_set_kind", "merkle_stream_native_only"),
                ("target_scope", "full_sidecar_bundle"),
            ],
        },
    ];

    for case in cases {
        // Act
        let captured = CallTelemetrySubscriber::capture_ok(|| {
            call_sidecar_stage(&deps, case.params, case.payload)
        });

        // Assert
        assert_eq!(
            captured.outcome.operation_kind(),
            case.expected_op,
            "{} ({}): output operation kind mismatch",
            case.name,
            case.branch
        );
        assert_common_span_and_event_identity(
            &captured.span,
            &captured.event,
            case.expected_op_name,
            Some(case.expected_op_name),
        );
        assert_eq!(
            captured.event.level,
            Level::INFO,
            "{} ({}): expected INFO level",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.event.fields.str_field("outcome"),
            Some("ok"),
            "{} ({}): expected outcome=\"ok\"",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.event.fields.str_field("disposition"),
            Some("ok"),
            "{} ({}): expected disposition=\"ok\"",
            case.name,
            case.branch
        );
        assert_eq!(
            captured.event.fields.str_field("refusal_detail"),
            None,
            "{} ({}): ok outcome must omit refusal_detail",
            case.name,
            case.branch
        );
        for &(field_key, expected_val) in case.expected_str_fields {
            assert_eq!(
                captured.event.fields.str_field(field_key),
                Some(expected_val),
                "{} ({}): field `{field_key}` mismatch",
                case.name,
                case.branch
            );
        }
    }
} // call_emits_span_and_secret_free_ok_outcome_events_across_all_operations

/// Covers: CR-06, CR-11, BRANCH-CALL-DISPATCH-SUCCESS
/// Contract: call_sidecar_stage attaches the "sidecar_stage_port.call" span across SidecarStageCallFuture via tracing::Instrument::instrument so zero span guard remains entered before polling or across a Poll::Pending .await suspension, emitting the outcome event only upon Ready completion.
/// Arrange: a YieldOnceSidecarStagePort member wired into SidecarStageCallDeps, default WrapPieceGroupKey call parameters and payload, and a thread-scoped CallTelemetrySubscriber.
/// Act: construct the future inside with_default, inspect pre-poll state, poll once to Poll::Pending, inspect mid-suspension state, and poll a second time to Poll::Ready(Ok(_)) before dropping the future.
/// Assert: pre-poll enter_count is 0 with empty active_stack; Poll::Pending suspension has enter_count == 1, exit_count == 1, empty active_stack, and zero events; Poll::Ready completion resolves to Ok(WrapPieceGroupKey), balances enter_count == exit_count with empty active_stack, and emits one child INFO outcome event carrying duration_micros and disposition="ok".
#[test]
fn call_releases_boundary_span_across_pending_await_suspension() {
    // Arrange
    let _lock = TELEMETRY_CAPTURE_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    ensure_telemetry_dispatch_anchor();
    let registered_member = build_sidecar_stage_registered_member(
        Arc::new(YieldOnceSidecarStagePort {
            inner: ReferenceSidecarStagePort {
                fault: FaultMode::Conformant,
            },
        }),
        Default::default(),
    );
    let deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            SidecarStageIdentifier::SidecarStage,
            registered_member,
        )])),
    });
    let params = build_sidecar_stage_call_params(Default::default());
    let telemetry_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some(TELEMETRY_TEST_CORRELATION_ID),
            stage_identity_digest: Some(TELEMETRY_TEST_STAGE_DIGEST),
            issued_at_unix_millis: Some(TELEMETRY_TEST_ISSUED_AT_MILLIS),
            ..Default::default()
        },
    )
    .into_stage_idempotency_key();
    let payload = build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
        idempotency_key: Some(telemetry_key),
        ..Default::default()
    });
    let subscriber = CallTelemetrySubscriber::new_unanchored();

    // Act
    let (pre_enter, pre_stack_empty, first_is_pending, mid_counts, second_ok) =
        tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            let mut fut = call_sidecar_stage(&deps, params, payload);
            let pre_enter = subscriber
                .spans
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&1)
                .expect("span registered on call_sidecar_stage")
                .enter_count;
            let pre_stack_empty = subscriber
                .active_stack
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty();
            let mut cx = Context::from_waker(Waker::noop());
            let first = fut.as_mut().poll(&mut cx);
            let mid_span = subscriber
                .spans
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&1)
                .cloned()
                .expect("span present during suspension");
            let mid_stack_empty = subscriber
                .active_stack
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty();
            let mid_events_empty = subscriber
                .events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty();
            let second = fut.as_mut().poll(&mut cx);
            drop(fut);
            (
                pre_enter,
                pre_stack_empty,
                matches!(first, Poll::Pending),
                (
                    mid_span.enter_count,
                    mid_span.exit_count,
                    mid_stack_empty,
                    mid_events_empty,
                ),
                matches!(
                    second,
                    Poll::Ready(Ok(SidecarStageOutput::WrapPieceGroupKey(_)))
                ),
            )
        });

    // Assert
    assert_eq!(pre_enter, 0);
    assert!(pre_stack_empty);
    assert!(first_is_pending);
    assert_eq!(mid_counts, (1, 1, true, true));
    assert!(second_ok);

    let (final_span, final_event) = subscriber.finalize_single_call();
    assert!(final_span.enter_count >= 2);
    assert_eq!(final_event.level, Level::INFO);
    assert_eq!(final_event.fields.str_field("disposition"), Some("ok"));
    assert_common_span_and_event_identity(
        &final_span,
        &final_event,
        "wrap_piece_group_key",
        Some("wrap_piece_group_key"),
    );
} // call_releases_boundary_span_across_pending_await_suspension
