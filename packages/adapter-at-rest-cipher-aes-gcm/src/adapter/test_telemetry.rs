//! Instrumentation verification tests capturing direct workspace `tracing` spans, secret-free outcome events, and setting-named bound/deadline events exclusively via [`telemetry_capture::capture::arm`] with zero local `tracing::Subscriber` (`CR-07`, `IW-05`).

use std::collections::BTreeSet;
use std::sync::Arc;

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestCipherPlanParams,
    AtRestCipherSuiteIdentifier, AtRestCustodyPurpose, AtRestEraseInputSlots, AtRestErasureReason,
    AtRestInputSlotForms, AtRestKeyBindingMode, AtRestOpenInputSlots,
    AtRestPlaintextFormDescriptor, DeviceCustodyRole,
};
use at_rest_cipher_port::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestCipherPortParams, AtRestEraseInput, AtRestOpenInput, IAtRestCipherPort,
};
use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::Aes256GcmAtRestSettingsField;

use super::test_fixtures::{
    TEST_START_UNIX_MILLIS, build_adapter_with_substitutes, default_entropy_declaration,
    default_monotonic_clock_declaration, make_full_scope_declaration, make_root_keyring_context,
    make_seal_payload, make_secret_subject, root_keyring_seal_params, run_current_thread_async,
};
use super::{
    AES_256_GCM_ADAPTER_SPAN_NAME, Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
    build_aes_256_gcm_at_rest_cipher_adapter,
};

const ADAPTER_TELEMETRY_TARGET: &str = "adapter_at_rest_cipher_aes_gcm::adapter";

/// Covers: CR-07@v4, IW-05@v3, XA-10@v3, BRANCH-INVOKE-SEAL-SUCCESS@v2, BRANCH-INVOKE-OPEN-SUCCESS@v2, BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v2
/// Contract: Seal, Open, and Erase execute inside AES_256_GCM_ADAPTER_SPAN_NAME carrying secret-free (run_key, stage_id, member_id, operation) fields and emit secret-free INFO completion events omitting duration_millis while omitting all raw secret sentinel bytes.
/// Arrange: a valid adapter with a 2ms-stepping ClockPortSubstitute, sentinel secret bytes "TELEMETRY_SECRET_SENTINEL_987654", and telemetry_capture::capture::arm targeting adapter_at_rest_cipher_aes_gcm::adapter.
/// Act: arm capture on the calling thread, execute Seal, Open, and Erase on a current-thread Tokio runtime, and finish capture.
/// Assert: three AES_256_GCM_ADAPTER_SPAN_NAME spans ("seal", "open", "erase") with run_key/stage_id/member_id == "aes_256_gcm" and balanced enter/exit counts, three INFO completion events linked to their parent spans with outcome == "ok" and no duration_millis field, and zero sentinel bytes in any recorded field.
#[test]
fn telemetry_captures_secret_free_spans_and_completion_events_for_seal_open_and_erase() {
    // Arrange
    let clock_decl = default_monotonic_clock_declaration();
    let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl),
        auto_step_millis: Some(2),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let entropy_sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(default_entropy_declaration()),
            handle_scope: None,
            initial_state: None,
        },
    ));
    let adapter = build_adapter_with_substitutes(
        make_full_scope_declaration(
            8,
            5_000,
            BTreeSet::from([
                AtRestCipherOperation::Seal,
                AtRestCipherOperation::Open,
                AtRestCipherOperation::Erase,
            ]),
        ),
        entropy_sub,
        clock_sub,
    );
    let sentinel = *b"TELEMETRY_SECRET_SENTINEL_987654";
    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let context = make_root_keyring_context(0x41);

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![ADAPTER_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    });
    let sealed = run_current_thread_async(async {
        let out = adapter
            .invoke(
                root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
                    secret_form: seed_form,
                }),
                make_seal_payload(
                    TEST_START_UNIX_MILLIS,
                    make_secret_subject(seed_form, sentinel.to_vec()),
                    context.clone(),
                    None,
                ),
            )
            .await
            .expect("Seal succeeds");
        let AtRestCipherOutput::SealedCiphertext(sealed) = out else {
            panic!("expected SealedCiphertext");
        };
        let ct_form = sealed.ciphertext.form_descriptor();
        let _opened = adapter
            .invoke(
                AtRestCipherPortParams {
                    plan_params: AtRestCipherPlanParams {
                        operation: AtRestCipherOperation::Open,
                        purpose: AtRestCustodyPurpose::HolderKeyring,
                        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                        device_role: Some(DeviceCustodyRole::Root),
                    },
                    expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                        ciphertext_form: ct_form,
                        context_form: ct_form.context_form(),
                        pairwise_session_key_form: None,
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides::default(),
                    ),
                    call_started_at_unix_millis: TEST_START_UNIX_MILLIS,
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                        AtRestOpenInput {
                            ciphertext: sealed.ciphertext.clone(),
                            context: context.clone(),
                            pairwise_session_key: None,
                        },
                    )),
                },
            )
            .await
            .expect("Open succeeds");
        let _erased = adapter
            .invoke(
                AtRestCipherPortParams {
                    plan_params: AtRestCipherPlanParams {
                        operation: AtRestCipherOperation::Erase,
                        purpose: AtRestCustodyPurpose::HolderKeyring,
                        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                        device_role: Some(DeviceCustodyRole::Root),
                    },
                    expected_input_slots: AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
                        ciphertext_form: ct_form,
                        context_form: ct_form.context_form(),
                        erasure_reason: AtRestErasureReason::UpgradeRetired,
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides::default(),
                    ),
                    call_started_at_unix_millis: TEST_START_UNIX_MILLIS,
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
                        AtRestEraseInput {
                            ciphertext: sealed.ciphertext.clone(),
                            context,
                            erasure_reason: AtRestErasureReason::UpgradeRetired,
                        },
                    )),
                },
            )
            .await
            .expect("Erase succeeds");
        sealed
    });
    let captured = guard.finish();

    // Assert
    assert!(sealed.single_use_commit_receipt.is_none());
    let invoke_spans: Vec<_> = captured
        .spans
        .iter()
        .filter(|span| span.name == AES_256_GCM_ADAPTER_SPAN_NAME)
        .collect();
    assert_eq!(invoke_spans.len(), 3);
    let expected_ops = ["seal", "open", "erase"];
    for (span, expected_op) in invoke_spans.iter().zip(expected_ops) {
        assert_eq!(span.level, tracing::Level::INFO);
        assert_eq!(span.field("member_id"), Some("aes_256_gcm"));
        assert_eq!(span.field("operation"), Some(expected_op));
        assert!(span.field("run_key").is_some_and(|v| !v.is_empty()));
        assert!(span.field("stage_id").is_some_and(|v| !v.is_empty()));
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
    }

    let info_events: Vec<_> = captured
        .events
        .iter()
        .filter(|ev| ev.level == tracing::Level::INFO)
        .collect();
    assert_eq!(info_events.len(), 3);
    for (ev, span) in info_events.iter().zip(invoke_spans.iter()) {
        assert_eq!(ev.parent_span_id, Some(span.id));
        assert_eq!(ev.field("outcome"), Some("ok"));
        assert!(ev.field("duration_millis").is_none());
    }

    for span in &captured.spans {
        for value in span.fields.values() {
            assert!(!value.contains("TELEMETRY_SECRET_SENTINEL_987654"));
        }
    }
    for ev in &captured.events {
        for value in ev.fields.values() {
            assert!(!value.contains("TELEMETRY_SECRET_SENTINEL_987654"));
        }
    }
} // telemetry_captures_secret_free_spans_and_completion_events_for_seal_open_and_erase

/// Covers: CR-07@v4, XA-10@v3, BRANCH-INVOKE-ZERO-START-TIMESTAMP-REFUSAL@v2, BRANCH-INVOKE-SEAL-CAPACITY-EXHAUSTED, BRANCH-INVOKE-SEAL-INNER-PORT-CRYPTO-OR-DEADLINE-FAILURE@v3
/// Contract: error outcomes emit WARN events carrying disposition and refusal_detail while omitting duration_millis, capacity exhaustion emits a setting-named "max_managed_key_slots" WARN event, and deadline expiry emits a setting-named "call_deadline_millis" WARN event.
/// Arrange: (1) a 1-slot adapter pre-filled with one sealed keyring secret, and (2) a 10ms-deadline adapter wired to a 25ms auto-stepping ClockPortSubstitute.
/// Act: arm telemetry_capture::capture::arm, trigger zero-timestamp refusal, managed key-slot capacity exhaustion, and call_deadline_millis expiry on a current-thread runtime, and finish capture.
/// Assert: WARN events record setting == "max_managed_key_slots", setting == "call_deadline_millis", and outcome error events carrying disposition ("value_refusal" / "pre_effect_failure"), refusal_detail, and no duration_millis field linked to their parent invoke spans.
#[test]
fn telemetry_captures_error_dispositions_and_setting_named_capacity_and_deadline_events() {
    // Arrange
    let cap_adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(make_full_scope_declaration(
                1,
                5_000,
                BTreeSet::from([
                    AtRestCipherOperation::Seal,
                    AtRestCipherOperation::Open,
                    AtRestCipherOperation::Erase,
                ]),
            )),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let seal_params = root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: seed_form,
    });
    let _ = run_current_thread_async(cap_adapter.invoke(
        seal_params.clone(),
        make_seal_payload(
            TEST_START_UNIX_MILLIS,
            make_secret_subject(seed_form, vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
            make_root_keyring_context(0x10),
            None,
        ),
    ))
    .expect("first Seal fills the single slot");

    let clock_decl = default_monotonic_clock_declaration();
    let slow_clock = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl),
        auto_step_millis: Some(25),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let entropy_sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(default_entropy_declaration()),
            handle_scope: None,
            initial_state: None,
        },
    ));
    let deadline_adapter = build_adapter_with_substitutes(
        make_full_scope_declaration(
            4,
            10,
            BTreeSet::from([
                AtRestCipherOperation::Seal,
                AtRestCipherOperation::Open,
                AtRestCipherOperation::Erase,
            ]),
        ),
        entropy_sub,
        slow_clock,
    );

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![ADAPTER_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    });
    run_current_thread_async(async {
        let _ = cap_adapter
            .invoke(
                seal_params.clone(),
                make_seal_payload(
                    0,
                    make_secret_subject(seed_form, vec![0x22_u8; AT_REST_AES_256_KEY_BYTES]),
                    make_root_keyring_context(0x11),
                    None,
                ),
            )
            .await
            .expect_err("zero timestamp refuses");
        let _ = cap_adapter
            .invoke(
                seal_params.clone(),
                make_seal_payload(
                    TEST_START_UNIX_MILLIS,
                    make_secret_subject(seed_form, vec![0x33_u8; AT_REST_AES_256_KEY_BYTES]),
                    make_root_keyring_context(0x12),
                    None,
                ),
            )
            .await
            .expect_err("capacity exhausted refuses");
        let _ = deadline_adapter
            .invoke(
                seal_params,
                make_seal_payload(
                    TEST_START_UNIX_MILLIS,
                    make_secret_subject(seed_form, vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
                    make_root_keyring_context(0x13),
                    None,
                ),
            )
            .await
            .expect_err("deadline exceeded refuses");
    });
    let captured = guard.finish();

    // Assert
    assert!(captured.events.iter().any(|ev| {
        ev.level == tracing::Level::WARN
            && ev.field("setting") == Some(Aes256GcmAtRestSettingsField::MaxManagedKeySlots.name())
            && ev.parent_span_id.is_some()
    }));
    assert!(captured.events.iter().any(|ev| {
        ev.level == tracing::Level::WARN
            && ev.field("setting") == Some(Aes256GcmAtRestSettingsField::CallDeadlineMillis.name())
            && ev.field("elapsed_millis").is_none()
            && ev.field("duration_millis").is_none()
            && ev.parent_span_id.is_some()
    }));
    assert!(captured.events.iter().any(|ev| {
        ev.level == tracing::Level::WARN
            && ev.field("outcome") == Some("error")
            && ev.field("disposition") == Some("value_refusal")
            && ev.field("duration_millis").is_none()
            && ev.parent_span_id.is_some()
            && ev
                .field("refusal_detail")
                .is_some_and(|d| d.contains("clock_timestamp"))
    }));
    assert!(captured.events.iter().any(|ev| {
        ev.level == tracing::Level::WARN
            && ev.field("outcome") == Some("error")
            && ev.field("disposition") == Some("pre_effect_failure")
            && ev.field("duration_millis").is_none()
            && ev.parent_span_id.is_some()
            && ev
                .field("refusal_detail")
                .is_some_and(|d| d.contains("managed_key_slot_capacity_exhausted"))
    }));
    assert!(captured.events.iter().any(|ev| {
        ev.level == tracing::Level::WARN
            && ev.field("outcome") == Some("error")
            && ev.field("disposition") == Some("pre_effect_failure")
            && ev.field("duration_millis").is_none()
            && ev.parent_span_id.is_some()
            && ev
                .field("refusal_detail")
                .is_some_and(|d| d.contains("call_deadline_exceeded"))
    }));
} // telemetry_captures_error_dispositions_and_setting_named_capacity_and_deadline_events
