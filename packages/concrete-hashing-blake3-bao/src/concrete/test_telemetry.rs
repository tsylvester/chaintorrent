//! Telemetry instrumentation verification tests capturing `tracing` spans and events exclusively
//! through [`telemetry_capture::capture`] for [`super`].

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingInput, HashingSecurityTier, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
};

use super::test::{
    build_test_member, make_byte_input, make_secret_single_use_input, make_verification_secret,
    test_idempotency_key,
};
use super::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
};

fn arm_concrete_telemetry() -> telemetry_capture::capture::CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec!["concrete_hashing_blake3_bao::concrete".to_owned()],
        max_records: 64,
    })
}

/// Covers: CR-02, BRANCH-CONSTRUCT-BLAKE3-BAO-HASHING
/// Contract: construct_blake3_bao_hashing emits a secret-free DEBUG span and DEBUG outcome event carrying blake3_bao, blake3_bao_1k, and classical_128 metadata.
/// Arrange: armed telemetry_capture::capture targeting concrete_hashing_blake3_bao::concrete and admitted Blake3BaoSettings.
/// Act: invoke construct_blake3_bao_hashing and finish the telemetry capture guard.
/// Assert: recorded spans include one DEBUG span with blake3_bao/blake3_bao_1k/classical_128 fields entered/exited once and one DEBUG event parented to that span.
#[test]
fn construct_blake3_bao_hashing_emits_debug_span_and_outcome_event() {
    // Arrange
    let settings = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )
    .expect("admitted settings")
    .settings;
    let guard = arm_concrete_telemetry();

    // Act
    let _ = construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload { settings },
    )
    .expect("construction succeeds");
    let captured = guard.finish();

    // Assert
    assert_eq!(captured.spans.len(), 1);
    let span = &captured.spans[0];
    assert_eq!(span.level, tracing::Level::DEBUG);
    assert_eq!(span.field("member"), Some("blake3_bao"));
    assert_eq!(span.field("commitment_scheme"), Some("blake3_bao_1k"));
    assert_eq!(span.field("security_tier"), Some("classical_128"));
    assert_eq!(span.enter_count, 1);
    assert_eq!(span.exit_count, 1);

    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.level, tracing::Level::DEBUG);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(event.field("member"), Some("blake3_bao"));
    assert_eq!(event.field("commitment_scheme"), Some("blake3_bao_1k"));
    assert_eq!(event.field("security_tier"), Some("classical_128"));
} // construct_blake3_bao_hashing_emits_debug_span_and_outcome_event

/// Covers: CR-02, CR-11, BRANCH-INVOKE-COMMIT-MERKLE-SUCCESS, BRANCH-INVOKE-DIGEST-BYTES64-SUCCESS, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-MEMBER-REFUSAL, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-FORM-REFUSAL
/// Contract: IHashingPort::invoke enters concrete_hashing_blake3_bao.invoke carrying run_key, stage_id, member_id, operation_kind, and invocation_kind, emits INFO completion events on Ok and WARN failure events on Err with duration_micros and closed metadata, and never logs secret, single-use, verification-secret, or payload sentinel bytes.
/// Arrange: constructed Blake3Bao member, StageIdempotencyKey, sentinel-bearing keyed plaintext commit, sentinel-bearing confidential single-use refusal, and structural form refusal.
/// Act: arm telemetry_capture::capture, invoke success and failure paths, and finish capture.
/// Assert: every span carries exact correlation/member/operation/invocation fields, INFO and WARN events carry expected metadata and parent_span_id, and zero sentinel bytes appear in any span or event field.
#[test]
fn invoke_emits_required_span_ok_warn_events_and_redacts_all_secrets() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let expected_run_key = "1a".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "2b".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );

    let payload_sentinel = "PAYLOAD_SENTINEL_MARKER_01";
    let key_sentinel = "VERIFY_SECRET_SENTINEL_32_BYTES!";
    let su_sentinel = "SINGLE_USE_SECRET_SENTINEL_BYTES";

    let pt_input = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        128,
        payload_sentinel.as_bytes().to_vec(),
    );
    let verify_sec = make_verification_secret(
        CommitmentSchemeId::Blake3Bao1k,
        MerkleCodecKind::FieldFrame,
        key_sentinel.as_bytes().to_vec(),
    );
    let su_input = make_secret_single_use_input(su_sentinel.as_bytes().to_vec());
    let uncustomized = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("tag");

    let guard = arm_concrete_telemetry();

    // Act 1: Success keyed CommitMerkle
    let _ = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: pt_input,
                    verification_secret: Some(verify_sec),
                }),
            },
        )
        .expect("keyed commit succeeds");

    // Act 2: Member refusal with unconsumed SingleUseWrapper (ConfidentialSourcePublicOutput)
    let conf_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: uncustomized,
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(su_input),
                }),
            },
        )
        .expect_err("confidential source with public output refused");
    assert_eq!(conf_err.into_unconsumed_single_use_inputs().len(), 1);

    // Act 3: ResumeByKey refusal
    let _ = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AuditCustodyResponse,
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::ResumeByKey,
            },
        )
        .expect_err("ResumeByKey refused");

    // Act 4: Structural form refusal (ByteInputRoleMismatch)
    let bad_role = make_byte_input(HashingByteInputRole::DomainMessage, 64, b"bad".to_vec());
    let _ = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: bad_role,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("ByteInputRoleMismatch refused");

    let captured = guard.finish();

    // Assert spans and events
    assert_eq!(captured.spans.len(), 4);
    assert_eq!(captured.events.len(), 4);

    for span in &captured.spans {
        assert_eq!(span.name, "concrete_hashing_blake3_bao.invoke");
        assert_eq!(span.level, tracing::Level::INFO);
        assert_eq!(span.field("run_key"), Some(expected_run_key.as_str()));
        assert_eq!(span.field("stage_id"), Some(expected_stage_id.as_str()));
        assert_eq!(span.field("member_id"), Some("blake3_bao"));
        assert_eq!(span.enter_count, 1);
        assert_eq!(span.exit_count, 1);
    }
    assert_eq!(
        captured.spans[0].field("operation_kind"),
        Some("commit_merkle")
    );
    assert_eq!(captured.spans[0].field("invocation_kind"), Some("fresh"));
    assert_eq!(
        captured.spans[2].field("invocation_kind"),
        Some("resume_by_key")
    );

    // Event 0: Ok INFO event
    let ok_ev = &captured.events[0];
    assert_eq!(ok_ev.level, tracing::Level::INFO);
    assert_eq!(ok_ev.parent_span_id, Some(captured.spans[0].id));
    assert_eq!(ok_ev.field("outcome"), Some("ok"));
    assert!(ok_ev.field("duration_micros").is_some());
    assert_eq!(ok_ev.field("operation_kind"), Some("commit_merkle"));
    assert_eq!(ok_ev.field("output_form_kind"), Some("stage_output"));
    assert!(ok_ev.field("stage_output_form").is_some());

    // Event 1: Member refusal WARN event with 1 unconsumed single-use input
    let conf_ev = &captured.events[1];
    assert_eq!(conf_ev.level, tracing::Level::WARN);
    assert_eq!(conf_ev.parent_span_id, Some(captured.spans[1].id));
    assert_eq!(conf_ev.field("outcome"), Some("err"));
    assert!(conf_ev.field("duration_micros").is_some());
    assert_eq!(conf_ev.field("disposition"), Some("value_refusal"));
    assert_eq!(conf_ev.field("cause_kind"), Some("member_source"));
    assert_eq!(conf_ev.field("member_id"), Some("blake3_bao"));
    assert_eq!(conf_ev.field("unconsumed_single_use_count"), Some("1"));
    assert_eq!(
        conf_ev.field("error_kind"),
        Some("confidential_source_public_output")
    );

    // Event 3: Structural refusal WARN event carrying closed receipt-refusal metadata
    let form_ev = &captured.events[3];
    assert_eq!(form_ev.level, tracing::Level::WARN);
    assert_eq!(form_ev.parent_span_id, Some(captured.spans[3].id));
    assert_eq!(form_ev.field("disposition"), Some("value_refusal"));
    assert_eq!(form_ev.field("cause_kind"), Some("refusal_detail"));
    assert_eq!(form_ev.field("refusal_slot_kind"), Some("input_slot"));
    assert_eq!(form_ev.field("refusal_slot_target"), Some("payload_bytes"));
    assert_eq!(form_ev.field("received_form_kind"), Some("byte_input"));

    // Secret-free verification across EVERY recorded span and event field
    let sentinels = [
        payload_sentinel,
        key_sentinel,
        su_sentinel,
        "SECRET",
        "SENTINEL",
    ];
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

    // Confirm secret-output DigestBytes64 also emits secret-free INFO telemetry
    let su_ok = make_secret_single_use_input(su_sentinel.as_bytes().to_vec());
    let guard2 = arm_concrete_telemetry();
    let _ = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: HashingDomainTag::try_new(HashingDomainTagConstructorParams {
                        customization_mode: HashingCustomizationMode::Uncustomized,
                        tag_bytes: Vec::new(),
                    })
                    .expect("tag"),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(su_ok),
                }),
            },
        )
        .expect("secret digest succeeds");
    let captured2 = guard2.finish();
    assert_eq!(captured2.events.len(), 1);
    assert_eq!(captured2.events[0].level, tracing::Level::INFO);
    for value in captured2.events[0].fields.values() {
        assert!(!value.contains(su_sentinel));
    }
} // invoke_emits_required_span_ok_warn_events_and_redacts_all_secrets
