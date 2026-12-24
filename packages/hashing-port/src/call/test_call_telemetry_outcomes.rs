//! Unit tests proving [`super::call_hashing`] `"hashing_port.call"` `tracing::info_span!` and secret-free structured
//! `tracing::info!` and `tracing::warn!` outcome telemetry across dispatch success, surfaced member/refusal errors, and
//! emitted output-form mismatch refusal via [`telemetry_capture::capture::arm`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleOutboardForm, MerkleRootForm};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, RecordedEvent, arm};
use tracing::Level;

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingDigestSourceInput, HashingIdentifier, HashingInput,
    HashingOperationKind, HashingOutputForm, HashingOutputOverrides, HashingSecurityTier,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSingleUseInputView,
    HashingStagePlanParams, build_hashing_domain_tag, build_hashing_member_declaration,
    build_hashing_output, build_hashing_single_use_input_product,
};
use crate::error::{
    HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
    HashingPostCustodyDisposition, HashingReceiptSlot, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail, HashingRefusalDetail, HashingSlotForm,
};
use crate::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortPayloadOverrides,
    HashingPortReturn, IHashingPort, SharedHashingPort, build_hashing_port_payload,
};

use super::test_call_dispatch::FixedOutcomePort;
use super::test_reference_port::ReferenceTestHashingPort;
use super::{
    HashingCallDepsOverrides, HashingCallMemberOverrides, HashingCallParamsOverrides,
    build_hashing_call_deps, build_hashing_call_member, build_hashing_call_params, call_hashing,
};

fn assert_hashing_call_span_and_event<'a>(
    captured: &'a CapturedTelemetry,
    expected_run_key: &str,
    expected_stage_id: &str,
    expected_member_id: &str,
    expected_operation_kind: &str,
    expected_invocation_kind: &str,
) -> &'a RecordedEvent {
    assert_eq!(captured.spans.len(), 1);
    let span = &captured.spans[0];
    assert_eq!(span.name, "hashing_port.call");
    assert_eq!(span.level, Level::INFO);
    assert!(
        span.target == "hashing_port::call" || span.target.starts_with("hashing_port::call::"),
        "unexpected span target: {}",
        span.target
    );
    assert_eq!(span.parent_span_id, None);
    assert_eq!(span.enter_count, 1);
    assert_eq!(span.exit_count, 1);
    for (key, expected_val) in [
        ("run_key", expected_run_key),
        ("stage_id", expected_stage_id),
        ("member_id", expected_member_id),
        ("operation_kind", expected_operation_kind),
        ("invocation_kind", expected_invocation_kind),
    ] {
        assert_eq!(
            span.field(key),
            Some(expected_val),
            "span field mismatch on {key}"
        );
    }
    assert_eq!(span.fields.len(), 5);

    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert!(
        event.target == "hashing_port::call" || event.target.starts_with("hashing_port::call::"),
        "unexpected event target: {}",
        event.target
    );
    assert_eq!(event.parent_span_id, Some(span.id));
    assert!(
        event
            .field("duration_micros")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some(),
        "event must record numeric duration_micros"
    );
    event
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SecretBearingMemberError(&'static str);

impl Display for SecretBearingMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "opaque_member_failure({})", self.0)
    }
}

impl std::error::Error for SecretBearingMemberError {}

struct QueuedErrorPort {
    next_error: Mutex<Option<HashingError>>,
}

impl IHashingPort for QueuedErrorPort {
    fn invoke(&self, _params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        let mut guard = self.next_error.lock().expect("queued error mutex");
        if let Some(err) = guard.take() {
            return Err(err);
        }
        Err(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(SecretBearingMemberError("OPAQUE_MEMBER_SECRET_MARKER")),
                unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
            },
        }))
    }
}

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CALL-DISPATCH-SUCCESS@v2
/// Contract: call_hashing enters the "hashing_port.call" info_span carrying (run_key, stage_id, member_id, operation_kind, invocation_kind) and emits a secret-free structured tracing::info! completion event on Ok(output) carrying duration_micros, operation_kind, output_form_kind, and the closed HashingSlotForm::StageOutput(output.form()) descriptor summary without leaking raw secret or single-use bytes.
/// Arrange: CtMerkle ReferenceTestHashingPort, InnerFamilyCall StageIdempotencyKey (0xAB correlation_id, 0xCD stage_identity_digest), and a confidential single-use DigestBytes64 call carrying ASCII secret "TOP_SECRET_SU_PAYLOAD_01".
/// Act: arm telemetry_capture::capture::arm (targets ["hashing_port::call"], max_records 8), invoke call_hashing, and finish the CaptureGuard.
/// Assert: call returns Ok(output), CapturedTelemetry holds one "hashing_port.call" INFO span entered and exited once with lowercase-hex run_key and stage_id, and one child INFO event recording outcome "ok", duration_micros, operation_kind "digest_bytes64", output_form_kind "stage_output", and exact HashingSlotForm::StageOutput(output.form()) summary with zero raw secret bytes.
#[test]
fn call_hashing_emits_secret_free_info_span_and_completion_event_on_dispatch_success() {
    // Arrange
    let ct_decl = build_hashing_member_declaration(Default::default());
    let ct_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: ct_decl.clone(),
    });
    let deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(
                ct_port,
                HashingCallMemberOverrides {
                    declaration: Some(ct_decl),
                },
            ),
        )])),
    });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: None,
    });
    let su_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 24,
    };
    let su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: su_secret_form,
    };
    let su_wrap = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"TOP_SECRET_SU_PAYLOAD_01".to_vec()),
            },
        ))),
    });
    let su_prod = build_hashing_single_use_input_product(
        HashingSingleUseInputProductConstructorParamsOverrides {
            form: Some(crate::declaration::HashingSingleUseInputForm {
                single_use_form: su_form,
            }),
            view: Some(HashingSingleUseInputView {
                single_use_input: su_wrap,
            }),
        },
    );
    let params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: build_hashing_domain_tag(Default::default()),
            secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
            }),
        }),
    });
    let payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
            },
        )),
    });
    let expected_run_key = "ab".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "inner_family_call:{}",
        "cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec!["hashing_port::call".to_owned()],
        max_records: 8_usize,
    });
    let output = call_hashing(&deps, params, payload)
        .expect("accepted confidential single-use DigestBytes64 succeeds");
    let captured = guard.finish();

    // Assert
    let expected_output_summary = HashingSlotForm::StageOutput(output.form()).to_string();
    let event = assert_hashing_call_span_and_event(
        &captured,
        &expected_run_key,
        &expected_stage_id,
        "ct_merkle",
        "digest_bytes64",
        "fresh",
    );
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.fields.len(), 5);
    for (k, v) in [
        ("outcome", "ok"),
        ("operation_kind", "digest_bytes64"),
        ("output_form_kind", "stage_output"),
        ("output_form", expected_output_summary.as_str()),
    ] {
        assert_eq!(event.field(k), Some(v), "info field {k}");
    }
    for val in captured.spans[0]
        .fields
        .values()
        .chain(event.fields.values())
    {
        assert!(!val.contains("TOP_SECRET_SU_PAYLOAD_01"));
    }
} // call_hashing_emits_secret_free_info_span_and_completion_event_on_dispatch_success

struct RefusalTelemetryCase {
    queued_err: HashingError,
    expected_err: HashingError,
    expected_disposition: &'static str,
    expected_refusal_detail: &'static str,
    expected_replayed_version: Option<&'static str>,
    expected_replayed_outcome_kind: Option<&'static str>,
}

struct RefusalTelemetryOutcome {
    surfaced_err: HashingError,
    expected_err: HashingError,
    captured: CapturedTelemetry,
    expected_disposition: &'static str,
    expected_refusal_detail: &'static str,
    expected_replayed_version: Option<&'static str>,
    expected_replayed_outcome_kind: Option<&'static str>,
}

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CALL-MEMBER-ERROR-SURFACED@v2
/// Contract: call_hashing emits a secret-free structured tracing::warn! event on surfaced port errors without dumping opaque MemberSource error strings and records canonical metadata across ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput refusal details.
/// Arrange: QueuedErrorPort wired under CtMerkle, one default opaque MemberSource call carrying "OPAQUE_MEMBER_SECRET_MARKER", and four queued family-level RefusalDetail errors (ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput).
/// Act: arm telemetry_capture::capture::arm (targets ["hashing_port::call"], max_records 8) around each of the five error origins, finishing each CaptureGuard before arming the next.
/// Assert: every surfaced error equals its whole expected HashingError, opaque MemberSource downcasts by reference to SecretBearingMemberError("OPAQUE_MEMBER_SECRET_MARKER") while its WARN event records cause_kind "member_source" and cause_member_id "ct_merkle" with zero "OPAQUE_MEMBER_SECRET_MARKER" leakage, and the four RefusalDetail events record their canonical refusal_detail, replayed_record_version "v1", and replayed_outcome_kind "observed_service_settlement".
#[test]
fn call_hashing_emits_secret_free_warn_telemetry_across_member_source_and_refusal_details() {
    // Arrange
    let queued = Arc::new(QueuedErrorPort {
        next_error: Mutex::new(None),
    });
    let cloned_queued: Arc<QueuedErrorPort> = Arc::clone(&queued);
    let port: SharedHashingPort = cloned_queued;
    let deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(port, Default::default()),
        )])),
    });
    let expected_run_key = "11".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "22".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );
    let expected_member_source = SecretBearingMemberError("OPAQUE_MEMBER_SECRET_MARKER");
    let expected_member_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(expected_member_source),
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    let observed_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(Default::default()),
            )),
            ..Default::default()
        });
    let refusal_cases = [
        RefusalTelemetryCase {
            queued_err: HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::ReplayedSettlement {
                    disposition: HashingDisposition::SettledPostEffectFailure,
                    outcome: observed_envelope.clone(),
                },
            }),
            expected_err: HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::ReplayedSettlement {
                    disposition: HashingDisposition::SettledPostEffectFailure,
                    outcome: observed_envelope,
                },
            }),
            expected_disposition: "settled_post_effect_failure",
            expected_refusal_detail: "replayed_failure",
            expected_replayed_version: Some("v1"),
            expected_replayed_outcome_kind: Some("observed_service_settlement"),
        },
        RefusalTelemetryCase {
            queued_err: HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectRefusal {
                    disposition: HashingRecoverableDisposition::PreEffectFailure,
                    detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                    unconsumed_single_use_inputs: Vec::new(),
                },
            }),
            expected_err: HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectRefusal {
                    disposition: HashingRecoverableDisposition::PreEffectFailure,
                    detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                    unconsumed_single_use_inputs: Vec::new(),
                },
            }),
            expected_disposition: "pre_effect_failure",
            expected_refusal_detail: "live_lease_conflict",
            expected_replayed_version: None,
            expected_replayed_outcome_kind: None,
        },
        RefusalTelemetryCase {
            queued_err: HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectRefusal {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    detail: HashingRecoverableRefusalDetail::KeyPayloadMismatch,
                    unconsumed_single_use_inputs: Vec::new(),
                },
            }),
            expected_err: HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectRefusal {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    detail: HashingRecoverableRefusalDetail::KeyPayloadMismatch,
                    unconsumed_single_use_inputs: Vec::new(),
                },
            }),
            expected_disposition: "value_refusal",
            expected_refusal_detail: "key_payload_mismatch",
            expected_replayed_version: None,
            expected_replayed_outcome_kind: None,
        },
        RefusalTelemetryCase {
            queued_err: HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PostCustodyRefusal {
                    disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                    detail: HashingRefusalDetail::AlreadyClaimedSingleUseOutput,
                },
            }),
            expected_err: HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PostCustodyRefusal {
                    disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                    detail: HashingRefusalDetail::AlreadyClaimedSingleUseOutput,
                },
            }),
            expected_disposition: "ambiguous_in_flight_failure",
            expected_refusal_detail: "already_claimed_single_use_output",
            expected_replayed_version: None,
            expected_replayed_outcome_kind: None,
        },
    ];

    // Act
    let member_guard = arm(ArmCaptureParams {
        targets: vec!["hashing_port::call".to_owned()],
        max_records: 8_usize,
    });
    let member_err = call_hashing(
        &deps,
        build_hashing_call_params(Default::default()),
        build_hashing_port_payload(Default::default()),
    )
    .expect_err("opaque member error must surface");
    let member_captured = member_guard.finish();

    let mut refusal_outcomes = Vec::with_capacity(refusal_cases.len());
    for case in refusal_cases {
        *queued.next_error.lock().expect("queued mutex") = Some(case.queued_err);
        let guard = arm(ArmCaptureParams {
            targets: vec!["hashing_port::call".to_owned()],
            max_records: 8_usize,
        });
        let surfaced_err = call_hashing(
            &deps,
            build_hashing_call_params(Default::default()),
            build_hashing_port_payload(Default::default()),
        )
        .expect_err("queued refusal error must surface");
        let captured = guard.finish();
        refusal_outcomes.push(RefusalTelemetryOutcome {
            surfaced_err,
            expected_err: case.expected_err,
            captured,
            expected_disposition: case.expected_disposition,
            expected_refusal_detail: case.expected_refusal_detail,
            expected_replayed_version: case.expected_replayed_version,
            expected_replayed_outcome_kind: case.expected_replayed_outcome_kind,
        });
    }

    // Assert
    assert_eq!(member_err, expected_member_err);
    assert_eq!(
        member_err.downcast_member_source::<SecretBearingMemberError>(),
        Some(&expected_member_source)
    );
    let member_ev = assert_hashing_call_span_and_event(
        &member_captured,
        &expected_run_key,
        &expected_stage_id,
        "ct_merkle",
        "commit_merkle",
        "fresh",
    );
    assert_eq!(member_ev.level, Level::WARN);
    for (k, v) in [
        ("cause_kind", "member_source"),
        ("cause_member_id", "ct_merkle"),
    ] {
        assert_eq!(member_ev.field(k), Some(v));
    }
    assert_eq!(member_ev.field("refusal_detail"), None);
    for val in member_captured.spans[0]
        .fields
        .values()
        .chain(member_ev.fields.values())
    {
        assert!(!val.contains("OPAQUE_MEMBER_SECRET_MARKER"));
    }

    for outcome in refusal_outcomes {
        assert_eq!(outcome.surfaced_err, outcome.expected_err);
        let ev = assert_hashing_call_span_and_event(
            &outcome.captured,
            &expected_run_key,
            &expected_stage_id,
            "ct_merkle",
            "commit_merkle",
            "fresh",
        );
        assert_eq!(ev.level, Level::WARN);
        for (k, v) in [
            ("disposition", Some(outcome.expected_disposition)),
            ("cause_kind", Some("refusal_detail")),
            ("refusal_detail", Some(outcome.expected_refusal_detail)),
            ("replayed_record_version", outcome.expected_replayed_version),
            (
                "replayed_outcome_kind",
                outcome.expected_replayed_outcome_kind,
            ),
        ] {
            assert_eq!(ev.field(k), v);
        }
    }
} // call_hashing_emits_secret_free_warn_telemetry_across_member_source_and_refusal_details

/// Covers: CR-02@v3, BRANCH-CALL-OUTPUT-FORM-MISMATCH-REFUSAL@v2
/// Contract: call_hashing emits a structured tracing::warn! event inside "hashing_port.call" carrying expected_form_kind "stage_output", expected_form summary, received_form_kind "stage_output", and received_form summary on StageOutputEnvelope when emitted output.form() diverges from expected_output_form.
/// Arrange: CtMerkle FixedOutcomePort emitting outboard None on a CommitMerkle stage requesting emit_outboard true.
/// Act: arm telemetry_capture::capture::arm (targets ["hashing_port::call"], max_records 8), invoke call_hashing, and finish the CaptureGuard.
/// Assert: returns whole-equal StageOutputEnvelope(CommitMerkle) ReceiptFormRefusal ValueRefusal error and CapturedTelemetry holds one child WARN event recording refusal_slot_kind "stage_output_envelope", refusal_slot_target "commit_merkle", expected_form_kind "stage_output", expected_form, received_form_kind "stage_output", and received_form.
#[test]
fn call_hashing_emits_warn_event_with_expected_and_received_stage_output_forms_on_mismatch() {
    // Arrange
    let mismatched_output = build_hashing_output(HashingOutputOverrides::default());
    let received_form = mismatched_output.form();
    let received_summary = HashingSlotForm::StageOutput(received_form).to_string();
    let expected_form = HashingOutputForm::CommitMerkle {
        root: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        outboard: Some(MerkleOutboardForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
    };
    let expected_summary = HashingSlotForm::StageOutput(expected_form).to_string();
    let expected_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::StageOutputEnvelope(HashingOperationKind::CommitMerkle),
                expected_form: Some(HashingSlotForm::StageOutput(expected_form)),
                received_form: HashingSlotForm::StageOutput(received_form),
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    let port: SharedHashingPort = Arc::new(FixedOutcomePort {
        output: Some(mismatched_output),
        member_identifier: HashingIdentifier::CtMerkle,
        error_code: 0,
    });
    let deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(port, Default::default()),
        )])),
    });
    let expected_run_key = "11".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "22".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec!["hashing_port::call".to_owned()],
        max_records: 8_usize,
    });
    let err = call_hashing(
        &deps,
        build_hashing_call_params(Default::default()),
        build_hashing_port_payload(Default::default()),
    )
    .expect_err("divergent output form must fail");
    let captured = guard.finish();

    // Assert
    assert_eq!(err, expected_err);
    let ev = assert_hashing_call_span_and_event(
        &captured,
        &expected_run_key,
        &expected_stage_id,
        "ct_merkle",
        "commit_merkle",
        "fresh",
    );
    assert_eq!(ev.level, Level::WARN);
    for (k, v) in [
        ("outcome", "err"),
        ("disposition", "value_refusal"),
        ("cause_kind", "refusal_detail"),
        ("refusal_detail", "receipt_form_refusal"),
        ("refusal_slot_kind", "stage_output_envelope"),
        ("refusal_slot_target", "commit_merkle"),
        ("expected_form_kind", "stage_output"),
        ("expected_form", expected_summary.as_str()),
        ("received_form_kind", "stage_output"),
        ("received_form", received_summary.as_str()),
    ] {
        assert_eq!(ev.field(k), Some(v), "mismatch field {k}");
    }
} // call_hashing_emits_warn_event_with_expected_and_received_stage_output_forms_on_mismatch
