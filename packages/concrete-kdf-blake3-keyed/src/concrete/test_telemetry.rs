//! Unit tests proving internal domain-customization/output-descriptor/output-builder refusals and
//! `telemetry_capture::capture` tracing span, parent-link, outcome-event, and secret-redaction
//! instrumentation.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use kdf_port::declaration::{
    KDF_OUTPUT_512_BYTES, KdfContextKind, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputKind, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, MAX_KDF_CONTEXT_BYTES, build_kdf_plan_params,
};
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectProtocolRefusalKind,
    KdfPreEffectProtocolRefusalParams, KdfUnconsumedInputs,
};
use kdf_port::port::{
    BoundedPublicTranscriptContextOverrides, IKdfPort, KdfContextInput, KdfInputOverrides,
    KdfInvocationEnvelope, KdfKeyInput, KdfPayloadOverrides, KdfPortParamsOverrides,
    build_bounded_public_transcript_context, build_kdf_input, build_kdf_payload,
    build_kdf_port_params,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::error::Blake3KeyedKdfFailureDetail;

use super::derive_ops::build_target_output;
use super::framing::{frame_domain_customization, frame_output_descriptor};
use super::{Blake3KeyedKdfConstructorParamsOverrides, build_blake3_keyed_kdf};

/// Covers: CR-05, BRANCH-DERIVE-RESUME-BY-KEY-REFUSED
/// Contract: IKdfPort::derive refuses ResumeByKey immediately with ValueRefusal, FamilyRefusal, KeyPayloadMismatch, Blake3Keyed attribution, exact stage_key, and empty unconsumed inputs.
/// Arrange: Blake3KeyedKdf, PublisherRoot KdfPortParams, and KdfInvocationEnvelope::ResumeByKey.
/// Act: invoke derive on the ResumeByKey payload.
/// Assert: returns Err(KdfError) equal to the whole expected pre_effect_protocol_refusal KdfError (ValueRefusal, Blake3Keyed, PublisherRoot, stage_key, KeyPayloadMismatch, and empty unconsumed inputs).
#[test]
fn derive_refuses_resume_by_key_immediately_with_key_payload_mismatch() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0xAB_u8; 32]),
        stage_identity_digest: Some([0xCD_u8; 64]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let params = build_kdf_port_params(KdfPortParamsOverrides::default());
    let payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::ResumeByKey),
    });
    let expected = KdfError::pre_effect_protocol_refusal(KdfPreEffectProtocolRefusalParams {
        disposition: KdfPreEffectDisposition::ValueRefusal,
        member: Some(KdfIdentifier::Blake3Keyed),
        domain_profile: Some(KdfDomainProfile::PublisherRoot),
        stage_key: Some(stage_key),
        refusal_kind: KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
        unconsumed_inputs: KdfUnconsumedInputs::empty(),
    });

    // Act
    let err = concrete
        .derive(params, payload)
        .expect_err("ResumeByKey must be refused");

    // Assert
    assert_eq!(err, expected);
} // derive_refuses_resume_by_key_immediately_with_key_payload_mismatch

/// Covers: CR-05, BRANCH-DERIVE-DOMAIN-OR-OUTPUT-CONSTRUCTION-OR-COMMIT-REFUSED
/// Contract: internal domain-customization framing, output-descriptor framing, and target output construction refuse out-of-bounds customization labels, out-of-bounds output widths, mismatched derived lengths, missing piece-group context bindings, and non-classical encapsulated-key target forms with exact secret-free Blake3KeyedKdfFailureDetail values.
/// Arrange: invalid empty customization slice, invalid 32-byte width against 64..=256 bounds, mismatched derived buffer for MultiUseSecret, missing piece-group binding for MultiUsePieceGroupKey, and non-classical MultiUseEncapsulatedKey target form.
/// Act: invoke frame_domain_customization, frame_output_descriptor, and build_target_output on each invalid input.
/// Assert: each helper returns its exact typed Blake3KeyedKdfFailureDetail without panicking.
#[test]
fn internal_framing_and_output_builders_refuse_invalid_domain_width_and_target_forms() {
    // Arrange
    let custom_err = frame_domain_customization(
        KdfOperationMode::DomainSeparatedDerivation,
        KdfDomainProfile::PublisherRoot,
        b"",
        1,
        256,
    );
    let width_err = frame_output_descriptor(
        KdfOutputWidthDescriptor::Bits256,
        KdfOutputKind::MultiUseSecret,
        64,
        256,
    );

    // Act
    let secret_mismatch_err = build_target_output(
        KdfDomainProfile::PublisherRoot,
        KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 64,
            },
        },
        KdfContextKind::BoundedPublicTranscript,
        None,
        zeroize::Zeroizing::new(vec![0xAA_u8; 32]),
    );
    let missing_binding_err = build_target_output(
        KdfDomainProfile::PublisherPieceGroupKey,
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        KdfContextKind::BoundedPublicTranscript,
        None,
        zeroize::Zeroizing::new(vec![0xBB_u8; 32]),
    );
    let encap_target_err = build_target_output(
        KdfDomainProfile::PublisherRoot,
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
        KdfContextKind::BoundedPublicTranscript,
        None,
        zeroize::Zeroizing::new(vec![0xCC_u8; 64]),
    );

    // Assert
    assert_eq!(
        custom_err,
        Err(Blake3KeyedKdfFailureDetail::CustomizationLabelInvalid {
            actual_bytes: 0,
            min_bytes: 1,
            max_bytes: 256,
        })
    );
    assert_eq!(
        width_err,
        Err(Blake3KeyedKdfFailureDetail::OutputWidthInvalid {
            requested_bytes: 32,
            expected_min_bytes: 64,
            expected_max_bytes: 256,
        })
    );
    assert_eq!(
        secret_mismatch_err.err(),
        Some(Blake3KeyedKdfFailureDetail::SecretBoundaryCustody {
            source: SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 64,
                actual_byte_length: 32,
            },
        })
    );
    assert_eq!(
        missing_binding_err.err(),
        Some(Blake3KeyedKdfFailureDetail::ContextKindRefused {
            context_kind: KdfContextKind::BoundedPublicTranscript,
        })
    );
    assert_eq!(
        encap_target_err.err(),
        Some(Blake3KeyedKdfFailureDetail::DomainProfileRefused {
            domain_profile: KdfDomainProfile::PublisherRoot,
        })
    );
} // internal_framing_and_output_builders_refuse_invalid_domain_width_and_target_forms

/// Covers: CR-05, CR-11, BRANCH-DERIVE-SECRET-OUTPUT-EMITTED, BRANCH-DERIVE-RESUME-BY-KEY-REFUSED, BRANCH-DERIVE-CONTEXT-OVER-CEILING-OR-MALFORMED-RECEIPT
/// Contract: every IKdfPort::derive call runs inside info_span!("concrete_kdf_blake3_keyed.derive") carrying exact hex run_key/stage_id and metadata fields, and emits a parent-linked structured secret-free outcome event for both derived and refused outcomes.
/// Arrange: armed telemetry_capture::capture targeting "concrete_kdf_blake3_keyed", a valid PublisherRoot payload carrying a sentinel secret key, a ResumeByKey payload, and an oversized transcript payload carrying a sentinel secret key.
/// Act: invoke derive across all three payloads under one armed CaptureGuard and finish capture.
/// Assert: three spans named "concrete_kdf_blake3_keyed.derive" with enter_count == 1 and exit_count == 1 carry exact 64-char run_key, 128-char stage_id, member_id == "blake3_keyed", scope_kind, operation_mode, domain_profile, and invocation_kind; three parent-linked events carry duration_nanos, exact derived/refused outcome fields, and zero sentinel secret bytes.
#[test]
fn derive_emits_required_tracing_span_and_secret_free_outcome_events() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0xAB_u8; 32]),
        stage_identity_digest: Some([0xCD_u8; 64]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let expected_run_key = "ab".repeat(32);
    let expected_stage_id = "cd".repeat(64);
    let plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default());
    let oversized_len = MAX_KDF_CONTEXT_BYTES.saturating_add(1_usize);
    let sentinel_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    };
    let ok_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                            secret_form: sentinel_form,
                        }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(sentinel_form),
                                secret_bytes: Some(b"SENTINEL_BLAKE3_SECRET_KEY_32BY!".to_vec()),
                            },
                        ))),
                    },
                ))),
                secondary_key: None,
                derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                    build_bounded_public_transcript_context(
                        BoundedPublicTranscriptContextOverrides {
                            transcript_bytes: Some(b"telemetry-ok".to_vec()),
                        },
                    ),
                )),
            },
        )))),
    });
    let resume_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::ResumeByKey),
    });
    let oversized_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                            secret_form: sentinel_form,
                        }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(sentinel_form),
                                secret_bytes: Some(b"SENTINEL_BLAKE3_SECRET_KEY_32BY!".to_vec()),
                            },
                        ))),
                    },
                ))),
                secondary_key: None,
                derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                    build_bounded_public_transcript_context(
                        BoundedPublicTranscriptContextOverrides {
                            transcript_bytes: Some(vec![0xEE_u8; oversized_len]),
                        },
                    ),
                )),
            },
        )))),
    });
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![String::from("concrete_kdf_blake3_keyed")]),
        max_records: Some(16),
    }));

    // Act
    let derived = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            ok_payload,
        )
        .expect("valid derivation must succeed");
    let _resume_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            resume_payload,
        )
        .expect_err("ResumeByKey must fail");
    let _oversized_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan),
            }),
            oversized_payload,
        )
        .expect_err("oversized transcript must fail");
    let captured = guard.finish();

    // Assert
    assert_eq!(derived.declared_output_byte_length(), KDF_OUTPUT_512_BYTES);
    assert_eq!(captured.spans.len(), 3_usize);
    assert_eq!(captured.events.len(), 3_usize);

    let expected_invocations = ["fresh", "resume_by_key", "fresh"];
    for (index, span) in captured.spans.iter().enumerate() {
        assert_eq!(span.name, "concrete_kdf_blake3_keyed.derive");
        assert_eq!(span.level, tracing::Level::INFO);
        assert_eq!(span.enter_count, 1_u64);
        assert_eq!(span.exit_count, 1_u64);
        assert_eq!(span.field("run_key"), Some(expected_run_key.as_str()));
        assert_eq!(span.field("stage_id"), Some(expected_stage_id.as_str()));
        assert_eq!(span.field("member_id"), Some("blake3_keyed"));
        assert_eq!(span.field("scope_kind"), Some("stage_execution"));
        assert_eq!(
            span.field("operation_mode"),
            Some("domain_separated_derivation")
        );
        assert_eq!(span.field("domain_profile"), Some("publisher_root"));
        assert_eq!(
            span.field("invocation_kind"),
            Some(expected_invocations[index])
        );
        for value in span.fields.values() {
            assert!(!value.contains("SENTINEL_BLAKE3"));
        }
    }

    let derived_event = &captured.events[0];
    assert_eq!(derived_event.parent_span_id, Some(captured.spans[0].id));
    assert_eq!(derived_event.field("outcome"), Some("derived"));
    assert_eq!(
        derived_event.field("output_kind"),
        Some("output_multi_use_secret")
    );
    assert_eq!(derived_event.field("output_bytes"), Some("64"));
    assert!(derived_event.field("output_form").is_some());
    assert!(derived_event.field("duration_nanos").is_some());

    let resume_event = &captured.events[1];
    assert_eq!(resume_event.parent_span_id, Some(captured.spans[1].id));
    assert_eq!(resume_event.field("outcome"), Some("refused"));
    assert_eq!(resume_event.field("disposition"), Some("value_refusal"));
    assert_eq!(resume_event.field("cause_kind"), Some("family_refusal"));
    assert_eq!(
        resume_event.field("refusal_kind"),
        Some("key_payload_mismatch")
    );
    assert!(resume_event.field("refusal_detail").is_some());
    assert_eq!(resume_event.field("unconsumed_single_use_count"), Some("0"));
    assert!(resume_event.field("duration_nanos").is_some());

    let oversized_event = &captured.events[2];
    assert_eq!(oversized_event.parent_span_id, Some(captured.spans[2].id));
    assert_eq!(oversized_event.field("outcome"), Some("refused"));
    assert_eq!(oversized_event.field("disposition"), Some("value_refusal"));
    assert_eq!(
        oversized_event.field("cause_kind"),
        Some("opaque_member_source")
    );
    assert_eq!(oversized_event.field("refusal_kind"), None);
    assert_eq!(
        oversized_event.field("refusal_detail"),
        Some("derivation_context_oversized")
    );
    assert_eq!(
        oversized_event.field("unconsumed_single_use_count"),
        Some("1")
    );
    assert!(oversized_event.field("duration_nanos").is_some());

    for event in &captured.events {
        for value in event.fields.values() {
            assert!(!value.contains("SENTINEL_BLAKE3"));
        }
    }
} // derive_emits_required_tracing_span_and_secret_free_outcome_events
