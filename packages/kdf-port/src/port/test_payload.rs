//! Unit tests for `KdfInput`, `KdfInvocationEnvelope`, and `KdfPayload` slot-form inspection, single-use occupancy, pre-effect recovery, secret-free diagnostics, and `test-support` equality.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product,
};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KdfContextFormDescriptor, KdfKeyInputFormDescriptor, KdfSlotForms,
};
use crate::error::{KdfUnconsumedInputs, KdfUnconsumedKeyInput};

use super::{
    BoundedPublicTranscriptContextOverrides, KdfContextInput, KdfInputOverrides,
    KdfInvocationEnvelope, KdfInvocationKind, KdfKeyInput, KdfPayloadOverrides,
    build_bounded_public_transcript_context, build_kdf_input, build_kdf_payload,
};

/// Covers: CR-05@v2, CR-11, BRANCH-INPUT-AND-PAYLOAD-FRESH-INSPECTION-AND-RECOVERY
/// Contract: KdfInput, KdfInvocationEnvelope::Fresh, and KdfPayload inspect slot_forms and single-use occupancy (0, 1, or 2) without consuming single-use keys, and extract KdfUnconsumedInputs losslessly by move on into_unconsumed_inputs.
/// Arrange: KdfInput and Fresh KdfPayload instances covering 0 single-use keys (multi-use primary, None secondary), 1 single-use key (single-use primary or single-use secondary), and 2 single-use keys (both primary and secondary single-use).
/// Act: evaluate slot_forms, has_secondary_key, has_single_use_keys, single_use_key_count, envelope/payload projections, and into_unconsumed_inputs.
/// Assert: borrow counts equal 0, 1, 1, and 2, slot_forms match declared descriptors, Fresh reports is_fresh == true and Some(&input), and into_unconsumed_inputs recovers exact single-use wrappers while dropping multi-use keys.
#[test]
fn input_and_payload_fresh_inspect_slot_forms_occupancy_and_recover_unconsumed_inputs() {
    // Arrange
    let zero_su_input = build_kdf_input(KdfInputOverrides::default());
    let primary_su_input = build_kdf_input(KdfInputOverrides {
        primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        ))),
        ..KdfInputOverrides::default()
    });
    let secondary_su_input = build_kdf_input(KdfInputOverrides {
        secondary_key: Some(Some(KdfKeyInput::SingleUseEncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ),
        ))),
        ..KdfInputOverrides::default()
    });
    let primary_single_use_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        },
    };
    let expected_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let dual_su_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(expected_stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(primary_single_use_form),
                        material: None,
                    },
                ))),
                secondary_key: Some(Some(KdfKeyInput::SingleUseEncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
                            view: None,
                        },
                    ),
                ))),
                derivation_context: None,
            },
        )))),
    });
    let expected_dual_recovered = KdfUnconsumedInputs {
        primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(primary_single_use_form),
                material: None,
            }),
        )),
        secondary_key: Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
                    view: None,
                },
            ),
        )),
    };
    let expected_forms = KdfSlotForms {
        primary_key: KdfKeyInputFormDescriptor::SingleUseSecret {
            single_use_form: primary_single_use_form,
        },
        secondary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
        }),
        derivation_context: KdfContextFormDescriptor::BoundedPublicTranscript,
    };

    // Act
    let zero_summary = (
        zero_su_input.has_secondary_key(),
        zero_su_input.has_single_use_keys(),
        zero_su_input.single_use_key_count(),
        zero_su_input.into_unconsumed_inputs(),
    );
    let primary_summary = (
        primary_su_input.has_secondary_key(),
        primary_su_input.has_single_use_keys(),
        primary_su_input.single_use_key_count(),
        primary_su_input.into_unconsumed_inputs().count(),
    );
    let secondary_has_sec = secondary_su_input.has_secondary_key();
    let secondary_has_su = secondary_su_input.has_single_use_keys();
    let secondary_count = secondary_su_input.single_use_key_count();
    let secondary_recovered = secondary_su_input.into_unconsumed_inputs();

    let dual_stage_key = *dual_su_payload.stage_key();
    let dual_invocation_kind = dual_su_payload.invocation_kind();
    let dual_envelope_kind = dual_su_payload.envelope.kind();
    let dual_is_fresh = dual_su_payload.envelope.is_fresh();
    let borrowed_input = dual_su_payload
        .input()
        .expect("Fresh payload borrows KdfInput");
    let envelope_matches_payload_input = dual_su_payload.envelope.input() == Some(borrowed_input);
    let dual_has_secondary = borrowed_input.has_secondary_key();
    let dual_has_su = borrowed_input.has_single_use_keys();
    let dual_su_count = borrowed_input.single_use_key_count();
    let payload_slot_forms = dual_su_payload.slot_forms();
    let envelope_slot_forms = dual_su_payload.envelope.slot_forms();
    let dual_recovered = dual_su_payload.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        zero_summary,
        (false, false, 0_usize, KdfUnconsumedInputs::empty())
    );
    assert_eq!(primary_summary, (false, true, 1_usize, 1_usize));
    assert!(secondary_has_sec);
    assert!(secondary_has_su);
    assert_eq!(secondary_count, 1_usize);
    assert!(secondary_recovered.primary_key.is_none());
    assert!(secondary_recovered.secondary_key.is_some());

    assert_eq!(dual_stage_key, expected_stage_key);
    assert_eq!(dual_invocation_kind, KdfInvocationKind::Fresh);
    assert_eq!(dual_envelope_kind, KdfInvocationKind::Fresh);
    assert!(dual_is_fresh);
    assert!(envelope_matches_payload_input);
    assert!(dual_has_secondary);
    assert!(dual_has_su);
    assert_eq!(dual_su_count, 2_usize);
    assert_eq!(payload_slot_forms, Some(expected_forms));
    assert_eq!(envelope_slot_forms, Some(expected_forms));
    assert_eq!(dual_recovered, expected_dual_recovered);
} // input_and_payload_fresh_inspect_slot_forms_occupancy_and_recover_unconsumed_inputs

/// Covers: CR-05@v2, BRANCH-INVOCATION-AND-PAYLOAD-RESUME-BY-KEY
/// Contract: KdfInvocationEnvelope::ResumeByKey and a ResumeByKey KdfPayload report KdfInvocationKind::ResumeByKey, is_fresh == false, None for input and slot_forms, preserve &stage_key, and return empty KdfUnconsumedInputs.
/// Arrange: KdfInvocationEnvelope::ResumeByKey standalone and wrapped in a KdfPayload with an explicit StageIdempotencyKey.
/// Act: evaluate kind, is_fresh, input, slot_forms, stage_key, invocation_kind, and into_unconsumed_inputs.
/// Assert: envelope and payload return ResumeByKey, false, None, None, &expected_stage_key, and KdfUnconsumedInputs::empty().
#[test]
fn invocation_envelope_and_payload_resume_by_key_report_empty_slots_and_recovery() {
    // Arrange
    let envelope = KdfInvocationEnvelope::ResumeByKey;
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_099_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::ResumeByKey),
    });

    // Act
    let envelope_kind = envelope.kind();
    let envelope_is_fresh = envelope.is_fresh();
    let envelope_input_absent = envelope.input().is_none();
    let envelope_slot_forms = envelope.slot_forms();
    let envelope_recovered = envelope.into_unconsumed_inputs();

    let payload_stage_key = *payload.stage_key();
    let payload_kind = payload.invocation_kind();
    let payload_input_absent = payload.input().is_none();
    let payload_slot_forms = payload.slot_forms();
    let payload_recovered = payload.into_unconsumed_inputs();

    // Assert
    assert_eq!(envelope_kind, KdfInvocationKind::ResumeByKey);
    assert!(!envelope_is_fresh);
    assert!(envelope_input_absent);
    assert_eq!(envelope_slot_forms, None);
    assert_eq!(envelope_recovered, KdfUnconsumedInputs::empty());

    assert_eq!(payload_stage_key, stage_key);
    assert_eq!(payload_kind, KdfInvocationKind::ResumeByKey);
    assert!(payload_input_absent);
    assert_eq!(payload_slot_forms, None);
    assert_eq!(payload_recovered, KdfUnconsumedInputs::empty());
} // invocation_envelope_and_payload_resume_by_key_report_empty_slots_and_recovery

/// Covers: CR-05@v2, CR-11, BRANCH-INPUT-AND-PAYLOAD-DEBUG-DISPLAY-AND-TEST-EQ
/// Contract: KdfInput, KdfInvocationEnvelope, and KdfPayload format secret-free metadata in Debug and Display, and test-support PartialEq compares stage_key, derivation_context, and constant-time key slots accurately.
/// Arrange: matching and differing Fresh and ResumeByKey KdfPayload instances carrying sentinel secret bytes in primary_key and secondary_key and sentinel bytes in derivation_context.
/// Act: format KdfInput, KdfInvocationEnvelope, and KdfPayload via Debug and Display, and evaluate PartialEq across identical and differing stage keys, contexts, envelopes, and secret key bytes.
/// Assert: Debug and Display omit raw secret and transcript sentinel strings while including invocation kind and form metadata, and PartialEq returns true iff all fields and constant-time key slots match.
#[test]
fn input_envelope_and_payload_debug_display_and_test_equality() {
    // Arrange
    let sentinel_inner = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(b"PAYLOAD_SECONDARY_SENTINEL_32BYT".to_vec()),
    });
    let sentinel_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: None,
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        }),
                        secret_bytes: Some(b"PAYLOAD_PRIMARY___SENTINEL_32BYT".to_vec()),
                    },
                ))),
                secondary_key: Some(Some(KdfKeyInput::SingleUseSecret(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                            secret_form: sentinel_inner.form_descriptor(),
                        }),
                        material: Some(SingleUseMaterial::Secret(sentinel_inner)),
                    }),
                ))),
                derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                    build_bounded_public_transcript_context(
                        BoundedPublicTranscriptContextOverrides {
                            transcript_bytes: Some(b"PAYLOAD_CONTEXT_SENTINEL_BYTES".to_vec()),
                        },
                    ),
                )),
            },
        )))),
    });

    let base_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_000_000),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let base_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(base_stage_key),
        ..KdfPayloadOverrides::default()
    });
    let matching_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(base_stage_key),
        ..KdfPayloadOverrides::default()
    });
    let diff_stage_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(1_700_000_005_000),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            },
        )),
        ..KdfPayloadOverrides::default()
    });
    let diff_context_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(base_stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                    build_bounded_public_transcript_context(
                        BoundedPublicTranscriptContextOverrides {
                            transcript_bytes: Some(b"distinct-derivation-context".to_vec()),
                        },
                    ),
                )),
                ..KdfInputOverrides::default()
            },
        )))),
    });
    let secret_payload_a = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(base_stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        }),
                        secret_bytes: Some(vec![0x11_u8; KDF_OUTPUT_256_BYTES]),
                    },
                ))),
                ..KdfInputOverrides::default()
            },
        )))),
    });
    let secret_payload_b = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(base_stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        }),
                        secret_bytes: Some(vec![0x22_u8; KDF_OUTPUT_256_BYTES]),
                    },
                ))),
                ..KdfInputOverrides::default()
            },
        )))),
    });
    let resume_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(base_stage_key),
        envelope: Some(KdfInvocationEnvelope::ResumeByKey),
    });

    // Act
    let input_ref = sentinel_payload
        .input()
        .expect("Fresh payload carries KdfInput");
    let diagnostic_strings = [
        format!("{input_ref:?}"),
        format!("{input_ref}"),
        format!("{:?}", sentinel_payload.envelope),
        format!("{}", sentinel_payload.envelope),
        format!("{sentinel_payload:?}"),
        format!("{sentinel_payload}"),
        format!("{resume_payload:?}"),
        format!("{resume_payload}"),
    ];

    // Assert
    for rendered in &diagnostic_strings {
        assert!(!rendered.contains("PAYLOAD_PRIMARY___SENTINEL"));
        assert!(!rendered.contains("PAYLOAD_SECONDARY_SENTINEL"));
        assert!(!rendered.contains("PAYLOAD_CONTEXT_SENTINEL_BYTES"));
    }
    assert!(diagnostic_strings[0].contains("KdfInput"));
    assert!(diagnostic_strings[0].contains("HolderSeed"));
    assert!(diagnostic_strings[1].contains("kdf_input"));
    assert!(diagnostic_strings[1].contains("holder_seed"));
    assert!(diagnostic_strings[1].contains("wrapping_key"));
    assert!(diagnostic_strings[2].contains("Fresh"));
    assert!(diagnostic_strings[3].contains("fresh("));
    assert!(diagnostic_strings[4].contains("KdfPayload"));
    assert!(diagnostic_strings[5].contains("kdf_payload"));
    assert!(diagnostic_strings[5].contains("fresh"));
    assert!(diagnostic_strings[6].contains("ResumeByKey"));
    assert!(diagnostic_strings[7].contains("kdf_payload"));
    assert!(diagnostic_strings[7].contains("resume_by_key"));
    assert_eq!(base_payload, matching_payload);
    assert_ne!(secret_payload_a, secret_payload_b);
    assert_ne!(base_payload, diff_stage_payload);
    assert_ne!(base_payload, diff_context_payload);
    assert_ne!(base_payload, resume_payload);
} // input_envelope_and_payload_debug_display_and_test_equality
