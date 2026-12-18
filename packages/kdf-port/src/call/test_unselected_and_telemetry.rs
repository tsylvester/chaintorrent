//! Unit tests for `call_kdf` unselected-identifier refusal with single-use input recovery and the shared `TelemetryCaptureSubscriber` harness.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{KDF_OUTPUT_256_BYTES, KdfIdentifier};
use crate::error::{
    KdfError, KdfUnconsumedInputs, KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput,
    KdfUnselectedIdentifierErrorParamsOverrides, build_kdf_unconsumed_inputs,
    build_kdf_unselected_identifier_error_params,
};
use crate::port::{
    KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput, KdfPayloadOverrides, build_kdf_input,
    build_kdf_payload,
};

use super::test::ReferenceTestKdfPort;
use super::{
    KdfCallDepsOverrides, KdfCallParamsOverrides, KdfMemberMap, build_kdf_call_deps,
    build_kdf_call_params, call_kdf,
};

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTelemetry {
    pub(super) span_names: Vec<String>,
    pub(super) span_fields: BTreeMap<String, String>,
    pub(super) event_fields: BTreeMap<String, String>,
    pub(super) entered_count: usize,
}

#[derive(Default)]
struct FieldMapVisitor {
    fields: BTreeMap<String, String>,
}

impl tracing::field::Visit for FieldMapVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_u128(&mut self, field: &tracing::field::Field, value: u128) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

pub(super) struct TelemetryCaptureSubscriber {
    pub(super) state: Arc<Mutex<CapturedTelemetry>>,
}

impl tracing::Subscriber for TelemetryCaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut visitor = FieldMapVisitor::default();
        span.record(&mut visitor);
        if let Ok(mut guard) = self.state.lock() {
            guard.span_names.push(span.metadata().name().to_owned());
            for (k, v) in visitor.fields {
                guard.span_fields.insert(k, v);
            }
        }
        tracing::span::Id::from_u64(1_u64)
    }

    fn record(&self, _span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let mut visitor = FieldMapVisitor::default();
        values.record(&mut visitor);
        if let Ok(mut guard) = self.state.lock() {
            for (k, v) in visitor.fields {
                guard.span_fields.insert(k, v);
            }
        }
    }

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = FieldMapVisitor::default();
        event.record(&mut visitor);
        if let Ok(mut guard) = self.state.lock() {
            for (k, v) in visitor.fields {
                guard.event_fields.insert(k, v);
            }
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {
        if let Ok(mut guard) = self.state.lock() {
            guard.entered_count = guard.entered_count.saturating_add(1_usize);
        }
    }

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Covers: CR-05, CR-11, BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVERING-SINGLE-USE-INPUTS
/// Contract: when params.identifier is absent from deps.members across Fresh payloads (carrying 0 or 2 single-use key inputs) or ResumeByKey, call_kdf enters "kdf_port.call", emits a secret-free failure event, and returns KdfError::unselected_identifier recovering all single-use inputs by move.
/// Arrange: KdfCallDeps containing only Kmac256, KdfCallParams selecting unselected Blake3Keyed, and three payloads (Fresh with 2 single-use keys holding sentinel bytes, Fresh with 0 single-use keys, and ResumeByKey).
/// Act: invoke call_kdf inside TelemetryCaptureSubscriber for each payload.
/// Assert: each call matches whole expected KdfError::unselected_identifier, recovers exact 2 / 0 / 0 single-use inputs via constant-time KdfUnconsumedInputs equality, records 64-char hex run_key, 128-char hex stage_id, and member_id="blake3_keyed" on the span, records failure event fields, and leaks zero sentinel secret bytes.
#[test]
fn call_kdf_unselected_identifier_recovers_single_use_inputs_and_records_failure_telemetry() {
    // Arrange
    let mut members: KdfMemberMap = BTreeMap::new();
    members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Kmac256)),
    );
    let deps = build_kdf_call_deps(members, KdfCallDepsOverrides);
    let params = build_kdf_call_params(KdfCallParamsOverrides {
        identifier: Some(KdfIdentifier::Blake3Keyed),
        plan_params: None,
    });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0xAB_u8; 32]),
        stage_identity_digest: Some([0xCD_u8; 64]),
        issued_at_unix_millis: None,
    });
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let primary_sentinel = b"SENTINEL_PRIMARY_UNSELECTED_32B!";
    let secondary_sentinel = b"SENTINEL_SECOND_UNSELECTED_32BY!";
    let two_su_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(primary_sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
                secondary_key: Some(Some(KdfKeyInput::SingleUseSecret(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secondary_sentinel.to_vec()),
                            },
                        ))),
                    }),
                ))),
                derivation_context: None,
            },
        )))),
    });
    let expected_two_su = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(primary_sentinel.to_vec()),
                    },
                ))),
            }),
        ))),
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(secondary_sentinel.to_vec()),
                    },
                ))),
            }),
        ))),
    });
    let expected_two_su_err = KdfError::unselected_identifier(
        build_kdf_unselected_identifier_error_params(KdfUnselectedIdentifierErrorParamsOverrides {
            stage_key: Some(Some(stage_key)),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(primary_sentinel.to_vec()),
                            },
                        ))),
                    }),
                ))),
                secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secondary_sentinel.to_vec()),
                            },
                        ))),
                    }),
                ))),
            })),
            ..KdfUnselectedIdentifierErrorParamsOverrides::default()
        }),
    );
    let zero_su_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: None,
    });
    let resume_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::ResumeByKey),
    });
    let expected_zero_su_err = KdfError::unselected_identifier(
        build_kdf_unselected_identifier_error_params(KdfUnselectedIdentifierErrorParamsOverrides {
            stage_key: Some(Some(stage_key)),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..KdfUnselectedIdentifierErrorParamsOverrides::default()
        }),
    );
    let expected_resume_err = KdfError::unselected_identifier(
        build_kdf_unselected_identifier_error_params(KdfUnselectedIdentifierErrorParamsOverrides {
            stage_key: Some(Some(stage_key)),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..KdfUnselectedIdentifierErrorParamsOverrides::default()
        }),
    );
    let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = TelemetryCaptureSubscriber {
        state: Arc::clone(&captured),
    };

    // Act
    let two_su_result = tracing::subscriber::with_default(subscriber, || {
        call_kdf(&deps, params.clone(), two_su_payload)
    });
    let zero_su_result = call_kdf(&deps, params.clone(), zero_su_payload);
    let resume_result = call_kdf(&deps, params, resume_payload);

    // Assert
    assert_eq!(two_su_result, Err(expected_two_su_err));
    if let Err(err) = two_su_result {
        assert_eq!(err.into_unconsumed_inputs(), expected_two_su);
    }
    assert_eq!(zero_su_result, Err(expected_zero_su_err));
    if let Err(err) = zero_su_result {
        assert_eq!(err.into_unconsumed_inputs(), KdfUnconsumedInputs::empty());
    }
    assert_eq!(resume_result, Err(expected_resume_err));
    if let Err(err) = resume_result {
        assert_eq!(err.into_unconsumed_inputs(), KdfUnconsumedInputs::empty());
    }

    let snapshot = captured.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(snapshot.span_names.contains(&"kdf_port.call".to_owned()));
    assert!(snapshot.entered_count >= 1_usize);
    assert_eq!(snapshot.span_fields.get("run_key"), Some(&"ab".repeat(32)));
    assert_eq!(snapshot.span_fields.get("stage_id"), Some(&"cd".repeat(64)));
    assert_eq!(
        snapshot.span_fields.get("member_id"),
        Some(&"blake3_keyed".to_owned())
    );
    assert_eq!(
        snapshot.event_fields.get("disposition"),
        Some(&"value_refusal".to_owned())
    );
    assert_eq!(
        snapshot.event_fields.get("cause_kind"),
        Some(&"family_refusal".to_owned())
    );
    assert_eq!(
        snapshot.event_fields.get("unconsumed_single_use_count"),
        Some(&"2".to_owned())
    );
    assert!(snapshot.event_fields.contains_key("duration_nanos"));
    let full_dump = format!("{snapshot:?}");
    assert!(!full_dump.contains("SENTINEL_PRIMARY"));
    assert!(!full_dump.contains("SENTINEL_SECOND"));
} // call_kdf_unselected_identifier_recovers_single_use_inputs_and_records_failure_telemetry
