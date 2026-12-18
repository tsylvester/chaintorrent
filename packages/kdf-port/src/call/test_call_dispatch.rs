//! Unit tests for `call_kdf` selected-member dispatch (error surfacing and output emission), `KdfCallDeps` metadata-only `Debug`, `KdfCallParams` canonical `Ord` ordering, and `mock_call_kdf`.

use std::collections::{BTreeMap, BTreeSet};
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
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfDomainProfile, KdfIdentifier, KdfInputSlot,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, build_kdf_plan_params,
};
use crate::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectMemberErrorParamsOverrides, KdfReceiptFormMismatch,
    KdfReceiptFormRefusalErrorParams, KdfReceiptFormRefusalErrorParamsOverrides,
    KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput, SyntheticKdfMemberError,
    SyntheticKdfMemberErrorOverrides, build_kdf_pre_effect_member_error_params,
    build_kdf_receipt_form_refusal_error_params, build_kdf_unconsumed_inputs,
    build_synthetic_kdf_member_error,
};
use crate::port::{
    IKdfPort, KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput, KdfPayload,
    KdfPayloadOverrides, KdfPortParams, KdfPortReturn, build_kdf_input, build_kdf_payload,
};

use super::test::ReferenceTestKdfPort;
use super::test_unselected_and_telemetry::{CapturedTelemetry, TelemetryCaptureSubscriber};
use super::{
    KdfCallDepsOverrides, KdfCallFn, KdfCallParams, KdfCallParamsOverrides, KdfMemberMap,
    build_kdf_call_deps, build_kdf_call_params, call_kdf, mock_call_kdf,
};

struct FixedErrorPort {
    emit_opaque_source: bool,
}

impl IKdfPort for FixedErrorPort {
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
        let stage_key = *payload.stage_key();
        let unconsumed_inputs = payload.into_unconsumed_inputs();
        if self.emit_opaque_source {
            Err(KdfError::pre_effect_member_source(
                KdfPreEffectMemberErrorParams {
                    disposition: KdfPreEffectDisposition::ValueRefusal,
                    member: KdfIdentifier::Kmac256,
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    source: Box::new(build_synthetic_kdf_member_error(
                        SyntheticKdfMemberErrorOverrides {
                            member: Some(KdfIdentifier::Kmac256),
                            detail_code: Some(7_777_u16),
                        },
                    )),
                    unconsumed_inputs,
                },
            ))
        } else {
            Err(KdfError::receipt_form_refusal(
                KdfReceiptFormRefusalErrorParams {
                    disposition: KdfPreEffectDisposition::ValueRefusal,
                    member: Some(KdfIdentifier::Blake3Keyed),
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    expected_slot: KdfInputSlot::SecondaryKey,
                    mismatch: KdfReceiptFormMismatch::MissingSecondaryKey {
                        operation_mode: KdfOperationMode::DualPrfCombine,
                    },
                    unconsumed_inputs,
                },
            ))
        }
    }
}

/// Covers: CR-05, CR-11, BRANCH-CALL-SELECTED-MEMBER-ERROR-SURFACED-INTACT
/// Contract: when the selected IKdfPort member returns Err(error) (either pre-decode FamilyRefusal or post-acceptance OpaqueMemberSource), call_kdf records secret-free failure telemetry and surfaces error unchanged with intact opaque-source downcasting and single-use input recovery.
/// Arrange: Kmac256 wired to FixedErrorPort(emit_opaque_source=true), Blake3Keyed wired to FixedErrorPort(emit_opaque_source=false), and payloads carrying single-use primary keys with sentinel bytes.
/// Act: invoke call_kdf for Kmac256 (opaque member source) and Blake3Keyed (receipt form refusal) under TelemetryCaptureSubscriber.
/// Assert: both outcomes equal the whole expected outer KdfError, downcast_member_source recovers SyntheticKdfMemberError(7777), into_unconsumed_inputs recovers the exact single-use primary keys, and failure telemetry records cause_kind="opaque_member_source" and unconsumed_single_use_count="1" while omitting sentinel secret bytes.
#[test]
fn call_kdf_surfaces_selected_member_family_refusal_and_opaque_source_intact() {
    // Arrange
    let mut members: KdfMemberMap = BTreeMap::new();
    members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(FixedErrorPort {
            emit_opaque_source: true,
        }),
    );
    members.insert(
        KdfIdentifier::Blake3Keyed,
        Arc::new(FixedErrorPort {
            emit_opaque_source: false,
        }),
    );
    let deps = build_kdf_call_deps(members, KdfCallDepsOverrides);
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let sentinel = b"OPAQUE_ERR_SENTINEL_SECRET_32BY!";
    let opaque_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
                secondary_key: None,
                derivation_context: None,
            },
        )))),
    });
    let refusal_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
                secondary_key: None,
                derivation_context: None,
            },
        )))),
    });
    let expected_member_err = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(7_777_u16),
    });
    let expected_opaque_outer = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            stage_key: Some(Some(stage_key)),
            source: Some(Box::new(expected_member_err.clone())),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    }),
                ))),
                secondary_key: None,
            })),
            ..KdfPreEffectMemberErrorParamsOverrides::default()
        }),
    );
    let expected_refusal_outer = KdfError::receipt_form_refusal(
        build_kdf_receipt_form_refusal_error_params(KdfReceiptFormRefusalErrorParamsOverrides {
            member: Some(Some(KdfIdentifier::Blake3Keyed)),
            stage_key: Some(Some(stage_key)),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    }),
                ))),
                secondary_key: None,
            })),
            ..KdfReceiptFormRefusalErrorParamsOverrides::default()
        }),
    );
    let expected_opaque_recovered = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }),
        ))),
        secondary_key: None,
    });
    let expected_refusal_recovered = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }),
        ))),
        secondary_key: None,
    });
    let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = TelemetryCaptureSubscriber {
        state: Arc::clone(&captured),
    };

    // Act
    let opaque_outcome = tracing::subscriber::with_default(subscriber, || {
        call_kdf(
            &deps,
            build_kdf_call_params(KdfCallParamsOverrides {
                identifier: Some(KdfIdentifier::Kmac256),
                plan_params: None,
            }),
            opaque_payload,
        )
    });
    let refusal_outcome = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Blake3Keyed),
            plan_params: None,
        }),
        refusal_payload,
    );

    // Assert
    assert_eq!(opaque_outcome, Err(expected_opaque_outer));
    if let Err(err) = opaque_outcome {
        assert_eq!(
            err.downcast_member_source::<SyntheticKdfMemberError>(),
            Some(&expected_member_err)
        );
        assert_eq!(err.into_unconsumed_inputs(), expected_opaque_recovered);
    }
    assert_eq!(refusal_outcome, Err(expected_refusal_outer));
    if let Err(err) = refusal_outcome {
        assert_eq!(err.into_unconsumed_inputs(), expected_refusal_recovered);
    }
    let snapshot = captured.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(
        snapshot.event_fields.get("cause_kind"),
        Some(&"opaque_member_source".to_owned())
    );
    assert_eq!(
        snapshot.event_fields.get("unconsumed_single_use_count"),
        Some(&"1".to_owned())
    );
    assert!(!format!("{snapshot:?}").contains("OPAQUE_ERR_SENTINEL"));
} // call_kdf_surfaces_selected_member_family_refusal_and_opaque_source_intact

/// Covers: CR-05, CR-11, BRANCH-CALL-SELECTED-MEMBER-OUTPUT-EMITTED
/// Contract: when the selected IKdfPort member succeeds, call_kdf returns Ok(output) directly and emits a structured success event carrying duration_nanos, output_kind, form-descriptor-only output_form, and output_bytes without leaking secret bytes.
/// Arrange: KdfCallDeps containing both Kmac256 and Blake3Keyed ReferenceTestKdfPort handles, PublisherRoot 512-bit KdfCallParams, and a Fresh payload carrying sentinel primary-key bytes.
/// Act: invoke call_kdf for Kmac256 and Blake3Keyed under TelemetryCaptureSubscriber.
/// Assert: both calls return Ok(KdfOutput) with distinct member-separated 64-byte outputs matching target_output_form, span/event fields match canonical hex and descriptor spellings, and telemetry omits sentinel secret bytes.
#[test]
fn call_kdf_dispatches_selected_member_and_emits_secret_free_success_telemetry() {
    // Arrange
    let mut members: KdfMemberMap = BTreeMap::new();
    members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Kmac256)),
    );
    members.insert(
        KdfIdentifier::Blake3Keyed,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Blake3Keyed)),
    );
    let deps = build_kdf_call_deps(members, KdfCallDepsOverrides);
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        correlation_id: Some([0x12_u8; 32]),
        stage_identity_digest: Some([0x34_u8; 64]),
        issued_at_unix_millis: None,
    });
    let seed_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: KDF_OUTPUT_512_BYTES,
    };
    let sentinel_seed = b"SUCCESS_SENTINEL_SECRET_SEED_64B_DO_NOT_LEAK_INTO_TELEMETRY_LOG!";
    let kmac_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_form),
                        secret_bytes: Some(sentinel_seed.to_vec()),
                    },
                ))),
                secondary_key: None,
                derivation_context: None,
            },
        )))),
    });
    let blake3_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_form),
                        secret_bytes: Some(sentinel_seed.to_vec()),
                    },
                ))),
                secondary_key: None,
                derivation_context: None,
            },
        )))),
    });
    let kmac_params = build_kdf_call_params(KdfCallParamsOverrides {
        identifier: Some(KdfIdentifier::Kmac256),
        plan_params: None,
    });
    let blake3_params = build_kdf_call_params(KdfCallParamsOverrides {
        identifier: Some(KdfIdentifier::Blake3Keyed),
        plan_params: None,
    });
    let expected_form = kmac_params.plan_params.target_output_form();
    let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = TelemetryCaptureSubscriber {
        state: Arc::clone(&captured),
    };

    // Act
    let kmac_out = tracing::subscriber::with_default(subscriber, || {
        call_kdf(&deps, kmac_params, kmac_payload)
    });
    let blake3_out = call_kdf(&deps, blake3_params, blake3_payload);

    // Assert
    assert!(kmac_out.is_ok());
    assert!(blake3_out.is_ok());
    if let (Ok(k_out), Ok(b_out)) = (kmac_out, blake3_out) {
        assert_eq!(k_out.form_descriptor(), expected_form);
        assert_eq!(k_out.declared_output_byte_length(), KDF_OUTPUT_512_BYTES);
        assert_eq!(b_out.form_descriptor(), expected_form);
        assert_ne!(k_out, b_out);
    }
    let snapshot = captured.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(snapshot.span_fields.get("run_key"), Some(&"12".repeat(32)));
    assert_eq!(snapshot.span_fields.get("stage_id"), Some(&"34".repeat(64)));
    assert_eq!(
        snapshot.span_fields.get("member_id"),
        Some(&"kmac256".to_owned())
    );
    assert_eq!(
        snapshot.span_fields.get("scope_kind"),
        Some(&"inner_family_call".to_owned())
    );
    assert_eq!(
        snapshot.event_fields.get("output_kind"),
        Some(&"output_multi_use_secret".to_owned())
    );
    assert_eq!(
        snapshot.event_fields.get("output_bytes"),
        Some(&"64".to_owned())
    );
    assert!(snapshot.event_fields.contains_key("output_form"));
    assert!(snapshot.event_fields.contains_key("duration_nanos"));
    let snapshot_dump = format!("{snapshot:?}");
    assert!(!snapshot_dump.contains("SUCCESS_SENTINEL"));
} // call_kdf_dispatches_selected_member_and_emits_secret_free_success_telemetry

/// Covers: CR-05, CR-11, BRANCH-CALL-DEPS-METADATA-ONLY-DEBUG-AND-ORDERED-PARAMS
/// Contract: KdfCallDeps formats solely ordered KdfIdentifier::name spellings in std::fmt::Debug without requiring Debug on dyn IKdfPort, KdfCallParams orders deterministically by (identifier, plan_params), and mock_call_kdf matches KdfCallFn returning built target outputs.
/// Arrange: empty and two-member KdfCallDeps instances, three KdfCallParams values varying identifier and domain_profile, and a PublisherPieceGroupKey KdfCallParams for mock_call_kdf.
/// Act: format KdfCallDeps via Debug, collect KdfCallParams in reverse order into a BTreeSet, and invoke mock_call_kdf via a KdfCallFn pointer.
/// Assert: Debug renders `members: []` and `members: ["kmac256", "blake3_keyed"]`, BTreeSet orders Kmac256/PublisherRoot < Kmac256/AssetSeed < Blake3Keyed/PublisherRoot, and mock_call_kdf emits MultiUsePieceGroupKey matching target_output_form.
#[test]
fn call_deps_formats_metadata_only_ordered_member_names_and_call_params_orders_canonically() {
    // Arrange
    let empty_deps = build_kdf_call_deps(BTreeMap::new(), KdfCallDepsOverrides);
    let mut two_members: KdfMemberMap = BTreeMap::new();
    two_members.insert(
        KdfIdentifier::Blake3Keyed,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Blake3Keyed)),
    );
    two_members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Kmac256)),
    );
    let full_deps = build_kdf_call_deps(two_members, KdfCallDepsOverrides);

    let kmac_pub = build_kdf_call_params(KdfCallParamsOverrides::default());
    let kmac_asset = build_kdf_call_params(KdfCallParamsOverrides {
        identifier: Some(KdfIdentifier::Kmac256),
        plan_params: Some(build_kdf_plan_params(
            KdfPlanParamsConstructorParamsOverrides {
                domain_profile: Some(KdfDomainProfile::AssetSeed),
                ..KdfPlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let blake3_pub = build_kdf_call_params(KdfCallParamsOverrides {
        identifier: Some(KdfIdentifier::Blake3Keyed),
        plan_params: None,
    });
    let pg_output_form = KdfOutputFormDescriptor::MultiUsePieceGroupKey {
        piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
    };
    let pg_call_params = build_kdf_call_params(KdfCallParamsOverrides {
        identifier: Some(KdfIdentifier::Kmac256),
        plan_params: Some(build_kdf_plan_params(
            KdfPlanParamsConstructorParamsOverrides {
                domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                target_output_form: Some(pg_output_form),
                ..KdfPlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let fn_ptr: KdfCallFn = mock_call_kdf;

    // Act
    let empty_debug = format!("{empty_deps:?}");
    let full_debug = format!("{full_deps:?}");
    let sorted: Vec<KdfCallParams> = [blake3_pub.clone(), kmac_asset.clone(), kmac_pub.clone()]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mock_outcome = fn_ptr(
        &empty_deps,
        pg_call_params,
        build_kdf_payload(KdfPayloadOverrides::default()),
    );

    // Assert
    assert_eq!(empty_debug, "KdfCallDeps { members: [] }");
    assert_eq!(
        full_debug,
        "KdfCallDeps { members: [\"kmac256\", \"blake3_keyed\"] }"
    );
    assert_eq!(sorted, vec![kmac_pub, kmac_asset, blake3_pub]);
    assert!(mock_outcome.is_ok());
    if let Ok(output) = mock_outcome {
        assert_eq!(output.form_descriptor(), pg_output_form);
    }
} // call_deps_formats_metadata_only_ordered_member_names_and_call_params_orders_canonically
