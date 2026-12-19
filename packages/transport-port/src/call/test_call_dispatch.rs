//! Unit tests for `call_transport` emitted output receipt and request-binding conformance refusals and structured `"transport_port.call"` span dispatch (`SW-01`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    SwarmObjectIdentity, SwarmObjectTargetOverrides, TransportDeclarationError,
    TransportFamilyOutput, TransportIdentifier, TransportLocatorTranslationProductOverrides,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportStagePlanParamsOverrides,
    TransportTransferEnvelope, ValidateTransportFamilyOutputParams,
    VerifiedPieceAcquisitionOutputOverrides, VerifiedSeedStagingOutputOverrides,
    arb_malformed_transport_family_output_for_form, build_object_seeding_transfer_envelope,
    build_piece_acquisition_transfer_envelope, build_root_to_locator_translation_envelope,
    build_swarm_object_target, build_transport_declaration,
    build_transport_locator_translation_product, build_transport_object_target_form,
    build_transport_stage_plan_params, build_verified_piece_acquisition_output,
    build_verified_seed_staging_output,
};
use crate::error::{
    TransportDeclarationValidationRefusalParams, TransportError, TransportReceiptBoundary,
};
use crate::port::SharedTransportPort;

use super::test::{
    ConformantTestTransportPort, TestPortBehavior, drive_bounded_future,
    synthesize_locator_for_target,
};
use super::{
    TransportCallDepsOverrides, TransportCallParamsOverrides, TransportCallPayloadOverrides,
    build_transport_call_deps, build_transport_call_params, build_transport_call_payload,
    call_transport,
};

/// Covers: SW-01@v2, BRANCH-CALL-OUTPUT-CONFORMANCE-OR-BINDING-REFUSAL
/// Contract: when a member emits an output matching computed_output_form that fails output receipt validation or disagrees with the request's target, active locator, piece selection, or registered locators, call_transport refuses it with ValueRefusal and DeclarationValidation at EmittedOutput.
/// Arrange: four cases covering malformed emitted output receipt, TranslateRootToLocator target disagreement, AcquireVerifiedPieces unrequested active locator, and StageVerifiedObjectForSeeding registered-locators mismatch.
/// Act: invoke call_transport for each case against a port emitting that case's offending output.
/// Assert: every case returns Err(TransportError) equal to TransportError::declaration_validation_refusal at TransportReceiptBoundary::EmittedOutput under ValueRefusal carrying the exact expected TransportDeclarationError.
#[test]
fn call_transport_refuses_emitted_output_conformance_and_request_binding_violations() {
    // Arrange
    let acquire_params = build_transport_call_params(TransportCallParamsOverrides::default());
    let acquire_payload = build_transport_call_payload(TransportCallPayloadOverrides::default());
    let mut rng_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4D_u8; 32]),
    );
    let malformed_output =
        arb_malformed_transport_family_output_for_form(acquire_params.computed_output_form())
            .new_tree(&mut rng_runner)
            .expect("malformed output strategy produces seeded value tree")
            .current();
    let expected_malformed_decl_err = malformed_output
        .validate_receipt(ValidateTransportFamilyOutputParams {
            accepted_form: acquire_params.computed_output_form(),
        })
        .expect_err("malformed emitted output fails validate_receipt");

    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        peer_dial_policy: Some(None),
        ..Default::default()
    });
    let translate_params = build_transport_call_params(TransportCallParamsOverrides {
        plan_params: Some(translate_plan),
        ..Default::default()
    });
    let translate_payload = build_transport_call_payload(TransportCallPayloadOverrides {
        envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(
            build_root_to_locator_translation_envelope(Default::default()),
        )),
        ..Default::default()
    });
    let alternate_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        identity: Some(SwarmObjectIdentity::DeploymentCiphertext {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides {
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([0xE9_u8; 64]),
                })),
                ..Default::default()
            }),
        }),
        ..Default::default()
    });
    let cross_target_translation = TransportFamilyOutput::LocatorTranslated(
        build_transport_locator_translation_product(TransportLocatorTranslationProductOverrides {
            target: Some(alternate_target.clone()),
            locator: Some(synthesize_locator_for_target(
                &alternate_target,
                SwarmLocatorKind::BitTorrentV1,
                SwarmCodecKind::FieldFrame,
                None,
                0x79,
            )),
            ..Default::default()
        }),
    );

    let default_target = build_swarm_object_target(SwarmObjectTargetOverrides::default());
    let unrequested_locator = synthesize_locator_for_target(
        &default_target,
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        None,
        0x7F,
    );
    let unrequested_acq_output = TransportFamilyOutput::VerifiedPiecesAcquired(
        build_verified_piece_acquisition_output(VerifiedPieceAcquisitionOutputOverrides {
            active_locator: Some(unrequested_locator.clone()),
            ..Default::default()
        }),
    );

    let seed_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        ..Default::default()
    });
    let seed_params = build_transport_call_params(TransportCallParamsOverrides {
        plan_params: Some(seed_plan),
        ..Default::default()
    });
    let seed_payload = build_transport_call_payload(TransportCallPayloadOverrides {
        envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
            build_object_seeding_transfer_envelope(Default::default()),
        )),
        ..Default::default()
    });
    let mismatched_seed_output = TransportFamilyOutput::ObjectStagedForSeeding(
        build_verified_seed_staging_output(VerifiedSeedStagingOutputOverrides {
            registered_locators: Some(vec![unrequested_locator]),
            ..Default::default()
        }),
    );

    let cases = [
        (
            "malformed_emitted_output_receipt",
            acquire_params,
            acquire_payload.clone(),
            malformed_output,
            expected_malformed_decl_err,
        ),
        (
            "translate_output_target_mismatch",
            translate_params,
            translate_payload,
            cross_target_translation,
            TransportDeclarationError::OutputTargetMismatch,
        ),
        (
            "acquire_unrequested_active_locator",
            acquire_params,
            acquire_payload,
            unrequested_acq_output,
            TransportDeclarationError::ActiveLocatorAbsentFromRequest,
        ),
        (
            "seed_registered_locators_mismatch",
            seed_params,
            seed_payload,
            mismatched_seed_output,
            TransportDeclarationError::RegisteredLocatorsMismatch,
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, emitted_output, expected_decl_err) in cases {
        let port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
            build_transport_declaration(Default::default()),
            None,
            TestPortBehavior::EmitFixedOutput(Box::new(emitted_output)),
        ));
        let deps = build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, port)]),
            TransportCallDepsOverrides,
        );
        let expected_error = TransportError::declaration_validation_refusal(
            TransportDeclarationValidationRefusalParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                operation_kind: Some(params.plan_params.operation_kind()),
                idempotency_key: Some(payload.execution_context.idempotency_key),
                boundary: TransportReceiptBoundary::EmittedOutput,
                error: expected_decl_err,
            },
        );

        // Act
        let actual = drive_bounded_future(call_transport(&deps, params, payload));

        // Assert
        let actual_err = actual.expect_err(case_name);
        assert_eq!(actual_err, expected_error, "case {case_name}");
    }
} // call_transport_refuses_emitted_output_conformance_and_request_binding_violations

struct RecordedTracingState {
    span_names: Vec<&'static str>,
    span_fields: Vec<(String, String)>,
    event_fields: Vec<(String, String)>,
}

struct RecordingFieldVisitor<'a> {
    fields: &'a mut Vec<(String, String)>,
}

impl tracing::field::Visit for RecordingFieldVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields
            .push((field.name().to_owned(), format!("{value:?}")));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields
            .push((field.name().to_owned(), value.to_owned()));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }
}

struct RecordingCallSubscriber {
    next_id: AtomicUsize,
    state: Arc<Mutex<RecordedTracingState>>,
}

impl tracing::Subscriber for RecordingCallSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let raw_id = self.next_id.fetch_add(1, Ordering::SeqCst).max(1);
        let mut guard = self.state.lock().expect("tracing state mutex unpoisoned");
        guard.span_names.push(span.metadata().name());
        let mut visitor = RecordingFieldVisitor {
            fields: &mut guard.span_fields,
        };
        span.record(&mut visitor);
        tracing::span::Id::from_u64(u64::try_from(raw_id).unwrap_or(1))
    }

    fn record(&self, _span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let mut guard = self.state.lock().expect("tracing state mutex unpoisoned");
        let mut visitor = RecordingFieldVisitor {
            fields: &mut guard.span_fields,
        };
        values.record(&mut visitor);
    }

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut guard = self.state.lock().expect("tracing state mutex unpoisoned");
        let mut visitor = RecordingFieldVisitor {
            fields: &mut guard.event_fields,
        };
        event.record(&mut visitor);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Covers: SW-01@v2, BRANCH-CALL-DISPATCH-SUCCESS
/// Contract: call_transport dispatches TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding to the selected ITransportPort inside a "transport_port.call" span, validates output receipt and request binding, and emits structured completion events.
/// Arrange: populated TransportCallDeps with a conformant Rqbit test port, aligned stage plan parameters and envelopes for all three cohesive TransportOperationKind operations, and a scoped RecordingCallSubscriber.
/// Act: invoke call_transport across TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding inside the recording tracing subscriber.
/// Assert: all three calls return Ok(output) whose form() equals computed_output_form() and passes validate_receipt, and the recorded spans name "transport_port.call" with member_identifier "rqbit", execution_scope, correlation_id, stage_identity_digest, and structured completion event elapsed duration.
#[test]
fn call_transport_dispatches_all_cohesive_operations_inside_structured_span() {
    // Arrange
    let port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        build_transport_declaration(Default::default()),
        None,
        TestPortBehavior::Conformant,
    ));
    let deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, port)]),
        TransportCallDepsOverrides,
    );
    let translate_params = build_transport_call_params(TransportCallParamsOverrides {
        plan_params: Some(build_transport_stage_plan_params(
            TransportStagePlanParamsOverrides {
                operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
                peer_dial_policy: Some(None),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let translate_payload = build_transport_call_payload(TransportCallPayloadOverrides {
        envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(
            build_root_to_locator_translation_envelope(Default::default()),
        )),
        ..Default::default()
    });
    let acquire_params = build_transport_call_params(TransportCallParamsOverrides::default());
    let acquire_payload = build_transport_call_payload(TransportCallPayloadOverrides {
        envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
            build_piece_acquisition_transfer_envelope(Default::default()),
        )),
        ..Default::default()
    });
    let seed_params = build_transport_call_params(TransportCallParamsOverrides {
        plan_params: Some(build_transport_stage_plan_params(
            TransportStagePlanParamsOverrides {
                operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let seed_payload = build_transport_call_payload(TransportCallPayloadOverrides {
        envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
            build_object_seeding_transfer_envelope(Default::default()),
        )),
        ..Default::default()
    });
    let _ = build_transport_object_target_form(TransportObjectTargetFormOverrides::default());

    let recorded = Arc::new(Mutex::new(RecordedTracingState {
        span_names: Vec::new(),
        span_fields: Vec::new(),
        event_fields: Vec::new(),
    }));
    let subscriber = RecordingCallSubscriber {
        next_id: AtomicUsize::new(1),
        state: Arc::clone(&recorded),
    };

    // Act
    let (translate_res, acquire_res, seed_res) =
        tracing::subscriber::with_default(subscriber, || {
            (
                drive_bounded_future(call_transport(&deps, translate_params, translate_payload)),
                drive_bounded_future(call_transport(&deps, acquire_params, acquire_payload)),
                drive_bounded_future(call_transport(&deps, seed_params, seed_payload)),
            )
        });

    // Assert
    let translate_out = translate_res.expect("TranslateRootToLocator succeeds");
    let acquire_out = acquire_res.expect("AcquireVerifiedPieces succeeds");
    let seed_out = seed_res.expect("StageVerifiedObjectForSeeding succeeds");
    assert_eq!(
        translate_out.form(),
        translate_params.computed_output_form()
    );
    assert_eq!(acquire_out.form(), acquire_params.computed_output_form());
    assert_eq!(seed_out.form(), seed_params.computed_output_form());
    assert!(
        translate_out
            .validate_receipt(ValidateTransportFamilyOutputParams {
                accepted_form: translate_params.computed_output_form(),
            })
            .is_ok()
    );
    assert!(
        acquire_out
            .validate_receipt(ValidateTransportFamilyOutputParams {
                accepted_form: acquire_params.computed_output_form(),
            })
            .is_ok()
    );
    assert!(
        seed_out
            .validate_receipt(ValidateTransportFamilyOutputParams {
                accepted_form: seed_params.computed_output_form(),
            })
            .is_ok()
    );

    let state = recorded.lock().expect("tracing state mutex unpoisoned");
    assert_eq!(
        state.span_names,
        vec![
            "transport_port.call",
            "transport_port.call",
            "transport_port.call",
        ]
    );
    assert!(
        state
            .span_fields
            .iter()
            .any(|(k, v)| k == "member_identifier" && v == "rqbit")
    );
    assert!(
        state
            .span_fields
            .iter()
            .any(|(k, v)| k == "execution_scope" && v == "stage_execution")
    );
    assert!(state.span_fields.iter().any(|(k, _)| k == "correlation_id"));
    assert!(
        state
            .span_fields
            .iter()
            .any(|(k, _)| k == "stage_identity_digest")
    );
    assert!(
        state
            .event_fields
            .iter()
            .any(|(k, _)| k == "elapsed_micros")
    );
} // call_transport_dispatches_all_cohesive_operations_inside_structured_span
