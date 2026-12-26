//! Unit tests for `TransportCallParams` ordering and form projections, and `call_transport` unselected-identifier, input-envelope-form, port-error, and output-envelope-form failure paths (`SW-01`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportFamilyOutput, TransportIdentifier, TransportObjectTargetFormOverrides,
    TransportOperationKind, TransportStagePlanParamsOverrides, TransportTransferEnvelope,
    TransportTransferEnvelopeOverrides, TransportVerifiedOutputForm,
    build_root_to_locator_translation_envelope, build_transport_declaration,
    build_transport_object_target_form, build_transport_stage_plan_params,
    build_transport_transfer_envelope, build_verified_seed_staging_output,
};
use crate::error::{
    CompareInputEnvelopeFormsParams, CompareOutputEnvelopeFormsParams, DistinctInputEnvelopeForms,
    DistinctOutputEnvelopeForms, SyntheticTransportMemberError,
    SyntheticTransportMemberErrorOverrides, TransportDisposition, TransportError,
    TransportInputEnvelopeFormRefusalParams, TransportMemberSourceErrorParams,
    TransportOutputEnvelopeFormRefusalParams, TransportReceiptFormMismatch, TransportRefusalDetail,
    TransportUnselectedIdentifierDisposition, TransportUnselectedIdentifierErrorParams,
    build_synthetic_transport_member_error,
};
use crate::port::SharedTransportPort;

use super::test::{ConformantTestTransportPort, TestPortBehavior, drive_bounded_future};
use super::{
    CallTransportFn, TransportCallDeps, TransportCallDepsOverrides, TransportCallParams,
    TransportCallParamsOverrides, TransportCallPayloadOverrides, build_transport_call_deps,
    build_transport_call_params, build_transport_call_payload, call_transport, mock_call_transport,
};

/// Covers: SW-01@v4, BRANCH-CALL-PARAMS-ORDER
/// Contract: TransportCallParams orders deterministically by identifier then plan_params, projects expected_input_form and computed_output_form deterministically, and aligns default call builders and mock_call_transport.
/// Arrange: three distinct TransportCallParams across TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding, default built payload, and mock_call_transport typed as CallTransportFn.
/// Act: collect the three TransportCallParams in reverse order into a BTreeSet, project expected_input_form and computed_output_form, and invoke mock_call_transport.
/// Assert: BTreeSet iteration yields TranslateRootToLocator, AcquireVerifiedPieces, StageVerifiedObjectForSeeding in ascending order, default params expected_input_form equals default payload envelope.form(), and mock_call_transport resolves to Ok with computed_output_form().
#[test]
fn transport_call_params_orders_canonically_and_aligns_default_builders() {
    // Arrange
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
    let acquire_params = build_transport_call_params(TransportCallParamsOverrides::default());
    let seed_params = build_transport_call_params(TransportCallParamsOverrides {
        plan_params: Some(build_transport_stage_plan_params(
            TransportStagePlanParamsOverrides {
                operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let default_payload = build_transport_call_payload(TransportCallPayloadOverrides::default());
    let empty_deps = build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides);
    let mock_fn: CallTransportFn = mock_call_transport;

    // Act
    let ordered: Vec<TransportCallParams> =
        BTreeSet::from([seed_params, acquire_params, translate_params])
            .into_iter()
            .collect();
    let mock_outcome = drive_bounded_future(mock_fn(
        &empty_deps,
        acquire_params,
        default_payload.clone(),
    ));

    // Assert
    let expected_acquire_output_form = TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form: build_transport_object_target_form(
            TransportObjectTargetFormOverrides::default(),
        ),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    assert_eq!(ordered, vec![translate_params, acquire_params, seed_params]);
    assert_eq!(
        acquire_params.expected_input_form(),
        default_payload.envelope.form()
    );
    assert_eq!(
        acquire_params.computed_output_form(),
        expected_acquire_output_form
    );
    assert_eq!(
        mock_outcome.expect("mock_call_transport returns Ok").form(),
        expected_acquire_output_form
    );
} // transport_call_params_orders_canonically_and_aligns_default_builders

/// Covers: SW-01@v4, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: when params.identifier is absent from deps.members, call_transport refuses dispatch ahead of wrapper decoding with ValueRefusal and UnselectedIdentifier.
/// Arrange: an empty TransportCallDeps and default Rqbit AcquireVerifiedPieces TransportCallParams and TransportCallPayload.
/// Act: invoke call_transport against the empty member table.
/// Assert: returns Err(TransportError) equal to TransportError::unselected_identifier under ValueRefusal carrying operation_kind, idempotency_key, member_identifier Some(Rqbit), and UnselectedIdentifier(Rqbit).
#[test]
fn call_transport_refuses_unselected_identifier_without_port_invocation() {
    // Arrange
    let deps: TransportCallDeps =
        build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides);
    let params = build_transport_call_params(TransportCallParamsOverrides::default());
    let payload = build_transport_call_payload(TransportCallPayloadOverrides::default());
    let expected_error =
        TransportError::unselected_identifier(TransportUnselectedIdentifierErrorParams {
            disposition: TransportUnselectedIdentifierDisposition::ValueRefusal,
            identifier: TransportIdentifier::Rqbit,
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            idempotency_key: Some(payload.execution_context.idempotency_key),
        });

    // Act
    let outcome = drive_bounded_future(call_transport(&deps, params, payload.clone()));

    // Assert
    let actual_error = outcome.expect_err("absent TransportIdentifier must refuse dispatch");
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.disposition(),
        TransportDisposition::ValueRefusal
    );
    assert_eq!(
        actual_error.member_identifier(),
        Some(TransportIdentifier::Rqbit)
    );
    assert_eq!(
        actual_error.operation_kind(),
        Some(TransportOperationKind::AcquireVerifiedPieces)
    );
    assert_eq!(
        actual_error.idempotency_key(),
        Some(payload.execution_context.idempotency_key)
    );
    assert_eq!(
        actual_error.refusal_detail(),
        Some(&TransportRefusalDetail::UnselectedIdentifier {
            identifier: TransportIdentifier::Rqbit,
        })
    );
} // call_transport_refuses_unselected_identifier_without_port_invocation

/// Covers: SW-01@v4, BRANCH-CALL-INPUT-ENVELOPE-FORM-MISMATCH@v3
/// Contract: when payload.envelope.form() disagrees with params.plan_params.expected_input_form(), call_transport refuses dispatch ahead of port invocation with ValueRefusal and InputEnvelopeForm mismatch.
/// Arrange: populated TransportCallDeps with invocation counter, AcquireVerifiedPieces TransportCallParams, and a mismatched TranslateRootToLocator TransportCallPayload.
/// Act: invoke call_transport with the mismatched input envelope form.
/// Assert: port invocation counter remains 0 and call_transport returns Err(TransportError) equal to TransportError::input_envelope_form_refusal with ValueRefusal, member_identifier Some(Rqbit), operation_kind Some(AcquireVerifiedPieces), idempotency_key, and InputEnvelopeForm refusal detail.
#[test]
fn call_transport_refuses_input_envelope_form_mismatch_ahead_of_port_invocation() {
    // Arrange
    let test_port = ConformantTestTransportPort::new(
        build_transport_declaration(Default::default()),
        None,
        TestPortBehavior::Conformant,
    );
    let call_counter = test_port.invocation_count();
    let shared_port: SharedTransportPort = Arc::new(test_port);
    let deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, shared_port)]),
        TransportCallDepsOverrides,
    );
    let params = build_transport_call_params(TransportCallParamsOverrides::default());
    let translate_envelope =
        build_transport_transfer_envelope(TransportTransferEnvelopeOverrides {
            envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(
                build_root_to_locator_translation_envelope(Default::default()),
            )),
        });
    let payload = build_transport_call_payload(TransportCallPayloadOverrides {
        envelope: Some(translate_envelope.clone()),
        ..Default::default()
    });
    let expected_form = params.expected_input_form();
    let actual_form = translate_envelope.form();
    let distinct_forms = DistinctInputEnvelopeForms::try_new(CompareInputEnvelopeFormsParams {
        expected_form,
        actual_form,
    })
    .expect("AcquireVerifiedPieces and TranslateRootToLocator forms are distinct");
    let expected_error =
        TransportError::input_envelope_form_refusal(TransportInputEnvelopeFormRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            idempotency_key: Some(payload.execution_context.idempotency_key),
            forms: distinct_forms,
        });

    // Act
    let outcome = drive_bounded_future(call_transport(&deps, params, payload.clone()));

    // Assert
    assert_eq!(call_counter.load(Ordering::SeqCst), 0);
    let actual_error = outcome.expect_err("mismatched input envelope form must be refused");
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.disposition(),
        TransportDisposition::ValueRefusal
    );
    assert_eq!(
        actual_error.member_identifier(),
        Some(TransportIdentifier::Rqbit)
    );
    assert_eq!(
        actual_error.operation_kind(),
        Some(TransportOperationKind::AcquireVerifiedPieces)
    );
    assert_eq!(
        actual_error.idempotency_key(),
        Some(payload.execution_context.idempotency_key)
    );
    assert_eq!(
        actual_error.refusal_detail(),
        Some(&TransportRefusalDetail::ReceiptFormRefusal {
            mismatch: TransportReceiptFormMismatch::InputEnvelopeForm {
                expected_form,
                actual_form,
            },
        })
    );
} // call_transport_refuses_input_envelope_form_mismatch_ahead_of_port_invocation

/// Covers: SW-01@v4, BRANCH-CALL-PORT-ERROR-PROPAGATED@v3
/// Contract: when ITransportPort::invoke resolves to Err(port_error), call_transport propagates port_error intact with its disposition and boxed opaque member source recoverable via downcast_member_source_ref while proving TransportCallFuture is Send across .await.
/// Arrange: populated TransportCallDeps wired to a port raising PreEffectFailure over SyntheticTransportMemberError(code 4_207), aligned AcquireVerifiedPieces params and payload.
/// Act: assert static Send on call_transport's future and poll call_transport to completion.
/// Assert: port is invoked once, outer error equals the expected MemberSource TransportError under PreEffectFailure, and downcast_member_source_ref::<SyntheticTransportMemberError>() equals the whole expected SyntheticTransportMemberError.
#[test]
fn call_transport_propagates_port_error_and_opaque_member_source_unchanged() {
    fn assert_future_is_send<F: Future + Send>(future: F) -> F {
        future
    }

    // Arrange
    let expected_member_error =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("synthetic_adapter_reset"),
            detail_code: Some(4_207),
        });
    let test_port = ConformantTestTransportPort::new(
        build_transport_declaration(Default::default()),
        None,
        TestPortBehavior::FailWithSyntheticMemberError {
            disposition: TransportDisposition::PreEffectFailure,
            detail_code: 4_207,
        },
    );
    let call_counter = test_port.invocation_count();
    let shared_port: SharedTransportPort = Arc::new(test_port);
    let deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, shared_port)]),
        TransportCallDepsOverrides,
    );
    let params = build_transport_call_params(TransportCallParamsOverrides::default());
    let payload = build_transport_call_payload(TransportCallPayloadOverrides::default());
    let expected_outer_error =
        TransportError::from_member_source(TransportMemberSourceErrorParams {
            disposition: TransportDisposition::PreEffectFailure,
            member_identifier: TransportIdentifier::Rqbit,
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            idempotency_key: Some(payload.execution_context.idempotency_key),
            source: Box::new(expected_member_error.clone()),
        });

    // Act
    let future = assert_future_is_send(call_transport(&deps, params, payload));
    let outcome = drive_bounded_future(future);

    // Assert
    assert_eq!(call_counter.load(Ordering::SeqCst), 1);
    let actual_error = outcome.expect_err("port error must propagate unchanged");
    assert_eq!(actual_error, expected_outer_error);
    assert_eq!(
        actual_error.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&expected_member_error)
    );
} // call_transport_propagates_port_error_and_opaque_member_source_unchanged

/// Covers: SW-01@v4, BRANCH-CALL-OUTPUT-ENVELOPE-FORM-MISMATCH@v3
/// Contract: when ITransportPort::invoke emits an output whose form() disagrees with params.plan_params.computed_output_form(), call_transport refuses the emitted output with ValueRefusal and OutputEnvelopeForm mismatch.
/// Arrange: populated TransportCallDeps wired to a port emitting ObjectStagedForSeeding output for an AcquireVerifiedPieces call.
/// Act: invoke call_transport over aligned AcquireVerifiedPieces params and payload.
/// Assert: returns Err(TransportError) equal to TransportError::output_envelope_form_refusal under ValueRefusal with member_identifier Some(Rqbit), operation_kind Some(AcquireVerifiedPieces), idempotency_key, and OutputEnvelopeForm refusal detail.
#[test]
fn call_transport_refuses_emitted_output_envelope_form_mismatch() {
    // Arrange
    let wrong_output = TransportFamilyOutput::ObjectStagedForSeeding(
        build_verified_seed_staging_output(Default::default()),
    );
    let test_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        build_transport_declaration(Default::default()),
        None,
        TestPortBehavior::EmitFixedOutput(Box::new(wrong_output.clone())),
    ));
    let deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, test_port)]),
        TransportCallDepsOverrides,
    );
    let params = build_transport_call_params(TransportCallParamsOverrides::default());
    let payload = build_transport_call_payload(TransportCallPayloadOverrides::default());
    let expected_form = params.computed_output_form();
    let actual_form = wrong_output.form();
    let distinct_forms = DistinctOutputEnvelopeForms::try_new(CompareOutputEnvelopeFormsParams {
        expected_form,
        actual_form,
    })
    .expect("VerifiedPieceBatch and StagedSeedReceipt output forms are distinct");
    let expected_error =
        TransportError::output_envelope_form_refusal(TransportOutputEnvelopeFormRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            idempotency_key: Some(payload.execution_context.idempotency_key),
            forms: distinct_forms,
        });

    // Act
    let outcome = drive_bounded_future(call_transport(&deps, params, payload.clone()));

    // Assert
    let actual_error = outcome.expect_err("mismatched emitted output form must be refused");
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.disposition(),
        TransportDisposition::ValueRefusal
    );
    assert_eq!(
        actual_error.member_identifier(),
        Some(TransportIdentifier::Rqbit)
    );
    assert_eq!(
        actual_error.operation_kind(),
        Some(TransportOperationKind::AcquireVerifiedPieces)
    );
    assert_eq!(
        actual_error.idempotency_key(),
        Some(payload.execution_context.idempotency_key)
    );
    assert_eq!(
        actual_error.refusal_detail(),
        Some(&TransportRefusalDetail::ReceiptFormRefusal {
            mismatch: TransportReceiptFormMismatch::OutputEnvelopeForm {
                expected_form,
                actual_form,
            },
        })
    );
} // call_transport_refuses_emitted_output_envelope_form_mismatch
