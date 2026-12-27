//! Unit tests for `ITransportPort::invoke` pre-poll cancel safety, holder-scope gating,
//! input envelope form matching, `accept_transport_composition` gating, input receipt
//! validation, and `telemetry-capture/capture` span/event assertions in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
use telemetry_capture::capture::{ArmCaptureParams, arm};
use transport_port::declaration::{
    AdmittedTransportHolderScopeParams, AdmittedTransportStagePlanParams,
    RootToLocatorTranslationEnvelope, RootToLocatorTranslationEnvelopeConstructorParams,
    TransportDialingOperationKind, TransportExecutionContext, TransportHolderOperationScope,
    TransportHolderScope, TransportOperationKind, TransportPeerDialPolicy,
    TransportStageOperationPlan, TransportStagePlanParams, TransportTransferEnvelope,
    VerifiedPieceBatchPayload, arb_malformed_transport_transfer_envelope_for_form,
};
use transport_port::error::{
    TransportDisposition, TransportReceiptBoundary, TransportReceiptFormMismatch,
    TransportRefusalDetail,
};
use transport_port::port::{ITransportPort, TransportPortParams, TransportPortPayload};

use crate::settings::RqbitTransportSettingsOverrides;

use super::test_fixtures::{
    build_clock_deps_for_settings, build_loopback_settings, build_real_hashing_deps,
    build_root_scoped_target, commit_object_and_extract_slices, default_key,
};
use super::{
    RQBIT_TRANSPORT_TELEMETRY_TARGET, RqbitTransportAdapter, RqbitTransportAdapterConstructorParams,
};

fn build_empty_translate_fixture() -> Result<
    (
        RqbitTransportAdapter,
        TransportStagePlanParams,
        TransportTransferEnvelope,
    ),
    Box<dyn std::error::Error>,
> {
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides::default());
    let hashing_deps = build_real_hashing_deps()?;
    let (root, outboard, slices) = commit_object_and_extract_slices(
        &hashing_deps,
        MerkleObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        &[],
        protocol_products::piece_geometry::MIN_PIECE_SIZE_BYTES,
    )?;
    let (target_form, target) = build_root_scoped_target(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        root,
        0,
    )?;
    let plan_params =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let envelope = TransportTransferEnvelope::TranslateRootToLocator(
        RootToLocatorTranslationEnvelope::try_new(
            RootToLocatorTranslationEnvelopeConstructorParams {
                form: plan_params.expected_input_form(),
                target,
                outboard,
                verified_payload: VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                    root_leaf_slice: slices[0].clone(),
                },
                relay_hint_uri: None,
            },
        )?,
    );
    let adapter = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps,
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })?;
    Ok((adapter, plan_params, envelope))
}

/// Covers: SW-06@v2, RO-04, RO-05@v2, BRANCH-INVOKE-DROP-BEFORE-POLL-NO-EFFECT
/// Contract: invoking ITransportPort::invoke and dropping the returned TransportPortCallFuture before polling emits zero tracing spans and zero events and performs zero observable state mutation.
/// Arrange: a valid RqbitTransportAdapter, armed telemetry-capture guard targeting RQBIT_TRANSPORT_TELEMETRY_TARGET, and a TranslateRootToLocator invocation.
/// Act: call adapter.invoke(params, payload) and drop the returned future without polling it, then finish the capture guard.
/// Assert: captured telemetry contains zero spans and zero events.
#[test]
fn invoke_drop_before_poll_emits_zero_telemetry_and_no_effect()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (adapter, plan_params, envelope) = build_empty_translate_fixture()?;
    let guard = arm(ArmCaptureParams {
        targets: vec![RQBIT_TRANSPORT_TELEMETRY_TARGET.to_owned()],
        max_records: 32,
    });

    // Act
    let unpolled = adapter.invoke(
        TransportPortParams { plan_params },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope,
        },
    );
    drop(unpolled);
    let captured = guard.finish();

    // Assert
    assert!(captured.spans.is_empty());
    assert!(captured.events.is_empty());
    Ok(())
}

/// Covers: RO-04, RO-05@v2, BRANCH-INVOKE-HOLDER-SCOPE-REFUSED
/// Contract: ITransportPort::invoke refuses holder-scope violations ahead of decoding with ValueRefusal + HolderScopeRefusal and emits a structured outcome event inside the operation span with zero duration fields.
/// Arrange: an RqbitTransportAdapter narrowed to TranslationOnly holder_scope, armed telemetry-capture guard, and an AcquireVerifiedPieces plan_params.
/// Act: poll adapter.invoke on the disallowed AcquireVerifiedPieces operation and finish the capture guard.
/// Assert: returns Err(TransportError) with ValueRefusal + HolderScopeRefusal; captured telemetry has operation span and warn outcome event with disposition == "value_refusal", refusal_detail == "holder_scope_refusal", and zero duration fields.
#[test]
fn invoke_refuses_holder_scope_violation_and_emits_structured_telemetry()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (_, translate_plan, envelope) = build_empty_translate_fixture()?;
    let narrowed_scope = TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::TranslationOnly,
        first_object_kind: translate_plan.target_form().object_kind,
        additional_object_kinds: BTreeSet::new(),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
    });
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(narrowed_scope),
        ..Default::default()
    });
    let adapter = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: build_real_hashing_deps()?,
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })?;
    let disallowed_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form: translate_plan.target_form(),
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let guard = arm(ArmCaptureParams {
        targets: vec![RQBIT_TRANSPORT_TELEMETRY_TARGET.to_owned()],
        max_records: 32,
    });

    // Act
    let outcome = runtime.block_on(adapter.invoke(
        TransportPortParams {
            plan_params: disallowed_plan,
        },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope,
        },
    ));
    let captured = guard.finish();

    // Assert
    let err = outcome.err().ok_or("expected holder_scope refusal")?;
    assert_eq!(err.disposition(), TransportDisposition::ValueRefusal);
    assert!(matches!(
        err.refusal_detail(),
        Some(TransportRefusalDetail::HolderScopeRefusal {
            operation_kind: TransportOperationKind::AcquireVerifiedPieces,
            ..
        })
    ));
    assert_eq!(captured.spans.len(), 1);
    assert_eq!(captured.spans[0].name, "rqbit_transport.invoke");
    assert_eq!(captured.spans[0].field("member_id"), Some("rqbit"));
    assert_eq!(
        captured.spans[0].field("operation"),
        Some("acquire_verified_pieces")
    );
    assert_eq!(captured.events.len(), 1);
    assert_eq!(captured.events[0].field("outcome"), Some("err"));
    assert_eq!(
        captured.events[0].field("disposition"),
        Some("value_refusal")
    );
    assert_eq!(
        captured.events[0].field("refusal_detail"),
        Some("holder_scope_refusal")
    );
    assert!(captured.events[0].field("duration_millis").is_none());
    assert!(captured.events[0].field("duration_micros").is_none());
    Ok(())
}

/// Covers: RO-04, RO-05@v2, BRANCH-INVOKE-INPUT-ENVELOPE-FORM-MISMATCH
/// Contract: ITransportPort::invoke refuses mismatched outer TransportTransferEnvelopeForm ahead of decoding with ValueRefusal + ReceiptFormRefusal(InputEnvelopeForm).
/// Arrange: a valid RqbitTransportAdapter, an AcquireVerifiedPieces plan_params, and a TranslateRootToLocator envelope.
/// Act: poll adapter.invoke with the mismatched (plan_params, envelope) pair.
/// Assert: returns Err(TransportError) with ValueRefusal and ReceiptFormRefusal(InputEnvelopeForm).
#[test]
fn invoke_refuses_input_envelope_form_mismatch() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (adapter, translate_plan, translate_envelope) = build_empty_translate_fixture()?;
    let acquire_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form: translate_plan.target_form(),
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;

    // Act
    let outcome = runtime.block_on(adapter.invoke(
        TransportPortParams {
            plan_params: acquire_plan,
        },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope: translate_envelope,
        },
    ));

    // Assert
    let err = outcome.err().ok_or("expected envelope form mismatch")?;
    assert_eq!(err.disposition(), TransportDisposition::ValueRefusal);
    assert!(matches!(
        err.refusal_detail(),
        Some(TransportRefusalDetail::ReceiptFormRefusal {
            mismatch: TransportReceiptFormMismatch::InputEnvelopeForm { .. }
        })
    ));
    Ok(())
}

/// Covers: SW-01@v3, RO-04, RO-05@v2, BRANCH-INVOKE-ACCEPTANCE-REFUSED
/// Contract: ITransportPort::invoke refuses unsupported IdempotencyScopeKind::SagaRun through accept_transport_composition ahead of wrapper decoding with ValueRefusal.
/// Arrange: a valid RqbitTransportAdapter, TranslateRootToLocator plan_params and envelope, and a StageIdempotencyKey carrying IdempotencyScopeKind::SagaRun.
/// Act: poll adapter.invoke with the SagaRun execution key.
/// Assert: returns Err(TransportError) with TransportDisposition::ValueRefusal and ReceiptFormRefusal.
#[test]
fn invoke_refuses_unaccepted_saga_execution_scope() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (adapter, plan_params, envelope) = build_empty_translate_fixture()?;
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;

    // Act
    let outcome = runtime.block_on(adapter.invoke(
        TransportPortParams { plan_params },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: saga_key,
            },
            envelope,
        },
    ));

    // Assert
    let err = outcome.err().ok_or("expected acceptance refusal")?;
    assert_eq!(err.disposition(), TransportDisposition::ValueRefusal);
    assert!(matches!(
        err.refusal_detail(),
        Some(TransportRefusalDetail::ReceiptFormRefusal { .. })
    ));
    Ok(())
}

/// Covers: SW-01@v3, RO-04, RO-05@v2, BRANCH-INVOKE-RECEIPT-VALIDATION-REFUSED
/// Contract: ITransportPort::invoke refuses malformed TransferEnvelope receipts at TransportReceiptBoundary::InputEnvelope with ValueRefusal before touching librqbit.
/// Arrange: a valid RqbitTransportAdapter and a malformed TranslateRootToLocator envelope drawn from arb_malformed_transport_transfer_envelope_for_form.
/// Act: poll adapter.invoke on the malformed envelope.
/// Assert: returns Err(TransportError) with TransportDisposition::ValueRefusal (and DeclarationValidation at InputEnvelope or ReceiptFormRefusal).
#[test]
fn invoke_refuses_malformed_input_receipt() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (adapter, plan_params, _) = build_empty_translate_fixture()?;
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strategy =
        arb_malformed_transport_transfer_envelope_for_form(plan_params.expected_input_form());
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let mut saw_declaration_validation = false;

    // Act & Assert
    for _ in 0..16 {
        let tree = proptest::strategy::Strategy::new_tree(&strategy, &mut runner)
            .map_err(|reason| reason.to_string())?;
        let malformed = proptest::strategy::ValueTree::current(&tree);
        let outcome = runtime.block_on(adapter.invoke(
            TransportPortParams { plan_params },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: malformed,
            },
        ));
        let err = outcome.err().ok_or("expected malformed receipt refusal")?;
        assert_eq!(err.disposition(), TransportDisposition::ValueRefusal);
        if matches!(
            err.refusal_detail(),
            Some(TransportRefusalDetail::DeclarationValidation {
                boundary: TransportReceiptBoundary::InputEnvelope,
                ..
            })
        ) {
            saw_declaration_validation = true;
        }
    }
    assert!(saw_declaration_validation);
    Ok(())
}
