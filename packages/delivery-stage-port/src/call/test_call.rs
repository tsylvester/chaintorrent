//! Unit tests for `DeliveryStageCallDeps::fmt` and `call_delivery_stage` pre-dispatch refusals and single-use move recovery (`CD-01` to `CD-06`, `CD-08`).

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};

use crate::declaration::{
    ClaimLineageFormOverrides, ClaimLineageMode, DeliveryStageFormDescriptor,
    DeliveryStageIdentifier, DeliveryStageInputSlot, DeliveryStageOperationKind,
    build_archive_envelope_pickup_form, build_claim_lineage_form, build_resale_transfer_form,
};
use crate::error::{
    DeliveryStageError, ReceiptFormRefusalErrorParams, UnselectedIdentifierErrorParams,
};
use crate::port::{
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, DeliveryStagePortParamsOverrides,
    DeliveryStagePortPayloadOverrides, DeliveryStageResumeByKeyRequestOverrides,
    build_delivery_stage_port_params, build_delivery_stage_port_payload,
    build_delivery_stage_resume_by_key_request, build_resale_transfer_input,
    build_voluntary_replacement_input,
};

use super::call_delivery_stage;
use super::interface::{DeliveryStageCallFn, DeliveryStageCallParams};
use super::mock::{
    DeliveryStageCallDepsOverrides, DeliveryStageCallParamsOverrides,
    build_delivery_stage_call_deps, build_delivery_stage_call_params,
};
use super::test::{
    CapturedTelemetry, ScriptedDeliveryStagePort, capture_with_telemetry, conformant_delivery_port,
    deps_with_port, poll_to_ready, recover_from_fresh,
};
use super::test_fixtures::{
    coherent_fresh_case, coherent_resume_case, compensable_finality, full_member_declaration,
    resumable_finality,
};

fn assert_pre_dispatch_refusal_telemetry(
    telemetry: &CapturedTelemetry,
    operation_kind: &str,
    envelope_kind: &str,
    expect_has_inputs: bool,
    extra_fields: &[(&str, &str)],
) {
    assert_eq!(telemetry.active_depth, 0);
    let span = telemetry
        .spans
        .iter()
        .find(|s| s.name == "delivery_stage_call")
        .expect("delivery_stage_call span recorded");
    for (key, val) in [
        ("member_id", "settlement_delivery"),
        ("operation_kind", operation_kind),
        ("envelope_kind", envelope_kind),
    ] {
        assert_eq!(span.fields.get(key).map(String::as_str), Some(val));
    }
    let event = telemetry
        .events
        .first()
        .expect("structured outcome event recorded");
    assert!(event.fields.contains_key("duration_micros"));
    let has_inputs = if expect_has_inputs { "true" } else { "false" };
    for (key, val) in [
        ("outcome", "err"),
        ("has_member_source", "false"),
        ("has_unconsumed_inputs", has_inputs),
    ]
    .into_iter()
    .chain(extra_fields.iter().copied())
    {
        assert_eq!(event.fields.get(key).map(String::as_str), Some(val));
    }
}

fn assert_unselected_telemetry(
    telemetry: &CapturedTelemetry,
    operation_kind: &str,
    envelope_kind: &str,
    expect_has_inputs: bool,
) {
    assert_pre_dispatch_refusal_telemetry(
        telemetry,
        operation_kind,
        envelope_kind,
        expect_has_inputs,
        &[
            ("disposition", "pre_effect_failure"),
            ("failed_capability", "stage_dispatch"),
            ("recovery_action", "select_declared_stage_member"),
            ("refusal_kind", "unselected_identifier"),
            ("unselected_identifier", "settlement_delivery"),
        ],
    );
}

fn assert_receipt_form_refusal_telemetry(
    telemetry: &CapturedTelemetry,
    operation_kind: &str,
    envelope_kind: &str,
    expected_slot: &str,
    expect_has_inputs: bool,
) {
    assert_pre_dispatch_refusal_telemetry(
        telemetry,
        operation_kind,
        envelope_kind,
        expect_has_inputs,
        &[
            ("disposition", "value_refusal"),
            ("failed_capability", "receipt_acceptance"),
            ("recovery_action", "align_accepted_form_and_retry"),
            ("refusal_kind", "receipt_form"),
            ("expected_slot", expected_slot),
        ],
    );
}

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY
/// Contract: DeliveryStageCallDeps::fmt writes solely the sorted DeliveryStageIdentifier::name keys in members without exposing concrete port internals or secret material.
/// Arrange: an empty DeliveryStageCallDeps and one populated with a ScriptedDeliveryStagePort holding a distinctive internal secret label.
/// Act: format both values via std::fmt::Debug.
/// Assert: empty deps renders `members: []`, populated deps renders `"settlement_delivery"`, and neither contains the port's secret internal label.
#[test]
fn call_deps_debug_lists_sorted_identifier_names_without_port_internals() {
    // Arrange
    let empty_deps = build_delivery_stage_call_deps(DeliveryStageCallDepsOverrides::default());
    let port = conformant_delivery_port();
    let forbidden_label = port.secret_label.clone();
    let populated_deps = deps_with_port(port);

    // Act
    let empty_rendered = format!("{empty_deps:?}");
    let populated_rendered = format!("{populated_deps:?}");

    // Assert
    assert!(empty_rendered.contains("DeliveryStageCallDeps"));
    assert!(empty_rendered.contains("members: []"));
    assert!(populated_rendered.contains("settlement_delivery"));
    assert!(!populated_rendered.contains(&forbidden_label));
} // call_deps_debug_lists_sorted_identifier_names_without_port_internals

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, CD-08, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: when deps.members.get(&params.identifier) is None, call_delivery_stage refuses ahead of invocation with UnselectedIdentifier inside the delivery_stage_call tracing span, emits a secret-free error event with duration_micros, and returns all carried single-use inputs intact by move (None on ArchiveEnvelopePickup and ResumeByKey).
/// Arrange: empty DeliveryStageCallDeps and payloads spanning Fresh Mint, ResaleTransfer, AssetScopeGrant, ArchiveEnvelopePickup, all four ClaimLineage modes, and ResumeByKey.
/// Act: invoke call_delivery_stage for each payload under scoped telemetry capture and poll to completion.
/// Assert: every call equals the whole expected UnselectedIdentifier DeliveryStageError, yields identical moved single-use inputs via into_unconsumed_inputs(), and emits the delivery_stage_call span and structured error event.
#[test]
fn call_delivery_stage_unselected_identifier_recovers_all_single_use_inputs() {
    // Arrange
    let call_fn: DeliveryStageCallFn = call_delivery_stage;
    let empty_deps = build_delivery_stage_call_deps(Default::default());
    let declaration = full_member_declaration(false);
    let forms: Vec<DeliveryStageFormDescriptor> =
        declaration.accepted_forms().iter().copied().collect();

    // Act & Assert
    for form in forms {
        let case = coherent_fresh_case(&declaration, form);
        let expected_inputs = match coherent_fresh_case(&declaration, form).payload.envelope {
            DeliveryStageInvocationEnvelope::Fresh(fresh) => recover_from_fresh(fresh),
            DeliveryStageInvocationEnvelope::ResumeByKey(_) => None,
        };
        let expect_has_inputs = expected_inputs.is_some();
        let params = DeliveryStageCallParams {
            identifier: DeliveryStageIdentifier::SettlementDelivery,
            port_params: case.port_params,
        };
        let (result, telemetry) =
            capture_with_telemetry(|| poll_to_ready(call_fn(&empty_deps, params, case.payload)));
        let err = result.expect_err("unselected member must refuse dispatch");
        let expected_err =
            DeliveryStageError::from_unselected_identifier(UnselectedIdentifierErrorParams {
                operation_kind: form.operation_kind(),
                identifier: DeliveryStageIdentifier::SettlementDelivery,
                unconsumed_inputs: expected_inputs,
            });
        assert_eq!(err, expected_err);
        assert!(err.member_source().is_none());
        assert_eq!(
            err.into_unconsumed_inputs(),
            expected_err.into_unconsumed_inputs()
        );
        assert_unselected_telemetry(
            &telemetry,
            form.operation_kind().name(),
            "fresh",
            expect_has_inputs,
        );
    }

    // ResumeByKey carries no single-use inputs.
    let mint_form = DeliveryStageFormDescriptor::Mint(
        crate::declaration::build_mint_delivery_form(Default::default()),
    );
    let resume_case = coherent_resume_case(
        &declaration,
        mint_form,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let (resume_res, resume_tel) = capture_with_telemetry(|| {
        poll_to_ready(call_fn(
            &empty_deps,
            DeliveryStageCallParams {
                identifier: DeliveryStageIdentifier::SettlementDelivery,
                port_params: resume_case.port_params,
            },
            resume_case.payload,
        ))
    });
    let resume_err = resume_res.expect_err("unselected member on ResumeByKey must refuse");
    assert_eq!(
        resume_err,
        DeliveryStageError::from_unselected_identifier(UnselectedIdentifierErrorParams {
            operation_kind: DeliveryStageOperationKind::Mint,
            identifier: DeliveryStageIdentifier::SettlementDelivery,
            unconsumed_inputs: None,
        })
    );
    assert!(resume_err.member_source().is_none());
    assert!(resume_err.into_unconsumed_inputs().is_none());
    assert_unselected_telemetry(&resume_tel, "mint", "resume_by_key", false);
} // call_delivery_stage_unselected_identifier_recovers_all_single_use_inputs

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, CD-08, BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH
/// Contract: cross-operation Fresh mismatch, cross-lineage-mode ClaimLineage mismatch, and ResumeByKey operation mismatch are refused ahead of IDeliveryStagePort::invoke with ValueRefusal, ReceiptFormRefusal carrying the exact expected_slot, structured error telemetry, and intact single-use recovery.
/// Arrange: a registered port that panics if invoked, paired with (a) Mint form + ResaleTransfer Fresh payload, (b) ArchiveEnvelopePickup form + Mint Fresh payload, (c) SidecarAddition form + VoluntaryReplacement Fresh payload, and (d) ResaleTransfer form + Mint ResumeByKey payload.
/// Act: invoke call_delivery_stage for each mismatched pair under scoped telemetry capture.
/// Assert: member is never called, every result equals the whole expected ReceiptFormRefusal error with expected_slot (DeliveryStatement / ParameterSet / ClaimVoucher), moved single-use inputs match verbatim, and structured ValueRefusal telemetry is emitted.
#[test]
fn call_delivery_stage_refuses_envelope_operation_and_claim_lineage_mode_mismatches() {
    // Arrange
    let deps = deps_with_port(ScriptedDeliveryStagePort::new(|_, _| {
        panic!("port must not be invoked on envelope mismatch")
    }));
    let mint_params = build_delivery_stage_call_params(Default::default());
    let resale_payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
            DeliveryStageFreshInput::ResaleTransfer(Box::new(build_resale_transfer_input(
                Default::default(),
            ))),
        )),
        ..Default::default()
    });
    let expected_a = DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
        operation_kind: DeliveryStageOperationKind::Mint,
        expected_slot: DeliveryStageInputSlot::DeliveryStatement,
        rejected_form: None,
        unconsumed_inputs: recover_from_fresh(DeliveryStageFreshInput::ResaleTransfer(Box::new(
            build_resale_transfer_input(Default::default()),
        ))),
    });

    let archive_form = DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
        build_archive_envelope_pickup_form(Default::default()),
    );
    let archive_params = build_delivery_stage_call_params(DeliveryStageCallParamsOverrides {
        port_params: Some(build_delivery_stage_port_params(
            DeliveryStagePortParamsOverrides {
                selected_form: Some(archive_form),
                expected_verifier_form: Some(None),
                finality: Some(resumable_finality()),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mint_payload = build_delivery_stage_port_payload(Default::default());
    let expected_b = DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
        operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
        expected_slot: DeliveryStageInputSlot::ParameterSet,
        rejected_form: None,
        unconsumed_inputs: recover_from_fresh(DeliveryStageFreshInput::Mint(Box::new(
            crate::port::build_mint_delivery_input(Default::default()),
        ))),
    });

    let sidecar_form = DeliveryStageFormDescriptor::ClaimLineage(build_claim_lineage_form(
        ClaimLineageFormOverrides {
            lineage_mode: Some(ClaimLineageMode::SidecarAddition),
            replacement_statement_form: Some(None),
            ..Default::default()
        },
    ));
    let sidecar_params = build_delivery_stage_call_params(DeliveryStageCallParamsOverrides {
        port_params: Some(build_delivery_stage_port_params(
            DeliveryStagePortParamsOverrides {
                selected_form: Some(sidecar_form),
                expected_verifier_form: Some(None),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let replacement_payload =
        build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
            envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
                DeliveryStageFreshInput::ClaimLineage(Box::new(
                    crate::port::ClaimLineageInput::VoluntaryReplacement(
                        build_voluntary_replacement_input(Default::default()),
                    ),
                )),
            )),
            ..Default::default()
        });
    let expected_c = DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
        operation_kind: DeliveryStageOperationKind::ClaimLineage,
        expected_slot: DeliveryStageInputSlot::ClaimVoucher,
        rejected_form: None,
        unconsumed_inputs: recover_from_fresh(DeliveryStageFreshInput::ClaimLineage(Box::new(
            crate::port::ClaimLineageInput::VoluntaryReplacement(
                build_voluntary_replacement_input(Default::default()),
            ),
        ))),
    });

    let resale_form =
        DeliveryStageFormDescriptor::ResaleTransfer(build_resale_transfer_form(Default::default()));
    let resale_params = build_delivery_stage_call_params(DeliveryStageCallParamsOverrides {
        port_params: Some(build_delivery_stage_port_params(
            DeliveryStagePortParamsOverrides {
                selected_form: Some(resale_form),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mint_resume_payload =
        build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
            envelope: Some(DeliveryStageInvocationEnvelope::ResumeByKey(
                build_delivery_stage_resume_by_key_request(
                    DeliveryStageResumeByKeyRequestOverrides {
                        operation_kind: Some(DeliveryStageOperationKind::Mint),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });

    // Act
    let (res_a, tel_a) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(&deps, mint_params, resale_payload))
    });
    let err_a = res_a.expect_err("Mint form with ResaleTransfer payload must fail");
    let (res_b, tel_b) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(&deps, archive_params, mint_payload))
    });
    let err_b = res_b.expect_err("Archive form with Mint payload must fail");
    let (res_c, tel_c) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(
            &deps,
            sidecar_params,
            replacement_payload,
        ))
    });
    let err_c =
        res_c.expect_err("SidecarAddition form with VoluntaryReplacement payload must fail");
    let (res_d, tel_d) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(
            &deps,
            resale_params,
            mint_resume_payload,
        ))
    });
    let err_d = res_d.expect_err("Resale form with Mint ResumeByKey payload must fail");

    // Assert
    assert_eq!(err_a, expected_a);
    assert!(err_a.member_source().is_none());
    assert_eq!(
        err_a.into_unconsumed_inputs(),
        expected_a.into_unconsumed_inputs()
    );
    assert_receipt_form_refusal_telemetry(&tel_a, "mint", "fresh", "delivery_statement", true);

    assert_eq!(err_b, expected_b);
    assert!(err_b.member_source().is_none());
    assert_eq!(
        err_b.into_unconsumed_inputs(),
        expected_b.into_unconsumed_inputs()
    );
    assert_receipt_form_refusal_telemetry(
        &tel_b,
        "archive_envelope_pickup",
        "fresh",
        "parameter_set",
        true,
    );

    assert_eq!(err_c, expected_c);
    assert!(err_c.member_source().is_none());
    assert_eq!(
        err_c.into_unconsumed_inputs(),
        expected_c.into_unconsumed_inputs()
    );
    assert_receipt_form_refusal_telemetry(&tel_c, "claim_lineage", "fresh", "claim_voucher", true);

    assert_eq!(
        err_d,
        DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
            operation_kind: DeliveryStageOperationKind::ResaleTransfer,
            expected_slot: DeliveryStageInputSlot::DeliveryStatement,
            rejected_form: None,
            unconsumed_inputs: None,
        })
    );
    assert!(err_d.member_source().is_none());
    assert!(err_d.into_unconsumed_inputs().is_none());
    assert_receipt_form_refusal_telemetry(
        &tel_d,
        "resale_transfer",
        "resume_by_key",
        "delivery_statement",
        false,
    );
} // call_delivery_stage_refuses_envelope_operation_and_claim_lineage_mode_mismatches

/// Covers: CD-01, CD-02, CD-05, CD-06, CD-08, BRANCH-CALL-EXECUTION-SCOPE-REFUSAL
/// Contract: call_delivery_stage refuses disallowed execution scopes on Fresh (any scope != finality.execution_scope_kind) and on ResumeByKey (SagaFinalizer/SagaCompensation on non-Compensable, or mismatched primary scope) ahead of invocation with structured ValueRefusal telemetry and intact single-use recovery.
/// Arrange: a registered port that panics if invoked, (a) Fresh Mint with InnerFamilyCall when Terminal expects StageExecution, (b) Terminal Mint ResumeByKey with SagaFinalizer, and (c) Compensable ResaleTransfer ResumeByKey with InnerFamilyCall when declared primary is StageExecution.
/// Act: invoke call_delivery_stage for all three cases under scoped telemetry capture.
/// Assert: all three equal their whole expected ValueRefusal ReceiptFormRefusal error without calling the member, the Fresh Mint refusal returns all four single-use wrappers intact, and structured ValueRefusal telemetry is emitted.
#[test]
fn call_delivery_stage_refuses_disallowed_execution_scopes() {
    // Arrange
    let deps = deps_with_port(ScriptedDeliveryStagePort::new(|_, _| {
        panic!("port must not be invoked on execution scope refusal")
    }));
    let mint_params = build_delivery_stage_call_params(Default::default());
    let wrong_fresh_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let fresh_payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        idempotency_key: Some(wrong_fresh_key),
        ..Default::default()
    });
    let expected_fresh_err =
        DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
            operation_kind: DeliveryStageOperationKind::Mint,
            expected_slot: DeliveryStageInputSlot::DeliveryStatement,
            rejected_form: None,
            unconsumed_inputs: recover_from_fresh(DeliveryStageFreshInput::Mint(Box::new(
                crate::port::build_mint_delivery_input(Default::default()),
            ))),
        });

    let finalizer_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let terminal_resume_finalizer =
        build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
            idempotency_key: Some(finalizer_key),
            envelope: Some(DeliveryStageInvocationEnvelope::ResumeByKey(
                build_delivery_stage_resume_by_key_request(Default::default()),
            )),
            ..Default::default()
        });

    let comp_resale_params = build_delivery_stage_call_params(DeliveryStageCallParamsOverrides {
        port_params: Some(build_delivery_stage_port_params(
            DeliveryStagePortParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ResaleTransfer(
                    build_resale_transfer_form(Default::default()),
                )),
                finality: Some(compensable_finality()),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let comp_wrong_primary_resume =
        build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
            idempotency_key: Some(wrong_fresh_key),
            envelope: Some(DeliveryStageInvocationEnvelope::ResumeByKey(
                build_delivery_stage_resume_by_key_request(
                    DeliveryStageResumeByKeyRequestOverrides {
                        operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });

    // Act
    let (res_fresh, tel_fresh) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(&deps, mint_params, fresh_payload))
    });
    let err_fresh = res_fresh.expect_err("Fresh with mismatched execution scope must refuse");
    let (res_term_fin, tel_term_fin) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(
            &deps,
            mint_params,
            terminal_resume_finalizer,
        ))
    });
    let err_term_fin =
        res_term_fin.expect_err("Terminal ResumeByKey with SagaFinalizer must refuse");
    let (res_comp_primary, tel_comp_primary) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(
            &deps,
            comp_resale_params,
            comp_wrong_primary_resume,
        ))
    });
    let err_comp_primary =
        res_comp_primary.expect_err("Compensable ResumeByKey with wrong primary scope must refuse");

    // Assert
    assert_eq!(err_fresh, expected_fresh_err);
    assert!(err_fresh.member_source().is_none());
    assert_eq!(
        err_fresh.into_unconsumed_inputs(),
        expected_fresh_err.into_unconsumed_inputs()
    );
    assert_receipt_form_refusal_telemetry(&tel_fresh, "mint", "fresh", "delivery_statement", true);

    assert_eq!(
        err_term_fin,
        DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
            operation_kind: DeliveryStageOperationKind::Mint,
            expected_slot: DeliveryStageInputSlot::DeliveryStatement,
            rejected_form: None,
            unconsumed_inputs: None,
        })
    );
    assert!(err_term_fin.member_source().is_none());
    assert!(err_term_fin.into_unconsumed_inputs().is_none());
    assert_receipt_form_refusal_telemetry(
        &tel_term_fin,
        "mint",
        "resume_by_key",
        "delivery_statement",
        false,
    );

    assert_eq!(
        err_comp_primary,
        DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
            operation_kind: DeliveryStageOperationKind::ResaleTransfer,
            expected_slot: DeliveryStageInputSlot::DeliveryStatement,
            rejected_form: None,
            unconsumed_inputs: None,
        })
    );
    assert!(err_comp_primary.member_source().is_none());
    assert!(err_comp_primary.into_unconsumed_inputs().is_none());
    assert_receipt_form_refusal_telemetry(
        &tel_comp_primary,
        "resale_transfer",
        "resume_by_key",
        "delivery_statement",
        false,
    );
} // call_delivery_stage_refuses_disallowed_execution_scopes
