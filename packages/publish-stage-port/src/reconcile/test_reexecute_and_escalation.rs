//! Unit tests for authorized key-only `invoke(ResumeByKey)` re-execution, port-settled vs reconcile-settled outcomes, and re-execution error/validation paths in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode,
    build_execution_stage_idempotency_key, build_fencing_token,
};
use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::declaration::{
    CatalogPricingTier, KeyDerivationLineage, PublishKeyHierarchyFormOverrides,
    PublishStageCrashRepetitionBehavior, PublishStageFinalityDeclarationOverrides,
    PublishStageFinalityMode, PublishStageInputFormsOverrides, PublishStageMemberDeclaration,
    PublishStageMemberDeclarationOverrides, PublishStageOperationKind,
    PublishStagePlanParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_stage_finality_declaration, build_publish_stage_input_forms,
    build_publish_stage_member_declaration, build_publish_stage_plan_params,
};
use crate::error::{
    PostEffectMemberErrorParams, PreEffectRefusalErrorParams, PublishStageError,
    PublishStageFailedCapability, PublishStagePostEffectDisposition,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction,
};
use crate::port::{
    BootstrapDependencyClosureOutputOverrides, DerivePublisherKeysOutputOverrides,
    PublishDeploymentOutputOverrides, PublishStageOutput, PublishStageSettlementObservation,
    build_bootstrap_dependency_closure_output, build_derive_publisher_keys_output,
    build_publish_deployment_output,
};

use super::test_harness::{
    INITIAL_STORE_UNIX_MILLIS, LAPSE_ADVANCE_MILLIS, ScriptedPublishPort, SeedLeaseParams,
    StoreHarness, block_on_future, build_encrypted_single_use_output_envelope,
    build_payload_at_initial_clock, build_public_output_envelope, reclaimed_token_after_initial,
};
use super::test_telemetry::with_captured_telemetry;
use super::{
    PublishStageReconcileOutcome, PublishStageReconcileParamsOverrides,
    PublishStageReconcilePayloadOverrides, PublishStageReconcileProtocolError,
    PublishStageReconcileResolutionKind, PublishStageReconciledOutputPayload,
    PublishStageReexecutionTrigger, reconcile_publish_stage,
};

fn declaration_with_repeatable_compensable() -> PublishStageMemberDeclaration {
    let compensable =
        build_publish_stage_finality_declaration(PublishStageFinalityDeclarationOverrides {
            finality_mode: Some(PublishStageFinalityMode::Compensable),
            crash_repetition: Some(
                PublishStageCrashRepetitionBehavior::MayRepeatAfterCrashRequiresPlanAdmission,
            ),
            ..Default::default()
        });
    build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
        finality_declarations: Some(BTreeMap::from([(
            PublishStageFinalityMode::Compensable,
            compensable,
        )])),
        ..Default::default()
    })
}

/// Covers: XA-03, BRANCH-RECONCILE-REEXECUTE-ERROR
/// Contract: reconcile_publish_stage triggers key-only invoke(ResumeByKey) under the reclaimed fencing token on NoEffectRecorded or admitted IndeterminateUnqueryable and propagates invoke Err(invoke_err) unchanged.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::observe_settlement -> IPublishStagePort::invoke(ResumeByKey).
/// Mocked: IdempotencyStorePortSubstitute holding lapsed leases and ScriptedPublishPort returning Err from invoke.
/// Arrange: two lapsed leases — (a) NoEffectRecorded and (b) IndeterminateUnqueryable with MayRepeatAfterCrashRequiresPlanAdmission and admit_crash_repetition == true — both scripted to fail in invoke.
/// Act: invoke reconcile_publish_stage on both leases inside captured telemetry.
/// Assert: both return exact invoke_err unchanged, emit timing_policy.lease_duration_millis twice (reclamation + re-execution), and pass ResumeByKey with Some(reclaimed_token) to invoke.
#[test]
fn reexecute_error_propagates_for_no_effect_and_admitted_crash_repetition() {
    // Arrange
    let make_err = || {
        PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PublishStagePreEffectDisposition::PreEffectFailure,
            operation: PublishStageOperationKind::PublishDeployment,
            failed_capability: PublishStageFailedCapability::MetadataAndSidecarRegistration,
            recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
            detail: PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use_inputs: Vec::new(),
        })
    };
    let scenarios = [
        (
            0x71_u8,
            PublishStageSettlementObservation::NoEffectRecorded,
            None,
            false,
        ),
        (
            0x72_u8,
            PublishStageSettlementObservation::IndeterminateUnqueryable,
            Some(declaration_with_repeatable_compensable()),
            true,
        ),
    ];

    // Act & Assert
    for (corr_byte, observation, decl_opt, admit_crash_repetition) in scenarios {
        let store = StoreHarness::new();
        let key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
                ..Default::default()
            },
        );
        let payload = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides {
            idempotency_key: Some(key),
            ..Default::default()
        });
        let _ = store.seed_lease(SeedLeaseParams {
            stage_key: key,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            custody_inputs: Vec::new(),
            deduplication_identity: None,
            composite_fingerprint: None,
            lapse_lease: true,
        });
        let (port, port_state) =
            ScriptedPublishPort::new(Some(Ok(observation)), Some(Err(make_err())));
        let deps = store.build_deps_with_port(port, decl_opt);
        let params = store.build_params(PublishStageReconcileParamsOverrides {
            plan_params: Some(build_publish_stage_plan_params(
                PublishStagePlanParamsOverrides {
                    admit_crash_repetition: Some(admit_crash_repetition),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

        let (result, telemetry) = with_captured_telemetry(|| {
            block_on_future(reconcile_publish_stage(&deps, params, payload))
        });

        assert_eq!(result, Err(make_err()));
        let policy_events = telemetry
            .events
            .iter()
            .filter(|e| {
                e.values()
                    .any(|v| v == "timing_policy.lease_duration_millis")
            })
            .count();
        assert!(policy_events >= 2);
        let guard = port_state.lock().unwrap();
        assert_eq!(guard.invoke_calls.len(), 1);
        assert!(guard.invoke_calls[0].is_resume_by_key);
        assert_eq!(
            guard.invoke_calls[0].fencing_token,
            Some(reclaimed_token_after_initial())
        );
    }
} // reexecute_error_propagates_for_no_effect_and_admitted_crash_repetition

/// Covers: XA-03, BRANCH-RECONCILE-REEXECUTE-OUTPUT-INVALID
/// Contract: reconcile_publish_stage refuses re-executed outputs whose operation mismatches (ReceiptValidation) or whose Some(envelope) fails fencing or IdempotencyOutcomeRecord validation (IdempotencyCustody) ahead of SettleStageOutcome.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::invoke(ResumeByKey).
/// Mocked: ScriptedPublishPort returning NoEffectRecorded then three invalid invoke outputs.
/// Arrange: three lapsed leases with invoke returning (a) wrong operation DerivePublisherKeys, (b) fencing token sequence 7 != 2, and (c) mismatched encrypted slot custody mode.
/// Act: invoke reconcile_publish_stage on all three cases.
/// Assert: each returns SettledPostEffectFailure with the expected capability and downcast PublishStageReconcileProtocolError variant.
#[test]
fn reexecute_invalid_output_cases_fail_closed() {
    // Arrange
    let wrong_tok = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(7_u64),
    });
    let reclaimed = reclaimed_token_after_initial();
    let settled_ts = INITIAL_STORE_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS + 100;
    let cases = [
        (
            0x81_u8,
            PublishStageOutput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_output(
                DerivePublisherKeysOutputOverrides::default(),
            ))),
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageReconcileProtocolError::OutputOperationMismatch {
                expected_operation: PublishStageOperationKind::PublishDeployment,
                actual_operation: PublishStageOperationKind::DerivePublisherKeys,
            },
        ),
        (
            0x82_u8,
            PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
                PublishDeploymentOutputOverrides {
                    settlement_outcome_envelope: Some(Some(build_public_output_envelope(
                        wrong_tok, settled_ts,
                    ))),
                    ..Default::default()
                },
            ))),
            PublishStageFailedCapability::IdempotencyCustody,
            PublishStageReconcileProtocolError::SettlementEnvelopeFencingMismatch {
                expected_token: reclaimed,
                actual_token: wrong_tok,
            },
        ),
        (
            0x83_u8,
            PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
                PublishDeploymentOutputOverrides {
                    settlement_outcome_envelope: Some(Some(
                        build_encrypted_single_use_output_envelope(reclaimed, settled_ts),
                    )),
                    ..Default::default()
                },
            ))),
            PublishStageFailedCapability::IdempotencyCustody,
            PublishStageReconcileProtocolError::InvalidOutcomeRecord(
                IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch,
            ),
        ),
    ];

    // Act & Assert
    for (corr_byte, invoke_output, expected_cap, expected_protocol_err) in cases {
        let store = StoreHarness::new();
        let key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
                ..Default::default()
            },
        );
        let payload = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides {
            idempotency_key: Some(key),
            ..Default::default()
        });
        let _ = store.seed_lease(SeedLeaseParams {
            stage_key: key,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            custody_inputs: Vec::new(),
            deduplication_identity: None,
            composite_fingerprint: None,
            lapse_lease: true,
        });
        let (port, _) = ScriptedPublishPort::new(
            Some(Ok(PublishStageSettlementObservation::NoEffectRecorded)),
            Some(Ok(invoke_output)),
        );
        let deps = store.build_deps_with_port(port, None);
        let params = store.build_params(Default::default());

        let err = block_on_future(reconcile_publish_stage(&deps, params, payload))
            .expect_err("invalid re-execution output must fail closed");
        let expected_err =
            PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                disposition: PublishStagePostEffectDisposition::SettledPostEffect,
                operation: PublishStageOperationKind::PublishDeployment,
                failed_capability: expected_cap,
                recovery_action: PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
                source: Box::new(expected_protocol_err.clone()),
            });
        assert_eq!(err, expected_err);
        assert_eq!(
            err.downcast_member_source::<PublishStageReconcileProtocolError>(),
            Some(&expected_protocol_err)
        );
    }
} // reexecute_invalid_output_cases_fail_closed

/// Covers: PC-01, PC-02, PC-03, FF-09, XA-03, BRANCH-RECONCILE-REEXECUTE-SETTLED-BY-PORT
/// Contract: reconcile_publish_stage accepts member-internal settlement when invoke(ResumeByKey) returns matching operation with settlement_outcome_envelope: None, returning Complete(output) and settled_response: None.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::observe_settlement -> IPublishStagePort::invoke(ResumeByKey).
/// Mocked: IdempotencyStorePortSubstitute and ScriptedPublishPort returning DerivePublisherKeys with settlement_outcome_envelope: None.
/// Arrange: seed a lapsed DerivePublisherKeys lease and script observe_settlement(NoEffectRecorded) followed by invoke returning DerivePublisherKeys with settlement_outcome_envelope: None.
/// Act: invoke reconcile_publish_stage inside captured telemetry.
/// Assert: returns ReexecutedAndSettled with trigger NoEffectRecorded, Complete(DerivePublisherKeys), settled_response == None, and resolution_kind = "reexecuted_and_settled".
#[test]
fn reexecute_settled_by_port_returns_complete_without_duplicate_store_write() {
    // Arrange
    let store = StoreHarness::new();
    let payload = build_payload_at_initial_clock(Default::default());
    let (prev_tok, _) = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let drv_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::DerivePublisherKeys),
        ..Default::default()
    });
    let drv_output = PublishStageOutput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides {
            settlement_outcome_envelope: Some(None),
            ..Default::default()
        }),
    ));
    let (port, _) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::NoEffectRecorded)),
        Some(Ok(drv_output)),
    );
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(PublishStageReconcileParamsOverrides {
        plan_params: Some(drv_plan),
        ..Default::default()
    });

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_publish_stage(&deps, params, payload))
    });

    // Assert
    let outcome = result.expect("port-settled re-execution must succeed");
    assert_eq!(
        outcome.resolution_kind(),
        PublishStageReconcileResolutionKind::ReexecutedAndSettled
    );
    match outcome {
        PublishStageReconcileOutcome::ReexecutedAndSettled(reexec) => {
            assert_eq!(reexec.previous_lapsed_token, prev_tok);
            assert_eq!(
                reexec.reclaimed_fencing_token,
                reclaimed_token_after_initial()
            );
            assert_eq!(
                reexec.trigger,
                PublishStageReexecutionTrigger::NoEffectRecorded
            );
            assert!(reexec.settled_response.is_none());
            assert!(matches!(
                reexec.reexecuted_output,
                PublishStageReconciledOutputPayload::Complete(_)
            ));
        }
        PublishStageReconcileOutcome::AlreadySettledReplay(_)
        | PublishStageReconcileOutcome::ObservedOutputSettled(_)
        | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
        | PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
            panic!("expected ReexecutedAndSettled")
        }
    }
    assert!(telemetry.events.iter().any(|e| {
        e.get("resolution_kind").map(String::as_str) == Some("reexecuted_and_settled")
    }));
} // reexecute_settled_by_port_returns_complete_without_duplicate_store_write

/// Covers: PC-01, PC-02, PC-03, FF-09, XA-03, BRANCH-RECONCILE-REEXECUTE-SETTLED-BY-RECONCILE
/// Contract: reconcile_publish_stage settles a re-executed output carrying a valid Some(envelope) via SettleStageOutcome, returning Complete on BootstrapDependencyClosure (First Finder escrow) and CustodiedDeriveKeys with slot-0 output custody on DerivePublisherKeys under AdmittedCrashRepetition.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::observe_settlement -> IPublishStagePort::invoke(ResumeByKey) -> call_idempotency_store(SettleStageOutcome).
/// Mocked: IdempotencyStorePortSubstitute and ScriptedPublishPort for BootstrapDependencyClosure and DerivePublisherKeys.
/// Arrange: seed one lapsed BootstrapDependencyClosure escrow lease (NoEffectRecorded) and one lapsed DerivePublisherKeys lease (IndeterminateUnqueryable + admitted crash repetition), both returning valid fenced envelopes.
/// Act: invoke reconcile_publish_stage on both leases.
/// Assert: escrow resolves to ReexecutedAndSettled(NoEffectRecorded, Complete, Some(_)); DerivePublisherKeys resolves to ReexecutedAndSettled(AdmittedCrashRepetition, CustodiedDeriveKeys, Some(resp)) with 1 encrypted slot-0 confirmation.
#[test]
fn reexecute_settled_by_reconcile_commits_escrow_and_custodied_derive_keys() {
    // Arrange 1: First Finder escrow BootstrapDependencyClosure (NoEffectRecorded)
    let reclaimed = reclaimed_token_after_initial();
    let settled_ts = INITIAL_STORE_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS + 100;
    let store_esc = StoreHarness::new();
    let payload_esc = build_payload_at_initial_clock(Default::default());
    let _ = store_esc.seed_lease(SeedLeaseParams {
        stage_key: payload_esc.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let esc_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
        chain_namespace: Some(Caip2ChainNamespace::ChainPq),
        catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
        key_hierarchy_form: Some(build_publish_key_hierarchy_form(
            PublishKeyHierarchyFormOverrides {
                lineage: Some(KeyDerivationLineage::FirstFinderRandom),
                publisher_seed_form: Some(None),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let esc_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        payment_asset_form: Some(None),
        publisher_seed_form: Some(None),
        authority_proof_class: Some(None),
        claim_voucher_form: Some(None),
        ..Default::default()
    });
    let esc_output = PublishStageOutput::BootstrapDependencyClosure(Box::new(
        build_bootstrap_dependency_closure_output(BootstrapDependencyClosureOutputOverrides {
            settlement_outcome_envelope: Some(Some(build_public_output_envelope(
                reclaimed, settled_ts,
            ))),
            ..Default::default()
        }),
    ));
    let (port_esc, _) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::NoEffectRecorded)),
        Some(Ok(esc_output)),
    );
    let deps_esc = store_esc.build_deps_with_port(port_esc, None);
    let params_esc = store_esc.build_params(PublishStageReconcileParamsOverrides {
        plan_params: Some(esc_plan),
        input_forms: Some(esc_inputs),
        ..Default::default()
    });

    // Arrange 2: DerivePublisherKeys with AdmittedCrashRepetition
    let store_drv = StoreHarness::new();
    let key_drv = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x91_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let payload_drv = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides {
        idempotency_key: Some(key_drv),
        ..Default::default()
    });
    let _ = store_drv.seed_lease(SeedLeaseParams {
        stage_key: key_drv,
        custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let drv_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::DerivePublisherKeys),
        admit_crash_repetition: Some(true),
        ..Default::default()
    });
    let drv_output = PublishStageOutput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides {
            settlement_outcome_envelope: Some(Some(build_encrypted_single_use_output_envelope(
                reclaimed, settled_ts,
            ))),
            ..Default::default()
        }),
    ));
    let (port_drv, _) = ScriptedPublishPort::new(
        Some(Ok(
            PublishStageSettlementObservation::IndeterminateUnqueryable,
        )),
        Some(Ok(drv_output)),
    );
    let deps_drv =
        store_drv.build_deps_with_port(port_drv, Some(declaration_with_repeatable_compensable()));
    let params_drv = store_drv.build_params(PublishStageReconcileParamsOverrides {
        plan_params: Some(drv_plan),
        ..Default::default()
    });

    // Act
    let out_esc = block_on_future(reconcile_publish_stage(&deps_esc, params_esc, payload_esc))
        .expect("escrow re-execution settlement must succeed");
    let out_drv = block_on_future(reconcile_publish_stage(&deps_drv, params_drv, payload_drv))
        .expect("derive keys re-execution settlement must succeed");

    // Assert
    match out_esc {
        PublishStageReconcileOutcome::ReexecutedAndSettled(reexec) => {
            assert_eq!(
                reexec.trigger,
                PublishStageReexecutionTrigger::NoEffectRecorded
            );
            assert!(matches!(
                reexec.reexecuted_output,
                PublishStageReconciledOutputPayload::Complete(_)
            ));
            assert!(reexec.settled_response.is_some());
        }
        PublishStageReconcileOutcome::AlreadySettledReplay(_)
        | PublishStageReconcileOutcome::ObservedOutputSettled(_)
        | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
        | PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
            panic!("expected ReexecutedAndSettled")
        }
    }
    match out_drv {
        PublishStageReconcileOutcome::ReexecutedAndSettled(reexec) => {
            assert_eq!(
                reexec.trigger,
                PublishStageReexecutionTrigger::AdmittedCrashRepetition
            );
            assert!(matches!(
                reexec.reexecuted_output,
                PublishStageReconciledOutputPayload::CustodiedDeriveKeys(_)
            ));
            let resp = reexec.settled_response.expect(
                "reconcile-committed DerivePublisherKeys must carry Some(settled_response)",
            );
            assert_eq!(resp.output_custody_confirmations.len(), 1);
            assert!(resp.output_custody_confirmations[0].encrypted_at_rest);
        }
        PublishStageReconcileOutcome::AlreadySettledReplay(_)
        | PublishStageReconcileOutcome::ObservedOutputSettled(_)
        | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
        | PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
            panic!("expected ReexecutedAndSettled")
        }
    }
} // reexecute_settled_by_reconcile_commits_escrow_and_custodied_derive_keys
