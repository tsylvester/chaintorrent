//! Unit tests for `PairingStageCallDeps` `Debug`, `PairingStageCallParams` canonical `Ord`, and `invoke_pairing_stage` dispatch, recovery, and secret-free `tracing` spans/events.

use std::collections::BTreeSet;
use std::sync::Arc;

use subtle::ConstantTimeEq;

use crate::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingOutputSlot,
    PairingRecoverableSingleUseInputs, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingStageDeclaration, PairingStageIdentifier,
    PairingStagePlanParamsConstructorParamsOverrides, Q17gCommitRevealCoverage,
    Q17gDeclarationParams, Q17gKemSuiteCoverage, VerifiedAdmissionSettlementTier,
    build_commit_reveal_root_wrap_recovery, build_hedged_coins_recovery,
    build_pairing_stage_declaration, build_pairing_stage_plan_params, build_qr_root_wrap_recovery,
    build_reader_unwrap_recovery,
};
use crate::error::{
    PairingFailedCapability, PairingPreEffectDisposition,
    PairingPreEffectMemberErrorParamsOverrides, PairingPreEffectRefusalDetail,
    PairingPreEffectRefusalParamsOverrides, PairingRecoverableInputsKind, PairingRecoveryAction,
    PairingStageError, SyntheticPairingMemberError, build_pairing_stage_error,
    build_pre_effect_member_pairing_stage_error,
};
use crate::port::{
    PairingOutputKind, PairingStageInput, PairingStagePayloadOverrides, RootWrapBootstrapInput,
    RootWrapSecretsInputOverrides, build_commit_reveal_wrap_bootstrap_input,
    build_pairing_stage_payload, build_qr512_wrap_bootstrap_input, build_reader_bootstrap_input,
    build_reader_unwrap_secrets_input, build_root_challenge_input, build_root_wrap_secrets_input,
};

use super::interface::{PairingStageCallDeps, PairingStageCallParams, PairingStageMemberMap};
use super::invoke_pairing_stage;
use super::mock::{
    PairingStageCallDepsOverrides, PairingStageCallParamsOverrides, build_pairing_stage_call_deps,
    build_pairing_stage_call_params, mock_invoke_pairing_stage,
};
use super::test::{
    CapturingTracingSubscriber, InMemoryPairingStagePort, TestPortFaultMode, poll_ready_once,
};

/// Covers: IW-05, XA-02, X33, BRANCH-CALL-DEPS-DEBUG-AND-PARAMS-ORDER
/// Contract: PairingStageCallDeps formats only ordered registered member spellings without inspecting collaborator internals, and PairingStageCallParams orders deterministically by identifier then plan_params.
/// Arrange: an empty PairingStageCallDeps, a Q17g-populated PairingStageCallDeps, and three distinct PairingStageCallParams collected into a BTreeSet.
/// Act: format both deps via Debug, compare params via Ord::cmp, and collect them into BTreeSet.
/// Assert: empty deps Debug renders empty members list, populated deps Debug contains "q17g" and no collaborator internals, and BTreeSet iteration matches strictly ascending Ord order.
#[test]
fn call_deps_debug_is_secret_free_and_call_params_orders_canonically() {
    // Arrange
    let empty_deps = build_pairing_stage_call_deps(PairingStageCallDepsOverrides::default());
    let populated_deps = InMemoryPairingStagePort::new(
        build_pairing_stage_declaration(Default::default()),
        protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor::DualStage,
        TestPortFaultMode::Compliant,
    )
    .deps_for_q17g();
    let params_pure_bootstrap = build_pairing_stage_call_params(PairingStageCallParamsOverrides {
        identifier: Some(PairingStageIdentifier::Q17g),
        plan_params: Some(build_pairing_stage_plan_params(
            PairingStagePlanParamsConstructorParamsOverrides {
                kem_suite: Some(PairingKemSuite::PureMlKem1024),
                session_form: Some(PairingSessionFormDescriptor::ReaderBootstrapPrepare),
                ..Default::default()
            },
        )),
    });
    let params_pure_challenge = build_pairing_stage_call_params(PairingStageCallParamsOverrides {
        identifier: Some(PairingStageIdentifier::Q17g),
        plan_params: Some(build_pairing_stage_plan_params(
            PairingStagePlanParamsConstructorParamsOverrides {
                kem_suite: Some(PairingKemSuite::PureMlKem1024),
                session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
                ..Default::default()
            },
        )),
    });
    let params_hybrid_bootstrap =
        build_pairing_stage_call_params(PairingStageCallParamsOverrides {
            identifier: Some(PairingStageIdentifier::Q17g),
            plan_params: Some(build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides {
                    kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
                    session_form: Some(PairingSessionFormDescriptor::ReaderBootstrapPrepare),
                    ..Default::default()
                },
            )),
        });

    // Act
    let empty_debug = format!("{empty_deps:?}");
    let populated_debug = format!("{populated_deps:?}");
    let ordered: Vec<PairingStageCallParams> = BTreeSet::from([
        params_hybrid_bootstrap.clone(),
        params_pure_challenge.clone(),
        params_pure_bootstrap.clone(),
    ])
    .into_iter()
    .collect();

    // Assert
    assert!(empty_deps.members.is_empty());
    assert!(empty_debug.contains("PairingStageCallDeps"));
    assert!(empty_debug.contains("[]"));
    assert!(populated_debug.contains("PairingStageCallDeps"));
    assert!(populated_debug.contains("q17g"));
    assert!(!populated_debug.contains("InMemoryPairingStagePort"));
    assert_eq!(
        ordered,
        vec![
            params_pure_bootstrap,
            params_pure_challenge,
            params_hybrid_bootstrap,
        ]
    );
    assert!(ordered.windows(2).all(|pair| pair[0] < pair[1]));
} // call_deps_debug_is_secret_free_and_call_params_orders_canonically

/// Covers: IW-05, XA-02, X33, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: invoke_pairing_stage refuses an unselected PairingStageIdentifier fail-closed with ValueRefusal, UnselectedIdentifier, intact constant-time-verified single-use recovery across all five input arms, and a secret-free tracing error outcome event.
/// Arrange: empty PairingStageCallDeps and five payloads covering BootstrapPrepare, ChallengeEncapsulate, Qr512Direct ConfirmAndWrap, CommitRevealSession ConfirmAndWrap, and VerifyAndUnwrap with a capturing tracing subscriber.
/// Act: invoke invoke_pairing_stage for each payload under tracing::subscriber::with_default.
/// Assert: every call equals the whole expected PairingStageError (ValueRefusal, UnselectedIdentifier { identifier: Q17g }, StageMemberSelection, RegisterPairingMemberAtCompositionRoot, matching PairingRecoverableInputsKind) with None member_source and ct_eq single-use recovery, and emits a secret-free pairing_stage_call span and outcome event carrying duration_micros.
#[test]
fn invoke_pairing_stage_refuses_unselected_identifier_and_recovers_all_single_use_arms() {
    // Arrange
    let deps = build_pairing_stage_call_deps(Default::default());
    let params = build_pairing_stage_call_params(Default::default());
    let cases: [(
        &str,
        &str,
        PairingStageInput,
        PairingStageError,
        PairingRecoverableInputsKind,
        PairingRecoverableSingleUseInputs,
    ); 5] = [
        (
            "bootstrap_prepare",
            "BRANCH-CALL-UNSELECTED-IDENTIFIER",
            PairingStageInput::BootstrapPrepare(build_reader_bootstrap_input(Default::default())),
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                detail: Some(PairingPreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: PairingStageIdentifier::Q17g,
                }),
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::NoneSupplied),
            }),
            PairingRecoverableInputsKind::NoneSupplied,
            PairingRecoverableSingleUseInputs::NoneSupplied,
        ),
        (
            "challenge_encapsulate",
            "BRANCH-CALL-UNSELECTED-IDENTIFIER",
            PairingStageInput::ChallengeEncapsulate(build_root_challenge_input(Default::default())),
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                detail: Some(PairingPreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: PairingStageIdentifier::Q17g,
                }),
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
                    build_hedged_coins_recovery(Default::default()),
                )),
            }),
            PairingRecoverableInputsKind::HedgedCoins,
            PairingRecoverableSingleUseInputs::HedgedCoins(build_hedged_coins_recovery(
                Default::default(),
            )),
        ),
        (
            "confirm_and_wrap_qr512",
            "BRANCH-CALL-UNSELECTED-IDENTIFIER",
            PairingStageInput::ConfirmAndWrap(build_root_wrap_secrets_input(
                RootWrapSecretsInputOverrides {
                    bootstrap: Some(RootWrapBootstrapInput::Qr512Direct(
                        build_qr512_wrap_bootstrap_input(Default::default()),
                    )),
                    ..Default::default()
                },
            )),
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                detail: Some(PairingPreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: PairingStageIdentifier::Q17g,
                }),
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
                    build_qr_root_wrap_recovery(Default::default()),
                )),
            }),
            PairingRecoverableInputsKind::QrRootWrap,
            PairingRecoverableSingleUseInputs::QrRootWrap(build_qr_root_wrap_recovery(
                Default::default(),
            )),
        ),
        (
            "confirm_and_wrap_commit_reveal",
            "BRANCH-CALL-UNSELECTED-IDENTIFIER",
            PairingStageInput::ConfirmAndWrap(build_root_wrap_secrets_input(
                RootWrapSecretsInputOverrides {
                    bootstrap: Some(RootWrapBootstrapInput::CommitRevealSession(Box::new(
                        build_commit_reveal_wrap_bootstrap_input(Default::default()),
                    ))),
                    ..Default::default()
                },
            )),
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                detail: Some(PairingPreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: PairingStageIdentifier::Q17g,
                }),
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
                    build_commit_reveal_root_wrap_recovery(Default::default()),
                )),
            }),
            PairingRecoverableInputsKind::CommitRevealRootWrap,
            PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
                build_commit_reveal_root_wrap_recovery(Default::default()),
            ),
        ),
        (
            "verify_and_unwrap",
            "BRANCH-CALL-UNSELECTED-IDENTIFIER",
            PairingStageInput::VerifyAndUnwrap(build_reader_unwrap_secrets_input(
                Default::default(),
            )),
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                detail: Some(PairingPreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: PairingStageIdentifier::Q17g,
                }),
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::ReaderUnwrap(
                    build_reader_unwrap_recovery(Default::default()),
                )),
            }),
            PairingRecoverableInputsKind::ReaderUnwrap,
            PairingRecoverableSingleUseInputs::ReaderUnwrap(build_reader_unwrap_recovery(
                Default::default(),
            )),
        ),
    ];
    let subscriber = CapturingTracingSubscriber::default();

    // Act
    let results: Vec<_> = tracing::subscriber::with_default(subscriber.clone(), || {
        cases
            .into_iter()
            .map(
                |(
                    case_name,
                    branch_tag,
                    input,
                    expected_outer_err,
                    expected_kind,
                    expected_recovery,
                )| {
                    let payload = build_pairing_stage_payload(PairingStagePayloadOverrides {
                        input: Some(input),
                        ..Default::default()
                    });
                    let outcome =
                        poll_ready_once(invoke_pairing_stage(&deps, params.clone(), payload));
                    (
                        case_name,
                        branch_tag,
                        outcome,
                        expected_outer_err,
                        expected_kind,
                        expected_recovery,
                    )
                },
            )
            .collect()
    });

    // Assert
    for (case_name, branch_tag, outcome, expected_outer_err, expected_kind, expected_recovery) in
        results
    {
        let err = outcome.expect_err("empty member map must refuse dispatch fail-closed");
        assert_eq!(
            err, expected_outer_err,
            "case {case_name} ({branch_tag}) outer PairingStageError mismatch"
        );
        assert!(
            err.member_source().is_none(),
            "case {case_name} ({branch_tag}) must carry zero opaque member source"
        );
        assert_eq!(
            err.recoverable_inputs_kind(),
            expected_kind,
            "case {case_name} ({branch_tag}) recoverable_inputs_kind mismatch"
        );
        let recovered = err.into_recoverable_single_use_inputs();
        assert!(
            bool::from(recovered.ct_eq(&expected_recovery)),
            "case {case_name} ({branch_tag}) single-use recovery ct_eq mismatch"
        );
    }
    let spans = subscriber.spans.lock().expect("spans lock");
    let events = subscriber.events.lock().expect("events lock");
    assert_eq!(spans.len(), 5);
    assert_eq!(events.len(), 5);
    for span in spans.iter() {
        assert_eq!(span.target_name, "pairing_stage_call");
        assert_eq!(
            span.fields.get("member_identifier").map(String::as_str),
            Some("q17g")
        );
        assert!(span.fields.contains_key("execution_scope"));
        assert!(span.fields.contains_key("issued_at_unix_millis"));
    }
    for event in events.iter() {
        assert!(event.fields.contains_key("duration_micros"));
        assert_eq!(
            event.fields.get("disposition").map(String::as_str),
            Some("value_refusal")
        );
        assert_eq!(
            event.fields.get("refusal_kind").map(String::as_str),
            Some("unselected_identifier")
        );
    }
} // invoke_pairing_stage_refuses_unselected_identifier_and_recovers_all_single_use_arms

/// Covers: IW-05, XA-02, X33, BRANCH-CALL-SELECTED-MEMBER-SUCCESS
/// Contract: invoke_pairing_stage dispatches to the registered member inside the pairing_stage_call span, emits a secret-free structured outcome event recording duration_micros and output projections, and returns Ok(PairingStageOutput) directly.
/// Arrange: Q17g-populated compliant InMemoryPairingStagePort, ReaderBootstrapPrepare plan params and payload, and a capturing tracing subscriber.
/// Act: invoke invoke_pairing_stage under tracing::subscriber::with_default and also verify mock_invoke_pairing_stage matches PairingStageCallFn.
/// Assert: returns Ok(PreparedBootstrap) directly with matching kind(), session_form(), and output_slot(), emits pairing_stage_call span and structured event with duration_micros and output metadata, and mock_invoke_pairing_stage resolves to Ok(PreparedBootstrap).
#[test]
fn invoke_pairing_stage_dispatches_selected_member_success_with_telemetry() {
    // Arrange
    let declaration = PairingStageDeclaration::new_q17g(Q17gDeclarationParams {
        kem_suite_coverage: Q17gKemSuiteCoverage::BothTargetAndHybridFloor,
        commit_reveal_coverage: Q17gCommitRevealCoverage::BothQr512AndCommitThenReveal,
        chain_stage_coverage:
            protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor::DualStage,
        minimum_admission_tier: VerifiedAdmissionSettlementTier::Soft,
    });
    let deps = InMemoryPairingStagePort::new(
        declaration,
        protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor::DualStage,
        TestPortFaultMode::Compliant,
    )
    .deps_for_q17g();
    let params = build_pairing_stage_call_params(PairingStageCallParamsOverrides {
        identifier: Some(PairingStageIdentifier::Q17g),
        plan_params: Some(build_pairing_stage_plan_params(
            PairingStagePlanParamsConstructorParamsOverrides {
                kem_suite: Some(PairingKemSuite::PureMlKem1024),
                commit_reveal_form: Some(
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
                ),
                sas_confirmation_form: Some(
                    PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
                ),
                session_form: Some(PairingSessionFormDescriptor::ReaderBootstrapPrepare),
                ..Default::default()
            },
        )),
    });
    let payload = build_pairing_stage_payload(Default::default());
    let subscriber = CapturingTracingSubscriber::default();

    // Act
    let output = tracing::subscriber::with_default(subscriber.clone(), || {
        poll_ready_once(invoke_pairing_stage(&deps, params.clone(), payload))
            .expect("selected compliant member succeeds")
    });
    let mock_output = poll_ready_once(mock_invoke_pairing_stage(
        &deps,
        params,
        build_pairing_stage_payload(Default::default()),
    ))
    .expect("mock_invoke_pairing_stage resolves to Ok");

    // Assert
    assert_eq!(output.kind(), PairingOutputKind::PreparedBootstrap);
    assert_eq!(
        output.session_form(),
        PairingSessionFormDescriptor::ReaderBootstrapPrepare
    );
    assert_eq!(
        output.output_slot(),
        PairingOutputSlot::PreparedReaderBootstrap
    );
    assert_eq!(mock_output.kind(), PairingOutputKind::PreparedBootstrap);
    let spans = subscriber.spans.lock().expect("spans lock");
    let events = subscriber.events.lock().expect("events lock");
    assert_eq!(spans.len(), 1);
    assert_eq!(events.len(), 1);
    assert_eq!(spans[0].target_name, "pairing_stage_call");
    assert!(events[0].fields.contains_key("duration_micros"));
    assert_eq!(
        events[0].fields.get("output_kind").map(String::as_str),
        Some("prepared_bootstrap")
    );
    assert_eq!(
        events[0]
            .fields
            .get("output_session_form")
            .map(String::as_str),
        Some("reader_bootstrap_prepare")
    );
    assert_eq!(
        events[0].fields.get("output_slot").map(String::as_str),
        Some("prepared_reader_bootstrap")
    );
} // invoke_pairing_stage_dispatches_selected_member_success_with_telemetry

/// Covers: IW-05, XA-02, X33, BRANCH-CALL-SELECTED-MEMBER-ERROR-SURFACED
/// Contract: invoke_pairing_stage surfaces a selected member's PairingStageError unchanged (preserving whole outer error equality, downcast_member_ref, and move-only single-use recovery) while emitting a secret-free structured error event classifying opaque_member_source or refusal kind.
/// Arrange: a Q17g port returning OpaqueMemberError { sequence: 77 } for a ChallengeEncapsulate payload carrying hedged_wrap_coins, expected whole outer PairingStageError, and a capturing tracing subscriber.
/// Act: invoke invoke_pairing_stage under tracing::subscriber::with_default.
/// Assert: returns Err matching expected whole outer PairingStageError (PreEffectFailure, HedgedPairwiseKemAndSecretWrap, AbortAndStartFreshPairingSession, MemberSource, HedgedCoins), downcast_member_ref::<SyntheticPairingMemberError>() == Some(sequence 77), HedgedCoins recovery preserved ct_eq, and tracing event records refusal_kind == "opaque_member_source" and duration_micros.
#[test]
fn invoke_pairing_stage_surfaces_selected_member_opaque_error_unchanged_with_telemetry() {
    // Arrange
    let mut members: PairingStageMemberMap = PairingStageMemberMap::new();
    members.insert(
        PairingStageIdentifier::Q17g,
        Arc::new(InMemoryPairingStagePort::new(
            build_pairing_stage_declaration(Default::default()),
            protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor::DualStage,
            TestPortFaultMode::OpaqueMemberError { sequence: 77 },
        )),
    );
    let deps = PairingStageCallDeps { members };
    let params = build_pairing_stage_call_params(PairingStageCallParamsOverrides {
        identifier: Some(PairingStageIdentifier::Q17g),
        plan_params: Some(build_pairing_stage_plan_params(
            PairingStagePlanParamsConstructorParamsOverrides {
                session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
                ..Default::default()
            },
        )),
    });
    let expected_outer_err =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::PreEffectFailure),
            failed_capability: Some(PairingFailedCapability::HedgedPairwiseKemAndSecretWrap),
            recovery_action: Some(PairingRecoveryAction::AbortAndStartFreshPairingSession),
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
                build_hedged_coins_recovery(Default::default()),
            )),
            ..Default::default()
        });
    let expected_recovery = PairingRecoverableSingleUseInputs::HedgedCoins(
        build_hedged_coins_recovery(Default::default()),
    );
    let payload = build_pairing_stage_payload(PairingStagePayloadOverrides {
        input: Some(PairingStageInput::ChallengeEncapsulate(
            build_root_challenge_input(Default::default()),
        )),
        ..Default::default()
    });
    let subscriber = CapturingTracingSubscriber::default();

    // Act
    let err = tracing::subscriber::with_default(subscriber.clone(), || {
        poll_ready_once(invoke_pairing_stage(&deps, params, payload))
            .expect_err("opaque member error must surface unchanged")
    });

    // Assert
    assert_eq!(err, expected_outer_err);
    assert_eq!(
        err.downcast_member_ref::<SyntheticPairingMemberError>(),
        Some(&SyntheticPairingMemberError { sequence: 77 })
    );
    assert_eq!(
        err.recoverable_inputs_kind(),
        PairingRecoverableInputsKind::HedgedCoins
    );
    let recovered = err.into_recoverable_single_use_inputs();
    assert!(bool::from(recovered.ct_eq(&expected_recovery)));
    let events = subscriber.events.lock().expect("events lock");
    assert_eq!(events.len(), 1);
    assert!(events[0].fields.contains_key("duration_micros"));
    assert_eq!(
        events[0].fields.get("disposition").map(String::as_str),
        Some("pre_effect_failure")
    );
    assert_eq!(
        events[0].fields.get("refusal_kind").map(String::as_str),
        Some("opaque_member_source")
    );
    assert_eq!(
        events[0]
            .fields
            .get("recoverable_inputs_kind")
            .map(String::as_str),
        Some("hedged_coins")
    );
} // invoke_pairing_stage_surfaces_selected_member_opaque_error_unchanged_with_telemetry
