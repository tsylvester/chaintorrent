//! Unit tests for `PairingStageCallDeps` `Debug`, `PairingStageCallParams` canonical `Ord`, and `invoke_pairing_stage` dispatch and single-use input recovery.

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
use super::test::{InMemoryPairingStagePort, TestPortFaultMode, poll_ready_once};

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CALL-DEPS-DEBUG-AND-PARAMS-ORDER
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

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: invoke_pairing_stage refuses an unselected PairingStageIdentifier fail-closed with ValueRefusal, UnselectedIdentifier, and intact constant-time-verified single-use recovery across all five input arms.
/// Arrange: empty PairingStageCallDeps and five payloads covering BootstrapPrepare, ChallengeEncapsulate, Qr512Direct ConfirmAndWrap, CommitRevealSession ConfirmAndWrap, and VerifyAndUnwrap.
/// Act: invoke invoke_pairing_stage for each payload.
/// Assert: every call equals the whole expected PairingStageError (ValueRefusal, UnselectedIdentifier { identifier: Q17g }, StageMemberSelection, RegisterPairingMemberAtCompositionRoot, matching PairingRecoverableInputsKind) with None member_source and ct_eq single-use recovery.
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
            "BRANCH-CALL-UNSELECTED-IDENTIFIER@v3",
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
            "BRANCH-CALL-UNSELECTED-IDENTIFIER@v3",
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
            "BRANCH-CALL-UNSELECTED-IDENTIFIER@v3",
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
            "BRANCH-CALL-UNSELECTED-IDENTIFIER@v3",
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
            "BRANCH-CALL-UNSELECTED-IDENTIFIER@v3",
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

    // Act
    let results: Vec<_> = cases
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
                let outcome = poll_ready_once(invoke_pairing_stage(&deps, params.clone(), payload));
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
        .collect();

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
} // invoke_pairing_stage_refuses_unselected_identifier_and_recovers_all_single_use_arms

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CALL-SELECTED-MEMBER-SUCCESS@v3
/// Contract: invoke_pairing_stage dispatches to the registered member and returns Ok(PairingStageOutput) directly.
/// Arrange: Q17g-populated compliant InMemoryPairingStagePort and ReaderBootstrapPrepare plan params and payload.
/// Act: invoke invoke_pairing_stage and also verify mock_invoke_pairing_stage matches PairingStageCallFn.
/// Assert: returns Ok(PreparedBootstrap) directly with matching kind(), session_form(), and output_slot(), and mock_invoke_pairing_stage resolves to Ok(PreparedBootstrap).
#[test]
fn invoke_pairing_stage_dispatches_selected_member_success() {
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

    // Act
    let output = poll_ready_once(invoke_pairing_stage(&deps, params.clone(), payload))
        .expect("selected compliant member succeeds");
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
} // invoke_pairing_stage_dispatches_selected_member_success

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CALL-SELECTED-MEMBER-ERROR-SURFACED@v3
/// Contract: invoke_pairing_stage surfaces a selected member's PairingStageError unchanged (preserving whole outer error equality, downcast_member_ref, and move-only single-use recovery).
/// Arrange: a Q17g port returning OpaqueMemberError { sequence: 77 } for a ChallengeEncapsulate payload carrying hedged_wrap_coins and the expected whole outer PairingStageError.
/// Act: invoke invoke_pairing_stage.
/// Assert: returns Err matching expected whole outer PairingStageError (PreEffectFailure, HedgedPairwiseKemAndSecretWrap, AbortAndStartFreshPairingSession, MemberSource, HedgedCoins), downcast_member_ref::<SyntheticPairingMemberError>() == Some(sequence 77), and HedgedCoins recovery preserved ct_eq.
#[test]
fn invoke_pairing_stage_surfaces_selected_member_opaque_error_unchanged() {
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

    // Act
    let err = poll_ready_once(invoke_pairing_stage(&deps, params, payload))
        .expect_err("opaque member error must surface unchanged");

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
} // invoke_pairing_stage_surfaces_selected_member_opaque_error_unchanged
