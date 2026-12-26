//! Unit tests covering `mock_run_submission_port_contract` and all owned-object builders exported by [`super::super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, build_observed_service_settlement,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier};
use crate::error::{SubmissionErrorOverrides, build_submission_error};

use super::super::{
    AdvanceConfirmationTierParamsOverrides, AdvanceConfirmationTierPayloadOverrides,
    AdvancePortContractClockParamsOverrides, AdvancePortContractClockPayloadOverrides,
    AdvancePortContractConfirmationParamsOverrides,
    AdvancePortContractConfirmationPayloadOverrides, AdvanceSubmissionClockParamsOverrides,
    AdvanceSubmissionClockPayloadOverrides, ConfirmationTierAdvancedOverrides,
    ISubmissionPortContractSubjectFactory, InspectSubmissionSnapshotParamsOverrides,
    InspectSubmissionSnapshotPayloadOverrides, ObservedRefusalRecordedOverrides,
    PrepareSubmissionContractSubjectParams, PrepareSubmissionContractSubjectParamsOverrides,
    PrepareSubmissionContractSubjectPayload, PrepareSubmissionContractSubjectPayloadOverrides,
    PrepareSubmissionContractSubjectReturn, PreparedSubmissionPortContractSubjectOverrides,
    RecordObservedRefusalParamsOverrides, RecordObservedRefusalPayloadOverrides,
    RunSubmissionPortContractFn, SetSponsorBudgetParamsOverrides, SetSponsorBudgetPayloadOverrides,
    SponsorBudgetUpdatedOverrides, SubmissionClockAdvancedOverrides, SubmissionPortContractCheck,
    SubmissionPortContractReport, SubmissionPortContractReportOverrides,
    SubmissionPortContractRunnerDeps, SubmissionPortContractRunnerParamsOverrides,
    SubmissionPortContractRunnerPayloadOverrides, SubmissionPortContractViolation,
    SubmissionPortSubstituteConstructorParamsOverrides, SubmissionPortSubstituteSnapshotOverrides,
    SubmissionStateTransitionedOverrides, SubmissionSubstituteState,
    SubmissionSubstituteSubjectFactoryConstructorParamsOverrides,
    TransitionSubmissionStateParamsOverrides, TransitionSubmissionStatePayloadOverrides,
    build_advance_confirmation_tier_params, build_advance_confirmation_tier_payload,
    build_advance_port_contract_clock_params, build_advance_port_contract_clock_payload,
    build_advance_port_contract_confirmation_params,
    build_advance_port_contract_confirmation_payload, build_advance_submission_clock_params,
    build_advance_submission_clock_payload, build_confirmation_tier_advanced,
    build_inspect_submission_snapshot_params, build_inspect_submission_snapshot_payload,
    build_observed_refusal_recorded, build_prepare_submission_contract_subject_params,
    build_prepare_submission_contract_subject_payload,
    build_prepared_submission_port_contract_subject, build_record_observed_refusal_params,
    build_record_observed_refusal_payload, build_set_sponsor_budget_params,
    build_set_sponsor_budget_payload, build_sponsor_budget_updated,
    build_submission_clock_advanced, build_submission_port_contract_report,
    build_submission_port_contract_runner_deps, build_submission_port_contract_runner_params,
    build_submission_port_contract_runner_payload, build_submission_port_substitute,
    build_submission_port_substitute_constructor_params, build_submission_port_substitute_snapshot,
    build_submission_state_transitioned, build_submission_substitute_subject_factory,
    build_submission_substitute_subject_factory_constructor_params,
    build_transition_submission_state_params, build_transition_submission_state_payload,
    mock_run_submission_port_contract,
};
use super::fixtures::{
    TEST_BASE_CHAIN_ID, TEST_INITIAL_UNIX_MILLIS, block_on_test, build_sponsored_declaration,
};

struct RefusingSubjectFactory;

impl ISubmissionPortContractSubjectFactory for RefusingSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        _params: PrepareSubmissionContractSubjectParams,
        _payload: PrepareSubmissionContractSubjectPayload,
    ) -> PrepareSubmissionContractSubjectReturn {
        Err(build_submission_error(SubmissionErrorOverrides {
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        }))
    }
}

/// Covers: LC-13@v2, RO-01@v2, RO-02@v2, BRANCH-MOCK-PORT-CONTRACT-VALID
/// Contract: mock_run_submission_port_contract conforms to RunSubmissionPortContractFn, returns SubmissionPortContractReport on subject preparation success, and maps factory failure onto SubjectPreparation.
/// Arrange: a valid SubmissionSubstituteSubjectFactory (Paymaster Sponsored) and a RefusingSubjectFactory, plus default runner params and payload.
/// Act: invoke mock_run_submission_port_contract through a RunSubmissionPortContractFn pointer on both factories.
/// Assert: valid factory returns Ok(SubmissionPortContractReport) carrying Paymaster, Sponsored, verified_check_count == 8, and verified_case_count == proptest_cases; refusing factory returns Err(SubjectPreparation).
#[test]
fn mock_run_submission_port_contract_reports_or_surfaces_subject_preparation() {
    // Arrange
    let runner_fn: RunSubmissionPortContractFn = mock_run_submission_port_contract;
    let factory = build_submission_substitute_subject_factory(
        SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
            declaration: Some(build_sponsored_declaration(
                SubmissionIdentifier::Paymaster,
                SubmissionFinalityMode::Terminal,
            )),
            ..Default::default()
        },
    );
    let ok_deps = build_submission_port_contract_runner_deps(Arc::new(factory), Default::default());
    let err_deps = SubmissionPortContractRunnerDeps {
        subject_factory: Arc::new(RefusingSubjectFactory),
    };
    let params =
        build_submission_port_contract_runner_params(SubmissionPortContractRunnerParamsOverrides {
            proptest_cases: Some(3),
            ..Default::default()
        });
    let payload = build_submission_port_contract_runner_payload(Default::default());

    // Act
    let ok_result = block_on_test(runner_fn(&ok_deps, params, payload.clone()));
    let err_result = block_on_test(runner_fn(&err_deps, params, payload));

    // Assert
    assert_eq!(
        ok_result,
        Ok(SubmissionPortContractReport {
            member_identifier: SubmissionIdentifier::Paymaster,
            funding_mode: SubmissionFundingMode::Sponsored,
            verified_check_count: 8,
            verified_case_count: 3,
        })
    );
    assert_eq!(
        err_result,
        Err(SubmissionPortContractViolation::SubjectPreparation {
            check: SubmissionPortContractCheck::ProducerAndConsumerBaseline,
            source: Box::new(build_submission_error(SubmissionErrorOverrides {
                unconsumed_signed_intent: Some(None),
                ..Default::default()
            })),
        })
    );
} // mock_run_submission_port_contract_reports_or_surfaces_subject_preparation

/// Covers: LC-13@v2, RO-02@v2, XA-03@v2, BRANCH-SETUP-VALID
/// Contract: all owned-object builders in mock.rs, mock_control.rs, and mock_contract.rs construct valid defaults and apply explicit overrides cleanly.
/// Arrange: default and overridden invocations across every builder exported by port_substitute.
/// Act: invoke each builder with Default::default() and verify key fields.
/// Assert: every builder constructs its target value without panic and preserves overridden fields.
#[test]
fn builders_construct_valid_defaults_across_substitute_and_harness_surface() {
    // Arrange
    let observed_settlement = build_observed_service_settlement(
        ObservedServiceSettlementConstructorParamsOverrides::default(),
    );

    // Act
    let ctor = build_submission_port_substitute_constructor_params(
        SubmissionPortSubstituteConstructorParamsOverrides::default(),
    );
    let factory_ctor = build_submission_substitute_subject_factory_constructor_params(
        SubmissionSubstituteSubjectFactoryConstructorParamsOverrides::default(),
    );
    let t_params = build_transition_submission_state_params(
        TransitionSubmissionStateParamsOverrides::default(),
    );
    let t_payload =
        build_transition_submission_state_payload(TransitionSubmissionStatePayloadOverrides);
    let t_out =
        build_submission_state_transitioned(SubmissionStateTransitionedOverrides::default());
    let clk_params =
        build_advance_submission_clock_params(AdvanceSubmissionClockParamsOverrides::default());
    let clk_payload =
        build_advance_submission_clock_payload(AdvanceSubmissionClockPayloadOverrides);
    let clk_out = build_submission_clock_advanced(SubmissionClockAdvancedOverrides::default());
    let tier_params =
        build_advance_confirmation_tier_params(AdvanceConfirmationTierParamsOverrides::default());
    let tier_payload =
        build_advance_confirmation_tier_payload(AdvanceConfirmationTierPayloadOverrides::default());
    let tier_out = build_confirmation_tier_advanced(ConfirmationTierAdvancedOverrides::default());
    let ref_params = build_record_observed_refusal_params(RecordObservedRefusalParamsOverrides {
        observation: Some(observed_settlement),
    });
    let ref_payload =
        build_record_observed_refusal_payload(RecordObservedRefusalPayloadOverrides::default());
    let ref_out = build_observed_refusal_recorded(ObservedRefusalRecordedOverrides::default());
    let b_params = build_set_sponsor_budget_params(SetSponsorBudgetParamsOverrides::default());
    let b_payload = build_set_sponsor_budget_payload(SetSponsorBudgetPayloadOverrides);
    let b_out = build_sponsor_budget_updated(SponsorBudgetUpdatedOverrides::default());
    let s_params =
        build_inspect_submission_snapshot_params(InspectSubmissionSnapshotParamsOverrides);
    let s_payload =
        build_inspect_submission_snapshot_payload(InspectSubmissionSnapshotPayloadOverrides);
    let s_out = build_submission_port_substitute_snapshot(
        SubmissionPortSubstituteSnapshotOverrides::default(),
    );
    let d_conf_params = build_advance_port_contract_confirmation_params(
        AdvancePortContractConfirmationParamsOverrides::default(),
    );
    let d_conf_payload = build_advance_port_contract_confirmation_payload(
        AdvancePortContractConfirmationPayloadOverrides::default(),
    );
    let d_clk_params = build_advance_port_contract_clock_params(
        AdvancePortContractClockParamsOverrides::default(),
    );
    let d_clk_payload =
        build_advance_port_contract_clock_payload(AdvancePortContractClockPayloadOverrides);
    let prep_params = build_prepare_submission_contract_subject_params(
        PrepareSubmissionContractSubjectParamsOverrides::default(),
    );
    let prep_payload = build_prepare_submission_contract_subject_payload(
        PrepareSubmissionContractSubjectPayloadOverrides,
    );
    let sub = build_submission_port_substitute(Default::default());
    let prepared = build_prepared_submission_port_contract_subject(
        Arc::new(sub.clone()),
        Arc::new(sub),
        PreparedSubmissionPortContractSubjectOverrides::default(),
    );
    let r_payload = build_submission_port_contract_runner_payload(
        SubmissionPortContractRunnerPayloadOverrides::default(),
    );
    let report =
        build_submission_port_contract_report(SubmissionPortContractReportOverrides::default());

    // Assert
    assert_eq!(ctor.initial_unix_millis, TEST_INITIAL_UNIX_MILLIS);
    assert_eq!(
        factory_ctor.default_initial_unix_millis,
        TEST_INITIAL_UNIX_MILLIS
    );
    assert_eq!(t_params.target_state, SubmissionSubstituteState::Healthy);
    assert_eq!(t_payload, super::super::TransitionSubmissionStatePayload);
    assert_eq!(t_out.previous_state, SubmissionSubstituteState::Healthy);
    assert!(clk_params.delta_millis > 0);
    assert_eq!(clk_payload, super::super::AdvanceSubmissionClockPayload);
    assert!(clk_out.current_unix_millis > clk_out.previous_unix_millis);
    assert_eq!(tier_params.target_tier, SettlementTierIdentifier::Soft);
    assert_eq!(
        tier_payload.deduplication_key.chain_id().chain_id(),
        TEST_BASE_CHAIN_ID
    );
    assert_eq!(tier_out.observed_tier, SettlementTierIdentifier::Soft);
    assert_eq!(ref_params.observation.fact_kind(), ref_out.fact_kind);
    assert_eq!(ref_payload.deduplication_key, ref_out.deduplication_key);
    assert_eq!(b_params.remaining_units, 0);
    assert_eq!(b_payload, super::super::SetSponsorBudgetPayload);
    assert_eq!(b_out.remaining_units, 500);
    assert_eq!(s_params, super::super::InspectSubmissionSnapshotParams);
    assert_eq!(s_payload, super::super::InspectSubmissionSnapshotPayload);
    assert_eq!(s_out.submission_count, 0);
    assert_eq!(d_conf_params.target_tier, SettlementTierIdentifier::Soft);
    assert_eq!(
        d_conf_payload.deduplication_key.chain_id().chain_id(),
        TEST_BASE_CHAIN_ID
    );
    assert!(d_clk_params.delta_millis > 0);
    assert_eq!(d_clk_payload, super::super::AdvancePortContractClockPayload);
    assert_eq!(prep_params.initial_unix_millis, TEST_INITIAL_UNIX_MILLIS);
    assert_eq!(prep_payload, PrepareSubmissionContractSubjectPayload);
    assert_eq!(prepared.current_unix_millis, TEST_INITIAL_UNIX_MILLIS);
    assert_eq!(r_payload.target_chain_ids.len(), 2);
    assert_eq!(report.verified_check_count, 8);
} // builders_construct_valid_defaults_across_substitute_and_harness_surface
