//! Reusable `test-support` builders, `mock_*` function mocks, persisted negative regression fixtures, and deterministic seeded `proptest` form and negative-case generators for [`super`].

pub use super::mock_builders::{
    MalformedSidecarCallCaseStrategyParamsOverrides, SidecarContractRegressionRecordOverrides,
    SidecarNegativeCallCaseOverrides, SidecarStageCallCaseOverrides, SidecarStageCallDepsOverrides,
    SidecarStageCallParamsOverrides, SidecarStageCallPayloadOverrides,
    SidecarStageConsumerContractDepsOverrides, SidecarStageConsumerContractParamsOverrides,
    SidecarStageConsumerContractPayloadOverrides, SidecarStageConsumerContractReportOverrides,
    SidecarStageProducerContractDepsOverrides, SidecarStageProducerContractParamsOverrides,
    SidecarStageProducerContractPayloadOverrides, SidecarStageProducerContractReportOverrides,
    SidecarStageRegisteredMemberOverrides, build_malformed_sidecar_call_case_strategy_params,
    build_sidecar_contract_regression_record, build_sidecar_negative_call_case,
    build_sidecar_stage_call_case, build_sidecar_stage_call_deps, build_sidecar_stage_call_params,
    build_sidecar_stage_call_payload, build_sidecar_stage_consumer_contract_deps,
    build_sidecar_stage_consumer_contract_params, build_sidecar_stage_consumer_contract_payload,
    build_sidecar_stage_consumer_contract_report, build_sidecar_stage_producer_contract_deps,
    build_sidecar_stage_producer_contract_params, build_sidecar_stage_producer_contract_payload,
    build_sidecar_stage_producer_contract_report, build_sidecar_stage_registered_member,
    mock_call_sidecar_stage, mock_run_sidecar_stage_consumer_contract,
    mock_run_sidecar_stage_producer_contract,
};
pub use super::mock_proptest_negative::{
    arb_malformed_or_refused_sidecar_call_case,
    arb_malformed_or_refused_sidecar_call_case_for_category,
    arb_malformed_or_refused_sidecar_call_case_for_declaration,
};
pub use super::mock_proptest_regressions::malformed_sidecar_call_regression_fixtures;
pub use super::mock_proptest_valid::{
    arb_sidecar_stage_call_params, arb_sidecar_stage_call_params_for_declaration,
    arb_valid_sidecar_stage_call_case, arb_valid_sidecar_stage_call_case_for_declaration,
    arb_valid_sidecar_stage_call_case_for_params,
};
