//! Unit tests for [`super::MockFilesystemPort`] simulation modes, `build_*` builders, and `mock_*` function mocks.

#![allow(clippy::expect_used)]

use crate::declaration::{
    FilesystemOperationKind, FilesystemStagePlanParamsOverrides, build_filesystem_declaration,
    build_filesystem_stage_plan_params,
};
use crate::error::FilesystemDisposition;
use crate::port::{
    IFilesystemPort, SharedFilesystemPortRef, build_filesystem_port_call_params,
    build_filesystem_port_call_payload,
};

use super::test::poll_ready;
use super::{
    CallFilesystemFn, FilesystemCallParamsOverrides, FilesystemConsumerContractParamsOverrides,
    FilesystemConsumerContractPayloadOverrides, FilesystemConsumerContractSuccessReturnOverrides,
    FilesystemMemberBindingOverrides, FilesystemProducerContractParamsOverrides,
    FilesystemProducerContractPayloadOverrides, FilesystemProducerContractSuccessReturnOverrides,
    MockFilesystemPortMode, MockFilesystemPortOverrides, RunFilesystemConsumerContractFn,
    RunFilesystemProducerContractFn, build_call_filesystem_deps, build_filesystem_call_params,
    build_filesystem_consumer_contract_params, build_filesystem_consumer_contract_payload,
    build_filesystem_consumer_contract_success_return, build_filesystem_member_binding,
    build_filesystem_producer_contract_params, build_filesystem_producer_contract_payload,
    build_filesystem_producer_contract_success_return, build_mock_filesystem_port,
    mock_call_filesystem, mock_run_filesystem_consumer_contract,
    mock_run_filesystem_producer_contract,
};

/// Covers: SI-05@v3, PR-04@v3, BRANCH-TEST-SUPPORT-MOCK-PORT-BUILDERS-AND-FUNCTION-MOCKS
/// Contract: all build_* builders construct valid default and override-customized call and contract fixtures, MockFilesystemPort exposes its accessors and executes across all six MockFilesystemPortMode variants without touching OS state, and mock_call_filesystem, mock_run_filesystem_producer_contract, and mock_run_filesystem_consumer_contract satisfy CallFilesystemFn, RunFilesystemProducerContractFn, and RunFilesystemConsumerContractFn with zero extra parameters.
/// Arrange: default and override invocations across all 10 builders, MockFilesystemPort instances across MockFilesystemPortMode::ALL, and function-pointer assignments for all 3 function mocks.
/// Act: inspect built values, format FilesystemMemberBinding Debug output, invoke MockFilesystemPort, and poll all three function mocks.
/// Assert: every builder preserves defaults and overrides, Debug output omits concrete OS handles, MockFilesystemPort mode accessors match 1..=6, and all three function mocks resolve to Ok.
#[test]
fn test_support_builders_mock_port_and_function_mocks_satisfy_contracts() {
    // Arrange
    let declaration = build_filesystem_declaration(Default::default());
    let alt_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(Default::default());
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let binding =
        build_filesystem_member_binding(&declaration, port_ref, FilesystemMemberBindingOverrides);
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let call_params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(alt_plan),
        ..Default::default()
    });
    let prod_params =
        build_filesystem_producer_contract_params(FilesystemProducerContractParamsOverrides {
            sample_case_count: Some(4),
            deterministic_seed: Some([0x77_u8; 32]),
            ..Default::default()
        });
    let prod_payload =
        build_filesystem_producer_contract_payload(FilesystemProducerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![alt_plan]),
        });
    let prod_ret = build_filesystem_producer_contract_success_return(
        FilesystemProducerContractSuccessReturnOverrides {
            verified_fresh_cases: Some(8),
            verified_resume_cases: Some(4),
        },
    );
    let cons_params =
        build_filesystem_consumer_contract_params(FilesystemConsumerContractParamsOverrides {
            sample_case_count: Some(5),
            deterministic_seed: Some([0x88_u8; 32]),
            ..Default::default()
        });
    let cons_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![alt_plan]),
        });
    let cons_ret = build_filesystem_consumer_contract_success_return(
        FilesystemConsumerContractSuccessReturnOverrides {
            verified_accepted_cases: Some(10),
            verified_unaccepted_descriptor_refusals: Some(20),
            verified_boundary_cases: Some(12),
            verified_malformed_value_refusals: Some(6),
        },
    );
    let call_fn: CallFilesystemFn = mock_call_filesystem;
    let prod_fn: RunFilesystemProducerContractFn = mock_run_filesystem_producer_contract;
    let cons_fn: RunFilesystemConsumerContractFn = mock_run_filesystem_consumer_contract;

    // Act
    let binding_debug = format!("{binding:?}");
    let echo_result = poll_ready(mock_port.invoke(
        build_filesystem_port_call_params(Default::default()),
        build_filesystem_port_call_payload(Default::default()),
    ));
    let mock_call_res = poll_ready(call_fn(
        &deps,
        call_params,
        build_filesystem_port_call_payload(Default::default()),
    ));
    let mock_prod_res = poll_ready(prod_fn(&deps, prod_params, prod_payload.clone()));
    let mock_cons_res = poll_ready(cons_fn(&deps, cons_params, cons_payload.clone()));

    // Assert
    assert!(binding_debug.contains("FilesystemMemberBinding"));
    assert!(binding_debug.contains("SharedFilesystemPortRef(&dyn IFilesystemPort)"));
    assert!(!binding_debug.contains("MockFilesystemPort"));
    assert_eq!(mock_port.declaration(), &declaration);
    assert_eq!(mock_port.mode(), MockFilesystemPortMode::ConformantEcho);
    assert_eq!(
        mock_port.synthetic_disposition(),
        FilesystemDisposition::PreEffectFailure
    );
    assert!(mock_port.output_override().is_none());
    assert_eq!(
        MockFilesystemPortMode::ALL.map(MockFilesystemPortMode::wire_code),
        [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]
    );
    for mode in MockFilesystemPortMode::ALL {
        let mode_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
            mode: Some(mode),
            ..Default::default()
        });
        assert_eq!(mode_port.mode(), mode);
    }
    assert!(echo_result.is_ok());
    assert_eq!(prod_params.sample_case_count, 4);
    assert_eq!(prod_payload.admitted_stage_plans, vec![alt_plan]);
    assert_eq!(prod_ret.verified_fresh_cases, 8);
    assert_eq!(prod_ret.verified_resume_cases, 4);
    assert_eq!(cons_params.sample_case_count, 5);
    assert_eq!(cons_payload.admitted_stage_plans, vec![alt_plan]);
    assert_eq!(cons_ret.verified_malformed_value_refusals, 6);
    assert_eq!(
        mock_call_res
            .expect("mock_call_filesystem resolves to Ok")
            .output_form()
            .operation_kind(),
        FilesystemOperationKind::EnsureScopedDirectory
    );
    assert!(mock_prod_res.is_ok());
    assert!(mock_cons_res.is_ok());
} // test_support_builders_mock_port_and_function_mocks_satisfy_contracts
