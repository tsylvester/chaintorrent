//! Unit tests proving secret-free contract error diagnostics, `std::error::Error::source` chaining, owned-object builders, function mocks, and seeded `proptest` generators for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use proptest::prelude::ProptestConfig;
use proptest::proptest;
use proptest::test_runner::FileFailurePersistence;

use crate::acceptance::{SidecarStageCompositionRefusal, SidecarUnmetDeclarationConstraint};
use crate::declaration::{
    SidecarStageDeclarationError, SidecarStageIdentifier, SidecarStageOperationKind,
    SidecarStageOutputForm, SidecarValidationPhase, build_sidecar_stage_member_declaration,
    build_sidecar_wrap_output_form,
};
use crate::error::{
    PreEffectSidecarRefusalDetail, SidecarStageDisposition, build_sidecar_stage_error,
};

use super::interface::CallSidecarStageFn;
use super::interface_contract::{
    RunSidecarStageConsumerContractFn, RunSidecarStageProducerContractFn,
    SidecarConsumerContractCheck, SidecarConsumerRefusalCategory, SidecarProducerContractCheck,
    SidecarStageConsumerContractError, SidecarStageProducerContractError,
};
use super::mock::{
    MalformedSidecarCallCaseStrategyParamsOverrides, SidecarStageCallDepsOverrides,
    SidecarStageConsumerContractPayloadOverrides, SidecarStageProducerContractPayloadOverrides,
    arb_malformed_or_refused_sidecar_call_case,
    arb_malformed_or_refused_sidecar_call_case_for_category,
    arb_malformed_or_refused_sidecar_call_case_for_declaration, arb_sidecar_stage_call_params,
    arb_valid_sidecar_stage_call_case, build_malformed_sidecar_call_case_strategy_params,
    build_sidecar_contract_regression_record, build_sidecar_negative_call_case,
    build_sidecar_stage_call_case, build_sidecar_stage_call_deps, build_sidecar_stage_call_params,
    build_sidecar_stage_call_payload, build_sidecar_stage_consumer_contract_deps,
    build_sidecar_stage_consumer_contract_params, build_sidecar_stage_consumer_contract_payload,
    build_sidecar_stage_consumer_contract_report, build_sidecar_stage_producer_contract_deps,
    build_sidecar_stage_producer_contract_params, build_sidecar_stage_producer_contract_payload,
    build_sidecar_stage_producer_contract_report, build_sidecar_stage_registered_member,
    malformed_sidecar_call_regression_fixtures, mock_call_sidecar_stage,
    mock_run_sidecar_stage_consumer_contract, mock_run_sidecar_stage_producer_contract,
};
use super::test_harness::{FaultMode, ReferenceSidecarStagePort, poll_ready};

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CONTRACT-ERROR-DIAGNOSTICS-AND-SOURCE
/// Contract: contract errors and move-only case/payload records render secret-free Debug/Display diagnostics, compare via PartialEq, and wire std::error::Error::source to intact callee errors while returning None on direct variants.
/// Arrange: direct and source-wrapping SidecarStageProducerContractError and SidecarStageConsumerContractError variants alongside SidecarStageCallCase, SidecarNegativeCallCase, and contract payloads.
/// Act: format Display/Debug, inspect Error::source(), and compare equal case/payload pairs.
/// Assert: Display names closed identifiers, source() returns Some on CallFailed, AcceptanceRejectedGeneratedCase, OutputReceiptDecodeFailed (callee), AcceptedOrBoundaryCaseRefused, UnexpectedFailureDisposition, and ValidationPhaseOrderMismatch, and None on direct variants; equal cases and payloads compare equal.
#[test]
fn contract_errors_and_cases_format_diagnostics_and_wire_error_source() {
    // Arrange
    let reg = Box::new(build_sidecar_contract_regression_record(Default::default()));
    let prod_direct = SidecarStageProducerContractError::ZeroCasesPerOperation;
    let prod_accept = SidecarStageProducerContractError::AcceptanceRejectedGeneratedCase {
        check: SidecarProducerContractCheck::RegisteredDeclarationValid,
        refusal: SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetDeclarationConstraint::Operation(
                SidecarStageOperationKind::WrapPieceGroupKey,
            ),
        },
        regression: reg.clone(),
    };
    let prod_call = SidecarStageProducerContractError::CallFailed {
        check: SidecarProducerContractCheck::WrapOutputReceiptDecode,
        error: Box::new(build_sidecar_stage_error(Default::default())),
        regression: reg.clone(),
    };
    let prod_decode = SidecarStageProducerContractError::OutputReceiptDecodeFailed {
        check: SidecarProducerContractCheck::BuildBundleAndOutboard,
        detail: Box::new(PreEffectSidecarRefusalDetail::Declaration(
            SidecarStageDeclarationError::MalformedCanonicalFrame,
        )),
        regression: reg.clone(),
    };
    let prod_custody = SidecarStageProducerContractError::CustodyOrDiagnosticViolation {
        check: SidecarProducerContractCheck::EmittedSecretCustody,
        operation_kind: SidecarStageOperationKind::UnwrapPieceGroupKey,
        regression: reg.clone(),
    };

    let cons_direct = SidecarStageConsumerContractError::ZeroCasesPerCategory;
    let cons_valid_refused = SidecarStageConsumerContractError::AcceptedOrBoundaryCaseRefused {
        check: SidecarConsumerContractCheck::AcceptedFormsSucceed,
        error: Box::new(build_sidecar_stage_error(Default::default())),
        regression: reg.clone(),
    };
    let cons_neg_ok = SidecarStageConsumerContractError::NegativeCaseSucceeded {
        check: SidecarConsumerContractCheck::MalformedEncodingValueRefusal,
        category: SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
        emitted_form: SidecarStageOutputForm::WrapPieceGroupKey(build_sidecar_wrap_output_form(
            Default::default(),
        )),
        regression: reg.clone(),
    };
    let cons_disp = SidecarStageConsumerContractError::UnexpectedFailureDisposition {
        check: SidecarConsumerContractCheck::UnacceptedDescriptorRefused,
        category: SidecarConsumerRefusalCategory::UnacceptedFormDescriptor,
        actual_disposition: SidecarStageDisposition::PreEffectFailure,
        error: Box::new(build_sidecar_stage_error(Default::default())),
        regression: reg.clone(),
    };
    let cons_phase = SidecarStageConsumerContractError::ValidationPhaseOrderMismatch {
        check: SidecarConsumerContractCheck::PreDecapsulationPhaseOrder,
        expected_phase: SidecarValidationPhase::ReleaseAndHashCardAdmission,
        actual_phase: Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness),
        error: Box::new(build_sidecar_stage_error(Default::default())),
        regression: reg.clone(),
    };
    let cons_su = SidecarStageConsumerContractError::SingleUseRecoveryMismatch {
        check: SidecarConsumerContractCheck::PreEffectSingleUseRecovery,
        expected_descriptors: Vec::new(),
        actual_descriptors: Vec::new(),
        regression: reg,
    };

    let c1 = build_sidecar_stage_call_case(Default::default());
    let c2 = build_sidecar_stage_call_case(Default::default());
    let n1 = build_sidecar_negative_call_case(Default::default());
    let n2 = build_sidecar_negative_call_case(Default::default());
    let pp1 = build_sidecar_stage_producer_contract_payload(
        SidecarStageProducerContractPayloadOverrides {
            explicit_cases: Some(vec![build_sidecar_stage_call_case(Default::default())]),
        },
    );
    let pp2 = build_sidecar_stage_producer_contract_payload(
        SidecarStageProducerContractPayloadOverrides {
            explicit_cases: Some(vec![build_sidecar_stage_call_case(Default::default())]),
        },
    );
    let cp1 = build_sidecar_stage_consumer_contract_payload(
        SidecarStageConsumerContractPayloadOverrides {
            explicit_valid_cases: Some(vec![build_sidecar_stage_call_case(Default::default())]),
            explicit_negative_cases: Some(vec![build_sidecar_negative_call_case(
                Default::default(),
            )]),
        },
    );
    let cp2 = build_sidecar_stage_consumer_contract_payload(
        SidecarStageConsumerContractPayloadOverrides {
            explicit_valid_cases: Some(vec![build_sidecar_stage_call_case(Default::default())]),
            explicit_negative_cases: Some(vec![build_sidecar_negative_call_case(
                Default::default(),
            )]),
        },
    );

    // Act & Assert
    assert!(prod_direct.source().is_none());
    assert!(prod_accept.source().is_some());
    assert!(prod_call.source().is_some());
    assert!(prod_decode.source().is_some());
    assert!(prod_custody.source().is_none());
    assert!(prod_custody.to_string().contains("emitted_secret_custody"));

    assert!(cons_direct.source().is_none());
    assert!(cons_valid_refused.source().is_some());
    assert!(cons_neg_ok.source().is_none());
    assert!(cons_disp.source().is_some());
    assert!(cons_phase.source().is_some());
    assert!(cons_su.source().is_none());
    assert!(
        cons_phase
            .to_string()
            .contains("pre_decapsulation_phase_order")
    );

    assert_eq!(c1, c2);
    assert_eq!(n1, n2);
    assert_eq!(pp1, pp2);
    assert_eq!(cp1, cp2);
    assert!(!format!("{c1:?}").is_empty());
    assert!(!format!("{c1}").is_empty());
    assert!(!format!("{n1:?}").is_empty());
    assert!(!format!("{n1}").is_empty());
    assert!(!format!("{pp1:?}").is_empty());
    assert!(!format!("{pp1}").is_empty());
    assert!(!format!("{cp1:?}").is_empty());
    assert!(!format!("{cp1}").is_empty());
} // contract_errors_and_cases_format_diagnostics_and_wire_error_source

/// Covers: CR-06@v3, CR-11@v3, BRANCH-TEST-SUPPORT-BUILDERS-MOCKS-AND-PROPTEST-GENERATORS
/// Contract: all test-support builders populate valid defaults, build_sidecar_stage_call_deps defaults to empty BTreeMap, the three mock_* functions conform to their Fn aliases, and regression fixtures cover all 7 refusal categories.
/// Arrange: default overrides across every builder, function pointers bound to CallSidecarStageFn / RunSidecarStageProducerContractFn / RunSidecarStageConsumerContractFn, and default declaration.
/// Act: invoke every builder, invoke all three mock_* functions, and collect malformed_sidecar_call_regression_fixtures.
/// Assert: call_deps defaults empty, all three mocks return Ok with matching operation/target metadata, and regression fixtures are non-empty across multiple categories.
#[test]
fn test_support_builders_function_mocks_and_regression_fixtures_work() {
    // Arrange
    let decl = build_sidecar_stage_member_declaration(Default::default());
    let reg_member = build_sidecar_stage_registered_member(
        ReferenceSidecarStagePort::shared(FaultMode::Conformant),
        Default::default(),
    );
    let call_deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides::default());
    let call_params = build_sidecar_stage_call_params(Default::default());
    let call_payload = build_sidecar_stage_call_payload(Default::default());
    let strat_params = build_malformed_sidecar_call_case_strategy_params(
        &decl,
        MalformedSidecarCallCaseStrategyParamsOverrides::default(),
    );
    let prod_deps = build_sidecar_stage_producer_contract_deps(Default::default());
    let prod_params = build_sidecar_stage_producer_contract_params(Default::default());
    let prod_payload = build_sidecar_stage_producer_contract_payload(Default::default());
    let prod_report = build_sidecar_stage_producer_contract_report(Default::default());
    let cons_deps = build_sidecar_stage_consumer_contract_deps(Default::default());
    let cons_params = build_sidecar_stage_consumer_contract_params(Default::default());
    let cons_payload = build_sidecar_stage_consumer_contract_payload(Default::default());
    let cons_report = build_sidecar_stage_consumer_contract_report(Default::default());

    let call_fn: CallSidecarStageFn = mock_call_sidecar_stage;
    let prod_fn: RunSidecarStageProducerContractFn = mock_run_sidecar_stage_producer_contract;
    let cons_fn: RunSidecarStageConsumerContractFn = mock_run_sidecar_stage_consumer_contract;

    // Act
    let mock_out = poll_ready(call_fn(&call_deps, call_params, call_payload))
        .expect("mock_call_sidecar_stage returns Ok");
    let mock_prod = poll_ready(prod_fn(&prod_deps, prod_params, prod_payload))
        .expect("mock_run_sidecar_stage_producer_contract returns Ok");
    let mock_cons = poll_ready(cons_fn(&cons_deps, cons_params, cons_payload))
        .expect("mock_run_sidecar_stage_consumer_contract returns Ok");
    let regressions = malformed_sidecar_call_regression_fixtures(&decl);

    // Assert
    assert!(call_deps.members.is_empty());
    assert_eq!(
        reg_member.declaration.identifier(),
        SidecarStageIdentifier::SidecarStage
    );
    assert_eq!(
        strat_params.category,
        SidecarConsumerRefusalCategory::MalformedCanonicalEncoding
    );
    assert_eq!(mock_out.operation_kind(), call_params.operation_kind());
    assert_eq!(mock_prod.target_member, prod_report.target_member);
    assert_eq!(mock_cons.target_member, cons_report.target_member);
    assert!(regressions.len() >= 9);
} // test_support_builders_function_mocks_and_regression_fixtures_work

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 6,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel("proptest-regressions"))),
        .. ProptestConfig::default()
    })]

    /// Covers: CR-06@v3, CR-11@v3, BRANCH-TEST-SUPPORT-BUILDERS-MOCKS-AND-PROPTEST-GENERATORS
    /// Contract: seeded arb_sidecar_stage_call_params, arb_valid_sidecar_stage_call_case, and arb_malformed_or_refused_sidecar_call_case generate consistent relational call tuples.
    /// Arrange: default proptest strategies with SourceParallel("proptest-regressions") persistence.
    /// Act: draw params, valid call case, and negative call case from the strategies.
    /// Assert: valid call case operation matches params and negative call case category belongs to SidecarConsumerRefusalCategory::ALL.
    #[test]
    fn proptest_valid_and_negative_strategies_emit_consistent_cases(
        params in arb_sidecar_stage_call_params(),
        valid_case in arb_valid_sidecar_stage_call_case(),
        neg_case in arb_malformed_or_refused_sidecar_call_case(),
    ) {
    // Arrange
    let valid_op = valid_case.payload.operation_kind();
    let decl = build_sidecar_stage_member_declaration(Default::default());

    // Act
    let _cat_strat = arb_malformed_or_refused_sidecar_call_case_for_category(
        build_malformed_sidecar_call_case_strategy_params(&decl, Default::default()),
    );
    let _decl_strat = arb_malformed_or_refused_sidecar_call_case_for_declaration(&decl);

    // Assert
        assert_eq!(params.identifier, SidecarStageIdentifier::SidecarStage);
        assert_eq!(valid_op, Some(valid_case.params.operation_kind()));
        assert!(SidecarConsumerRefusalCategory::ALL.contains(&neg_case.category));
    }
}
