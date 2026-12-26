//! Unit tests for `run_publish_stage_consumer_contract` across all nine consumer-contract branches in [`super`].

use std::collections::BTreeMap;
use std::future::ready;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdView, SingleUseDeploymentIdConstructorParamsOverrides,
    build_single_use_deployment_id,
};

use crate::declaration::{PublishStageIdentifier, PublishStageOperationKind};
use crate::error::{
    PreEffectRefusalErrorParamsOverrides, PublishStageDisposition,
    PublishStagePreEffectDisposition, PublishStageSingleUseInput, PublishStageSingleUseInputForm,
    build_publish_stage_refusal_error,
};
use crate::port::{
    DerivePublisherKeysInputOverrides, PublishStageCallFuture, PublishStageInput,
    PublishStageOutput, PublishStagePayload, build_derive_publisher_keys_input,
    build_derive_publisher_keys_output,
};

use super::test_harness::{AlignedSuccessPort, MemberSourceErrorPort, poll_ready};
use super::{
    PublishStageCallDeps, PublishStageCallDepsOverrides, PublishStageCallParams,
    PublishStageConsumerContractCaseKind, PublishStageConsumerContractDepsOverrides,
    PublishStageConsumerContractErrorReturn, PublishStageConsumerContractParamsOverrides,
    PublishStageConsumerContractPayloadOverrides, PublishStageConsumerContractReturn,
    PublishStageConsumerContractSuccessReturn, PublishStageConsumerRefusalCaseOverrides,
    PublishStageMemberBindingOverrides, build_publish_stage_call_deps,
    build_publish_stage_consumer_contract_deps, build_publish_stage_consumer_contract_params,
    build_publish_stage_consumer_contract_payload, build_publish_stage_consumer_refusal_case,
    build_publish_stage_member_binding, mock_call_publish_stage,
    run_publish_stage_consumer_contract,
};

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CONSUMER-CONTRACT-EMPTY-SECTION
/// Contract: run_publish_stage_consumer_contract refuses any empty consumer-contract section in PublishStageConsumerContractCaseKind::ALL ascending order.
/// Arrange: registered deps and five payloads each emptying one of the five mandatory sections.
/// Act: invoke run_publish_stage_consumer_contract on each payload.
/// Assert: each fails with EmptyCaseSection naming the exact emptied PublishStageConsumerContractCaseKind.
#[test]
fn consumer_contract_refuses_every_empty_section_in_canonical_order() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let cases = [
        (
            "empty_accepted_form",
            "BRANCH-CONSUMER-CONTRACT-EMPTY-SECTION",
            build_publish_stage_consumer_contract_payload(
                PublishStageConsumerContractPayloadOverrides {
                    accepted_cases: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            PublishStageConsumerContractCaseKind::AcceptedForm,
        ),
        (
            "empty_unaccepted_form",
            "BRANCH-CONSUMER-CONTRACT-EMPTY-SECTION",
            build_publish_stage_consumer_contract_payload(
                PublishStageConsumerContractPayloadOverrides {
                    unaccepted_form_cases: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            PublishStageConsumerContractCaseKind::UnacceptedForm,
        ),
        (
            "empty_at_declared_bound",
            "BRANCH-CONSUMER-CONTRACT-EMPTY-SECTION",
            build_publish_stage_consumer_contract_payload(
                PublishStageConsumerContractPayloadOverrides {
                    at_bound_cases: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            PublishStageConsumerContractCaseKind::AtDeclaredBound,
        ),
        (
            "empty_outside_declared_bound",
            "BRANCH-CONSUMER-CONTRACT-EMPTY-SECTION",
            build_publish_stage_consumer_contract_payload(
                PublishStageConsumerContractPayloadOverrides {
                    outside_bound_cases: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            PublishStageConsumerContractCaseKind::OutsideDeclaredBound,
        ),
        (
            "empty_malformed_encoding",
            "BRANCH-CONSUMER-CONTRACT-EMPTY-SECTION",
            build_publish_stage_consumer_contract_payload(
                PublishStageConsumerContractPayloadOverrides {
                    malformed_encoding_cases: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            PublishStageConsumerContractCaseKind::MalformedEncoding,
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        &str,
        PublishStageConsumerContractReturn,
        PublishStageConsumerContractCaseKind,
    )> = cases
        .into_iter()
        .map(|(case_name, branch_tag, payload, expected_section)| {
            let actual = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));
            (case_name, branch_tag, actual, expected_section)
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected_section) in results {
        assert_eq!(
            actual,
            Err(PublishStageConsumerContractErrorReturn::EmptyCaseSection {
                section: expected_section,
            }),
            "case {case_name} ({branch_tag}): empty section refusal mismatch"
        );
    }
} // consumer_contract_refuses_every_empty_section_in_canonical_order

/// Covers: PC-01@v3, CR-05@v3, BRANCH-CONSUMER-CONTRACT-MEMBER-NOT-REGISTERED
/// Contract: run_publish_stage_consumer_contract refuses execution when params.identifier is not registered in deps.call_deps.members.
/// Arrange: empty PublishStageCallDeps and a full five-section consumer contract payload.
/// Act: invoke run_publish_stage_consumer_contract and poll to completion.
/// Assert: resolves to Err(MemberNotRegistered { identifier: ExplicitPublisher }).
#[test]
fn consumer_contract_refuses_unregistered_member() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides::default());
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_consumer_contract_payload(
        PublishStageConsumerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageConsumerContractErrorReturn::MemberNotRegistered {
                identifier: PublishStageIdentifier::ExplicitPublisher,
            }
        )
    );
} // consumer_contract_refuses_unregistered_member

/// Covers: PC-01@v3, CR-05@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILED
/// Contract: run_publish_stage_consumer_contract returns AcceptedCaseFailed with secret-free error metadata when an accepted-form case fails.
/// Arrange: registered deps with MemberSourceErrorPort (pre-effect) and a default five-section payload.
/// Act: invoke run_publish_stage_consumer_contract and poll to completion.
/// Assert: resolves to Err(AcceptedCaseFailed { section: AcceptedForm, case_index: 0, operation: PublishDeployment, disposition: PreEffectFailure, refusal_detail: None, has_member_source: true }).
#[test]
fn consumer_contract_reports_accepted_case_failed() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(MemberSourceErrorPort {
                    tag: "consumer_accepted_failed",
                    post_effect: false,
                }),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_consumer_contract_payload(
        PublishStageConsumerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageConsumerContractErrorReturn::AcceptedCaseFailed {
                section: PublishStageConsumerContractCaseKind::AcceptedForm,
                case_index: 0,
                operation: PublishStageOperationKind::PublishDeployment,
                disposition: PublishStageDisposition::PreEffectFailure,
                refusal_detail: None,
                has_member_source: true,
            }
        )
    );
} // consumer_contract_reports_accepted_case_failed

/// Covers: PC-01@v3, CR-05@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-OUTPUT-OPERATION-MISMATCH
/// Contract: run_publish_stage_consumer_contract returns AcceptedCaseOutputOperationMismatch when an accepted case emits the wrong operation variant.
/// Arrange: registered deps with a custom CallPublishStageFn emitting DerivePublisherKeysOutput on PublishDeployment.
/// Act: invoke run_publish_stage_consumer_contract and poll to completion.
/// Assert: resolves to Err(AcceptedCaseOutputOperationMismatch { section: AcceptedForm, case_index: 0, expected_operation: PublishDeployment, actual_operation: DerivePublisherKeys }).
#[test]
fn consumer_contract_reports_accepted_output_operation_mismatch() {
    // Arrange
    fn wrong_op_call<'a>(
        _deps: &'a PublishStageCallDeps,
        _params: PublishStageCallParams,
        _payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a> {
        Box::pin(ready(Ok(PublishStageOutput::DerivePublisherKeys(
            Box::new(build_derive_publisher_keys_output(Default::default())),
        ))))
    }
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides {
            call_publish_stage: Some(wrong_op_call),
        },
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_consumer_contract_payload(
        PublishStageConsumerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageConsumerContractErrorReturn::AcceptedCaseOutputOperationMismatch {
                section: PublishStageConsumerContractCaseKind::AcceptedForm,
                case_index: 0,
                expected_operation: PublishStageOperationKind::PublishDeployment,
                actual_operation: PublishStageOperationKind::DerivePublisherKeys,
            }
        )
    );
} // consumer_contract_reports_accepted_output_operation_mismatch

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CONSUMER-CONTRACT-EXPECTED-REFUSAL-SUCCEEDED
/// Contract: run_publish_stage_consumer_contract returns ExpectedRefusalSucceeded when an UnacceptedForm case succeeds instead of refusing.
/// Arrange: registered deps injecting mock_call_publish_stage (which always returns Ok) and a default five-section payload.
/// Act: invoke run_publish_stage_consumer_contract and poll to completion.
/// Assert: resolves to Err(ExpectedRefusalSucceeded { section: UnacceptedForm, case_index: 0, actual_operation: PublishDeployment }).
#[test]
fn consumer_contract_reports_expected_refusal_succeeded() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides {
            call_publish_stage: Some(mock_call_publish_stage),
        },
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_consumer_contract_payload(
        PublishStageConsumerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageConsumerContractErrorReturn::ExpectedRefusalSucceeded {
                section: PublishStageConsumerContractCaseKind::UnacceptedForm,
                case_index: 0,
                actual_operation: PublishStageOperationKind::PublishDeployment,
            }
        )
    );
} // consumer_contract_reports_expected_refusal_succeeded

/// Covers: PC-01@v3, CR-05@v3, BRANCH-CONSUMER-CONTRACT-UNEXPECTED-REFUSAL-DISPOSITION
/// Contract: run_publish_stage_consumer_contract returns UnexpectedRefusalDisposition when a refusal-section case returns PreEffectFailure instead of ValueRefusal.
/// Arrange: registered deps with a CallPublishStageFn that succeeds on matching Fresh PublishDeployment and returns PreEffectFailure on mismatched payloads.
/// Act: invoke run_publish_stage_consumer_contract and poll to completion.
/// Assert: resolves to Err(UnexpectedRefusalDisposition { section: UnacceptedForm, case_index: 0, actual_disposition: PreEffectFailure }).
#[test]
fn consumer_contract_reports_unexpected_refusal_disposition() {
    // Arrange
    fn pre_effect_on_mismatch<'a>(
        deps: &'a PublishStageCallDeps,
        params: PublishStageCallParams,
        payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a> {
        if payload.operation() == Some(params.plan_params.operation()) {
            return mock_call_publish_stage(deps, params, payload);
        }
        Box::pin(ready(Err(build_publish_stage_refusal_error(
            PreEffectRefusalErrorParamsOverrides {
                disposition: Some(PublishStagePreEffectDisposition::PreEffectFailure),
                operation: Some(params.plan_params.operation()),
                unconsumed_single_use_inputs: Some(payload.into_unconsumed_single_use_inputs()),
                ..Default::default()
            },
        ))))
    }
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides {
            call_publish_stage: Some(pre_effect_on_mismatch),
        },
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_consumer_contract_payload(
        PublishStageConsumerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageConsumerContractErrorReturn::UnexpectedRefusalDisposition {
                section: PublishStageConsumerContractCaseKind::UnacceptedForm,
                case_index: 0,
                actual_disposition: PublishStageDisposition::PreEffectFailure,
            }
        )
    );
} // consumer_contract_reports_unexpected_refusal_disposition

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, R10@v3, BRANCH-CONSUMER-CONTRACT-SINGLE-USE-FORMS-MISMATCH
/// Contract: run_publish_stage_consumer_contract returns UnconsumedSingleUseFormsMismatch when a ValueRefusal drops caller-held single-use inputs.
/// Arrange: registered deps with a CallPublishStageFn that drops single-use inputs on refusal.
/// Act: invoke run_publish_stage_consumer_contract and poll to completion.
/// Assert: resolves to Err(UnconsumedSingleUseFormsMismatch { section: UnacceptedForm, case_index: 0, expected_forms, actual_forms: [] }).
#[test]
fn consumer_contract_reports_single_use_forms_mismatch_when_refusal_drops_inputs() {
    // Arrange
    fn drop_inputs_on_refusal<'a>(
        deps: &'a PublishStageCallDeps,
        params: PublishStageCallParams,
        payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a> {
        if payload.operation() == Some(params.plan_params.operation()) {
            return mock_call_publish_stage(deps, params, payload);
        }
        Box::pin(ready(Err(build_publish_stage_refusal_error(
            PreEffectRefusalErrorParamsOverrides {
                operation: Some(params.plan_params.operation()),
                unconsumed_single_use_inputs: Some(Vec::new()),
                ..Default::default()
            },
        ))))
    }
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides {
            call_publish_stage: Some(drop_inputs_on_refusal),
        },
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_consumer_contract_payload(
        PublishStageConsumerContractPayloadOverrides::default(),
    );
    let expected_forms = payload.unaccepted_form_cases[0]
        .payload
        .unconsumed_single_use_input_forms();

    // Act
    let result = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageConsumerContractErrorReturn::UnconsumedSingleUseFormsMismatch {
                section: PublishStageConsumerContractCaseKind::UnacceptedForm,
                case_index: 0,
                expected_forms,
                actual_forms: Vec::new(),
            }
        )
    );
} // consumer_contract_reports_single_use_forms_mismatch_when_refusal_drops_inputs

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, BRANCH-CONSUMER-CONTRACT-SINGLE-USE-CONTENT-MISMATCH
/// Contract: run_publish_stage_consumer_contract returns UnconsumedSingleUseContentMismatch when constant-time comparison detects altered single-use wrapper content against expected_recovered_single_use_inputs.
/// Arrange: a refusal case with expected_recovered_single_use_inputs carrying distinct deployment-allocation bytes compared to the payload's allocation.
/// Act: invoke run_publish_stage_consumer_contract against real call_publish_stage.
/// Assert: resolves to Err(UnconsumedSingleUseContentMismatch { section: MalformedEncoding, case_index: 0, slot_index: 0, expected_form }).
#[test]
fn consumer_contract_reports_single_use_content_mismatch_by_constant_time_eq() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let altered_allocation =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            view: Some(DeploymentIdView {
                bytes: [0xFE_u8; BYTES64_IDENTIFIER_BYTES],
            }),
            ..Default::default()
        });
    let expected_form =
        PublishStageSingleUseInputForm::DeploymentAllocation(altered_allocation.form_descriptor());
    let malformed_case =
        build_publish_stage_consumer_refusal_case(PublishStageConsumerRefusalCaseOverrides {
            expected_recovered_single_use_inputs: Some(Some(vec![
                PublishStageSingleUseInput::DeploymentAllocation(altered_allocation),
            ])),
            ..Default::default()
        });
    let payload = build_publish_stage_consumer_contract_payload(
        PublishStageConsumerContractPayloadOverrides {
            malformed_encoding_cases: Some(vec![malformed_case]),
            ..Default::default()
        },
    );

    // Act
    let result = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageConsumerContractErrorReturn::UnconsumedSingleUseContentMismatch {
                section: PublishStageConsumerContractCaseKind::MalformedEncoding,
                case_index: 0,
                slot_index: 0,
                expected_form,
            }
        )
    );
} // consumer_contract_reports_single_use_content_mismatch_by_constant_time_eq

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CONSUMER-CONTRACT-ALL-SECTIONS-VERIFIED
/// Contract: run_publish_stage_consumer_contract verifies all five sections including exact constant-time single-use content recovery and returns exact verified counts per section.
/// Arrange: AlignedSuccessPort deps and a five-section payload carrying matching expected_recovered_single_use_inputs on a refusal case.
/// Act: invoke run_publish_stage_consumer_contract and poll to completion.
/// Assert: resolves to Ok(PublishStageConsumerContractSuccessReturn { 1, 1, 1, 1, 1 }).
#[test]
fn consumer_contract_verifies_all_five_sections_with_constant_time_recovery() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_consumer_contract_deps(
        &call_deps,
        PublishStageConsumerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_consumer_contract_params(
        PublishStageConsumerContractParamsOverrides::default(),
    );
    let expected_recovered = PublishStageInput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides::default()),
    ))
    .into_unconsumed_single_use_inputs();
    let malformed_with_expected =
        build_publish_stage_consumer_refusal_case(PublishStageConsumerRefusalCaseOverrides {
            expected_recovered_single_use_inputs: Some(Some(expected_recovered)),
            ..Default::default()
        });
    let payload = build_publish_stage_consumer_contract_payload(
        PublishStageConsumerContractPayloadOverrides {
            malformed_encoding_cases: Some(vec![malformed_with_expected]),
            ..Default::default()
        },
    );

    // Act
    let result = poll_ready(run_publish_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Ok(PublishStageConsumerContractSuccessReturn {
            verified_accepted_count: 1,
            verified_unaccepted_refusal_count: 1,
            verified_at_bound_count: 1,
            verified_outside_bound_refusal_count: 1,
            verified_malformed_refusal_count: 1,
        })
    );
} // consumer_contract_verifies_all_five_sections_with_constant_time_recovery
