//! Unit tests for `run_publish_stage_producer_contract` guard, admission, invocation-failure, and operation-mismatch branches in [`super`].

use std::collections::BTreeMap;
use std::future::ready;

use crate::acceptance::{PublishStageAcceptanceReturn, PublishStageCompositionRefusal};
use crate::declaration::{
    PublishStageIdentifier, PublishStageInputForms, PublishStageMemberDeclaration,
    PublishStageOperationKind, PublishStagePlanParams,
};
use crate::error::PublishStageDisposition;
use crate::port::{
    IPublishStagePort, PublishStageCallFuture, PublishStageOutput, PublishStagePayload,
    PublishStagePortParams, PublishStageSettlementObservation, PublishStageSettlementQueryFuture,
    PublishStageSettlementQueryPayload, build_derive_publisher_keys_output,
};

use super::test_harness::{AlignedSuccessPort, MemberSourceErrorPort, poll_ready};
use super::{
    PublishStageCallDepsOverrides, PublishStageMemberBindingOverrides,
    PublishStageProducerContractDepsOverrides, PublishStageProducerContractErrorReturn,
    PublishStageProducerContractParamsOverrides, PublishStageProducerContractPayloadOverrides,
    build_publish_stage_call_deps, build_publish_stage_member_binding,
    build_publish_stage_producer_contract_deps, build_publish_stage_producer_contract_params,
    build_publish_stage_producer_contract_payload, run_publish_stage_producer_contract,
};

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-CASES
/// Contract: run_publish_stage_producer_contract refuses an empty case list with EmptyCaseList.
/// Arrange: registered deps and a PublishStageProducerContractPayload with empty cases.
/// Act: invoke run_publish_stage_producer_contract and poll to completion.
/// Assert: resolves to Err(EmptyCaseList).
#[test]
fn producer_contract_refuses_empty_case_list() {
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
    let deps = build_publish_stage_producer_contract_deps(
        &call_deps,
        PublishStageProducerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_producer_contract_params(
        PublishStageProducerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_producer_contract_payload(
        PublishStageProducerContractPayloadOverrides {
            cases: Some(Vec::new()),
        },
    );

    // Act
    let result = poll_ready(run_publish_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(PublishStageProducerContractErrorReturn::EmptyCaseList)
    );
} // producer_contract_refuses_empty_case_list

/// Covers: PC-01@v3, PC-02@v3, CR-05@v3, R10@v3, BRANCH-PRODUCER-CONTRACT-MEMBER-NOT-REGISTERED
/// Contract: run_publish_stage_producer_contract refuses execution when params.identifier is absent from deps.call_deps.members.
/// Arrange: empty PublishStageCallDeps and a non-empty producer contract payload.
/// Act: invoke run_publish_stage_producer_contract and poll to completion.
/// Assert: resolves to Err(MemberNotRegistered { identifier: ExplicitPublisher }).
#[test]
fn producer_contract_refuses_unregistered_member() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides::default());
    let deps = build_publish_stage_producer_contract_deps(
        &call_deps,
        PublishStageProducerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_producer_contract_params(
        PublishStageProducerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_producer_contract_payload(
        PublishStageProducerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageProducerContractErrorReturn::MemberNotRegistered {
                identifier: PublishStageIdentifier::ExplicitPublisher,
            }
        )
    );
} // producer_contract_refuses_unregistered_member

/// Covers: PC-01@v3, LC-03@v3, LI-01@v3, BRANCH-PRODUCER-CONTRACT-ADMISSION-REFUSED
/// Contract: run_publish_stage_producer_contract returns CaseAdmissionRefused with case_index and upstream refusal when a case fails admit_composition.
/// Arrange: registered deps whose admit_composition returns OperationNotAccepted, and a single producer case.
/// Act: invoke run_publish_stage_producer_contract and poll to completion.
/// Assert: resolves to Err(CaseAdmissionRefused { case_index: 0, refusal: OperationNotAccepted { PublishDeployment } }).
#[test]
fn producer_contract_reports_case_admission_refused() {
    // Arrange
    fn refuse_op(
        _: &PublishStageMemberDeclaration,
        _: &PublishStagePlanParams,
        _: &PublishStageInputForms,
    ) -> PublishStageAcceptanceReturn {
        Err(PublishStageCompositionRefusal::OperationNotAccepted {
            operation: PublishStageOperationKind::PublishDeployment,
        })
    }
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        admit_composition: Some(refuse_op),
    });
    let deps = build_publish_stage_producer_contract_deps(
        &call_deps,
        PublishStageProducerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_producer_contract_params(
        PublishStageProducerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_producer_contract_payload(
        PublishStageProducerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageProducerContractErrorReturn::CaseAdmissionRefused {
                case_index: 0,
                refusal: PublishStageCompositionRefusal::OperationNotAccepted {
                    operation: PublishStageOperationKind::PublishDeployment,
                },
            }
        )
    );
} // producer_contract_reports_case_admission_refused

/// Covers: PC-01@v3, CR-05@v3, BRANCH-PRODUCER-CONTRACT-INVOCATION-FAILED
/// Contract: run_publish_stage_producer_contract returns InvocationFailed carrying secret-free error metadata when an accepted case fails at runtime.
/// Arrange: registered deps with MemberSourceErrorPort (pre-effect) and a coherent PublishDeployment case.
/// Act: invoke run_publish_stage_producer_contract and poll to completion.
/// Assert: resolves to Err(InvocationFailed { case_index: 0, operation: PublishDeployment, disposition: PreEffectFailure, refusal_detail: None, has_member_source: true }).
#[test]
fn producer_contract_reports_invocation_failed_with_secret_free_metadata() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(MemberSourceErrorPort {
                    tag: "producer_runtime_failure",
                    post_effect: false,
                }),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_producer_contract_deps(
        &call_deps,
        PublishStageProducerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_producer_contract_params(
        PublishStageProducerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_producer_contract_payload(
        PublishStageProducerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(PublishStageProducerContractErrorReturn::InvocationFailed {
            case_index: 0,
            operation: PublishStageOperationKind::PublishDeployment,
            disposition: PublishStageDisposition::PreEffectFailure,
            refusal_detail: None,
            has_member_source: true,
        })
    );
} // producer_contract_reports_invocation_failed_with_secret_free_metadata

/// Covers: PC-01@v3, CR-05@v3, BRANCH-PRODUCER-CONTRACT-OUTPUT-OPERATION-MISMATCH
/// Contract: run_publish_stage_producer_contract returns OutputOperationMismatch when the member returns a PublishStageOutput variant for a different operation.
/// Arrange: a stub port emitting DerivePublisherKeysOutput on PublishDeployment requests.
/// Act: invoke run_publish_stage_producer_contract with a PublishDeployment case.
/// Assert: resolves to Err(OutputOperationMismatch { case_index: 0, expected_operation: PublishDeployment, actual_operation: DerivePublisherKeys }).
#[test]
fn producer_contract_reports_output_operation_mismatch() {
    // Arrange
    struct WrongOpPort;
    impl IPublishStagePort for WrongOpPort {
        fn invoke<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStagePayload,
        ) -> PublishStageCallFuture<'a> {
            Box::pin(ready(Ok(PublishStageOutput::DerivePublisherKeys(
                Box::new(build_derive_publisher_keys_output(Default::default())),
            ))))
        }
        fn observe_settlement<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStageSettlementQueryPayload,
        ) -> PublishStageSettlementQueryFuture<'a> {
            Box::pin(ready(Ok(
                PublishStageSettlementObservation::NoEffectRecorded,
            )))
        }
    }
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(WrongOpPort),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_producer_contract_deps(
        &call_deps,
        PublishStageProducerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_producer_contract_params(
        PublishStageProducerContractParamsOverrides::default(),
    );
    let payload = build_publish_stage_producer_contract_payload(
        PublishStageProducerContractPayloadOverrides::default(),
    );

    // Act
    let result = poll_ready(run_publish_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageProducerContractErrorReturn::OutputOperationMismatch {
                case_index: 0,
                expected_operation: PublishStageOperationKind::PublishDeployment,
                actual_operation: PublishStageOperationKind::DerivePublisherKeys,
            }
        )
    );
} // producer_contract_reports_output_operation_mismatch
