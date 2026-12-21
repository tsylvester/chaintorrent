//! Unit tests for [`super::run_ingest_port_contract`] delegated producer/consumer failure propagation and scenario violation detection.

use std::collections::BTreeMap;
use std::sync::Arc;

use package_host_port::declaration::{
    PackageNameConstructorParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    build_package_alias_key, build_package_name,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::call::{
    IngestConsumerContractCheck, IngestConsumerContractError, IngestProducerContractCheck,
    IngestProducerContractError,
};
use crate::declaration::{
    IngestIdentifier, IngestOperationKind, IngestOutputSlot, UpstreamTarballFormDescriptor,
    UpstreamTarballProductConstructorParamsOverrides, UpstreamTarballView,
    VerifiedUpstreamTarballViewOverrides, build_upstream_tarball_product,
    build_verified_upstream_tarball_view,
};
use crate::error::{
    IngestDisposition, IngestError, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams,
};
use crate::port::{
    IIngestPort, IngestCallFuture, IngestOutput, IngestPortParams, IngestPortPayload,
};

use super::interface::{
    IngestPortContractCheck, IngestPortContractError, IngestSubstituteServiceState,
    IngestUpstreamFaultScenario,
};
use super::mock::{
    InMemoryIngestPortSubstituteConstructorParamsOverrides, IngestPortContractDepsOverrides,
    IngestPortContractParamsOverrides, IngestPortContractPayloadOverrides,
    build_in_memory_ingest_port_substitute, build_ingest_port_contract_deps,
    build_ingest_port_contract_params, build_ingest_port_contract_payload,
};
use super::run_ingest_port_contract;
use super::test::{build_full_fault_members, poll_send_future};

/// Private test-only [`IIngestPort`] wrapper injecting targeted scenario violations for contract-runner unit tests.
struct ScenarioFaultWrapper {
    inner: Arc<dyn IIngestPort>,
    fail_on_tarball_fetch_with_pre_effect: bool,
    admit_tarball_with_wrong_alias: bool,
    admit_unhosted_request: bool,
}

impl IIngestPort for ScenarioFaultWrapper {
    fn invoke<'a>(
        &'a self,
        params: IngestPortParams,
        payload: IngestPortPayload,
    ) -> IngestCallFuture<'a> {
        if self.fail_on_tarball_fetch_with_pre_effect
            && params.operation_kind() == IngestOperationKind::FetchUpstreamTarball
        {
            return Box::pin(async move {
                Err(IngestError::from_recoverable_refusal(
                    RecoverableRefusalIngestErrorParams {
                        source_id: params.source_id(),
                        operation_kind: params.operation_kind(),
                        stage_idempotency_key: Some(payload.stage_idempotency_key),
                        detail: RecoverableIngestRefusalDetail::UnselectedIdentifier {
                            identifier: IngestIdentifier::Npm,
                        },
                        unconsumed_single_use_inputs: BTreeMap::new(),
                    },
                ))
            });
        }
        if self.admit_tarball_with_wrong_alias
            && params.operation_kind() == IngestOperationKind::FetchUpstreamTarball
        {
            let plan = params.plan_params;
            return Box::pin(async move {
                let wrong_alias =
                    build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
                        package_name: Some(build_package_name(
                            PackageNameConstructorParamsOverrides {
                                name: Some("wrong-output-alias".to_owned()),
                            },
                        )),
                        ..ValidatedPackageAliasKeyParamsOverrides::default()
                    });
                let product = build_upstream_tarball_product(
                    UpstreamTarballProductConstructorParamsOverrides {
                        form_descriptor: Some(UpstreamTarballFormDescriptor::VerifiedTarball {
                            source_id: plan.source_id,
                            namespace: plan.namespace,
                            tarball_ceiling: plan.tarball_ceiling,
                            mutability_posture: plan.mutability_posture,
                            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        }),
                        view: Some(UpstreamTarballView::VerifiedTarball(
                            build_verified_upstream_tarball_view(
                                VerifiedUpstreamTarballViewOverrides {
                                    alias_key: Some(wrong_alias),
                                    ..VerifiedUpstreamTarballViewOverrides::default()
                                },
                            ),
                        )),
                    },
                );
                Ok(IngestOutput::VerifiedUpstreamTarball(product))
            });
        }
        if self.admit_unhosted_request
            && params.operation_kind() == IngestOperationKind::FetchUpstreamTarball
        {
            let inner = Arc::clone(&self.inner);
            let plan = params.plan_params;
            return Box::pin(async move {
                match inner.invoke(params, payload).await {
                    Ok(out) => Ok(out),
                    Err(_) => Ok(IngestOutput::VerifiedUpstreamTarball(
                        build_upstream_tarball_product(
                            UpstreamTarballProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    UpstreamTarballFormDescriptor::VerifiedTarball {
                                        source_id: plan.source_id,
                                        namespace: plan.namespace,
                                        tarball_ceiling: plan.tarball_ceiling,
                                        mutability_posture: plan.mutability_posture,
                                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                                    },
                                ),
                                view: None,
                            },
                        ),
                    )),
                }
            });
        }
        self.inner.invoke(params, payload)
    }
}

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-FAILURE
/// Contract: `run_ingest_port_contract` surfaces delegated `IngestProducerContractError` and `IngestConsumerContractError` unchanged.
/// Arrange: an operational member in `MirrorPackageAbsent` (triggers producer failure) and an operational member returning `Ok` on malformed inputs while failing consumer contract (via `ScenarioFaultWrapper`).
/// Act: invoke `run_ingest_port_contract` against each faulty operational member.
/// Assert: first returns the exact expected whole `ProducerContract` (`MemberReturnedFailure`) error and second returns the exact expected whole `ConsumerContract` (`MalformedInputAdmitted`) error.
#[test]
fn port_contract_propagates_producer_and_consumer_contract_failures() -> Result<(), String> {
    // Arrange
    let failing_producer: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            initial_service_state: Some(IngestSubstituteServiceState::MirrorPackageAbsent),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let producer_deps = build_ingest_port_contract_deps(
        failing_producer,
        build_full_fault_members(),
        IngestPortContractDepsOverrides::default(),
    );

    let good_inner: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    ));
    let failing_consumer: Arc<dyn IIngestPort> = Arc::new(ScenarioFaultWrapper {
        inner: good_inner,
        fail_on_tarball_fetch_with_pre_effect: false,
        admit_tarball_with_wrong_alias: false,
        admit_unhosted_request: true,
    });
    let consumer_deps = build_ingest_port_contract_deps(
        failing_consumer,
        build_full_fault_members(),
        IngestPortContractDepsOverrides::default(),
    );

    let params = build_ingest_port_contract_params(IngestPortContractParamsOverrides {
        cases_per_form: Some(1),
        malformed_cases_per_form: Some(1),
        ..IngestPortContractParamsOverrides::default()
    });
    let payload = build_ingest_port_contract_payload(IngestPortContractPayloadOverrides::default());
    let expected_producer_err = IngestPortContractError::ProducerContract(
        IngestProducerContractError::MemberReturnedFailure {
            check: IngestProducerContractCheck::MemberInvocationSuccess,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            error: Box::new(IngestError::from_recoverable_refusal(
                RecoverableRefusalIngestErrorParams {
                    source_id: IngestIdentifier::Npm,
                    operation_kind: IngestOperationKind::FetchUpstreamTarball,
                    stage_idempotency_key: Some(payload.corpus.stage_execution_key),
                    detail: RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                        source_id: IngestIdentifier::Npm,
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                },
            )),
        },
    );
    let expected_consumer_err = IngestPortContractError::ConsumerContract(
        IngestConsumerContractError::MalformedInputAdmitted {
            check: IngestConsumerContractCheck::RegressionFixtureReplay,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            accepted_form: payload.persisted_regressions[0]
                .malformed_input
                .form_descriptor(),
        },
    );

    // Act
    let prod_err = poll_send_future(run_ingest_port_contract(
        &producer_deps,
        params.clone(),
        payload.clone(),
    ))?
    .unwrap_err();
    let cons_err =
        poll_send_future(run_ingest_port_contract(&consumer_deps, params, payload))?.unwrap_err();

    // Assert
    assert_eq!(prod_err, expected_producer_err);
    assert_eq!(cons_err, expected_consumer_err);
    Ok(())
} // port_contract_propagates_producer_and_consumer_contract_failures

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-CONTRACT-SCENARIO-OR-CLASSIFICATION-VIOLATION
/// Contract: `run_ingest_port_contract` detects and classifies `UnexpectedInvocationFailure`, `ExpectedRefusalAdmitted`, `WrongFailureClassification` (including missing `member_source()` on `OpaqueTransportMemberFault`), and `OutputConformanceViolation`.
/// Arrange: four fault-member maps each corrupting a single fault-scenario member (`TransientRecoveryWithinBudget` failing, `MutableUpstreamHeaders` admitting, `OpaqueTransportMemberFault` lacking opaque `MemberSource`, and `TransientRecoveryWithinBudget` returning mismatched alias).
/// Act: invoke `run_ingest_port_contract` against each faulty `IngestPortContractDeps`.
/// Assert: each returns the exact expected `IngestPortContractError` variant naming the exact `IngestPortContractCheck`.
#[test]
fn port_contract_detects_all_four_scenario_violation_kinds() -> Result<(), String> {
    // Arrange
    let operational: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    ));
    let params = build_ingest_port_contract_params(IngestPortContractParamsOverrides {
        cases_per_form: Some(1),
        malformed_cases_per_form: Some(1),
        ..IngestPortContractParamsOverrides::default()
    });

    // 1. UnexpectedInvocationFailure on TransientRecoveryWithinBudget
    let mut faults_unexpected = build_full_fault_members();
    faults_unexpected.insert(
        IngestUpstreamFaultScenario::TransientRecoveryWithinBudget,
        Arc::new(ScenarioFaultWrapper {
            inner: Arc::clone(&operational),
            fail_on_tarball_fetch_with_pre_effect: true,
            admit_tarball_with_wrong_alias: false,
            admit_unhosted_request: false,
        }),
    );
    let deps_unexpected = build_ingest_port_contract_deps(
        Arc::clone(&operational),
        faults_unexpected,
        IngestPortContractDepsOverrides::default(),
    );

    // 2. ExpectedRefusalAdmitted on MutableUpstreamHeaders (serving ServeImmutable instead)
    let mut faults_admitted = build_full_fault_members();
    faults_admitted.insert(
        IngestUpstreamFaultScenario::MutableUpstreamHeaders,
        Arc::clone(&operational),
    );
    let deps_admitted = build_ingest_port_contract_deps(
        Arc::clone(&operational),
        faults_admitted,
        IngestPortContractDepsOverrides::default(),
    );

    // 3. WrongFailureClassification on OpaqueTransportMemberFault (returns RefusalDetail with member_source == None)
    let mut faults_wrong_class = build_full_fault_members();
    faults_wrong_class.insert(
        IngestUpstreamFaultScenario::OpaqueTransportMemberFault,
        Arc::new(build_in_memory_ingest_port_substitute(
            InMemoryIngestPortSubstituteConstructorParamsOverrides {
                initial_service_state: Some(IngestSubstituteServiceState::MirrorPackageAbsent),
                ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
            },
        )),
    );
    let deps_wrong_class = build_ingest_port_contract_deps(
        Arc::clone(&operational),
        faults_wrong_class,
        IngestPortContractDepsOverrides::default(),
    );

    // 4. OutputConformanceViolation on TransientRecoveryWithinBudget (wrong alias in emitted tarball)
    let mut faults_bad_out = build_full_fault_members();
    faults_bad_out.insert(
        IngestUpstreamFaultScenario::TransientRecoveryWithinBudget,
        Arc::new(ScenarioFaultWrapper {
            inner: Arc::clone(&operational),
            fail_on_tarball_fetch_with_pre_effect: false,
            admit_tarball_with_wrong_alias: true,
            admit_unhosted_request: false,
        }),
    );
    let deps_bad_out = build_ingest_port_contract_deps(
        Arc::clone(&operational),
        faults_bad_out,
        IngestPortContractDepsOverrides::default(),
    );

    let payload = build_ingest_port_contract_payload(IngestPortContractPayloadOverrides::default());
    let expected_unexpected = IngestPortContractError::UnexpectedInvocationFailure {
        check: IngestPortContractCheck::TransientRetryAndOutageExhaustion,
        operation_kind: IngestOperationKind::FetchUpstreamTarball,
        error: Box::new(IngestError::from_recoverable_refusal(
            RecoverableRefusalIngestErrorParams {
                source_id: IngestIdentifier::Npm,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                stage_idempotency_key: Some(payload.corpus.stage_execution_key),
                detail: RecoverableIngestRefusalDetail::UnselectedIdentifier {
                    identifier: IngestIdentifier::Npm,
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            },
        )),
    };
    let expected_wrong_class = IngestPortContractError::WrongFailureClassification {
        check: IngestPortContractCheck::OpaqueMemberSourcePreservation,
        expected_disposition: IngestDisposition::PreEffectFailure,
        actual_disposition: IngestDisposition::ValueRefusal,
        error: Box::new(IngestError::from_recoverable_refusal(
            RecoverableRefusalIngestErrorParams {
                source_id: IngestIdentifier::Npm,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                stage_idempotency_key: Some(payload.corpus.stage_execution_key),
                detail: RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                    source_id: IngestIdentifier::Npm,
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            },
        )),
    };

    // Act
    let err_unexpected = poll_send_future(run_ingest_port_contract(
        &deps_unexpected,
        params.clone(),
        payload.clone(),
    ))?
    .unwrap_err();
    let err_admitted = poll_send_future(run_ingest_port_contract(
        &deps_admitted,
        params.clone(),
        payload.clone(),
    ))?
    .unwrap_err();
    let err_wrong_class = poll_send_future(run_ingest_port_contract(
        &deps_wrong_class,
        params.clone(),
        payload.clone(),
    ))?
    .unwrap_err();
    let err_bad_out =
        poll_send_future(run_ingest_port_contract(&deps_bad_out, params, payload))?.unwrap_err();

    // Assert
    assert_eq!(err_unexpected, expected_unexpected);
    assert_eq!(
        err_admitted,
        IngestPortContractError::ExpectedRefusalAdmitted {
            check: IngestPortContractCheck::TarballMutabilityAndByteBounds,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
        }
    );
    assert_eq!(err_wrong_class, expected_wrong_class);
    assert_eq!(
        err_bad_out,
        IngestPortContractError::OutputConformanceViolation {
            check: IngestPortContractCheck::TransientRetryAndOutageExhaustion,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
        }
    );
    Ok(())
} // port_contract_detects_all_four_scenario_violation_kinds
