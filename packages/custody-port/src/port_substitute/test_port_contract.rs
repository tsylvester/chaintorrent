//! Unit tests for the reusable async port-contract runner [`super::run_custody_port_contract`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::call::{CustodyCallMember, MAX_CUSTODY_CONTRACT_SAMPLE_COUNT};
use crate::declaration::{CustodyIdentifier, CustodyOperationKind};
use crate::error::{
    CustodyDisposition, CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec,
    CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition, PreCustodyRefusalDetail,
};
use crate::port::{CustodyCallFuture, CustodyPortParams, CustodyPortPayload, ICustodyPort};

use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodySubstituteState, ICustodyPortContractSubjectFactory,
    PrepareCustodyPortContractSubjectParams, PrepareCustodyPortContractSubjectPayload,
    PrepareCustodyPortContractSubjectReturn, PreparedCustodyPortContractSubject,
};
use super::mock::{
    CustodyPortContractDepsOverrides, CustodyPortContractParamsOverrides,
    CustodyPortContractPayloadOverrides, CustodyPortSubstituteConstructorParamsOverrides,
    CustodySubstituteSubjectFactoryConstructorParamsOverrides, build_custody_port_contract_deps,
    build_custody_port_contract_params, build_custody_port_contract_payload,
    build_custody_port_substitute, build_custody_substitute_subject_factory,
};
use super::run_custody_port_contract;
use super::test::{empty_unconsumed_inputs, poll_ready};

struct FailingSubjectFactory;

impl ICustodyPortContractSubjectFactory for FailingSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        _params: PrepareCustodyPortContractSubjectParams,
        _payload: PrepareCustodyPortContractSubjectPayload,
    ) -> PrepareCustodyPortContractSubjectReturn {
        Err(CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: None,
            spec: CustodyErrorSpec::PreCustodyRefusal {
                disposition: PreCustodyDisposition::PreEffectFailure,
                detail: PreCustodyRefusalDetail::UnselectedIdentifier {
                    identifier: CustodyIdentifier::Keyring,
                },
                unconsumed_inputs: empty_unconsumed_inputs(),
            },
        }))
    }
}

struct LiveLikeNoFaultFactory {
    inner: super::interface::CustodySubstituteSubjectFactory,
}

impl ICustodyPortContractSubjectFactory for LiveLikeNoFaultFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCustodyPortContractSubjectParams,
        payload: PrepareCustodyPortContractSubjectPayload,
    ) -> PrepareCustodyPortContractSubjectReturn {
        let mut prepared = self.inner.prepare_port_contract_subject(params, payload)?;
        prepared.fault_controller = None;
        Ok(prepared)
    }
}

struct SabotagedPort {
    inner: super::interface::CustodyPortSubstitute,
    sabotage_op: CustodyOperationKind,
}

impl ICustodyPort for SabotagedPort {
    fn invoke<'a>(
        &'a self,
        params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        if params.plan_params.operation_kind() == self.sabotage_op {
            return Box::pin(std::future::ready(Err(CustodyError::new(
                CustodyErrorInfallibleParams {
                    member_identifier: Some(CustodyIdentifier::Keyring),
                    operation_kind: Some(self.sabotage_op),
                    spec: CustodyErrorSpec::PreCustodyMemberSource {
                        disposition: PreCustodyDisposition::PreEffectFailure,
                        failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                        recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                        source: Box::new(
                            super::interface::CustodySubstituteMemberError::BackingStoreUnavailable {
                                operation_kind: self.sabotage_op,
                            },
                        ),
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                },
            ))));
        }
        self.inner.invoke(params, payload)
    }
}

struct CheckIndexSabotageFactory {
    calls: AtomicU32,
    sabotage_call_index: u32,
    sabotage_op: CustodyOperationKind,
}

impl ICustodyPortContractSubjectFactory for CheckIndexSabotageFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCustodyPortContractSubjectParams,
        _payload: PrepareCustodyPortContractSubjectPayload,
    ) -> PrepareCustodyPortContractSubjectReturn {
        let idx = self.calls.fetch_add(1, Ordering::Relaxed);
        let sub = build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(params.initial_state),
            initial_unix_millis: Some(params.initial_unix_millis),
            ..Default::default()
        });
        let declaration = sub
            .inspect_snapshot(
                super::interface::InspectCustodySubstituteSnapshotParams,
                super::interface::InspectCustodySubstituteSnapshotPayload,
            )
            .declaration;
        if idx == self.sabotage_call_index {
            return Ok(PreparedCustodyPortContractSubject {
                member: CustodyCallMember {
                    declaration,
                    port: Arc::new(SabotagedPort {
                        inner: sub,
                        sabotage_op: self.sabotage_op,
                    }),
                },
                fault_controller: None,
            });
        }
        let factory = build_custody_substitute_subject_factory(
            CustodySubstituteSubjectFactoryConstructorParamsOverrides::default(),
        );
        factory.prepare_port_contract_subject(params, PrepareCustodyPortContractSubjectPayload)
    }
}

/// Covers: XA-03@v3, BRANCH-PORT-CONTRACT-REFUSE-INVALID-SAMPLE-COUNT-OR-TIMESTAMP, BRANCH-PORT-CONTRACT-SUBJECT-SETUP-FAILURE
/// Contract: run_custody_port_contract refuses out-of-bounds sample counts and zero initial timestamps ahead of subject setup, and propagates subject factory errors intact.
/// Arrange: valid substitute factory and FailingSubjectFactory.
/// Act: invoke run_custody_port_contract with sample_count = 0, sample_count = 65, initial_unix_millis = 0, and FailingSubjectFactory.
/// Assert: exact SampleCountOutOfBounds, ZeroInitialTimestamp, and SubjectSetup { check: ProducerBaseline, .. } errors are returned.
#[test]
fn port_contract_refuses_invalid_params_and_propagates_subject_setup_failure() {
    // Arrange
    let good_deps = build_custody_port_contract_deps(
        Arc::new(build_custody_substitute_subject_factory(
            CustodySubstituteSubjectFactoryConstructorParamsOverrides::default(),
        )),
        CustodyPortContractDepsOverrides,
    );
    let bad_deps = CustodyPortContractDeps {
        subject_factory: Arc::new(FailingSubjectFactory),
    };

    // Act
    let zero_samples = poll_ready(run_custody_port_contract(
        &good_deps,
        build_custody_port_contract_params(CustodyPortContractParamsOverrides {
            sample_count: Some(0_u32),
            ..Default::default()
        }),
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));
    let over_samples = poll_ready(run_custody_port_contract(
        &good_deps,
        build_custody_port_contract_params(CustodyPortContractParamsOverrides {
            sample_count: Some(MAX_CUSTODY_CONTRACT_SAMPLE_COUNT.saturating_add(1)),
            ..Default::default()
        }),
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));
    let zero_ts = poll_ready(run_custody_port_contract(
        &good_deps,
        build_custody_port_contract_params(CustodyPortContractParamsOverrides {
            initial_unix_millis: Some(0_u64),
            ..Default::default()
        }),
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));
    let setup_fail = poll_ready(run_custody_port_contract(
        &bad_deps,
        build_custody_port_contract_params(CustodyPortContractParamsOverrides {
            sample_count: Some(1_u32),
            ..Default::default()
        }),
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));

    // Assert
    assert!(matches!(
        zero_samples,
        Err(CustodyPortContractError::SampleCountOutOfBounds {
            actual_count: 0,
            min_count: 1,
            max_count: 64,
        })
    ));
    assert!(matches!(
        over_samples,
        Err(CustodyPortContractError::SampleCountOutOfBounds {
            actual_count: 65,
            min_count: 1,
            max_count: 64,
        })
    ));
    assert_eq!(zero_ts, Err(CustodyPortContractError::ZeroInitialTimestamp));
    assert!(matches!(
        setup_fail,
        Err(CustodyPortContractError::SubjectSetup {
            check: CustodyPortContractCheck::ProducerBaseline,
            ..
        })
    ));
} // port_contract_refuses_invalid_params_and_propagates_subject_setup_failure

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, XA-03@v3, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_custody_port_contract passes all ten CustodyPortContractCheck checks against CustodySubstituteSubjectFactory (with fault_controller Some) and against a live-like None fault_controller factory.
/// Arrange: CustodySubstituteSubjectFactory and LiveLikeNoFaultFactory wrapping it with fault_controller = None.
/// Act: execute run_custody_port_contract over both factories with sample_count = 1.
/// Assert: both succeed with member_identifier = Keyring, verified_check_count = 10, verified_case_count > 0, and outer_edge_fault_checks_executed matching fault_controller presence.
#[test]
fn port_contract_passes_all_ten_checks_with_and_without_fault_controller() {
    // Arrange
    let factory = build_custody_substitute_subject_factory(
        CustodySubstituteSubjectFactoryConstructorParamsOverrides::default(),
    );
    let sub_deps = build_custody_port_contract_deps(
        Arc::new(factory.clone()),
        CustodyPortContractDepsOverrides,
    );
    let live_deps = build_custody_port_contract_deps(
        Arc::new(LiveLikeNoFaultFactory { inner: factory }),
        CustodyPortContractDepsOverrides,
    );
    let params = build_custody_port_contract_params(CustodyPortContractParamsOverrides {
        seed: Some(7_u64),
        sample_count: Some(1_u32),
        ..Default::default()
    });

    // Act
    let sub_report = poll_ready(run_custody_port_contract(
        &sub_deps,
        params,
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ))
    .expect("substitute must pass full port contract");
    let live_report = poll_ready(run_custody_port_contract(
        &live_deps,
        params,
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ))
    .expect("live-like None fault controller subject must pass unconditional port contract");

    // Assert
    assert_eq!(sub_report.member_identifier, CustodyIdentifier::Keyring);
    assert_eq!(sub_report.verified_check_count, 10_u16);
    assert!(sub_report.verified_case_count >= 20_u32);
    assert!(sub_report.outer_edge_fault_checks_executed);
    assert_eq!(live_report.member_identifier, CustodyIdentifier::Keyring);
    assert_eq!(live_report.verified_check_count, 10_u16);
    assert!(live_report.verified_case_count >= 15_u32);
    assert!(!live_report.outer_edge_fault_checks_executed);
} // port_contract_passes_all_ten_checks_with_and_without_fault_controller

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, XA-03@v3, BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-BASELINE-FAILURE, BRANCH-PORT-CONTRACT-ROLE-ISSUANCE-OR-ENTITLEMENT-VIOLATION, BRANCH-PORT-CONTRACT-UPGRADE-RECOVERY-OR-PURGE-VIOLATION, BRANCH-PORT-CONTRACT-OUTER-EDGE-FAULT-OR-RECOVERY-VIOLATION, BRANCH-PORT-CONTRACT-RECONCILE-OR-STORE-FAILURE
/// Contract: run_custody_port_contract detects and surfaces failures across ProducerBaseline, ConsumerRefusals, RootRoleConfinement, InPlaceUpgradeRollbackAndFinalization, OuterEdgeFaultHandling, and LapsedLeaseReconciliation without masking errors.
/// Arrange: sabotaged subject factories injecting faults at specific check call indices (0=ProducerBaseline, 1=ConsumerRefusals, 2=RootRoleConfinement, 5=InPlaceUpgrade, 8=OuterEdgeFault, 9=LapsedLeaseReconciliation).
/// Act: execute run_custody_port_contract against each sabotaged factory.
/// Assert: each run halts with the owning CustodyPortContractError variant and check identifier.
#[test]
fn port_contract_detects_and_surfaces_failures_across_all_check_families() {
    // Arrange
    let params = build_custody_port_contract_params(CustodyPortContractParamsOverrides {
        seed: Some(9_u64),
        sample_count: Some(1_u32),
        ..Default::default()
    });
    let producer_deps = CustodyPortContractDeps {
        subject_factory: Arc::new(CheckIndexSabotageFactory {
            calls: AtomicU32::new(0),
            sabotage_call_index: 0,
            sabotage_op: CustodyOperationKind::ProvisionRootAuthority,
        }),
    };
    let consumer_deps = CustodyPortContractDeps {
        subject_factory: Arc::new(CheckIndexSabotageFactory {
            calls: AtomicU32::new(0),
            sabotage_call_index: 1,
            sabotage_op: CustodyOperationKind::ProvisionRootAuthority,
        }),
    };
    let role_deps = CustodyPortContractDeps {
        subject_factory: Arc::new(CheckIndexSabotageFactory {
            calls: AtomicU32::new(0),
            sabotage_call_index: 2,
            sabotage_op: CustodyOperationKind::ProvisionRootAuthority,
        }),
    };
    let upgrade_deps = CustodyPortContractDeps {
        subject_factory: Arc::new(CheckIndexSabotageFactory {
            calls: AtomicU32::new(0),
            sabotage_call_index: 5,
            sabotage_op: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
        }),
    };
    let reconcile_deps = CustodyPortContractDeps {
        subject_factory: Arc::new(CheckIndexSabotageFactory {
            calls: AtomicU32::new(0),
            sabotage_call_index: 9,
            sabotage_op: CustodyOperationKind::ProvisionRootAuthority,
        }),
    };

    // Fault-controller sabotage: a factory returning a subject whose fault controller ignores set_fault_state.
    struct NoOpFaultController;
    impl super::interface::ICustodyPortContractFaultController for NoOpFaultController {
        fn set_fault_state(
            &self,
            _params: super::interface::SetCustodyContractFaultStateParams,
            _payload: super::interface::SetCustodyContractFaultStatePayload,
        ) -> super::interface::SetCustodyContractFaultStateReturn {
            Ok(CustodySubstituteState::Healthy)
        }
    }
    struct NoOpFaultFactory {
        calls: AtomicU32,
    }
    impl ICustodyPortContractSubjectFactory for NoOpFaultFactory {
        fn prepare_port_contract_subject(
            &self,
            params: PrepareCustodyPortContractSubjectParams,
            payload: PrepareCustodyPortContractSubjectPayload,
        ) -> PrepareCustodyPortContractSubjectReturn {
            let idx = self.calls.fetch_add(1, Ordering::Relaxed);
            let factory = build_custody_substitute_subject_factory(
                CustodySubstituteSubjectFactoryConstructorParamsOverrides::default(),
            );
            let mut prepared = factory.prepare_port_contract_subject(params, payload)?;
            if idx == 8 {
                prepared.fault_controller = Some(Arc::new(NoOpFaultController));
            }
            Ok(prepared)
        }
    }
    let fault_deps = CustodyPortContractDeps {
        subject_factory: Arc::new(NoOpFaultFactory {
            calls: AtomicU32::new(0),
        }),
    };

    // Act
    let err_producer = poll_ready(run_custody_port_contract(
        &producer_deps,
        params,
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));
    let err_consumer = poll_ready(run_custody_port_contract(
        &consumer_deps,
        params,
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));
    let err_role = poll_ready(run_custody_port_contract(
        &role_deps,
        params,
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));
    let err_upgrade = poll_ready(run_custody_port_contract(
        &upgrade_deps,
        params,
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));
    let err_fault = poll_ready(run_custody_port_contract(
        &fault_deps,
        params,
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));
    let err_reconcile = poll_ready(run_custody_port_contract(
        &reconcile_deps,
        params,
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));

    // Assert
    assert!(matches!(
        err_producer,
        Err(CustodyPortContractError::ProducerBaseline(_))
    ));
    assert!(matches!(
        err_consumer,
        Err(CustodyPortContractError::ConsumerRefusals(_))
    ));
    assert!(matches!(
        err_role,
        Err(CustodyPortContractError::PortCall {
            check: CustodyPortContractCheck::RootRoleConfinement,
            ..
        })
    ));
    assert!(matches!(
        err_upgrade,
        Err(CustodyPortContractError::PortCall {
            check: CustodyPortContractCheck::InPlaceUpgradeRollbackAndFinalization,
            ..
        }) | Err(CustodyPortContractError::DispositionOrDetailMismatch {
            check: CustodyPortContractCheck::InPlaceUpgradeRollbackAndFinalization,
            actual_disposition: CustodyDisposition::PreEffectFailure,
            ..
        })
    ));
    assert!(matches!(
        err_fault,
        Err(CustodyPortContractError::ExpectedRefusalAbsent {
            check: CustodyPortContractCheck::OuterEdgeFaultHandling,
            ..
        }) | Err(CustodyPortContractError::StateInvariantBroken {
            check: CustodyPortContractCheck::OuterEdgeFaultHandling,
            ..
        })
    ));
    assert!(matches!(
        err_reconcile,
        Err(CustodyPortContractError::ReconcileCall {
            check: CustodyPortContractCheck::LapsedLeaseReconciliation,
            ..
        }) | Err(CustodyPortContractError::PortCall {
            check: CustodyPortContractCheck::LapsedLeaseReconciliation,
            ..
        }) | Err(CustodyPortContractError::StateInvariantBroken {
            check: CustodyPortContractCheck::LapsedLeaseReconciliation,
            ..
        })
    ));
} // port_contract_detects_and_surfaces_failures_across_all_check_families
