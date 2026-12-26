//! Unit tests for `std::error::Error::source` delegation and `mock_run_custody_port_contract` signature compliance in [`super`].

use std::error::Error;
use std::sync::Arc;

use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};

use crate::call::{CustodyConsumerContractError, CustodyProducerContractError};
use crate::declaration::{CustodyIdentifier, CustodyOperationKind};
use crate::error::{
    CustodyDisposition, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyRefusalDetailKind,
    PreCustodyDisposition, PreCustodyRefusalDetail,
};
use crate::reconcile::CustodyReconcileError;

use super::interface::{
    CustodyPortContractCheck, CustodyPortContractError, CustodySubstituteMemberError,
    CustodySubstituteSetupError, RunCustodyPortContractFn,
};
use super::mock::{
    CustodyPortContractDepsOverrides, CustodyPortContractParamsOverrides,
    CustodyPortContractPayloadOverrides, CustodyPortContractReportOverrides,
    CustodySubstituteSubjectFactoryConstructorParamsOverrides, build_custody_port_contract_deps,
    build_custody_port_contract_params, build_custody_port_contract_payload,
    build_custody_port_contract_report, build_custody_substitute_subject_factory,
    mock_run_custody_port_contract,
};
use super::test::{empty_unconsumed_inputs, poll_ready};

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, XA-03@v3, BRANCH-SUBSTITUTE-ERROR-SOURCE-DELEGATION
/// Contract: Error::source returns None on CustodySubstituteSetupError, CustodySubstituteMemberError, and local CustodyPortContractError variants, and Some(source) with intact typed downcasting on callee-error variants; mock_run_custody_port_contract matches RunCustodyPortContractFn.
/// Arrange: every local and callee-error variant of CustodySubstituteSetupError, CustodySubstituteMemberError, and CustodyPortContractError, plus mock_run_custody_port_contract.
/// Act: inspect Error::source and typed downcast_ref on every error, and execute mock_run_custody_port_contract through RunCustodyPortContractFn.
/// Assert: source() presence and downcast targets match every variant, and mock_run_custody_port_contract resolves to the default CustodyPortContractReport.
#[test]
fn error_source_delegates_strictly_on_callee_variants_and_mock_matches_fn_signature() {
    // Arrange
    let sample_custody_err = || {
        crate::error::CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            spec: CustodyErrorSpec::PreCustodyRefusal {
                disposition: PreCustodyDisposition::ValueRefusal,
                detail: PreCustodyRefusalDetail::UnselectedIdentifier {
                    identifier: CustodyIdentifier::Keyring,
                },
                unconsumed_inputs: empty_unconsumed_inputs(),
            },
        })
    };
    let setup_err = CustodySubstituteSetupError::ZeroInitialTimestamp;
    let member_err = CustodySubstituteMemberError::BackingStoreUnavailable {
        operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
    };
    let local_contract_errs: Vec<CustodyPortContractError> = vec![
        CustodyPortContractError::SampleCountOutOfBounds {
            actual_count: 0,
            min_count: 1,
            max_count: 64,
        },
        CustodyPortContractError::ZeroInitialTimestamp,
        CustodyPortContractError::ExpectedRefusalAbsent {
            check: CustodyPortContractCheck::RootRoleConfinement,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            expected_detail_kind: CustodyRefusalDetailKind::RoleConfinementViolation,
        },
        CustodyPortContractError::DispositionOrDetailMismatch {
            check: CustodyPortContractCheck::OuterEdgeFaultHandling,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            expected_disposition: CustodyDisposition::ValueRefusal,
            actual_disposition: CustodyDisposition::PreEffectFailure,
            expected_detail_kind: Some(CustodyRefusalDetailKind::KeyPayloadMismatch),
            actual_detail_kind: None,
        },
        CustodyPortContractError::UnconsumedRecoveryMismatch {
            check: CustodyPortContractCheck::OuterEdgeFaultHandling,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            expected_inputs: Box::new(empty_unconsumed_inputs()),
            actual_inputs: Box::new(empty_unconsumed_inputs()),
        },
        CustodyPortContractError::StateInvariantBroken {
            check: CustodyPortContractCheck::RevokedDeviceLocalPurge,
            operation_kind: CustodyOperationKind::PurgeRevokedDeviceCustody,
        },
    ];
    let subject_err = CustodyPortContractError::SubjectSetup {
        check: CustodyPortContractCheck::ProducerBaseline,
        source: sample_custody_err(),
    };
    let producer_err = CustodyPortContractError::ProducerBaseline(Box::new(
        CustodyProducerContractError::UnregisteredMember {
            identifier: CustodyIdentifier::Keyring,
        },
    ));
    let consumer_err = CustodyPortContractError::ConsumerRefusals(Box::new(
        CustodyConsumerContractError::UnregisteredMember {
            identifier: CustodyIdentifier::Keyring,
        },
    ));
    let port_call_err = CustodyPortContractError::PortCall {
        check: CustodyPortContractCheck::RootRoleConfinement,
        operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        source: sample_custody_err(),
    };
    let reconcile_err = CustodyPortContractError::ReconcileCall {
        check: CustodyPortContractCheck::LapsedLeaseReconciliation,
        source: Box::new(CustodyReconcileError::ZeroStartTimestamp),
    };
    let store_err = CustodyPortContractError::IdempotencyStoreSetup {
        check: CustodyPortContractCheck::LapsedLeaseReconciliation,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides::default(),
        )),
    };
    let mock_fn: RunCustodyPortContractFn = mock_run_custody_port_contract;
    let deps = build_custody_port_contract_deps(
        Arc::new(build_custody_substitute_subject_factory(
            CustodySubstituteSubjectFactoryConstructorParamsOverrides::default(),
        )),
        CustodyPortContractDepsOverrides,
    );

    // Act
    let mock_res = poll_ready(mock_fn(
        &deps,
        build_custody_port_contract_params(CustodyPortContractParamsOverrides::default()),
        build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
    ));

    // Assert
    assert!(setup_err.source().is_none());
    assert!(member_err.source().is_none());
    for err in &local_contract_errs {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
    assert!(
        subject_err
            .source()
            .and_then(|s| s.downcast_ref::<crate::error::CustodyError>())
            .is_some()
    );
    assert!(
        producer_err
            .source()
            .and_then(|s| s.downcast_ref::<CustodyProducerContractError>())
            .is_some()
    );
    assert!(
        consumer_err
            .source()
            .and_then(|s| s.downcast_ref::<CustodyConsumerContractError>())
            .is_some()
    );
    assert!(
        port_call_err
            .source()
            .and_then(|s| s.downcast_ref::<crate::error::CustodyError>())
            .is_some()
    );
    assert!(
        reconcile_err
            .source()
            .and_then(|s| s.downcast_ref::<CustodyReconcileError>())
            .is_some()
    );
    assert!(
        store_err
            .source()
            .and_then(|s| s.downcast_ref::<idempotency_store_port::error::IdempotencyStoreError>())
            .is_some()
    );
    assert_eq!(
        mock_res,
        Ok(build_custody_port_contract_report(
            CustodyPortContractReportOverrides::default(),
        ))
    );
} // error_source_delegates_strictly_on_callee_variants_and_mock_matches_fn_signature
