//! Reusable four-slot async port-contract runner [`run_custody_port_contract`] verifying all ten [`super::CustodyPortContractCheck`] checks for [`super`].

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{
    CustodyConsumerContractDeps, CustodyConsumerContractParams, CustodyConsumerContractPayload,
    CustodyProducerContractDeps, CustodyProducerContractParams, CustodyProducerContractPayload,
    MAX_CUSTODY_CONTRACT_SAMPLE_COUNT, MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
    run_custody_consumer_contract, run_custody_producer_contract,
};

use super::contract_checks_core::{
    check_entitlement_envelope_persistence, check_root_role_confinement,
    check_single_use_issuance_storage,
};
use super::contract_checks_faults_and_reconcile::check_lapsed_lease_reconciliation;
use super::contract_checks_lifecycle::check_in_place_upgrade_rollback_and_finalization;
use super::contract_checks_purge_and_faults::{
    check_outer_edge_fault_handling, check_revoked_device_local_purge,
};
use super::contract_checks_recovery::check_fresh_profile_root_recovery;
use super::contract_helpers::{checked_add_u32, deps_for_member, prepare_subject};
use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodyPortContractFuture, CustodyPortContractParams, CustodyPortContractPayload,
    CustodyPortContractReport, CustodySubstituteState,
};

fn checked_inc_check(count: &mut u16) {
    if let Some(next) = count.checked_add(1_u16) {
        *count = next;
    }
}

/// Executes all ten [`CustodyPortContractCheck`] checks against subjects prepared by `deps.subject_factory` (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, XA-03@v3, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// // Contract: run_custody_port_contract runs all ten checks over CustodySubstituteSubjectFactory and returns a CustodyPortContractReport recording 10 verified checks and outer_edge_fault_checks_executed = true.
/// // Arrange: a CustodySubstituteSubjectFactory wired into CustodyPortContractDeps and params with sample_count = 1.
/// // Act: invoke run_custody_port_contract and poll the returned boxed Send future to completion.
/// // Assert: resolves to Ok(report) with member_identifier = Keyring, verified_check_count = 10, verified_case_count > 0, and outer_edge_fault_checks_executed = true.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use custody_port::declaration::CustodyIdentifier;
/// use custody_port::port_substitute::{
///     CustodyPortContractDepsOverrides, CustodyPortContractParamsOverrides,
///     CustodyPortContractPayloadOverrides,
///     CustodySubstituteSubjectFactoryConstructorParamsOverrides,
///     build_custody_port_contract_deps, build_custody_port_contract_params,
///     build_custody_port_contract_payload, build_custody_substitute_subject_factory,
///     run_custody_port_contract,
/// };
///
/// // Arrange
/// let factory = build_custody_substitute_subject_factory(
///     CustodySubstituteSubjectFactoryConstructorParamsOverrides::default(),
/// );
/// let deps = build_custody_port_contract_deps(Arc::new(factory), CustodyPortContractDepsOverrides);
/// let params = build_custody_port_contract_params(CustodyPortContractParamsOverrides {
///     sample_count: Some(1),
///     ..Default::default()
/// });
/// let payload = build_custody_port_contract_payload(CustodyPortContractPayloadOverrides);
///
/// // Act
/// let mut fut = run_custody_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("ready port-contract future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(report.member_identifier, CustodyIdentifier::Keyring);
/// assert_eq!(report.verified_check_count, 10);
/// assert!(report.verified_case_count > 0);
/// assert!(report.outer_edge_fault_checks_executed);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_custody_port_contract<'a>(
    deps: &'a CustodyPortContractDeps,
    params: CustodyPortContractParams,
    _payload: CustodyPortContractPayload,
) -> CustodyPortContractFuture<'a> {
    Box::pin(async move {
        if params.sample_count < MIN_CUSTODY_CONTRACT_SAMPLE_COUNT
            || params.sample_count > MAX_CUSTODY_CONTRACT_SAMPLE_COUNT
        {
            return Err(CustodyPortContractError::SampleCountOutOfBounds {
                actual_count: params.sample_count,
                min_count: MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
                max_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
            });
        }
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(CustodyPortContractError::ZeroInitialTimestamp);
        }

        let mut verified_check_count = 0_u16;
        let mut verified_case_count = 0_u32;

        // 1. ProducerBaseline
        let prod_subject = prepare_subject(
            deps,
            CustodyPortContractCheck::ProducerBaseline,
            CustodySubstituteState::Healthy,
            params.initial_unix_millis,
        )?;
        let member_identifier = prod_subject.member.declaration.identifier();
        let prod_deps = CustodyProducerContractDeps {
            call_deps: deps_for_member(&prod_subject.member),
        };
        let prod_summary = run_custody_producer_contract(
            &prod_deps,
            CustodyProducerContractParams {
                identifier: member_identifier,
                seed: params.seed,
                sample_count: params.sample_count,
            },
            CustodyProducerContractPayload {
                regression_cases: Vec::new(),
                supplemental_valid_cases: Vec::new(),
            },
        )
        .await
        .map_err(|err| CustodyPortContractError::ProducerBaseline(Box::new(err)))?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, prod_summary.verified_output_count);

        // 2. ConsumerRefusals
        let cons_subject = prepare_subject(
            deps,
            CustodyPortContractCheck::ConsumerRefusals,
            CustodySubstituteState::Healthy,
            params.initial_unix_millis,
        )?;
        let cons_deps = CustodyConsumerContractDeps {
            call_deps: deps_for_member(&cons_subject.member),
        };
        let cons_summary = run_custody_consumer_contract(
            &cons_deps,
            CustodyConsumerContractParams {
                identifier: cons_subject.member.declaration.identifier(),
                seed: params.seed.saturating_add(1_u64),
                sample_count: params.sample_count,
            },
            CustodyConsumerContractPayload {
                regression_cases: Vec::new(),
                supplemental_cases: Vec::new(),
            },
        )
        .await
        .map_err(|err| CustodyPortContractError::ConsumerRefusals(Box::new(err)))?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, cons_summary.accepted_case_count);
        checked_add_u32(
            &mut verified_case_count,
            cons_summary.refused_descriptor_count,
        );
        checked_add_u32(&mut verified_case_count, cons_summary.boundary_check_count);
        checked_add_u32(
            &mut verified_case_count,
            cons_summary.malformed_refusal_count,
        );

        // 3. RootRoleConfinement
        let c3 = check_root_role_confinement(deps, params).await?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, c3);

        // 4. SingleUseIssuanceStorage
        let c4 = check_single_use_issuance_storage(deps, params).await?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, c4);

        // 5. EntitlementEnvelopePersistence
        let c5 = check_entitlement_envelope_persistence(deps, params).await?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, c5);

        // 6. InPlaceUpgradeRollbackAndFinalization
        let c6 = check_in_place_upgrade_rollback_and_finalization(deps, params).await?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, c6);

        // 7. FreshProfileRootRecovery
        let c7 = check_fresh_profile_root_recovery(deps, params).await?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, c7);

        // 8. RevokedDeviceLocalPurge
        let c8 = check_revoked_device_local_purge(deps, params).await?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, c8);

        // 9. OuterEdgeFaultHandling
        let (c9, outer_edge_fault_checks_executed) =
            check_outer_edge_fault_handling(deps, params).await?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, c9);

        // 10. LapsedLeaseReconciliation
        let c10 = check_lapsed_lease_reconciliation(deps, params).await?;
        checked_inc_check(&mut verified_check_count);
        checked_add_u32(&mut verified_case_count, c10);

        Ok(CustodyPortContractReport {
            member_identifier,
            verified_check_count,
            verified_case_count,
            outer_edge_fault_checks_executed,
        })
    })
}
