//! Reusable four-slot port-contract runner [`run_filesystem_port_contract`] verifying all ten [`super::FilesystemPortContractCheck`] checks over [`super::IFilesystemPortContractSubjectFactory`].

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES, MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES};

use super::contract_check_baseline::check_producer_and_consumer_baseline;
use super::contract_check_cas_ciphertext::check_ciphertext_single_tier_and_scheme_isolation;
use super::contract_check_custody::check_custody_secret_persistence_and_memory_only_exclusion;
use super::contract_check_provisional::check_provisional_backup_swap_finalization_and_rollback;
use super::contract_check_reconcile_promote::check_crash_staged_temp_promotion_via_reconcile;
use super::contract_checks_cas_and_custody::check_plaintext_cas_merkle_and_immutable_seal;
use super::contract_checks_isolation::{
    check_holder_scope_isolation, check_principal_permission_posture,
};
use super::contract_checks_reconcile::{
    check_crash_after_rename_convergence_and_orphaned_temp_cleanup,
    check_partial_corrupted_staging_rejection_and_no_effect_custody_release,
};
use super::interface::{
    FilesystemPortContractCheck, FilesystemPortContractFuture, FilesystemPortContractReport,
    FilesystemPortContractRunnerDeps, FilesystemPortContractRunnerParams,
    FilesystemPortContractRunnerPayload, FilesystemPortContractViolation,
};

/// Executes all ten [`FilesystemPortContractCheck::ALL`] checks against subjects prepared by `deps.subject_factory` without wall-clock sleeps (`SI-05`, `PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// // Contract: run_filesystem_port_contract executes all ten FilesystemPortContractCheck checks against FilesystemSubstituteSubjectFactory and returns verified_check_count == 10.
/// // Arrange: FilesystemSubstituteSubjectFactory wrapped in FilesystemPortContractRunnerDeps with sample_case_count == 1.
/// // Act: invoke run_filesystem_port_contract and poll the returned sendable future.
/// // Assert: resolves to Ok(FilesystemPortContractReport) with member_identifier == Os and verified_check_count == 10.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use filesystem_port::declaration::FilesystemIdentifier;
/// use filesystem_port::port_substitute::{
///     FilesystemPortContractRunnerDepsOverrides, FilesystemPortContractRunnerParamsOverrides,
///     FilesystemPortContractRunnerPayloadOverrides, build_filesystem_port_contract_runner_deps,
///     build_filesystem_port_contract_runner_params, build_filesystem_port_contract_runner_payload,
///     build_filesystem_substitute_subject_factory, run_filesystem_port_contract,
/// };
///
/// // Arrange
/// let factory = build_filesystem_substitute_subject_factory(Default::default());
/// let deps = build_filesystem_port_contract_runner_deps(
///     Arc::new(factory),
///     FilesystemPortContractRunnerDepsOverrides,
/// );
/// let params = build_filesystem_port_contract_runner_params(
///     FilesystemPortContractRunnerParamsOverrides {
///         sample_case_count: Some(1),
///         ..Default::default()
///     },
/// );
/// let payload = build_filesystem_port_contract_runner_payload(
///     FilesystemPortContractRunnerPayloadOverrides,
/// );
///
/// // Act
/// let mut fut = run_filesystem_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// match polled {
///     Poll::Ready(Ok(report)) => {
///         assert_eq!(report.member_identifier, FilesystemIdentifier::Os);
///         assert_eq!(report.verified_check_count, 10);
///         assert!(report.verified_case_count > 10);
///     }
///     Poll::Ready(Err(err)) => panic!("expected passing contract report, got {err}"),
///     Poll::Pending => panic!("in-memory substitute port contract must resolve immediately"),
/// }
/// ```
#[must_use]
pub fn run_filesystem_port_contract<'a>(
    deps: &'a FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
    _payload: FilesystemPortContractRunnerPayload,
) -> FilesystemPortContractFuture<'a> {
    if !(MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES)
        .contains(&params.sample_case_count)
    {
        return Box::pin(std::future::ready(Err(
            FilesystemPortContractViolation::SampleCaseCountOutOfBounds {
                actual_count: params.sample_case_count,
                min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
            },
        )));
    }
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Box::pin(std::future::ready(Err(
            FilesystemPortContractViolation::ZeroInitialTimestampConfigured,
        )));
    }

    Box::pin(async move {
        let mut verified_case_count = 0_u32;

        for check in FilesystemPortContractCheck::ALL {
            let delta = match check {
                FilesystemPortContractCheck::ProducerAndConsumerBaselineConformance => {
                    check_producer_and_consumer_baseline(deps, params).await?
                }
                FilesystemPortContractCheck::HolderScopeIsolationAndConfinement => {
                    check_holder_scope_isolation(deps, params).await?
                }
                FilesystemPortContractCheck::PrincipalPermissionPostureAndWidenedAccessRefusal => {
                    check_principal_permission_posture(deps, params).await?
                }
                FilesystemPortContractCheck::PlaintextCasMerkleCommitAndImmutableSeal => {
                    check_plaintext_cas_merkle_and_immutable_seal(deps, params).await?
                }
                FilesystemPortContractCheck::CiphertextSingleTierShardingAndSchemeIsolation => {
                    check_ciphertext_single_tier_and_scheme_isolation(deps, params).await?
                }
                FilesystemPortContractCheck::CustodyProtectedSecretPersistenceAndMemoryOnlyExclusion => {
                    check_custody_secret_persistence_and_memory_only_exclusion(deps, params).await?
                }
                FilesystemPortContractCheck::ProvisionalBackupSwapFinalizationAndRollback => {
                    check_provisional_backup_swap_finalization_and_rollback(deps, params).await?
                }
                FilesystemPortContractCheck::CrashStagedTempPromotionViaReconcile => {
                    check_crash_staged_temp_promotion_via_reconcile(deps, params).await?
                }
                FilesystemPortContractCheck::CrashAfterRenameConvergenceAndOrphanedTempCleanup => {
                    check_crash_after_rename_convergence_and_orphaned_temp_cleanup(deps, params)
                        .await?
                }
                FilesystemPortContractCheck::PartialCorruptedStagingRejectionAndNoEffectCustodyRelease => {
                    check_partial_corrupted_staging_rejection_and_no_effect_custody_release(
                        deps, params,
                    )
                    .await?
                }
            };
            verified_case_count = verified_case_count.saturating_add(delta);
        }

        Ok(FilesystemPortContractReport {
            member_identifier: params.identifier,
            verified_check_count: 10_u16,
            verified_case_count,
        })
    })
}
