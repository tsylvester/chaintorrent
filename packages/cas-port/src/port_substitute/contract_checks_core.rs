//! Port-contract checks 2, 3, and 4 covering verified commits/visibility, symlink rejection, and offline cross-codec hits & cross-project reuse for [`super::run_cas_port_contract`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::call::CasVerifiedTarballFixture;
use crate::declaration::{
    CasEvictionFormDescriptor, CasFinalityMode, CasOperationKind, CasPinFormDescriptor,
    CasQuotaFormDescriptor, CasRootFormDescriptor,
};
use crate::error::{CasDisposition, CasRefusalDetail};
use crate::port::{
    CasCommitArtifactInput, CasCommitProvenanceInput, CasCommitVisibility,
    CasCompensateCommitInput, CasCompensationOutcomeKind, CasFinalizeCommitInput,
    CasInspectCachePolicyInput, CasOperationInput, CasOutput, CasPinProjectInput,
    CasProjectPinSlot, CasServeHitInput,
};

use super::contract_helpers::{
    call_cas_expect_err, call_cas_expect_ok, call_deps_from_subject, fresh_payload,
    make_commit_input, make_contract_pin_id, make_contract_stage_key, make_contract_ticket,
    make_perturbed_root, make_plan, make_root_product_for_codec, prepare_subject, unpinned_slot,
};
use super::interface::{
    CasPortContractCheck, CasPortContractInvariant, CasPortContractRunnerDeps,
    CasPortContractRunnerParams, CasPortContractSubjectScenario, CasPortContractViolation,
};

pub(super) fn check_atomic_verified_commit_and_compensable_visibility(
    deps: &CasPortContractRunnerDeps,
    params: CasPortContractRunnerParams,
    fixtures: &[CasVerifiedTarballFixture],
) -> Result<u64, CasPortContractViolation> {
    let check = CasPortContractCheck::AtomicVerifiedCommitAndCompensableVisibility;
    let subject = prepare_subject(deps, params, check, CasPortContractSubjectScenario::Healthy)?;
    let (id, call_deps) = call_deps_from_subject(subject);
    let f_primary = &fixtures[0];
    let f_multi = fixtures
        .iter()
        .find(|f| f.tarball_slices.len() > 1)
        .unwrap_or(f_primary);
    let unbounded = CasQuotaFormDescriptor::UnboundedRetention;
    let lru_warn = CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning;
    let mut verified = 0_u64;

    let wrong_root = make_perturbed_root(check, f_primary.verified_root)?;
    let wrong_root_prod = make_root_product_for_codec(check, wrong_root, f_primary.codec_kind)?;
    let mismatch_ticket = make_contract_ticket(check, b"check2-mismatch-ticket")?;
    let mismatch_err = call_cas_expect_err(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Resumable),
            unbounded,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                201,
                params.initial_unix_millis,
            )?,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: wrong_root_prod,
                tarball_outboard: f_primary.tarball_outboard.clone(),
                tarball_slices: f_primary.tarball_slices.clone(),
                commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                pin_slot: unpinned_slot(),
            }),
            Some(make_contract_ticket(check, b"check2-mismatch-ticket")?),
        ),
    )?;
    if mismatch_err.disposition() != CasDisposition::ValueRefusal
        || !matches!(
            mismatch_err.refusal_detail(),
            Some(CasRefusalDetail::MerkleRootMismatch { .. })
        )
    {
        return Err(
            CasPortContractViolation::RefusalDispositionOrDetailMismatch {
                check,
                operation: CasOperationKind::CommitArtifact,
                expected_disposition: CasDisposition::ValueRefusal,
                actual_disposition: mismatch_err.disposition(),
            },
        );
    }
    if mismatch_err
        .into_recovery_split()
        .unconsumed_single_use_ticket
        != Some(mismatch_ticket)
    {
        return Err(CasPortContractViolation::SingleUseTicketRecoveryMismatch {
            check,
            operation: CasOperationKind::CommitArtifact,
        });
    }
    verified = verified.saturating_add(1);

    if f_multi.tarball_slices.len() > 1 {
        let trunc_err = call_cas_expect_err(
            &call_deps,
            id,
            check,
            make_plan(
                CasOperationKind::CommitArtifact,
                Some(CasFinalityMode::Resumable),
                unbounded,
                lru_warn,
            ),
            fresh_payload(
                make_contract_stage_key(
                    check,
                    IdempotencyScopeKind::StageExecution,
                    params.seed,
                    202,
                    params.initial_unix_millis,
                )?,
                CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                    target_root: f_multi.target_root.clone(),
                    tarball_outboard: f_multi.tarball_outboard.clone(),
                    tarball_slices: vec![f_multi.tarball_slices[0].clone()],
                    commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                    pin_slot: unpinned_slot(),
                }),
                None,
            ),
        )?;
        if trunc_err.disposition() != CasDisposition::ValueRefusal
            || !matches!(
                trunc_err.refusal_detail(),
                Some(CasRefusalDetail::IncompleteArtifactStream { .. })
            )
        {
            return Err(
                CasPortContractViolation::RefusalDispositionOrDetailMismatch {
                    check,
                    operation: CasOperationKind::CommitArtifact,
                    expected_disposition: CasDisposition::ValueRefusal,
                    actual_disposition: trunc_err.disposition(),
                },
            );
        }
        verified = verified.saturating_add(1);
    }

    let comp_out = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Compensable),
            unbounded,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                203,
                params.initial_unix_millis,
            )?,
            make_commit_input(
                f_primary,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                unpinned_slot(),
            ),
            None,
        ),
    )?;
    if !matches!(
        comp_out,
        CasOutput::CommitArtifact(ref o)
            if o.committed_artifact.commit_visibility
                == CasCommitVisibility::ProvisionalAwaitingFinalizer
    ) {
        return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::CommitArtifact,
            invariant: CasPortContractInvariant::ProvisionalVisibilityIsolation,
        });
    }
    let miss_err = call_cas_expect_err(
        &call_deps,
        id,
        check,
        make_plan(CasOperationKind::ServeHit, None, unbounded, lru_warn),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                204,
                params.initial_unix_millis,
            )?,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: f_primary.target_root.clone(),
            }),
            None,
        ),
    )?;
    if !matches!(
        miss_err.refusal_detail(),
        Some(CasRefusalDetail::ArtifactNotFound { .. })
    ) {
        return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::ServeHit,
            invariant: CasPortContractInvariant::ProvisionalVisibilityIsolation,
        });
    }
    let rolled_back = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::CompensateCommit,
            Some(CasFinalityMode::Resumable),
            unbounded,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::SagaCompensation,
                params.seed,
                205,
                params.initial_unix_millis,
            )?,
            CasOperationInput::CompensateCommit(CasCompensateCommitInput {
                target_root: f_primary.target_root.clone(),
            }),
            None,
        ),
    )?;
    if !matches!(
        rolled_back,
        CasOutput::CompensateCommit(ref o)
            if o.disposition == CasCompensationOutcomeKind::ProvisionalRemoved
    ) {
        return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::CompensateCommit,
            invariant: CasPortContractInvariant::ProvisionalVisibilityIsolation,
        });
    }

    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Compensable),
            unbounded,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                206,
                params.initial_unix_millis,
            )?,
            make_commit_input(
                f_primary,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                unpinned_slot(),
            ),
            None,
        ),
    )?;
    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::FinalizeCommit,
            Some(CasFinalityMode::Resumable),
            unbounded,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::SagaFinalizer,
                params.seed,
                207,
                params.initial_unix_millis,
            )?,
            CasOperationInput::FinalizeCommit(CasFinalizeCommitInput {
                target_root: f_primary.target_root.clone(),
            }),
            None,
        ),
    )?;
    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(CasOperationKind::ServeHit, None, unbounded, lru_warn),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                208,
                params.initial_unix_millis,
            )?,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: f_primary.target_root.clone(),
            }),
            None,
        ),
    )?;
    Ok(verified.saturating_add(4))
}

pub(super) fn check_zero_symlink_rejection_and_single_use_recovery(
    deps: &CasPortContractRunnerDeps,
    params: CasPortContractRunnerParams,
    fixtures: &[CasVerifiedTarballFixture],
) -> Result<u64, CasPortContractViolation> {
    let check = CasPortContractCheck::ZeroSymlinkRejectionAndSingleUseRecovery;
    let subject = prepare_subject(
        deps,
        params,
        check,
        CasPortContractSubjectScenario::SymlinkContaminatedStaging,
    )?;
    let (id, call_deps) = call_deps_from_subject(subject);
    let fixture = &fixtures[0];
    let expected_ticket = make_contract_ticket(check, b"check3-symlink-ticket")?;
    let err = call_cas_expect_err(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Resumable),
            CasQuotaFormDescriptor::UnboundedRetention,
            CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                301,
                params.initial_unix_millis,
            )?,
            make_commit_input(
                fixture,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                unpinned_slot(),
            ),
            Some(make_contract_ticket(check, b"check3-symlink-ticket")?),
        ),
    )?;
    if err.disposition() != CasDisposition::ValueRefusal
        || err.refusal_detail() != Some(&CasRefusalDetail::SymlinkEntryRejected)
    {
        return Err(
            CasPortContractViolation::RefusalDispositionOrDetailMismatch {
                check,
                operation: CasOperationKind::CommitArtifact,
                expected_disposition: CasDisposition::ValueRefusal,
                actual_disposition: err.disposition(),
            },
        );
    }
    if err.into_recovery_split().unconsumed_single_use_ticket != Some(expected_ticket) {
        return Err(CasPortContractViolation::SingleUseTicketRecoveryMismatch {
            check,
            operation: CasOperationKind::CommitArtifact,
        });
    }
    Ok(2)
}

pub(super) fn check_offline_local_hit_and_cross_project_reuse(
    deps: &CasPortContractRunnerDeps,
    params: CasPortContractRunnerParams,
    fixtures: &[CasVerifiedTarballFixture],
) -> Result<u64, CasPortContractViolation> {
    let check = CasPortContractCheck::OfflineLocalHitAndCrossProjectReuse;
    let subject = prepare_subject(deps, params, check, CasPortContractSubjectScenario::Healthy)?;
    let accepted_roots: Vec<CasRootFormDescriptor> = subject
        .call_member
        .declaration
        .accepted_root_forms()
        .iter()
        .copied()
        .collect();
    let (id, call_deps) = call_deps_from_subject(subject);
    let fixture = &fixtures[0];
    let unbounded = CasQuotaFormDescriptor::UnboundedRetention;
    let lru_warn = CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning;

    let _ = call_cas_expect_err(
        &call_deps,
        id,
        check,
        make_plan(CasOperationKind::ServeHit, None, unbounded, lru_warn),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                401,
                params.initial_unix_millis,
            )?,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: fixture.target_root.clone(),
            }),
            None,
        ),
    )?;

    let pin_a = make_contract_pin_id(check, 0x41)?;
    let pin_b = make_contract_pin_id(check, 0x42)?;
    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Resumable),
            unbounded,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                402,
                params.initial_unix_millis,
            )?,
            make_commit_input(
                fixture,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectPinned,
                    project_pin_id: Some(pin_a),
                },
            ),
            None,
        ),
    )?;

    let mut hit_calls = 0_u64;
    for (idx, root_form) in accepted_roots.iter().enumerate() {
        let req_root =
            make_root_product_for_codec(check, fixture.verified_root, root_form.codec_kind())?;
        let served = call_cas_expect_ok(
            &call_deps,
            id,
            check,
            make_plan(CasOperationKind::ServeHit, None, unbounded, lru_warn),
            fresh_payload(
                make_contract_stage_key(
                    check,
                    IdempotencyScopeKind::StageExecution,
                    params.seed,
                    410_u64.saturating_add(u64::try_from(idx).unwrap_or(0)),
                    params.initial_unix_millis,
                )?,
                CasOperationInput::ServeHit(CasServeHitInput {
                    target_root: req_root,
                }),
                None,
            ),
        )?;
        match served {
            CasOutput::ServeHit(out)
                if out.served_tarball.verified_root == fixture.verified_root
                    && out.served_tarball.root_form == *root_form
                    && out.served_tarball.tarball_byte_length == fixture.tarball_byte_length =>
            {
                hit_calls = hit_calls.saturating_add(1);
            }
            CasOutput::CommitArtifact(_)
            | CasOutput::FinalizeCommit(_)
            | CasOutput::CompensateCommit(_)
            | CasOutput::ServeHit(_)
            | CasOutput::PinProject(_)
            | CasOutput::UnpinProject(_)
            | CasOutput::EnforceQuotaEviction(_)
            | CasOutput::InspectCachePolicy(_) => {
                return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                    check,
                    operation: CasOperationKind::ServeHit,
                    invariant: CasPortContractInvariant::CrossCodecOfflineHitIntegrity,
                });
            }
        }
    }

    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::PinProject,
            Some(CasFinalityMode::Resumable),
            unbounded,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                420,
                params.initial_unix_millis,
            )?,
            CasOperationInput::PinProject(CasPinProjectInput {
                target_root: fixture.target_root.clone(),
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectPinned,
                    project_pin_id: Some(pin_b),
                },
            }),
            None,
        ),
    )?;

    let inspected = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::InspectCachePolicy,
            None,
            unbounded,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                421,
                params.initial_unix_millis,
            )?,
            CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
            None,
        ),
    )?;
    match inspected {
        CasOutput::InspectCachePolicy(out) => {
            let r = out.cache_policy_report;
            let expected_bps = u16::try_from(
                u128::from(hit_calls)
                    .saturating_mul(10_000)
                    .checked_div(u128::from(hit_calls.saturating_add(1)))
                    .unwrap_or(0),
            )
            .ok();
            if r.hit_count != hit_calls
                || r.miss_count != 1
                || r.hit_rate_basis_points() != expected_bps
            {
                return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                    check,
                    operation: CasOperationKind::InspectCachePolicy,
                    invariant: CasPortContractInvariant::BasisPointHitRateAccounting,
                });
            }
            if r.cross_project_shared_artifact_count != 1 || r.cross_project_reuse_count < 1 {
                return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                    check,
                    operation: CasOperationKind::InspectCachePolicy,
                    invariant: CasPortContractInvariant::CrossProjectReuseAccounting,
                });
            }
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_) => {
            return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                check,
                operation: CasOperationKind::InspectCachePolicy,
                invariant: CasPortContractInvariant::BasisPointHitRateAccounting,
            });
        }
    }
    Ok(hit_calls.saturating_add(4))
}
