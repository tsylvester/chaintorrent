//! Port-contract checks 5 and 6 covering quota refusal/LRU eviction/non-re-authorizable warnings and stage-key fencing/payload-mismatch replay for [`super::run_cas_port_contract`].

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::call::CasVerifiedTarballFixture;
use crate::declaration::{
    CasEvictionFormDescriptor, CasEvictionWarningKind, CasFinalityMode, CasOperationKind,
    CasPinFormDescriptor, CasQuotaBytes, CasQuotaBytesConstructorParams, CasQuotaFormDescriptor,
};
use crate::error::{CasDisposition, CasRefusalDetail};
use crate::port::{
    CasCallPayload, CasCommitProvenanceInput, CasEnforceQuotaEvictionInput, CasInvocationEnvelope,
    CasOperationInput, CasOutput, CasProjectPinSlot, CasServeHitInput, CasUnpinProjectInput,
};

use super::contract_helpers::{
    call_cas_expect_err, call_cas_expect_ok, call_deps_from_subject, fresh_payload,
    make_commit_input, make_contract_deployment_id, make_contract_pin_id, make_contract_stage_key,
    make_contract_ticket, make_plan, prepare_subject, unpinned_slot,
};
use super::interface::{
    CasPortContractCheck, CasPortContractHarnessError, CasPortContractInvariant,
    CasPortContractRunnerDeps, CasPortContractRunnerParams, CasPortContractSubjectScenario,
    CasPortContractViolation,
};

pub(super) fn check_quota_refusal_lru_eviction_and_non_reauthorizable_warnings(
    deps: &CasPortContractRunnerDeps,
    params: CasPortContractRunnerParams,
    fixtures: &[CasVerifiedTarballFixture],
) -> Result<u64, CasPortContractViolation> {
    let check = CasPortContractCheck::QuotaRefusalLruEvictionAndNonReauthorizableWarnings;
    let subject = prepare_subject(deps, params, check, CasPortContractSubjectScenario::Healthy)?;
    let (id, call_deps) = call_deps_from_subject(subject);

    let mut positive_distinct: Vec<&CasVerifiedTarballFixture> = Vec::new();
    for f in fixtures {
        if f.tarball_byte_length > 0
            && !positive_distinct
                .iter()
                .any(|existing| existing.verified_root == f.verified_root)
        {
            positive_distinct.push(f);
        }
    }
    if positive_distinct.len() < 3 {
        return Err(CasPortContractViolation::MissingAcceptedCodecFixture {
            codec_kind: MerkleCodecKind::FieldFrame,
        });
    }
    let f_a = positive_distinct[0];
    let f_b = positive_distinct[1];
    let f_c = positive_distinct[2];

    let total_ab = f_a
        .tarball_byte_length
        .saturating_add(f_b.tarball_byte_length);
    let total_abc = total_ab.saturating_add(f_c.tarball_byte_length);
    let quota_abc = CasQuotaFormDescriptor::BoundedBytes {
        max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
            max_retained_bytes: total_abc,
        })
        .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::CasDeclaration(Box::new(err))),
        })?,
    };
    let lru_warn = CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning;
    let dep_id = make_contract_deployment_id(check, 0x55)?;

    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Resumable),
            quota_abc,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                501,
                params.initial_unix_millis,
            )?,
            make_commit_input(
                f_a,
                CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                    deployment_id: dep_id,
                    reauthorizable_after_eviction: false,
                },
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
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Resumable),
            quota_abc,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                502,
                params.initial_unix_millis,
            )?,
            make_commit_input(
                f_b,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                unpinned_slot(),
            ),
            None,
        ),
    )?;
    let pin_c = make_contract_pin_id(check, 0x5C)?;
    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::CommitArtifact,
            Some(CasFinalityMode::Resumable),
            quota_abc,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                503,
                params.initial_unix_millis,
            )?,
            make_commit_input(
                f_c,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectPinned,
                    project_pin_id: Some(pin_c),
                },
            ),
            None,
        ),
    )?;

    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(CasOperationKind::ServeHit, None, quota_abc, lru_warn),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                504,
                params.initial_unix_millis,
            )?,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: f_b.target_root.clone(),
            }),
            None,
        ),
    )?;

    let refuse_err = call_cas_expect_err(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::EnforceQuotaEviction,
            Some(CasFinalityMode::Resumable),
            quota_abc,
            CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                505,
                params.initial_unix_millis,
            )?,
            CasOperationInput::EnforceQuotaEviction(CasEnforceQuotaEvictionInput {
                required_headroom_bytes: 1,
            }),
            None,
        ),
    )?;
    if !matches!(
        refuse_err.refusal_detail(),
        Some(CasRefusalDetail::QuotaExceeded { .. })
    ) {
        return Err(
            CasPortContractViolation::RefusalDispositionOrDetailMismatch {
                check,
                operation: CasOperationKind::EnforceQuotaEviction,
                expected_disposition: CasDisposition::ValueRefusal,
                actual_disposition: refuse_err.disposition(),
            },
        );
    }

    let non_reauth_err = call_cas_expect_err(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::EnforceQuotaEviction,
            Some(CasFinalityMode::Resumable),
            quota_abc,
            CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                506,
                params.initial_unix_millis,
            )?,
            CasOperationInput::EnforceQuotaEviction(CasEnforceQuotaEvictionInput {
                required_headroom_bytes: f_b.tarball_byte_length.saturating_add(1),
            }),
            None,
        ),
    )?;
    if !matches!(
        non_reauth_err.refusal_detail(),
        Some(CasRefusalDetail::NonReauthorizableEvictionRefused {
            candidate_root,
            warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
        }) if *candidate_root == f_a.verified_root
    ) {
        return Err(
            CasPortContractViolation::RefusalDispositionOrDetailMismatch {
                check,
                operation: CasOperationKind::EnforceQuotaEviction,
                expected_disposition: CasDisposition::ValueRefusal,
                actual_disposition: non_reauth_err.disposition(),
            },
        );
    }

    let evict_out = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::EnforceQuotaEviction,
            Some(CasFinalityMode::Resumable),
            quota_abc,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                507,
                params.initial_unix_millis,
            )?,
            CasOperationInput::EnforceQuotaEviction(CasEnforceQuotaEvictionInput {
                required_headroom_bytes: 1,
            }),
            None,
        ),
    )?;
    match evict_out {
        CasOutput::EnforceQuotaEviction(out) => {
            if out.cache_policy_report.eviction_warnings.is_empty()
                || out.cache_policy_report.eviction_warnings[0].evicted_root != f_a.verified_root
            {
                return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                    check,
                    operation: CasOperationKind::EnforceQuotaEviction,
                    invariant: CasPortContractInvariant::NonReauthorizableWarningAccounting,
                });
            }
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::InspectCachePolicy(_) => {
            return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                check,
                operation: CasOperationKind::EnforceQuotaEviction,
                invariant: CasPortContractInvariant::NonReauthorizableWarningAccounting,
            });
        }
    }

    let _ = call_cas_expect_err(
        &call_deps,
        id,
        check,
        make_plan(CasOperationKind::ServeHit, None, quota_abc, lru_warn),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                508,
                params.initial_unix_millis,
            )?,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: f_a.target_root.clone(),
            }),
            None,
        ),
    )
    .map_err(
        |_| CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::ServeHit,
            invariant: CasPortContractInvariant::LeastRecentlyUsedEvictionOrder,
        },
    )?;

    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(CasOperationKind::ServeHit, None, quota_abc, lru_warn),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                509,
                params.initial_unix_millis,
            )?,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: f_b.target_root.clone(),
            }),
            None,
        ),
    )?;

    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(CasOperationKind::ServeHit, None, quota_abc, lru_warn),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                510,
                params.initial_unix_millis,
            )?,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: f_c.target_root.clone(),
            }),
            None,
        ),
    )
    .map_err(
        |_| CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::ServeHit,
            invariant: CasPortContractInvariant::LiveProjectPinProtection,
        },
    )?;

    let _ = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        make_plan(
            CasOperationKind::UnpinProject,
            Some(CasFinalityMode::Resumable),
            quota_abc,
            lru_warn,
        ),
        fresh_payload(
            make_contract_stage_key(
                check,
                IdempotencyScopeKind::StageExecution,
                params.seed,
                511,
                params.initial_unix_millis,
            )?,
            CasOperationInput::UnpinProject(CasUnpinProjectInput {
                target_root: f_c.target_root.clone(),
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectUnpin,
                    project_pin_id: Some(pin_c),
                },
            }),
            None,
        ),
    )?;
    Ok(10)
}

pub(super) fn check_key_idempotency_fencing_and_payload_mismatch(
    deps: &CasPortContractRunnerDeps,
    params: CasPortContractRunnerParams,
    fixtures: &[CasVerifiedTarballFixture],
) -> Result<u64, CasPortContractViolation> {
    let check = CasPortContractCheck::KeyIdempotencyFencingAndPayloadMismatch;
    let subject = prepare_subject(deps, params, check, CasPortContractSubjectScenario::Healthy)?;
    let (id, call_deps) = call_deps_from_subject(subject);
    let f1 = &fixtures[0];
    let f2 = fixtures
        .iter()
        .find(|f| f.verified_root != f1.verified_root)
        .unwrap_or(f1);
    let commit_plan = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Resumable),
        CasQuotaFormDescriptor::UnboundedRetention,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );

    let unknown_key = make_contract_stage_key(
        check,
        IdempotencyScopeKind::StageExecution,
        params.seed,
        601,
        params.initial_unix_millis,
    )?;
    let unknown_err = call_cas_expect_err(
        &call_deps,
        id,
        check,
        commit_plan,
        CasCallPayload {
            idempotency_key: unknown_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    )?;
    if !matches!(
        unknown_err.refusal_detail(),
        Some(CasRefusalDetail::UnknownResumeKey { .. })
    ) {
        return Err(
            CasPortContractViolation::RefusalDispositionOrDetailMismatch {
                check,
                operation: CasOperationKind::CommitArtifact,
                expected_disposition: CasDisposition::ValueRefusal,
                actual_disposition: unknown_err.disposition(),
            },
        );
    }

    let key = make_contract_stage_key(
        check,
        IdempotencyScopeKind::StageExecution,
        params.seed,
        602,
        params.initial_unix_millis,
    )?;
    let first_out = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        commit_plan,
        fresh_payload(
            key,
            make_commit_input(
                f1,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                unpinned_slot(),
            ),
            None,
        ),
    )?;
    let first_tok = first_out.settled_fencing_token().ok_or(
        CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::CommitArtifact,
            invariant: CasPortContractInvariant::MonotonicFencingAuthority,
        },
    )?;

    let replayed_out = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        commit_plan,
        CasCallPayload {
            idempotency_key: key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    )?;
    if replayed_out != first_out {
        return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::CommitArtifact,
            invariant: CasPortContractInvariant::SettledReplayEquivalence,
        });
    }

    let advanced_tok =
        first_tok
            .advance()
            .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
                check,
                source: Box::new(CasPortContractHarnessError::IdempotencyPrimitive(err)),
            })?;
    let advanced_out = call_cas_expect_ok(
        &call_deps,
        id,
        check,
        commit_plan,
        CasCallPayload {
            idempotency_key: key,
            recovery_fencing_token: Some(advanced_tok),
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    )?;
    if advanced_out.settled_fencing_token() != Some(advanced_tok) {
        return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::CommitArtifact,
            invariant: CasPortContractInvariant::MonotonicFencingAuthority,
        });
    }

    let stale_err = call_cas_expect_err(
        &call_deps,
        id,
        check,
        commit_plan,
        CasCallPayload {
            idempotency_key: key,
            recovery_fencing_token: Some(FencingToken::initial()),
            envelope: CasInvocationEnvelope::ResumeByKey,
        },
    )?;
    if stale_err.disposition() != CasDisposition::ValueRefusal {
        return Err(
            CasPortContractViolation::RefusalDispositionOrDetailMismatch {
                check,
                operation: CasOperationKind::CommitArtifact,
                expected_disposition: CasDisposition::ValueRefusal,
                actual_disposition: stale_err.disposition(),
            },
        );
    }

    let mismatch_ticket = make_contract_ticket(check, b"check6-mismatch-ticket")?;
    let mismatch_err = call_cas_expect_err(
        &call_deps,
        id,
        check,
        commit_plan,
        fresh_payload(
            key,
            make_commit_input(
                f2,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                unpinned_slot(),
            ),
            Some(make_contract_ticket(check, b"check6-mismatch-ticket")?),
        ),
    )?;
    if mismatch_err.refusal_detail() != Some(&CasRefusalDetail::KeyPayloadMismatch) {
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
    Ok(6)
}
