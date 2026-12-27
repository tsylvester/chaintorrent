//! Lease-fenced `PR-11` background `SET_MATCH` ciphertext and sidecar prefetch (`prefetch_set_match`) with constraint deferral, bounded concurrent transfers, voluntary pin/seed, and `SET_MATCH` refetch.

use std::collections::BTreeSet;

use hashing_port::call::call_hashing;
use idempotency_store_port::call::call_idempotency_store;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreRefusalDetail;
use idempotency_store_port::port::{IdempotencyStoreOutput, StageLeaseAcquisitionDecision};
use resolution_stage_port::declaration::{
    PrefetchDeferralConstraint, PrefetchedSetMatchOutput,
    PrefetchedSetMatchOutputConstructorParams, ResolutionOperatingMode,
    ResolutionStageDeclarationError, ResolutionStageOperationKind, SetMatchStatus,
};
use resolution_stage_port::error::DefaultHedgedOnlyOperation;
use seed_host_port::call::call_seed_host;

use crate::declaration::{DeriveOutputFormParams, derive_output_form_for_input};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::interface::{
    GrantAndPrefetchDeps, PrefetchSetMatchFuture, PrefetchSetMatchParams, PrefetchSetMatchPayload,
    PrefetchSetMatchReturn,
};
use super::payloads_local::{build_hashing_commit_payload, mode_mismatch_err};
use super::payloads_remote::{
    build_acquire_lease_payload, build_seed_host_pin_payload, derive_idempotency_call_params,
};
use super::prefetch_transfers::{
    PersistPrefetchSpec, build_set_match_mismatch_error, is_refetch_miss_or_transport_failure,
    persist_ciphertext_index_and_settle, read_now_unix_millis, run_discovery_and_bounded_transfers,
};

/// Primary package-private (`pub(crate)`) `PrefetchSetMatch` entrypoint enforcing `PR-11`, `SI-20`, and `XA-03`.
pub(crate) fn prefetch_set_match<'a>(
    deps: &'a GrantAndPrefetchDeps<'a>,
    params: PrefetchSetMatchParams<'a>,
    payload: PrefetchSetMatchPayload,
) -> PrefetchSetMatchFuture<'a> {
    Box::pin(execute_prefetch_set_match(deps, params, payload))
}

async fn execute_prefetch_set_match<'a>(
    deps: &'a GrantAndPrefetchDeps<'a>,
    params: PrefetchSetMatchParams<'a>,
    payload: PrefetchSetMatchPayload,
) -> PrefetchSetMatchReturn {
    let PrefetchSetMatchPayload {
        execution_context,
        input,
    } = payload;

    // BRANCH-PREFETCH-CACHE-ONLY-FORBIDDEN
    if params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly
        || params.plan_parameters.operating_mode() == ResolutionOperatingMode::CacheOnly
    {
        return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
                forbidden_operation: DefaultHedgedOnlyOperation::PrefetchSetMatch,
            },
        )));
    }

    // BRANCH-PREFETCH-PLAN-FORM-LEASE-OR-DEPS-INVALID
    if params.plan_parameters.operation_kind() != ResolutionStageOperationKind::PrefetchSetMatch {
        return Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: params.plan_parameters.operation_kind(),
            },
        )));
    }
    let output_form = derive_output_form_for_input(DeriveOutputFormParams {
        settings: params.settings,
        input_form: input.input_form,
    })
    .map_err(|err| HedgedResolutionError::Declaration(Box::new(err)))?;
    let Some(caller_fencing_token) = execution_context.fencing_token() else {
        return Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::MissingFencingTokenForReconcilableOperation {
                operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
            },
        )));
    };
    let (Some(remote_deps), Some(remote_config), Some(prefetch_policy)) = (
        deps.remote_deps,
        params.remote_config,
        params.settings.prefetch_policy(),
    ) else {
        return Err(mode_mismatch_err(ResolutionOperatingMode::DefaultHedged));
    };

    // BRANCH-PREFETCH-DEFERRED-BY-CONSTRAINT
    let mut blocking_constraints = BTreeSet::new();
    if !params
        .settings
        .consent_state()
        .ciphertext_prefetch_consented()
    {
        let _ = blocking_constraints.insert(PrefetchDeferralConstraint::ConsentDisabled);
    }
    for constraint in &input.active_constraints {
        let is_blocking = match constraint {
            PrefetchDeferralConstraint::BandwidthLimit
            | PrefetchDeferralConstraint::CiphertextStoreQuota
            | PrefetchDeferralConstraint::ConsentDisabled
            | PrefetchDeferralConstraint::CacheOnlyBypass => true,
            PrefetchDeferralConstraint::MeteredNetwork => {
                prefetch_policy.defer_on_metered_network()
            }
            PrefetchDeferralConstraint::BatteryPower => prefetch_policy.defer_on_battery_power(),
        };
        if is_blocking {
            let _ = blocking_constraints.insert(*constraint);
        }
    }
    if let Some(constraint) = blocking_constraints.into_iter().next() {
        return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PrefetchDeferred {
                asset_root: input.asset_root,
                constraint,
            },
        )));
    }

    let stage_key = execution_context
        .idempotency_key()
        .into_stage_idempotency_key();
    let now_ms = read_now_unix_millis(deps, &params.local_config, stage_key).await?;

    // BRANCH-PREFETCH-LEASE-FENCING-CONFLICT
    let acquire_params = derive_idempotency_call_params(
        &remote_config.idempotency_store_params,
        IdempotencyStoreOperationKind::AcquireStageLease,
    );
    let acquire_payload = build_acquire_lease_payload(
        stage_key,
        execution_context.input_fingerprint(),
        Vec::new(),
        now_ms,
    )?;
    let active_fencing_token = match call_idempotency_store(
        remote_deps.idempotency_store_deps,
        acquire_params,
        acquire_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageLeaseOrReplay(resp)) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
            StageLeaseAcquisitionDecision::SettledReplay(_) => caller_fencing_token,
        },
        Ok(
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => {
            return Err(mode_mismatch_err(ResolutionOperatingMode::DefaultHedged));
        }
        Err(store_err) => {
            let lease_conflict_token = match store_err.refusal_detail() {
                Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx)) => {
                    Some(Some(ctx.active_fencing_token()))
                }
                Some(IdempotencyStoreRefusalDetail::SupersededFencingToken(ctx)) => {
                    Some(Some(ctx.current_grant()))
                }
                Some(IdempotencyStoreRefusalDetail::LeaseLapsed(ctx)) => {
                    Some(Some(ctx.lapsed_fencing_token()))
                }
                Some(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                    | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                    | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                    | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                    | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                    | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                    | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
                    | IdempotencyStoreRefusalDetail::ReplayedFailure(_),
                )
                | None => None,
            };
            if let Some(active_fencing_token) = lease_conflict_token {
                return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                        idempotency_key: execution_context.idempotency_key(),
                        active_fencing_token,
                    },
                )));
            }
            return Err(HedgedResolutionError::IdempotencyStore(Box::new(store_err)));
        }
    };

    let mismatch_pair = match (
        &input.held_parameter_set_digest,
        &input.granted_parameter_set_digest,
    ) {
        (Some(held), Some(granted)) if held != granted => Some((held.clone(), granted.clone())),
        _ => None,
    };

    if let Some((held_ps, granted_ps)) = mismatch_pair {
        if input.ciphertext_locators.is_empty() || input.sidecar_locators.is_empty() {
            return Err(build_set_match_mismatch_error(
                input.asset_root,
                input.deployment_id,
                held_ps,
                granted_ps,
            ));
        }
        let transfer_count = input
            .ciphertext_locators
            .len()
            .saturating_add(input.sidecar_locators.len())
            .min(usize::from(prefetch_policy.max_concurrency()).max(1_usize));
        if let Err(err) = run_discovery_and_bounded_transfers(
            remote_deps,
            &remote_config,
            input.asset_root,
            &input.deployment_id,
            stage_key,
            usize::from(prefetch_policy.max_concurrency()),
            transfer_count,
        )
        .await
        {
            if is_refetch_miss_or_transport_failure(&err) {
                return Err(build_set_match_mismatch_error(
                    input.asset_root,
                    input.deployment_id,
                    held_ps,
                    granted_ps,
                ));
            }
            return Err(err);
        }

        let hashing_payload =
            build_hashing_commit_payload(b"SET_MATCH_REFETCH_VERIFIED".to_vec(), stage_key)?;
        let _ = call_hashing(
            remote_deps.hashing_deps,
            remote_config.hashing_params.clone(),
            hashing_payload,
        )
        .map_err(|err| HedgedResolutionError::Hashing(Box::new(err)))?;

        let pin_payload = build_seed_host_pin_payload(
            input.asset_root,
            input.deployment_id.clone(),
            input.ciphertext_locators.clone(),
            &remote_config.seed_host_pin_params,
            stage_key,
        )?;
        let _ = call_seed_host(
            remote_deps.seed_host_deps,
            remote_config.seed_host_pin_params,
            pin_payload,
        )
        .await
        .map_err(|err| HedgedResolutionError::SeedHost(Box::new(err)))?;

        persist_ciphertext_index_and_settle(PersistPrefetchSpec {
            deps,
            remote_deps,
            storage_write_params: &params.local_config.storage_write_params,
            idempotency_params: &remote_config.idempotency_store_params,
            input_form: input.input_form,
            asset_root: input.asset_root,
            deployment_id: input.deployment_id.clone(),
            parameter_set_digest: granted_ps.clone(),
            locators: input.ciphertext_locators,
            stage_key,
            input_fingerprint: execution_context.input_fingerprint(),
            fencing_token: active_fencing_token,
            now_ms,
        })
        .await?;

        // BRANCH-PREFETCH-SET-MATCH-REFETCH-AND-PIN-SUCCESS
        return PrefetchedSetMatchOutput::try_new(PrefetchedSetMatchOutputConstructorParams {
            output_form,
            asset_root: input.asset_root,
            deployment_id: input.deployment_id,
            held_parameter_set_digest: granted_ps,
            set_match_status: SetMatchStatus::RefetchedMatchingDeployment,
            pinned_and_seeding: true,
            deferred_by: BTreeSet::new(),
        })
        .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)));
    }

    let Some(effective_ps) = input
        .granted_parameter_set_digest
        .clone()
        .or_else(|| input.held_parameter_set_digest.clone())
    else {
        return Err(mode_mismatch_err(ResolutionOperatingMode::DefaultHedged));
    };
    if input.ciphertext_locators.is_empty() || input.sidecar_locators.is_empty() {
        return Err(mode_mismatch_err(ResolutionOperatingMode::DefaultHedged));
    }

    let transfer_count = input
        .ciphertext_locators
        .len()
        .saturating_add(input.sidecar_locators.len())
        .min(usize::from(prefetch_policy.max_concurrency()).max(1_usize));
    run_discovery_and_bounded_transfers(
        remote_deps,
        &remote_config,
        input.asset_root,
        &input.deployment_id,
        stage_key,
        usize::from(prefetch_policy.max_concurrency()),
        transfer_count,
    )
    .await?;

    let hashing_payload =
        build_hashing_commit_payload(b"SET_MATCH_PIN_VERIFIED".to_vec(), stage_key)?;
    let _ = call_hashing(
        remote_deps.hashing_deps,
        remote_config.hashing_params.clone(),
        hashing_payload,
    )
    .map_err(|err| HedgedResolutionError::Hashing(Box::new(err)))?;

    let pin_payload = build_seed_host_pin_payload(
        input.asset_root,
        input.deployment_id.clone(),
        input.ciphertext_locators.clone(),
        &remote_config.seed_host_pin_params,
        stage_key,
    )?;
    let _ = call_seed_host(
        remote_deps.seed_host_deps,
        remote_config.seed_host_pin_params,
        pin_payload,
    )
    .await
    .map_err(|err| HedgedResolutionError::SeedHost(Box::new(err)))?;

    persist_ciphertext_index_and_settle(PersistPrefetchSpec {
        deps,
        remote_deps,
        storage_write_params: &params.local_config.storage_write_params,
        idempotency_params: &remote_config.idempotency_store_params,
        input_form: input.input_form,
        asset_root: input.asset_root,
        deployment_id: input.deployment_id.clone(),
        parameter_set_digest: effective_ps.clone(),
        locators: input.ciphertext_locators,
        stage_key,
        input_fingerprint: execution_context.input_fingerprint(),
        fencing_token: active_fencing_token,
        now_ms,
    })
    .await?;

    let set_match_status = if input.granted_parameter_set_digest.is_some() {
        SetMatchStatus::MatchedHeldDeployment
    } else {
        SetMatchStatus::PendingGrant
    };

    // BRANCH-PREFETCH-PIN-AND-SEED-SUCCESS
    PrefetchedSetMatchOutput::try_new(PrefetchedSetMatchOutputConstructorParams {
        output_form,
        asset_root: input.asset_root,
        deployment_id: input.deployment_id,
        held_parameter_set_digest: effective_ps,
        set_match_status,
        pinned_and_seeding: true,
        deferred_by: BTreeSet::new(),
    })
    .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))
}
