//! [`InstallStageCoordinator::try_new`], `SI-20` `CacheOnly` isolation guard, and `Send`-future [`IInstallStagePort::invoke`] implementation across `Fresh` and `ResumeByKey` envelopes.

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperatingMode, InstallOperationKind, InstallStageInnerFamilyKind,
    InstallStagePlanParams, MIN_CONFIG_SCHEMA_VERSION,
};
use install_stage_port::error::{
    InstallStageDisposition, InstallStageError, UnconsumedInstallStageInputs,
};
use install_stage_port::port::{
    IInstallStagePort, InstallStageCallFuture, InstallStageInvocationEnvelope, InstallStageOutput,
    InstallStagePortParams, InstallStagePortPayload,
};

use crate::declaration::coordinator_member_declaration;
use crate::error::{
    InstallCoordinatorError, InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

use super::custody_and_store::{
    AcquireStageOutcome, ResumeStageOutcome, acquire_stage_lease, resume_stage_by_key,
    settle_stage_outcome,
};
use super::custody_seal::{derive_stage_input_fingerprint, seal_onboarding_secret_at_rest};
use super::fresh_validation::validate_fresh_pre_custody;
use super::host_dispatch::{HostCheckpointContext, execute_host_checkpoints};
use super::interface::{
    InstallCoordinatorConstructReturn, InstallCoordinatorConstructorParams, InstallStageCoordinator,
};
use super::output_assembly::{
    FreshOutputAssembly, assemble_fresh_output, assemble_resume_or_replay_output,
};
use super::reconcile_inner::dispatch_full_networked_custody_and_identity;
use super::reconcile_inner_dispatch::run_configured_inner_reconcilers;

const CACHE_ONLY_EXCLUDED_FAMILIES: [InstallStageInnerFamilyKind; 13] = [
    InstallStageInnerFamilyKind::Custody,
    InstallStageInnerFamilyKind::Identity,
    InstallStageInnerFamilyKind::PairingStage,
    InstallStageInnerFamilyKind::Wallet,
    InstallStageInnerFamilyKind::Payment,
    InstallStageInnerFamilyKind::Submission,
    InstallStageInnerFamilyKind::PublisherProof,
    InstallStageInnerFamilyKind::ClaimVerifier,
    InstallStageInnerFamilyKind::Chain,
    InstallStageInnerFamilyKind::Transport,
    InstallStageInnerFamilyKind::Discovery,
    InstallStageInnerFamilyKind::SeedHost,
    InstallStageInnerFamilyKind::Ingest,
];

pub(super) fn ensure_family_allowed_for_mode(
    operating_mode: InstallOperatingMode,
    attempted_family: InstallStageInnerFamilyKind,
    operation: InstallOperationKind,
    checkpoint: InstallCheckpointKind,
) -> Result<(), InstallCoordinatorError> {
    if operating_mode == InstallOperatingMode::CacheOnly
        && CACHE_ONLY_EXCLUDED_FAMILIES.contains(&attempted_family)
    {
        return Err(InstallCoordinatorError::from_refusal(
            InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::CacheOnlyIsolationBreach { attempted_family },
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(checkpoint),
            },
        ));
    }
    Ok(())
}

fn constructor_checkpoint_violation() -> InstallCoordinatorError {
    InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
        refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint: InstallCheckpointKind::PlatformDetected,
            observed_checkpoint: None,
        },
        disposition_override: Some(InstallStageDisposition::ValueRefusal),
        operation: None,
        checkpoint: None,
    })
}

impl InstallStageCoordinator {
    /// Validates runtime configuration, idempotency-store lease TTL parity, store authority, registered store member presence, and static coordinator declaration before sealing [`InstallStageCoordinator`].
    pub fn try_new(
        params: InstallCoordinatorConstructorParams,
    ) -> InstallCoordinatorConstructReturn {
        let rc = &params.runtime_config;
        if rc.config_schema_version < MIN_CONFIG_SCHEMA_VERSION
            || rc.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS
            || rc.run_key.scope_kind() != IdempotencyScopeKind::SagaRun
        {
            return Err(constructor_checkpoint_violation());
        }

        let store_plan = &rc.idempotency_store_params.plan_params;
        let lease_matches = store_plan.timing_policy().lease_duration_millis()
            == params.settings.checkpoint_lease_ttl_millis();
        let has_table = store_plan
            .admitted_tables()
            .contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes);
        let ops = store_plan.admitted_operations();
        let has_ops = ops.contains(&IdempotencyStoreOperationKind::AcquireStageLease)
            && ops.contains(&IdempotencyStoreOperationKind::ResumeStageByKey)
            && ops.contains(&IdempotencyStoreOperationKind::SettleStageOutcome);
        let has_member = params
            .deps
            .idempotency_store
            .members
            .contains_key(&rc.idempotency_store_params.identifier);
        if !lease_matches || !has_table || !has_ops || !has_member {
            return Err(constructor_checkpoint_violation());
        }

        let declaration = coordinator_member_declaration().map_err(|decl_err| {
            InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::Declaration(Box::new(decl_err)),
                disposition_override: None,
                operation: None,
                checkpoint: None,
            })
        })?;

        Ok(Self {
            settings: params.settings,
            declaration,
            runtime_config: params.runtime_config,
            deps: params.deps,
        })
    }
}

async fn invoke_fresh(
    coordinator: &InstallStageCoordinator,
    plan_params: InstallStagePlanParams,
    payload: InstallStagePortPayload,
) -> Result<InstallStageOutput, InstallStageError> {
    let validated = validate_fresh_pre_custody(
        &coordinator.settings,
        &coordinator.declaration,
        &coordinator.runtime_config,
        &plan_params,
        payload,
    )?;
    let operation = plan_params.operation();
    let operating_mode = plan_params.operating_mode();
    let execution_key = validated.idempotency_key;
    let stage_key = execution_key.into_stage_idempotency_key();
    let mut input = validated.input;
    let expected_output_forms = validated.expected_output_forms;

    let (
        onboarding_wrapper,
        identity_anchor_commitment,
        did_document_anchor,
        had_onboarding_secret,
    ) = match input.onboarding_secret.take() {
        Some(secret) => (
            Some(secret.secret_material),
            secret.identity_anchor_commitment,
            secret.did_document_anchor,
            true,
        ),
        None => (None, None, None, false),
    };

    let lease_wrapper = if operating_mode == InstallOperatingMode::FullNetworked {
        match (
            onboarding_wrapper,
            coordinator.runtime_config.at_rest_cipher,
        ) {
            (Some(wrapper), Some(cipher_params)) => {
                let (fp_record, _) =
                    derive_stage_input_fingerprint(operation, stage_key).map_err(|e| {
                        e.into_install_stage_error(UnconsumedInstallStageInputs::empty())
                    })?;
                seal_onboarding_secret_at_rest(
                    &coordinator.deps,
                    &coordinator.runtime_config,
                    cipher_params,
                    operation,
                    stage_key,
                    fp_record.composite_fingerprint(),
                    wrapper,
                )
                .await?;
                None
            }
            (wrapper, None) => wrapper,
            (None, Some(_)) => None,
        }
    } else {
        onboarding_wrapper
    };

    let acquire_outcome = acquire_stage_lease(
        &coordinator.deps,
        &coordinator.runtime_config,
        operation,
        plan_params.outcome_record_version(),
        execution_key,
        lease_wrapper,
    )
    .await?;

    let (active_fencing_token, input_fingerprint) = match acquire_outcome {
        AcquireStageOutcome::SettledReplay(record) => {
            return assemble_resume_or_replay_output(
                coordinator,
                &plan_params,
                record.fencing_token(),
                record.envelope().clone(),
            );
        }
        AcquireStageOutcome::LeaseGranted {
            active_fencing_token,
            input_fingerprint,
        } => (active_fencing_token, input_fingerprint),
    };

    let host_outputs = execute_host_checkpoints(
        &coordinator.deps,
        HostCheckpointContext {
            settings: &coordinator.settings,
            runtime_config: &coordinator.runtime_config,
            operation,
            operating_mode,
            control_surface: plan_params.control_surface(),
            active_probe_timeout_millis: plan_params.active_probe_timeout_millis(),
            execution_key,
            input_fingerprint,
        },
        &input,
    )
    .await
    .map_err(|err| err.into_install_stage_error(UnconsumedInstallStageInputs::empty()))?;

    if operating_mode == InstallOperatingMode::FullNetworked && had_onboarding_secret {
        ensure_family_allowed_for_mode(
            operating_mode,
            InstallStageInnerFamilyKind::Custody,
            operation,
            InstallCheckpointKind::IdentityAndCustodyInitialized,
        )
        .map_err(|err| err.into_install_stage_error(UnconsumedInstallStageInputs::empty()))?;
        dispatch_full_networked_custody_and_identity(
            &coordinator.deps,
            &coordinator.runtime_config,
            operation,
            stage_key,
            identity_anchor_commitment.is_some(),
        )
        .await
        .map_err(|err| err.into_install_stage_error(UnconsumedInstallStageInputs::empty()))?;
    }

    let settled_envelope = settle_stage_outcome(
        &coordinator.deps,
        &coordinator.runtime_config,
        operation,
        plan_params.outcome_record_version(),
        execution_key,
        active_fencing_token,
        input_fingerprint,
    )
    .await?;

    Ok(assemble_fresh_output(
        coordinator,
        FreshOutputAssembly {
            plan_params: &plan_params,
            expected_output_forms: &expected_output_forms,
            input: &input,
            host_outputs,
            identity_anchor_commitment,
            did_document_anchor,
            authoritative_fencing_token: active_fencing_token,
            settlement_outcome_envelope: settled_envelope,
        },
    ))
}

async fn invoke_resume(
    coordinator: &InstallStageCoordinator,
    plan_params: InstallStagePlanParams,
    payload: InstallStagePortPayload,
) -> Result<InstallStageOutput, InstallStageError> {
    let operation = plan_params.operation();
    let execution_key = payload.idempotency_key;
    let expected_reclaimed = payload.reclaimed_fencing_token;

    let resume_outcome = resume_stage_by_key(
        &coordinator.deps,
        &coordinator.runtime_config,
        operation,
        plan_params.outcome_record_version(),
        execution_key,
    )
    .await?;

    let reclaimed = match resume_outcome {
        ResumeStageOutcome::SettledReplay(record) => {
            return assemble_resume_or_replay_output(
                coordinator,
                &plan_params,
                record.fencing_token(),
                record.envelope().clone(),
            );
        }
        ResumeStageOutcome::Reclaimed(reclaimed) => reclaimed,
    };

    let token_non_monotonic = reclaimed.active_fencing_token <= reclaimed.previous_lapsed_token;
    let token_mismatch =
        expected_reclaimed.is_some_and(|exp| reclaimed.active_fencing_token != exp);
    if token_non_monotonic || token_mismatch {
        drop(reclaimed.in_flight_custody_slots);
        return Err(
            InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
                    expected_checkpoint: InstallCheckpointKind::PlatformDetected,
                    observed_checkpoint: None,
                },
                disposition_override: Some(InstallStageDisposition::PreEffectFailure),
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::PlatformDetected),
            })
            .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
        );
    }

    drop(reclaimed.in_flight_custody_slots);

    if plan_params.operating_mode() == InstallOperatingMode::FullNetworked {
        run_configured_inner_reconcilers(
            &coordinator.deps,
            &coordinator.runtime_config,
            operation,
            plan_params.outcome_record_version(),
            execution_key,
        )
        .await
        .map_err(|err| err.into_install_stage_error(UnconsumedInstallStageInputs::empty()))?;
    }

    let settled_envelope = settle_stage_outcome(
        &coordinator.deps,
        &coordinator.runtime_config,
        operation,
        plan_params.outcome_record_version(),
        execution_key,
        reclaimed.active_fencing_token,
        reclaimed.recorded_fingerprint.composite_fingerprint(),
    )
    .await?;

    assemble_resume_or_replay_output(
        coordinator,
        &plan_params,
        reclaimed.active_fencing_token,
        settled_envelope,
    )
}

impl IInstallStagePort for InstallStageCoordinator {
    fn invoke<'a>(
        &'a self,
        params: InstallStagePortParams,
        payload: InstallStagePortPayload,
    ) -> InstallStageCallFuture<'a> {
        Box::pin(async move {
            match payload.envelope {
                InstallStageInvocationEnvelope::Fresh(_) => {
                    invoke_fresh(self, params.plan_params, payload).await
                }
                InstallStageInvocationEnvelope::ResumeByKey => {
                    invoke_resume(self, params.plan_params, payload).await
                }
            }
        })
    }
}
