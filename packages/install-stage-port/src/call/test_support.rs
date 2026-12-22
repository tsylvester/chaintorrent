//! Test-only deterministic future poller and reference [`IInstallStagePort`] fixtures for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    HealthProbeBasis, HealthReportFormDescriptor, InstallCheckpointKind, InstallHealthState,
    InstallOperatingMode, InstallOperationKind, InstallStageCrashRepetitionBehavior,
    InstallStageFinalityMode, InstallStageIdentifier, InstallStageInputSlot,
    MIN_CONFIG_SCHEMA_VERSION, RedirectFormDescriptor, RepairComponentKind,
};
use crate::error::{
    InstallStageContextParams, InstallStageError, InstallStageMemberRecoveryErrorParams,
    InstallStagePostEffectMemberErrorParams, TestInstallStageMemberError,
    TestInstallStageMemberErrorOverrides, UnconsumedInstallStageInputEntry,
    UnconsumedInstallStageInputs, build_test_install_stage_member_error,
};
use crate::port::{
    CheckpointLedgerReceiptOutputOverrides, CompositionStatementReceiptOutputOverrides,
    HealthReportOutputOverrides, IInstallStagePort, InstallReceiptOutputOverrides,
    InstallStageCallFuture, InstallStageInput, InstallStageInvocationEnvelope, InstallStageOutput,
    InstallStagePortParams, InstallStagePortPayload, InstallStagePortResult,
    MAX_CONSENT_INTERACTION_TRACE_LEN, MAX_INSTALL_ARTIFACT_BYTES, MIN_RELEASE_SEQUENCE,
    RedirectBackupReceiptOutputOverrides, StoreMigrationReceiptOutputOverrides,
    build_checkpoint_ledger_receipt_output, build_composition_statement_receipt_output,
    build_health_report_output, build_install_receipt_output, build_redirect_backup_receipt_output,
    build_store_migration_receipt_output,
};

pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let mut pinned = Box::pin(future);
    match Pin::as_mut(&mut pinned).poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("test future unexpectedly yielded Poll::Pending"),
    }
}

pub(super) fn custom_single_use_wrapper(byte_length: usize, fill_byte: u8) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: byte_length,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![fill_byte; byte_length]),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn unconsumed_with_fill(
    byte_length: usize,
    fill_byte: u8,
) -> UnconsumedInstallStageInputs {
    UnconsumedInstallStageInputs::single(UnconsumedInstallStageInputEntry {
        slot: InstallStageInputSlot::OnboardingSecret,
        input: custom_single_use_wrapper(byte_length, fill_byte),
    })
}

pub(super) fn build_conforming_output_for_fresh(
    params: InstallStagePortParams,
    input: &InstallStageInput,
    fencing_token: FencingToken,
) -> InstallStageOutput {
    let plan = params.plan_params;
    let operation = plan.operation();
    let is_uninstall = operation == InstallOperationKind::StatePreservingUninstall;
    let redirect_mutates = input
        .redirect_config
        .is_some_and(|redirect| redirect.form.requires_backup_snapshot());
    let preserves_existing_user_state = if is_uninstall {
        input.uninstall_request.is_some_and(|uninstall| {
            uninstall
                .preservation_policy
                .preserves_identity_and_recovery()
                && uninstall.preservation_policy.preserves_plaintext_cas()
        })
    } else {
        operation.preserves_existing_user_state()
    };
    let is_cache_only = plan.operating_mode() == InstallOperatingMode::CacheOnly;

    let install_receipt = build_install_receipt_output(InstallReceiptOutputOverrides {
        member_id: Some(InstallStageIdentifier::Coordinator),
        operation: Some(operation),
        entry_surface: Some(plan.entry_surface()),
        control_surface: Some(plan.control_surface()),
        operating_mode: Some(plan.operating_mode()),
        platform: Some(input.platform_context.form),
        preserves_existing_user_state: Some(preserves_existing_user_state),
        config_schema_version: Some(MIN_CONFIG_SCHEMA_VERSION),
        update_schema_transition: Some(
            input
                .update_manifest
                .map(|update| update.form.schema_transition()),
        ),
        uninstall_policy: Some(
            input
                .uninstall_request
                .map(|uninstall| uninstall.preservation_policy),
        ),
        identity_anchor_commitment: if is_cache_only { Some(None) } else { None },
        did_document_anchor: if is_cache_only { Some(None) } else { None },
        ..Default::default()
    });

    let store_migration_receipt = input.store_root_layout.as_ref().map(|store_layout| {
        build_store_migration_receipt_output(StoreMigrationReceiptOutputOverrides {
            layout: Some(store_layout.layout.clone()),
            ipc_isolated_from_store_roots: Some(store_layout.ipc_isolated_from_store_roots),
            operation: Some(operation),
            ..Default::default()
        })
    });

    let redirect_backup_receipt = if redirect_mutates || is_uninstall {
        let redirect_form: Option<RedirectFormDescriptor> = input
            .redirect_config
            .map(|redirect| redirect.form)
            .filter(|form| form.requires_backup_snapshot());
        Some(build_redirect_backup_receipt_output(
            RedirectBackupReceiptOutputOverrides {
                redirect_form: Some(redirect_form),
                backup_snapshot_required: Some(true),
                restored_prior_configuration: Some(is_uninstall),
                ..Default::default()
            },
        ))
    } else {
        None
    };

    let composition_statement_receipt = input.composition_plan.as_ref().map(|plan_input| {
        build_composition_statement_receipt_output(CompositionStatementReceiptOutputOverrides {
            form: Some(plan_input.form.clone()),
            configured_endpoints: Some(plan_input.form.required_endpoints().clone()),
            swarm_provisioning: Some(plan.swarm_provisioning()),
            ..Default::default()
        })
    });

    let health_report = if is_uninstall {
        None
    } else {
        Some(build_health_report_output(HealthReportOutputOverrides {
            form: Some(HealthReportFormDescriptor {
                health_state: InstallHealthState::Ready,
                probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
                control_surface: plan.control_surface(),
            }),
            probe_elapsed_millis: Some(plan.active_probe_timeout_millis().min(50_u64)),
            ..Default::default()
        }))
    };

    let completed_checkpoints =
        required_checkpoints_for_input(plan.finality_mode(), operation, input);
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(plan.outcome_record_version()),
            fencing_token: Some(fencing_token),
            settled_at_unix_millis: None,
            payload: None,
        });
    let checkpoint_ledger_receipt =
        build_checkpoint_ledger_receipt_output(CheckpointLedgerReceiptOutputOverrides {
            operation: Some(operation),
            finality_mode: Some(plan.finality_mode()),
            crash_repetition: Some(
                InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
            ),
            outcome_record_version: Some(plan.outcome_record_version()),
            idempotency_scope: Some(plan.idempotency_scope()),
            completed_checkpoints: Some(completed_checkpoints),
            authoritative_fencing_token: Some(fencing_token),
            settlement_outcome_envelope: Some(envelope),
        });

    InstallStageOutput {
        install_receipt,
        store_migration_receipt,
        redirect_backup_receipt,
        composition_statement_receipt,
        health_report,
        checkpoint_ledger_receipt,
    }
}

fn required_checkpoints_for_input(
    finality_mode: InstallStageFinalityMode,
    operation: InstallOperationKind,
    input: &InstallStageInput,
) -> Vec<InstallCheckpointKind> {
    let is_uninstall = operation == InstallOperationKind::StatePreservingUninstall;
    let mut checkpoints = BTreeSet::from([InstallCheckpointKind::PlatformDetected]);
    if input.artifact_bundle.is_some() {
        let _ = checkpoints.insert(InstallCheckpointKind::ArtifactsAuthenticated);
    }
    if input.store_root_layout.is_some() {
        let _ = checkpoints.insert(InstallCheckpointKind::StoresProvisioned);
    }
    if finality_mode == InstallStageFinalityMode::Compensable {
        let _ = checkpoints.insert(InstallCheckpointKind::ConfigBackedUp);
    }
    let needs_service_registered = match operation {
        InstallOperationKind::CleanInstall
        | InstallOperationKind::IdempotentReinstall
        | InstallOperationKind::ResumeInterrupted
        | InstallOperationKind::SignedAtomicUpdate
        | InstallOperationKind::StatePreservingUninstall => true,
        InstallOperationKind::StoreRootMigration => false,
        InstallOperationKind::Repair => input.repair_request.as_ref().is_some_and(|repair| {
            repair
                .form
                .target_components()
                .contains(&RepairComponentKind::ServiceRegistration)
        }),
    };
    if needs_service_registered {
        let _ = checkpoints.insert(InstallCheckpointKind::ServiceRegistered);
    }
    if input
        .redirect_config
        .is_some_and(|redirect| redirect.form.requires_backup_snapshot())
        || is_uninstall
    {
        let _ = checkpoints.insert(InstallCheckpointKind::RedirectApplied);
    }
    if input.composition_plan.is_some() {
        let _ = checkpoints.insert(InstallCheckpointKind::CompositionAdmitted);
    }
    if input.onboarding_secret.is_some() {
        let _ = checkpoints.insert(InstallCheckpointKind::IdentityAndCustodyInitialized);
    }
    if !is_uninstall {
        let _ = checkpoints.insert(InstallCheckpointKind::HealthVerified);
    }
    checkpoints.into_iter().collect()
}

pub(super) struct ReferenceInstallStagePort {
    pub invocations: AtomicUsize,
}

impl ReferenceInstallStagePort {
    pub(super) const fn new() -> Self {
        Self {
            invocations: AtomicUsize::new(0_usize),
        }
    }

    pub(super) fn invocation_count(&self) -> usize {
        self.invocations.load(Ordering::SeqCst)
    }
}

fn validate_runtime_bounds(input: &InstallStageInput) -> Option<TestInstallStageMemberError> {
    if let Some(artifact) = &input.artifact_bundle
        && (artifact.release_sequence < MIN_RELEASE_SEQUENCE
            || artifact.artifact_byte_length == 0_u64
            || artifact.artifact_byte_length > MAX_INSTALL_ARTIFACT_BYTES)
    {
        return Some(build_test_install_stage_member_error(
            TestInstallStageMemberErrorOverrides {
                code: Some(4001_u32),
                detail: Some(String::from("artifact runtime bounds violated")),
            },
        ));
    }
    if let Some(consent) = &input.consent_record
        && consent.interaction_trace.len() > MAX_CONSENT_INTERACTION_TRACE_LEN
    {
        return Some(build_test_install_stage_member_error(
            TestInstallStageMemberErrorOverrides {
                code: Some(4002_u32),
                detail: Some(String::from("consent interaction trace length exceeded")),
            },
        ));
    }
    None
}

impl IInstallStagePort for ReferenceInstallStagePort {
    fn invoke<'a>(
        &'a self,
        params: InstallStagePortParams,
        payload: InstallStagePortPayload,
    ) -> InstallStageCallFuture<'a> {
        let _ = self.invocations.fetch_add(1_usize, Ordering::SeqCst);
        let operation = params.plan_params.operation();
        let token = payload
            .reclaimed_fencing_token
            .unwrap_or_else(FencingToken::initial);
        match &payload.envelope {
            InstallStageInvocationEnvelope::Fresh(input) => {
                if let Some(member_error) = validate_runtime_bounds(input) {
                    let unconsumed_inputs = payload.into_unconsumed_inputs();
                    return Box::pin(std::future::ready(Err(
                        InstallStageError::value_refusal_member(
                            InstallStageMemberRecoveryErrorParams {
                                member_source: Box::new(member_error),
                                operation: Some(operation),
                                checkpoint: None,
                                unconsumed_inputs,
                            },
                        ),
                    )));
                }
                let output = build_conforming_output_for_fresh(params, input, token);
                Box::pin(std::future::ready(Ok(output)))
            }
            InstallStageInvocationEnvelope::ResumeByKey => Box::pin(std::future::ready(Ok(
                crate::port::build_install_stage_output(Default::default()),
            ))),
        }
    }
}

pub(super) struct ScriptedPort<F>
where
    F: Fn(InstallStagePortParams, InstallStagePortPayload) -> InstallStagePortResult + Send + Sync,
{
    pub handler: F,
}

impl<F> IInstallStagePort for ScriptedPort<F>
where
    F: Fn(InstallStagePortParams, InstallStagePortPayload) -> InstallStagePortResult + Send + Sync,
{
    fn invoke<'a>(
        &'a self,
        params: InstallStagePortParams,
        payload: InstallStagePortPayload,
    ) -> InstallStageCallFuture<'a> {
        Box::pin(std::future::ready((self.handler)(params, payload)))
    }
}

pub(super) fn pre_effect_member_error(
    code: u32,
    operation: InstallOperationKind,
    payload: InstallStagePortPayload,
) -> InstallStageError {
    InstallStageError::pre_effect_member(InstallStageMemberRecoveryErrorParams {
        member_source: Box::new(build_test_install_stage_member_error(
            TestInstallStageMemberErrorOverrides {
                code: Some(code),
                detail: Some(String::from("simulated pre-effect port failure")),
            },
        )),
        operation: Some(operation),
        checkpoint: Some(InstallCheckpointKind::PlatformDetected),
        unconsumed_inputs: payload.into_unconsumed_inputs(),
    })
}

pub(super) fn settled_member_error(
    code: u32,
    operation: InstallOperationKind,
) -> InstallStageError {
    InstallStageError::settled_post_effect_member(InstallStagePostEffectMemberErrorParams {
        member_source: Box::new(build_test_install_stage_member_error(
            TestInstallStageMemberErrorOverrides {
                code: Some(code),
                detail: Some(String::from("simulated settled post-effect port failure")),
            },
        )),
        operation: Some(operation),
        checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
    })
}

pub(super) fn live_lease_in_flight_error(operation: InstallOperationKind) -> InstallStageError {
    InstallStageError::live_lease_conflict_in_flight(InstallStageContextParams {
        operation: Some(operation),
        checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
    })
}
