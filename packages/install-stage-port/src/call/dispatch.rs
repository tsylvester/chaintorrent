//! Sole runtime family call entrypoint [`call_install_stage`], internal `Fresh` input-slot form projection, and exhaustive composition-refusal to input-slot mapping for [`super`].

use std::collections::BTreeMap;
use std::time::Instant;

use crate::acceptance::{
    ArtifactBundleFormDescriptor, InstallStageCompositionRefusal, InstallStageInputForms,
    InstallStageInputSlotForm, StoreRootIsolationFormDescriptor, UninstallRequestFormDescriptor,
};
use crate::declaration::InstallStageInputSlot;
use crate::error::{
    InstallStageError, InstallStageReceiptFormRefusalParams, InstallStageUnselectedIdentifierParams,
};
use crate::port::{
    InstallStageCallFuture, InstallStageInput, InstallStageInvocationEnvelope,
    InstallStagePortParams, InstallStagePortPayload,
};

use super::instrumentation::{instrument_call_future, make_call_span};
use super::interface::{InstallStageCallDeps, InstallStageCallParams};

pub(super) fn project_input_forms(input: &InstallStageInput) -> InstallStageInputForms {
    let mut slots = BTreeMap::new();
    let _ = slots.insert(
        InstallStageInputSlot::PlatformContext,
        InstallStageInputSlotForm::PlatformContext(input.platform_context.form),
    );
    if let Some(artifact) = &input.artifact_bundle {
        let _ = slots.insert(
            InstallStageInputSlot::ArtifactBundle,
            InstallStageInputSlotForm::ArtifactBundle(ArtifactBundleFormDescriptor {
                operating_system: artifact.operating_system,
                architecture: artifact.architecture,
                artifact_verifier: artifact.artifact_verifier,
            }),
        );
    }
    if let Some(store_layout) = &input.store_root_layout {
        let _ = slots.insert(
            InstallStageInputSlot::StoreRootLayout,
            InstallStageInputSlotForm::StoreRootLayout(StoreRootIsolationFormDescriptor {
                layout: store_layout.layout.clone(),
                root_target_assignments: store_layout.root_target_assignments.clone(),
                ipc_isolated_from_store_roots: store_layout.ipc_isolated_from_store_roots,
            }),
        );
    }
    if let Some(consent) = &input.consent_record {
        let _ = slots.insert(
            InstallStageInputSlot::ConsentRecord,
            InstallStageInputSlotForm::ConsentRecord(consent.form.clone()),
        );
    }
    if let Some(redirect) = &input.redirect_config {
        let _ = slots.insert(
            InstallStageInputSlot::RedirectConfig,
            InstallStageInputSlotForm::RedirectConfig(redirect.form),
        );
    }
    if let Some(plan) = &input.composition_plan {
        let _ = slots.insert(
            InstallStageInputSlot::CompositionPlan,
            InstallStageInputSlotForm::CompositionPlan(plan.form.clone()),
        );
    }
    if let Some(secret) = &input.onboarding_secret {
        let _ = slots.insert(
            InstallStageInputSlot::OnboardingSecret,
            InstallStageInputSlotForm::OnboardingSecret(secret.form),
        );
    }
    if let Some(update) = &input.update_manifest {
        let _ = slots.insert(
            InstallStageInputSlot::UpdateManifest,
            InstallStageInputSlotForm::UpdateManifest(update.form),
        );
    }
    if let Some(repair) = &input.repair_request {
        let _ = slots.insert(
            InstallStageInputSlot::RepairRequest,
            InstallStageInputSlotForm::RepairRequest(repair.form.clone()),
        );
    }
    if let Some(uninstall) = &input.uninstall_request {
        let _ = slots.insert(
            InstallStageInputSlot::UninstallRequest,
            InstallStageInputSlotForm::UninstallRequest(UninstallRequestFormDescriptor {
                preservation_policy: uninstall.preservation_policy,
                explicit_removal_confirmed: uninstall.explicit_removal_confirmed,
            }),
        );
    }
    InstallStageInputForms { slots }
}

pub(super) const fn refusal_to_expected_slot(
    refusal: &InstallStageCompositionRefusal,
) -> InstallStageInputSlot {
    match refusal {
        InstallStageCompositionRefusal::InputSlotKeyMismatch { map_slot, .. } => *map_slot,
        InstallStageCompositionRefusal::InputSlotNotDeclared { slot }
        | InstallStageCompositionRefusal::MissingRequiredInputSlot { slot, .. }
        | InstallStageCompositionRefusal::UnexpectedInputSlot { slot, .. } => *slot,
        InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret
        | InstallStageCompositionRefusal::OnboardingSecretRequiresConsentItem { .. } => {
            InstallStageInputSlot::OnboardingSecret
        }
        InstallStageCompositionRefusal::ArtifactPlatformMismatch { .. }
        | InstallStageCompositionRefusal::ArtifactVerifierMismatch { .. } => {
            InstallStageInputSlot::ArtifactBundle
        }
        InstallStageCompositionRefusal::UpdateArtifactVerifierMismatch { .. } => {
            InstallStageInputSlot::UpdateManifest
        }
        InstallStageCompositionRefusal::StoreRootAssignmentIncomplete { .. }
        | InstallStageCompositionRefusal::CoincidentStoreRoots { .. }
        | InstallStageCompositionRefusal::IpcEndpointCoincidesWithStoreRoot
        | InstallStageCompositionRefusal::UnprivilegedServiceRequiresCurrentPrincipalScope {
            ..
        } => InstallStageInputSlot::StoreRootLayout,
        InstallStageCompositionRefusal::ConsentOperatingModeMismatch { .. } => {
            InstallStageInputSlot::ConsentRecord
        }
        InstallStageCompositionRefusal::RedirectConsentConflict { .. }
        | InstallStageCompositionRefusal::RedirectMutationRequiresCompensableFinality { .. } => {
            InstallStageInputSlot::RedirectConfig
        }
        InstallStageCompositionRefusal::RepairControlSurfaceMismatch { .. } => {
            InstallStageInputSlot::RepairRequest
        }
        InstallStageCompositionRefusal::UninstallExplicitRemovalConfirmationRequired { .. }
        | InstallStageCompositionRefusal::UnexpectedExplicitRemovalConfirmationForDefaultUninstall => {
            InstallStageInputSlot::UninstallRequest
        }
        InstallStageCompositionRefusal::CollaboratorSetMismatch { .. }
        | InstallStageCompositionRefusal::MissingRequiredInnerFamily { .. }
        | InstallStageCompositionRefusal::MissingRequiredSlotRelation { .. } => {
            InstallStageInputSlot::CompositionPlan
        }
        InstallStageCompositionRefusal::OperationNotAdmitted { .. }
        | InstallStageCompositionRefusal::FinalityModeMismatch { .. }
        | InstallStageCompositionRefusal::DisallowedPrimaryExecutionScope { .. }
        | InstallStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage { .. }
        | InstallStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage { .. }
        | InstallStageCompositionRefusal::CompensableSagaWiringMissing { .. }
        | InstallStageCompositionRefusal::UnexpectedSagaWiringForResumableStage { .. }
        | InstallStageCompositionRefusal::MissingRequiredCheckpoint { .. }
        | InstallStageCompositionRefusal::OutputSlotNotDeclared { .. } => {
            InstallStageInputSlot::PlatformContext
        }
    }
}

/// Sole runtime entry into `install-stage-port` supporting `Fresh` receipt-admitted invocations and `ResumeByKey` durable-custody resumptions inside a `Send` `"install_stage_call"` `tracing` span (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: SI-01, SI-02, SI-11, SI-15, IC-01, IC-04, IC-05, IC-07, BRANCH-CALL-DEBUG-SECRET-FREE, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-RESUME-DISPATCH-SUCCESS
/// // Contract: call_install_stage refuses unregistered members with UnselectedIdentifier and dispatches ResumeByKey directly to the registered IInstallStagePort while keeping Debug output secret-free.
/// // Arrange: a minimal production IInstallStagePort returning a ready InstallStageOutput, registered and unregistered InstallStageCallDeps, and a ResumeByKey payload.
/// // Act: inspect Debug output on deps, call call_install_stage with an empty member map, then call call_install_stage with Coordinator registered.
/// // Assert: Debug shows Coordinator and "<dyn IInstallStagePort>", unregistered call returns whole-error ValueRefusal/UnselectedIdentifier, and registered ResumeByKey call returns Ok(output).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, OutputSlotCustodyMode,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettledOutputSlot, SettledOutputSlotConstructorParams,
///     SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
///     SettlementOutcomePayload, SettlementOutcomeRecordVersion,
/// };
/// use install_stage_port::acceptance::{
///     InstallStageAcceptancePlanParams, InstallStageFinalityOrderingContext,
///     admit_install_stage_composition,
/// };
/// use install_stage_port::call::{
///     InstallStageCallDeps, InstallStageCallParams, InstallStageRegisteredMember,
///     call_install_stage,
/// };
/// use install_stage_port::declaration::{
///     ArtifactSignatureScheme, IdentityOnboardingMode, InstallCheckpointKind,
///     InstallControlSurface, InstallOperatingMode, InstallOperationKind,
///     InstallStageCrashRepetitionBehavior, InstallStageDeclarationEncodingVersion,
///     InstallStageFinalityMode, InstallStageIdentifier, InstallStageInnerFamilyKind,
///     InstallStageInputSlot, InstallStageMemberDeclaration,
///     InstallStageMemberDeclarationConstructorParams, InstallStageOutputSlot,
///     InstallStagePlanParams, InstallStagePlanParamsConstructorParams, InstallStageSlotRelation,
///     MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, MIN_CONFIG_SCHEMA_VERSION,
///     OnboardingEntrySurface, PlatformTargetFormDescriptor,
///     PlatformTargetFormDescriptorConstructorParams, ServiceFacilityKind,
///     SwarmClientProvisioningMode, TargetCpuArchitecture, TargetOperatingSystem,
/// };
/// use install_stage_port::error::{
///     InstallStageDisposition, InstallStageError, InstallStageRefusalDetail,
///     InstallStageUnselectedIdentifierParams, UnconsumedInstallStageInputs,
/// };
/// use install_stage_port::port::{
///     CheckpointLedgerReceiptOutput, IInstallStagePort, InstallReceiptOutput,
///     InstallStageCallFuture, InstallStageInvocationEnvelope, InstallStageOutput,
///     InstallStagePortParams, InstallStagePortPayload,
/// };
///
/// struct ExamplePort {
///     output: InstallStageOutput,
/// }
/// impl IInstallStagePort for ExamplePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: InstallStagePortParams,
///         _payload: InstallStagePortPayload,
///     ) -> InstallStageCallFuture<'a> {
///         Box::pin(std::future::ready(Ok(self.output.clone())))
///     }
/// }
///
/// // Arrange
/// let platform = PlatformTargetFormDescriptor::try_new(PlatformTargetFormDescriptorConstructorParams {
///     operating_system: TargetOperatingSystem::Linux,
///     architecture: TargetCpuArchitecture::X86_64,
///     service_facility: ServiceFacilityKind::SystemdUser,
///     artifact_verifier: ArtifactSignatureScheme::Sigstore,
/// })?;
/// let token = FencingToken::initial();
/// let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
///     slot_index: 0,
///     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///     encoded_bytes: vec![0x01_u8],
/// })?;
/// let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
///     record_version: SettlementOutcomeRecordVersion::V1,
///     fencing_token: token,
///     settled_at_unix_millis: 1_740_000_000_100_u64,
///     payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
/// })?;
/// let expected_output = InstallStageOutput {
///     install_receipt: InstallReceiptOutput {
///         member_id: InstallStageIdentifier::Coordinator,
///         operation: InstallOperationKind::CleanInstall,
///         entry_surface: OnboardingEntrySurface::NpmBootstrap,
///         control_surface: InstallControlSurface::Cli,
///         operating_mode: InstallOperatingMode::FullNetworked,
///         platform,
///         preserves_existing_user_state: false,
///         config_schema_version: MIN_CONFIG_SCHEMA_VERSION,
///         update_schema_transition: None,
///         uninstall_policy: None,
///         service_actions_applied: Vec::new(),
///         authenticated_artifact_root: None,
///         identity_anchor_commitment: None,
///         did_document_anchor: None,
///     },
///     store_migration_receipt: None,
///     redirect_backup_receipt: None,
///     composition_statement_receipt: None,
///     health_report: None,
///     checkpoint_ledger_receipt: CheckpointLedgerReceiptOutput {
///         operation: InstallOperationKind::CleanInstall,
///         finality_mode: InstallStageFinalityMode::Compensable,
///         crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         completed_checkpoints: vec![InstallCheckpointKind::PlatformDetected],
///         authoritative_fencing_token: token,
///         settlement_outcome_envelope: envelope,
///     },
/// };
/// let port = ExamplePort { output: expected_output.clone() };
/// let declaration = InstallStageMemberDeclaration::try_new(
///     InstallStageMemberDeclarationConstructorParams {
///         member_id: InstallStageIdentifier::Coordinator,
///         encoding_version: InstallStageDeclarationEncodingVersion::V1,
///         accepted_input_slots: InstallStageInputSlot::ALL.into_iter().collect(),
///         emitted_output_slots: InstallStageOutputSlot::ALL.into_iter().collect(),
///         output_inheritance: BTreeSet::new(),
///         cross_slot_relations: InstallStageSlotRelation::ALL.into_iter().collect(),
///         inner_families: InstallStageInnerFamilyKind::ALL.into_iter().collect(),
///         admitted_operations: InstallOperationKind::ALL.into_iter().collect(),
///         admitted_checkpoints: InstallCheckpointKind::ALL.into_iter().collect(),
///         performs_irreversible_effect: true,
///         finality_mode: InstallStageFinalityMode::Compensable,
///         declares_idempotent_compensation: true,
///         declares_idempotent_finalizer: true,
///         crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
///         can_refuse_after_admission: true,
///         refusal_can_follow_own_effect: true,
///     },
/// )?;
/// let stage_params = InstallStagePlanParams::try_new(InstallStagePlanParamsConstructorParams {
///     entry_surface: OnboardingEntrySurface::NpmBootstrap,
///     control_surface: InstallControlSurface::Cli,
///     operation: InstallOperationKind::CleanInstall,
///     operating_mode: InstallOperatingMode::FullNetworked,
///     swarm_provisioning: SwarmClientProvisioningMode::OwnedDefault,
///     identity_onboarding: IdentityOnboardingMode::CreateNewIdentity,
///     finality_mode: InstallStageFinalityMode::Compensable,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
///     active_probe_timeout_millis: MIN_ACTIVE_PROBE_TIMEOUT_MILLIS,
///     checkpoint_lease_ttl_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS,
/// })?;
/// let params = InstallStageCallParams {
///     identifier: InstallStageIdentifier::Coordinator,
///     acceptance_plan_params: InstallStageAcceptancePlanParams {
///         stage_params,
///         wired_inner_families: InstallStageInnerFamilyKind::ALL.into_iter().collect(),
///         finality_ordering: InstallStageFinalityOrderingContext {
///             has_downstream_or_concurrent_refusal_capable_stage: false,
///             has_non_compensable_upstream_or_concurrent_irreversible_stage: false,
///             finalizer_wired_in_plan: true,
///             compensation_wired_in_plan: true,
///         },
///     },
/// };
/// let key = ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///     scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_740_000_000_000_u64,
/// })?;
/// let empty_deps = InstallStageCallDeps {
///     members: BTreeMap::new(),
///     admit_composition: admit_install_stage_composition,
/// };
/// let registered_deps = InstallStageCallDeps {
///     members: BTreeMap::from([(
///         InstallStageIdentifier::Coordinator,
///         InstallStageRegisteredMember {
///             declaration: &declaration,
///             port: &port,
///         },
///     )]),
///     admit_composition: admit_install_stage_composition,
/// };
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
///
/// // Act
/// let deps_debug = format!("{registered_deps:?}");
/// let mut unselected_fut = call_install_stage(
///     &empty_deps,
///     params.clone(),
///     InstallStagePortPayload {
///         idempotency_key: key,
///         reclaimed_fencing_token: None,
///         envelope: InstallStageInvocationEnvelope::ResumeByKey,
///     },
/// );
/// let unselected_poll = Pin::as_mut(&mut unselected_fut).poll(&mut cx);
/// let mut resume_fut = call_install_stage(
///     &registered_deps,
///     params,
///     InstallStagePortPayload {
///         idempotency_key: key,
///         reclaimed_fencing_token: Some(token),
///         envelope: InstallStageInvocationEnvelope::ResumeByKey,
///     },
/// );
/// let resume_poll = Pin::as_mut(&mut resume_fut).poll(&mut cx);
///
/// // Assert
/// let expected_unselected = InstallStageError::unselected_identifier(
///     InstallStageUnselectedIdentifierParams {
///         identifier: InstallStageIdentifier::Coordinator,
///         operation: Some(InstallOperationKind::CleanInstall),
///         checkpoint: None,
///         unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
///     },
/// );
/// assert!(deps_debug.contains("Coordinator"));
/// assert!(deps_debug.contains("<dyn IInstallStagePort>"));
/// match unselected_poll {
///     Poll::Ready(Err(err)) => {
///         assert_eq!(err, expected_unselected);
///         assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
///         assert_eq!(
///             err.refusal_detail(),
///             Some(&InstallStageRefusalDetail::UnselectedIdentifier {
///                 identifier: InstallStageIdentifier::Coordinator,
///             })
///         );
///     }
///     Poll::Ready(Ok(_)) | Poll::Pending => panic!("expected unselected identifier refusal"),
/// }
/// match resume_poll {
///     Poll::Ready(Ok(output)) => assert_eq!(output, expected_output),
///     Poll::Ready(Err(_)) | Poll::Pending => panic!("expected ResumeByKey dispatch success"),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_install_stage<'a>(
    deps: &'a InstallStageCallDeps<'a>,
    params: InstallStageCallParams,
    payload: InstallStagePortPayload,
) -> InstallStageCallFuture<'a> {
    let started_at = Instant::now();
    let span = make_call_span(&params, &payload);
    let member_id = params.identifier.name();
    let operation = params.acceptance_plan_params.stage_params.operation();
    let invocation_kind = payload.invocation_kind();

    let Some(&member) = deps.members.get(&params.identifier) else {
        let error =
            InstallStageError::unselected_identifier(InstallStageUnselectedIdentifierParams {
                identifier: params.identifier,
                operation: Some(operation),
                checkpoint: None,
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            });
        return instrument_call_future(
            span,
            member_id,
            operation,
            invocation_kind,
            started_at,
            Box::pin(std::future::ready(Err(error))),
        );
    };

    match &payload.envelope {
        InstallStageInvocationEnvelope::Fresh(input) => {
            if let Some(secret) = &input.onboarding_secret
                && secret.secret_form_descriptor() != secret.form.single_use_form()
            {
                let error =
                    InstallStageError::receipt_form_refusal(InstallStageReceiptFormRefusalParams {
                        expected_slot: InstallStageInputSlot::OnboardingSecret,
                        operation: Some(operation),
                        checkpoint: None,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    });
                return instrument_call_future(
                    span,
                    member_id,
                    operation,
                    invocation_kind,
                    started_at,
                    Box::pin(std::future::ready(Err(error))),
                );
            }
            let projected_input_forms = project_input_forms(input);
            if let Err(refusal) = (deps.admit_composition)(
                member.declaration,
                params.acceptance_plan_params.clone(),
                projected_input_forms,
            ) {
                let expected_slot = refusal_to_expected_slot(&refusal);
                let error =
                    InstallStageError::receipt_form_refusal(InstallStageReceiptFormRefusalParams {
                        expected_slot,
                        operation: Some(operation),
                        checkpoint: None,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    });
                return instrument_call_future(
                    span,
                    member_id,
                    operation,
                    invocation_kind,
                    started_at,
                    Box::pin(std::future::ready(Err(error))),
                );
            }
            let port_params = InstallStagePortParams {
                plan_params: params.acceptance_plan_params.stage_params,
            };
            let inner = span.in_scope(|| member.port.invoke(port_params, payload));
            instrument_call_future(
                span,
                member_id,
                operation,
                invocation_kind,
                started_at,
                inner,
            )
        }
        InstallStageInvocationEnvelope::ResumeByKey => {
            let port_params = InstallStagePortParams {
                plan_params: params.acceptance_plan_params.stage_params,
            };
            let inner = span.in_scope(|| member.port.invoke(port_params, payload));
            instrument_call_future(
                span,
                member_id,
                operation,
                invocation_kind,
                started_at,
                inner,
            )
        }
    }
}
