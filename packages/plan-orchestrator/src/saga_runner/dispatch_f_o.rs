//! Exhaustive stage dispatch for families `Filesystem`..=`OperatorEscalation` (`14` families).

use filesystem_port::call::call_filesystem;
use firewall_port::call::invoke_firewall;
use first_finder_stage_port::call::call_first_finder_stage;
use hashing_port::call::call_hashing;
use idempotency_store_port::call::call_idempotency_store;
use identity_port::call::call_identity;
use identity_stage_port::call::call_identity_stage;
use ingest_port::call::call_ingest;
use install_stage_port::call::call_install_stage;
use ipc_port::call::call_ipc;
use kdf_port::call::call_kdf;
use kem_port::call::call_kem;
use lifecycle_port::call::call_lifecycle;
use operator_escalation_port::call::call_operator_escalation;

use crate::error::{OrchestratorFamilyIdentifier, StageId};

use super::clock_and_custody::classify_idempotency_store_error;
use super::dispatch::{DispatchedStageFailure, DispatchedStageFuture, missing_family_deps};
use super::error_map_f_o::{
    map_filesystem_error, map_firewall_error, map_first_finder_stage_error, map_hashing_error,
    map_identity_error, map_identity_stage_error, map_ingest_error, map_install_stage_error,
    map_ipc_error, map_kdf_error, map_kem_error, map_lifecycle_error,
    map_operator_escalation_error,
};
use super::interface::SagaExecutionPhase;
use super::interface_deps::SagaRunnerDeps;
use super::interface_io::{StageCallInvocation, StageCallOutput};

pub(super) fn dispatch_stage_f_o<'a>(
    deps: &'a SagaRunnerDeps<'a>,
    phase: SagaExecutionPhase,
    stage_id: &StageId,
    invocation: StageCallInvocation<'a>,
) -> DispatchedStageFuture<'a> {
    match invocation {
        StageCallInvocation::Filesystem { params, payload } => {
            let Some(fam_deps) = deps.family_calls.filesystem else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Filesystem,
                ))));
            };
            Box::pin(async move {
                call_filesystem(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Filesystem(Box::new(out)))
                    .map_err(map_filesystem_error)
            })
        }
        StageCallInvocation::Firewall { params, payload } => {
            let Some(fam_deps) = deps.family_calls.firewall else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Firewall,
                ))));
            };
            Box::pin(async move {
                invoke_firewall(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Firewall(Box::new(out)))
                    .map_err(map_firewall_error)
            })
        }
        StageCallInvocation::FirstFinderStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.first_finder_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::FirstFinderStage,
                ))));
            };
            Box::pin(async move {
                call_first_finder_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::FirstFinderStage(Box::new(out)))
                    .map_err(map_first_finder_stage_error)
            })
        }
        StageCallInvocation::Hashing { params, payload } => {
            let Some(fam_deps) = deps.family_calls.hashing else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Hashing,
                ))));
            };
            Box::pin(std::future::ready(
                call_hashing(fam_deps, *params, *payload)
                    .map(|out| StageCallOutput::Hashing(Box::new(out)))
                    .map_err(map_hashing_error),
            ))
        }
        StageCallInvocation::IdempotencyStore { params, payload } => {
            let Some(fam_deps) = deps.idempotency_store else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::IdempotencyStore,
                ))));
            };
            Box::pin(async move {
                call_idempotency_store(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::IdempotencyStore(Box::new(out)))
                    .map_err(|err| {
                        let classified = classify_idempotency_store_error(err);
                        DispatchedStageFailure {
                            disposition: classified.disposition,
                            observed_settlement: classified.observed_settlement,
                            source: classified.error,
                            recovered_wrappers: classified.recovered_wrappers,
                        }
                    })
            })
        }
        StageCallInvocation::Identity { params, payload } => {
            let Some(fam_deps) = deps.family_calls.identity else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Identity,
                ))));
            };
            Box::pin(async move {
                call_identity(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Identity(Box::new(out)))
                    .map_err(map_identity_error)
            })
        }
        StageCallInvocation::IdentityStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.identity_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::IdentityStage,
                ))));
            };
            Box::pin(async move {
                call_identity_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::IdentityStage(Box::new(out)))
                    .map_err(map_identity_stage_error)
            })
        }
        StageCallInvocation::Ingest { params, payload } => {
            let Some(fam_deps) = deps.family_calls.ingest else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Ingest,
                ))));
            };
            Box::pin(async move {
                call_ingest(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Ingest(Box::new(out)))
                    .map_err(map_ingest_error)
            })
        }
        StageCallInvocation::InstallStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.install_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::InstallStage,
                ))));
            };
            Box::pin(async move {
                call_install_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::InstallStage(Box::new(out)))
                    .map_err(map_install_stage_error)
            })
        }
        StageCallInvocation::Ipc { params, payload } => {
            let Some(fam_deps) = deps.family_calls.ipc else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Ipc,
                ))));
            };
            Box::pin(async move {
                call_ipc(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Ipc(Box::new(out)))
                    .map_err(map_ipc_error)
            })
        }
        StageCallInvocation::Kdf { params, payload } => {
            let Some(fam_deps) = deps.family_calls.kdf else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Kdf,
                ))));
            };
            Box::pin(std::future::ready(
                call_kdf(fam_deps, *params, *payload)
                    .map(|out| StageCallOutput::Kdf(Box::new(out)))
                    .map_err(map_kdf_error),
            ))
        }
        StageCallInvocation::Kem { params, payload } => {
            let Some(fam_deps) = deps.family_calls.kem else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Kem,
                ))));
            };
            Box::pin(async move {
                call_kem(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Kem(Box::new(out)))
                    .map_err(map_kem_error)
            })
        }
        StageCallInvocation::Lifecycle { params, payload } => {
            let Some(fam_deps) = deps.family_calls.lifecycle else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Lifecycle,
                ))));
            };
            Box::pin(async move {
                call_lifecycle(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Lifecycle(Box::new(out)))
                    .map_err(map_lifecycle_error)
            })
        }
        StageCallInvocation::OperatorEscalation { params, payload } => {
            let Some(fam_deps) = deps.family_calls.operator_escalation else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::OperatorEscalation,
                ))));
            };
            Box::pin(async move {
                call_operator_escalation(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::OperatorEscalation(Box::new(out)))
                    .map_err(map_operator_escalation_error)
            })
        }
        StageCallInvocation::ArtifactVerifier { .. }
        | StageCallInvocation::AtRestCipher { .. }
        | StageCallInvocation::Cas { .. }
        | StageCallInvocation::Chain { .. }
        | StageCallInvocation::ChainForms { .. }
        | StageCallInvocation::Cipher { .. }
        | StageCallInvocation::ClaimStage { .. }
        | StageCallInvocation::ClaimVerifier { .. }
        | StageCallInvocation::Clock { .. }
        | StageCallInvocation::ConsumptionStage { .. }
        | StageCallInvocation::CredentialStore { .. }
        | StageCallInvocation::Custody { .. }
        | StageCallInvocation::DeliveryStage { .. }
        | StageCallInvocation::Discovery { .. }
        | StageCallInvocation::Entropy { .. }
        | StageCallInvocation::Envelope { .. }
        | StageCallInvocation::PackageHost { .. }
        | StageCallInvocation::PairingStage { .. }
        | StageCallInvocation::Payment { .. }
        | StageCallInvocation::PlatformPaths { .. }
        | StageCallInvocation::Proof { .. }
        | StageCallInvocation::PublishStage { .. }
        | StageCallInvocation::PublisherProof { .. }
        | StageCallInvocation::Redirect { .. }
        | StageCallInvocation::ResolutionStage { .. }
        | StageCallInvocation::SeedHost { .. }
        | StageCallInvocation::SidecarStage { .. }
        | StageCallInvocation::Signature { .. }
        | StageCallInvocation::Storage { .. }
        | StageCallInvocation::Submission { .. }
        | StageCallInvocation::Transport { .. }
        | StageCallInvocation::Wallet { .. } => {
            unreachable!("dispatch_stage_f_o routed only F..=O families")
        }
    }
}
