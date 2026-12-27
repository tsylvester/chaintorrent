//! Exhaustive stage dispatch for families `PackageHost`..=`Wallet` (`16` families).

use package_host_port::call::call_package_host;
use pairing_stage_port::call::invoke_pairing_stage;
use payment_port::call::call_payment;
use platform_paths_port::call::call_platform_paths;
use proof_port::call::call_delivery_proof;
use publish_stage_port::call::call_publish_stage;
use publisher_proof_port::call::call_publisher_proof;
use redirect_port::call::call_redirect;
use resolution_stage_port::call::call_resolution_stage;
use seed_host_port::call::call_seed_host;
use sidecar_stage_port::call::call_sidecar_stage;
use signature_port::call::call_signature;
use storage_port::call::call_storage;
use submission_port::call::call_submission;
use transport_port::call::call_transport;
use wallet_port::call::call_wallet;

use crate::error::{OrchestratorFamilyIdentifier, StageId};

use super::dispatch::{DispatchedStageFuture, missing_family_deps};
use super::error_map_p_w::{
    map_package_host_error, map_pairing_stage_error, map_payment_error, map_platform_paths_error,
    map_proof_error, map_publish_stage_error, map_publisher_proof_error, map_redirect_error,
    map_resolution_stage_error, map_seed_host_error, map_sidecar_stage_error, map_signature_error,
    map_storage_error, map_submission_error, map_transport_error, map_wallet_error,
};
use super::interface::SagaExecutionPhase;
use super::interface_deps::SagaRunnerDeps;
use super::interface_io::{StageCallInvocation, StageCallOutput};

pub(super) fn dispatch_stage_p_w<'a>(
    deps: &'a SagaRunnerDeps<'a>,
    phase: SagaExecutionPhase,
    stage_id: &StageId,
    invocation: StageCallInvocation<'a>,
) -> DispatchedStageFuture<'a> {
    match invocation {
        StageCallInvocation::PackageHost { params, payload } => {
            let Some(fam_deps) = deps.family_calls.package_host else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::PackageHost,
                ))));
            };
            Box::pin(async move {
                call_package_host(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::PackageHost(Box::new(out)))
                    .map_err(map_package_host_error)
            })
        }
        StageCallInvocation::PairingStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.pairing_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::PairingStage,
                ))));
            };
            Box::pin(async move {
                invoke_pairing_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::PairingStage(Box::new(out)))
                    .map_err(map_pairing_stage_error)
            })
        }
        StageCallInvocation::Payment { params, payload } => {
            let Some(fam_deps) = deps.family_calls.payment else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Payment,
                ))));
            };
            Box::pin(async move {
                call_payment(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Payment(Box::new(out)))
                    .map_err(map_payment_error)
            })
        }
        StageCallInvocation::PlatformPaths { params, payload } => {
            let Some(fam_deps) = deps.family_calls.platform_paths else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::PlatformPaths,
                ))));
            };
            Box::pin(async move {
                call_platform_paths(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::PlatformPaths(Box::new(out)))
                    .map_err(map_platform_paths_error)
            })
        }
        StageCallInvocation::Proof { params, payload } => {
            let Some(fam_deps) = deps.family_calls.proof else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Proof,
                ))));
            };
            Box::pin(async move {
                call_delivery_proof(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Proof(Box::new(out)))
                    .map_err(map_proof_error)
            })
        }
        StageCallInvocation::PublishStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.publish_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::PublishStage,
                ))));
            };
            Box::pin(async move {
                call_publish_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::PublishStage(Box::new(out)))
                    .map_err(map_publish_stage_error)
            })
        }
        StageCallInvocation::PublisherProof { params, payload } => {
            let Some(fam_deps) = deps.family_calls.publisher_proof else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::PublisherProof,
                ))));
            };
            Box::pin(async move {
                call_publisher_proof(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::PublisherProof(Box::new(out)))
                    .map_err(map_publisher_proof_error)
            })
        }
        StageCallInvocation::Redirect { params, payload } => {
            let Some(fam_deps) = deps.family_calls.redirect else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Redirect,
                ))));
            };
            Box::pin(async move {
                call_redirect(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Redirect(Box::new(out)))
                    .map_err(map_redirect_error)
            })
        }
        StageCallInvocation::ResolutionStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.resolution_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::ResolutionStage,
                ))));
            };
            Box::pin(async move {
                call_resolution_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::ResolutionStage(Box::new(out)))
                    .map_err(map_resolution_stage_error)
            })
        }
        StageCallInvocation::SeedHost { params, payload } => {
            let Some(fam_deps) = deps.family_calls.seed_host else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::SeedHost,
                ))));
            };
            Box::pin(async move {
                call_seed_host(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::SeedHost(Box::new(out)))
                    .map_err(map_seed_host_error)
            })
        }
        StageCallInvocation::SidecarStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.sidecar_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::SidecarStage,
                ))));
            };
            Box::pin(async move {
                call_sidecar_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::SidecarStage(Box::new(out)))
                    .map_err(map_sidecar_stage_error)
            })
        }
        StageCallInvocation::Signature { params, payload } => {
            let Some(fam_deps) = deps.family_calls.signature else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Signature,
                ))));
            };
            Box::pin(async move {
                call_signature(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Signature(Box::new(out)))
                    .map_err(map_signature_error)
            })
        }
        StageCallInvocation::Storage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.storage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Storage,
                ))));
            };
            Box::pin(async move {
                call_storage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Storage(Box::new(out)))
                    .map_err(map_storage_error)
            })
        }
        StageCallInvocation::Submission { params, payload } => {
            let Some(fam_deps) = deps.family_calls.submission else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Submission,
                ))));
            };
            Box::pin(async move {
                call_submission(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Submission(Box::new(out)))
                    .map_err(map_submission_error)
            })
        }
        StageCallInvocation::Transport { params, payload } => {
            let Some(fam_deps) = deps.family_calls.transport else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Transport,
                ))));
            };
            Box::pin(async move {
                call_transport(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Transport(Box::new(out)))
                    .map_err(map_transport_error)
            })
        }
        StageCallInvocation::Wallet { params, payload } => {
            let Some(fam_deps) = deps.family_calls.wallet else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Wallet,
                ))));
            };
            Box::pin(async move {
                call_wallet(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Wallet(Box::new(out)))
                    .map_err(map_wallet_error)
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
        | StageCallInvocation::Filesystem { .. }
        | StageCallInvocation::Firewall { .. }
        | StageCallInvocation::FirstFinderStage { .. }
        | StageCallInvocation::Hashing { .. }
        | StageCallInvocation::IdempotencyStore { .. }
        | StageCallInvocation::Identity { .. }
        | StageCallInvocation::IdentityStage { .. }
        | StageCallInvocation::Ingest { .. }
        | StageCallInvocation::InstallStage { .. }
        | StageCallInvocation::Ipc { .. }
        | StageCallInvocation::Kdf { .. }
        | StageCallInvocation::Kem { .. }
        | StageCallInvocation::Lifecycle { .. }
        | StageCallInvocation::OperatorEscalation { .. } => {
            unreachable!("dispatch_stage_p_w routed only P..=W families")
        }
    }
}
