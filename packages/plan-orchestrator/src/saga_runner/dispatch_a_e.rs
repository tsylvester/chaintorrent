//! Exhaustive stage dispatch for families `ArtifactVerifier`..=`Envelope` (`16` families).

use artifact_verifier_port::call::call_artifact_verifier;
use at_rest_cipher_port::call::call_at_rest_cipher;
use cas_port::call::call_cas;
use chain_forms_port::call::call_chain_forms;
use chain_port::call::call_chain;
use cipher_port::call::call_cipher;
use claim_stage_port::call::call_claim_stage;
use claim_verifier_port::call::call_claim_verifier;
use clock_port::call::{read_clock, wait_clock_retry};
use consumption_stage_port::call::call_consumption_stage;
use credential_store_port::call::call_credential_store;
use custody_port::call::call_custody;
use delivery_stage_port::call::call_delivery_stage;
use discovery_port::call::call_discovery;
use entropy_port::call::call_entropy;
use envelope_port::call::call_envelope;

use crate::error::{OrchestratorFamilyIdentifier, StageId};

use super::clock_and_custody::classify_at_rest_cipher_error;
use super::dispatch::{DispatchedStageFailure, DispatchedStageFuture, missing_family_deps};
use super::error_map_a_e::{
    map_artifact_verifier_error, map_cas_error, map_chain_error, map_chain_forms_error,
    map_cipher_error, map_claim_stage_error, map_claim_verifier_error, map_clock_error,
    map_consumption_stage_error, map_credential_store_error, map_custody_error,
    map_delivery_stage_error, map_discovery_error, map_entropy_error, map_envelope_error,
};
use super::interface::SagaExecutionPhase;
use super::interface_deps::SagaRunnerDeps;
use super::interface_io::{StageCallInvocation, StageCallOutput};

pub(super) fn dispatch_stage_a_e<'a>(
    deps: &'a SagaRunnerDeps<'a>,
    phase: SagaExecutionPhase,
    stage_id: &StageId,
    invocation: StageCallInvocation<'a>,
) -> DispatchedStageFuture<'a> {
    match invocation {
        StageCallInvocation::ArtifactVerifier { params, payload } => {
            let Some(fam_deps) = deps.family_calls.artifact_verifier else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::ArtifactVerifier,
                ))));
            };
            Box::pin(async move {
                call_artifact_verifier(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::ArtifactVerifier(Box::new(out)))
                    .map_err(map_artifact_verifier_error)
            })
        }
        StageCallInvocation::AtRestCipher { params, payload } => {
            let Some(fam_deps) = deps.at_rest_cipher else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::AtRestCipher,
                ))));
            };
            Box::pin(async move {
                call_at_rest_cipher(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::AtRestCipher(Box::new(out)))
                    .map_err(|err| {
                        let classified = classify_at_rest_cipher_error(err);
                        DispatchedStageFailure {
                            disposition: classified.disposition,
                            observed_settlement: classified.observed_settlement,
                            source: classified.error,
                            recovered_wrappers: classified.recovered_wrapper.into_iter().collect(),
                        }
                    })
            })
        }
        StageCallInvocation::Cas { params, payload } => {
            let Some(fam_deps) = deps.family_calls.cas else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Cas,
                ))));
            };
            Box::pin(async move {
                call_cas(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Cas(Box::new(out)))
                    .map_err(map_cas_error)
            })
        }
        StageCallInvocation::Chain { params, payload } => {
            let Some(fam_deps) = deps.family_calls.chain else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Chain,
                ))));
            };
            Box::pin(async move {
                call_chain(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Chain(Box::new(out)))
                    .map_err(map_chain_error)
            })
        }
        StageCallInvocation::ChainForms { params, payload } => {
            let Some(fam_deps) = deps.family_calls.chain_forms else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::ChainForms,
                ))));
            };
            Box::pin(std::future::ready(
                call_chain_forms(fam_deps, *params, *payload)
                    .map(|out| StageCallOutput::ChainForms(Box::new(out)))
                    .map_err(map_chain_forms_error),
            ))
        }
        StageCallInvocation::Cipher { params, payload } => {
            let Some(fam_deps) = deps.family_calls.cipher else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Cipher,
                ))));
            };
            Box::pin(std::future::ready(
                call_cipher(fam_deps, *params, *payload)
                    .map(|out| StageCallOutput::Cipher(Box::new(out)))
                    .map_err(map_cipher_error),
            ))
        }
        StageCallInvocation::ClaimStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.claim_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::ClaimStage,
                ))));
            };
            Box::pin(async move {
                call_claim_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::ClaimStage(Box::new(out)))
                    .map_err(map_claim_stage_error)
            })
        }
        StageCallInvocation::ClaimVerifier { params, payload } => {
            let Some(fam_deps) = deps.family_calls.claim_verifier else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::ClaimVerifier,
                ))));
            };
            Box::pin(async move {
                call_claim_verifier(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::ClaimVerifier(Box::new(out)))
                    .map_err(map_claim_verifier_error)
            })
        }
        StageCallInvocation::Clock { params, payload } => {
            if params.plan_params.requested_form.is_read() {
                Box::pin(std::future::ready(
                    read_clock(deps.clock, *params, *payload)
                        .map(|out| StageCallOutput::Clock(Box::new(out)))
                        .map_err(map_clock_error),
                ))
            } else {
                Box::pin(async move {
                    wait_clock_retry(deps.clock, *params, *payload)
                        .await
                        .map(|out| StageCallOutput::Clock(Box::new(out)))
                        .map_err(map_clock_error)
                })
            }
        }
        StageCallInvocation::ConsumptionStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.consumption_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::ConsumptionStage,
                ))));
            };
            Box::pin(async move {
                call_consumption_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::ConsumptionStage(Box::new(out)))
                    .map_err(map_consumption_stage_error)
            })
        }
        StageCallInvocation::CredentialStore { params, payload } => {
            let Some(fam_deps) = deps.family_calls.credential_store else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::CredentialStore,
                ))));
            };
            Box::pin(async move {
                call_credential_store(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::CredentialStore(Box::new(out)))
                    .map_err(map_credential_store_error)
            })
        }
        StageCallInvocation::Custody { params, payload } => {
            let Some(fam_deps) = deps.family_calls.custody else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Custody,
                ))));
            };
            Box::pin(async move {
                call_custody(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Custody(Box::new(out)))
                    .map_err(map_custody_error)
            })
        }
        StageCallInvocation::DeliveryStage { params, payload } => {
            let Some(fam_deps) = deps.family_calls.delivery_stage else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::DeliveryStage,
                ))));
            };
            Box::pin(async move {
                call_delivery_stage(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::DeliveryStage(Box::new(out)))
                    .map_err(map_delivery_stage_error)
            })
        }
        StageCallInvocation::Discovery { params, payload } => {
            let Some(fam_deps) = deps.family_calls.discovery else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Discovery,
                ))));
            };
            Box::pin(async move {
                call_discovery(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Discovery(Box::new(out)))
                    .map_err(map_discovery_error)
            })
        }
        StageCallInvocation::Entropy { params, payload } => {
            let Some(fam_deps) = deps.family_calls.entropy else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Entropy,
                ))));
            };
            Box::pin(async move {
                call_entropy(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Entropy(Box::new(out)))
                    .map_err(map_entropy_error)
            })
        }
        StageCallInvocation::Envelope { params, payload } => {
            let Some(fam_deps) = deps.family_calls.envelope else {
                return Box::pin(std::future::ready(Err(missing_family_deps(
                    phase,
                    stage_id,
                    OrchestratorFamilyIdentifier::Envelope,
                ))));
            };
            Box::pin(async move {
                call_envelope(fam_deps, *params, *payload)
                    .await
                    .map(|out| StageCallOutput::Envelope(Box::new(out)))
                    .map_err(map_envelope_error)
            })
        }
        StageCallInvocation::Filesystem { .. }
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
        | StageCallInvocation::OperatorEscalation { .. }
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
            unreachable!("dispatch_stage_a_e routed only A..=E families")
        }
    }
}
