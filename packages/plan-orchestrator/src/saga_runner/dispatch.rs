//! Top-level `46`-family stage dispatch router delegating to alphabetical group modules for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::error::{OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, StageId};

use super::clock_and_custody::BoxedOpaqueError;
use super::dispatch_a_e::dispatch_stage_a_e;
use super::dispatch_f_o::dispatch_stage_f_o;
use super::dispatch_p_w::dispatch_stage_p_w;
use super::interface::{SagaExecutionPhase, SagaInternalFailureKind, SagaRunnerInternalError};
use super::interface_deps::SagaRunnerDeps;
use super::interface_io::{StageCallInvocation, StageCallOutput};

pub(super) type DispatchedStageReturn = Result<StageCallOutput, DispatchedStageFailure>;

pub(super) type DispatchedStageFuture<'a> =
    Pin<Box<dyn Future<Output = DispatchedStageReturn> + Send + 'a>>;

pub(super) struct DispatchedStageFailure {
    pub(super) disposition: OrchestratorFailureDisposition,
    pub(super) observed_settlement: Option<ObservedSettlementOutcome>,
    pub(super) source: BoxedOpaqueError,
    pub(super) recovered_wrappers: Vec<SingleUseWrapper>,
}

pub(super) fn missing_family_deps(
    phase: SagaExecutionPhase,
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
) -> DispatchedStageFailure {
    DispatchedStageFailure {
        disposition: OrchestratorFailureDisposition::PreEffectFailure,
        observed_settlement: None,
        source: Box::new(SagaRunnerInternalError {
            kind: SagaInternalFailureKind::MissingFamilyCallDeps,
            phase,
            stage_id: Some(stage_id.clone()),
            family: Some(family),
        }),
        recovered_wrappers: Vec::new(),
    }
}

pub(super) fn dispatch_stage_invocation<'a>(
    deps: &'a SagaRunnerDeps<'a>,
    phase: SagaExecutionPhase,
    stage_id: &StageId,
    invocation: StageCallInvocation<'a>,
) -> DispatchedStageFuture<'a> {
    match invocation {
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
        | StageCallInvocation::Envelope { .. } => {
            dispatch_stage_a_e(deps, phase, stage_id, invocation)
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
        | StageCallInvocation::OperatorEscalation { .. } => {
            dispatch_stage_f_o(deps, phase, stage_id, invocation)
        }
        StageCallInvocation::PackageHost { .. }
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
            dispatch_stage_p_w(deps, phase, stage_id, invocation)
        }
    }
}
