//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`FirstFinderStagePortParams`], [`FirstFinderStageResumeByKeyInput`], and [`FirstFinderStagePortPayload`] in [`super`], re-exporting slot-input and output builders.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, InputFingerprint, build_execution_stage_idempotency_key,
};

use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderCheckpointKind, FirstFinderStagePlanParameters,
    FirstFinderStagePlanParametersOverrides, build_first_finder_stage_plan_parameters,
};

use super::interface::{
    FirstFinderStageFreshInput, FirstFinderStageInvocationEnvelope,
    FirstFinderStageLifecycleAction, FirstFinderStagePortParams,
    FirstFinderStagePortParamsConstructorParams, FirstFinderStagePortPayload,
    FirstFinderStagePortPayloadParams, FirstFinderStagePortPayloadParts,
    FirstFinderStageResumeByKeyInput, FirstFinderStageResumeByKeyInputParams,
    FirstFinderValidatedPhaseAction, FirstFinderValidatedPortParams,
};
pub use super::mock_escrow::{
    EscrowKemAndDeliveryInputConstructorParamsOverrides, EscrowKemAndDeliveryInputOverrides,
    EscrowKemAndDeliveryInputPartsOverrides, build_escrow_kem_and_delivery_input,
    build_escrow_kem_and_delivery_input_constructor_params,
    build_escrow_kem_and_delivery_input_parts,
};
pub use super::mock_inputs::{
    DeploymentBootstrapInputConstructorParamsOverrides, DeploymentBootstrapInputOverrides,
    DeploymentBootstrapInputPartsOverrides, ForegroundIngestInputConstructorParamsOverrides,
    ForegroundIngestInputOverrides, build_deployment_bootstrap_input,
    build_deployment_bootstrap_input_constructor_params, build_deployment_bootstrap_input_parts,
    build_foreground_ingest_input, build_foreground_ingest_input_constructor_params,
};
pub use super::mock_outputs::{
    BootstrapCheckpointRecordedOutputConstructorParamsOverrides,
    BootstrapCheckpointRecordedOutputOverrides, BootstrapCompletedOutputConstructorParamsOverrides,
    BootstrapCompletedOutputOverrides, FirstFinderValidatedCheckpointRecordedOutputParamsOverrides,
    ForegroundCasServedOutputConstructorParamsOverrides, ForegroundCasServedOutputOverrides,
    build_bootstrap_checkpoint_recorded_output,
    build_bootstrap_checkpoint_recorded_output_constructor_params,
    build_bootstrap_completed_output, build_bootstrap_completed_output_constructor_params,
    build_first_finder_validated_checkpoint_recorded_output_params,
    build_foreground_cas_served_output, build_foreground_cas_served_output_constructor_params,
};
pub use super::mock_registration_and_durable::{
    FirstFinderDurableBootstrapInputConstructorParamsOverrides,
    FirstFinderDurableBootstrapInputOverrides, FirstFinderDurableBootstrapInputPartsOverrides,
    RegistrationAndSeedingInputConstructorParamsOverrides, RegistrationAndSeedingInputOverrides,
    RegistrationAndSeedingInputPartsOverrides, build_first_finder_durable_bootstrap_input,
    build_first_finder_durable_bootstrap_input_constructor_params,
    build_first_finder_durable_bootstrap_input_parts, build_registration_and_seeding_input,
    build_registration_and_seeding_input_constructor_params,
    build_registration_and_seeding_input_parts,
};

/// Optional field overrides for [`build_first_finder_validated_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderValidatedPortParamsOverrides {
    /// Optional replacement validated plan parameters.
    pub plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement validated phase-action pairing.
    pub phase_action: Option<FirstFinderValidatedPhaseAction>,
}

/// Builds valid [`FirstFinderValidatedPortParams`].
#[must_use]
pub fn build_first_finder_validated_port_params(
    overrides: FirstFinderValidatedPortParamsOverrides,
) -> FirstFinderValidatedPortParams {
    FirstFinderValidatedPortParams {
        plan_parameters: overrides.plan_parameters.unwrap_or_else(|| {
            build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides::default(),
            )
        }),
        phase_action: overrides
            .phase_action
            .unwrap_or(FirstFinderValidatedPhaseAction::Execute {
                target_phase: FirstFinderBootstrapPhase::ForegroundCasServe,
            }),
    }
}

/// Optional field overrides for [`build_first_finder_stage_port_params_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStagePortParamsConstructorParamsOverrides {
    /// Optional replacement validated plan parameters.
    pub plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement target bootstrap phase.
    pub target_phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement lifecycle action.
    pub lifecycle_action: Option<FirstFinderStageLifecycleAction>,
}

/// Optional field overrides for [`build_first_finder_stage_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStagePortParamsOverrides {
    /// Optional replacement validated plan parameters.
    pub plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement target bootstrap phase.
    pub target_phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement lifecycle action.
    pub lifecycle_action: Option<FirstFinderStageLifecycleAction>,
}

/// Builds valid [`FirstFinderStagePortParamsConstructorParams`].
#[must_use]
pub fn build_first_finder_stage_port_params_constructor_params(
    overrides: FirstFinderStagePortParamsConstructorParamsOverrides,
) -> FirstFinderStagePortParamsConstructorParams {
    FirstFinderStagePortParamsConstructorParams {
        plan_parameters: overrides.plan_parameters.unwrap_or_else(|| {
            build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides::default(),
            )
        }),
        target_phase: overrides
            .target_phase
            .unwrap_or(FirstFinderBootstrapPhase::ForegroundCasServe),
        lifecycle_action: overrides
            .lifecycle_action
            .unwrap_or(FirstFinderStageLifecycleAction::Execute),
    }
}

/// Builds a real validated [`FirstFinderStagePortParams`] via [`FirstFinderStagePortParams::try_new`].
#[must_use]
pub fn build_first_finder_stage_port_params(
    overrides: FirstFinderStagePortParamsOverrides,
) -> FirstFinderStagePortParams {
    FirstFinderStagePortParams::try_new(build_first_finder_stage_port_params_constructor_params(
        FirstFinderStagePortParamsConstructorParamsOverrides {
            plan_parameters: overrides.plan_parameters,
            target_phase: overrides.target_phase,
            lifecycle_action: overrides.lifecycle_action,
        },
    ))
    .expect("built FirstFinderStagePortParamsConstructorParams satisfy phase finality invariants")
}

/// Optional field overrides for [`build_first_finder_stage_resume_by_key_input_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStageResumeByKeyInputParamsOverrides {
    /// Optional replacement optional replacement lease fencing token.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement optional expected input fingerprint.
    pub expected_input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement optional last observed checkpoint kind.
    pub last_observed_checkpoint: Option<Option<FirstFinderCheckpointKind>>,
}

/// Optional field overrides for [`build_first_finder_stage_resume_by_key_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStageResumeByKeyInputOverrides {
    /// Optional replacement optional replacement lease fencing token.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement optional expected input fingerprint.
    pub expected_input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement optional last observed checkpoint kind.
    pub last_observed_checkpoint: Option<Option<FirstFinderCheckpointKind>>,
}

/// Builds valid [`FirstFinderStageResumeByKeyInputParams`].
#[must_use]
pub fn build_first_finder_stage_resume_by_key_input_params(
    overrides: FirstFinderStageResumeByKeyInputParamsOverrides,
) -> FirstFinderStageResumeByKeyInputParams {
    FirstFinderStageResumeByKeyInputParams {
        fencing_token: overrides.fencing_token.unwrap_or(None),
        expected_input_fingerprint: overrides.expected_input_fingerprint.unwrap_or(None),
        last_observed_checkpoint: overrides.last_observed_checkpoint.unwrap_or(None),
    }
}

/// Builds a real validated [`FirstFinderStageResumeByKeyInput`] via [`FirstFinderStageResumeByKeyInput::from_validated`].
#[must_use]
pub fn build_first_finder_stage_resume_by_key_input(
    overrides: FirstFinderStageResumeByKeyInputOverrides,
) -> FirstFinderStageResumeByKeyInput {
    FirstFinderStageResumeByKeyInput::from_validated(
        build_first_finder_stage_resume_by_key_input_params(
            FirstFinderStageResumeByKeyInputParamsOverrides {
                fencing_token: overrides.fencing_token,
                expected_input_fingerprint: overrides.expected_input_fingerprint,
                last_observed_checkpoint: overrides.last_observed_checkpoint,
            },
        ),
    )
}

/// Optional field overrides for [`build_first_finder_stage_port_payload_params`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderStagePortPayloadParamsOverrides {
    /// Optional replacement narrowed execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement move-only invocation envelope.
    pub envelope: Option<FirstFinderStageInvocationEnvelope>,
}

/// Optional field overrides for [`build_first_finder_stage_port_payload`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderStagePortPayloadOverrides {
    /// Optional replacement narrowed execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement move-only invocation envelope.
    pub envelope: Option<FirstFinderStageInvocationEnvelope>,
}

/// Optional field overrides for [`build_first_finder_stage_port_payload_parts`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderStagePortPayloadPartsOverrides {
    /// Optional replacement narrowed execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement move-only invocation envelope.
    pub envelope: Option<FirstFinderStageInvocationEnvelope>,
}

/// Builds valid [`FirstFinderStagePortPayloadParams`].
#[must_use]
pub fn build_first_finder_stage_port_payload_params(
    overrides: FirstFinderStagePortPayloadParamsOverrides,
) -> FirstFinderStagePortPayloadParams {
    FirstFinderStagePortPayloadParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            FirstFinderStageInvocationEnvelope::Fresh(FirstFinderStageFreshInput::ForegroundIngest(
                Box::new(build_foreground_ingest_input(
                    ForegroundIngestInputOverrides::default(),
                )),
            ))
        }),
    }
}

/// Builds a real validated [`FirstFinderStagePortPayload`] via [`FirstFinderStagePortPayload::from_validated`].
#[must_use]
pub fn build_first_finder_stage_port_payload(
    overrides: FirstFinderStagePortPayloadOverrides,
) -> FirstFinderStagePortPayload {
    FirstFinderStagePortPayload::from_validated(build_first_finder_stage_port_payload_params(
        FirstFinderStagePortPayloadParamsOverrides {
            idempotency_key: overrides.idempotency_key,
            envelope: overrides.envelope,
        },
    ))
}

/// Builds valid [`FirstFinderStagePortPayloadParts`].
#[must_use]
pub fn build_first_finder_stage_port_payload_parts(
    overrides: FirstFinderStagePortPayloadPartsOverrides,
) -> FirstFinderStagePortPayloadParts {
    let params =
        build_first_finder_stage_port_payload_params(FirstFinderStagePortPayloadParamsOverrides {
            idempotency_key: overrides.idempotency_key,
            envelope: overrides.envelope,
        });
    FirstFinderStagePortPayloadParts {
        idempotency_key: params.idempotency_key,
        envelope: params.envelope,
    }
}
