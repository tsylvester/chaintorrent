//! Reusable `test-support` builders for execution context, single-use recovery, resume inputs, and call payloads.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementOutcome,
    SettlementOutcomeRecordVersion, build_execution_stage_idempotency_key, build_fencing_token,
    build_input_fingerprint,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentProduct, build_signed_intent_product,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageOperationKind,
};
use super::interface_envelopes::{
    ResolutionStageCallParams, ResolutionStageExecutionContext,
    ResolutionStageExecutionContextConstructorParams, ResolutionStageFreshInput,
    ResolutionStageInvocationEnvelope, ResolutionStagePayload, ResolutionStagePortParams,
    ResolutionStageResumeInput, ResolutionStageUnconsumedSignedIntentsParams,
    ResolutionStageUnconsumedSingleUseInputs, ResolutionStageUnconsumedSingleUseInputsParams,
    ResolutionStageUnconsumedSingleUseInputsParts,
};
use super::interface_forms_and_policies::{
    ResolutionStageInputForm, ResolutionStageOutputForm, ResolutionStagePlanParameters,
};
use super::mock::{
    ResolutionStagePlanParametersConstructorParamsOverrides, build_resolution_stage_plan_parameters,
};
use super::mock_inputs::{
    ResolvePackageInputOverrides, build_resolve_package_input, default_hedged_resolve_input_form,
};

const fn default_hedged_resolve_output_form() -> ResolutionStageOutputForm {
    ResolutionStageOutputForm::ResolvedPackageHedged {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        non_blocking_upstream_serve: true,
    }
}

/// Optional field overrides for [`build_resolution_stage_execution_context_constructor_params`] and [`build_resolution_stage_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionStageExecutionContextConstructorParamsOverrides {
    /// Optional replacement operation kind.
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Optional replacement execution stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement optional fencing token.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement input fingerprint.
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement settlement outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Builds valid [`ResolutionStageExecutionContextConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_stage_execution_context_constructor_params(
    overrides: ResolutionStageExecutionContextConstructorParamsOverrides,
) -> ResolutionStageExecutionContextConstructorParams {
    ResolutionStageExecutionContextConstructorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::ResolvePackage),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
    }
}

/// Builds a validated [`ResolutionStageExecutionContext`] via [`ResolutionStageExecutionContext::try_new`].
#[must_use]
pub fn build_resolution_stage_execution_context(
    overrides: ResolutionStageExecutionContextConstructorParamsOverrides,
) -> ResolutionStageExecutionContext {
    ResolutionStageExecutionContext::try_new(
        build_resolution_stage_execution_context_constructor_params(overrides),
    )
    .expect("built ResolutionStageExecutionContextConstructorParams satisfy context invariants")
}

/// Optional field overrides for [`build_resolution_stage_unconsumed_signed_intents_params`].
#[derive(Debug, Default)]
pub struct ResolutionStageUnconsumedSignedIntentsParamsOverrides {
    /// Optional replacement move-only signed intent products.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Builds valid [`ResolutionStageUnconsumedSignedIntentsParams`] using upstream signed-intent builders.
#[must_use]
pub fn build_resolution_stage_unconsumed_signed_intents_params(
    overrides: ResolutionStageUnconsumedSignedIntentsParamsOverrides,
) -> ResolutionStageUnconsumedSignedIntentsParams {
    ResolutionStageUnconsumedSignedIntentsParams {
        signed_intents: overrides.signed_intents.unwrap_or_else(|| {
            vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_resolution_stage_unconsumed_single_use_inputs_params`] and [`build_resolution_stage_unconsumed_single_use_inputs`].
#[derive(Debug, Default)]
pub struct ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
    /// Optional replacement move-only signed intent products.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
    /// Optional replacement move-only generic single-use wrappers.
    pub extra_single_use: Option<Vec<SingleUseWrapper>>,
}

/// Builds valid [`ResolutionStageUnconsumedSingleUseInputsParams`] using upstream single-use builders.
#[must_use]
pub fn build_resolution_stage_unconsumed_single_use_inputs_params(
    overrides: ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
) -> ResolutionStageUnconsumedSingleUseInputsParams {
    ResolutionStageUnconsumedSingleUseInputsParams {
        signed_intents: overrides.signed_intents.unwrap_or_else(|| {
            vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )]
        }),
        extra_single_use: overrides.extra_single_use.unwrap_or_else(|| {
            vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Builds a [`ResolutionStageUnconsumedSingleUseInputs`] via [`ResolutionStageUnconsumedSingleUseInputs::from_parts`].
#[must_use]
pub fn build_resolution_stage_unconsumed_single_use_inputs(
    overrides: ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
) -> ResolutionStageUnconsumedSingleUseInputs {
    ResolutionStageUnconsumedSingleUseInputs::from_parts(
        build_resolution_stage_unconsumed_single_use_inputs_params(overrides),
    )
}

/// Optional field overrides for [`build_resolution_stage_unconsumed_single_use_inputs_parts`].
#[derive(Debug, Default)]
pub struct ResolutionStageUnconsumedSingleUseInputsPartsOverrides {
    /// Optional replacement move-only signed intent products.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
    /// Optional replacement move-only generic single-use wrappers.
    pub extra_single_use: Option<Vec<SingleUseWrapper>>,
}

/// Builds valid [`ResolutionStageUnconsumedSingleUseInputsParts`] using upstream single-use builders.
#[must_use]
pub fn build_resolution_stage_unconsumed_single_use_inputs_parts(
    overrides: ResolutionStageUnconsumedSingleUseInputsPartsOverrides,
) -> ResolutionStageUnconsumedSingleUseInputsParts {
    ResolutionStageUnconsumedSingleUseInputsParts {
        signed_intents: overrides.signed_intents.unwrap_or_else(|| {
            vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )]
        }),
        extra_single_use: overrides.extra_single_use.unwrap_or_else(|| {
            vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_resolution_stage_resume_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionStageResumeInputOverrides {
    /// Optional replacement operation kind.
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Optional replacement input form descriptor.
    pub input_form: Option<ResolutionStageInputForm>,
    /// Optional replacement expected fencing token.
    pub expected_fencing_token: Option<FencingToken>,
    /// Optional replacement optional observed settlement outcome.
    pub recorded_settlement: Option<Option<ObservedSettlementOutcome>>,
}

/// Builds a valid [`ResolutionStageResumeInput`] using upstream `idempotency_primitives` builders.
#[must_use]
pub fn build_resolution_stage_resume_input(
    overrides: ResolutionStageResumeInputOverrides,
) -> ResolutionStageResumeInput {
    ResolutionStageResumeInput {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
        input_form: overrides.input_form.unwrap_or(
            ResolutionStageInputForm::EnqueueGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
            },
        ),
        expected_fencing_token: overrides.expected_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        recorded_settlement: overrides.recorded_settlement.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_resolution_stage_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionStagePortParamsOverrides {
    /// Optional replacement validated plan parameters.
    pub plan_parameters: Option<ResolutionStagePlanParameters>,
    /// Optional replacement accepted input form descriptor.
    pub accepted_input_form: Option<ResolutionStageInputForm>,
    /// Optional replacement expected output form descriptor.
    pub expected_output_form: Option<ResolutionStageOutputForm>,
}

/// Builds a valid [`ResolutionStagePortParams`].
#[must_use]
pub fn build_resolution_stage_port_params(
    overrides: ResolutionStagePortParamsOverrides,
) -> ResolutionStagePortParams {
    ResolutionStagePortParams {
        plan_parameters: overrides.plan_parameters.unwrap_or_else(|| {
            build_resolution_stage_plan_parameters(
                ResolutionStagePlanParametersConstructorParamsOverrides::default(),
            )
        }),
        accepted_input_form: overrides
            .accepted_input_form
            .unwrap_or_else(default_hedged_resolve_input_form),
        expected_output_form: overrides
            .expected_output_form
            .unwrap_or_else(default_hedged_resolve_output_form),
    }
}

/// Optional field overrides for [`build_resolution_stage_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionStageCallParamsOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<ResolutionStageIdentifier>,
    /// Optional replacement port parameters.
    pub port_params: Option<ResolutionStagePortParams>,
}

/// Builds a valid [`ResolutionStageCallParams`].
#[must_use]
pub fn build_resolution_stage_call_params(
    overrides: ResolutionStageCallParamsOverrides,
) -> ResolutionStageCallParams {
    ResolutionStageCallParams {
        member_id: overrides
            .member_id
            .unwrap_or(ResolutionStageIdentifier::HedgedResolution),
        port_params: overrides
            .port_params
            .unwrap_or_else(|| build_resolution_stage_port_params(Default::default())),
    }
}

/// Optional field overrides for [`build_resolution_stage_payload`].
#[derive(Debug, Default)]
pub struct ResolutionStagePayloadOverrides {
    /// Optional replacement validated execution context.
    pub execution_context: Option<ResolutionStageExecutionContext>,
    /// Optional replacement invocation envelope.
    pub envelope: Option<ResolutionStageInvocationEnvelope>,
}

/// Builds a valid [`ResolutionStagePayload`].
#[must_use]
pub fn build_resolution_stage_payload(
    overrides: ResolutionStagePayloadOverrides,
) -> ResolutionStagePayload {
    ResolutionStagePayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            ResolutionStageInvocationEnvelope::Fresh(Box::new(
                ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
                    ResolvePackageInputOverrides::default(),
                )),
            ))
        }),
    }
}
