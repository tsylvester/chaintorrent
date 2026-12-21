//! Reusable `test-support` builders (`*Overrides` and `build_*`) for [`super`] structs.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{
    IngestIdentifier, IngestInputFormBundleOverrides, IngestInputSlot, IngestMemberDeclaration,
    IngestOperationKind, IngestOutputFormBundleOverrides, IngestStagePlanParams,
    IngestStagePlanParamsOverrides, UpstreamTarballProductConstructorParamsOverrides,
    build_ingest_input_form_bundle, build_ingest_output_form_bundle,
    build_ingest_stage_plan_params, build_upstream_tarball_product,
};

use super::interface::{
    IngestInput, IngestInputFormDescriptor, IngestInvocationEnvelope, IngestOutputFormDescriptor,
    IngestPortParams, IngestPortPayload, PortValidationIntoIngestErrorParams,
    ValidateIngestInvocationParams, ValidatedIngestInvocation,
};

/// Optional field overrides for [`build_ingest_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestPortParamsOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<IngestStagePlanParams>,
}

/// Builds valid [`IngestPortParams`] matching the default [`crate::declaration::IngestStagePlanParams`].
#[must_use]
pub fn build_ingest_port_params(overrides: IngestPortParamsOverrides) -> IngestPortParams {
    IngestPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_ingest_stage_plan_params(IngestStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_ingest_port_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestPortPayloadOverrides {
    /// Optional replacement run- and stage-scoped idempotency key.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement read-only invocation envelope.
    pub envelope: Option<IngestInvocationEnvelope>,
}

/// Builds a valid [`IngestPortPayload`] carrying a `StageExecution` key and a fresh tarball fetch request product.
#[must_use]
pub fn build_ingest_port_payload(overrides: IngestPortPayloadOverrides) -> IngestPortPayload {
    IngestPortPayload {
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(
                build_upstream_tarball_product(
                    UpstreamTarballProductConstructorParamsOverrides::default(),
                ),
            ))
        }),
    }
}

/// Optional field overrides for [`build_validate_ingest_invocation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateIngestInvocationParamsOverrides {
    /// Optional replacement port call parameters.
    pub port_params: Option<IngestPortParams>,
}

/// Builds valid [`ValidateIngestInvocationParams`] taking the borrowed `declaration` ahead of `overrides`.
#[must_use]
pub fn build_validate_ingest_invocation_params<'a>(
    declaration: &'a IngestMemberDeclaration,
    overrides: ValidateIngestInvocationParamsOverrides,
) -> ValidateIngestInvocationParams<'a> {
    ValidateIngestInvocationParams {
        declaration,
        port_params: overrides
            .port_params
            .unwrap_or_else(|| build_ingest_port_params(IngestPortParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_validated_ingest_invocation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedIngestInvocationOverrides {
    /// Optional replacement admitted execution idempotency key.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement verified pre-decode input form descriptor.
    pub input_form: Option<IngestInputFormDescriptor>,
    /// Optional replacement expected output form descriptor.
    pub expected_output_form: Option<IngestOutputFormDescriptor>,
}

/// Builds a valid [`ValidatedIngestInvocation`] aligned with default tarball fetch plan parameters.
#[must_use]
pub fn build_validated_ingest_invocation(
    overrides: ValidatedIngestInvocationOverrides,
) -> ValidatedIngestInvocation {
    ValidatedIngestInvocation {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input_form: overrides.input_form.unwrap_or_else(|| {
            IngestInputFormDescriptor::TarballFetch(
                build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default())
                    .tarball_fetch,
            )
        }),
        expected_output_form: overrides.expected_output_form.unwrap_or_else(|| {
            IngestOutputFormDescriptor::VerifiedTarball(
                build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default())
                    .verified_tarball,
            )
        }),
    }
}

/// Optional field overrides for [`build_port_validation_into_ingest_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PortValidationIntoIngestErrorParamsOverrides {
    /// Optional replacement upstream ingest source identifier.
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement ingest operation kind.
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement move-only unconsumed single-use input map.
    pub unconsumed_single_use_inputs: Option<BTreeMap<IngestInputSlot, SingleUseWrapper>>,
}

/// Builds valid [`PortValidationIntoIngestErrorParams`] with default `Npm` fetch metadata and an empty single-use input map.
#[must_use]
pub fn build_port_validation_into_ingest_error_params(
    overrides: PortValidationIntoIngestErrorParamsOverrides,
) -> PortValidationIntoIngestErrorParams {
    PortValidationIntoIngestErrorParams {
        source_id: overrides.source_id.unwrap_or(IngestIdentifier::Npm),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IngestOperationKind::FetchUpstreamTarball),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}
