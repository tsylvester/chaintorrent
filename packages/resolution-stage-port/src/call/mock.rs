//! Reusable `test-support` owned-object builders and production-typed function mock for [`super`].

use std::collections::BTreeMap;

use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::declaration::{
    EnqueuedGrantRequestBatchOutputConstructorParamsOverrides,
    EvaluatedIndependenceHealthOutputConstructorParamsOverrides,
    PrefetchedSetMatchOutputConstructorParamsOverrides, ResolutionOperatingMode,
    ResolutionStageCallParams, ResolutionStageCallParamsOverrides, ResolutionStageIdentifier,
    ResolutionStageMemberDeclaration, ResolutionStageOperationKind, ResolutionStageOutput,
    ResolutionStageOutputForm, ResolutionStagePayload, ResolutionStagePayloadOverrides,
    ResolvedPackageOutputConstructorParamsOverrides,
    SynthesizedOutagePackumentOutputConstructorParamsOverrides,
    build_enqueued_grant_request_batch_output, build_evaluated_independence_health_output,
    build_prefetched_set_match_output, build_resolution_stage_call_params,
    build_resolution_stage_payload, build_resolved_package_output,
    build_synthesized_outage_packument_output,
};
use crate::port::{IResolutionStagePort, ResolutionStageCallFuture};

use super::interface::{
    ResolutionStageCallDeps, ResolutionStageConsumerContractParams,
    ResolutionStageConsumerMalformedCase, ResolutionStageContractCheckKind,
    ResolutionStageContractFailure, ResolutionStageContractReport,
    ResolutionStageProducerContractParams,
};

const DEFAULT_CONTRACT_FAILURE_DETAIL: &str = "resolution stage contract check failed";

/// Optional field overrides for [`build_resolution_stage_call_deps`] (empty because `members` is an injected port-handle collection taken as a handed leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionStageCallDepsOverrides {}

/// Builds a [`ResolutionStageCallDeps`] container from the handed deterministic port-handle map.
#[must_use]
pub fn build_resolution_stage_call_deps(
    members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>>,
    _overrides: ResolutionStageCallDepsOverrides,
) -> ResolutionStageCallDeps {
    ResolutionStageCallDeps { members }
}

/// Builds a valid [`ResolutionStageOutput`] matching `expected_output_form` strictly via [`crate::declaration`] and upstream `test-support` builders.
#[must_use]
pub(super) fn build_output_for_form(
    expected_output_form: ResolutionStageOutputForm,
) -> ResolutionStageOutput {
    match expected_output_form {
        ResolutionStageOutputForm::ResolvedPackageCacheOnly { .. } => {
            ResolutionStageOutput::ResolvedPackage(build_resolved_package_output(
                ResolvedPackageOutputConstructorParamsOverrides {
                    output_form: Some(expected_output_form),
                    served_without_blocking_background: Some(true),
                    decryption_authorized: Some(false),
                    marked_deployment_dead: Some(None),
                    background_grant_request_queued: Some(false),
                    background_prefetch_queued: Some(false),
                    ..Default::default()
                },
            ))
        }
        ResolutionStageOutputForm::ResolvedPackageHedged {
            non_blocking_upstream_serve,
            ..
        } => ResolutionStageOutput::ResolvedPackage(build_resolved_package_output(
            ResolvedPackageOutputConstructorParamsOverrides {
                output_form: Some(expected_output_form),
                served_without_blocking_background: Some(non_blocking_upstream_serve),
                ..Default::default()
            },
        )),
        ResolutionStageOutputForm::SynthesizedOutagePackument { .. } => {
            ResolutionStageOutput::SynthesizedOutagePackument(
                build_synthesized_outage_packument_output(
                    SynthesizedOutagePackumentOutputConstructorParamsOverrides {
                        output_form: Some(expected_output_form),
                        dist_tags_best_effort: Some(true),
                        ..Default::default()
                    },
                ),
            )
        }
        ResolutionStageOutputForm::EnqueuedGrantRequestBatch { principal_form, .. } => {
            let requester_principal = match principal_form {
                PrincipalIdFormDescriptor::EvmBytes20 => {
                    build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                        ..Default::default()
                    })
                }
                PrincipalIdFormDescriptor::ProtocolBytes64 => {
                    build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..Default::default()
                    })
                }
            };
            ResolutionStageOutput::EnqueuedGrantRequestBatch(
                build_enqueued_grant_request_batch_output(
                    EnqueuedGrantRequestBatchOutputConstructorParamsOverrides {
                        output_form: Some(expected_output_form),
                        requester_principal: Some(requester_principal),
                        ..Default::default()
                    },
                ),
            )
        }
        ResolutionStageOutputForm::PrefetchedSetMatch { .. } => {
            ResolutionStageOutput::PrefetchedSetMatch(build_prefetched_set_match_output(
                PrefetchedSetMatchOutputConstructorParamsOverrides {
                    output_form: Some(expected_output_form),
                    ..Default::default()
                },
            ))
        }
        ResolutionStageOutputForm::EvaluatedIndependenceHealth { operating_mode, .. } => {
            ResolutionStageOutput::EvaluatedIndependenceHealth(
                build_evaluated_independence_health_output(
                    EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
                        output_form: Some(expected_output_form),
                        operating_mode: Some(operating_mode),
                        ..Default::default()
                    },
                ),
            )
        }
    }
}

/// Standalone production-typed function mock implementing [`super::CallResolutionStageFn`] with identical signature and zero extra parameters, returning a valid `Ok(ResolutionStageOutput)` matching `params.port_params.expected_output_form`.
pub fn mock_call_resolution_stage<'a>(
    _deps: &'a ResolutionStageCallDeps,
    params: ResolutionStageCallParams,
    _payload: ResolutionStagePayload,
) -> ResolutionStageCallFuture<'a> {
    let output = build_output_for_form(params.port_params.expected_output_form);
    Box::pin(async move { Ok(output) })
}

/// Optional field overrides for [`build_resolution_stage_producer_contract_params`] (handed `declaration` and `deps` borrows are taken as leading parameters in field order).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionStageProducerContractParamsOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<ResolutionStageIdentifier>,
}

/// Builds a [`ResolutionStageProducerContractParams`] borrowing the handed `declaration` and `deps`.
#[must_use]
pub fn build_resolution_stage_producer_contract_params<'a>(
    declaration: &'a ResolutionStageMemberDeclaration,
    deps: &'a ResolutionStageCallDeps,
    overrides: ResolutionStageProducerContractParamsOverrides,
) -> ResolutionStageProducerContractParams<'a> {
    ResolutionStageProducerContractParams {
        member_id: overrides
            .member_id
            .unwrap_or_else(|| declaration.member_id()),
        declaration,
        deps,
    }
}

/// Optional field overrides for [`build_resolution_stage_consumer_malformed_case`].
#[derive(Default)]
pub struct ResolutionStageConsumerMalformedCaseOverrides {
    /// Optional replacement family call parameters.
    pub params: Option<ResolutionStageCallParams>,
    /// Optional replacement move-only boundary payload.
    pub payload: Option<ResolutionStagePayload>,
}

/// Builds a move-only [`ResolutionStageConsumerMalformedCase`] via [`crate::declaration`] `test-support` builders.
#[must_use]
pub fn build_resolution_stage_consumer_malformed_case(
    overrides: ResolutionStageConsumerMalformedCaseOverrides,
) -> ResolutionStageConsumerMalformedCase {
    ResolutionStageConsumerMalformedCase {
        params: overrides.params.unwrap_or_else(|| {
            build_resolution_stage_call_params(ResolutionStageCallParamsOverrides::default())
        }),
        payload: overrides.payload.unwrap_or_else(|| {
            build_resolution_stage_payload(ResolutionStagePayloadOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_resolution_stage_consumer_contract_params`] (handed `declaration` and `deps` borrows are taken as leading parameters in field order).
#[derive(Default)]
pub struct ResolutionStageConsumerContractParamsOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<ResolutionStageIdentifier>,
    /// Optional replacement optional malformed-payload case (`Some(None)` clears).
    pub malformed_payload_case: Option<Option<ResolutionStageConsumerMalformedCase>>,
}

/// Builds a move-only [`ResolutionStageConsumerContractParams`] borrowing the handed `declaration` and `deps`.
#[must_use]
pub fn build_resolution_stage_consumer_contract_params<'a>(
    declaration: &'a ResolutionStageMemberDeclaration,
    deps: &'a ResolutionStageCallDeps,
    overrides: ResolutionStageConsumerContractParamsOverrides,
) -> ResolutionStageConsumerContractParams<'a> {
    ResolutionStageConsumerContractParams {
        member_id: overrides
            .member_id
            .unwrap_or_else(|| declaration.member_id()),
        declaration,
        deps,
        malformed_payload_case: overrides.malformed_payload_case.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_resolution_stage_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionStageContractReportOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<ResolutionStageIdentifier>,
    /// Optional replacement count of verified accepted input forms.
    pub checked_accepted_forms: Option<usize>,
    /// Optional replacement count of verified refusal cases.
    pub checked_refusal_cases: Option<usize>,
    /// Optional replacement count of verified `ResumeByKey` cases.
    pub checked_resume_cases: Option<usize>,
    /// Optional replacement count of verified single-use recovery cases.
    pub checked_single_use_recovery_cases: Option<usize>,
}

/// Builds a valid [`ResolutionStageContractReport`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_stage_contract_report(
    overrides: ResolutionStageContractReportOverrides,
) -> ResolutionStageContractReport {
    ResolutionStageContractReport {
        member_id: overrides
            .member_id
            .unwrap_or(ResolutionStageIdentifier::HedgedResolution),
        checked_accepted_forms: overrides.checked_accepted_forms.unwrap_or(1_usize),
        checked_refusal_cases: overrides.checked_refusal_cases.unwrap_or(1_usize),
        checked_resume_cases: overrides.checked_resume_cases.unwrap_or(1_usize),
        checked_single_use_recovery_cases: overrides
            .checked_single_use_recovery_cases
            .unwrap_or(1_usize),
    }
}

/// Optional field overrides for [`build_resolution_stage_contract_failure`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionStageContractFailureOverrides {
    /// Optional replacement contract check category.
    pub check_kind: Option<ResolutionStageContractCheckKind>,
    /// Optional replacement active operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement active operation kind.
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Optional replacement secret-free diagnostic detail string.
    pub detail: Option<String>,
}

/// Builds a secret-free [`ResolutionStageContractFailure`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_stage_contract_failure(
    overrides: ResolutionStageContractFailureOverrides,
) -> ResolutionStageContractFailure {
    ResolutionStageContractFailure {
        check_kind: overrides
            .check_kind
            .unwrap_or(ResolutionStageContractCheckKind::AcceptedFormEmission),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(ResolutionOperatingMode::DefaultHedged),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::ResolvePackage),
        detail: overrides
            .detail
            .unwrap_or_else(|| DEFAULT_CONTRACT_FAILURE_DETAIL.to_owned()),
    }
}
