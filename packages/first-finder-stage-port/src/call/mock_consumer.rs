//! Reusable `test-support` `<Type>Overrides`, `build_<type>` owned-object builders, and exact-signature function mock for consumer-contract types in [`super`].

use crate::acceptance::{
    FirstFinderStageCollaboratorSet, FirstFinderStageCollaboratorSetOverrides,
    FirstFinderStageFinalityWiring, FirstFinderStageFinalityWiringOverrides,
    FirstFinderStageInputFormBundle, FirstFinderStageInputFormBundleOverrides,
    build_first_finder_stage_collaborator_set, build_first_finder_stage_finality_wiring,
    build_first_finder_stage_input_form_bundle,
};
use crate::declaration::{
    DeploymentBootstrapInputFormOverrides, FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase,
    FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration, FirstFinderStagePlanParameters,
    FirstFinderStagePlanParametersOverrides, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
    build_deployment_bootstrap_input_form, build_first_finder_stage_plan_parameters,
};
use crate::port::{
    FirstFinderStageLifecycleAction, FirstFinderStagePortPayloadOverrides,
    build_first_finder_stage_port_payload,
};

use super::interface::{
    FirstFinderStageBoundCheckCase, FirstFinderStageCallPayload,
    FirstFinderStageConsumerContractFn, FirstFinderStageConsumerContractFuture,
    FirstFinderStageConsumerContractParams, FirstFinderStageConsumerContractPayload,
    FirstFinderStageConsumerContractReport, FirstFinderStageContractDeps,
    FirstFinderStageMalformedInputCase, FirstFinderStageProducerContractCase,
    FirstFinderStageUnacceptedFormCase, FirstFinderStageUnacceptedInvocation,
};
use super::mock::{
    FirstFinderStageProducerContractCaseOverrides, build_first_finder_stage_producer_contract_case,
};

/// Optional field overrides for [`build_first_finder_stage_unaccepted_invocation`].
#[derive(Default)]
pub struct FirstFinderStageUnacceptedInvocationOverrides {
    /// Optional replacement target bootstrap phase.
    pub target_phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement requested lifecycle action.
    pub lifecycle_action: Option<FirstFinderStageLifecycleAction>,
    /// Optional replacement move-only invocation payload.
    pub payload: Option<FirstFinderStageCallPayload>,
}

/// Builds a valid [`FirstFinderStageUnacceptedInvocation`] targeting `ForegroundCasServe` with a default fresh payload.
#[must_use]
pub fn build_first_finder_stage_unaccepted_invocation(
    overrides: FirstFinderStageUnacceptedInvocationOverrides,
) -> FirstFinderStageUnacceptedInvocation {
    FirstFinderStageUnacceptedInvocation {
        target_phase: overrides
            .target_phase
            .unwrap_or(FirstFinderBootstrapPhase::ForegroundCasServe),
        lifecycle_action: overrides
            .lifecycle_action
            .unwrap_or(FirstFinderStageLifecycleAction::Execute),
        payload: overrides.payload.unwrap_or_else(|| {
            build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_first_finder_stage_unaccepted_form_case`].
#[derive(Default)]
pub struct FirstFinderStageUnacceptedFormCaseOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement stage input form bundle.
    pub input_forms: Option<FirstFinderStageInputFormBundle>,
    /// Optional replacement collaborator selection override (`Some(None)` clears).
    pub collaborators_override: Option<Option<FirstFinderStageCollaboratorSet>>,
    /// Optional replacement finality wiring override (`Some(None)` clears).
    pub finality_wiring_override: Option<Option<FirstFinderStageFinalityWiring>>,
    /// Optional replacement runtime invocation (`Some(None)` clears).
    pub runtime_invocation: Option<Option<FirstFinderStageUnacceptedInvocation>>,
}

/// Builds a valid [`FirstFinderStageUnacceptedFormCase`] whose default bootstrap origin conflicts with plan parameters (`DirectOnMiss` vs `ExplicitPublisherDependencyClosure`).
#[must_use]
pub fn build_first_finder_stage_unaccepted_form_case(
    overrides: FirstFinderStageUnacceptedFormCaseOverrides,
) -> FirstFinderStageUnacceptedFormCase {
    FirstFinderStageUnacceptedFormCase {
        plan_parameters: overrides.plan_parameters.unwrap_or_else(|| {
            build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides::default(),
            )
        }),
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
                deployment_bootstrap: Some(build_deployment_bootstrap_input_form(
                    DeploymentBootstrapInputFormOverrides {
                        origin: Some(
                            FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
                        ),
                        ..DeploymentBootstrapInputFormOverrides::default()
                    },
                )),
                ..FirstFinderStageInputFormBundleOverrides::default()
            })
        }),
        collaborators_override: overrides.collaborators_override.unwrap_or(None),
        finality_wiring_override: overrides.finality_wiring_override.unwrap_or(None),
        runtime_invocation: overrides.runtime_invocation.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_first_finder_stage_bound_check_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageBoundCheckCaseOverrides {
    /// Optional replacement at-bound stage plan parameters.
    pub at_bound_plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement at-bound input form bundle.
    pub at_bound_input_forms: Option<FirstFinderStageInputFormBundle>,
    /// Optional replacement just-outside-bound stage plan parameters.
    pub out_of_bound_plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement just-outside-bound input form bundle.
    pub out_of_bound_input_forms: Option<FirstFinderStageInputFormBundle>,
}

/// Builds a valid [`FirstFinderStageBoundCheckCase`] pairing `MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES` at-bound descriptors with a 1-byte-outside verified-slice ceiling pair.
#[must_use]
pub fn build_first_finder_stage_bound_check_case(
    overrides: FirstFinderStageBoundCheckCaseOverrides,
) -> FirstFinderStageBoundCheckCase {
    FirstFinderStageBoundCheckCase {
        at_bound_plan_parameters: overrides.at_bound_plan_parameters.unwrap_or_else(|| {
            build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides::default(),
            )
        }),
        at_bound_input_forms: overrides.at_bound_input_forms.unwrap_or_else(|| {
            build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides::default(),
            )
        }),
        out_of_bound_plan_parameters: overrides.out_of_bound_plan_parameters.unwrap_or_else(|| {
            build_first_finder_stage_plan_parameters(FirstFinderStagePlanParametersOverrides {
                max_verified_slice_bytes: Some(
                    MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES.saturating_sub(1_usize),
                ),
                ..FirstFinderStagePlanParametersOverrides::default()
            })
        }),
        out_of_bound_input_forms: overrides.out_of_bound_input_forms.unwrap_or_else(|| {
            build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_first_finder_stage_malformed_input_case`].
#[derive(Default)]
pub struct FirstFinderStageMalformedInputCaseOverrides {
    /// Optional replacement admitted stage plan parameters.
    pub plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement target bootstrap phase.
    pub target_phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement requested lifecycle action.
    pub lifecycle_action: Option<FirstFinderStageLifecycleAction>,
    /// Optional replacement accepted input form bundle.
    pub input_forms: Option<FirstFinderStageInputFormBundle>,
    /// Optional replacement move-only invocation payload.
    pub payload: Option<FirstFinderStageCallPayload>,
}

/// Builds a valid [`FirstFinderStageMalformedInputCase`] under canonical accepted forms.
#[must_use]
pub fn build_first_finder_stage_malformed_input_case(
    overrides: FirstFinderStageMalformedInputCaseOverrides,
) -> FirstFinderStageMalformedInputCase {
    FirstFinderStageMalformedInputCase {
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
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides::default(),
            )
        }),
        payload: overrides.payload.unwrap_or_else(|| {
            build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_first_finder_stage_consumer_contract_params`] (handed `declaration` borrow is passed ahead of `overrides`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageConsumerContractParamsOverrides {
    /// Optional replacement closed `first-finder-stage-port` member identifier.
    pub identifier: Option<FirstFinderStageIdentifier>,
    /// Optional replacement wired inner family collaborator selections.
    pub collaborators: Option<FirstFinderStageCollaboratorSet>,
    /// Optional replacement pre-fold saga finality wiring assertions.
    pub finality_wiring: Option<FirstFinderStageFinalityWiring>,
}

/// Builds valid [`FirstFinderStageConsumerContractParams`] taking a handed borrowed [`FirstFinderStageMemberDeclaration`] ahead of `overrides`.
#[must_use]
pub fn build_first_finder_stage_consumer_contract_params<'a>(
    declaration: &'a FirstFinderStageMemberDeclaration,
    overrides: FirstFinderStageConsumerContractParamsOverrides,
) -> FirstFinderStageConsumerContractParams<'a> {
    FirstFinderStageConsumerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(FirstFinderStageIdentifier::Bootstrap),
        declaration,
        collaborators: overrides.collaborators.unwrap_or_else(|| {
            build_first_finder_stage_collaborator_set(
                FirstFinderStageCollaboratorSetOverrides::default(),
            )
        }),
        finality_wiring: overrides.finality_wiring.unwrap_or_else(|| {
            build_first_finder_stage_finality_wiring(
                FirstFinderStageFinalityWiringOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_first_finder_stage_consumer_contract_payload`].
#[derive(Default)]
pub struct FirstFinderStageConsumerContractPayloadOverrides {
    /// Optional replacement accepted case batch.
    pub accepted_cases: Option<Vec<FirstFinderStageProducerContractCase>>,
    /// Optional replacement unaccepted-form case batch.
    pub unaccepted_form_cases: Option<Vec<FirstFinderStageUnacceptedFormCase>>,
    /// Optional replacement declared-bound pair batch.
    pub boundary_bound_cases: Option<Vec<FirstFinderStageBoundCheckCase>>,
    /// Optional replacement malformed-value case batch.
    pub malformed_value_cases: Option<Vec<FirstFinderStageMalformedInputCase>>,
}

/// Builds a valid [`FirstFinderStageConsumerContractPayload`] holding one default case in each of the four consumer-contract sections.
#[must_use]
pub fn build_first_finder_stage_consumer_contract_payload(
    overrides: FirstFinderStageConsumerContractPayloadOverrides,
) -> FirstFinderStageConsumerContractPayload {
    FirstFinderStageConsumerContractPayload {
        accepted_cases: overrides.accepted_cases.unwrap_or_else(|| {
            vec![build_first_finder_stage_producer_contract_case(
                FirstFinderStageProducerContractCaseOverrides::default(),
            )]
        }),
        unaccepted_form_cases: overrides.unaccepted_form_cases.unwrap_or_else(|| {
            vec![build_first_finder_stage_unaccepted_form_case(
                FirstFinderStageUnacceptedFormCaseOverrides::default(),
            )]
        }),
        boundary_bound_cases: overrides.boundary_bound_cases.unwrap_or_else(|| {
            vec![build_first_finder_stage_bound_check_case(
                FirstFinderStageBoundCheckCaseOverrides::default(),
            )]
        }),
        malformed_value_cases: overrides.malformed_value_cases.unwrap_or_else(|| {
            vec![build_first_finder_stage_malformed_input_case(
                FirstFinderStageMalformedInputCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_first_finder_stage_consumer_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStageConsumerContractReportOverrides {
    /// Optional replacement verified member identifier.
    pub identifier: Option<FirstFinderStageIdentifier>,
    /// Optional replacement verified accepted case count.
    pub verified_accepted_count: Option<usize>,
    /// Optional replacement verified unaccepted-form case count.
    pub verified_unaccepted_count: Option<usize>,
    /// Optional replacement verified runtime unaccepted-form case count.
    pub verified_runtime_unaccepted_count: Option<usize>,
    /// Optional replacement verified declared-bound pair count.
    pub verified_bound_pair_count: Option<usize>,
    /// Optional replacement verified malformed-value case count.
    pub verified_malformed_count: Option<usize>,
    /// Optional replacement verified single-use recovery count.
    pub verified_single_use_recovery_count: Option<usize>,
}

/// Builds a valid [`FirstFinderStageConsumerContractReport`] aligned with one verified case per consumer-contract category.
#[must_use]
pub fn build_first_finder_stage_consumer_contract_report(
    overrides: FirstFinderStageConsumerContractReportOverrides,
) -> FirstFinderStageConsumerContractReport {
    FirstFinderStageConsumerContractReport {
        identifier: overrides
            .identifier
            .unwrap_or(FirstFinderStageIdentifier::Bootstrap),
        verified_accepted_count: overrides.verified_accepted_count.unwrap_or(1_usize),
        verified_unaccepted_count: overrides.verified_unaccepted_count.unwrap_or(1_usize),
        verified_runtime_unaccepted_count: overrides
            .verified_runtime_unaccepted_count
            .unwrap_or(0_usize),
        verified_bound_pair_count: overrides.verified_bound_pair_count.unwrap_or(1_usize),
        verified_malformed_count: overrides.verified_malformed_count.unwrap_or(1_usize),
        verified_single_use_recovery_count: overrides
            .verified_single_use_recovery_count
            .unwrap_or(0_usize),
    }
}

/// Exact-signature standalone function mock matching [`FirstFinderStageConsumerContractFn`], returning a default [`FirstFinderStageConsumerContractReport`].
pub fn mock_run_first_finder_stage_consumer_contract<'a>(
    _deps: &'a FirstFinderStageContractDeps<'a>,
    _params: FirstFinderStageConsumerContractParams<'a>,
    _payload: FirstFinderStageConsumerContractPayload,
) -> FirstFinderStageConsumerContractFuture<'a> {
    Box::pin(async {
        Ok(build_first_finder_stage_consumer_contract_report(
            FirstFinderStageConsumerContractReportOverrides::default(),
        ))
    })
}

const _: FirstFinderStageConsumerContractFn = mock_run_first_finder_stage_consumer_contract;
