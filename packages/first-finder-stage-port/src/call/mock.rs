//! Reusable `test-support` `<Type>Overrides`, `build_<type>` owned-object builders, and exact-signature function mocks for [`super`], re-exporting consumer-contract builders and mock.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::acceptance::{
    FirstFinderStageCollaboratorSet, FirstFinderStageCollaboratorSetOverrides,
    FirstFinderStageFinalityWiring, FirstFinderStageFinalityWiringOverrides,
    FirstFinderStageInputFormBundle, FirstFinderStageInputFormBundleOverrides,
    build_first_finder_stage_collaborator_set, build_first_finder_stage_finality_wiring,
    build_first_finder_stage_input_form_bundle,
};
use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration,
    FirstFinderStageOutputForm, FirstFinderStagePlanParameters,
    FirstFinderStagePlanParametersOverrides, build_first_finder_stage_plan_parameters,
};
use crate::port::{
    FirstFinderStageCallFuture, FirstFinderStageInvocationKind, FirstFinderStageLifecycleAction,
    FirstFinderStageOutput, FirstFinderStagePortParams, FirstFinderStagePortParamsOverrides,
    FirstFinderStagePortPayloadOverrides, ForegroundCasServedOutputOverrides,
    IFirstFinderStagePort, build_first_finder_stage_port_params,
    build_first_finder_stage_port_payload, build_foreground_cas_served_output,
};

use super::interface::{
    CallFirstFinderStageFn, FirstFinderStageCallDeps, FirstFinderStageCallDepsParams,
    FirstFinderStageCallParams, FirstFinderStageCallPayload, FirstFinderStageContractDeps,
    FirstFinderStageProducerContractCase, FirstFinderStageProducerContractFn,
    FirstFinderStageProducerContractFuture, FirstFinderStageProducerContractParams,
    FirstFinderStageProducerContractPayload, FirstFinderStageProducerContractReport,
};

pub use super::mock_consumer::{
    FirstFinderStageBoundCheckCaseOverrides, FirstFinderStageConsumerContractParamsOverrides,
    FirstFinderStageConsumerContractPayloadOverrides,
    FirstFinderStageConsumerContractReportOverrides, FirstFinderStageMalformedInputCaseOverrides,
    FirstFinderStageUnacceptedFormCaseOverrides, FirstFinderStageUnacceptedInvocationOverrides,
    build_first_finder_stage_bound_check_case, build_first_finder_stage_consumer_contract_params,
    build_first_finder_stage_consumer_contract_payload,
    build_first_finder_stage_consumer_contract_report,
    build_first_finder_stage_malformed_input_case, build_first_finder_stage_unaccepted_form_case,
    build_first_finder_stage_unaccepted_invocation, mock_run_first_finder_stage_consumer_contract,
};

/// Optional field overrides for [`build_first_finder_stage_call_deps_params`].
#[derive(Default)]
pub struct FirstFinderStageCallDepsParamsOverrides {
    /// Optional replacement registered member map (defaults to an empty `BTreeMap`).
    pub members: Option<BTreeMap<FirstFinderStageIdentifier, Arc<dyn IFirstFinderStagePort>>>,
}

/// Builds valid [`FirstFinderStageCallDepsParams`], defaulting to an empty member map.
#[must_use]
pub fn build_first_finder_stage_call_deps_params(
    overrides: FirstFinderStageCallDepsParamsOverrides,
) -> FirstFinderStageCallDepsParams {
    FirstFinderStageCallDepsParams {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_first_finder_stage_call_deps`].
#[derive(Default)]
pub struct FirstFinderStageCallDepsOverrides {
    /// Optional replacement registered member map (defaults to an empty `BTreeMap`).
    pub members: Option<BTreeMap<FirstFinderStageIdentifier, Arc<dyn IFirstFinderStagePort>>>,
}

/// Builds a valid [`FirstFinderStageCallDeps`], defaulting to an empty member map.
#[must_use]
pub fn build_first_finder_stage_call_deps(
    overrides: FirstFinderStageCallDepsOverrides,
) -> FirstFinderStageCallDeps {
    let params =
        build_first_finder_stage_call_deps_params(FirstFinderStageCallDepsParamsOverrides {
            members: overrides.members,
        });
    FirstFinderStageCallDeps {
        members: params.members,
    }
}

/// Optional field overrides for [`build_first_finder_stage_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStageCallParamsOverrides {
    /// Optional replacement closed `first-finder-stage-port` member identifier.
    pub identifier: Option<FirstFinderStageIdentifier>,
    /// Optional replacement validated fixed-plan port parameters.
    pub port_params: Option<FirstFinderStagePortParams>,
}

/// Builds valid [`FirstFinderStageCallParams`] targeting `Bootstrap` with default foreground port params.
#[must_use]
pub fn build_first_finder_stage_call_params(
    overrides: FirstFinderStageCallParamsOverrides,
) -> FirstFinderStageCallParams {
    FirstFinderStageCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(FirstFinderStageIdentifier::Bootstrap),
        port_params: overrides.port_params.unwrap_or_else(|| {
            build_first_finder_stage_port_params(FirstFinderStagePortParamsOverrides::default())
        }),
    }
}

/// Exact-signature standalone function mock matching [`CallFirstFinderStageFn`], returning `Ok(ForegroundCasServed)`.
pub fn mock_call_first_finder_stage<'a>(
    _deps: &'a FirstFinderStageCallDeps,
    _params: FirstFinderStageCallParams,
    _payload: FirstFinderStageCallPayload,
) -> FirstFinderStageCallFuture<'a> {
    Box::pin(async {
        Ok(FirstFinderStageOutput::ForegroundCasServed(Box::new(
            build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default()),
        )))
    })
}

const _: CallFirstFinderStageFn = mock_call_first_finder_stage;

/// Unit overrides struct for [`build_first_finder_stage_contract_deps`] (handed `call_deps` borrow is passed ahead of `overrides`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStageContractDepsOverrides;

/// Builds a [`FirstFinderStageContractDeps`] borrowing handed `call_deps`.
#[must_use]
pub fn build_first_finder_stage_contract_deps<'a>(
    call_deps: &'a FirstFinderStageCallDeps,
    _overrides: FirstFinderStageContractDepsOverrides,
) -> FirstFinderStageContractDeps<'a> {
    FirstFinderStageContractDeps { call_deps }
}

/// Optional field overrides for [`build_first_finder_stage_producer_contract_case`].
#[derive(Default)]
pub struct FirstFinderStageProducerContractCaseOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement target bootstrap phase.
    pub target_phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement requested lifecycle action.
    pub lifecycle_action: Option<FirstFinderStageLifecycleAction>,
    /// Optional replacement validated input form bundle.
    pub input_forms: Option<FirstFinderStageInputFormBundle>,
    /// Optional replacement move-only invocation payload.
    pub payload: Option<FirstFinderStageCallPayload>,
}

/// Builds a coherent accepted [`FirstFinderStageProducerContractCase`] targeting `ForegroundCasServe` with default fresh ingest payload.
#[must_use]
pub fn build_first_finder_stage_producer_contract_case(
    overrides: FirstFinderStageProducerContractCaseOverrides,
) -> FirstFinderStageProducerContractCase {
    FirstFinderStageProducerContractCase {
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

/// Optional field overrides for [`build_first_finder_stage_producer_contract_params`] (handed `declaration` borrow is passed ahead of `overrides`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageProducerContractParamsOverrides {
    /// Optional replacement closed `first-finder-stage-port` member identifier.
    pub identifier: Option<FirstFinderStageIdentifier>,
    /// Optional replacement wired inner family collaborator selections.
    pub collaborators: Option<FirstFinderStageCollaboratorSet>,
    /// Optional replacement pre-fold saga finality wiring assertions.
    pub finality_wiring: Option<FirstFinderStageFinalityWiring>,
}

/// Builds valid [`FirstFinderStageProducerContractParams`] taking a handed borrowed [`FirstFinderStageMemberDeclaration`] ahead of `overrides`.
#[must_use]
pub fn build_first_finder_stage_producer_contract_params<'a>(
    declaration: &'a FirstFinderStageMemberDeclaration,
    overrides: FirstFinderStageProducerContractParamsOverrides,
) -> FirstFinderStageProducerContractParams<'a> {
    FirstFinderStageProducerContractParams {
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

/// Optional field overrides for [`build_first_finder_stage_producer_contract_payload`].
#[derive(Default)]
pub struct FirstFinderStageProducerContractPayloadOverrides {
    /// Optional replacement accepted producer case batch.
    pub cases: Option<Vec<FirstFinderStageProducerContractCase>>,
}

/// Builds a valid [`FirstFinderStageProducerContractPayload`] holding one default accepted foreground ingest case.
#[must_use]
pub fn build_first_finder_stage_producer_contract_payload(
    overrides: FirstFinderStageProducerContractPayloadOverrides,
) -> FirstFinderStageProducerContractPayload {
    FirstFinderStageProducerContractPayload {
        cases: overrides.cases.unwrap_or_else(|| {
            vec![build_first_finder_stage_producer_contract_case(
                FirstFinderStageProducerContractCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_first_finder_stage_producer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageProducerContractReportOverrides {
    /// Optional replacement verified member identifier.
    pub identifier: Option<FirstFinderStageIdentifier>,
    /// Optional replacement verified case count.
    pub verified_case_count: Option<usize>,
    /// Optional replacement ordered set of verified output forms.
    pub verified_output_forms: Option<BTreeSet<FirstFinderStageOutputForm>>,
    /// Optional replacement ordered set of verified invocation kinds.
    pub verified_invocation_kinds: Option<BTreeSet<FirstFinderStageInvocationKind>>,
}

/// Builds a valid [`FirstFinderStageProducerContractReport`] aligned with one verified foreground ingest `Fresh` case.
#[must_use]
pub fn build_first_finder_stage_producer_contract_report(
    overrides: FirstFinderStageProducerContractReportOverrides,
) -> FirstFinderStageProducerContractReport {
    FirstFinderStageProducerContractReport {
        identifier: overrides
            .identifier
            .unwrap_or(FirstFinderStageIdentifier::Bootstrap),
        verified_case_count: overrides.verified_case_count.unwrap_or(1_usize),
        verified_output_forms: overrides.verified_output_forms.unwrap_or_else(|| {
            let output =
                build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default());
            BTreeSet::from([output.output_form()])
        }),
        verified_invocation_kinds: overrides
            .verified_invocation_kinds
            .unwrap_or_else(|| BTreeSet::from([FirstFinderStageInvocationKind::Fresh])),
    }
}

/// Exact-signature standalone function mock matching [`FirstFinderStageProducerContractFn`], returning a default [`FirstFinderStageProducerContractReport`].
pub fn mock_run_first_finder_stage_producer_contract<'a>(
    _deps: &'a FirstFinderStageContractDeps<'a>,
    _params: FirstFinderStageProducerContractParams<'a>,
    _payload: FirstFinderStageProducerContractPayload,
) -> FirstFinderStageProducerContractFuture<'a> {
    Box::pin(async {
        Ok(build_first_finder_stage_producer_contract_report(
            FirstFinderStageProducerContractReportOverrides::default(),
        ))
    })
}

const _: FirstFinderStageProducerContractFn = mock_run_first_finder_stage_producer_contract;
