//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and exact-signature function mocks for [`super`] (zero closed-enum builders, zero `port_substitute`, zero options bags or call-recording state).

use std::collections::BTreeMap;

use crate::acceptance::{
    AdmitInstallStageCompositionFn, InstallStageAcceptancePlanParams,
    admit_install_stage_composition, build_install_stage_acceptance_plan_params,
};
use crate::declaration::{InstallStageIdentifier, InstallStageMemberDeclaration};
use crate::error::{InstallStageRefusalDetail, UnconsumedInstallStageInputs};
use crate::port::{
    IInstallStagePort, InstallStageCallFuture, InstallStagePortPayload, build_install_stage_output,
};

use super::interface::{
    InstallStageCallDeps, InstallStageCallParams, InstallStageRegisteredMember,
};
use super::interface_contract::{
    InstallStageConsumerAcceptedCase, InstallStageConsumerContractParams,
    InstallStageConsumerContractPayload, InstallStageConsumerRefusalCase,
    InstallStageContractFuture, InstallStageContractReport, InstallStageProducerContractCase,
    InstallStageProducerContractParams, InstallStageProducerContractPayload,
};
use super::mock_cases::{
    canonical_consumer_accepted_cases, canonical_consumer_refusal_cases,
    canonical_producer_contract_cases, default_admitted_clean_install_payload,
    default_consumer_refusal_case,
};

/// Builds a valid [`InstallStageRegisteredMember`] from handed static declaration and port borrows.
#[must_use]
pub fn build_install_stage_registered_member<'a>(
    declaration: &'a InstallStageMemberDeclaration,
    port: &'a dyn IInstallStagePort,
) -> InstallStageRegisteredMember<'a> {
    InstallStageRegisteredMember { declaration, port }
}

/// Optional field overrides for [`build_install_stage_call_deps`].
#[derive(Default)]
pub struct InstallStageCallDepsOverrides<'a> {
    /// Optional replacement registered member map.
    pub members: Option<BTreeMap<InstallStageIdentifier, InstallStageRegisteredMember<'a>>>,
    /// Optional replacement receipt acceptance function.
    pub admit_composition: Option<AdmitInstallStageCompositionFn>,
}

/// Builds a valid [`InstallStageCallDeps`] registering [`InstallStageIdentifier::Coordinator`] with the handed declaration and port and defaulting `admit_composition` to [`admit_install_stage_composition`].
#[must_use]
pub fn build_install_stage_call_deps<'a>(
    declaration: &'a InstallStageMemberDeclaration,
    port: &'a dyn IInstallStagePort,
    overrides: InstallStageCallDepsOverrides<'a>,
) -> InstallStageCallDeps<'a> {
    let members = overrides.members.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        let _ = map.insert(
            InstallStageIdentifier::Coordinator,
            build_install_stage_registered_member(declaration, port),
        );
        map
    });
    InstallStageCallDeps {
        members,
        admit_composition: overrides
            .admit_composition
            .unwrap_or(admit_install_stage_composition),
    }
}

/// Optional field overrides for [`build_install_stage_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageCallParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<InstallStageIdentifier>,
    /// Optional replacement admitted acceptance plan parameters.
    pub acceptance_plan_params: Option<InstallStageAcceptancePlanParams>,
}

/// Builds valid [`InstallStageCallParams`] targeting [`InstallStageIdentifier::Coordinator`].
#[must_use]
pub fn build_install_stage_call_params(
    overrides: InstallStageCallParamsOverrides,
) -> InstallStageCallParams {
    InstallStageCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(InstallStageIdentifier::Coordinator),
        acceptance_plan_params: overrides
            .acceptance_plan_params
            .unwrap_or_else(|| build_install_stage_acceptance_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_install_stage_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageContractReportOverrides {
    /// Optional replacement verified accepted-case count.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement verified refusal-case count.
    pub refusal_cases_verified: Option<usize>,
}

/// Builds a valid [`InstallStageContractReport`] (`accepted_cases_verified: 1`, `refusal_cases_verified: 0`).
#[must_use]
pub fn build_install_stage_contract_report(
    overrides: InstallStageContractReportOverrides,
) -> InstallStageContractReport {
    InstallStageContractReport {
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1_usize),
        refusal_cases_verified: overrides.refusal_cases_verified.unwrap_or(0_usize),
    }
}

/// Optional field overrides for [`build_install_stage_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageProducerContractParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<InstallStageIdentifier>,
}

/// Builds valid [`InstallStageProducerContractParams`] targeting [`InstallStageIdentifier::Coordinator`].
#[must_use]
pub fn build_install_stage_producer_contract_params(
    overrides: InstallStageProducerContractParamsOverrides,
) -> InstallStageProducerContractParams {
    InstallStageProducerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(InstallStageIdentifier::Coordinator),
    }
}

/// Optional field overrides for [`build_install_stage_producer_contract_case`].
#[derive(Default)]
pub struct InstallStageProducerContractCaseOverrides {
    /// Optional replacement admitted acceptance plan parameters.
    pub acceptance_plan_params: Option<InstallStageAcceptancePlanParams>,
    /// Optional replacement move-only `Fresh` invocation payload.
    pub payload: Option<InstallStagePortPayload>,
}

/// Builds a valid admitted [`InstallStageProducerContractCase`] for a `FullNetworked` `CleanInstall`.
#[must_use]
pub fn build_install_stage_producer_contract_case(
    overrides: InstallStageProducerContractCaseOverrides,
) -> InstallStageProducerContractCase {
    InstallStageProducerContractCase {
        acceptance_plan_params: overrides
            .acceptance_plan_params
            .unwrap_or_else(|| build_install_stage_acceptance_plan_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(default_admitted_clean_install_payload),
    }
}

/// Optional field overrides for [`build_install_stage_producer_contract_payload`].
#[derive(Default)]
pub struct InstallStageProducerContractPayloadOverrides {
    /// Optional replacement accepted producer-contract case list.
    pub cases: Option<Vec<InstallStageProducerContractCase>>,
}

/// Builds a valid [`InstallStageProducerContractPayload`] covering all seven operations, both entry surfaces, all four control surfaces, and `FullNetworked` plus `CacheOnly`.
#[must_use]
pub fn build_install_stage_producer_contract_payload(
    overrides: InstallStageProducerContractPayloadOverrides,
) -> InstallStageProducerContractPayload {
    InstallStageProducerContractPayload {
        cases: overrides
            .cases
            .unwrap_or_else(canonical_producer_contract_cases),
    }
}

/// Optional field overrides for [`build_install_stage_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageConsumerContractParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<InstallStageIdentifier>,
}

/// Builds valid [`InstallStageConsumerContractParams`] targeting [`InstallStageIdentifier::Coordinator`].
#[must_use]
pub fn build_install_stage_consumer_contract_params(
    overrides: InstallStageConsumerContractParamsOverrides,
) -> InstallStageConsumerContractParams {
    InstallStageConsumerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(InstallStageIdentifier::Coordinator),
    }
}

/// Optional field overrides for [`build_install_stage_consumer_accepted_case`].
#[derive(Default)]
pub struct InstallStageConsumerAcceptedCaseOverrides {
    /// Optional replacement admitted acceptance plan parameters.
    pub acceptance_plan_params: Option<InstallStageAcceptancePlanParams>,
    /// Optional replacement move-only invocation payload.
    pub payload: Option<InstallStagePortPayload>,
}

/// Builds a valid admitted [`InstallStageConsumerAcceptedCase`] for a `FullNetworked` `CleanInstall`.
#[must_use]
pub fn build_install_stage_consumer_accepted_case(
    overrides: InstallStageConsumerAcceptedCaseOverrides,
) -> InstallStageConsumerAcceptedCase {
    InstallStageConsumerAcceptedCase {
        acceptance_plan_params: overrides
            .acceptance_plan_params
            .unwrap_or_else(|| build_install_stage_acceptance_plan_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(default_admitted_clean_install_payload),
    }
}

/// Optional field overrides for [`build_install_stage_consumer_refusal_case`].
#[derive(Default)]
pub struct InstallStageConsumerRefusalCaseOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<InstallStageIdentifier>,
    /// Optional replacement acceptance plan parameters.
    pub acceptance_plan_params: Option<InstallStageAcceptancePlanParams>,
    /// Optional replacement move-only refusal payload.
    pub payload: Option<InstallStagePortPayload>,
    /// Optional replacement expected refusal detail (`Some(None)` expects opaque member source, `Some(Some(detail))` expects family detail).
    pub expected_refusal_detail: Option<Option<InstallStageRefusalDetail>>,
    /// Optional replacement expected recovered unconsumed single-use inputs.
    pub expected_unconsumed_inputs: Option<UnconsumedInstallStageInputs>,
}

/// Builds a valid [`InstallStageConsumerRefusalCase`] refusing an unaccepted `ArtifactBundle` platform mismatch and verifying intact `OnboardingSecret` move recovery.
#[must_use]
pub fn build_install_stage_consumer_refusal_case(
    overrides: InstallStageConsumerRefusalCaseOverrides,
) -> InstallStageConsumerRefusalCase {
    let base = default_consumer_refusal_case();
    InstallStageConsumerRefusalCase {
        identifier: overrides.identifier.unwrap_or(base.identifier),
        acceptance_plan_params: overrides
            .acceptance_plan_params
            .unwrap_or(base.acceptance_plan_params),
        payload: overrides.payload.unwrap_or(base.payload),
        expected_refusal_detail: overrides
            .expected_refusal_detail
            .unwrap_or(base.expected_refusal_detail),
        expected_unconsumed_inputs: overrides
            .expected_unconsumed_inputs
            .unwrap_or(base.expected_unconsumed_inputs),
    }
}

/// Optional field overrides for [`build_install_stage_consumer_contract_payload`].
#[derive(Default)]
pub struct InstallStageConsumerContractPayloadOverrides {
    /// Optional replacement accepted at-bound consumer case list.
    pub accepted_cases: Option<Vec<InstallStageConsumerAcceptedCase>>,
    /// Optional replacement refusal consumer case list.
    pub refusal_cases: Option<Vec<InstallStageConsumerRefusalCase>>,
}

/// Builds a valid [`InstallStageConsumerContractPayload`] covering at-bound accepted cases plus unaccepted descriptor, wrapper-form mismatch, `CacheOnly` secret, and out-of-bound runtime payload refusal cases.
#[must_use]
pub fn build_install_stage_consumer_contract_payload(
    overrides: InstallStageConsumerContractPayloadOverrides,
) -> InstallStageConsumerContractPayload {
    InstallStageConsumerContractPayload {
        accepted_cases: overrides
            .accepted_cases
            .unwrap_or_else(canonical_consumer_accepted_cases),
        refusal_cases: overrides
            .refusal_cases
            .unwrap_or_else(canonical_consumer_refusal_cases),
    }
}

/// Production-typed function mock matching [`super::CallInstallStageFn`] with zero extra parameters, option bags, or call-recording state.
pub fn mock_call_install_stage<'a>(
    _deps: &'a InstallStageCallDeps<'a>,
    _params: InstallStageCallParams,
    _payload: InstallStagePortPayload,
) -> InstallStageCallFuture<'a> {
    Box::pin(std::future::ready(Ok(build_install_stage_output(
        Default::default(),
    ))))
}

/// Production-typed function mock matching [`super::RunInstallStageProducerContractFn`] with zero extra parameters, option bags, or call-recording state.
pub fn mock_run_install_stage_producer_contract<'a>(
    _deps: &'a InstallStageCallDeps<'a>,
    _params: InstallStageProducerContractParams,
    _payload: InstallStageProducerContractPayload,
) -> InstallStageContractFuture<'a> {
    Box::pin(std::future::ready(Ok(build_install_stage_contract_report(
        Default::default(),
    ))))
}

/// Production-typed function mock matching [`super::RunInstallStageConsumerContractFn`] with zero extra parameters, option bags, or call-recording state.
pub fn mock_run_install_stage_consumer_contract<'a>(
    _deps: &'a InstallStageCallDeps<'a>,
    _params: InstallStageConsumerContractParams,
    _payload: InstallStageConsumerContractPayload,
) -> InstallStageContractFuture<'a> {
    Box::pin(std::future::ready(Ok(build_install_stage_contract_report(
        Default::default(),
    ))))
}
