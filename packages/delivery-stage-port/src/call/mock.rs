//! Reusable `#[cfg(any(test, feature = "test-support"))]` `<Type>Overrides`, `build_<type>` owned-object builders, and exact-signature function mocks for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::acceptance::{
    DeliveryStageInputForms, DeliveryStagePlanParams, build_delivery_stage_input_forms,
    build_delivery_stage_plan_params,
};
use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageMemberDeclaration,
    DeliveryStageOperationKind, build_mint_delivery_form,
};
use crate::port::{
    DeliveryStageOutput, DeliveryStagePortParams, DeliveryStagePortPayload, IDeliveryStagePort,
    build_delivery_stage_port_params, build_delivery_stage_port_payload,
    build_mint_delivery_output,
};

use super::interface::{
    DeliveryStageCallDeps, DeliveryStageCallFuture, DeliveryStageCallParams,
    DeliveryStageConsumerContractFuture, DeliveryStageConsumerContractParams,
    DeliveryStageConsumerContractPayload, DeliveryStageConsumerContractSuccessReturn,
    DeliveryStageConsumerRefusedFormCase, DeliveryStageConsumerValueRefusalCase,
    DeliveryStageContractDeps, DeliveryStageProducerCase, DeliveryStageProducerContractFuture,
    DeliveryStageProducerContractParams, DeliveryStageProducerContractPayload,
    DeliveryStageProducerContractSuccessReturn,
};

/// Optional field overrides for [`build_delivery_stage_call_deps`].
#[derive(Default)]
pub struct DeliveryStageCallDepsOverrides {
    /// Optional replacement registered port-member map (defaults to an empty `BTreeMap`).
    pub members: Option<BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>>,
}

/// Builds a [`DeliveryStageCallDeps`] collaborator map, defaulting to an empty `BTreeMap`.
#[must_use]
pub fn build_delivery_stage_call_deps(
    overrides: DeliveryStageCallDepsOverrides,
) -> DeliveryStageCallDeps {
    DeliveryStageCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_delivery_stage_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStageCallParamsOverrides {
    /// Optional replacement closed delivery-stage member identifier.
    pub identifier: Option<DeliveryStageIdentifier>,
    /// Optional replacement fixed-plan delivery-stage port parameters.
    pub port_params: Option<DeliveryStagePortParams>,
}

/// Builds a valid [`DeliveryStageCallParams`] targeting `SettlementDelivery` with default `Mint` port parameters.
#[must_use]
pub fn build_delivery_stage_call_params(
    overrides: DeliveryStageCallParamsOverrides,
) -> DeliveryStageCallParams {
    DeliveryStageCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(DeliveryStageIdentifier::SettlementDelivery),
        port_params: overrides
            .port_params
            .unwrap_or_else(|| build_delivery_stage_port_params(Default::default())),
    }
}

/// Production-typed function mock matching [`super::DeliveryStageCallFn`], resolving directly to `Ok(DeliveryStageOutput::Mint(...))`.
pub fn mock_call_delivery_stage<'a>(
    _deps: &'a DeliveryStageCallDeps,
    _params: DeliveryStageCallParams,
    _payload: DeliveryStagePortPayload,
) -> DeliveryStageCallFuture<'a> {
    Box::pin(async {
        Ok(DeliveryStageOutput::Mint(Box::new(
            build_mint_delivery_output(Default::default()),
        )))
    })
}

/// Unit overrides struct for [`build_delivery_stage_contract_deps`] (handed `call_deps` borrow is passed ahead of overrides).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStageContractDepsOverrides;

/// Builds a [`DeliveryStageContractDeps`] borrowing handed `call_deps`.
#[must_use]
pub fn build_delivery_stage_contract_deps<'a>(
    call_deps: &'a DeliveryStageCallDeps,
    _overrides: DeliveryStageContractDepsOverrides,
) -> DeliveryStageContractDeps<'a> {
    DeliveryStageContractDeps { call_deps }
}

/// Optional field overrides for [`build_delivery_stage_producer_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageProducerCaseOverrides {
    /// Optional replacement plan-level acceptance parameters.
    pub plan_params: Option<DeliveryStagePlanParams>,
    /// Optional replacement fixed-plan runtime port parameters.
    pub port_params: Option<DeliveryStagePortParams>,
    /// Optional replacement move-only invocation payload.
    pub payload: Option<DeliveryStagePortPayload>,
}

/// Builds a coherent `Fresh` `Mint` [`DeliveryStageProducerCase`].
#[must_use]
pub fn build_delivery_stage_producer_case(
    overrides: DeliveryStageProducerCaseOverrides,
) -> DeliveryStageProducerCase {
    DeliveryStageProducerCase {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_delivery_stage_plan_params(Default::default())),
        port_params: overrides
            .port_params
            .unwrap_or_else(|| build_delivery_stage_port_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_delivery_stage_port_payload(Default::default())),
    }
}

/// Unit overrides struct for [`build_delivery_stage_producer_contract_params`] (handed `declaration` borrow is passed ahead of overrides).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStageProducerContractParamsOverrides;

/// Builds a [`DeliveryStageProducerContractParams`] borrowing handed `declaration`.
#[must_use]
pub fn build_delivery_stage_producer_contract_params<'a>(
    declaration: &'a DeliveryStageMemberDeclaration,
    _overrides: DeliveryStageProducerContractParamsOverrides,
) -> DeliveryStageProducerContractParams<'a> {
    DeliveryStageProducerContractParams { declaration }
}

/// Optional field overrides for [`build_delivery_stage_producer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageProducerContractPayloadOverrides {
    /// Optional replacement producer-case vector.
    pub cases: Option<Vec<DeliveryStageProducerCase>>,
}

/// Builds a valid [`DeliveryStageProducerContractPayload`] holding one default `Mint` producer case.
#[must_use]
pub fn build_delivery_stage_producer_contract_payload(
    overrides: DeliveryStageProducerContractPayloadOverrides,
) -> DeliveryStageProducerContractPayload {
    DeliveryStageProducerContractPayload {
        cases: overrides
            .cases
            .unwrap_or_else(|| vec![build_delivery_stage_producer_case(Default::default())]),
    }
}

/// Optional field overrides for [`build_delivery_stage_producer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageProducerContractSuccessReturnOverrides {
    /// Optional replacement total verified case count.
    pub cases_verified: Option<usize>,
    /// Optional replacement verified `Fresh` case count.
    pub fresh_cases_verified: Option<usize>,
    /// Optional replacement verified `ResumeByKey` case count.
    pub resume_cases_verified: Option<usize>,
    /// Optional replacement ordered set of verified form descriptors.
    pub verified_forms: Option<BTreeSet<DeliveryStageFormDescriptor>>,
    /// Optional replacement ordered set of verified operation kinds.
    pub verified_operations: Option<BTreeSet<DeliveryStageOperationKind>>,
}

/// Builds a valid [`DeliveryStageProducerContractSuccessReturn`] aligned with one verified `Mint` `Fresh` case.
#[must_use]
pub fn build_delivery_stage_producer_contract_success_return(
    overrides: DeliveryStageProducerContractSuccessReturnOverrides,
) -> DeliveryStageProducerContractSuccessReturn {
    DeliveryStageProducerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
        fresh_cases_verified: overrides.fresh_cases_verified.unwrap_or(1),
        resume_cases_verified: overrides.resume_cases_verified.unwrap_or(0),
        verified_forms: overrides.verified_forms.unwrap_or_else(|| {
            BTreeSet::from([DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(
                Default::default(),
            ))])
        }),
        verified_operations: overrides
            .verified_operations
            .unwrap_or_else(|| BTreeSet::from([DeliveryStageOperationKind::Mint])),
    }
}

/// Exact-signature function mock matching [`super::DeliveryStageProducerContractFn`].
pub fn mock_run_delivery_stage_producer_contract<'a>(
    _deps: &'a DeliveryStageContractDeps<'a>,
    _params: DeliveryStageProducerContractParams<'a>,
    _payload: DeliveryStageProducerContractPayload,
) -> DeliveryStageProducerContractFuture<'a> {
    Box::pin(async {
        Ok(build_delivery_stage_producer_contract_success_return(
            Default::default(),
        ))
    })
}

/// Optional field overrides for [`build_delivery_stage_consumer_refused_form_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageConsumerRefusedFormCaseOverrides {
    /// Optional replacement plan-level parameters.
    pub plan_params: Option<DeliveryStagePlanParams>,
    /// Optional replacement input-slot form descriptors.
    pub input_forms: Option<DeliveryStageInputForms>,
    /// Optional replacement runtime port parameters (`Some(None)` clears).
    pub port_params: Option<Option<DeliveryStagePortParams>>,
    /// Optional replacement move-only runtime payload (`Some(None)` clears).
    pub runtime_payload: Option<Option<DeliveryStagePortPayload>>,
    /// Optional replacement `CD-08` entitlement-scope grant refusal expectation flag.
    pub expect_entitlement_scope_grant_refusal: Option<bool>,
}

/// Builds a valid [`DeliveryStageConsumerRefusedFormCase`] defaulting to an acceptance-only refused-form probe.
#[must_use]
pub fn build_delivery_stage_consumer_refused_form_case(
    overrides: DeliveryStageConsumerRefusedFormCaseOverrides,
) -> DeliveryStageConsumerRefusedFormCase {
    DeliveryStageConsumerRefusedFormCase {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_delivery_stage_plan_params(Default::default())),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_delivery_stage_input_forms(Default::default())),
        port_params: overrides.port_params.unwrap_or(None),
        runtime_payload: overrides.runtime_payload.unwrap_or(None),
        expect_entitlement_scope_grant_refusal: overrides
            .expect_entitlement_scope_grant_refusal
            .unwrap_or(false),
    }
}

/// Optional field overrides for [`build_delivery_stage_consumer_value_refusal_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageConsumerValueRefusalCaseOverrides {
    /// Optional replacement plan-level acceptance parameters.
    pub plan_params: Option<DeliveryStagePlanParams>,
    /// Optional replacement fixed-plan runtime port parameters.
    pub port_params: Option<DeliveryStagePortParams>,
    /// Optional replacement move-only `Fresh` payload.
    pub payload: Option<DeliveryStagePortPayload>,
}

/// Builds a valid [`DeliveryStageConsumerValueRefusalCase`] aligned with default `Mint` forms.
#[must_use]
pub fn build_delivery_stage_consumer_value_refusal_case(
    overrides: DeliveryStageConsumerValueRefusalCaseOverrides,
) -> DeliveryStageConsumerValueRefusalCase {
    DeliveryStageConsumerValueRefusalCase {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_delivery_stage_plan_params(Default::default())),
        port_params: overrides
            .port_params
            .unwrap_or_else(|| build_delivery_stage_port_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_delivery_stage_port_payload(Default::default())),
    }
}

/// Unit overrides struct for [`build_delivery_stage_consumer_contract_params`] (handed `declaration` borrow is passed ahead of overrides).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStageConsumerContractParamsOverrides;

/// Builds a [`DeliveryStageConsumerContractParams`] borrowing handed `declaration`.
#[must_use]
pub fn build_delivery_stage_consumer_contract_params<'a>(
    declaration: &'a DeliveryStageMemberDeclaration,
    _overrides: DeliveryStageConsumerContractParamsOverrides,
) -> DeliveryStageConsumerContractParams<'a> {
    DeliveryStageConsumerContractParams { declaration }
}

/// Optional field overrides for [`build_delivery_stage_consumer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageConsumerContractPayloadOverrides {
    /// Optional replacement accepted-form cases.
    pub accepted_cases: Option<Vec<DeliveryStageProducerCase>>,
    /// Optional replacement boundary-admitted cases.
    pub bound_admitted_cases: Option<Vec<DeliveryStageProducerCase>>,
    /// Optional replacement refused-form cases.
    pub refused_form_cases: Option<Vec<DeliveryStageConsumerRefusedFormCase>>,
    /// Optional replacement malformed-encoding / invalid-value refusal cases.
    pub value_refusal_cases: Option<Vec<DeliveryStageConsumerValueRefusalCase>>,
}

/// Builds a non-empty [`DeliveryStageConsumerContractPayload`] populating all four contract sections.
#[must_use]
pub fn build_delivery_stage_consumer_contract_payload(
    overrides: DeliveryStageConsumerContractPayloadOverrides,
) -> DeliveryStageConsumerContractPayload {
    DeliveryStageConsumerContractPayload {
        accepted_cases: overrides
            .accepted_cases
            .unwrap_or_else(|| vec![build_delivery_stage_producer_case(Default::default())]),
        bound_admitted_cases: overrides
            .bound_admitted_cases
            .unwrap_or_else(|| vec![build_delivery_stage_producer_case(Default::default())]),
        refused_form_cases: overrides.refused_form_cases.unwrap_or_else(|| {
            vec![build_delivery_stage_consumer_refused_form_case(
                Default::default(),
            )]
        }),
        value_refusal_cases: overrides.value_refusal_cases.unwrap_or_else(|| {
            vec![build_delivery_stage_consumer_value_refusal_case(
                Default::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_delivery_stage_consumer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageConsumerContractSuccessReturnOverrides {
    /// Optional replacement accepted-case verified count.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement boundary-admitted verified count.
    pub bound_admitted_cases_verified: Option<usize>,
    /// Optional replacement refused-form verified count.
    pub refused_form_cases_verified: Option<usize>,
    /// Optional replacement runtime refused-form verified count.
    pub runtime_refused_form_cases_verified: Option<usize>,
    /// Optional replacement value-refusal verified count.
    pub value_refusal_cases_verified: Option<usize>,
    /// Optional replacement single-use recovery verified count.
    pub single_use_recoveries_verified: Option<usize>,
    /// Optional replacement ordered set of verified form descriptors.
    pub verified_forms: Option<BTreeSet<DeliveryStageFormDescriptor>>,
    /// Optional replacement ordered set of verified operation kinds.
    pub verified_operations: Option<BTreeSet<DeliveryStageOperationKind>>,
}

/// Builds a valid [`DeliveryStageConsumerContractSuccessReturn`] aligned with default consumer verification counts.
#[must_use]
pub fn build_delivery_stage_consumer_contract_success_return(
    overrides: DeliveryStageConsumerContractSuccessReturnOverrides,
) -> DeliveryStageConsumerContractSuccessReturn {
    DeliveryStageConsumerContractSuccessReturn {
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1),
        bound_admitted_cases_verified: overrides.bound_admitted_cases_verified.unwrap_or(1),
        refused_form_cases_verified: overrides.refused_form_cases_verified.unwrap_or(1),
        runtime_refused_form_cases_verified: overrides
            .runtime_refused_form_cases_verified
            .unwrap_or(1),
        value_refusal_cases_verified: overrides.value_refusal_cases_verified.unwrap_or(1),
        single_use_recoveries_verified: overrides.single_use_recoveries_verified.unwrap_or(2),
        verified_forms: overrides.verified_forms.unwrap_or_else(|| {
            BTreeSet::from([DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(
                Default::default(),
            ))])
        }),
        verified_operations: overrides
            .verified_operations
            .unwrap_or_else(|| BTreeSet::from([DeliveryStageOperationKind::Mint])),
    }
}

/// Exact-signature function mock matching [`super::DeliveryStageConsumerContractFn`].
pub fn mock_run_delivery_stage_consumer_contract<'a>(
    _deps: &'a DeliveryStageContractDeps<'a>,
    _params: DeliveryStageConsumerContractParams<'a>,
    _payload: DeliveryStageConsumerContractPayload,
) -> DeliveryStageConsumerContractFuture<'a> {
    Box::pin(async {
        Ok(build_delivery_stage_consumer_contract_success_return(
            Default::default(),
        ))
    })
}
