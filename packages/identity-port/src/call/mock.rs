//! Reusable `test-support` owned-object `Overrides` and `build_*` builders plus exact-signature function mocks for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;

use crate::declaration::{
    IdentityCallParams, IdentityCallPayload, IdentityCallPayloadOverrides, IdentityIdentifier,
    IdentityMemberDeclaration, IdentityOperationKind, IdentityPlanParams,
    IdentityPlanParamsOverrides, IdentityPortOutput,
    PublisherAuthorityBindingConstructorParamsOverrides, build_identity_call_payload,
    build_identity_plan_params, build_publisher_authority_binding_product,
};
use crate::port::IIdentityPort;

use super::interface::{IdentityCallDeps, IdentityCallFn, IdentityCallFuture};
use super::interface_contract::{
    IdentityConsumerContractDeps, IdentityConsumerContractFn, IdentityConsumerContractFuture,
    IdentityConsumerContractParams, IdentityConsumerContractPayload,
    IdentityConsumerContractReport, IdentityContractCase, IdentityContractCheck,
    IdentityProducerContractDeps, IdentityProducerContractFn, IdentityProducerContractFuture,
    IdentityProducerContractParams, IdentityProducerContractPayload,
    IdentityProducerContractReport,
};

/// Optional field overrides for [`build_identity_call_deps`].
#[derive(Clone, Default)]
pub struct IdentityCallDepsOverrides {
    /// Optional replacement registered member map (defaults to an empty [`BTreeMap`]).
    pub members: Option<BTreeMap<IdentityIdentifier, Arc<dyn IIdentityPort>>>,
}

impl Debug for IdentityCallDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_keys: Option<Vec<IdentityIdentifier>> = self
            .members
            .as_ref()
            .map(|members| members.keys().copied().collect());
        f.debug_struct("IdentityCallDepsOverrides")
            .field("members", &member_keys)
            .finish()
    }
}

/// Builds a valid [`IdentityCallDeps`] defaulting to an empty registered member map.
#[must_use]
pub fn build_identity_call_deps(overrides: IdentityCallDepsOverrides) -> IdentityCallDeps {
    IdentityCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Standalone function mock matching [`IdentityCallFn`] with zero extra parameters and returning a valid default [`IdentityPortOutput::PublisherBound`].
pub fn mock_call_identity<'a>(
    _deps: &'a IdentityCallDeps,
    _params: IdentityCallParams,
    _payload: IdentityCallPayload,
) -> IdentityCallFuture<'a> {
    Box::pin(async {
        Ok(IdentityPortOutput::PublisherBound(
            build_publisher_authority_binding_product(
                PublisherAuthorityBindingConstructorParamsOverrides::default(),
            ),
        ))
    })
}

const _: IdentityCallFn = mock_call_identity;

/// Optional field overrides for [`build_identity_contract_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityContractCaseOverrides {
    /// Optional replacement [`IdentityPlanParams`].
    pub plan_params: Option<IdentityPlanParams>,
    /// Optional replacement [`IdentityCallPayload`].
    pub call_payload: Option<IdentityCallPayload>,
}

/// Builds a valid [`IdentityContractCase`] composing [`build_identity_plan_params`] and [`build_identity_call_payload`].
#[must_use]
pub fn build_identity_contract_case(
    overrides: IdentityContractCaseOverrides,
) -> IdentityContractCase {
    IdentityContractCase {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_identity_plan_params(IdentityPlanParamsOverrides::default())),
        call_payload: overrides.call_payload.unwrap_or_else(|| {
            build_identity_call_payload(IdentityCallPayloadOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_identity_producer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct IdentityProducerContractDepsOverrides {
    /// Optional replacement [`IdentityCallDeps`].
    pub call_deps: Option<IdentityCallDeps>,
}

/// Builds a valid [`IdentityProducerContractDeps`] composing [`build_identity_call_deps`].
#[must_use]
pub fn build_identity_producer_contract_deps(
    overrides: IdentityProducerContractDepsOverrides,
) -> IdentityProducerContractDeps {
    IdentityProducerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_identity_call_deps(IdentityCallDepsOverrides::default())),
    }
}

/// Fieldless overrides struct for [`build_identity_producer_contract_params`] (the borrowed `declaration` is handed ahead of `overrides`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityProducerContractParamsOverrides {}

/// Builds a valid [`IdentityProducerContractParams`] borrowing the handed `declaration` ahead of `overrides`.
#[must_use]
pub const fn build_identity_producer_contract_params<'a>(
    declaration: &'a IdentityMemberDeclaration,
    overrides: IdentityProducerContractParamsOverrides,
) -> IdentityProducerContractParams<'a> {
    let IdentityProducerContractParamsOverrides {} = overrides;
    IdentityProducerContractParams { declaration }
}

/// Optional field overrides for [`build_identity_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityProducerContractPayloadOverrides {
    /// Optional replacement producer contract cases (defaults to one default [`IdentityContractCase`]).
    pub cases: Option<Vec<IdentityContractCase>>,
}

/// Builds a valid [`IdentityProducerContractPayload`] composing [`build_identity_contract_case`].
#[must_use]
pub fn build_identity_producer_contract_payload(
    overrides: IdentityProducerContractPayloadOverrides,
) -> IdentityProducerContractPayload {
    IdentityProducerContractPayload {
        cases: overrides.cases.unwrap_or_else(|| {
            vec![build_identity_contract_case(
                IdentityContractCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_identity_producer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityProducerContractReportOverrides {
    /// Optional replacement [`IdentityIdentifier`].
    pub identifier: Option<IdentityIdentifier>,
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
    /// Optional replacement covered operations set.
    pub covered_operations: Option<BTreeSet<IdentityOperationKind>>,
    /// Optional replacement covered chain-forms set.
    pub covered_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
    /// Optional replacement passed checks set.
    pub checks_passed: Option<BTreeSet<IdentityContractCheck>>,
}

/// Builds a valid [`IdentityProducerContractReport`] with documented defaults and field overrides.
#[must_use]
pub fn build_identity_producer_contract_report(
    overrides: IdentityProducerContractReportOverrides,
) -> IdentityProducerContractReport {
    IdentityProducerContractReport {
        identifier: overrides
            .identifier
            .unwrap_or(IdentityIdentifier::PublisherAuthority),
        cases_verified: overrides.cases_verified.unwrap_or(1),
        covered_operations: overrides
            .covered_operations
            .unwrap_or_else(|| BTreeSet::from([IdentityOperationKind::BindPublisherAuthority])),
        covered_chain_forms: overrides
            .covered_chain_forms
            .unwrap_or_else(|| BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
        checks_passed: overrides.checks_passed.unwrap_or_else(|| {
            BTreeSet::from([
                IdentityContractCheck::ProducerCaseAdmitted,
                IdentityContractCheck::ProducerOutputReceiptDecoded,
                IdentityContractCheck::ProducerDeclaredCoverageComplete,
            ])
        }),
    }
}

/// Standalone function mock matching [`IdentityProducerContractFn`] with zero extra parameters and returning a valid default [`IdentityProducerContractReport`].
pub fn mock_run_identity_producer_contract<'a>(
    _deps: &'a IdentityProducerContractDeps,
    params: IdentityProducerContractParams<'a>,
    _payload: IdentityProducerContractPayload,
) -> IdentityProducerContractFuture<'a> {
    let identifier = params.declaration.identifier();
    Box::pin(async move {
        Ok(build_identity_producer_contract_report(
            IdentityProducerContractReportOverrides {
                identifier: Some(identifier),
                ..IdentityProducerContractReportOverrides::default()
            },
        ))
    })
}

const _: IdentityProducerContractFn = mock_run_identity_producer_contract;

/// Optional field overrides for [`build_identity_consumer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct IdentityConsumerContractDepsOverrides {
    /// Optional replacement [`IdentityCallDeps`].
    pub call_deps: Option<IdentityCallDeps>,
}

/// Builds a valid [`IdentityConsumerContractDeps`] composing [`build_identity_call_deps`].
#[must_use]
pub fn build_identity_consumer_contract_deps(
    overrides: IdentityConsumerContractDepsOverrides,
) -> IdentityConsumerContractDeps {
    IdentityConsumerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_identity_call_deps(IdentityCallDepsOverrides::default())),
    }
}

/// Fieldless overrides struct for [`build_identity_consumer_contract_params`] (the borrowed `declaration` is handed ahead of `overrides`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityConsumerContractParamsOverrides {}

/// Builds a valid [`IdentityConsumerContractParams`] borrowing the handed `declaration` ahead of `overrides`.
#[must_use]
pub const fn build_identity_consumer_contract_params<'a>(
    declaration: &'a IdentityMemberDeclaration,
    overrides: IdentityConsumerContractParamsOverrides,
) -> IdentityConsumerContractParams<'a> {
    let IdentityConsumerContractParamsOverrides {} = overrides;
    IdentityConsumerContractParams { declaration }
}

/// Optional field overrides for [`build_identity_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityConsumerContractPayloadOverrides {
    /// Optional replacement accepted cases.
    pub accepted_cases: Option<Vec<IdentityContractCase>>,
    /// Optional replacement boundary-exact admitted cases.
    pub bound_admitted_cases: Option<Vec<IdentityContractCase>>,
    /// Optional replacement unaccepted-form cases.
    pub unaccepted_form_cases: Option<Vec<IdentityContractCase>>,
    /// Optional replacement outside-bound refusal cases.
    pub outside_bound_cases: Option<Vec<IdentityContractCase>>,
    /// Optional replacement malformed-encoding refusal cases.
    pub malformed_encoding_cases: Option<Vec<IdentityContractCase>>,
}

/// Builds a valid [`IdentityConsumerContractPayload`] composing [`build_identity_contract_case`].
#[must_use]
pub fn build_identity_consumer_contract_payload(
    overrides: IdentityConsumerContractPayloadOverrides,
) -> IdentityConsumerContractPayload {
    IdentityConsumerContractPayload {
        accepted_cases: overrides.accepted_cases.unwrap_or_else(|| {
            vec![build_identity_contract_case(
                IdentityContractCaseOverrides::default(),
            )]
        }),
        bound_admitted_cases: overrides.bound_admitted_cases.unwrap_or_else(|| {
            vec![build_identity_contract_case(
                IdentityContractCaseOverrides::default(),
            )]
        }),
        unaccepted_form_cases: overrides.unaccepted_form_cases.unwrap_or_default(),
        outside_bound_cases: overrides.outside_bound_cases.unwrap_or_else(|| {
            vec![build_identity_contract_case(
                IdentityContractCaseOverrides::default(),
            )]
        }),
        malformed_encoding_cases: overrides.malformed_encoding_cases.unwrap_or_else(|| {
            vec![build_identity_contract_case(
                IdentityContractCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_identity_consumer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityConsumerContractReportOverrides {
    /// Optional replacement [`IdentityIdentifier`].
    pub identifier: Option<IdentityIdentifier>,
    /// Optional replacement verified accepted case count.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement verified boundary-admitted case count.
    pub bound_admitted_cases_verified: Option<usize>,
    /// Optional replacement verified unaccepted-form case count.
    pub unaccepted_form_cases_verified: Option<usize>,
    /// Optional replacement verified outside-bound case count.
    pub outside_bound_cases_verified: Option<usize>,
    /// Optional replacement verified malformed-encoding case count.
    pub malformed_encoding_cases_verified: Option<usize>,
    /// Optional replacement covered operations set.
    pub covered_operations: Option<BTreeSet<IdentityOperationKind>>,
    /// Optional replacement covered chain-forms set.
    pub covered_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
    /// Optional replacement passed checks set.
    pub checks_passed: Option<BTreeSet<IdentityContractCheck>>,
}

/// Builds a valid [`IdentityConsumerContractReport`] with documented defaults and field overrides.
#[must_use]
pub fn build_identity_consumer_contract_report(
    overrides: IdentityConsumerContractReportOverrides,
) -> IdentityConsumerContractReport {
    IdentityConsumerContractReport {
        identifier: overrides
            .identifier
            .unwrap_or(IdentityIdentifier::PublisherAuthority),
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1),
        bound_admitted_cases_verified: overrides.bound_admitted_cases_verified.unwrap_or(1),
        unaccepted_form_cases_verified: overrides.unaccepted_form_cases_verified.unwrap_or(1),
        outside_bound_cases_verified: overrides.outside_bound_cases_verified.unwrap_or(1),
        malformed_encoding_cases_verified: overrides.malformed_encoding_cases_verified.unwrap_or(1),
        covered_operations: overrides
            .covered_operations
            .unwrap_or_else(|| BTreeSet::from([IdentityOperationKind::BindPublisherAuthority])),
        covered_chain_forms: overrides
            .covered_chain_forms
            .unwrap_or_else(|| BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
        checks_passed: overrides.checks_passed.unwrap_or_else(|| {
            BTreeSet::from([
                IdentityContractCheck::ProducerCaseAdmitted,
                IdentityContractCheck::ProducerOutputReceiptDecoded,
                IdentityContractCheck::ProducerDeclaredCoverageComplete,
                IdentityContractCheck::ConsumerAcceptedSucceeded,
                IdentityContractCheck::ConsumerUnacceptedFormRefused,
                IdentityContractCheck::ConsumerBoundAdmitted,
                IdentityContractCheck::ConsumerOutsideBoundRefused,
                IdentityContractCheck::ConsumerMalformedEncodingValueRefusal,
            ])
        }),
    }
}

/// Standalone function mock matching [`IdentityConsumerContractFn`] with zero extra parameters and returning a valid default [`IdentityConsumerContractReport`].
pub fn mock_run_identity_consumer_contract<'a>(
    _deps: &'a IdentityConsumerContractDeps,
    params: IdentityConsumerContractParams<'a>,
    _payload: IdentityConsumerContractPayload,
) -> IdentityConsumerContractFuture<'a> {
    let identifier = params.declaration.identifier();
    Box::pin(async move {
        Ok(build_identity_consumer_contract_report(
            IdentityConsumerContractReportOverrides {
                identifier: Some(identifier),
                ..IdentityConsumerContractReportOverrides::default()
            },
        ))
    })
}

const _: IdentityConsumerContractFn = mock_run_identity_consumer_contract;
