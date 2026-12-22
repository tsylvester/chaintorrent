//! Reusable `test-support` `Overrides` structs, valid-default `build_*` builders, and [`mock_call_payment`] function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides,
    Eip155Caip2ChainIdConstructorParamsOverrides, build_chain_pq_caip2_chain_id,
    build_eip155_caip2_chain_id,
};

use crate::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParamsOverrides, PaymentCallPayload,
    PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockReceiptOverrides,
    PaymentMemberDeclaration, PaymentMemberDeclarationOverrides, PaymentOutputFormDescriptor,
    PaymentPlanParams, PaymentPlanParamsOverrides, PaymentSettlementOutput,
    build_checked_payment_amount, build_payment_lock_receipt, build_payment_member_declaration,
    build_payment_plan_params,
};
use crate::port::IPaymentPort;

use super::interface::{PaymentCallDeps, PaymentCallFuture, PaymentCallParams};
use super::interface_contract::{
    PaymentConsumerContractParams, PaymentConsumerContractReport, PaymentProducerContractParams,
    PaymentProducerContractReport,
};

const DEFAULT_MIN_PAYMENT_AMOUNT_MINOR_UNITS: u128 = 1_000;
const DEFAULT_MAX_PAYMENT_AMOUNT_MINOR_UNITS: u128 = 10_000_000;
const DEFAULT_CONTRACT_SAMPLE_SEED: u64 = 0x5041_594D_454E_5401;

fn default_chain_ids_by_namespace() -> BTreeMap<Caip2ChainNamespace, Caip2ChainId> {
    BTreeMap::from([
        (
            Caip2ChainNamespace::Eip155,
            build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides::default())
                .into_caip2_chain_id(),
        ),
        (
            Caip2ChainNamespace::ChainPq,
            build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default())
                .into_caip2_chain_id(),
        ),
    ])
}

/// Empty overrides struct for [`build_payment_call_deps`] because `members` is a handed port-handle map.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentCallDepsOverrides {}

/// Builds a [`PaymentCallDeps`] from a handed `members` map and empty overrides.
#[must_use]
pub fn build_payment_call_deps(
    members: BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>>,
    _overrides: PaymentCallDepsOverrides,
) -> PaymentCallDeps {
    PaymentCallDeps { members }
}

/// Optional field overrides for [`build_payment_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentCallParamsOverrides {
    /// Optional replacement [`PaymentIdentifier`] (`None` defaults to `PaymentIdentifier::Native`).
    pub identifier: Option<PaymentIdentifier>,
    /// Optional replacement [`PaymentPlanParams`] (`None` delegates to [`build_payment_plan_params`]).
    pub plan_params: Option<PaymentPlanParams>,
}

/// Builds a valid [`PaymentCallParams`], defaulting `identifier` to [`PaymentIdentifier::Native`] and delegating `plan_params` to [`build_payment_plan_params`].
#[must_use]
pub fn build_payment_call_params(overrides: PaymentCallParamsOverrides) -> PaymentCallParams {
    let identifier = overrides.identifier.unwrap_or(PaymentIdentifier::Native);
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_payment_plan_params(PaymentPlanParamsOverrides {
            member_id: Some(identifier),
            ..PaymentPlanParamsOverrides::default()
        })
    });
    PaymentCallParams {
        identifier,
        plan_params,
    }
}

/// Function mock matching [`super::PaymentCallFn`] identically and resolving immediately to a built [`PaymentSettlementOutput::Locked`] receipt.
pub fn mock_call_payment<'a>(
    _deps: &'a PaymentCallDeps,
    _params: PaymentCallParams,
    _payload: PaymentCallPayload,
) -> PaymentCallFuture<'a> {
    Box::pin(async move {
        Ok(PaymentSettlementOutput::Locked(Box::new(
            build_payment_lock_receipt(PaymentLockReceiptOverrides::default()),
        )))
    })
}

/// Optional field overrides for [`build_payment_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentProducerContractParamsOverrides {
    /// Optional replacement [`PaymentMemberDeclaration`].
    pub declaration: Option<PaymentMemberDeclaration>,
    /// Optional replacement inclusive minimum [`CheckedPaymentAmount`].
    pub min_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement inclusive maximum [`CheckedPaymentAmount`].
    pub max_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement `CAIP-2` chain-identifier map.
    pub chain_ids_by_namespace: Option<BTreeMap<Caip2ChainNamespace, Caip2ChainId>>,
    /// Optional replacement deterministic `sample_seed`.
    pub sample_seed: Option<u64>,
}

/// Builds a valid [`PaymentProducerContractParams`] taking the handed `member` port handle ahead of `overrides`.
#[must_use]
pub fn build_payment_producer_contract_params(
    member: Arc<dyn IPaymentPort>,
    overrides: PaymentProducerContractParamsOverrides,
) -> PaymentProducerContractParams {
    PaymentProducerContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default())
        }),
        member,
        min_payment_amount: overrides.min_payment_amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
                minor_units: Some(DEFAULT_MIN_PAYMENT_AMOUNT_MINOR_UNITS),
            })
        }),
        max_payment_amount: overrides.max_payment_amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
                minor_units: Some(DEFAULT_MAX_PAYMENT_AMOUNT_MINOR_UNITS),
            })
        }),
        chain_ids_by_namespace: overrides
            .chain_ids_by_namespace
            .unwrap_or_else(default_chain_ids_by_namespace),
        sample_seed: overrides
            .sample_seed
            .unwrap_or(DEFAULT_CONTRACT_SAMPLE_SEED),
    }
}

/// Optional field overrides for [`build_payment_producer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentProducerContractReportOverrides {
    /// Optional replacement [`PaymentIdentifier`].
    pub member_id: Option<PaymentIdentifier>,
    /// Optional replacement verified input-form set.
    pub checked_input_forms: Option<BTreeSet<PaymentInputFormDescriptor>>,
    /// Optional replacement verified output-form set.
    pub verified_output_forms: Option<BTreeSet<PaymentOutputFormDescriptor>>,
    /// Optional replacement executed case count.
    pub executed_case_count: Option<usize>,
}

/// Builds a valid [`PaymentProducerContractReport`] aligned with [`build_payment_member_declaration`] defaults.
#[must_use]
pub fn build_payment_producer_contract_report(
    overrides: PaymentProducerContractReportOverrides,
) -> PaymentProducerContractReport {
    let default_decl =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let checked_input_forms = overrides
        .checked_input_forms
        .unwrap_or(default_decl.accepted_input_forms);
    let verified_output_forms = overrides
        .verified_output_forms
        .unwrap_or(default_decl.emitted_output_forms);
    let default_count = checked_input_forms.len().saturating_mul(2);
    PaymentProducerContractReport {
        member_id: overrides.member_id.unwrap_or(default_decl.member_id),
        checked_input_forms,
        verified_output_forms,
        executed_case_count: overrides.executed_case_count.unwrap_or(default_count),
    }
}

/// Optional field overrides for [`build_payment_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentConsumerContractParamsOverrides {
    /// Optional replacement [`PaymentMemberDeclaration`].
    pub declaration: Option<PaymentMemberDeclaration>,
    /// Optional replacement inclusive minimum [`CheckedPaymentAmount`].
    pub min_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement inclusive maximum [`CheckedPaymentAmount`].
    pub max_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement `CAIP-2` chain-identifier map.
    pub chain_ids_by_namespace: Option<BTreeMap<Caip2ChainNamespace, Caip2ChainId>>,
    /// Optional replacement deterministic `sample_seed`.
    pub sample_seed: Option<u64>,
}

/// Builds a valid [`PaymentConsumerContractParams`] taking the handed `member` port handle ahead of `overrides`.
#[must_use]
pub fn build_payment_consumer_contract_params(
    member: Arc<dyn IPaymentPort>,
    overrides: PaymentConsumerContractParamsOverrides,
) -> PaymentConsumerContractParams {
    PaymentConsumerContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default())
        }),
        member,
        min_payment_amount: overrides.min_payment_amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
                minor_units: Some(DEFAULT_MIN_PAYMENT_AMOUNT_MINOR_UNITS),
            })
        }),
        max_payment_amount: overrides.max_payment_amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
                minor_units: Some(DEFAULT_MAX_PAYMENT_AMOUNT_MINOR_UNITS),
            })
        }),
        chain_ids_by_namespace: overrides
            .chain_ids_by_namespace
            .unwrap_or_else(default_chain_ids_by_namespace),
        sample_seed: overrides
            .sample_seed
            .unwrap_or(DEFAULT_CONTRACT_SAMPLE_SEED),
    }
}

/// Optional field overrides for [`build_payment_consumer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentConsumerContractReportOverrides {
    /// Optional replacement [`PaymentIdentifier`].
    pub member_id: Option<PaymentIdentifier>,
    /// Optional replacement count of passing accepted-form at-bound cases.
    pub accepted_form_cases_passed: Option<usize>,
    /// Optional replacement count of verified unaccepted-form refusals.
    pub unaccepted_form_refusals_verified: Option<usize>,
    /// Optional replacement count of verified boundary refusal checks.
    pub boundary_checks_verified: Option<usize>,
    /// Optional replacement count of verified malformed `ValueRefusal` cases.
    pub malformed_value_refusals_verified: Option<usize>,
    /// Optional replacement count of verified single-use recovery cases.
    pub single_use_recoveries_verified: Option<usize>,
}

/// Builds a valid [`PaymentConsumerContractReport`] with positive default verification counts.
#[must_use]
pub fn build_payment_consumer_contract_report(
    overrides: PaymentConsumerContractReportOverrides,
) -> PaymentConsumerContractReport {
    PaymentConsumerContractReport {
        member_id: overrides.member_id.unwrap_or(PaymentIdentifier::Native),
        accepted_form_cases_passed: overrides.accepted_form_cases_passed.unwrap_or(3),
        unaccepted_form_refusals_verified: overrides.unaccepted_form_refusals_verified.unwrap_or(1),
        boundary_checks_verified: overrides.boundary_checks_verified.unwrap_or(6),
        malformed_value_refusals_verified: overrides.malformed_value_refusals_verified.unwrap_or(3),
        single_use_recoveries_verified: overrides.single_use_recoveries_verified.unwrap_or(10),
    }
}
