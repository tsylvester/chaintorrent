//! Reusable `test-support` `<Type>Overrides` structs, `build_*` builders, and [`mock_run_payment_port_contract`] for port-contract harness, factory, and runner types in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides,
    Eip155Caip2ChainIdConstructorParamsOverrides, build_chain_pq_caip2_chain_id,
    build_eip155_caip2_chain_id,
};

use crate::call::{
    PaymentConsumerContractReport, PaymentConsumerContractReportOverrides,
    PaymentProducerContractReport, PaymentProducerContractReportOverrides,
    build_payment_consumer_contract_report, build_payment_producer_contract_report,
};
use crate::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParamsOverrides, PaymentIdentifier,
    PaymentMemberDeclaration, build_checked_payment_amount,
};
use crate::reconcile::SharedPaymentPort;

use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    ConfigurePortContractBalanceParams, ConfigurePortContractBalancePayload,
    PaymentAccountAssetKey, PaymentPortContractCheck, PaymentPortContractFuture,
    PaymentPortContractReport, PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams,
    PaymentPortContractRunnerPayload, PaymentSubstituteSubjectFactory,
    PaymentSubstituteSubjectFactoryConstructorParams, PreparePaymentPortContractSubjectParams,
    PreparePaymentPortContractSubjectPayload, PreparedPaymentPortContractSubject,
    QueryPortContractBalanceParams, QueryPortContractBalancePayload,
    SharedPaymentPortContractDriver, SharedPaymentPortContractSubjectFactory,
};
use super::mock::{
    DEFAULT_SUBSTITUTE_UNIX_SECONDS, DEFAULT_UNSEEDED_BUYER_BALANCE, build_default_digest_key,
    build_default_substitute_declaration, build_payment_account_asset_key,
};

const DEFAULT_MIN_PAYMENT_AMOUNT: u128 = 1_000_u128;
const DEFAULT_MAX_PAYMENT_AMOUNT: u128 = 10_000_000_u128;
const DEFAULT_CONTRACT_SAMPLE_SEED: u64 = 0x5041_5953_5542_0001_u64;
const DEFAULT_CLOCK_DELTA_SECONDS: u64 = 60_u64;
const DEFAULT_CONFIGURED_BALANCE: u128 = 2_000_000_u128;
const DEFAULT_RECONCILIATION_CASES_VERIFIED: usize = 6;

pub(super) fn default_chain_ids_by_namespace() -> BTreeMap<Caip2ChainNamespace, Caip2ChainId> {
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

fn default_min_payment_amount() -> CheckedPaymentAmount {
    build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(DEFAULT_MIN_PAYMENT_AMOUNT),
    })
}

fn default_max_payment_amount() -> CheckedPaymentAmount {
    build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(DEFAULT_MAX_PAYMENT_AMOUNT),
    })
}

/// Optional field overrides for [`build_advance_port_contract_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvancePortContractClockParamsOverrides {
    pub delta_seconds: Option<u64>,
}

/// Builds valid [`AdvancePortContractClockParams`].
#[must_use]
pub const fn build_advance_port_contract_clock_params(
    overrides: AdvancePortContractClockParamsOverrides,
) -> AdvancePortContractClockParams {
    AdvancePortContractClockParams {
        delta_seconds: match overrides.delta_seconds {
            Some(v) => v,
            None => DEFAULT_CLOCK_DELTA_SECONDS,
        },
    }
}

/// Empty overrides for [`build_advance_port_contract_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvancePortContractClockPayloadOverrides {}

/// Builds valid [`AdvancePortContractClockPayload`].
#[must_use]
pub const fn build_advance_port_contract_clock_payload(
    _overrides: AdvancePortContractClockPayloadOverrides,
) -> AdvancePortContractClockPayload {
    AdvancePortContractClockPayload {}
}

/// Optional field overrides for [`build_configure_port_contract_balance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigurePortContractBalanceParamsOverrides {
    pub account_key: Option<PaymentAccountAssetKey>,
    pub minor_units: Option<u128>,
}

/// Builds valid [`ConfigurePortContractBalanceParams`].
#[must_use]
pub fn build_configure_port_contract_balance_params(
    overrides: ConfigurePortContractBalanceParamsOverrides,
) -> ConfigurePortContractBalanceParams {
    ConfigurePortContractBalanceParams {
        account_key: overrides
            .account_key
            .unwrap_or_else(|| build_payment_account_asset_key(Default::default())),
        minor_units: overrides.minor_units.unwrap_or(DEFAULT_CONFIGURED_BALANCE),
    }
}

/// Empty overrides for [`build_configure_port_contract_balance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigurePortContractBalancePayloadOverrides {}

/// Builds valid [`ConfigurePortContractBalancePayload`].
#[must_use]
pub const fn build_configure_port_contract_balance_payload(
    _overrides: ConfigurePortContractBalancePayloadOverrides,
) -> ConfigurePortContractBalancePayload {
    ConfigurePortContractBalancePayload {}
}

/// Optional field overrides for [`build_query_port_contract_balance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryPortContractBalanceParamsOverrides {
    pub account_key: Option<PaymentAccountAssetKey>,
}

/// Builds valid [`QueryPortContractBalanceParams`].
#[must_use]
pub fn build_query_port_contract_balance_params(
    overrides: QueryPortContractBalanceParamsOverrides,
) -> QueryPortContractBalanceParams {
    QueryPortContractBalanceParams {
        account_key: overrides
            .account_key
            .unwrap_or_else(|| build_payment_account_asset_key(Default::default())),
    }
}

/// Empty overrides for [`build_query_port_contract_balance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryPortContractBalancePayloadOverrides {}

/// Builds valid [`QueryPortContractBalancePayload`].
#[must_use]
pub const fn build_query_port_contract_balance_payload(
    _overrides: QueryPortContractBalancePayloadOverrides,
) -> QueryPortContractBalancePayload {
    QueryPortContractBalancePayload {}
}

/// Optional field overrides for [`build_prepare_payment_port_contract_subject_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreparePaymentPortContractSubjectParamsOverrides {
    pub initial_unix_seconds: Option<u64>,
    pub default_unseeded_buyer_balance: Option<u128>,
}

/// Builds valid [`PreparePaymentPortContractSubjectParams`].
#[must_use]
pub const fn build_prepare_payment_port_contract_subject_params(
    overrides: PreparePaymentPortContractSubjectParamsOverrides,
) -> PreparePaymentPortContractSubjectParams {
    PreparePaymentPortContractSubjectParams {
        initial_unix_seconds: match overrides.initial_unix_seconds {
            Some(v) => v,
            None => DEFAULT_SUBSTITUTE_UNIX_SECONDS,
        },
        default_unseeded_buyer_balance: match overrides.default_unseeded_buyer_balance {
            Some(v) => v,
            None => DEFAULT_UNSEEDED_BUYER_BALANCE,
        },
    }
}

/// Empty overrides for [`build_prepare_payment_port_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreparePaymentPortContractSubjectPayloadOverrides {}

/// Builds valid [`PreparePaymentPortContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_payment_port_contract_subject_payload(
    _overrides: PreparePaymentPortContractSubjectPayloadOverrides,
) -> PreparePaymentPortContractSubjectPayload {
    PreparePaymentPortContractSubjectPayload {}
}

/// Optional field overrides for [`build_prepared_payment_port_contract_subject`] (excluding handed `port` and `driver` collaborators).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreparedPaymentPortContractSubjectOverrides {
    pub declaration: Option<PaymentMemberDeclaration>,
    pub chain_ids_by_namespace: Option<BTreeMap<Caip2ChainNamespace, Caip2ChainId>>,
    pub min_payment_amount: Option<CheckedPaymentAmount>,
    pub max_payment_amount: Option<CheckedPaymentAmount>,
    pub current_unix_seconds: Option<u64>,
}

/// Builds a valid [`PreparedPaymentPortContractSubject`] taking handed `port` and `driver` handles ahead of `overrides`.
#[must_use]
pub fn build_prepared_payment_port_contract_subject(
    port: SharedPaymentPort,
    driver: SharedPaymentPortContractDriver,
    overrides: PreparedPaymentPortContractSubjectOverrides,
) -> PreparedPaymentPortContractSubject {
    PreparedPaymentPortContractSubject {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_substitute_declaration),
        port,
        chain_ids_by_namespace: overrides
            .chain_ids_by_namespace
            .unwrap_or_else(default_chain_ids_by_namespace),
        min_payment_amount: overrides
            .min_payment_amount
            .unwrap_or_else(default_min_payment_amount),
        max_payment_amount: overrides
            .max_payment_amount
            .unwrap_or_else(default_max_payment_amount),
        current_unix_seconds: overrides
            .current_unix_seconds
            .unwrap_or(DEFAULT_SUBSTITUTE_UNIX_SECONDS),
        driver,
    }
}

/// Optional field overrides for [`build_payment_substitute_subject_factory_constructor_params`] and [`build_payment_substitute_subject_factory`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PaymentSubstituteSubjectFactoryConstructorParamsOverrides {
    pub declaration: Option<PaymentMemberDeclaration>,
    pub chain_ids_by_namespace: Option<BTreeMap<Caip2ChainNamespace, Caip2ChainId>>,
    pub min_payment_amount: Option<CheckedPaymentAmount>,
    pub max_payment_amount: Option<CheckedPaymentAmount>,
    pub observed_settlement_tier: Option<SettlementTierIdentifier>,
    pub digest_key: Option<SecretWrapper>,
}

/// Builds valid [`PaymentSubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_payment_substitute_subject_factory_constructor_params(
    overrides: PaymentSubstituteSubjectFactoryConstructorParamsOverrides,
) -> PaymentSubstituteSubjectFactoryConstructorParams {
    PaymentSubstituteSubjectFactoryConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_substitute_declaration),
        chain_ids_by_namespace: overrides
            .chain_ids_by_namespace
            .unwrap_or_else(default_chain_ids_by_namespace),
        min_payment_amount: overrides
            .min_payment_amount
            .unwrap_or_else(default_min_payment_amount),
        max_payment_amount: overrides
            .max_payment_amount
            .unwrap_or_else(default_max_payment_amount),
        observed_settlement_tier: overrides
            .observed_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Settled),
        digest_key: overrides
            .digest_key
            .unwrap_or_else(build_default_digest_key),
    }
}

/// Builds a validated [`PaymentSubstituteSubjectFactory`] without panicking.
#[must_use]
pub fn build_payment_substitute_subject_factory(
    overrides: PaymentSubstituteSubjectFactoryConstructorParamsOverrides,
) -> PaymentSubstituteSubjectFactory {
    let params = build_payment_substitute_subject_factory_constructor_params(overrides);
    match PaymentSubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => PaymentSubstituteSubjectFactory {
            declaration: build_default_substitute_declaration(),
            chain_ids_by_namespace: default_chain_ids_by_namespace(),
            min_payment_amount: default_min_payment_amount(),
            max_payment_amount: default_max_payment_amount(),
            observed_settlement_tier: SettlementTierIdentifier::Settled,
            digest_key: build_default_digest_key(),
        },
    }
}

/// Empty overrides for [`build_payment_port_contract_runner_deps`] because `subject_factory` is a handed collaborator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentPortContractRunnerDepsOverrides {}

/// Builds [`PaymentPortContractRunnerDeps`] taking the handed `subject_factory` collaborator ahead of `overrides`.
#[must_use]
pub fn build_payment_port_contract_runner_deps(
    subject_factory: SharedPaymentPortContractSubjectFactory,
    _overrides: PaymentPortContractRunnerDepsOverrides,
) -> PaymentPortContractRunnerDeps {
    PaymentPortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_payment_port_contract_runner_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PaymentPortContractRunnerParamsOverrides {
    pub sample_seed: Option<u64>,
    pub initial_unix_seconds: Option<u64>,
    pub idempotency_wrapping_key: Option<SecretWrapper>,
}

/// Builds valid [`PaymentPortContractRunnerParams`].
#[must_use]
pub fn build_payment_port_contract_runner_params(
    overrides: PaymentPortContractRunnerParamsOverrides,
) -> PaymentPortContractRunnerParams {
    PaymentPortContractRunnerParams {
        sample_seed: overrides
            .sample_seed
            .unwrap_or(DEFAULT_CONTRACT_SAMPLE_SEED),
        initial_unix_seconds: overrides
            .initial_unix_seconds
            .unwrap_or(DEFAULT_SUBSTITUTE_UNIX_SECONDS),
        idempotency_wrapping_key: overrides
            .idempotency_wrapping_key
            .unwrap_or_else(build_default_digest_key),
    }
}

/// Empty overrides for [`build_payment_port_contract_runner_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentPortContractRunnerPayloadOverrides {}

/// Builds valid [`PaymentPortContractRunnerPayload`].
#[must_use]
pub const fn build_payment_port_contract_runner_payload(
    _overrides: PaymentPortContractRunnerPayloadOverrides,
) -> PaymentPortContractRunnerPayload {
    PaymentPortContractRunnerPayload {}
}

/// Optional field overrides for [`build_payment_port_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentPortContractReportOverrides {
    pub member_id: Option<PaymentIdentifier>,
    pub verified_checks: Option<BTreeSet<PaymentPortContractCheck>>,
    pub producer_report: Option<PaymentProducerContractReport>,
    pub consumer_report: Option<PaymentConsumerContractReport>,
    pub reconciliation_cases_verified: Option<usize>,
}

/// Builds valid [`PaymentPortContractReport`].
#[must_use]
pub fn build_payment_port_contract_report(
    overrides: PaymentPortContractReportOverrides,
) -> PaymentPortContractReport {
    PaymentPortContractReport {
        member_id: overrides.member_id.unwrap_or(PaymentIdentifier::Native),
        verified_checks: overrides
            .verified_checks
            .unwrap_or_else(|| BTreeSet::from(PaymentPortContractCheck::ALL)),
        producer_report:
            overrides.producer_report.unwrap_or_else(|| {
                build_payment_producer_contract_report(
                    PaymentProducerContractReportOverrides::default(),
                )
            }),
        consumer_report:
            overrides.consumer_report.unwrap_or_else(|| {
                build_payment_consumer_contract_report(
                    PaymentConsumerContractReportOverrides::default(),
                )
            }),
        reconciliation_cases_verified: overrides
            .reconciliation_cases_verified
            .unwrap_or(DEFAULT_RECONCILIATION_CASES_VERIFIED),
    }
}

/// Production-typed function mock implementing [`super::RunPaymentPortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_payment_port_contract<'a>(
    _deps: &'a PaymentPortContractRunnerDeps,
    _params: PaymentPortContractRunnerParams,
    _payload: PaymentPortContractRunnerPayload,
) -> PaymentPortContractFuture<'a> {
    Box::pin(std::future::ready(Ok(build_payment_port_contract_report(
        PaymentPortContractReportOverrides::default(),
    ))))
}
