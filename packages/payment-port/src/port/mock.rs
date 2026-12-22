//! Reusable `test-support` owned-object [`PaymentPortParamsOverrides`] and [`build_payment_port_params`] builder for [`super`].

use crate::declaration::{
    PaymentPlanParams, PaymentPlanParamsOverrides, build_payment_plan_params,
};

use super::interface::PaymentPortParams;

/// Optional field overrides for [`build_payment_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentPortParamsOverrides {
    /// Optional replacement [`PaymentPlanParams`].
    pub plan_params: Option<PaymentPlanParams>,
}

/// Builds a valid [`PaymentPortParams`], defaulting `plan_params` via [`build_payment_plan_params`].
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, RO-02, BS28
/// // Contract: build_payment_port_params builds default Native CreateLock BuyerSelfFunded PaymentPortParams via build_payment_plan_params and applies explicit ContractAsset PaymentPlanParams overrides verbatim.
/// // Arrange: default PaymentPortParamsOverrides and a ContractAsset Chain_PQ ReleaseOnDelivery PaymentPlanParams override.
/// // Act: invoke build_payment_port_params with default overrides and with the ContractAsset plan override.
/// // Assert: default params select Native, CreateLock, BuyerSelfFunded, and Caip19Native, while overridden params select ContractAsset, ReleaseOnDelivery, ChainPq, and Caip19ContractAsset.
/// use payment_port::declaration::{
///     PaymentFundingMode, PaymentIdentifier, PaymentOperationKind, PaymentPlanParamsOverrides,
///     build_payment_plan_params,
/// };
/// use payment_port::port::{PaymentPortParamsOverrides, build_payment_port_params};
/// use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides,
///     build_chain_pq_caip2_chain_id,
/// };
///
/// // Arrange
/// let contract_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
///     member_id: Some(PaymentIdentifier::ContractAsset),
///     operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
///     chain_id: Some(
///         build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default())
///             .into_caip2_chain_id(),
///     ),
///     ..PaymentPlanParamsOverrides::default()
/// });
///
/// // Act
/// let default_params = build_payment_port_params(PaymentPortParamsOverrides::default());
/// let contract_params = build_payment_port_params(PaymentPortParamsOverrides {
///     plan_params: Some(contract_plan.clone()),
/// });
///
/// // Assert
/// assert_eq!(default_params.plan_params.member_id, PaymentIdentifier::Native);
/// assert_eq!(
///     default_params.plan_params.operation_kind,
///     PaymentOperationKind::CreateLock
/// );
/// assert_eq!(
///     default_params.plan_params.funding_mode,
///     PaymentFundingMode::BuyerSelfFunded
/// );
/// assert_eq!(
///     default_params.plan_params.payment_asset_id.form_descriptor(),
///     PaymentAssetIdFormDescriptor::Caip19Native
/// );
/// assert_eq!(contract_params.plan_params, contract_plan);
/// assert_eq!(
///     contract_params.plan_params.chain_id.namespace(),
///     Caip2ChainNamespace::ChainPq
/// );
/// assert_eq!(
///     contract_params.plan_params.payment_asset_id.form_descriptor(),
///     PaymentAssetIdFormDescriptor::Caip19ContractAsset
/// );
/// ```
#[must_use]
pub fn build_payment_port_params(overrides: PaymentPortParamsOverrides) -> PaymentPortParams {
    PaymentPortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_payment_plan_params(PaymentPlanParamsOverrides::default())),
    }
}
