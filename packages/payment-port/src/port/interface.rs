//! Port-invocation parameter carrier [`PaymentPortParams`] for [`super`].

use crate::declaration::PaymentPlanParams;

/// Per-call stage plan parameters passed across [`super::IPaymentPort::invoke`] and [`super::IPaymentPort::inspect_lock_status`] (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// Wraps the fold-admitted [`PaymentPlanParams`] directly so settlement execution and read-only lock-status inspection share one validated parameter surface without duplicating deadline or `CAIP-19` `bytes64` payment-asset fields or leaking operational adapter settings onto the port.
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, RO-02, BS28
/// // Contract: PaymentPortParams wraps fold-admitted PaymentPlanParams for both Native (Caip19Native on Base eip155) and ContractAsset (Caip19ContractAsset on Chain_PQ chainpq) with BuyerSelfFunded funding, bounded lock expiry, and additive outcome_record_version.
/// // Arrange: one Native Base eip155 CreateLock PaymentPlanParams and one ContractAsset Chain_PQ chainpq ReleaseOnDelivery PaymentPlanParams.
/// // Act: validate both plans via PaymentPlanParams::validate and wrap each in PaymentPortParams.
/// // Assert: both plans validate cleanly, distinct plans compare unequal, and PaymentPortParams preserves member_id, CAIP-19 asset form, ChainPq chain namespace, BuyerSelfFunded funding, and V1 outcome_record_version.
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use payment_port::declaration::{
///     PaymentFundingMode, PaymentIdentifier, PaymentOperationKind, PaymentPlanParams,
/// };
/// use payment_port::port::PaymentPortParams;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, PaymentAssetId,
///     PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
///     PaymentAssetKindIdentifier, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams,
///     Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams,
/// };
///
/// // Arrange
/// let native_asset = PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
///     form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
///     view: PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
///         asset_kind: PaymentAssetKindIdentifier::Native,
///         asset_id: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
///         caip19_asset_type: "eip155:8453/slip44:60".to_owned(),
///     }),
/// })?;
/// let contract_asset = PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
///     form_descriptor: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
///     view: PaymentAssetIdView::Caip19ContractAsset(Caip19PaymentAssetView {
///         asset_kind: PaymentAssetKindIdentifier::ContractAsset,
///         asset_id: [0x72_u8; BYTES64_IDENTIFIER_BYTES],
///         caip19_asset_type: "chainpq:512001/asset:0x01".to_owned(),
///     }),
/// })?;
/// let base_chain = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams {
///     chain_id: 8_453,
/// })?
/// .into_caip2_chain_id();
/// let pq_chain = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
///     chain_id: 512_001,
/// })?
/// .into_caip2_chain_id();
/// let native_plan = PaymentPlanParams {
///     member_id: PaymentIdentifier::Native,
///     operation_kind: PaymentOperationKind::CreateLock,
///     funding_mode: PaymentFundingMode::BuyerSelfFunded,
///     chain_id: base_chain,
///     payment_asset_id: native_asset,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
///     max_lock_expiry_window_seconds: 3_600,
///     call_deadline_millis: 5_000,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
/// };
/// let contract_plan = PaymentPlanParams {
///     member_id: PaymentIdentifier::ContractAsset,
///     operation_kind: PaymentOperationKind::ReleaseOnDelivery,
///     funding_mode: PaymentFundingMode::BuyerSelfFunded,
///     chain_id: pq_chain,
///     payment_asset_id: contract_asset,
///     minimum_settlement_tier: SettlementTierIdentifier::Hard,
///     max_lock_expiry_window_seconds: 7_200,
///     call_deadline_millis: 10_000,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
/// };
///
/// // Act
/// native_plan.validate()?;
/// contract_plan.validate()?;
/// let native_params = PaymentPortParams {
///     plan_params: native_plan,
/// };
/// let contract_params = PaymentPortParams {
///     plan_params: contract_plan,
/// };
///
/// // Assert
/// assert_ne!(native_params, contract_params);
/// assert_eq!(native_params.plan_params.member_id, PaymentIdentifier::Native);
/// assert_eq!(
///     native_params.plan_params.payment_asset_id.form_descriptor(),
///     PaymentAssetIdFormDescriptor::Caip19Native
/// );
/// assert_eq!(
///     contract_params.plan_params.member_id,
///     PaymentIdentifier::ContractAsset
/// );
/// assert_eq!(
///     contract_params.plan_params.chain_id.namespace(),
///     Caip2ChainNamespace::ChainPq
/// );
/// assert_eq!(
///     contract_params.plan_params.payment_asset_id.form_descriptor(),
///     PaymentAssetIdFormDescriptor::Caip19ContractAsset
/// );
/// assert_eq!(
///     contract_params.plan_params.funding_mode,
///     PaymentFundingMode::BuyerSelfFunded
/// );
/// assert_eq!(
///     contract_params.plan_params.outcome_record_version,
///     SettlementOutcomeRecordVersion::V1
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentPortParams {
    /// Fold-admitted stage plan parameters governing member identity, operation kind, buyer-self-funded policy, chain namespace, `CAIP-19` `bytes64` payment asset, settlement tier floor, lock expiry bound, call deadline, and outcome-record version.
    pub plan_params: PaymentPlanParams,
}
