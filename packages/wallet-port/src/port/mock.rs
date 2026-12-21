//! Reusable `test-support` owned-object `Overrides` structs and `build_*` builders for [`WalletPortParams`] and [`WalletPortPayload`].

use crate::declaration::{
    WalletExecutionContext, WalletStagePlanParams, build_wallet_execution_context,
    build_wallet_input, build_wallet_stage_plan_params,
};

use super::interface::{WalletInvocationEnvelope, WalletPortParams, WalletPortPayload};

/// Optional field overrides for [`build_wallet_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletPortParamsOverrides {
    /// Optional replacement [`WalletStagePlanParams`].
    pub plan_params: Option<WalletStagePlanParams>,
}

/// Builds a valid [`WalletPortParams`], defaulting `plan_params` via [`build_wallet_stage_plan_params`].
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32
/// // Contract: build_wallet_port_params constructs valid Base Eip1193 defaults and applies explicit Chain_PQ WalletStagePlanParams overrides verbatim.
/// // Arrange: default WalletPortParamsOverrides and a Chain_PQ WalletConnectChainPqSignIntent plan override.
/// // Act: invoke build_wallet_port_params with Default::default() and with the Chain_PQ plan override.
/// // Assert: default params select Eip1193BaseEip712 over Base eip155, while overridden params select WalletConnectChainPqSignIntent over Chain_PQ chainpq with MlDsa87.
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
/// };
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use wallet_port::declaration::{
///     WalletSessionFormDescriptor, WalletStagePlanParamsConstructorParamsOverrides,
///     build_wallet_stage_plan_params,
/// };
/// use wallet_port::port::{WalletPortParamsOverrides, build_wallet_port_params};
///
/// // Arrange
/// let chain_pq_plan = build_wallet_stage_plan_params(
///     WalletStagePlanParamsConstructorParamsOverrides {
///         target_chain_id: Some(build_caip2_chain_id(
///             Caip2ChainIdConstructorParamsOverrides {
///                 namespace: Some(Caip2ChainNamespace::ChainPq),
///                 chain_id: Some(512_001),
///             },
///         )),
///         ..WalletStagePlanParamsConstructorParamsOverrides::default()
///     },
/// );
///
/// // Act
/// let default_params = build_wallet_port_params(WalletPortParamsOverrides::default());
/// let pq_params = build_wallet_port_params(WalletPortParamsOverrides {
///     plan_params: Some(chain_pq_plan),
/// });
///
/// // Assert
/// assert_eq!(
///     default_params.plan_params.expected_session_form(),
///     WalletSessionFormDescriptor::Eip1193BaseEip712
/// );
/// assert_eq!(
///     pq_params.plan_params.expected_session_form(),
///     WalletSessionFormDescriptor::WalletConnectChainPqSignIntent
/// );
/// assert!(
///     pq_params
///         .plan_params
///         .allowed_signing_schemes()
///         .contains(&SignatureSchemeId::MlDsa87)
/// );
/// ```
#[must_use]
pub fn build_wallet_port_params(overrides: WalletPortParamsOverrides) -> WalletPortParams {
    WalletPortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_wallet_stage_plan_params(Default::default())),
    }
}

/// Move-only (`!Clone`, `!Copy`) optional field overrides for [`build_wallet_port_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WalletPortPayloadOverrides {
    /// Optional replacement [`WalletExecutionContext`].
    pub execution_context: Option<WalletExecutionContext>,
    /// Optional replacement [`WalletInvocationEnvelope`].
    pub envelope: Option<WalletInvocationEnvelope>,
}

/// Builds a valid move-only [`WalletPortPayload`], defaulting `execution_context` via [`build_wallet_execution_context`] and `envelope` via [`WalletInvocationEnvelope::Fresh`] over [`build_wallet_input`].
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32
/// // Contract: build_wallet_port_payload constructs a valid signing-only Fresh WalletPortPayload by default and applies execution_context and envelope overrides verbatim.
/// // Arrange: default WalletPortPayloadOverrides and an InspectActiveSession WalletInvocationEnvelope::Fresh override.
/// // Act: invoke build_wallet_port_payload with Default::default() and with the InspectActiveSession envelope override.
/// // Assert: default payload carries SignExplicitNonceIntent with a signing request and passes isolation validation, while overridden payload carries InspectActiveSession with signing_request == None.
/// use wallet_port::declaration::{
///     WalletCustodyIsolationPosture, WalletInputOverrides, WalletOperationKind, build_wallet_input,
/// };
/// use wallet_port::port::{
///     WalletInvocationEnvelope, WalletPortPayloadOverrides, build_wallet_port_payload,
/// };
///
/// // Arrange
/// let inspect_envelope = WalletInvocationEnvelope::Fresh(build_wallet_input(
///     WalletInputOverrides {
///         operation: Some(WalletOperationKind::InspectActiveSession),
///         ..WalletInputOverrides::default()
///     },
/// ));
///
/// // Act
/// let default_payload = build_wallet_port_payload(WalletPortPayloadOverrides::default());
/// let inspect_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
///     execution_context: None,
///     envelope: Some(inspect_envelope),
/// });
/// let WalletInvocationEnvelope::Fresh(default_input) = default_payload.envelope;
/// let WalletInvocationEnvelope::Fresh(inspect_input) = inspect_payload.envelope;
///
/// // Assert
/// assert_eq!(
///     default_input.operation,
///     WalletOperationKind::SignExplicitNonceIntent
/// );
/// assert!(default_input.signing_request.is_some());
/// assert_eq!(
///     default_input.validate_signing_only_isolation(),
///     Ok(WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets)
/// );
/// assert_eq!(
///     inspect_input.operation,
///     WalletOperationKind::InspectActiveSession
/// );
/// assert!(inspect_input.signing_request.is_none());
/// ```
#[must_use]
pub fn build_wallet_port_payload(overrides: WalletPortPayloadOverrides) -> WalletPortPayload {
    WalletPortPayload {
        execution_context: overrides
            .execution_context
            .unwrap_or_else(|| build_wallet_execution_context(Default::default())),
        envelope: overrides.envelope.unwrap_or_else(|| {
            WalletInvocationEnvelope::Fresh(build_wallet_input(Default::default()))
        }),
    }
}
