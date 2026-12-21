//! Pure deterministic pre-fold and pre-decode form acceptance function [`accept_wallet_forms`] instrumented directly via `tracing`.

use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::WalletInputSlot;

use super::checks::evaluate_wallet_forms;
use super::interface::{
    AcceptWalletFormsDeps, AcceptWalletFormsParams, AcceptWalletFormsPayload,
    AcceptWalletFormsReturn,
};

/// Evaluates pure deterministic pre-fold and pre-decode chain-namespace, signing-scheme, and signed-intent form acceptance for `wallet-port` (`IC-05`, `IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-07, BS32, BRANCH-ACCEPT-INSPECT-ACTIVE-SESSION, BRANCH-ACCEPT-SIGN-EXPLICIT-NONCE-INTENT, BRANCH-EXECUTION-SCOPE-REFUSED, BRANCH-SESSION-AUTH-SECRET-ISOLATION-OR-POLICY-REFUSED
/// // Contract: accept_wallet_forms admits valid Base EIP-712 SignExplicitNonceIntent and InspectActiveSession configurations into deterministic WalletOutputForms, while refusing SagaCompensation scopes and custody-protected HolderSeed secrets fail-closed.
/// // Arrange: canonical Eip1193BaseOnly WalletMemberDeclaration, matching Base SignExplicitNonceIntent and InspectActiveSession stage plans, and matching WalletInputForms.
/// // Act: call accept_wallet_forms on valid SignExplicitNonceIntent, valid InspectActiveSession, a SagaCompensation execution scope, and a HolderSeed session_auth_secret_form.
/// // Assert: valid calls return Ok(WalletOutputForms) matching plan_params.expected_output_forms(), while SagaCompensation and HolderSeed return ExecutionScopeUnsupported and ForbiddenSecretMaterialInWalletSlot.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use boundary_wrappers::secret_wrapper::{
///     SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind,
///     SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
/// use wallet_port::acceptance::{
///     AcceptWalletFormsDeps, AcceptWalletFormsParams, AcceptWalletFormsPayload,
///     WalletCompositionRefusal, accept_wallet_forms,
/// };
/// use wallet_port::declaration::{
///     CanonicalWalletDeclarationParams, CanonicalWalletNamespaceProfile, Eip155Caip10AccountId,
///     Eip155Caip10AccountIdConstructorParams, VerifiedEvmContractSet,
///     VerifiedEvmContractSetConstructorParams, WalletCallBounds, WalletCallBoundsConstructorParams,
///     WalletInputForms, WalletMemberDeclaration, WalletOperationKind, WalletOutputForms,
///     WalletOutputSlotInheritance, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
///     WalletSessionAuthPolicy, WalletSessionFormDescriptor, WalletSigningProtocol,
///     WalletSigningRequestFormDescriptor, WalletStagePlanParams,
///     WalletStagePlanParamsConstructorParams,
/// };
///
/// // Arrange
/// let deps = AcceptWalletFormsDeps;
/// let chain_id = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })?;
/// let primary_account = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
///     chain_id: chain_id.clone(),
///     address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
/// })?;
/// let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let contracts = VerifiedEvmContractSet::try_new(VerifiedEvmContractSetConstructorParams {
///     contracts: BTreeSet::from([contract.clone()]),
/// })?;
/// let call_bounds = WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
///     signing_deadline_millis: 30_000,
///     max_rpc_response_bytes: 16_384,
///     max_transient_retries: 1,
///     initial_backoff_millis: Some(250),
///     max_backoff_millis: Some(1_000),
/// })?;
/// let declaration = WalletMemberDeclaration::from_profile(CanonicalWalletDeclarationParams {
///     profile: CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
///         primary_account: primary_account.clone(),
///         contracts,
///         call_bounds,
///     },
///     primary_action: IntentActionKind::Lock,
///     additional_actions: BTreeSet::new(),
///     session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///     declared_inner_families: BTreeSet::new(),
/// });
/// let sign_plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
///     operation: WalletOperationKind::SignExplicitNonceIntent,
///     target_chain_id: chain_id.clone().into_caip2_chain_id(),
///     expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
///     expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///     expected_signing_request_form: Some(WalletSigningRequestFormDescriptor::BaseEip712),
///     expected_signer_account: primary_account.clone().into_caip10_account_id(),
///     allowed_target_contracts: BTreeSet::from([contract.clone()]),
///     allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
///     allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
///     pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
///     presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
///     session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///     call_bounds,
/// })?;
/// let inspect_plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
///     operation: WalletOperationKind::InspectActiveSession,
///     target_chain_id: chain_id.into_caip2_chain_id(),
///     expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
///     expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///     expected_signing_request_form: None,
///     expected_signer_account: primary_account.into_caip10_account_id(),
///     allowed_target_contracts: BTreeSet::from([contract]),
///     allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
///     allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
///     pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
///     presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
///     session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///     call_bounds,
/// })?;
/// let sign_payload = AcceptWalletFormsPayload {
///     input_forms: WalletInputForms {
///         operation: WalletOperationKind::SignExplicitNonceIntent,
///         session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///         signing_request_form: Some(WalletSigningRequestFormDescriptor::BaseEip712),
///         signer_commitment_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
///         pq_rotation_anchor_form: None,
///         presence_ticket_form: None,
///         session_auth_secret_form: None,
///     },
/// };
/// let inspect_payload = AcceptWalletFormsPayload {
///     input_forms: WalletInputForms {
///         operation: WalletOperationKind::InspectActiveSession,
///         session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///         signing_request_form: None,
///         signer_commitment_form: None,
///         pq_rotation_anchor_form: None,
///         presence_ticket_form: None,
///         session_auth_secret_form: None,
///     },
/// };
/// let forbidden_seed = SecretFormDescriptor::HolderSeed {
///     declared_byte_length: 32,
/// };
/// let seed_payload = AcceptWalletFormsPayload {
///     input_forms: WalletInputForms {
///         session_auth_secret_form: Some(forbidden_seed),
///         ..sign_payload.input_forms
///     },
/// };
///
/// // Act
/// let sign_admitted = accept_wallet_forms(
///     &deps,
///     AcceptWalletFormsParams {
///         declaration: declaration.clone(),
///         plan_params: sign_plan.clone(),
///         execution_scope: IdempotencyScopeKind::StageExecution,
///     },
///     sign_payload,
/// )?;
/// let inspect_admitted = accept_wallet_forms(
///     &deps,
///     AcceptWalletFormsParams {
///         declaration: declaration.clone(),
///         plan_params: inspect_plan.clone(),
///         execution_scope: IdempotencyScopeKind::InnerFamilyCall,
///     },
///     inspect_payload,
/// )?;
/// let scope_refused = accept_wallet_forms(
///     &deps,
///     AcceptWalletFormsParams {
///         declaration: declaration.clone(),
///         plan_params: sign_plan.clone(),
///         execution_scope: IdempotencyScopeKind::SagaCompensation,
///     },
///     sign_payload,
/// );
/// let secret_refused = accept_wallet_forms(
///     &deps,
///     AcceptWalletFormsParams {
///         declaration,
///         plan_params: sign_plan.clone(),
///         execution_scope: IdempotencyScopeKind::StageExecution,
///     },
///     seed_payload,
/// );
///
/// // Assert
/// assert_eq!(
///     sign_admitted,
///     WalletOutputForms {
///         operation: WalletOperationKind::SignExplicitNonceIntent,
///         verified_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///         emitted_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
///         inheritance: WalletOutputSlotInheritance::canonical(),
///     }
/// );
/// assert_eq!(sign_admitted, sign_plan.expected_output_forms());
/// assert_eq!(
///     inspect_admitted,
///     WalletOutputForms {
///         operation: WalletOperationKind::InspectActiveSession,
///         verified_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///         emitted_signed_intent_form: None,
///         inheritance: WalletOutputSlotInheritance::canonical(),
///     }
/// );
/// assert_eq!(inspect_admitted, inspect_plan.expected_output_forms());
/// assert_eq!(
///     scope_refused,
///     Err(WalletCompositionRefusal::ExecutionScopeUnsupported {
///         actual_scope: IdempotencyScopeKind::SagaCompensation,
///     })
/// );
/// assert_eq!(
///     secret_refused,
///     Err(WalletCompositionRefusal::ForbiddenSecretMaterialInWalletSlot {
///         custody_class: SecretCustodyClass::CustodyProtected,
///         material_kind: SecretMaterialKind::HolderSeed,
///         actual_form: forbidden_seed,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_wallet_forms(
    _deps: &AcceptWalletFormsDeps,
    params: AcceptWalletFormsParams,
    payload: AcceptWalletFormsPayload,
) -> AcceptWalletFormsReturn {
    let span = tracing::info_span!(
        "wallet_port.accept_wallet_forms",
        member_id = params.declaration.member_id().name(),
        execution_scope = params.execution_scope.name(),
        plan_operation = params.plan_params.operation().name(),
        input_operation = payload.input_forms.operation.name(),
        target_namespace = params.plan_params.target_chain_id().namespace().name(),
        session_form = payload.input_forms.session_form.name(),
    );
    let _entered = span.enter();
    match evaluate_wallet_forms(&params, payload) {
        Ok(output_forms) => {
            tracing::info!(
                outcome = "accepted",
                operation = output_forms.operation.name(),
                verified_session_form = output_forms.verified_session_form.name(),
                emitted_signed_intent_form = output_forms
                    .emitted_signed_intent_form
                    .map_or("none", SignedIntentFormDescriptor::name),
                "wallet_forms_accepted"
            );
            Ok(output_forms)
        }
        Err(refusal) => {
            tracing::warn!(
                outcome = "refused",
                refusal_kind = refusal.refusal_kind().name(),
                refused_input_slot = refusal
                    .refused_input_slot()
                    .map_or("none", WalletInputSlot::name),
                "wallet_forms_refused"
            );
            Err(refusal)
        }
    }
}
