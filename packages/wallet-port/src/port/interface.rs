//! Per-call parameter carrier [`WalletPortParams`], non-irreversible invocation envelope [`WalletInvocationEnvelope`], and move-only payload [`WalletPortPayload`] for [`super`].

use crate::declaration::{WalletExecutionContext, WalletInput, WalletStagePlanParams};

/// Per-call stage plan parameters passed across [`super::IWalletPort::invoke`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32
/// // Contract: WalletPortParams wraps fold-admitted WalletStagePlanParams across Base eip155 and Chain_PQ chainpq with deterministic total Ord ordering in BTreeSet.
/// // Arrange: one Base eip155 Eip1193BaseEip712 stage plan and one Chain_PQ chainpq WalletConnectChainPqSignIntent stage plan enforcing the 12 KiB Chain_PQ RPC ceiling and MlDsa87 authority.
/// // Act: wrap both plans in WalletPortParams, insert them into a BTreeSet, and inspect protocol, namespace, and signing schemes.
/// // Assert: Base params precede Chain_PQ params under Ord, and Chain_PQ params preserve ChainPqCtSignIntent, Caip2ChainNamespace::ChainPq, and SignatureSchemeId::MlDsa87.
/// use std::collections::BTreeSet;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, IntentActionKind,
/// };
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use wallet_port::declaration::{
///     Caip10AccountId, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES, WalletCallBounds,
///     WalletCallBoundsConstructorParams, WalletOperationKind, WalletPqAnchorRequirement,
///     WalletPresenceTicketPolicy, WalletSessionAuthPolicy, WalletSessionFormDescriptor,
///     WalletSigningProtocol, WalletSigningRequestFormDescriptor, WalletStagePlanParams,
///     WalletStagePlanParamsConstructorParams,
/// };
/// use wallet_port::port::WalletPortParams;
///
/// // Arrange
/// let base_account =
///     Caip10AccountId::try_from_caip10_text(&format!("eip155:8453:0x{}", "24".repeat(20)))?;
/// let base_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let base_bounds = WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
///     signing_deadline_millis: 30_000,
///     max_rpc_response_bytes: 8_192,
///     max_transient_retries: 2,
///     initial_backoff_millis: Some(250),
///     max_backoff_millis: Some(2_000),
/// })?;
/// let base_plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
///     operation: WalletOperationKind::SignExplicitNonceIntent,
///     target_chain_id: base_account.chain_id().clone(),
///     expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
///     expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///     expected_signing_request_form: Some(WalletSigningRequestFormDescriptor::BaseEip712),
///     expected_signer_account: base_account,
///     allowed_target_contracts: BTreeSet::from([base_contract]),
///     allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
///     allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
///     pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
///     presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
///     session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///     call_bounds: base_bounds,
/// })?;
///
/// let pq_account =
///     Caip10AccountId::try_from_caip10_text(&format!("chainpq:512001:0x{}", "42".repeat(64)))?;
/// let pq_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let pq_bounds = WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
///     signing_deadline_millis: 30_000,
///     max_rpc_response_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
///     max_transient_retries: 2,
///     initial_backoff_millis: Some(250),
///     max_backoff_millis: Some(2_000),
/// })?;
/// let pq_plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
///     operation: WalletOperationKind::SignExplicitNonceIntent,
///     target_chain_id: pq_account.chain_id().clone(),
///     expected_signing_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
///     expected_session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
///     expected_signing_request_form: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
///     expected_signer_account: pq_account,
///     allowed_target_contracts: BTreeSet::from([pq_contract]),
///     allowed_actions: BTreeSet::from([IntentActionKind::RotatePqKeyCommitment]),
///     allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::MlDsa87]),
///     pq_anchor_requirement: WalletPqAnchorRequirement::RotationGuardedMlDsa87,
///     presence_ticket_policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
///     session_auth_policy: WalletSessionAuthPolicy::MemoryOnlyVerificationToken,
///     call_bounds: pq_bounds,
/// })?;
///
/// // Act
/// let base_params = WalletPortParams { plan_params: base_plan };
/// let pq_params = WalletPortParams { plan_params: pq_plan };
/// let ordered: Vec<WalletPortParams> =
///     BTreeSet::from([pq_params.clone(), base_params.clone()]).into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered, vec![base_params, pq_params.clone()]);
/// assert_eq!(
///     pq_params.plan_params.target_chain_id().namespace(),
///     Caip2ChainNamespace::ChainPq
/// );
/// assert_eq!(
///     pq_params.plan_params.expected_signing_protocol(),
///     WalletSigningProtocol::ChainPqCtSignIntent
/// );
/// assert_eq!(
///     pq_params.plan_params.allowed_signing_schemes(),
///     &BTreeSet::from([SignatureSchemeId::MlDsa87])
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletPortParams {
    /// Fold-admitted stage plan parameters governing wallet operation, `CAIP-2`/`CAIP-10` scoping, signing protocol, form descriptors, policies, and call bounds.
    pub plan_params: WalletStagePlanParams,
}

/// Non-irreversible move-only (`!Clone`, `!Copy`) invocation envelope for [`super::IWalletPort::invoke`] (`IW-07`, `BS32`).
///
/// Declares `Fresh(WalletInput)` alone and omits any `ResumeByKey` arm because `wallet-port` is signing-only and non-irreversible (`WalletEffectPosture::SigningOnlyNonIrreversible`, `performs_irreversible_effect() == false`) with zero durable `idempotency-store-port` custody.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum WalletInvocationEnvelope {
    /// Fresh signing-only wallet invocation carrying move-only [`WalletInput`].
    Fresh(WalletInput),
}

/// Move-only (`!Clone`, `!Copy`) per-call execution payload pairing secret-free [`WalletExecutionContext`] with [`WalletInvocationEnvelope`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32
/// // Contract: WalletPortPayload pairs a narrowed WalletExecutionContext with WalletInvocationEnvelope::Fresh, satisfies Send + Sync + 'static, enforces signing-only isolation, and redacts raw secret and nonce bytes under Debug.
/// // Arrange: a StageExecution WalletExecutionContext and a WalletInput carrying a Base Eip1193BaseEip712 session binding, a PresenceConfirmationNonce SingleUseWrapper, and a MemoryOnly VerificationSecret SecretWrapper.
/// // Act: construct WalletPortPayload, assert Send + Sync + 'static, format via Debug, and evaluate validate_signing_only_isolation on the Fresh input.
/// // Assert: WalletEffectPosture::SigningOnlyNonIrreversible is non-irreversible, isolation validation returns SigningOnlyZeroCustodySecrets, and Debug output contains neither raw ASCII secret/nonce markers nor their decimal byte arrays.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretWrapper,
///     SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use wallet_port::declaration::{
///     Caip10AccountId, WalletCustodyIsolationPosture, WalletEffectPosture, WalletExecutionContext,
///     WalletExecutionContextConstructorParams, WalletIdentifier, WalletInput, WalletOperationKind,
///     WalletSessionBinding, WalletSessionBindingConstructorParams, WalletSessionBindingView,
///     WalletSessionFormDescriptor, WalletSigningProtocol,
/// };
/// use wallet_port::port::{WalletInvocationEnvelope, WalletPortPayload};
///
/// fn assert_send_sync_static<T: Send + Sync + 'static>() {}
///
/// // Arrange
/// assert_send_sync_static::<WalletInvocationEnvelope>();
/// assert_send_sync_static::<WalletPortPayload>();
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest {
///         bytes: [0x33_u8; KEYED_DIGEST_BYTE_LENGTH],
///     },
/// })?;
/// let execution_context = WalletExecutionContext::try_new(WalletExecutionContextConstructorParams {
///     idempotency_key,
///     input_fingerprint,
/// })?;
/// let account =
///     Caip10AccountId::try_from_caip10_text(&format!("eip155:8453:0x{}", "24".repeat(20)))?;
/// let session_binding = WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
///     form_descriptor: WalletSessionFormDescriptor::Eip1193BaseEip712,
///     view: WalletSessionBindingView {
///         wallet_identifier: WalletIdentifier::Eip1193,
///         active_chain_id: account.chain_id().clone(),
///         active_account: account,
///         signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
///         signer_scheme: SignatureSchemeId::Secp256k1,
///         signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
///     },
/// })?;
/// let secret_marker = b"VERIFY-TOKEN-DO-NOT-PRINT-SECRET";
/// let nonce_marker = b"NONCE-MARKER-16!";
/// let auth_token = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: secret_marker.len(),
///     },
///     secret_bytes: secret_marker.to_vec(),
/// })?;
/// let presence_ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///         declared_byte_length: nonce_marker.len(),
///     },
///     material: SingleUseMaterial::Public(nonce_marker.to_vec()),
/// })?;
///
/// // Act
/// let payload = WalletPortPayload {
///     execution_context,
///     envelope: WalletInvocationEnvelope::Fresh(WalletInput {
///         operation: WalletOperationKind::InspectActiveSession,
///         session_binding,
///         signing_request: None,
///         signer_key_commitment: None,
///         pq_rotation_anchor: None,
///         presence_ticket: Some(presence_ticket),
///         session_auth_token: Some(auth_token),
///     }),
/// };
/// let debug_text = format!("{payload:?}");
/// let secret_decimal = format!("{secret_marker:?}");
/// let nonce_decimal = format!("{nonce_marker:?}");
/// let WalletInvocationEnvelope::Fresh(input) = payload.envelope;
/// let posture = input.validate_signing_only_isolation()?;
///
/// // Assert
/// assert!(!WalletEffectPosture::SigningOnlyNonIrreversible.performs_irreversible_effect());
/// assert_eq!(
///     posture,
///     WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets
/// );
/// assert!(!debug_text.contains("VERIFY-TOKEN-DO-NOT-PRINT-SECRET"));
/// assert!(!debug_text.contains(&secret_decimal));
/// assert!(!debug_text.contains("NONCE-MARKER-16!"));
/// assert!(!debug_text.contains(&nonce_decimal));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct WalletPortPayload {
    /// Narrowed non-`SagaRun` execution idempotency key and keyed input fingerprint for span correlation and payload verification.
    pub execution_context: WalletExecutionContext,
    /// Non-irreversible invocation envelope delivering [`WalletInput`].
    pub envelope: WalletInvocationEnvelope,
}
