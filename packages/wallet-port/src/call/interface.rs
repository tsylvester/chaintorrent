//! Production member-registration, four-slot family-call parameter/payload, and direct `Send`-future signature types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::declaration::{
    WalletExecutionContext, WalletIdentifier, WalletMemberDeclaration, WalletOutput,
    WalletStagePlanParams,
};
use crate::error::WalletError;
use crate::port::{IWalletPort, WalletInvocationEnvelope};

/// Dynamically dispatchable `Send + Sync` external wallet port handle shared inside [`WalletCallDeps`] (`IW-07`, `BS32`).
pub type WalletPortHandle = Arc<dyn IWalletPort>;

/// Registered `wallet-port` family member pairing a member's [`WalletMemberDeclaration`] with its [`WalletPortHandle`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v4, BS32@v4, BRANCH-REGISTERED-MEMBER-DEBUG-METADATA
/// // Contract: WalletRegisteredMember and WalletCallDeps render declaration metadata and an opaque port label via Debug without requiring IWalletPort: Debug or exposing adapter internals.
/// // Arrange: a minimal non-Debug IWalletPort implementation paired with a canonical Eip1193BaseOnly WalletMemberDeclaration inside WalletRegisteredMember and WalletCallDeps.
/// // Act: format both WalletRegisteredMember and WalletCallDeps via std::fmt::Debug.
/// // Assert: both Debug strings render WalletRegisteredMember and declaration metadata with the static opaque-port label and zero concrete adapter details.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind,
/// };
/// use wallet_port::call::{WalletCallDeps, WalletPortHandle, WalletRegisteredMember};
/// use wallet_port::declaration::{
///     CanonicalWalletDeclarationParams, CanonicalWalletNamespaceProfile, Eip155Caip10AccountId,
///     Eip155Caip10AccountIdConstructorParams, VerifiedEvmContractSet,
///     VerifiedEvmContractSetConstructorParams, WalletCallBounds, WalletCallBoundsConstructorParams,
///     WalletIdentifier, WalletMemberDeclaration, WalletSessionAuthPolicy,
/// };
/// use wallet_port::error::{
///     LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
///     WalletError, WalletFailedCapability, WalletRecoveryAction,
/// };
/// use wallet_port::port::{
///     IWalletPort, WalletPortCallFuture, WalletPortParams, WalletPortPayload,
/// };
///
/// struct OpaqueExamplePort;
///
/// impl IWalletPort for OpaqueExamplePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: WalletPortParams,
///         _payload: WalletPortPayload,
///     ) -> WalletPortCallFuture<'a> {
///         Box::pin(async move {
///             Err(WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
///                 disposition: RecoverableWalletDisposition::ValueRefusal,
///                 failed_capability: WalletFailedCapability::MemberDispatch,
///                 member_id: Some(WalletIdentifier::Eip1193),
///                 recovery_action: WalletRecoveryAction::SelectConfiguredMember,
///                 detail: LiveWalletRefusalDetail::UnselectedIdentifier {
///                     identifier: WalletIdentifier::Eip1193,
///                 },
///                 unconsumed_presence_ticket: None,
///             }))
///         })
///     }
/// }
///
/// // Arrange
/// let chain_id = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })?;
/// let primary_account = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
///     chain_id,
///     address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
/// })?;
/// let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let contracts = VerifiedEvmContractSet::try_new(VerifiedEvmContractSetConstructorParams {
///     contracts: BTreeSet::from([contract]),
/// })?;
/// let call_bounds = WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
///     signing_deadline_millis: 30_000,
///     max_rpc_response_bytes: 8_192,
///     max_transient_retries: 1,
///     initial_backoff_millis: Some(250),
///     max_backoff_millis: Some(1_000),
/// })?;
/// let declaration = WalletMemberDeclaration::from_profile(CanonicalWalletDeclarationParams {
///     profile: CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
///         primary_account,
///         contracts,
///         call_bounds,
///     },
///     primary_action: IntentActionKind::Lock,
///     additional_actions: BTreeSet::new(),
///     session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///     declared_inner_families: BTreeSet::new(),
/// });
/// let port: WalletPortHandle = Arc::new(OpaqueExamplePort);
/// let member = WalletRegisteredMember { declaration, port };
/// let deps = WalletCallDeps {
///     members: BTreeMap::from([(WalletIdentifier::Eip1193, member.clone())]),
/// };
///
/// // Act
/// let member_debug = format!("{member:?}");
/// let deps_debug = format!("{deps:?}");
///
/// // Assert
/// assert!(member_debug.contains("WalletRegisteredMember"));
/// assert!(member_debug.contains("<dyn IWalletPort>"));
/// assert!(!member_debug.contains("OpaqueExamplePort"));
/// assert!(deps_debug.contains("WalletCallDeps"));
/// assert!(deps_debug.contains("Eip1193"));
/// assert!(deps_debug.contains("<dyn IWalletPort>"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct WalletRegisteredMember {
    /// Static member declaration admitted during DAG fold and evaluated ahead of port invocation.
    pub declaration: WalletMemberDeclaration,
    /// Shared dynamically dispatchable external wallet port handle.
    pub port: WalletPortHandle,
}

/// Deterministic ordered dispatch table keying registered members by [`WalletIdentifier`] (`HashMap` forbidden).
pub type WalletMemberMap = BTreeMap<WalletIdentifier, WalletRegisteredMember>;

/// Dependency bundle for [`super::call_wallet`] holding only registered external wallet members (admitting an empty map under the default local-custody daemon profile per `IW-07`).
#[derive(Clone, Debug)]
pub struct WalletCallDeps {
    /// Registered `IWalletPort` members paired with their declarations in canonical [`WalletIdentifier`] `Ord` order.
    pub members: WalletMemberMap,
}

/// Four-slot family-call dispatch parameters pairing the target [`WalletIdentifier`] with fold-admitted [`WalletStagePlanParams`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v4, BS32@v4, BRANCH-CLOSED-SET-AND-PARAMS-ORDER
/// // Contract: WalletCallParams derives deterministic total Ord ordering by (identifier, plan_params) across Base eip155 and Chain_PQ chainpq stage plans in a BTreeSet.
/// // Arrange: one Eip1193 Base EIP-712 WalletCallParams and one WalletConnect Chain_PQ ct_signIntent WalletCallParams.
/// // Act: insert both into a BTreeSet in reverse order and collect into a Vec.
/// // Assert: Eip1193 Base params precede WalletConnect Chain_PQ params in strictly ascending Ord order.
/// use std::collections::BTreeSet;
///
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::intent_and_voucher_forms::IntentActionKind;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use wallet_port::call::WalletCallParams;
/// use wallet_port::declaration::{
///     Caip10AccountId, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES, WalletCallBounds,
///     WalletCallBoundsConstructorParams, WalletIdentifier, WalletOperationKind,
///     WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
///     WalletSessionFormDescriptor, WalletSigningProtocol, WalletSigningRequestFormDescriptor,
///     WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
/// };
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
///     max_transient_retries: 1,
///     initial_backoff_millis: Some(250),
///     max_backoff_millis: Some(1_000),
/// })?;
/// let eip1193_params = WalletCallParams {
///     identifier: WalletIdentifier::Eip1193,
///     plan_params: WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
///         operation: WalletOperationKind::InspectActiveSession,
///         target_chain_id: base_account.chain_id().clone(),
///         expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
///         expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///         expected_signing_request_form: None,
///         expected_signer_account: base_account,
///         allowed_target_contracts: BTreeSet::from([base_contract]),
///         allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
///         allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
///         pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
///         presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
///         session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///         call_bounds: base_bounds,
///     })?,
/// };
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
///     max_transient_retries: 1,
///     initial_backoff_millis: Some(250),
///     max_backoff_millis: Some(1_000),
/// })?;
/// let wc_params = WalletCallParams {
///     identifier: WalletIdentifier::WalletConnect,
///     plan_params: WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
///         operation: WalletOperationKind::SignExplicitNonceIntent,
///         target_chain_id: pq_account.chain_id().clone(),
///         expected_signing_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
///         expected_session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
///         expected_signing_request_form: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
///         expected_signer_account: pq_account,
///         allowed_target_contracts: BTreeSet::from([pq_contract]),
///         allowed_actions: BTreeSet::from([IntentActionKind::RotatePqKeyCommitment]),
///         allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::MlDsa87]),
///         pq_anchor_requirement: WalletPqAnchorRequirement::RotationGuardedMlDsa87,
///         presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
///         session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///         call_bounds: pq_bounds,
///     })?,
/// };
///
/// // Act
/// let ordered: Vec<WalletCallParams> =
///     BTreeSet::from([wc_params.clone(), eip1193_params.clone()])
///         .into_iter()
///         .collect();
///
/// // Assert
/// assert_eq!(ordered, vec![eip1193_params, wc_params]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletCallParams {
    /// Selected external wallet family member identifier.
    pub identifier: WalletIdentifier,
    /// Fold-admitted stage plan parameters governing operation, namespace, forms, policies, and call bounds.
    pub plan_params: WalletStagePlanParams,
}

/// Move-only (`!Clone`, `!Copy`) four-slot family-call payload pairing secret-free [`WalletExecutionContext`] with [`WalletInvocationEnvelope`] (`IW-07`, `BS32`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct WalletCallPayload {
    /// Narrowed non-`SagaRun` execution idempotency key and keyed input fingerprint.
    pub execution_context: WalletExecutionContext,
    /// Non-irreversible invocation envelope delivering [`crate::declaration::WalletInput`].
    pub envelope: WalletInvocationEnvelope,
}

/// Direct two-arm return alias for [`super::call_wallet`] yielding move-only [`WalletOutput`] or thread-safe [`WalletError`] with zero return wrapper.
pub type WalletCallReturn = Result<WalletOutput, WalletError>;

/// Heap-allocated [`Send`] future returned by [`super::call_wallet`], borrowing `&'a WalletCallDeps`.
pub type WalletCallFuture<'a> = Pin<Box<dyn Future<Output = WalletCallReturn> + Send + 'a>>;

/// Four-slot family-call function pointer signature implemented by [`super::call_wallet`].
pub type WalletCallFn =
    for<'a> fn(&'a WalletCallDeps, WalletCallParams, WalletCallPayload) -> WalletCallFuture<'a>;
