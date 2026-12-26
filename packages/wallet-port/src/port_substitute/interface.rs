//! Public bounds, closed-set identifiers, stateful [`WalletPortSubstitute`] types, configuration/snapshot records, and error types for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, IntentActionKind, IntentNonce};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    Caip10AccountId, WalletDeclarationError, WalletIdentifier, WalletMemberDeclaration,
    WalletOperationKind, WalletSessionBinding, WalletSessionFormDescriptor,
};

pub use super::interface_contract::{
    WalletPortContractDeps, WalletPortContractError, WalletPortContractFn,
    WalletPortContractFuture, WalletPortContractParams, WalletPortContractPayload,
    WalletPortContractReturn, WalletPortContractSuccessReturn, WalletPortRegressionCase,
};

/// Maximum number of chronological call records retained inside [`WalletSubstituteSnapshot::recorded_calls`] (`4_096`).
pub const MAX_WALLET_SUBSTITUTE_RECORDED_CALLS: usize = 4_096;

/// Domain separation tag mixed into deterministic non-zero substitute signatures.
pub const WALLET_SUBSTITUTE_SIGNATURE_DOMAIN_TAG: &[u8] =
    b"chaintorrent.wallet-port.substitute-sig.v1";

/// Inclusive minimum deterministic seeded case count accepted by [`super::run_wallet_port_contract`] (`1`).
pub const MIN_WALLET_PORT_CONTRACT_CASES: u32 = 1_u32;

/// Inclusive maximum deterministic seeded case count accepted by [`super::run_wallet_port_contract`] (`256`).
pub const MAX_WALLET_PORT_CONTRACT_CASES: u32 = 256_u32;

/// Closed outer-edge response mode configuring [`WalletPortSubstitute`] service state and runtime refusal transitions (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v3, BS32@v3, BRANCH-CLOSED-SET-AND-PARAMS-ORDER, BRANCH-CLOSED-SET-SPELLING
/// // Contract: WalletSubstituteResponseMode::ALL ascends strictly in Ord, matches BTreeSet iteration order, and maps every variant to its canonical lowercase snake-case spelling.
/// // Arrange: WalletSubstituteResponseMode::ALL.
/// // Act: insert reversed ALL into a BTreeSet and map name() across all five variants.
/// // Assert: BTreeSet iteration order matches ALL and spellings match all five declared strings.
/// use std::collections::BTreeSet;
///
/// use wallet_port::port_substitute::WalletSubstituteResponseMode;
///
/// // Arrange
/// let all = WalletSubstituteResponseMode::ALL;
///
/// // Act
/// let ordered: Vec<WalletSubstituteResponseMode> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let names = all.map(WalletSubstituteResponseMode::name);
///
/// // Assert
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     names,
///     [
///         "admit_and_sign",
///         "reject_user_prompt",
///         "exceed_rpc_response_ceiling",
///         "transport_unavailable",
///         "signing_deadline_exceeded",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletSubstituteResponseMode {
    /// Admit valid requests matching live `active_session` and emit verified session or signed intent (`"admit_and_sign"`).
    AdmitAndSign,
    /// Refuse interactive prompt as human rejection (`"reject_user_prompt"`).
    RejectUserPrompt,
    /// Simulate an oversized external wallet RPC response tripping `WalletCallBounds::admit_raw_rpc_response_bytes` (`"exceed_rpc_response_ceiling"`).
    ExceedRpcResponseCeiling,
    /// Raise a pre-effect provider disconnection opaque transport error (`"transport_unavailable"`).
    TransportUnavailable,
    /// Raise a pre-effect signing deadline elapsed opaque transport error (`"signing_deadline_exceeded"`).
    SigningDeadlineExceeded,
}

/// Closed pre-effect transport fault classification carried inside [`WalletSubstituteTransportError`] (`IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletSubstituteTransportFaultKind {
    /// External wallet provider connection is unavailable or dropped (`"provider_disconnected"`).
    ProviderDisconnected,
    /// Interactive signing prompt deadline elapsed before completion (`"prompt_deadline_elapsed"`).
    PromptDeadlineElapsed,
}

/// Closed secret-free invocation disposition recorded inside [`WalletSubstituteRecordedCall`] (`IW-07`, `BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletSubstituteCallOutcome {
    /// Active external wallet session inspection succeeded (`"session_inspected"`).
    SessionInspected,
    /// Explicit-`IntentNonce` intent signing succeeded (`"intent_signed"`).
    IntentSigned,
    /// Isolation, form acceptance, receipt decoding, cross-slot, or signer authority check refused (`"receipt_or_isolation_refused"`).
    ReceiptOrIsolationRefused,
    /// Active external wallet session chain or account disagreed with the request (`"chain_or_account_mismatched"`).
    ChainOrAccountMismatched,
    /// Interactive human signer rejected the prompt (`"prompt_rejected"`).
    PromptRejected,
    /// Pre-effect transport fault, signing deadline expiry, or RPC ceiling overflow occurred (`"pre_effect_fault_raised"`).
    PreEffectFaultRaised,
}

/// Closed port-contract invariant identifier verified by [`super::run_wallet_port_contract`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v3, BS32@v3, BRANCH-CLOSED-SET-AND-PARAMS-ORDER, BRANCH-CLOSED-SET-SPELLING
/// // Contract: WalletPortContractCheck::ALL ascends strictly in Ord, matches BTreeSet iteration order, and maps all eight variants to distinct lowercase snake-case spellings.
/// // Arrange: WalletPortContractCheck::ALL.
/// // Act: collect reversed ALL into a BTreeSet and map name() across every variant.
/// // Assert: BTreeSet order matches ALL and all eight spellings match the declared contract names.
/// use std::collections::BTreeSet;
///
/// use wallet_port::port_substitute::WalletPortContractCheck;
///
/// // Arrange
/// let all = WalletPortContractCheck::ALL;
///
/// // Act
/// let ordered: Vec<WalletPortContractCheck> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let names = all.map(WalletPortContractCheck::name);
///
/// // Assert
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     names,
///     [
///         "active_session_inspection",
///         "explicit_nonce_intent_signing",
///         "signing_only_secret_isolation",
///         "namespace_and_scheme_scoping",
///         "access_scope_and_receipt_gate",
///         "chain_or_account_mismatch",
///         "user_prompt_rejection",
///         "pre_effect_fault_ticket_recovery",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletPortContractCheck {
    /// Active external wallet session inspection conformance (`"active_session_inspection"`).
    ActiveSessionInspection,
    /// Explicit-`IntentNonce` intent signing and unsigned-frame invariance (`"explicit_nonce_intent_signing"`).
    ExplicitNonceIntentSigning,
    /// Signing-only secret and single-use isolation enforcement (`"signing_only_secret_isolation"`).
    SigningOnlySecretIsolation,
    /// `CAIP-2` namespace and signing-scheme scoping enforcement (`"namespace_and_scheme_scoping"`).
    NamespaceAndSchemeScoping,
    /// Holder access-scope and product receipt-decode gate enforcement (`"access_scope_and_receipt_gate"`).
    AccessScopeAndReceiptGate,
    /// Active external wallet chain or signer account mismatch refusal (`"chain_or_account_mismatch"`).
    ChainOrAccountMismatch,
    /// Interactive user prompt rejection refusal (`"user_prompt_rejection"`).
    UserPromptRejection,
    /// Pre-effect transport/deadline fault classification with intact ticket recovery (`"pre_effect_fault_ticket_recovery"`).
    PreEffectFaultTicketRecovery,
}

/// Opaque pre-effect transport or deadline member error boxed inside [`crate::error::WalletError`] by [`WalletPortSubstitute`] (`IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletSubstituteTransportError {
    /// External wallet member identifier configured on the substitute.
    pub member_id: WalletIdentifier,
    /// Wallet operation interrupted before effect.
    pub operation: WalletOperationKind,
    /// Closed pre-effect transport or deadline fault kind.
    pub fault: WalletSubstituteTransportFaultKind,
    /// Interactive signing deadline in milliseconds declared by `plan_params.call_bounds()`.
    pub deadline_millis: u64,
}

/// Explicit initial configuration for [`WalletPortSubstitute::try_new`] (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPortSubstituteConfig {
    /// Static member declaration admitted for the substitute.
    pub declaration: WalletMemberDeclaration,
    /// Live active wallet session binding (validated against member, accepted forms, receipt, and supported schemes).
    pub active_session: WalletSessionBinding,
    /// Initial outer-edge response mode.
    pub response_mode: WalletSubstituteResponseMode,
    /// Non-zero `32`-byte deterministic seed driving substitute signature synthesis.
    pub signature_seed: [u8; 32],
}

/// Secret-free chronological audit record captured for each [`WalletPortSubstitute`] invocation (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletSubstituteRecordedCall {
    /// Saturating `1`-based chronological invocation sequence number.
    pub call_sequence: u64,
    /// Requested external wallet operation kind.
    pub operation: WalletOperationKind,
    /// Narrowed execution stage idempotency key from `WalletExecutionContext`.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Keyed input fingerprint from `WalletExecutionContext`.
    pub input_fingerprint: InputFingerprint,
    /// Target `CAIP-2` chain identifier declared in `params.plan_params`.
    pub target_chain_id: Caip2ChainId,
    /// Expected `CAIP-10` signer account declared in `params.plan_params`.
    pub expected_signer_account: Caip10AccountId,
    /// Decoded explicit `IntentNonce` when a valid signing request was decoded.
    pub intent_nonce: Option<IntentNonce>,
    /// Decoded `IntentActionKind` when a valid signing request was decoded.
    pub action_kind: Option<IntentActionKind>,
    /// Decoded signer `SignatureSchemeId` when a signing request or session was decoded.
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Whether an inbound `SingleUseWrapper` `presence_ticket` was supplied.
    pub had_presence_ticket: bool,
    /// Whether the inbound `SingleUseWrapper` `presence_ticket` was committed via `OutputEmission`.
    pub presence_ticket_committed: bool,
    /// Secret-free disposition recorded for this invocation.
    pub outcome: WalletSubstituteCallOutcome,
}

/// Deterministic ordered state snapshot returned by [`WalletPortSubstitute::snapshot`] (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletSubstituteSnapshot {
    /// External wallet member identifier declared on the substitute.
    pub member_id: WalletIdentifier,
    /// Current live active external wallet session binding.
    pub active_session: WalletSessionBinding,
    /// Current outer-edge response mode.
    pub response_mode: WalletSubstituteResponseMode,
    /// Total invocations processed (saturating).
    pub total_calls: u64,
    /// Total successful `InspectActiveSession` invocations (saturating).
    pub inspected_session_count: u64,
    /// Total successful `SignExplicitNonceIntent` invocations (saturating).
    pub signed_intent_count: u64,
    /// Total `RejectUserPrompt` refusals (saturating).
    pub rejected_prompt_count: u64,
    /// Total live active-session chain or account mismatch refusals (saturating).
    pub chain_or_account_mismatch_count: u64,
    /// Total pre-effect transport, deadline, and RPC ceiling failures (saturating).
    pub pre_effect_fault_count: u64,
    /// Total `SingleUseCommitMode::OutputEmission` presence-ticket commitments (saturating).
    pub committed_presence_ticket_count: u64,
    /// Deterministic ordered map of signed explicit `IntentNonce`s grouped by `CAIP-10` signer account.
    pub signed_nonces_by_account: BTreeMap<Caip10AccountId, BTreeSet<IntentNonce>>,
    /// Chronological invocation audit records capped at [`MAX_WALLET_SUBSTITUTE_RECORDED_CALLS`].
    pub recorded_calls: Vec<WalletSubstituteRecordedCall>,
    /// `true` once invocations exceed [`MAX_WALLET_SUBSTITUTE_RECORDED_CALLS`] and further audit entries are omitted.
    pub history_truncated: bool,
}

/// Uniquely owned thread-safe configuration, mutation, and snapshot error for [`WalletPortSubstitute`] (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletPortSubstituteError {
    /// Supplied `signature_seed` was all-zero (`[0_u8; 32]`).
    ZeroSignatureSeed,
    /// Supplied `active_session` form descriptor belongs to a different wallet member than `declaration.member_id()`.
    SessionFormMemberMismatch {
        /// Member identifier declared on `WalletMemberDeclaration`.
        declaration_member: WalletIdentifier,
        /// Rejected active session form descriptor.
        session_form: WalletSessionFormDescriptor,
    },
    /// Supplied `active_session` form descriptor is absent from `declaration.accepted_session_forms()`.
    SessionFormNotAcceptedByDeclaration {
        /// Member identifier declared on `WalletMemberDeclaration`.
        member_id: WalletIdentifier,
        /// Rejected active session form descriptor.
        session_form: WalletSessionFormDescriptor,
    },
    /// Decoded `active_session.signer_scheme` is absent from `declaration.supported_signing_schemes()`.
    SessionSignerSchemeUnsupported {
        /// Member identifier declared on `WalletMemberDeclaration`.
        member_id: WalletIdentifier,
        /// Unsupported signer signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Supplied `active_session` failed [`WalletSessionBinding::decode_receipt`].
    InvalidActiveSession {
        /// Boxed upstream [`WalletDeclarationError`] exposed via `std::error::Error::source`.
        error: Box<WalletDeclarationError>,
    },
    /// Internal single-lock state mutex was poisoned by an external panic.
    StateLockPoisoned,
}

/// Two-arm return alias for [`WalletPortSubstitute::try_new`].
pub type WalletPortSubstituteTryNewReturn = Result<WalletPortSubstitute, WalletPortSubstituteError>;

/// Two-arm return alias for [`WalletPortSubstitute::set_active_session`] and [`WalletPortSubstitute::set_response_mode`].
pub type WalletPortSubstituteMutationReturn = Result<(), WalletPortSubstituteError>;

/// Two-arm return alias for [`WalletPortSubstitute::snapshot`].
pub type WalletPortSubstituteSnapshotReturn =
    Result<WalletSubstituteSnapshot, WalletPortSubstituteError>;

#[derive(Debug)]
pub(super) struct WalletPortSubstituteInnerState {
    pub(super) active_session: WalletSessionBinding,
    pub(super) response_mode: WalletSubstituteResponseMode,
    pub(super) total_calls: u64,
    pub(super) inspected_session_count: u64,
    pub(super) signed_intent_count: u64,
    pub(super) rejected_prompt_count: u64,
    pub(super) chain_or_account_mismatch_count: u64,
    pub(super) pre_effect_fault_count: u64,
    pub(super) committed_presence_ticket_count: u64,
    pub(super) signed_nonces_by_account: BTreeMap<Caip10AccountId, BTreeSet<IntentNonce>>,
    pub(super) recorded_calls: Vec<WalletSubstituteRecordedCall>,
    pub(super) history_truncated: bool,
}

/// Stateful in-memory signing-only [`crate::port::IWalletPort`] substitute simulating session inspection, explicit-nonce intent signing, chain/account mismatch, user prompt rejection, RPC ceiling overflow, and pre-effect transport faults (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-TRY-NEW-VALID, BRANCH-SUBSTITUTE-MUTATE-AND-SNAPSHOT, BRANCH-SUBSTITUTE-INVOKE-INSPECT-ACTIVE-SESSION-SUCCESS@v3, BRANCH-SUBSTITUTE-INVOKE-SIGN-EXPLICIT-NONCE-INTENT-SUCCESS@v3
/// // Contract: WalletPortSubstitute::try_new constructs a stateful IWalletPort substitute that serves InspectActiveSession and SignExplicitNonceIntent while recording signed nonces and committed presence tickets in snapshot().
/// // Arrange: a default Eip1193 WalletPortSubstitute, an InspectActiveSession call, and a SignExplicitNonceIntent call carrying a 16-byte PresenceConfirmationNonce ticket.
/// // Act: invoke both operations via IWalletPort::invoke, poll both Send futures to Ready, and read snapshot().
/// // Assert: both calls succeed with decoded verified_session and SignedIntentProduct, presence_commit_receipt uses OutputEmission, and snapshot() records total_calls == 2, inspected_session_count == 1, signed_intent_count == 1, committed_presence_ticket_count == 1, and the signed IntentNonce.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
///     SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     SignedIntentFormDescriptor, SignedIntentReceiptParams,
/// };
/// use wallet_port::declaration::{
///     WalletInput, WalletOperationKind, WalletSessionBindingReceiptParams,
///     WalletSessionFormDescriptor, WalletStagePlanParamsConstructorParamsOverrides,
///     build_wallet_execution_context, build_wallet_session_binding, build_wallet_signing_request,
///     build_wallet_stage_plan_params,
/// };
/// use wallet_port::port::{
///     IWalletPort, WalletInvocationEnvelope, WalletPortParams, WalletPortPayload,
/// };
/// use wallet_port::port_substitute::{
///     WalletPortSubstituteConfigOverrides, build_wallet_port_substitute,
/// };
///
/// // Arrange
/// let substitute = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides::default());
/// let active_session = build_wallet_session_binding(Default::default());
/// let signing_request = build_wallet_signing_request(Default::default());
/// let inspect_plan = build_wallet_stage_plan_params(
///     WalletStagePlanParamsConstructorParamsOverrides {
///         operation: Some(WalletOperationKind::InspectActiveSession),
///         ..Default::default()
///     },
/// );
/// let sign_plan = build_wallet_stage_plan_params(Default::default());
/// let ticket = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///     form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///         declared_byte_length: 16,
///     }),
///     ..Default::default()
/// });
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(inspect_res) = substitute
///     .invoke(
///         WalletPortParams {
///             plan_params: inspect_plan,
///         },
///         WalletPortPayload {
///             execution_context: build_wallet_execution_context(Default::default()),
///             envelope: WalletInvocationEnvelope::Fresh(WalletInput {
///                 operation: WalletOperationKind::InspectActiveSession,
///                 session_binding: active_session.clone(),
///                 signing_request: None,
///                 signer_key_commitment: None,
///                 pq_rotation_anchor: None,
///                 presence_ticket: None,
///                 session_auth_token: None,
///             }),
///         },
///     )
///     .as_mut()
///     .poll(&mut cx)
/// else {
///     return Err("inspect future must resolve immediately".into());
/// };
/// let Poll::Ready(sign_res) = substitute
///     .invoke(
///         WalletPortParams {
///             plan_params: sign_plan,
///         },
///         WalletPortPayload {
///             execution_context: build_wallet_execution_context(Default::default()),
///             envelope: WalletInvocationEnvelope::Fresh(WalletInput {
///                 operation: WalletOperationKind::SignExplicitNonceIntent,
///                 session_binding: active_session.clone(),
///                 signing_request: Some(signing_request),
///                 signer_key_commitment: None,
///                 pq_rotation_anchor: None,
///                 presence_ticket: Some(ticket),
///                 session_auth_token: None,
///             }),
///         },
///     )
///     .as_mut()
///     .poll(&mut cx)
/// else {
///     return Err("sign future must resolve immediately".into());
/// };
/// let inspect_output = inspect_res?;
/// let sign_output = sign_res?;
/// let snap = substitute.snapshot()?;
/// let inspect_session_view =
///     inspect_output
///         .verified_session
///         .decode_receipt(WalletSessionBindingReceiptParams {
///             accepted_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///         })?;
/// let sign_session_view =
///     sign_output
///         .verified_session
///         .decode_receipt(WalletSessionBindingReceiptParams {
///             accepted_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///         })?;
///
/// // Assert
/// assert_eq!(inspect_output.operation, WalletOperationKind::InspectActiveSession);
/// assert_eq!(inspect_output.verified_session, active_session);
/// assert!(inspect_output.signed_intent.is_none());
/// assert_eq!(sign_output.operation, WalletOperationKind::SignExplicitNonceIntent);
/// assert_eq!(sign_output.verified_session, active_session);
/// assert_eq!(
///     inspect_session_view.active_account,
///     sign_session_view.active_account
/// );
/// let Some(signed_intent) = sign_output.signed_intent else {
///     return Err("expected emitted SignedIntentProduct".into());
/// };
/// let _decoded_intent = signed_intent.decode_receipt(SignedIntentReceiptParams {
///     accepted_form: SignedIntentFormDescriptor::EvmEip712,
/// })?;
/// assert_eq!(
///     sign_output.presence_commit_receipt.map(|r| r.commit_mode),
///     Some(SingleUseCommitMode::OutputEmission)
/// );
/// assert_eq!(snap.total_calls, 2);
/// assert_eq!(snap.inspected_session_count, 1);
/// assert_eq!(snap.signed_intent_count, 1);
/// assert_eq!(snap.committed_presence_ticket_count, 1);
/// assert_eq!(
///     snap.signed_nonces_by_account
///         .get(&sign_session_view.active_account)
///         .map(|set| set.len()),
///     Some(1)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct WalletPortSubstitute {
    pub(super) declaration: WalletMemberDeclaration,
    pub(super) signature_seed: [u8; 32],
    pub(super) state: Mutex<WalletPortSubstituteInnerState>,
}
