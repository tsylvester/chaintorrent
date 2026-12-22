//! Concrete-independent external wallet refusal detail enums and consuming narrowing sum for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, ObservedSettlementOutcome};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, IntentNonce, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    Caip10AccountId, WalletCallBounds, WalletCrossSlotRelation, WalletDeclarationError,
    WalletIdentifier, WalletInputSlot, WalletOperationKind, WalletOutputInheritanceRule,
    WalletOutputSlot, WalletPresenceTicketPolicy, WalletSigningProtocol,
};

/// Closed slot-acceptance refusal identifier over [`crate::declaration`] slot enums without stringly-typed slot names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletRefusedSlot {
    /// Refused external wallet operation kind.
    Operation {
        /// Operation kind that failed acceptance.
        received: WalletOperationKind,
    },
    /// Refused external wallet input slot.
    Input {
        /// Input slot whose receipt or form failed acceptance.
        slot: WalletInputSlot,
    },
    /// Refused external wallet output slot.
    Output {
        /// Output slot whose emitted form failed acceptance.
        slot: WalletOutputSlot,
    },
}

/// Closed `IW-07` signing-only secret-isolation and presence-ticket policy violation detail carrying zero raw secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletSecretIsolationRefusal {
    /// Custody-protected or non-transport cryptographic secret material attempted to cross an external wallet boundary.
    ForbiddenSecretMaterial {
        /// Forbidden secret material classification.
        material_kind: SecretMaterialKind,
        /// Forbidden secret custody classification.
        custody_class: SecretCustodyClass,
    },
    /// Presence-confirmation ticket violated the declared single-use ticket policy.
    InvalidPresenceTicket {
        /// Policy enforced by the wallet stage.
        policy: WalletPresenceTicketPolicy,
        /// Form descriptor of the presented single-use wrapper, or `None` when mandatory and absent.
        actual_form: Option<SingleUseFormDescriptor>,
    },
    /// Transport authentication token violated the declared session-auth policy.
    UnexpectedTransportAuthToken {
        /// Form descriptor of the unexpected secret wrapper.
        actual_form: SecretFormDescriptor,
    },
}

/// Closed holder-scoped least-authority access-scope refusal detail (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletAccessScopeRefusal {
    /// Target `CAIP-2` chain fell outside the scoped handle's allowed chain set.
    Chain {
        /// Boxed disallowed `CAIP-2` chain identifier.
        chain_id: Box<Caip2ChainId>,
    },
    /// Signer `CAIP-10` account fell outside the scoped handle's allowed account set.
    Account {
        /// Boxed disallowed `CAIP-10` account binding.
        account: Box<Caip10AccountId>,
    },
    /// Target contract principal fell outside the scoped handle's allowed contract set or expected form.
    TargetContract {
        /// Boxed disallowed target contract principal.
        target_contract: Box<PrincipalId>,
        /// Expected principal form descriptor for the target chain namespace.
        expected_principal_form: PrincipalIdFormDescriptor,
    },
    /// Intent action fell outside the scoped handle's allowed action set.
    Action {
        /// Disallowed intent action kind.
        action_kind: IntentActionKind,
    },
}

/// Closed composition-contract refusal detail over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`] (`IW-07`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v2, XA-04@v2, BRANCH-CLOSED-SET-ORDER@v2, BRANCH-SECRET-SAFE-DIAGNOSTIC-DISPLAY-AND-DEBUG@v2
/// // Contract: WalletCompositionContractRefusal orders deterministically by variant then field and formats via closed-set canonical spellings, numeric wire codes, and Debug-quoted unrecognized names.
/// // Arrange: distinct WalletCompositionContractRefusal variants including UnsupportedExecutionScope, UnknownAcceptanceRefusalKindName, and UnknownAcceptanceRefusalKindWireCode wrapped in WalletError.
/// // Act: collect variants into a BTreeSet and format Display and Debug output for a CompositionContract WalletError.
/// // Assert: BTreeSet iteration preserves canonical variant order and diagnostics render canonical spellings and Debug-quoted unrecognized names.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use wallet_port::declaration::WalletIdentifier;
/// use wallet_port::error::{
///     LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
///     WalletCompositionContractRefusal, WalletError, WalletFailedCapability, WalletRecoveryAction,
/// };
///
/// // Arrange
/// let scope_refusal = WalletCompositionContractRefusal::UnsupportedExecutionScope {
///     actual_scope: IdempotencyScopeKind::SagaRun,
/// };
/// let name_refusal = WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindName {
///     unrecognized_name: String::from("bad_kind"),
/// };
/// let code_refusal = WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindWireCode {
///     wire_code: 99,
/// };
/// let ordered_input = [scope_refusal.clone(), name_refusal.clone(), code_refusal.clone()];
///
/// // Act
/// let sorted: Vec<WalletCompositionContractRefusal> = ordered_input
///     .iter()
///     .cloned()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let err = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
///     disposition: RecoverableWalletDisposition::ValueRefusal,
///     failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
///     member_id: Some(WalletIdentifier::Eip1193),
///     recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
///     detail: LiveWalletRefusalDetail::CompositionContract {
///         violation: name_refusal,
///     },
///     unconsumed_presence_ticket: None,
/// });
/// let display_text = err.to_string();
/// let debug_text = format!("{err:?}");
///
/// // Assert
/// assert_eq!(sorted.as_slice(), ordered_input.as_slice());
/// assert!(display_text.contains("composition_contract"));
/// assert!(display_text.contains("\"bad_kind\""));
/// assert!(debug_text.contains("CompositionContract"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletCompositionContractRefusal {
    /// Execution scope falls outside the wallet stage's admitted idempotency scopes.
    UnsupportedExecutionScope {
        /// Presented `IdempotencyScopeKind` that is unsupported for wallet execution.
        actual_scope: IdempotencyScopeKind,
    },
    /// Plan-level call bounds exceed the external wallet member's declared ceiling.
    CallBoundsExceedMemberCeiling {
        /// Boxed plan-level [`WalletCallBounds`] exceeding the member ceiling.
        plan_bounds: Box<WalletCallBounds>,
        /// Boxed member-declared ceiling [`WalletCallBounds`].
        member_bounds: Box<WalletCallBounds>,
    },
    /// Member declaration omitted a required cross-slot relation for `operation`.
    MissingRequiredCrossSlotRelation {
        /// External wallet operation whose declaration omitted the relation.
        operation: WalletOperationKind,
        /// Required [`WalletCrossSlotRelation`] omitted by the member declaration.
        missing_relation: WalletCrossSlotRelation,
    },
    /// Member declaration omitted a required output-slot inheritance rule for `operation`.
    MissingOutputInheritanceRule {
        /// External wallet operation whose declaration omitted the rule.
        operation: WalletOperationKind,
        /// Required [`WalletOutputInheritanceRule`] omitted by the member declaration.
        missing_rule: WalletOutputInheritanceRule,
    },
    /// Acceptance refusal-kind text admission received an unrecognized name.
    UnknownAcceptanceRefusalKindName {
        /// Unrecognized boundary acceptance refusal-kind spelling.
        unrecognized_name: String,
    },
    /// Acceptance refusal-kind wire admission received an unrecognized wire code.
    UnknownAcceptanceRefusalKindWireCode {
        /// Unrecognized boundary acceptance refusal-kind wire code.
        wire_code: u8,
    },
}

/// Closed live family-level refusal detail excluding [`WalletRefusalDetail::ReplayedFailure`] so live refusals pair safely with optional `SingleUseWrapper` recovery (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveWalletRefusalDetail {
    /// Slot receipt or form acceptance failed at the family gate.
    ReceiptFormRefusal {
        /// Closed slot or operation that was refused.
        refused_slot: WalletRefusedSlot,
    },
    /// Caller targeted an external wallet member not selected in the configured family plan.
    UnselectedIdentifier {
        /// Unselected external wallet member identifier.
        identifier: WalletIdentifier,
    },
    /// Another active lease currently owns the stage idempotency key.
    LiveLeaseConflict,
    /// Presented input fingerprint disagreed with the recorded fingerprint for the idempotency key.
    KeyPayloadMismatch,
    /// Single-use output for the idempotency key was already claimed.
    AlreadyClaimedSingleUseOutput,
    /// Signing-only secret-isolation or presence-ticket policy was violated (`IW-07`).
    SecretIsolation {
        /// Closed secret-isolation violation detail.
        violation: WalletSecretIsolationRefusal,
    },
    /// Upstream [`crate::declaration`] validation failed.
    DeclarationValidation {
        /// Boxed [`WalletDeclarationError`] preserved unchanged.
        error: Box<WalletDeclarationError>,
    },
    /// External wallet member does not support the requested `CAIP-2` namespace or signing protocol (`BS32`).
    NamespaceOrProtocol {
        /// External wallet member identifier.
        wallet_identifier: WalletIdentifier,
        /// Target `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
        /// Target signing protocol.
        protocol: WalletSigningProtocol,
    },
    /// Active external wallet chain or signer account disagreed with the expected signing session (`BS32`).
    ChainOrAccountMismatch {
        /// Expected `CAIP-2` chain identifier.
        expected_chain_id: Box<Caip2ChainId>,
        /// Actual active `CAIP-2` chain identifier reported by the wallet.
        actual_chain_id: Box<Caip2ChainId>,
        /// Expected `CAIP-10` signer account binding.
        expected_account: Box<Caip10AccountId>,
        /// Actual active `CAIP-10` signer account binding reported by the wallet.
        actual_account: Box<Caip10AccountId>,
    },
    /// Request exceeded the scoped handle's least-authority access bounds.
    AccessScope {
        /// Closed access-scope refusal detail.
        violation: WalletAccessScopeRefusal,
    },
    /// Signer scheme, post-quantum anchor, or key-commitment form lacked authority for the intent action (`BS32`).
    SignerAuthority {
        /// Target intent action kind.
        action_kind: IntentActionKind,
        /// Actual signer signature scheme presented.
        actual_scheme: SignatureSchemeId,
        /// Presented post-quantum anchor commitment form, if any.
        pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
        /// Presented signer handshake key-commitment form, if any.
        signer_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    },
    /// Interactive human signer rejected the external wallet prompt.
    UserPromptRejected {
        /// External wallet operation rejected by the user.
        operation: WalletOperationKind,
        /// Target `CAIP-2` chain identifier.
        target_chain_id: Box<Caip2ChainId>,
        /// Target `CAIP-10` signer account binding.
        signer_account: Box<Caip10AccountId>,
        /// Explicit intent nonce when the rejected prompt was for intent signing.
        intent_nonce: Option<IntentNonce>,
    },
    /// External wallet emitted a signed intent whose form disagreed with the declared output form.
    EmittedSignedIntentForm {
        /// Declared expected signed-intent form descriptor.
        expected_form: SignedIntentFormDescriptor,
        /// Actual emitted signed-intent form descriptor, or `None` when absent.
        actual_form: Option<SignedIntentFormDescriptor>,
    },
    /// Plan or member declaration violated a wallet composition contract (`IW-07`, `XA-04`).
    CompositionContract {
        /// Closed composition-contract refusal detail.
        violation: WalletCompositionContractRefusal,
    },
}

/// Complete closed family-level refusal detail covering all `14` live refusal variants plus data-only [`WalletRefusalDetail::ReplayedFailure`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v2, BS32, BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW@v2
/// // Contract: LiveWalletRefusalDetail widens losslessly into WalletRefusalDetail and WalletRefusalDetail::into_narrowing separates live refusals from replayed settlement outcomes.
/// // Arrange: LiveWalletRefusalDetail::UnselectedIdentifier, LiveWalletRefusalDetail::CompositionContract, and a WalletRefusalDetail::ReplayedFailure over a validated ObservedSettlementOutcome.
/// // Act: widen both live refusals via into_refusal_detail and narrow all three details via into_narrowing.
/// // Assert: both live details round-trip into WalletRefusalDetailNarrowing::Live and the replayed detail narrows into WalletRefusalDetailNarrowing::Replayed.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, IdempotencyScopeKind, ObservedServiceSettlement,
///     ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
///     ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
///     SettlementOutcomeRecordVersion,
/// };
/// use wallet_port::declaration::WalletIdentifier;
/// use wallet_port::error::{
///     LiveWalletRefusalDetail, WalletCompositionContractRefusal, WalletRefusalDetail,
///     WalletRefusalDetailNarrowing,
/// };
///
/// // Arrange
/// let live = LiveWalletRefusalDetail::UnselectedIdentifier {
///     identifier: WalletIdentifier::WalletConnect,
/// };
/// let live_contract = LiveWalletRefusalDetail::CompositionContract {
///     violation: WalletCompositionContractRefusal::UnsupportedExecutionScope {
///         actual_scope: IdempotencyScopeKind::SagaRun,
///     },
/// };
/// let observation = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
///     fact_kind: ObservedSettlementFactKind::NoEffectObserved,
///     observed_at_unix_millis: 1_700_000_000_000,
///     observed_fact_bytes: b"no_effect".to_vec(),
/// })?;
/// let outcome = ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
///     record_version: SettlementOutcomeRecordVersion::V1,
///     fencing_token: FencingToken::initial(),
///     settled_at_unix_millis: 1_700_000_000_500,
///     observation,
/// })?;
/// let replayed = WalletRefusalDetail::ReplayedFailure {
///     outcome: Box::new(outcome.clone()),
/// };
///
/// // Act
/// let widened = live.clone().into_refusal_detail();
/// let narrowed_live = widened.into_narrowing();
/// let widened_contract = live_contract.clone().into_refusal_detail();
/// let narrowed_contract = widened_contract.into_narrowing();
/// let narrowed_replayed = replayed.into_narrowing();
///
/// // Assert
/// assert_eq!(narrowed_live, WalletRefusalDetailNarrowing::Live(live));
/// assert_eq!(
///     narrowed_contract,
///     WalletRefusalDetailNarrowing::Live(live_contract)
/// );
/// assert_eq!(narrowed_replayed, WalletRefusalDetailNarrowing::Replayed(Box::new(outcome)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletRefusalDetail {
    /// Slot receipt or form acceptance failed at the family gate.
    ReceiptFormRefusal {
        /// Closed slot or operation that was refused.
        refused_slot: WalletRefusedSlot,
    },
    /// Caller targeted an external wallet member not selected in the configured family plan.
    UnselectedIdentifier {
        /// Unselected external wallet member identifier.
        identifier: WalletIdentifier,
    },
    /// Another active lease currently owns the stage idempotency key.
    LiveLeaseConflict,
    /// Presented input fingerprint disagreed with the recorded fingerprint for the idempotency key.
    KeyPayloadMismatch,
    /// Single-use output for the idempotency key was already claimed.
    AlreadyClaimedSingleUseOutput,
    /// Signing-only secret-isolation or presence-ticket policy was violated (`IW-07`).
    SecretIsolation {
        /// Closed secret-isolation violation detail.
        violation: WalletSecretIsolationRefusal,
    },
    /// Upstream [`crate::declaration`] validation failed.
    DeclarationValidation {
        /// Boxed [`WalletDeclarationError`] preserved unchanged.
        error: Box<WalletDeclarationError>,
    },
    /// External wallet member does not support the requested `CAIP-2` namespace or signing protocol (`BS32`).
    NamespaceOrProtocol {
        /// External wallet member identifier.
        wallet_identifier: WalletIdentifier,
        /// Target `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
        /// Target signing protocol.
        protocol: WalletSigningProtocol,
    },
    /// Active external wallet chain or signer account disagreed with the expected signing session (`BS32`).
    ChainOrAccountMismatch {
        /// Expected `CAIP-2` chain identifier.
        expected_chain_id: Box<Caip2ChainId>,
        /// Actual active `CAIP-2` chain identifier reported by the wallet.
        actual_chain_id: Box<Caip2ChainId>,
        /// Expected `CAIP-10` signer account binding.
        expected_account: Box<Caip10AccountId>,
        /// Actual active `CAIP-10` signer account binding reported by the wallet.
        actual_account: Box<Caip10AccountId>,
    },
    /// Request exceeded the scoped handle's least-authority access bounds.
    AccessScope {
        /// Closed access-scope refusal detail.
        violation: WalletAccessScopeRefusal,
    },
    /// Signer scheme, post-quantum anchor, or key-commitment form lacked authority for the intent action (`BS32`).
    SignerAuthority {
        /// Target intent action kind.
        action_kind: IntentActionKind,
        /// Actual signer signature scheme presented.
        actual_scheme: SignatureSchemeId,
        /// Presented post-quantum anchor commitment form, if any.
        pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
        /// Presented signer handshake key-commitment form, if any.
        signer_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    },
    /// Interactive human signer rejected the external wallet prompt.
    UserPromptRejected {
        /// External wallet operation rejected by the user.
        operation: WalletOperationKind,
        /// Target `CAIP-2` chain identifier.
        target_chain_id: Box<Caip2ChainId>,
        /// Target `CAIP-10` signer account binding.
        signer_account: Box<Caip10AccountId>,
        /// Explicit intent nonce when the rejected prompt was for intent signing.
        intent_nonce: Option<IntentNonce>,
    },
    /// External wallet emitted a signed intent whose form disagreed with the declared output form.
    EmittedSignedIntentForm {
        /// Declared expected signed-intent form descriptor.
        expected_form: SignedIntentFormDescriptor,
        /// Actual emitted signed-intent form descriptor, or `None` when absent.
        actual_form: Option<SignedIntentFormDescriptor>,
    },
    /// Plan or member declaration violated a wallet composition contract (`IW-07`, `XA-04`).
    CompositionContract {
        /// Closed composition-contract refusal detail.
        violation: WalletCompositionContractRefusal,
    },
    /// Replayed data-only settled failure outcome record from durable idempotency custody.
    ReplayedFailure {
        /// Boxed data-only [`ObservedSettlementOutcome`] without stored error objects.
        outcome: Box<ObservedSettlementOutcome>,
    },
}

/// Closed consuming partition of [`WalletRefusalDetail`] into live vs replayed settlement outcomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletRefusalDetailNarrowing {
    /// Live family-level refusal detail eligible for single-use recovery on recoverable dispositions.
    Live(LiveWalletRefusalDetail),
    /// Data-only replayed settlement failure outcome forbidding single-use ticket retention.
    Replayed(Box<ObservedSettlementOutcome>),
}
