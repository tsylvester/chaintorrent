//! Concrete-independent external wallet refusal detail enums and consuming narrowing sum for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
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
    Caip10AccountId, WalletDeclarationError, WalletIdentifier, WalletInputSlot,
    WalletOperationKind, WalletOutputSlot, WalletPresenceTicketPolicy, WalletSigningProtocol,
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
}

/// Complete closed family-level refusal detail covering all `13` live refusal variants plus data-only [`WalletRefusalDetail::ReplayedFailure`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32, BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW
/// // Contract: LiveWalletRefusalDetail widens losslessly into WalletRefusalDetail and WalletRefusalDetail::into_narrowing separates live refusals from replayed settlement outcomes.
/// // Arrange: a LiveWalletRefusalDetail::UnselectedIdentifier and a WalletRefusalDetail::ReplayedFailure over a validated ObservedSettlementOutcome.
/// // Act: widen the live refusal via into_refusal_detail and narrow both details via into_narrowing.
/// // Assert: the live detail round-trips into WalletRefusalDetailNarrowing::Live and the replayed detail narrows into WalletRefusalDetailNarrowing::Replayed.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
///     ObservedSettlementFactKind, ObservedSettlementOutcome,
///     ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
/// };
/// use wallet_port::declaration::WalletIdentifier;
/// use wallet_port::error::{
///     LiveWalletRefusalDetail, WalletRefusalDetail, WalletRefusalDetailNarrowing,
/// };
///
/// // Arrange
/// let live = LiveWalletRefusalDetail::UnselectedIdentifier {
///     identifier: WalletIdentifier::WalletConnect,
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
/// let narrowed_replayed = replayed.into_narrowing();
///
/// // Assert
/// assert_eq!(narrowed_live, WalletRefusalDetailNarrowing::Live(live));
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
