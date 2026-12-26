//! Public four-slot reusable port-contract runner types, regression fixture, errors, and function signature aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use crate::call::{
    WalletConsumerContractError, WalletConsumerRegressionCase, WalletPortHandle,
    WalletProducerContractError, WalletProducerRegressionCase, WalletRegisteredMember,
};
use crate::declaration::{
    WalletExecutionContext, WalletIdentifier, WalletOperationKind, WalletSessionBinding,
    WalletSigningRequest, WalletStagePlanParams,
};
use crate::error::{WalletDisposition, WalletFailedCapability, WalletRecoveryAction};

use super::interface::WalletPortContractCheck;

/// Four-slot dependency bundle holding the four [`crate::port::IWalletPort`] handles exercised by [`super::run_wallet_port_contract`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v3, BS32@v3, BRANCH-ERROR-DISPLAY-SOURCE-AND-DEPS-DEBUG
/// // Contract: WalletPortContractDeps formats ready_member alongside static opaque-port labels via Debug without exposing concrete adapter internals or secret bytes.
/// // Arrange: default WalletPortContractDeps constructed by build_wallet_port_contract_deps.
/// // Act: format deps via std::fmt::Debug.
/// // Assert: Debug output names WalletPortContractDeps and <dyn IWalletPort> while omitting concrete substitute internals.
/// use wallet_port::port_substitute::{
///     WalletPortContractDepsOverrides, build_wallet_port_contract_deps,
/// };
///
/// // Arrange
/// let deps = build_wallet_port_contract_deps(WalletPortContractDepsOverrides::default());
///
/// // Act
/// let debug_text = format!("{deps:?}");
///
/// // Assert
/// assert!(debug_text.contains("WalletPortContractDeps"));
/// assert!(debug_text.contains("<dyn IWalletPort>"));
/// assert!(!debug_text.contains("signature_seed"));
/// ```
#[derive(Clone)]
pub struct WalletPortContractDeps {
    /// Registered ready external wallet member (declaration plus live `IWalletPort` handle).
    pub ready_member: WalletRegisteredMember,
    /// `IWalletPort` handle configured on a mismatched chain or account to exercise `ChainOrAccountMismatch`.
    pub chain_or_account_mismatch_port: WalletPortHandle,
    /// `IWalletPort` handle simulating interactive human prompt rejection to exercise `UserPromptRejection`.
    pub user_rejection_port: WalletPortHandle,
    /// `IWalletPort` handle simulating pre-effect transport or deadline faults to exercise `PreEffectFaultTicketRecovery`.
    pub pre_effect_fault_port: WalletPortHandle,
}

/// Four-slot parameters selecting target [`WalletIdentifier`], bounded seeded case count, and deterministic seed for [`super::run_wallet_port_contract`] (`IW-07`, `BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletPortContractParams {
    /// Target external wallet member identifier matching `deps.ready_member.declaration.member_id()`.
    pub identifier: WalletIdentifier,
    /// Bounded seeded sample count in `MIN_WALLET_PORT_CONTRACT_CASES..=MAX_WALLET_PORT_CONTRACT_CASES`.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed controlling sample generation.
    pub seed: [u8; 32],
}

/// Cloneable persisted port-contract regression fixture replayed in sequence ahead of seeded generation (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPortRegressionCase {
    /// Closed port-contract check exercised by this regression case.
    pub check: WalletPortContractCheck,
    /// Narrowed execution context for replay.
    pub execution_context: WalletExecutionContext,
    /// Fold-admitted stage plan parameters for replay.
    pub plan_params: WalletStagePlanParams,
    /// Session binding supplied in `WalletInput::session_binding`.
    pub session_binding: WalletSessionBinding,
    /// Optional signing request supplied in `WalletInput::signing_request`.
    pub signing_request: Option<WalletSigningRequest>,
    /// Optional signer handshake key commitment supplied in `WalletInput::signer_key_commitment`.
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional post-quantum anchor commitment supplied in `WalletInput::pq_rotation_anchor`.
    pub pq_rotation_anchor: Option<PqKeyCommitment>,
    /// Optional raw public `PresenceConfirmationNonce` bytes materialized into a fresh move-only `SingleUseWrapper`.
    pub presence_ticket_bytes: Option<Vec<u8>>,
    /// Optional raw `VerificationSecret` bytes materialized into a fresh `SecretWrapper`.
    pub session_auth_bytes: Option<Vec<u8>>,
}

/// Four-slot payload grounding [`super::run_wallet_port_contract`] on `ready_member`'s live [`WalletSessionBinding`] and persisted regression fixtures (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPortContractPayload {
    /// Live active session binding matching `deps.ready_member`'s connected external wallet session.
    pub active_session: WalletSessionBinding,
    /// Persisted producer-contract regression cases forwarded to [`crate::call::run_wallet_producer_contract`].
    pub producer_regression_cases: Vec<WalletProducerRegressionCase>,
    /// Persisted consumer-contract regression cases forwarded to [`crate::call::run_wallet_consumer_contract`].
    pub consumer_regression_cases: Vec<WalletConsumerRegressionCase>,
    /// Persisted direct port-contract regression cases replayed in sequence ahead of seeded generation.
    pub port_regression_cases: Vec<WalletPortRegressionCase>,
}

/// Deterministic success summary returned by [`super::run_wallet_port_contract`] (`IW-07`, `BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletPortContractSuccessReturn {
    /// Number of closed [`WalletPortContractCheck`] invariants verified (`8`).
    pub checks_passed: u32,
    /// Total verified direct port-contract regression and seeded cases counted via `u32::checked_add`.
    pub cases_verified: u32,
    /// Verified case count returned by delegated [`crate::call::run_wallet_producer_contract`].
    pub producer_cases_verified: u32,
    /// Verified case count returned by delegated [`crate::call::run_wallet_consumer_contract`].
    pub consumer_cases_verified: u32,
}

/// Uniquely owned thread-safe failure error returned by [`super::run_wallet_port_contract`] (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v3, BS32@v3, BRANCH-ERROR-DISPLAY-SOURCE-AND-DEPS-DEBUG
/// // Contract: WalletPortContractError formats secret-free diagnostics via Display and returns Some from std::error::Error::source exclusively on ProducerContractFailed and ConsumerContractFailed while returning None on local variants including InvalidActiveSession.
/// // Arrange: InvalidActiveSession and ProducerContractFailed errors.
/// // Act: format both via Display and inspect std::error::Error::source().
/// // Assert: Display includes canonical diagnostic text, InvalidActiveSession source() is None, and ProducerContractFailed source() downcasts to WalletProducerContractError.
/// use std::error::Error;
///
/// use wallet_port::call::WalletProducerContractError;
/// use wallet_port::declaration::WalletIdentifier;
/// use wallet_port::port_substitute::WalletPortContractError;
///
/// // Arrange
/// let local = WalletPortContractError::InvalidActiveSession {
///     reason: "active_session form walletconnect_base_eip712 disagrees with eip1193".to_owned(),
/// };
/// let delegated = WalletPortContractError::ProducerContractFailed {
///     error: Box::new(WalletProducerContractError::UnregisteredTargetMember {
///         identifier: WalletIdentifier::Eip1193,
///     }),
/// };
///
/// // Act
/// let local_text = local.to_string();
/// let delegated_text = delegated.to_string();
///
/// // Assert
/// assert!(local_text.contains("walletconnect_base_eip712"));
/// assert!(local.source().is_none());
/// assert!(delegated_text.contains("eip1193"));
/// assert_eq!(
///     delegated
///         .source()
///         .and_then(|s| s.downcast_ref::<WalletProducerContractError>()),
///     Some(&WalletProducerContractError::UnregisteredTargetMember {
///         identifier: WalletIdentifier::Eip1193,
///     })
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletPortContractError {
    /// `params.proptest_cases` fell outside `MIN_WALLET_PORT_CONTRACT_CASES..=MAX_WALLET_PORT_CONTRACT_CASES`.
    InvalidCaseCount {
        /// Inclusive minimum allowed case count.
        min_cases: u32,
        /// Inclusive maximum allowed case count.
        max_cases: u32,
        /// Rejected case count supplied by the caller.
        actual_cases: u32,
    },
    /// `deps.ready_member.declaration.member_id()` disagreed with `params.identifier`.
    DeclarationIdentifierMismatch {
        /// Target member identifier supplied in `params.identifier`.
        expected: WalletIdentifier,
        /// Member identifier declared on `deps.ready_member.declaration`.
        declared: WalletIdentifier,
    },
    /// Caller-supplied `payload.active_session` violated one or more declaration admission invariants.
    InvalidActiveSession {
        /// Secret-free diagnostic text built from closed identifiers, form descriptors, and `WalletDeclarationError` `Display` text alone.
        reason: String,
    },
    /// Materializing a persisted regression or deterministic seeded fixture failed.
    FixtureConstructionFailed {
        /// Closed port-contract check whose fixture failed to materialize.
        check: WalletPortContractCheck,
        /// Secret-free diagnostic reason.
        reason: String,
    },
    /// Checked `u32::checked_add` case counter overflowed.
    CaseCounterOverflow,
    /// Delegated [`crate::call::run_wallet_producer_contract`] failed.
    ProducerContractFailed {
        /// Boxed upstream [`WalletProducerContractError`] exposed via `std::error::Error::source`.
        error: Box<WalletProducerContractError>,
    },
    /// Delegated [`crate::call::run_wallet_consumer_contract`] failed.
    ConsumerContractFailed {
        /// Boxed upstream [`WalletConsumerContractError`] exposed via `std::error::Error::source`.
        error: Box<WalletConsumerContractError>,
    },
    /// An admitted `ready_member` call unexpectedly returned `Err(WalletError)`.
    ExpectedSuccessRefused {
        /// Closed port-contract check expecting success.
        check: WalletPortContractCheck,
        /// Returned concrete-independent failure disposition.
        disposition: WalletDisposition,
        /// Returned failed capability.
        failed_capability: WalletFailedCapability,
        /// Returned recovery action.
        recovery_action: WalletRecoveryAction,
    },
    /// A refusal, mismatch, rejection, or pre-effect fault call unexpectedly returned `Ok(WalletOutput)`.
    ExpectedRefusalSucceeded {
        /// Closed port-contract check expecting refusal or fault.
        check: WalletPortContractCheck,
        /// Wallet operation that unexpectedly succeeded.
        operation: WalletOperationKind,
    },
    /// Emitted session, signed intent, unsigned frame, or presence commit receipt failed conformance.
    OutputConformanceFailed {
        /// Closed port-contract check observing output non-conformance.
        check: WalletPortContractCheck,
        /// Secret-free diagnostic reason.
        reason: String,
    },
    /// A refusal or fault call returned a wrong `WalletDisposition` or `WalletRecoveryAction`.
    UnexpectedRefusalClassification {
        /// Closed port-contract check observing misclassification.
        check: WalletPortContractCheck,
        /// Expected failure disposition.
        expected_disposition: WalletDisposition,
        /// Actual failure disposition returned.
        actual_disposition: WalletDisposition,
        /// Expected recovery action.
        expected_recovery_action: WalletRecoveryAction,
        /// Actual recovery action returned.
        actual_recovery_action: WalletRecoveryAction,
    },
    /// A refusal or fault call returned an unexpected `WalletRefusalDetail` or missing opaque member source.
    UnexpectedRefusalDetail {
        /// Closed port-contract check observing the unexpected detail.
        check: WalletPortContractCheck,
        /// Secret-free canonical refusal summary.
        actual_refusal_summary: String,
    },
    /// A refusal or pre-effect fault lost or mutated the inbound `SingleUseWrapper` presence ticket.
    UnconsumedPresenceTicketLostOrAltered {
        /// Closed port-contract check observing ticket loss or mutation.
        check: WalletPortContractCheck,
        /// Expected closed single-use form descriptor of the supplied ticket.
        expected_form: SingleUseFormDescriptor,
        /// Actual recovered single-use form descriptor, or `None` when omitted.
        actual_form: Option<SingleUseFormDescriptor>,
    },
}

/// Direct two-arm return alias for [`super::run_wallet_port_contract`].
pub type WalletPortContractReturn =
    Result<WalletPortContractSuccessReturn, WalletPortContractError>;

/// Heap-allocated [`Send`] future returned by [`super::run_wallet_port_contract`].
pub type WalletPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = WalletPortContractReturn> + Send + 'a>>;

/// Four-slot function pointer signature implemented by [`super::run_wallet_port_contract`].
pub type WalletPortContractFn = for<'a> fn(
    &'a WalletPortContractDeps,
    WalletPortContractParams,
    WalletPortContractPayload,
) -> WalletPortContractFuture<'a>;
