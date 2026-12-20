//! Public `CAIP-10` account bindings, process-boundary call bounds, holder access scope, and execution-context types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ChainPqCaip2ChainId, Eip155Caip2ChainId, IntentActionKind,
};

use super::interface::WalletIdentifier;
use super::interface_error::WalletDeclarationError;

/// Boundary constructor parameters for [`Caip10AccountId::try_new`] (`BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Caip10AccountIdConstructorParams {
    /// Validated `CAIP-2` chain identifier (`eip155:<chain_id>` or `chainpq:<chain_id>`).
    pub chain_id: Caip2ChainId,
    /// Principal whose form matches `chain_id.namespace()` (`EvmBytes20` vs `ProtocolBytes64`).
    pub principal: PrincipalId,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Caip10NarrowedParts {
    Eip155 {
        chain_id: Eip155Caip2ChainId,
        address_bytes: [u8; EVM_PRINCIPAL_ID_BYTES],
    },
    ChainPq {
        chain_id: ChainPqCaip2ChainId,
        address_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    },
}

/// Validated `CAIP-10` `<namespace>:<chain_id>:0x<lowercase_hex>` account binding (`BS32`).
///
/// # Examples
///
/// ```
/// // Covers: BS32, BRANCH-CAIP10-PARSE-VALID-AND-NARROWING
/// // Contract: Caip10AccountId::try_from_caip10_text parses canonical lowercase Base and Chain_PQ accounts and narrows losslessly via into_narrowing.
/// // Arrange: valid Base eip155 and Chain_PQ chainpq CAIP-10 account strings.
/// // Act: parse both strings via try_from_caip10_text, narrow via into_narrowing, and widen via from_narrowed.
/// // Assert: namespaces, formatted Display text, narrowed address bytes, and round-trip widened values match exactly.
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use wallet_port::declaration::{
///     Caip10AccountId, Caip10AccountIdNarrowing, WalletDeclarationError,
/// };
///
/// // Arrange
/// let evm_text = format!("eip155:8453:0x{}", "24".repeat(20));
/// let pq_text = format!("chainpq:512001:0x{}", "42".repeat(64));
///
/// // Act
/// let evm = Caip10AccountId::try_from_caip10_text(&evm_text)?;
/// let pq = Caip10AccountId::try_from_caip10_text(&pq_text)?;
/// let narrowed = evm.clone().into_narrowing();
/// let widened = Caip10AccountId::from_narrowed(narrowed.clone());
///
/// // Assert
/// assert_eq!(evm.caip2_namespace(), Caip2ChainNamespace::Eip155);
/// assert_eq!(pq.caip2_namespace(), Caip2ChainNamespace::ChainPq);
/// assert_eq!(evm.to_string(), evm_text);
/// assert_eq!(pq.to_string(), pq_text);
/// match &narrowed {
///     Caip10AccountIdNarrowing::Eip155(narrow) => assert_eq!(narrow.address_bytes(), &[0x24_u8; 20]),
///     Caip10AccountIdNarrowing::ChainPq(_) => unreachable!("eip155 text narrows to Eip155"),
/// }
/// assert_eq!(widened, evm);
/// # Ok::<(), WalletDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Caip10AccountId {
    pub(super) chain_id: Caip2ChainId,
    pub(super) principal: PrincipalId,
    pub(super) caip10_text: String,
    pub(super) narrowed: Caip10NarrowedParts,
}

/// Two-arm boundary return type for [`Caip10AccountId::try_new`] and [`Caip10AccountId::try_from_caip10_text`].
pub type Caip10AccountIdReturn = Result<Caip10AccountId, WalletDeclarationError>;

/// Boundary constructor parameters for [`Eip155Caip10AccountId::try_new`] (`BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Eip155Caip10AccountIdConstructorParams {
    /// Validated `Base` `eip155:<chain_id>` chain identifier.
    pub chain_id: Eip155Caip2ChainId,
    /// Non-zero `20`-byte EVM account address bytes.
    pub address_bytes: [u8; EVM_PRINCIPAL_ID_BYTES],
}

/// Namespace-narrowed `Base` `eip155:<chain_id>:0x<40_hex>` account binding (`BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Eip155Caip10AccountId {
    pub(super) chain_id: Eip155Caip2ChainId,
    pub(super) address_bytes: [u8; EVM_PRINCIPAL_ID_BYTES],
    pub(super) inner: Caip10AccountId,
}

/// Two-arm boundary return type for [`Eip155Caip10AccountId::try_new`].
pub type Eip155Caip10AccountIdReturn = Result<Eip155Caip10AccountId, WalletDeclarationError>;

/// Boundary constructor parameters for [`ChainPqCaip10AccountId::try_new`] (`BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqCaip10AccountIdConstructorParams {
    /// Validated `Chain_PQ` `chainpq:<chain_id>` chain identifier.
    pub chain_id: ChainPqCaip2ChainId,
    /// Non-zero `64`-byte `Chain_PQ` account principal bytes.
    pub address_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Namespace-narrowed `Chain_PQ` `chainpq:<chain_id>:0x<128_hex>` account binding (`BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqCaip10AccountId {
    pub(super) chain_id: ChainPqCaip2ChainId,
    pub(super) address_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) inner: Caip10AccountId,
}

/// Two-arm boundary return type for [`ChainPqCaip10AccountId::try_new`].
pub type ChainPqCaip10AccountIdReturn = Result<ChainPqCaip10AccountId, WalletDeclarationError>;

/// Closed consuming namespace-narrowing sum partitioning a validated [`Caip10AccountId`] without re-validation (`BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Caip10AccountIdNarrowing {
    /// Narrowed `Base` `eip155` account binding.
    Eip155(Eip155Caip10AccountId),
    /// Narrowed `Chain_PQ` `chainpq` account binding.
    ChainPq(ChainPqCaip10AccountId),
}

/// Boundary constructor parameters for [`WalletCallBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletCallBoundsConstructorParams {
    /// Interactive signing deadline in milliseconds (`MIN_WALLET_SIGNING_DEADLINE_MILLIS..=MAX_WALLET_SIGNING_DEADLINE_MILLIS`).
    pub signing_deadline_millis: u64,
    /// Pre-parse ceiling on untrusted external-wallet RPC response bytes (`256..=65_536`).
    pub max_rpc_response_bytes: u32,
    /// Maximum pre-prompt transient transport retries (`0..=MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS`).
    pub max_transient_retries: u8,
    /// Initial retry backoff in milliseconds (`None` when `max_transient_retries == 0`).
    pub initial_backoff_millis: Option<u64>,
    /// Maximum retry backoff in milliseconds (`None` when `max_transient_retries == 0`).
    pub max_backoff_millis: Option<u64>,
}

/// Validated bounded deadline, pre-parse RPC intake ceiling, and transient retry policy for external wallet calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletCallBounds {
    pub(super) signing_deadline_millis: u64,
    pub(super) max_rpc_response_bytes: u32,
    pub(super) max_transient_retries: u8,
    pub(super) initial_backoff_millis: Option<u64>,
    pub(super) max_backoff_millis: Option<u64>,
}

/// Two-arm boundary return type for [`WalletCallBounds::try_new`].
pub type WalletCallBoundsReturn = Result<WalletCallBounds, WalletDeclarationError>;

/// Two-arm borrowed slice return type for [`WalletCallBounds::admit_raw_rpc_response_bytes`].
pub type RawWalletRpcBytesAdmissionReturn<'a> = Result<&'a [u8], WalletDeclarationError>;

/// Boundary constructor parameters for [`VerifiedChainPqCallBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqCallBoundsConstructorParams {
    /// Validated [`WalletCallBounds`] meeting the `MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES` floor.
    pub call_bounds: WalletCallBounds,
}

/// Validated [`WalletCallBounds`] guaranteed to meet `MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES` for infallible `Chain_PQ` profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqCallBounds {
    pub(super) call_bounds: WalletCallBounds,
}

/// Two-arm boundary return type for [`VerifiedChainPqCallBounds::try_new`].
pub type VerifiedChainPqCallBoundsReturn =
    Result<VerifiedChainPqCallBounds, WalletDeclarationError>;

/// Boundary constructor parameters for [`VerifiedEip155AccountSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedEip155AccountSetConstructorParams {
    /// Non-empty bounded set of `Base` `eip155` `CAIP-10` signer accounts (`1..=MAX_WALLET_ALLOWED_ACCOUNTS`) spanning at most `MAX_WALLET_ALLOWED_CHAINS` chains.
    pub accounts: BTreeSet<Eip155Caip10AccountId>,
}

/// Validated non-empty bounded set of `Base` `eip155` `CAIP-10` signer accounts and their covered `CAIP-2` chains for infallible `EIP-1193` scope construction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedEip155AccountSet {
    pub(super) accounts: BTreeSet<Eip155Caip10AccountId>,
    pub(super) allowed_chains: BTreeSet<Caip2ChainId>,
    pub(super) allowed_accounts: BTreeSet<Caip10AccountId>,
}

/// Two-arm boundary return type for [`VerifiedEip155AccountSet::try_new`].
pub type VerifiedEip155AccountSetReturn = Result<VerifiedEip155AccountSet, WalletDeclarationError>;

/// Boundary constructor parameters for [`VerifiedEvmContractSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedEvmContractSetConstructorParams {
    /// Non-empty bounded set of `EvmBytes20` target contract principals (`1..=MAX_WALLET_ALLOWED_CONTRACTS`).
    pub contracts: BTreeSet<PrincipalId>,
}

/// Validated non-empty bounded set of `EvmBytes20` target contract principals for infallible `Base` scope construction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedEvmContractSet {
    pub(super) contracts: BTreeSet<PrincipalId>,
}

/// Two-arm boundary return type for [`VerifiedEvmContractSet::try_new`].
pub type VerifiedEvmContractSetReturn = Result<VerifiedEvmContractSet, WalletDeclarationError>;

/// Boundary constructor parameters for [`VerifiedChainPqContractSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqContractSetConstructorParams {
    /// Non-empty bounded set of `ProtocolBytes64` target contract principals (`1..=MAX_WALLET_ALLOWED_CONTRACTS`).
    pub contracts: BTreeSet<PrincipalId>,
}

/// Validated non-empty bounded set of `ProtocolBytes64` target contract principals for infallible `Chain_PQ` declaration profiles.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqContractSet {
    pub(super) contracts: BTreeSet<PrincipalId>,
}

/// Two-arm boundary return type for [`VerifiedChainPqContractSet::try_new`].
pub type VerifiedChainPqContractSetReturn =
    Result<VerifiedChainPqContractSet, WalletDeclarationError>;

/// Boundary constructor parameters for [`VerifiedDualChainContractSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedDualChainContractSetConstructorParams {
    /// Non-empty set of `Base` `EvmBytes20` target contract principals.
    pub base_contracts: BTreeSet<PrincipalId>,
    /// Non-empty set of `Chain_PQ` `ProtocolBytes64` target contract principals (`base_contracts.len() + chain_pq_contracts.len() <= MAX_WALLET_ALLOWED_CONTRACTS`).
    pub chain_pq_contracts: BTreeSet<PrincipalId>,
}

/// Validated non-empty dual-chain (`EvmBytes20` + `ProtocolBytes64`) target contract set whose combined cardinality fits within `MAX_WALLET_ALLOWED_CONTRACTS`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedDualChainContractSet {
    pub(super) contracts: BTreeSet<PrincipalId>,
}

/// Two-arm boundary return type for [`VerifiedDualChainContractSet::try_new`].
pub type VerifiedDualChainContractSetReturn =
    Result<VerifiedDualChainContractSet, WalletDeclarationError>;

/// Boundary constructor parameters for [`VerifiedWalletConnectScope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedWalletConnectScopeConstructorParams {
    /// Non-empty bounded set of allowed `CAIP-2` chain identifiers (`1..=MAX_WALLET_ALLOWED_CHAINS`).
    pub allowed_chains: BTreeSet<Caip2ChainId>,
    /// Non-empty bounded set of allowed `CAIP-10` signer accounts covered by `allowed_chains` (`1..=MAX_WALLET_ALLOWED_ACCOUNTS`).
    pub allowed_accounts: BTreeSet<Caip10AccountId>,
    /// Non-empty bounded set of allowed contract principals whose forms match `allowed_chains` (`1..=MAX_WALLET_ALLOWED_CONTRACTS`).
    pub allowed_contracts: BTreeSet<PrincipalId>,
}

/// Validated bounded `WalletConnect` chain, account, and target-contract allowlist bundle.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedWalletConnectScope {
    pub(super) allowed_chains: BTreeSet<Caip2ChainId>,
    pub(super) allowed_accounts: BTreeSet<Caip10AccountId>,
    pub(super) allowed_contracts: BTreeSet<PrincipalId>,
}

/// Two-arm boundary return type for [`VerifiedWalletConnectScope::try_new`].
pub type VerifiedWalletConnectScopeReturn =
    Result<VerifiedWalletConnectScope, WalletDeclarationError>;

/// Closed typed-state chain-and-contract scope consumed infallibly by [`WalletAccessScope::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedWalletChainScope {
    /// `EIP-1193` scope strictly confined to `Base` `eip155:<chain_id>` accounts and `EvmBytes20` contracts (`BS32`).
    Eip1193Base {
        /// Verified non-empty bounded `Base` `eip155` signer account and chain allowlists.
        accounts: VerifiedEip155AccountSet,
        /// Verified non-empty bounded `EvmBytes20` target contract allowlist.
        contracts: VerifiedEvmContractSet,
    },
    /// `WalletConnect v2` scope over validated `Base` and/or `Chain_PQ` chains, accounts, and contracts (`BS32`).
    WalletConnectScoped(VerifiedWalletConnectScope),
}

/// Pre-validated constructor parameters for infallible [`WalletAccessScope::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedWalletAccessScopeParams {
    /// Pre-validated member-bound chain, account, and contract scope.
    pub chain_scope: ValidatedWalletChainScope,
    /// Mandatory primary allowed intent action guaranteeing a non-empty action allowlist.
    pub primary_action: IntentActionKind,
    /// Optional additional allowed intent actions.
    pub additional_actions: BTreeSet<IntentActionKind>,
}

/// Boundary constructor parameters for [`WalletAccessScope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletAccessScopeConstructorParams {
    /// External wallet member owning this scoped handle.
    pub wallet_identifier: WalletIdentifier,
    /// Non-empty bounded set of allowed `CAIP-2` chain identifiers (`1..=MAX_WALLET_ALLOWED_CHAINS`).
    pub allowed_chains: BTreeSet<Caip2ChainId>,
    /// Non-empty bounded set of allowed `CAIP-10` signer accounts (`1..=MAX_WALLET_ALLOWED_ACCOUNTS`).
    pub allowed_accounts: BTreeSet<Caip10AccountId>,
    /// Non-empty bounded set of allowed target contract principals (`1..=MAX_WALLET_ALLOWED_CONTRACTS`).
    pub allowed_contracts: BTreeSet<PrincipalId>,
    /// Non-empty set of allowed intent actions.
    pub allowed_actions: BTreeSet<IntentActionKind>,
}

/// Validated holder-scoped least-authority external wallet allowlist (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletAccessScope {
    pub(super) wallet_identifier: WalletIdentifier,
    pub(super) allowed_chains: BTreeSet<Caip2ChainId>,
    pub(super) allowed_accounts: BTreeSet<Caip10AccountId>,
    pub(super) allowed_contracts: BTreeSet<PrincipalId>,
    pub(super) allowed_actions: BTreeSet<IntentActionKind>,
}

/// Two-arm boundary return type for [`WalletAccessScope::try_new`].
pub type WalletAccessScopeReturn = Result<WalletAccessScope, WalletDeclarationError>;

/// Boundary constructor parameters for [`WalletExecutionContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletExecutionContextConstructorParams {
    /// Stage or inner-call idempotency key (`SagaRun` refused).
    pub idempotency_key: StageIdempotencyKey,
    /// Secret-safe keyed input fingerprint for this wallet stage call.
    pub input_fingerprint: InputFingerprint,
}

/// Pre-validated constructor parameters for infallible [`WalletExecutionContext::from_execution_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedWalletExecutionContextParams {
    /// Narrowed non-`SagaRun` execution idempotency key.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Secret-safe keyed input fingerprint for this wallet stage call.
    pub input_fingerprint: InputFingerprint,
}

/// Validated non-`SagaRun` wallet execution context pairing narrowed idempotency key and input fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletExecutionContext {
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
}

/// Two-arm boundary return type for [`WalletExecutionContext::try_new`].
pub type WalletExecutionContextReturn = Result<WalletExecutionContext, WalletDeclarationError>;
