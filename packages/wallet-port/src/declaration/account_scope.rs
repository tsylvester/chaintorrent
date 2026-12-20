//! Implementations for `WalletCallBounds`, `Verified*` scope/bound builders, `WalletAccessScope`, and `WalletExecutionContext`.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
    StageIdempotencyKeyNarrowing,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind,
};

use super::interface::{
    MAX_WALLET_ALLOWED_ACCOUNTS, MAX_WALLET_ALLOWED_CHAINS, MAX_WALLET_ALLOWED_CONTRACTS,
    MAX_WALLET_RETRY_BACKOFF_MILLIS, MAX_WALLET_RPC_RESPONSE_CEILING_BYTES,
    MAX_WALLET_SIGNING_DEADLINE_MILLIS, MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS,
    MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES, MIN_WALLET_RETRY_BACKOFF_MILLIS,
    MIN_WALLET_RPC_RESPONSE_CEILING_BYTES, MIN_WALLET_SIGNING_DEADLINE_MILLIS,
    WalletDeclarationDomain, WalletIdentifier, WalletRequiredDeclarationSet, WalletSigningProtocol,
};
use super::interface_account_scope::{
    Caip10AccountId, RawWalletRpcBytesAdmissionReturn, ValidatedWalletAccessScopeParams,
    ValidatedWalletChainScope, ValidatedWalletExecutionContextParams, VerifiedChainPqCallBounds,
    VerifiedChainPqCallBoundsConstructorParams, VerifiedChainPqCallBoundsReturn,
    VerifiedChainPqContractSet, VerifiedChainPqContractSetConstructorParams,
    VerifiedChainPqContractSetReturn, VerifiedDualChainContractSet,
    VerifiedDualChainContractSetConstructorParams, VerifiedDualChainContractSetReturn,
    VerifiedEip155AccountSet, VerifiedEip155AccountSetConstructorParams,
    VerifiedEip155AccountSetReturn, VerifiedEvmContractSet,
    VerifiedEvmContractSetConstructorParams, VerifiedEvmContractSetReturn,
    VerifiedWalletConnectScope, VerifiedWalletConnectScopeConstructorParams,
    VerifiedWalletConnectScopeReturn, WalletAccessScope, WalletAccessScopeConstructorParams,
    WalletAccessScopeReturn, WalletCallBounds, WalletCallBoundsConstructorParams,
    WalletCallBoundsReturn, WalletExecutionContext, WalletExecutionContextConstructorParams,
    WalletExecutionContextReturn,
};
use super::interface_error::WalletDeclarationError;

fn ensure_non_empty_bounded_set<T>(
    set: &BTreeSet<T>,
    required_set: WalletRequiredDeclarationSet,
    max_items: usize,
) -> Result<(), WalletDeclarationError> {
    if set.is_empty() {
        return Err(WalletDeclarationError::EmptyRequiredDeclarationSet { required_set });
    }
    if set.len() > max_items {
        return Err(WalletDeclarationError::ScopeCollectionExceedsMaximum {
            domain: WalletDeclarationDomain::RequiredDeclarationSet,
            max_items,
            actual_items: set.len(),
        });
    }
    Ok(())
}

fn validate_typed_contract_set(
    contracts: BTreeSet<PrincipalId>,
    expected_form: PrincipalIdFormDescriptor,
) -> Result<BTreeSet<PrincipalId>, WalletDeclarationError> {
    ensure_non_empty_bounded_set(
        &contracts,
        WalletRequiredDeclarationSet::AllowedContracts,
        MAX_WALLET_ALLOWED_CONTRACTS,
    )?;
    for contract in &contracts {
        let form = contract.form_descriptor();
        if form != expected_form {
            return Err(
                WalletDeclarationError::ScopeContractPrincipalFormUnsupported {
                    contract_form: form,
                },
            );
        }
        contract
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: expected_form,
            })
            .map_err(WalletDeclarationError::DeploymentIdentity)?;
    }
    Ok(contracts)
}

impl WalletCallBounds {
    /// Validates signing deadline, pre-parse RPC ceiling, retry count, and ordered backoff bounds.
    pub fn try_new(params: WalletCallBoundsConstructorParams) -> WalletCallBoundsReturn {
        if !(MIN_WALLET_SIGNING_DEADLINE_MILLIS..=MAX_WALLET_SIGNING_DEADLINE_MILLIS)
            .contains(&params.signing_deadline_millis)
        {
            return Err(WalletDeclarationError::SigningDeadlineOutOfBounds {
                min_millis: MIN_WALLET_SIGNING_DEADLINE_MILLIS,
                max_millis: MAX_WALLET_SIGNING_DEADLINE_MILLIS,
                actual_millis: params.signing_deadline_millis,
            });
        }
        if !(MIN_WALLET_RPC_RESPONSE_CEILING_BYTES..=MAX_WALLET_RPC_RESPONSE_CEILING_BYTES)
            .contains(&params.max_rpc_response_bytes)
        {
            return Err(WalletDeclarationError::RpcResponseCeilingOutOfBounds {
                min_bytes: MIN_WALLET_RPC_RESPONSE_CEILING_BYTES,
                max_bytes: MAX_WALLET_RPC_RESPONSE_CEILING_BYTES,
                actual_bytes: params.max_rpc_response_bytes,
            });
        }
        if params.max_transient_retries > MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS {
            return Err(
                WalletDeclarationError::TransientRetryAttemptsExceedMaximum {
                    max_attempts: MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS,
                    actual_attempts: params.max_transient_retries,
                },
            );
        }
        if params.max_transient_retries == 0 {
            if params.initial_backoff_millis.is_some() || params.max_backoff_millis.is_some() {
                return Err(WalletDeclarationError::UnexpectedBackoffWithoutRetries);
            }
        } else {
            let (Some(initial), Some(max_backoff)) =
                (params.initial_backoff_millis, params.max_backoff_millis)
            else {
                return Err(WalletDeclarationError::MissingBackoffForRetries);
            };
            let upper = MAX_WALLET_RETRY_BACKOFF_MILLIS.min(params.signing_deadline_millis);
            if initial < MIN_WALLET_RETRY_BACKOFF_MILLIS
                || max_backoff < initial
                || max_backoff > upper
            {
                return Err(WalletDeclarationError::RetryBackoffOutOfBounds {
                    min_millis: MIN_WALLET_RETRY_BACKOFF_MILLIS,
                    max_millis: MAX_WALLET_RETRY_BACKOFF_MILLIS,
                    initial_millis: initial,
                    max_backoff_millis: max_backoff,
                    deadline_millis: params.signing_deadline_millis,
                });
            }
        }
        Ok(Self {
            signing_deadline_millis: params.signing_deadline_millis,
            max_rpc_response_bytes: params.max_rpc_response_bytes,
            max_transient_retries: params.max_transient_retries,
            initial_backoff_millis: params.initial_backoff_millis,
            max_backoff_millis: params.max_backoff_millis,
        })
    }

    /// Returns the interactive signing deadline in milliseconds.
    #[must_use]
    pub const fn signing_deadline_millis(self) -> u64 {
        self.signing_deadline_millis
    }

    /// Returns the pre-parse RPC response byte ceiling.
    #[must_use]
    pub const fn max_rpc_response_bytes(self) -> u32 {
        self.max_rpc_response_bytes
    }

    /// Returns the maximum pre-prompt transient transport retries.
    #[must_use]
    pub const fn max_transient_retries(self) -> u8 {
        self.max_transient_retries
    }

    /// Returns the optional initial retry backoff in milliseconds.
    #[must_use]
    pub const fn initial_backoff_millis(self) -> Option<u64> {
        self.initial_backoff_millis
    }

    /// Returns the optional maximum retry backoff in milliseconds.
    #[must_use]
    pub const fn max_backoff_millis(self) -> Option<u64> {
        self.max_backoff_millis
    }

    /// Returns `true` iff `self` meets the pre-parse RPC response floor for `namespace` (`12 KiB` on `ChainPq`).
    #[must_use]
    pub const fn admits_namespace_response_floor(self, namespace: Caip2ChainNamespace) -> bool {
        match namespace {
            Caip2ChainNamespace::Eip155 => true,
            Caip2ChainNamespace::ChainPq => {
                self.max_rpc_response_bytes >= MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES
            }
        }
    }

    /// Admits an untrusted external-wallet RPC response slice in place without copying.
    pub fn admit_raw_rpc_response_bytes<'a>(
        &self,
        raw_bytes: &'a [u8],
    ) -> RawWalletRpcBytesAdmissionReturn<'a> {
        if raw_bytes.is_empty() {
            return Err(WalletDeclarationError::EmptyWalletRpcResponse);
        }
        match u32::try_from(raw_bytes.len()) {
            Ok(len) if len <= self.max_rpc_response_bytes => Ok(raw_bytes),
            Ok(_) | Err(_) => Err(WalletDeclarationError::WalletRpcResponseExceedsCeiling {
                ceiling_bytes: self.max_rpc_response_bytes,
                actual_bytes: raw_bytes.len(),
            }),
        }
    }
}

impl VerifiedChainPqCallBounds {
    /// Validates that `params.call_bounds` satisfies the `12 KiB` `Chain_PQ` response ceiling floor.
    pub fn try_new(
        params: VerifiedChainPqCallBoundsConstructorParams,
    ) -> VerifiedChainPqCallBoundsReturn {
        if !params
            .call_bounds
            .admits_namespace_response_floor(Caip2ChainNamespace::ChainPq)
        {
            return Err(
                WalletDeclarationError::ChainPqRpcResponseCeilingBelowFloor {
                    min_chain_pq_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
                    actual_bytes: params.call_bounds.max_rpc_response_bytes(),
                },
            );
        }
        Ok(Self {
            call_bounds: params.call_bounds,
        })
    }

    /// Returns the underlying validated [`WalletCallBounds`].
    #[must_use]
    pub const fn call_bounds(self) -> WalletCallBounds {
        self.call_bounds
    }
}

impl VerifiedEip155AccountSet {
    /// Validates a non-empty bounded set of `Base` `eip155` `CAIP-10` signer accounts spanning at most `MAX_WALLET_ALLOWED_CHAINS` chains.
    pub fn try_new(
        params: VerifiedEip155AccountSetConstructorParams,
    ) -> VerifiedEip155AccountSetReturn {
        ensure_non_empty_bounded_set(
            &params.accounts,
            WalletRequiredDeclarationSet::AllowedAccounts,
            MAX_WALLET_ALLOWED_ACCOUNTS,
        )?;
        let mut allowed_chains = BTreeSet::new();
        let mut allowed_accounts = BTreeSet::new();
        for account in &params.accounts {
            allowed_chains.insert(account.chain_id().clone().into_caip2_chain_id());
            allowed_accounts.insert(account.clone().into_caip10_account_id());
        }
        ensure_non_empty_bounded_set(
            &allowed_chains,
            WalletRequiredDeclarationSet::AllowedChains,
            MAX_WALLET_ALLOWED_CHAINS,
        )?;
        Ok(Self {
            accounts: params.accounts,
            allowed_chains,
            allowed_accounts,
        })
    }

    /// Borrows the validated narrowed `Base` `eip155` signer account set.
    #[must_use]
    pub const fn accounts(
        &self,
    ) -> &BTreeSet<super::interface_account_scope::Eip155Caip10AccountId> {
        &self.accounts
    }

    /// Borrows the covered `Base` `CAIP-2` chain set.
    #[must_use]
    pub const fn allowed_chains(&self) -> &BTreeSet<Caip2ChainId> {
        &self.allowed_chains
    }

    /// Borrows the widened `CAIP-10` signer account set.
    #[must_use]
    pub const fn allowed_accounts(&self) -> &BTreeSet<Caip10AccountId> {
        &self.allowed_accounts
    }
}

impl VerifiedEvmContractSet {
    /// Validates a non-empty bounded set of `EvmBytes20` target contract principals.
    pub fn try_new(
        params: VerifiedEvmContractSetConstructorParams,
    ) -> VerifiedEvmContractSetReturn {
        let contracts =
            validate_typed_contract_set(params.contracts, PrincipalIdFormDescriptor::EvmBytes20)?;
        Ok(Self { contracts })
    }

    /// Borrows the validated `EvmBytes20` contract set.
    #[must_use]
    pub const fn contracts(&self) -> &BTreeSet<PrincipalId> {
        &self.contracts
    }
}

impl VerifiedChainPqContractSet {
    /// Validates a non-empty bounded set of `ProtocolBytes64` target contract principals.
    pub fn try_new(
        params: VerifiedChainPqContractSetConstructorParams,
    ) -> VerifiedChainPqContractSetReturn {
        let contracts = validate_typed_contract_set(
            params.contracts,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        )?;
        Ok(Self { contracts })
    }

    /// Borrows the validated `ProtocolBytes64` contract set.
    #[must_use]
    pub const fn contracts(&self) -> &BTreeSet<PrincipalId> {
        &self.contracts
    }
}

impl VerifiedDualChainContractSet {
    /// Validates non-empty `EvmBytes20` and `ProtocolBytes64` contract sets whose combined cardinality fits within `MAX_WALLET_ALLOWED_CONTRACTS`.
    pub fn try_new(
        params: VerifiedDualChainContractSetConstructorParams,
    ) -> VerifiedDualChainContractSetReturn {
        let base_set = VerifiedEvmContractSet::try_new(VerifiedEvmContractSetConstructorParams {
            contracts: params.base_contracts,
        })?;
        let pq_set =
            VerifiedChainPqContractSet::try_new(VerifiedChainPqContractSetConstructorParams {
                contracts: params.chain_pq_contracts,
            })?;
        let mut contracts = base_set.contracts;
        contracts.extend(pq_set.contracts);
        ensure_non_empty_bounded_set(
            &contracts,
            WalletRequiredDeclarationSet::AllowedContracts,
            MAX_WALLET_ALLOWED_CONTRACTS,
        )?;
        Ok(Self { contracts })
    }

    /// Borrows the validated combined `EvmBytes20` and `ProtocolBytes64` contract set.
    #[must_use]
    pub const fn contracts(&self) -> &BTreeSet<PrincipalId> {
        &self.contracts
    }
}

impl VerifiedWalletConnectScope {
    /// Validates bounded `WalletConnect` chains, accounts, and contracts.
    pub fn try_new(
        params: VerifiedWalletConnectScopeConstructorParams,
    ) -> VerifiedWalletConnectScopeReturn {
        let validated = WalletAccessScope::try_new(WalletAccessScopeConstructorParams {
            wallet_identifier: WalletIdentifier::WalletConnect,
            allowed_chains: params.allowed_chains,
            allowed_accounts: params.allowed_accounts,
            allowed_contracts: params.allowed_contracts,
            allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
        })?;
        Ok(Self {
            allowed_chains: validated.allowed_chains,
            allowed_accounts: validated.allowed_accounts,
            allowed_contracts: validated.allowed_contracts,
        })
    }

    /// Borrows the validated `CAIP-2` chain set.
    #[must_use]
    pub const fn allowed_chains(&self) -> &BTreeSet<Caip2ChainId> {
        &self.allowed_chains
    }

    /// Borrows the validated `CAIP-10` account set.
    #[must_use]
    pub const fn allowed_accounts(&self) -> &BTreeSet<Caip10AccountId> {
        &self.allowed_accounts
    }

    /// Borrows the validated target contract set.
    #[must_use]
    pub const fn allowed_contracts(&self) -> &BTreeSet<PrincipalId> {
        &self.allowed_contracts
    }
}

impl WalletAccessScope {
    /// Validates non-empty bounded least-authority allowlists and member/namespace/account/contract coherence (`IW-07`, `BS32`).
    pub fn try_new(params: WalletAccessScopeConstructorParams) -> WalletAccessScopeReturn {
        ensure_non_empty_bounded_set(
            &params.allowed_chains,
            WalletRequiredDeclarationSet::AllowedChains,
            MAX_WALLET_ALLOWED_CHAINS,
        )?;
        ensure_non_empty_bounded_set(
            &params.allowed_accounts,
            WalletRequiredDeclarationSet::AllowedAccounts,
            MAX_WALLET_ALLOWED_ACCOUNTS,
        )?;
        ensure_non_empty_bounded_set(
            &params.allowed_contracts,
            WalletRequiredDeclarationSet::AllowedContracts,
            MAX_WALLET_ALLOWED_CONTRACTS,
        )?;
        if params.allowed_actions.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AllowedActions,
            });
        }
        let mut covered_principal_forms = BTreeSet::new();
        for chain in &params.allowed_chains {
            if !params
                .wallet_identifier
                .admits_caip2_namespace(chain.namespace())
            {
                return Err(WalletDeclarationError::NamespaceUnsupportedByWalletMember {
                    wallet_identifier: params.wallet_identifier,
                    namespace: chain.namespace(),
                });
            }
            covered_principal_forms.insert(
                WalletSigningProtocol::for_caip2_namespace(chain.namespace()).principal_form(),
            );
        }
        for account in &params.allowed_accounts {
            if !params.allowed_chains.contains(account.chain_id()) {
                return Err(WalletDeclarationError::ScopeAccountOutsideAllowedChains {
                    account: Box::new(account.clone()),
                });
            }
        }
        for contract in &params.allowed_contracts {
            let form = contract.form_descriptor();
            contract
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: form,
                })
                .map_err(WalletDeclarationError::DeploymentIdentity)?;
            if !covered_principal_forms.contains(&form) {
                return Err(
                    WalletDeclarationError::ScopeContractPrincipalFormUnsupported {
                        contract_form: form,
                    },
                );
            }
        }
        Ok(Self {
            wallet_identifier: params.wallet_identifier,
            allowed_chains: params.allowed_chains,
            allowed_accounts: params.allowed_accounts,
            allowed_contracts: params.allowed_contracts,
            allowed_actions: params.allowed_actions,
        })
    }

    /// Infallibly constructs a [`WalletAccessScope`] from pre-validated typed state with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedWalletAccessScopeParams) -> Self {
        let mut allowed_actions = params.additional_actions;
        allowed_actions.insert(params.primary_action);
        match params.chain_scope {
            ValidatedWalletChainScope::Eip1193Base {
                accounts,
                contracts,
            } => Self {
                wallet_identifier: WalletIdentifier::Eip1193,
                allowed_chains: accounts.allowed_chains,
                allowed_accounts: accounts.allowed_accounts,
                allowed_contracts: contracts.contracts,
                allowed_actions,
            },
            ValidatedWalletChainScope::WalletConnectScoped(scoped) => Self {
                wallet_identifier: WalletIdentifier::WalletConnect,
                allowed_chains: scoped.allowed_chains,
                allowed_accounts: scoped.allowed_accounts,
                allowed_contracts: scoped.allowed_contracts,
                allowed_actions,
            },
        }
    }

    /// Returns the external wallet member owning this scoped handle.
    #[must_use]
    pub const fn wallet_identifier(&self) -> WalletIdentifier {
        self.wallet_identifier
    }

    /// Borrows the allowed `CAIP-2` chains set.
    #[must_use]
    pub const fn allowed_chains(&self) -> &BTreeSet<Caip2ChainId> {
        &self.allowed_chains
    }

    /// Borrows the allowed `CAIP-10` signer accounts set.
    #[must_use]
    pub const fn allowed_accounts(&self) -> &BTreeSet<Caip10AccountId> {
        &self.allowed_accounts
    }

    /// Borrows the allowed target contract principals set.
    #[must_use]
    pub const fn allowed_contracts(&self) -> &BTreeSet<PrincipalId> {
        &self.allowed_contracts
    }

    /// Borrows the allowed intent actions set.
    #[must_use]
    pub const fn allowed_actions(&self) -> &BTreeSet<IntentActionKind> {
        &self.allowed_actions
    }

    /// Returns `true` iff `chain` is admitted by `self`.
    #[must_use]
    pub fn admits_chain(&self, chain: &Caip2ChainId) -> bool {
        self.allowed_chains.contains(chain)
    }

    /// Returns `true` iff `account` is admitted by `self`.
    #[must_use]
    pub fn admits_account(&self, account: &Caip10AccountId) -> bool {
        self.allowed_accounts.contains(account)
    }

    /// Returns `true` iff `contract` is admitted by `self`.
    #[must_use]
    pub fn admits_target_contract(&self, contract: &PrincipalId) -> bool {
        self.allowed_contracts.contains(contract)
    }

    /// Returns `true` iff `action` is admitted by `self`.
    #[must_use]
    pub fn admits_action(&self, action: IntentActionKind) -> bool {
        self.allowed_actions.contains(&action)
    }

    /// Returns `true` iff `requested` is strictly a subscope of `self` on the same wallet member.
    #[must_use]
    pub fn contains_subscope(&self, requested: &Self) -> bool {
        self.wallet_identifier == requested.wallet_identifier
            && requested.allowed_chains.is_subset(&self.allowed_chains)
            && requested.allowed_accounts.is_subset(&self.allowed_accounts)
            && requested
                .allowed_contracts
                .is_subset(&self.allowed_contracts)
            && requested.allowed_actions.is_subset(&self.allowed_actions)
    }
}

impl WalletExecutionContext {
    /// Admits a non-`SagaRun` [`StageIdempotencyKey`] into [`WalletExecutionContext`].
    pub fn try_new(
        params: WalletExecutionContextConstructorParams,
    ) -> WalletExecutionContextReturn {
        match params.idempotency_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::SagaRun(_) => {
                Err(WalletDeclarationError::SagaRunScopeKeyRefused)
            }
            StageIdempotencyKeyNarrowing::Execution(execution_key) => Ok(Self {
                execution_key,
                input_fingerprint: params.input_fingerprint,
            }),
        }
    }

    /// Infallibly constructs a [`WalletExecutionContext`] from a narrowed execution key.
    #[must_use]
    pub const fn from_execution_key(params: ValidatedWalletExecutionContextParams) -> Self {
        Self {
            execution_key: params.execution_key,
            input_fingerprint: params.input_fingerprint,
        }
    }

    /// Returns the narrowed non-`SagaRun` execution idempotency key.
    #[must_use]
    pub const fn execution_idempotency_key(self) -> ExecutionStageIdempotencyKey {
        self.execution_key
    }

    /// Returns the widened `StageIdempotencyKey`.
    #[must_use]
    pub const fn stage_idempotency_key(self) -> StageIdempotencyKey {
        self.execution_key.into_stage_idempotency_key()
    }

    /// Returns the secret-safe input fingerprint.
    #[must_use]
    pub const fn input_fingerprint(self) -> InputFingerprint {
        self.input_fingerprint
    }
}
