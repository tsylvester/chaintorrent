//! Validated settings value object constructors, shipped defaults, and getters for [`super`].

use std::collections::BTreeSet;

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
use chain_port::declaration::{
    BoundedQuorumEndpointCount, BoundedQuorumEndpointCountConstructorParams,
    DistinctBaseContractPair, ValidatedBasePricingPolicySet,
};
use chain_port::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::Eip155Caip2ChainId;
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
};

use super::interface::{
    BaseArchiveEndpointList, BaseArchiveEndpointListConstructorParams,
    BaseArchiveEndpointListReturn, BaseChainAdapterSettings,
    BaseChainAdapterSettingsConstructorParams, BaseChainAdapterSettingsReturn, BaseEndpointRole,
    BaseGasOracleSettings, BaseGasOracleSettingsConstructorParams, BaseGasOracleSettingsReturn,
    BaseNumericBoundField, BaseRetryAndDeadlineSettings,
    BaseRetryAndDeadlineSettingsConstructorParams, BaseRetryAndDeadlineSettingsReturn,
    BaseRpcEndpointList, BaseRpcEndpointListConstructorParams, BaseRpcEndpointListReturn,
    BaseSettingsAdmissionParams, BaseSettingsRefusal, BaseSettingsSchemaVersion,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_FEE_HISTORY_BLOCKS, DEFAULT_GAS_FEE_MULTIPLIER_BPS,
    DEFAULT_L1_DATA_FEE_BUFFER_BPS, DEFAULT_MAX_FEE_PER_GAS_WEI, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_PRIORITY_FEE_WEI, DEFAULT_RETRY_BASE_BACKOFF_MILLIS, DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
    HttpsRpcEndpointUrl, HttpsRpcEndpointUrlConstructorParams, HttpsRpcEndpointUrlReturn,
    MAX_ARCHIVE_ENDPOINTS, MAX_CALL_DEADLINE_MILLIS, MAX_ENDPOINT_URL_BYTES,
    MAX_FEE_HISTORY_BLOCKS, MAX_GAS_FEE_MULTIPLIER_BPS, MAX_L1_DATA_FEE_BUFFER_BPS,
    MAX_MAX_FEE_PER_GAS_WEI, MAX_PRIORITY_FEE_WEI, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BASE_BACKOFF_MILLIS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_RPC_ENDPOINTS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_OBJECT_KEYS,
    MAX_SETTINGS_STRING_BYTES, MIN_ARCHIVE_ENDPOINTS, MIN_CALL_DEADLINE_MILLIS,
    MIN_ENDPOINT_URL_BYTES, MIN_FEE_HISTORY_BLOCKS, MIN_GAS_FEE_MULTIPLIER_BPS,
    MIN_L1_DATA_FEE_BUFFER_BPS, MIN_MAX_FEE_PER_GAS_WEI, MIN_PRIORITY_FEE_WEI,
    MIN_RETRY_BASE_BACKOFF_MILLIS, MIN_RETRY_MAX_BACKOFF_MILLIS, MIN_RPC_ENDPOINTS,
    ValidatedBaseChainAdapterSettingsParams,
};

const HTTPS_SCHEME_PREFIX: &str = "https://";

impl BaseSettingsAdmissionParams {
    /// Returns the declared standard pre-parse JSON intake ceilings (`XA-01@v2`).
    #[must_use]
    pub const fn standard_ceilings() -> Self {
        Self {
            max_document_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            max_json_depth: MAX_SETTINGS_JSON_DEPTH,
            max_object_keys: MAX_SETTINGS_OBJECT_KEYS,
            max_string_bytes: MAX_SETTINGS_STRING_BYTES,
        }
    }
}

impl HttpsRpcEndpointUrl {
    /// Admits a credential-free HTTPS-only endpoint URL within `MIN_ENDPOINT_URL_BYTES..=MAX_ENDPOINT_URL_BYTES`.
    pub fn try_new(params: HttpsRpcEndpointUrlConstructorParams) -> HttpsRpcEndpointUrlReturn {
        let byte_length = params.url.len();
        if !(MIN_ENDPOINT_URL_BYTES..=MAX_ENDPOINT_URL_BYTES).contains(&byte_length) {
            return Err(BaseSettingsRefusal::InvalidEndpointUrl {
                role: params.role,
                byte_length,
            });
        }
        let Some(rest) = params.url.strip_prefix(HTTPS_SCHEME_PREFIX) else {
            return Err(BaseSettingsRefusal::NonHttpsEndpointScheme { role: params.role });
        };
        if rest.bytes().any(|b| {
            !b.is_ascii()
                || b.is_ascii_control()
                || b.is_ascii_whitespace()
                || b == b'@'
                || b == b'?'
                || b == b'#'
        }) {
            return Err(BaseSettingsRefusal::EndpointUrlContainsForbiddenChars {
                role: params.role,
            });
        }
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.starts_with(':') {
            return Err(BaseSettingsRefusal::InvalidEndpointUrl {
                role: params.role,
                byte_length,
            });
        }
        Ok(Self {
            role: params.role,
            url: params.url,
        })
    }

    /// Returns the operational [`BaseEndpointRole`] bound to this endpoint URL.
    #[must_use]
    pub const fn role(&self) -> BaseEndpointRole {
        self.role
    }

    /// Borrows the validated HTTPS endpoint URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }
}

impl BaseRpcEndpointList {
    /// Admits `3..=16` pairwise-distinct [`BaseEndpointRole::QuorumRpc`] HTTPS endpoints.
    pub fn try_new(params: BaseRpcEndpointListConstructorParams) -> BaseRpcEndpointListReturn {
        let actual_count = params.endpoints.len();
        if !(MIN_RPC_ENDPOINTS..=MAX_RPC_ENDPOINTS).contains(&actual_count) {
            return Err(BaseSettingsRefusal::EndpointListLengthOutOfBounds {
                role: BaseEndpointRole::QuorumRpc,
                actual_count,
                min_count: MIN_RPC_ENDPOINTS,
                max_count: MAX_RPC_ENDPOINTS,
            });
        }
        let mut seen = BTreeSet::new();
        for endpoint in &params.endpoints {
            if endpoint.role() != BaseEndpointRole::QuorumRpc {
                return Err(BaseSettingsRefusal::EndpointRoleMismatch {
                    expected_role: BaseEndpointRole::QuorumRpc,
                    actual_role: endpoint.role(),
                });
            }
            if !seen.insert(endpoint.as_str()) {
                return Err(BaseSettingsRefusal::DuplicateEndpointUrl {
                    role: BaseEndpointRole::QuorumRpc,
                });
            }
        }
        let count_u8 = u8::try_from(actual_count).map_err(|_| {
            BaseSettingsRefusal::EndpointListLengthOutOfBounds {
                role: BaseEndpointRole::QuorumRpc,
                actual_count,
                min_count: MIN_RPC_ENDPOINTS,
                max_count: MAX_RPC_ENDPOINTS,
            }
        })?;
        let quorum_endpoint_count =
            BoundedQuorumEndpointCount::try_new(BoundedQuorumEndpointCountConstructorParams {
                endpoint_count: count_u8,
            })
            .map_err(BaseSettingsRefusal::InvalidContractPair)?;
        Ok(Self {
            endpoints: params.endpoints,
            quorum_endpoint_count,
        })
    }

    /// Borrows the validated quorum RPC endpoints.
    #[must_use]
    pub fn endpoints(&self) -> &[HttpsRpcEndpointUrl] {
        self.endpoints.as_slice()
    }

    /// Returns the validated [`BoundedQuorumEndpointCount`] witness (`>= 3`).
    #[must_use]
    pub const fn quorum_endpoint_count(&self) -> BoundedQuorumEndpointCount {
        self.quorum_endpoint_count
    }
}

impl BaseArchiveEndpointList {
    /// Admits `1..=8` pairwise-distinct [`BaseEndpointRole::ArchiveHistory`] HTTPS endpoints.
    pub fn try_new(
        params: BaseArchiveEndpointListConstructorParams,
    ) -> BaseArchiveEndpointListReturn {
        let actual_count = params.endpoints.len();
        if !(MIN_ARCHIVE_ENDPOINTS..=MAX_ARCHIVE_ENDPOINTS).contains(&actual_count) {
            return Err(BaseSettingsRefusal::EndpointListLengthOutOfBounds {
                role: BaseEndpointRole::ArchiveHistory,
                actual_count,
                min_count: MIN_ARCHIVE_ENDPOINTS,
                max_count: MAX_ARCHIVE_ENDPOINTS,
            });
        }
        let mut seen = BTreeSet::new();
        for endpoint in &params.endpoints {
            if endpoint.role() != BaseEndpointRole::ArchiveHistory {
                return Err(BaseSettingsRefusal::EndpointRoleMismatch {
                    expected_role: BaseEndpointRole::ArchiveHistory,
                    actual_role: endpoint.role(),
                });
            }
            if !seen.insert(endpoint.as_str()) {
                return Err(BaseSettingsRefusal::DuplicateEndpointUrl {
                    role: BaseEndpointRole::ArchiveHistory,
                });
            }
        }
        Ok(Self {
            endpoints: params.endpoints,
        })
    }

    /// Borrows the validated archive history endpoints.
    #[must_use]
    pub fn endpoints(&self) -> &[HttpsRpcEndpointUrl] {
        self.endpoints.as_slice()
    }
}

impl BaseRetryAndDeadlineSettings {
    /// Returns the shipped default `XA-10@v3` deadline and exponential retry-backoff parameters.
    #[must_use]
    pub const fn shipped_defaults() -> Self {
        Self {
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            retry_base_backoff_millis: DEFAULT_RETRY_BASE_BACKOFF_MILLIS,
            retry_max_backoff_millis: DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
        }
    }

    /// Validates per-call deadline, retry attempt budget, and monotonic exponential retry-backoff bounds (`XA-10@v3`).
    pub fn try_new(
        params: BaseRetryAndDeadlineSettingsConstructorParams,
    ) -> BaseRetryAndDeadlineSettingsReturn {
        if params.call_deadline_millis < MIN_CALL_DEADLINE_MILLIS {
            return Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
                field: BaseNumericBoundField::CallDeadlineMillis,
                actual: u128::from(params.call_deadline_millis),
                min_allowed: u128::from(MIN_CALL_DEADLINE_MILLIS),
            });
        }
        if params.call_deadline_millis > MAX_CALL_DEADLINE_MILLIS {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::CallDeadlineMillis,
                actual: u128::from(params.call_deadline_millis),
                max_allowed: u128::from(MAX_CALL_DEADLINE_MILLIS),
            });
        }
        if params.max_retry_attempts > MAX_RETRY_ATTEMPTS {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::MaxRetryAttempts,
                actual: u128::from(params.max_retry_attempts),
                max_allowed: u128::from(MAX_RETRY_ATTEMPTS),
            });
        }
        if params.retry_base_backoff_millis < MIN_RETRY_BASE_BACKOFF_MILLIS {
            return Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
                field: BaseNumericBoundField::RetryBaseBackoffMillis,
                actual: u128::from(params.retry_base_backoff_millis),
                min_allowed: u128::from(MIN_RETRY_BASE_BACKOFF_MILLIS),
            });
        }
        if params.retry_base_backoff_millis > MAX_RETRY_BASE_BACKOFF_MILLIS {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::RetryBaseBackoffMillis,
                actual: u128::from(params.retry_base_backoff_millis),
                max_allowed: u128::from(MAX_RETRY_BASE_BACKOFF_MILLIS),
            });
        }
        if params.retry_max_backoff_millis < MIN_RETRY_MAX_BACKOFF_MILLIS {
            return Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
                field: BaseNumericBoundField::RetryMaxBackoffMillis,
                actual: u128::from(params.retry_max_backoff_millis),
                min_allowed: u128::from(MIN_RETRY_MAX_BACKOFF_MILLIS),
            });
        }
        if params.retry_max_backoff_millis > MAX_RETRY_MAX_BACKOFF_MILLIS {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::RetryMaxBackoffMillis,
                actual: u128::from(params.retry_max_backoff_millis),
                max_allowed: u128::from(MAX_RETRY_MAX_BACKOFF_MILLIS),
            });
        }
        if params.retry_base_backoff_millis > params.retry_max_backoff_millis {
            return Err(BaseSettingsRefusal::RetryBaseBackoffExceedsMaxBackoff {
                base_backoff_millis: params.retry_base_backoff_millis,
                max_backoff_millis: params.retry_max_backoff_millis,
            });
        }
        if params.max_retry_attempts >= 1
            && params.retry_base_backoff_millis > params.call_deadline_millis
        {
            return Err(BaseSettingsRefusal::RetryBaseBackoffExceedsCallDeadline {
                base_backoff_millis: params.retry_base_backoff_millis,
                call_deadline_millis: params.call_deadline_millis,
            });
        }
        Ok(Self {
            call_deadline_millis: params.call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retry_base_backoff_millis: params.retry_base_backoff_millis,
            retry_max_backoff_millis: params.retry_max_backoff_millis,
        })
    }

    /// Validated per-call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(self) -> u64 {
        self.call_deadline_millis
    }

    /// Validated maximum retry attempt count (`0..=5`).
    #[must_use]
    pub const fn max_retry_attempts(self) -> u8 {
        self.max_retry_attempts
    }

    /// Validated initial exponential retry backoff in milliseconds.
    #[must_use]
    pub const fn retry_base_backoff_millis(self) -> u64 {
        self.retry_base_backoff_millis
    }

    /// Validated maximum exponential retry backoff ceiling in milliseconds.
    #[must_use]
    pub const fn retry_max_backoff_millis(self) -> u64 {
        self.retry_max_backoff_millis
    }
}

impl BaseGasOracleSettings {
    /// Returns the shipped default OP-Stack `Base` L2+L1 integer gas-oracle parameters.
    #[must_use]
    pub const fn shipped_defaults() -> Self {
        Self {
            gas_fee_multiplier_bps: DEFAULT_GAS_FEE_MULTIPLIER_BPS,
            max_priority_fee_per_gas_wei: DEFAULT_PRIORITY_FEE_WEI,
            max_fee_per_gas_wei: DEFAULT_MAX_FEE_PER_GAS_WEI,
            l1_data_fee_buffer_bps: DEFAULT_L1_DATA_FEE_BUFFER_BPS,
            fee_history_blocks: DEFAULT_FEE_HISTORY_BLOCKS,
        }
    }

    /// Validates all five OP-Stack `Base` gas-oracle bounds and `priority_fee <= max_fee`.
    pub fn try_new(params: BaseGasOracleSettingsConstructorParams) -> BaseGasOracleSettingsReturn {
        if params.gas_fee_multiplier_bps < MIN_GAS_FEE_MULTIPLIER_BPS {
            return Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
                field: BaseNumericBoundField::GasFeeMultiplierBps,
                actual: u128::from(params.gas_fee_multiplier_bps),
                min_allowed: u128::from(MIN_GAS_FEE_MULTIPLIER_BPS),
            });
        }
        if params.gas_fee_multiplier_bps > MAX_GAS_FEE_MULTIPLIER_BPS {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::GasFeeMultiplierBps,
                actual: u128::from(params.gas_fee_multiplier_bps),
                max_allowed: u128::from(MAX_GAS_FEE_MULTIPLIER_BPS),
            });
        }
        if params.max_priority_fee_per_gas_wei < MIN_PRIORITY_FEE_WEI {
            return Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
                field: BaseNumericBoundField::MaxPriorityFeePerGasWei,
                actual: params.max_priority_fee_per_gas_wei,
                min_allowed: MIN_PRIORITY_FEE_WEI,
            });
        }
        if params.max_priority_fee_per_gas_wei > MAX_PRIORITY_FEE_WEI {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::MaxPriorityFeePerGasWei,
                actual: params.max_priority_fee_per_gas_wei,
                max_allowed: MAX_PRIORITY_FEE_WEI,
            });
        }
        if params.max_fee_per_gas_wei < MIN_MAX_FEE_PER_GAS_WEI {
            return Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
                field: BaseNumericBoundField::MaxFeePerGasWei,
                actual: params.max_fee_per_gas_wei,
                min_allowed: MIN_MAX_FEE_PER_GAS_WEI,
            });
        }
        if params.max_fee_per_gas_wei > MAX_MAX_FEE_PER_GAS_WEI {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::MaxFeePerGasWei,
                actual: params.max_fee_per_gas_wei,
                max_allowed: MAX_MAX_FEE_PER_GAS_WEI,
            });
        }
        if params.l1_data_fee_buffer_bps < MIN_L1_DATA_FEE_BUFFER_BPS {
            return Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
                field: BaseNumericBoundField::L1DataFeeBufferBps,
                actual: u128::from(params.l1_data_fee_buffer_bps),
                min_allowed: u128::from(MIN_L1_DATA_FEE_BUFFER_BPS),
            });
        }
        if params.l1_data_fee_buffer_bps > MAX_L1_DATA_FEE_BUFFER_BPS {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::L1DataFeeBufferBps,
                actual: u128::from(params.l1_data_fee_buffer_bps),
                max_allowed: u128::from(MAX_L1_DATA_FEE_BUFFER_BPS),
            });
        }
        if params.fee_history_blocks < MIN_FEE_HISTORY_BLOCKS {
            return Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
                field: BaseNumericBoundField::FeeHistoryBlocks,
                actual: u128::from(params.fee_history_blocks),
                min_allowed: u128::from(MIN_FEE_HISTORY_BLOCKS),
            });
        }
        if params.fee_history_blocks > MAX_FEE_HISTORY_BLOCKS {
            return Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::FeeHistoryBlocks,
                actual: u128::from(params.fee_history_blocks),
                max_allowed: u128::from(MAX_FEE_HISTORY_BLOCKS),
            });
        }
        if params.max_priority_fee_per_gas_wei > params.max_fee_per_gas_wei {
            return Err(BaseSettingsRefusal::PriorityFeeExceedsMaxFee {
                max_priority_fee_per_gas_wei: params.max_priority_fee_per_gas_wei,
                max_fee_per_gas_wei: params.max_fee_per_gas_wei,
            });
        }
        Ok(Self {
            gas_fee_multiplier_bps: params.gas_fee_multiplier_bps,
            max_priority_fee_per_gas_wei: params.max_priority_fee_per_gas_wei,
            max_fee_per_gas_wei: params.max_fee_per_gas_wei,
            l1_data_fee_buffer_bps: params.l1_data_fee_buffer_bps,
            fee_history_blocks: params.fee_history_blocks,
        })
    }

    /// Validated L2 gas-fee multiplier in basis points.
    #[must_use]
    pub const fn gas_fee_multiplier_bps(self) -> u32 {
        self.gas_fee_multiplier_bps
    }

    /// Validated EIP-1559 priority fee cap in wei.
    #[must_use]
    pub const fn max_priority_fee_per_gas_wei(self) -> u128 {
        self.max_priority_fee_per_gas_wei
    }

    /// Validated EIP-1559 max fee cap in wei.
    #[must_use]
    pub const fn max_fee_per_gas_wei(self) -> u128 {
        self.max_fee_per_gas_wei
    }

    /// Validated OP-Stack L1 data-fee safety buffer in basis points.
    #[must_use]
    pub const fn l1_data_fee_buffer_bps(self) -> u32 {
        self.l1_data_fee_buffer_bps
    }

    /// Validated `eth_feeHistory` lookback window in blocks.
    #[must_use]
    pub const fn fee_history_blocks(self) -> u16 {
        self.fee_history_blocks
    }
}

impl BaseChainAdapterSettings {
    /// Boundary constructor verifying `tls_profile.decode_receipt` ahead of assembly (`XA-11@v2`).
    pub fn try_new(
        params: BaseChainAdapterSettingsConstructorParams,
    ) -> BaseChainAdapterSettingsReturn {
        let accepted_form = params.tls_profile.form_descriptor();
        let _ = params
            .tls_profile
            .decode_receipt(TlsProfileDescriptorReceiptParams { accepted_form })
            .map_err(BaseSettingsRefusal::InvalidTlsProfile)?;
        Ok(Self::from_validated(
            ValidatedBaseChainAdapterSettingsParams {
                schema_version: params.schema_version,
                caip2_chain_id: params.caip2_chain_id,
                rpc_endpoints: params.rpc_endpoints,
                archive_endpoints: params.archive_endpoints,
                contracts: params.contracts,
                pricing_policy_set: params.pricing_policy_set,
                tls_profile: params.tls_profile,
                retry_and_deadline: params.retry_and_deadline,
                gas_oracle: params.gas_oracle,
                prefer_own_node: params.prefer_own_node,
            },
        ))
    }

    /// Infallible constructor from already-validated typed components with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedBaseChainAdapterSettingsParams) -> Self {
        Self {
            schema_version: params.schema_version,
            caip2_chain_id: params.caip2_chain_id,
            rpc_endpoints: params.rpc_endpoints,
            archive_endpoints: params.archive_endpoints,
            contracts: params.contracts,
            pricing_policy_set: params.pricing_policy_set,
            tls_profile: params.tls_profile,
            retry_and_deadline: params.retry_and_deadline,
            gas_oracle: params.gas_oracle,
            prefer_own_node: params.prefer_own_node,
        }
    }

    /// Fixed [`ChainIdentifier::Base`] member identifier.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        ChainIdentifier::Base
    }

    /// Fixed [`ChainFormsIdentifier::Evm`] chain-forms identifier.
    #[must_use]
    pub const fn chain_forms_identifier(&self) -> ChainFormsIdentifier {
        ChainFormsIdentifier::Evm
    }

    /// Fixed [`ChainWordLayout::EvmWords256`] word layout.
    #[must_use]
    pub const fn word_layout(&self) -> ChainWordLayout {
        ChainWordLayout::EvmWords256
    }

    /// Admitted JSON configuration schema version.
    #[must_use]
    pub const fn schema_version(&self) -> BaseSettingsSchemaVersion {
        self.schema_version
    }

    /// Validated `CAIP-2` `eip155:<chain_id>` chain identifier.
    #[must_use]
    pub const fn caip2_chain_id(&self) -> &Eip155Caip2ChainId {
        &self.caip2_chain_id
    }

    /// Validated list of distinct HTTPS quorum RPC endpoints.
    #[must_use]
    pub const fn rpc_endpoints(&self) -> &BaseRpcEndpointList {
        &self.rpc_endpoints
    }

    /// Validated list of distinct HTTPS archive history endpoints.
    #[must_use]
    pub const fn archive_endpoints(&self) -> &BaseArchiveEndpointList {
        &self.archive_endpoints
    }

    /// Validated distinct `20`-byte `Registry` and `AdapterRegistry` contract pair.
    #[must_use]
    pub const fn contracts(&self) -> &DistinctBaseContractPair {
        &self.contracts
    }

    /// Borrows the validated `20`-byte `Registry` contract principal.
    #[must_use]
    pub const fn registry_contract(&self) -> &PrincipalId {
        self.contracts.registry_contract()
    }

    /// Borrows the validated `20`-byte `AdapterRegistry` contract principal.
    #[must_use]
    pub const fn adapter_registry_contract(&self) -> &PrincipalId {
        self.contracts.adapter_registry_contract()
    }

    /// Validated Stage-1 `Base` pricing-policy set (`LC-03`).
    #[must_use]
    pub const fn pricing_policy_set(&self) -> ValidatedBasePricingPolicySet {
        self.pricing_policy_set
    }

    /// Projects the admitted [`BaseCatalogPricingPolicy`] set (`LC-03`).
    #[must_use]
    pub fn admitted_pricing_policies(&self) -> BTreeSet<BaseCatalogPricingPolicy> {
        self.pricing_policy_set.into_pricing_policy_set()
    }

    /// Validated `XA-11@v2` `TlsProfileDescriptor`.
    #[must_use]
    pub const fn tls_profile(&self) -> &TlsProfileDescriptor {
        &self.tls_profile
    }

    /// Form descriptor of the admitted `XA-11@v2` TLS 1.3 transport profile.
    #[must_use]
    pub fn tls_profile_form(&self) -> TlsProfileDescriptorFormDescriptor {
        self.tls_profile.form_descriptor()
    }

    /// Validated `XA-10@v3` per-call deadline and exponential retry-backoff parameters.
    #[must_use]
    pub const fn retry_and_deadline(&self) -> BaseRetryAndDeadlineSettings {
        self.retry_and_deadline
    }

    /// Validated OP-Stack `Base` L2+L1 gas-oracle parameters.
    #[must_use]
    pub const fn gas_oracle(&self) -> BaseGasOracleSettings {
        self.gas_oracle
    }

    /// Whether operator-owned RPC endpoints are prioritized ahead of quorum fallbacks.
    #[must_use]
    pub const fn prefer_own_node(&self) -> bool {
        self.prefer_own_node
    }

    /// Validated [`BoundedQuorumEndpointCount`] witness (`>= 3`).
    #[must_use]
    pub const fn quorum_endpoint_count(&self) -> BoundedQuorumEndpointCount {
        self.rpc_endpoints.quorum_endpoint_count()
    }
}
