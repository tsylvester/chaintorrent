//! Public constants, closed-set identifiers, validated value objects, four-slot admission surface, and secret-free refusal error for [`super`].

use chain_port::declaration::{
    BoundedQuorumEndpointCount, ChainDeclarationError, DistinctBaseContractPair,
    ValidatedBasePricingPolicySet,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::intent_and_voucher_forms::{Eip155Caip2ChainId, IntentAndVoucherFormsError};
use protocol_products::key_commitment::{KeyCommitmentError, TlsProfileDescriptor};
use serde_json::Value;

/// Pre-parse raw JSON document byte ceiling (`64 KiB`, `XA-01@v2`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 65_536;
/// Maximum JSON nesting depth ahead of field extraction (`8`, `XA-01@v2`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 8;
/// Maximum keys in any single JSON object ahead of field extraction (`32`, `XA-01@v2`).
pub const MAX_SETTINGS_OBJECT_KEYS: usize = 32;
/// Maximum byte length of any single JSON string value (`512`, `XA-01@v2`).
pub const MAX_SETTINGS_STRING_BYTES: usize = 512;
/// Shortest admitted HTTPS endpoint URL (`"https://"` plus non-empty authority, `10`).
pub const MIN_ENDPOINT_URL_BYTES: usize = 10;
/// Maximum admitted HTTPS endpoint URL byte length (`512`).
pub const MAX_ENDPOINT_URL_BYTES: usize = 512;

/// Minimum distinct HTTPS quorum RPC endpoints (`3`, matching `MIN_QUORUM_ENDPOINT_COUNT`).
pub const MIN_RPC_ENDPOINTS: usize = 3;
/// Maximum distinct HTTPS quorum RPC endpoints (`16`).
pub const MAX_RPC_ENDPOINTS: usize = 16;
/// Minimum distinct HTTPS archive history endpoints (`1`).
pub const MIN_ARCHIVE_ENDPOINTS: usize = 1;
/// Maximum distinct HTTPS archive history endpoints (`8`).
pub const MAX_ARCHIVE_ENDPOINTS: usize = 8;
/// Canonical `CAIP-2` `eip155` numeric chain ID for `Base` mainnet (`8_453`).
pub const BASE_MAINNET_CHAIN_ID: u64 = 8_453;
/// Canonical `CAIP-2` `eip155` numeric chain ID for `Base` Sepolia testnet (`84_532`).
pub const BASE_SEPOLIA_CHAIN_ID: u64 = 84_532;

/// Minimum per-call RPC deadline in milliseconds (`100`, `XA-10@v3`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;
/// Maximum per-call RPC deadline in milliseconds (`120_000`, `XA-10@v3`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 120_000;
/// Shipped default per-call RPC deadline in milliseconds (`10_000`, `XA-10@v3`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 10_000;
/// Maximum bounded retry attempts (`5`; `0` disables retries cleanly, `XA-10@v3`).
pub const MAX_RETRY_ATTEMPTS: u8 = 5;
/// Shipped default retry attempts (`3`, `XA-10@v3`).
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 3;
/// Minimum initial exponential retry backoff in milliseconds (`25`, `XA-10@v3`).
pub const MIN_RETRY_BASE_BACKOFF_MILLIS: u64 = 25;
/// Maximum initial exponential retry backoff in milliseconds (`30_000`, `XA-10@v3`).
pub const MAX_RETRY_BASE_BACKOFF_MILLIS: u64 = 30_000;
/// Shipped default initial exponential retry backoff in milliseconds (`250`, `XA-10@v3`).
pub const DEFAULT_RETRY_BASE_BACKOFF_MILLIS: u64 = 250;
/// Minimum exponential retry backoff ceiling in milliseconds (`25`, `XA-10@v3`).
pub const MIN_RETRY_MAX_BACKOFF_MILLIS: u64 = 25;
/// Maximum exponential retry backoff ceiling in milliseconds (`60_000`, `XA-10@v3`).
pub const MAX_RETRY_MAX_BACKOFF_MILLIS: u64 = 60_000;
/// Shipped default exponential retry backoff ceiling in milliseconds (`5_000`, `XA-10@v3`).
pub const DEFAULT_RETRY_MAX_BACKOFF_MILLIS: u64 = 5_000;

/// Minimum gas fee multiplier in basis points (`10_000` = `1.00x`).
pub const MIN_GAS_FEE_MULTIPLIER_BPS: u32 = 10_000;
/// Maximum gas fee multiplier in basis points (`50_000` = `5.00x`).
pub const MAX_GAS_FEE_MULTIPLIER_BPS: u32 = 50_000;
/// Shipped default gas fee multiplier in basis points (`12_500` = `1.25x`).
pub const DEFAULT_GAS_FEE_MULTIPLIER_BPS: u32 = 12_500;
/// Minimum EIP-1559 priority fee per gas in wei (`1`).
pub const MIN_PRIORITY_FEE_WEI: u128 = 1;
/// Maximum EIP-1559 priority fee per gas in wei (`1_000 gwei`).
pub const MAX_PRIORITY_FEE_WEI: u128 = 1_000_000_000_000;
/// Shipped default EIP-1559 priority fee per gas in wei (`0.1 gwei`).
pub const DEFAULT_PRIORITY_FEE_WEI: u128 = 100_000_000;
/// Minimum EIP-1559 max fee per gas in wei (`1`).
pub const MIN_MAX_FEE_PER_GAS_WEI: u128 = 1;
/// Maximum EIP-1559 max fee per gas in wei (`10_000 gwei`).
pub const MAX_MAX_FEE_PER_GAS_WEI: u128 = 10_000_000_000_000;
/// Shipped default EIP-1559 max fee per gas in wei (`50 gwei`).
pub const DEFAULT_MAX_FEE_PER_GAS_WEI: u128 = 50_000_000_000;
/// Minimum OP-Stack L1 data-fee safety buffer in basis points (`10_000` = `1.00x`).
pub const MIN_L1_DATA_FEE_BUFFER_BPS: u32 = 10_000;
/// Maximum OP-Stack L1 data-fee safety buffer in basis points (`30_000` = `3.00x`).
pub const MAX_L1_DATA_FEE_BUFFER_BPS: u32 = 30_000;
/// Shipped default OP-Stack L1 data-fee safety buffer in basis points (`11_500` = `1.15x`).
pub const DEFAULT_L1_DATA_FEE_BUFFER_BPS: u32 = 11_500;
/// Minimum EIP-1559 `eth_feeHistory` lookback window in blocks (`1`).
pub const MIN_FEE_HISTORY_BLOCKS: u16 = 1;
/// Maximum EIP-1559 `eth_feeHistory` lookback window in blocks (`64`).
pub const MAX_FEE_HISTORY_BLOCKS: u16 = 64;
/// Shipped default EIP-1559 `eth_feeHistory` lookback window in blocks (`8`).
pub const DEFAULT_FEE_HISTORY_BLOCKS: u16 = 8;

/// Closed identifier naming every closed-set domain in [`super`] for typed boundary refusals (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseSettingsDomain {
    /// Domain of [`BaseSettingsDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`BaseSettingsSchemaVersion`] (`"schema_version"`, wire code `2_u8`).
    SchemaVersion,
    /// Domain of [`BaseSettingKey`] (`"setting_key"`, wire code `3_u8`).
    SettingKey,
    /// Domain of [`BaseEndpointRole`] (`"endpoint_role"`, wire code `4_u8`).
    EndpointRole,
    /// Domain of [`BaseNumericBoundField`] (`"numeric_bound_field"`, wire code `5_u8`).
    NumericBoundField,
}

/// Two-arm boundary admission return type for [`BaseSettingsDomain`].
pub type BaseSettingsDomainAdmissionReturn = Result<BaseSettingsDomain, BaseSettingsRefusal>;

/// Closed additive JSON configuration document schema version (`XA-01@v2`, `1_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseSettingsSchemaVersion {
    /// Initial Stage-1 `Base` adapter JSON settings schema (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`BaseSettingsSchemaVersion`].
pub type BaseSettingsSchemaVersionAdmissionReturn =
    Result<BaseSettingsSchemaVersion, BaseSettingsRefusal>;

/// Closed top-level JSON configuration key identifier (`1_u8..=14_u8`, `XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseSettingKey {
    /// `"schema_version"` (`1_u8`).
    SchemaVersion,
    /// `"chain_id"` (`2_u8`).
    ChainId,
    /// `"rpc_endpoints"` (`3_u8`).
    RpcEndpoints,
    /// `"archive_endpoints"` (`4_u8`).
    ArchiveEndpoints,
    /// `"registry_contract"` (`5_u8`).
    RegistryContract,
    /// `"adapter_registry_contract"` (`6_u8`).
    AdapterRegistryContract,
    /// `"pricing_policy_set"` (`7_u8`).
    PricingPolicySet,
    /// `"tls_profile"` (`8_u8`).
    TlsProfile,
    /// `"call_deadline_millis"` (`9_u8`).
    CallDeadlineMillis,
    /// `"max_retry_attempts"` (`10_u8`).
    MaxRetryAttempts,
    /// `"retry_base_backoff_millis"` (`11_u8`).
    RetryBaseBackoffMillis,
    /// `"retry_max_backoff_millis"` (`12_u8`).
    RetryMaxBackoffMillis,
    /// `"gas_oracle"` (`13_u8`).
    GasOracle,
    /// `"prefer_own_node"` (`14_u8`).
    PreferOwnNode,
}

/// Two-arm boundary admission return type for [`BaseSettingKey`].
pub type BaseSettingKeyAdmissionReturn = Result<BaseSettingKey, BaseSettingsRefusal>;

/// Closed endpoint role distinguishing quorum RPC state reads from archive history recovery (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseEndpointRole {
    /// Quorum state-read RPC endpoint (`"quorum_rpc"`, wire code `1_u8`).
    QuorumRpc,
    /// Archive history `E_n` calldata/event recovery endpoint (`"archive_history"`, wire code `2_u8`).
    ArchiveHistory,
}

/// Two-arm boundary admission return type for [`BaseEndpointRole`].
pub type BaseEndpointRoleAdmissionReturn = Result<BaseEndpointRole, BaseSettingsRefusal>;

/// Closed numeric setting field identifier typing out-of-range numeric refusals (`1_u8..=9_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseNumericBoundField {
    /// `"call_deadline_millis"` (`1_u8`).
    CallDeadlineMillis,
    /// `"max_retry_attempts"` (`2_u8`).
    MaxRetryAttempts,
    /// `"retry_base_backoff_millis"` (`3_u8`).
    RetryBaseBackoffMillis,
    /// `"retry_max_backoff_millis"` (`4_u8`).
    RetryMaxBackoffMillis,
    /// `"gas_fee_multiplier_bps"` (`5_u8`).
    GasFeeMultiplierBps,
    /// `"max_priority_fee_per_gas_wei"` (`6_u8`).
    MaxPriorityFeePerGasWei,
    /// `"max_fee_per_gas_wei"` (`7_u8`).
    MaxFeePerGasWei,
    /// `"l1_data_fee_buffer_bps"` (`8_u8`).
    L1DataFeeBufferBps,
    /// `"fee_history_blocks"` (`9_u8`).
    FeeHistoryBlocks,
}

/// Two-arm boundary admission return type for [`BaseNumericBoundField`].
pub type BaseNumericBoundFieldAdmissionReturn = Result<BaseNumericBoundField, BaseSettingsRefusal>;

/// Boundary constructor parameters for [`HttpsRpcEndpointUrl::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpsRpcEndpointUrlConstructorParams {
    /// Operational role of this HTTPS endpoint.
    pub role: BaseEndpointRole,
    /// Candidate HTTPS endpoint URL string.
    pub url: String,
}

/// Two-arm boundary constructor return type for [`HttpsRpcEndpointUrl::try_new`].
pub type HttpsRpcEndpointUrlReturn = Result<HttpsRpcEndpointUrl, BaseSettingsRefusal>;

/// Validated credential-free HTTPS-only RPC or archive endpoint URL (`XA-01@v2`, `XA-11@v2`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpsRpcEndpointUrl {
    pub(super) role: BaseEndpointRole,
    pub(super) url: String,
}

/// Boundary constructor parameters for [`BaseRpcEndpointList::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseRpcEndpointListConstructorParams {
    /// Candidate distinct quorum RPC endpoint URLs (`MIN_RPC_ENDPOINTS..=MAX_RPC_ENDPOINTS`).
    pub endpoints: Vec<HttpsRpcEndpointUrl>,
}

/// Two-arm boundary constructor return type for [`BaseRpcEndpointList::try_new`].
pub type BaseRpcEndpointListReturn = Result<BaseRpcEndpointList, BaseSettingsRefusal>;

/// Validated list of `3..=16` distinct HTTPS quorum RPC endpoints (`XA-11@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseRpcEndpointList {
    pub(super) endpoints: Vec<HttpsRpcEndpointUrl>,
    pub(super) quorum_endpoint_count: BoundedQuorumEndpointCount,
}

/// Boundary constructor parameters for [`BaseArchiveEndpointList::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseArchiveEndpointListConstructorParams {
    /// Candidate distinct archive history endpoint URLs (`MIN_ARCHIVE_ENDPOINTS..=MAX_ARCHIVE_ENDPOINTS`).
    pub endpoints: Vec<HttpsRpcEndpointUrl>,
}

/// Two-arm boundary constructor return type for [`BaseArchiveEndpointList::try_new`].
pub type BaseArchiveEndpointListReturn = Result<BaseArchiveEndpointList, BaseSettingsRefusal>;

/// Validated list of `1..=8` distinct HTTPS archive history endpoints (`XA-11@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseArchiveEndpointList {
    pub(super) endpoints: Vec<HttpsRpcEndpointUrl>,
}

/// Boundary constructor parameters for [`BaseRetryAndDeadlineSettings::try_new`] (`XA-10@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseRetryAndDeadlineSettingsConstructorParams {
    /// Per-call deadline in milliseconds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
    pub call_deadline_millis: u64,
    /// Maximum retry attempts (`0..=MAX_RETRY_ATTEMPTS`).
    pub max_retry_attempts: u8,
    /// Initial exponential retry backoff in milliseconds (`MIN_RETRY_BASE_BACKOFF_MILLIS..=MAX_RETRY_BASE_BACKOFF_MILLIS`).
    pub retry_base_backoff_millis: u64,
    /// Maximum exponential retry backoff ceiling in milliseconds (`MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS`).
    pub retry_max_backoff_millis: u64,
}

/// Two-arm boundary constructor return type for [`BaseRetryAndDeadlineSettings::try_new`].
pub type BaseRetryAndDeadlineSettingsReturn =
    Result<BaseRetryAndDeadlineSettings, BaseSettingsRefusal>;

/// Validated per-call deadline and `XA-10@v3` exponential retry-backoff operational parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseRetryAndDeadlineSettings {
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_base_backoff_millis: u64,
    pub(super) retry_max_backoff_millis: u64,
}

/// Boundary constructor parameters for [`BaseGasOracleSettings::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseGasOracleSettingsConstructorParams {
    /// L2 gas-fee safety multiplier in basis points (`MIN_GAS_FEE_MULTIPLIER_BPS..=MAX_GAS_FEE_MULTIPLIER_BPS`).
    pub gas_fee_multiplier_bps: u32,
    /// Maximum EIP-1559 priority fee per gas in wei (`MIN_PRIORITY_FEE_WEI..=MAX_PRIORITY_FEE_WEI`).
    pub max_priority_fee_per_gas_wei: u128,
    /// Maximum EIP-1559 total fee per gas in wei (`MIN_MAX_FEE_PER_GAS_WEI..=MAX_MAX_FEE_PER_GAS_WEI`).
    pub max_fee_per_gas_wei: u128,
    /// OP-Stack L1 data-fee safety buffer in basis points (`MIN_L1_DATA_FEE_BUFFER_BPS..=MAX_L1_DATA_FEE_BUFFER_BPS`).
    pub l1_data_fee_buffer_bps: u32,
    /// EIP-1559 `eth_feeHistory` lookback window in blocks (`MIN_FEE_HISTORY_BLOCKS..=MAX_FEE_HISTORY_BLOCKS`).
    pub fee_history_blocks: u16,
}

/// Two-arm boundary constructor return type for [`BaseGasOracleSettings::try_new`].
pub type BaseGasOracleSettingsReturn = Result<BaseGasOracleSettings, BaseSettingsRefusal>;

/// Validated OP-Stack `Base` L2+L1 integer gas-oracle fee-estimation parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseGasOracleSettings {
    pub(super) gas_fee_multiplier_bps: u32,
    pub(super) max_priority_fee_per_gas_wei: u128,
    pub(super) max_fee_per_gas_wei: u128,
    pub(super) l1_data_fee_buffer_bps: u32,
    pub(super) fee_history_blocks: u16,
}

/// Boundary constructor parameters for [`BaseChainAdapterSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseChainAdapterSettingsConstructorParams {
    /// Admitted JSON configuration schema version.
    pub schema_version: BaseSettingsSchemaVersion,
    /// Validated `CAIP-2` `eip155:<chain_id>` chain identifier.
    pub caip2_chain_id: Eip155Caip2ChainId,
    /// Validated list of `3..=16` distinct HTTPS quorum RPC endpoints.
    pub rpc_endpoints: BaseRpcEndpointList,
    /// Validated list of `1..=8` distinct HTTPS archive history endpoints.
    pub archive_endpoints: BaseArchiveEndpointList,
    /// Validated distinct non-zero `20`-byte `Registry` and `AdapterRegistry` contract pair (`R-14`).
    pub contracts: DistinctBaseContractPair,
    /// Validated Stage-1 `Base` `$0.00` public-plaintext or dogfood pricing-policy set (`LC-03`).
    pub pricing_policy_set: ValidatedBasePricingPolicySet,
    /// Candidate `XA-11@v2` `0-RTT`-rejecting TLS 1.3 transport profile (re-verified via `decode_receipt`).
    pub tls_profile: TlsProfileDescriptor,
    /// Validated `XA-10@v3` per-call deadline and exponential retry-backoff parameters.
    pub retry_and_deadline: BaseRetryAndDeadlineSettings,
    /// Validated OP-Stack `Base` L2+L1 gas-oracle parameters.
    pub gas_oracle: BaseGasOracleSettings,
    /// Whether operator-owned RPC endpoints are prioritized ahead of quorum fallbacks.
    pub prefer_own_node: bool,
}

/// Pre-validated typed parameters consumed by infallible [`BaseChainAdapterSettings::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedBaseChainAdapterSettingsParams {
    /// Admitted JSON configuration schema version.
    pub schema_version: BaseSettingsSchemaVersion,
    /// Validated `CAIP-2` `eip155:<chain_id>` chain identifier.
    pub caip2_chain_id: Eip155Caip2ChainId,
    /// Validated list of `3..=16` distinct HTTPS quorum RPC endpoints.
    pub rpc_endpoints: BaseRpcEndpointList,
    /// Validated list of `1..=8` distinct HTTPS archive history endpoints.
    pub archive_endpoints: BaseArchiveEndpointList,
    /// Validated distinct non-zero `20`-byte `Registry` and `AdapterRegistry` contract pair (`R-14`).
    pub contracts: DistinctBaseContractPair,
    /// Validated Stage-1 `Base` `$0.00` public-plaintext or dogfood pricing-policy set (`LC-03`).
    pub pricing_policy_set: ValidatedBasePricingPolicySet,
    /// Already-verified `XA-11@v2` `0-RTT`-rejecting TLS 1.3 transport profile.
    pub tls_profile: TlsProfileDescriptor,
    /// Validated `XA-10@v3` per-call deadline and exponential retry-backoff parameters.
    pub retry_and_deadline: BaseRetryAndDeadlineSettings,
    /// Validated OP-Stack `Base` L2+L1 gas-oracle parameters.
    pub gas_oracle: BaseGasOracleSettings,
    /// Whether operator-owned RPC endpoints are prioritized ahead of quorum fallbacks.
    pub prefer_own_node: bool,
}

/// Two-arm boundary constructor return type for [`BaseChainAdapterSettings::try_new`].
pub type BaseChainAdapterSettingsReturn = Result<BaseChainAdapterSettings, BaseSettingsRefusal>;

/// Validated pre-fold Stage-1 `Base` chain adapter settings (`XA-01@v2`, `LC-03`, `XA-10@v3`, `XA-11@v2`, `R-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseChainAdapterSettings {
    pub(super) schema_version: BaseSettingsSchemaVersion,
    pub(super) caip2_chain_id: Eip155Caip2ChainId,
    pub(super) rpc_endpoints: BaseRpcEndpointList,
    pub(super) archive_endpoints: BaseArchiveEndpointList,
    pub(super) contracts: DistinctBaseContractPair,
    pub(super) pricing_policy_set: ValidatedBasePricingPolicySet,
    pub(super) tls_profile: TlsProfileDescriptor,
    pub(super) retry_and_deadline: BaseRetryAndDeadlineSettings,
    pub(super) gas_oracle: BaseGasOracleSettings,
    pub(super) prefer_own_node: bool,
}

/// Pure pre-fold settings admission collaborator bag carrying zero process-boundary ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseSettingsAdmissionDeps {}

/// Pre-parse JSON intake ceilings passed to [`super::admit_base_chain_settings`] (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseSettingsAdmissionParams {
    /// Maximum admitted raw or serialized JSON document length in bytes (`1..=MAX_SETTINGS_DOCUMENT_BYTES`).
    pub max_document_bytes: usize,
    /// Maximum admitted JSON nesting depth (`1..=MAX_SETTINGS_JSON_DEPTH`).
    pub max_json_depth: usize,
    /// Maximum admitted keys per JSON object (`1..=MAX_SETTINGS_OBJECT_KEYS`).
    pub max_object_keys: usize,
    /// Maximum admitted single JSON string length in bytes (`1..=MAX_SETTINGS_STRING_BYTES`).
    pub max_string_bytes: usize,
}

/// Closed untrusted settings input accepted by [`super::admit_base_chain_settings`] (`XA-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseSettingsAdmissionPayload {
    /// Untrusted raw UTF-8 JSON bytes bounded strictly before `serde_json::from_slice`.
    RawJsonBytes(Vec<u8>),
    /// Untrusted already-parsed `serde_json::Value` bounded before field extraction.
    JsonValue(Value),
}

/// Two-arm return type of [`super::admit_base_chain_settings`].
pub type BaseSettingsAdmissionReturn = Result<BaseChainAdapterSettings, BaseSettingsRefusal>;

/// Standalone four-slot function signature for [`super::admit_base_chain_settings`].
pub type AdmitBaseChainSettingsFn = fn(
    &BaseSettingsAdmissionDeps,
    BaseSettingsAdmissionParams,
    BaseSettingsAdmissionPayload,
) -> BaseSettingsAdmissionReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal error (`XA-01@v2`, `LC-03`, `XA-10@v3`, `XA-11@v2`, `R-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseSettingsRefusal {
    /// Caller supplied a zero or out-of-range pre-parse admission ceiling.
    InvalidAdmissionCeiling { actual: usize, max_allowed: usize },
    /// Raw or serialized JSON document exceeded `max_document_bytes`.
    DocumentExceedsMaxBytes {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Raw JSON bytes failed `serde_json::from_slice` syntax parsing.
    MalformedJsonSyntax,
    /// JSON value nesting depth exceeded `max_json_depth`.
    JsonDepthExceedsMaximum { max_depth: usize },
    /// A JSON object contained more than `max_object_keys` keys.
    JsonObjectKeysExceedMaximum { actual_keys: usize, max_keys: usize },
    /// A JSON string value exceeded `max_string_bytes`.
    JsonStringExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Root JSON document was not a JSON object.
    ExpectedJsonObjectRoot,
    /// A required top-level configuration setting was absent.
    MissingRequiredSetting { key: BaseSettingKey },
    /// An unrecognized top-level or nested configuration key was present.
    UnknownSettingKey,
    /// A present setting carried an incompatible JSON value type.
    InvalidFieldType { key: BaseSettingKey },
    /// Boundary text failed closed-set identifier admission.
    UnknownIdentifierName { domain: BaseSettingsDomain },
    /// Boundary wire code failed closed-set identifier admission.
    UnknownWireCode {
        domain: BaseSettingsDomain,
        wire_code: u8,
    },
    /// `schema_version` named an unsupported settings document version.
    UnsupportedSchemaVersion,
    /// Endpoint URL length or host authority failed validation.
    InvalidEndpointUrl {
        role: BaseEndpointRole,
        byte_length: usize,
    },
    /// Endpoint URL did not use the mandatory `"https://"` scheme.
    NonHttpsEndpointScheme { role: BaseEndpointRole },
    /// Endpoint URL contained forbidden characters (`'@'`, `'?'`, `'#'`, whitespace, non-ASCII, or control bytes).
    EndpointUrlContainsForbiddenChars { role: BaseEndpointRole },
    /// Endpoint list element carried the wrong [`BaseEndpointRole`].
    EndpointRoleMismatch {
        expected_role: BaseEndpointRole,
        actual_role: BaseEndpointRole,
    },
    /// Endpoint list cardinality lay outside its declared `[min_count, max_count]` bounds.
    EndpointListLengthOutOfBounds {
        role: BaseEndpointRole,
        actual_count: usize,
        min_count: usize,
        max_count: usize,
    },
    /// Endpoint list contained duplicate URLs.
    DuplicateEndpointUrl { role: BaseEndpointRole },
    /// `XA-11@v2` `TlsProfileDescriptor` validation or receipt decoding failed.
    InvalidTlsProfile(KeyCommitmentError),
    /// `CAIP-2` `eip155:<chain_id>` validation failed.
    InvalidChainId(IntentAndVoucherFormsError),
    /// Contract address hex literal was not a `42`-character `"0x"`-prefixed `20`-byte hex string.
    InvalidContractAddressHex {
        key: BaseSettingKey,
        byte_length: usize,
    },
    /// Decoded `20`-byte contract address failed `PrincipalId::try_new` (for example all-zero).
    InvalidPrincipalAddress(DeploymentIdentityError),
    /// `Registry` and `AdapterRegistry` contract pair failed `DistinctBaseContractPair::try_new`.
    InvalidContractPair(ChainDeclarationError),
    /// `pricing_policy_set` named a policy disallowed on Stage-1 `Base` (`LC-03`).
    DisallowedBasePricingPolicy,
    /// Numeric setting lay strictly below its inclusive minimum bound.
    NumericBoundBelowMinimum {
        field: BaseNumericBoundField,
        actual: u128,
        min_allowed: u128,
    },
    /// Numeric setting exceeded its inclusive maximum bound.
    NumericBoundExceedsMaximum {
        field: BaseNumericBoundField,
        actual: u128,
        max_allowed: u128,
    },
    /// Initial retry backoff exceeded maximum retry backoff ceiling (`XA-10@v3`).
    RetryBaseBackoffExceedsMaxBackoff {
        base_backoff_millis: u64,
        max_backoff_millis: u64,
    },
    /// Initial retry backoff exceeded per-call deadline while retries are enabled (`XA-10@v3`).
    RetryBaseBackoffExceedsCallDeadline {
        base_backoff_millis: u64,
        call_deadline_millis: u64,
    },
    /// EIP-1559 priority fee exceeded max fee per gas.
    PriorityFeeExceedsMaxFee {
        max_priority_fee_per_gas_wei: u128,
        max_fee_per_gas_wei: u128,
    },
}

/// Named `proptest` strategy alias generating valid [`BaseChainAdapterSettings`].
#[cfg(any(test, feature = "test-support"))]
pub type BaseChainAdapterSettingsStrategy = BoxedStrategy<BaseChainAdapterSettings>;

/// Named `proptest` strategy alias generating raw JSON byte payloads for [`super::admit_base_chain_settings`].
#[cfg(any(test, feature = "test-support"))]
pub type BaseSettingsJsonBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` strategy alias generating `serde_json::Value` payloads for [`super::admit_base_chain_settings`].
#[cfg(any(test, feature = "test-support"))]
pub type BaseSettingsJsonValueStrategy = BoxedStrategy<Value>;

/// Persisted fuzz regression input replayed by unit tests and `fuzz/fuzz_targets/settings.rs` (`XA-01@v2`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseSettingsFuzzRegressionCase {
    /// Reduced untrusted raw bytes that must be safely handled (and refused) without panicking.
    pub raw_input: Vec<u8>,
}
