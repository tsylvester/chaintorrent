//! Reusable `test-support` `Overrides` structs, `build_*` builders, function mock, and persisted fuzz regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use chain_port::declaration::{
    DistinctBaseContractPair, DistinctBaseContractPairOverrides, ValidatedBasePricingPolicySet,
    build_distinct_base_contract_pair,
};
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParamsOverrides, build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    build_tls_profile_descriptor,
};

use super::interface::{
    BASE_MAINNET_CHAIN_ID, BaseArchiveEndpointList, BaseArchiveEndpointListConstructorParams,
    BaseChainAdapterSettings, BaseChainAdapterSettingsConstructorParams, BaseEndpointRole,
    BaseGasOracleSettings, BaseGasOracleSettingsConstructorParams, BaseRetryAndDeadlineSettings,
    BaseRetryAndDeadlineSettingsConstructorParams, BaseRpcEndpointList,
    BaseRpcEndpointListConstructorParams, BaseSettingsAdmissionDeps, BaseSettingsAdmissionParams,
    BaseSettingsAdmissionPayload, BaseSettingsAdmissionReturn, BaseSettingsFuzzRegressionCase,
    BaseSettingsSchemaVersion, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_FEE_HISTORY_BLOCKS,
    DEFAULT_GAS_FEE_MULTIPLIER_BPS, DEFAULT_L1_DATA_FEE_BUFFER_BPS, DEFAULT_MAX_FEE_PER_GAS_WEI,
    DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_PRIORITY_FEE_WEI, DEFAULT_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_RETRY_MAX_BACKOFF_MILLIS, HttpsRpcEndpointUrl, HttpsRpcEndpointUrlConstructorParams,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_OBJECT_KEYS,
    MAX_SETTINGS_STRING_BYTES, ValidatedBaseChainAdapterSettingsParams,
};

pub(super) const DEFAULT_RPC_URL_1: &str = "https://base-rpc-1.example.invalid";
pub(super) const DEFAULT_RPC_URL_2: &str = "https://base-rpc-2.example.invalid";
pub(super) const DEFAULT_RPC_URL_3: &str = "https://base-rpc-3.example.invalid";
pub(super) const DEFAULT_ARCHIVE_URL_1: &str = "https://base-archive-1.example.invalid";

/// Optional field overrides for [`build_base_settings_admission_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseSettingsAdmissionDepsOverrides {}

/// Builds [`BaseSettingsAdmissionDeps`].
#[must_use]
pub const fn build_base_settings_admission_deps(
    _overrides: BaseSettingsAdmissionDepsOverrides,
) -> BaseSettingsAdmissionDeps {
    BaseSettingsAdmissionDeps {}
}

/// Optional field overrides for [`build_base_settings_admission_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseSettingsAdmissionParamsOverrides {
    /// Optional replacement `max_document_bytes`.
    pub max_document_bytes: Option<usize>,
    /// Optional replacement `max_json_depth`.
    pub max_json_depth: Option<usize>,
    /// Optional replacement `max_object_keys`.
    pub max_object_keys: Option<usize>,
    /// Optional replacement `max_string_bytes`.
    pub max_string_bytes: Option<usize>,
}

/// Builds valid [`BaseSettingsAdmissionParams`] defaulting to standard ceilings.
#[must_use]
pub const fn build_base_settings_admission_params(
    overrides: BaseSettingsAdmissionParamsOverrides,
) -> BaseSettingsAdmissionParams {
    BaseSettingsAdmissionParams {
        max_document_bytes: match overrides.max_document_bytes {
            Some(value) => value,
            None => MAX_SETTINGS_DOCUMENT_BYTES,
        },
        max_json_depth: match overrides.max_json_depth {
            Some(value) => value,
            None => MAX_SETTINGS_JSON_DEPTH,
        },
        max_object_keys: match overrides.max_object_keys {
            Some(value) => value,
            None => MAX_SETTINGS_OBJECT_KEYS,
        },
        max_string_bytes: match overrides.max_string_bytes {
            Some(value) => value,
            None => MAX_SETTINGS_STRING_BYTES,
        },
    }
}

/// Optional field overrides for [`build_https_rpc_endpoint_url_constructor_params`] and [`build_https_rpc_endpoint_url`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpsRpcEndpointUrlConstructorParamsOverrides {
    /// Optional replacement [`BaseEndpointRole`].
    pub role: Option<BaseEndpointRole>,
    /// Optional replacement HTTPS endpoint URL string.
    pub url: Option<String>,
}

/// Builds valid [`HttpsRpcEndpointUrlConstructorParams`].
#[must_use]
pub fn build_https_rpc_endpoint_url_constructor_params(
    overrides: HttpsRpcEndpointUrlConstructorParamsOverrides,
) -> HttpsRpcEndpointUrlConstructorParams {
    let role = overrides.role.unwrap_or(BaseEndpointRole::QuorumRpc);
    let default_url = match role {
        BaseEndpointRole::QuorumRpc => DEFAULT_RPC_URL_1,
        BaseEndpointRole::ArchiveHistory => DEFAULT_ARCHIVE_URL_1,
    };
    HttpsRpcEndpointUrlConstructorParams {
        role,
        url: overrides.url.unwrap_or_else(|| default_url.to_owned()),
    }
}

/// Builds a validated [`HttpsRpcEndpointUrl`].
#[must_use]
pub fn build_https_rpc_endpoint_url(
    overrides: HttpsRpcEndpointUrlConstructorParamsOverrides,
) -> HttpsRpcEndpointUrl {
    HttpsRpcEndpointUrl::try_new(build_https_rpc_endpoint_url_constructor_params(overrides))
        .expect("built HttpsRpcEndpointUrlConstructorParams satisfy HTTPS endpoint invariants")
}

/// Optional field overrides for [`build_base_rpc_endpoint_list_constructor_params`] and [`build_base_rpc_endpoint_list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseRpcEndpointListConstructorParamsOverrides {
    /// Optional replacement quorum RPC endpoint vector.
    pub endpoints: Option<Vec<HttpsRpcEndpointUrl>>,
}

/// Builds valid [`BaseRpcEndpointListConstructorParams`] carrying three distinct quorum RPC URLs.
#[must_use]
pub fn build_base_rpc_endpoint_list_constructor_params(
    overrides: BaseRpcEndpointListConstructorParamsOverrides,
) -> BaseRpcEndpointListConstructorParams {
    BaseRpcEndpointListConstructorParams {
        endpoints: overrides.endpoints.unwrap_or_else(|| {
            vec![
                build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
                    role: Some(BaseEndpointRole::QuorumRpc),
                    url: Some(DEFAULT_RPC_URL_1.to_owned()),
                }),
                build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
                    role: Some(BaseEndpointRole::QuorumRpc),
                    url: Some(DEFAULT_RPC_URL_2.to_owned()),
                }),
                build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
                    role: Some(BaseEndpointRole::QuorumRpc),
                    url: Some(DEFAULT_RPC_URL_3.to_owned()),
                }),
            ]
        }),
    }
}

/// Builds a validated [`BaseRpcEndpointList`].
#[must_use]
pub fn build_base_rpc_endpoint_list(
    overrides: BaseRpcEndpointListConstructorParamsOverrides,
) -> BaseRpcEndpointList {
    BaseRpcEndpointList::try_new(build_base_rpc_endpoint_list_constructor_params(overrides))
        .expect("built BaseRpcEndpointListConstructorParams satisfy quorum RPC invariants")
}

/// Optional field overrides for [`build_base_archive_endpoint_list_constructor_params`] and [`build_base_archive_endpoint_list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseArchiveEndpointListConstructorParamsOverrides {
    /// Optional replacement archive endpoint vector.
    pub endpoints: Option<Vec<HttpsRpcEndpointUrl>>,
}

/// Builds valid [`BaseArchiveEndpointListConstructorParams`] carrying one archive URL.
#[must_use]
pub fn build_base_archive_endpoint_list_constructor_params(
    overrides: BaseArchiveEndpointListConstructorParamsOverrides,
) -> BaseArchiveEndpointListConstructorParams {
    BaseArchiveEndpointListConstructorParams {
        endpoints: overrides.endpoints.unwrap_or_else(|| {
            vec![build_https_rpc_endpoint_url(
                HttpsRpcEndpointUrlConstructorParamsOverrides {
                    role: Some(BaseEndpointRole::ArchiveHistory),
                    url: Some(DEFAULT_ARCHIVE_URL_1.to_owned()),
                },
            )]
        }),
    }
}

/// Builds a validated [`BaseArchiveEndpointList`].
#[must_use]
pub fn build_base_archive_endpoint_list(
    overrides: BaseArchiveEndpointListConstructorParamsOverrides,
) -> BaseArchiveEndpointList {
    BaseArchiveEndpointList::try_new(build_base_archive_endpoint_list_constructor_params(
        overrides,
    ))
    .expect("built BaseArchiveEndpointListConstructorParams satisfy archive invariants")
}

/// Optional field overrides for [`build_base_retry_and_deadline_settings_constructor_params`] and [`build_base_retry_and_deadline_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
    /// Optional replacement `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional replacement `retry_base_backoff_millis`.
    pub retry_base_backoff_millis: Option<u64>,
    /// Optional replacement `retry_max_backoff_millis`.
    pub retry_max_backoff_millis: Option<u64>,
}

/// Builds valid [`BaseRetryAndDeadlineSettingsConstructorParams`] defaulting to shipped defaults.
#[must_use]
pub const fn build_base_retry_and_deadline_settings_constructor_params(
    overrides: BaseRetryAndDeadlineSettingsConstructorParamsOverrides,
) -> BaseRetryAndDeadlineSettingsConstructorParams {
    BaseRetryAndDeadlineSettingsConstructorParams {
        call_deadline_millis: match overrides.call_deadline_millis {
            Some(value) => value,
            None => DEFAULT_CALL_DEADLINE_MILLIS,
        },
        max_retry_attempts: match overrides.max_retry_attempts {
            Some(value) => value,
            None => DEFAULT_MAX_RETRY_ATTEMPTS,
        },
        retry_base_backoff_millis: match overrides.retry_base_backoff_millis {
            Some(value) => value,
            None => DEFAULT_RETRY_BASE_BACKOFF_MILLIS,
        },
        retry_max_backoff_millis: match overrides.retry_max_backoff_millis {
            Some(value) => value,
            None => DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
        },
    }
}

/// Builds a validated [`BaseRetryAndDeadlineSettings`].
#[must_use]
pub fn build_base_retry_and_deadline_settings(
    overrides: BaseRetryAndDeadlineSettingsConstructorParamsOverrides,
) -> BaseRetryAndDeadlineSettings {
    BaseRetryAndDeadlineSettings::try_new(
        build_base_retry_and_deadline_settings_constructor_params(overrides),
    )
    .expect("built BaseRetryAndDeadlineSettingsConstructorParams satisfy XA-10@v3 invariants")
}

/// Optional field overrides for [`build_base_gas_oracle_settings_constructor_params`] and [`build_base_gas_oracle_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseGasOracleSettingsConstructorParamsOverrides {
    /// Optional replacement `gas_fee_multiplier_bps`.
    pub gas_fee_multiplier_bps: Option<u32>,
    /// Optional replacement `max_priority_fee_per_gas_wei`.
    pub max_priority_fee_per_gas_wei: Option<u128>,
    /// Optional replacement `max_fee_per_gas_wei`.
    pub max_fee_per_gas_wei: Option<u128>,
    /// Optional replacement `l1_data_fee_buffer_bps`.
    pub l1_data_fee_buffer_bps: Option<u32>,
    /// Optional replacement `fee_history_blocks`.
    pub fee_history_blocks: Option<u16>,
}

/// Builds valid [`BaseGasOracleSettingsConstructorParams`] defaulting to shipped defaults.
#[must_use]
pub const fn build_base_gas_oracle_settings_constructor_params(
    overrides: BaseGasOracleSettingsConstructorParamsOverrides,
) -> BaseGasOracleSettingsConstructorParams {
    BaseGasOracleSettingsConstructorParams {
        gas_fee_multiplier_bps: match overrides.gas_fee_multiplier_bps {
            Some(value) => value,
            None => DEFAULT_GAS_FEE_MULTIPLIER_BPS,
        },
        max_priority_fee_per_gas_wei: match overrides.max_priority_fee_per_gas_wei {
            Some(value) => value,
            None => DEFAULT_PRIORITY_FEE_WEI,
        },
        max_fee_per_gas_wei: match overrides.max_fee_per_gas_wei {
            Some(value) => value,
            None => DEFAULT_MAX_FEE_PER_GAS_WEI,
        },
        l1_data_fee_buffer_bps: match overrides.l1_data_fee_buffer_bps {
            Some(value) => value,
            None => DEFAULT_L1_DATA_FEE_BUFFER_BPS,
        },
        fee_history_blocks: match overrides.fee_history_blocks {
            Some(value) => value,
            None => DEFAULT_FEE_HISTORY_BLOCKS,
        },
    }
}

/// Builds a validated [`BaseGasOracleSettings`].
#[must_use]
pub fn build_base_gas_oracle_settings(
    overrides: BaseGasOracleSettingsConstructorParamsOverrides,
) -> BaseGasOracleSettings {
    BaseGasOracleSettings::try_new(build_base_gas_oracle_settings_constructor_params(overrides))
        .expect("built BaseGasOracleSettingsConstructorParams satisfy gas-oracle invariants")
}

/// Optional field overrides for [`build_base_chain_adapter_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseChainAdapterSettingsConstructorParamsOverrides {
    /// Optional replacement [`BaseSettingsSchemaVersion`].
    pub schema_version: Option<BaseSettingsSchemaVersion>,
    /// Optional replacement [`Eip155Caip2ChainId`].
    pub caip2_chain_id: Option<Eip155Caip2ChainId>,
    /// Optional replacement [`BaseRpcEndpointList`].
    pub rpc_endpoints: Option<BaseRpcEndpointList>,
    /// Optional replacement [`BaseArchiveEndpointList`].
    pub archive_endpoints: Option<BaseArchiveEndpointList>,
    /// Optional replacement [`DistinctBaseContractPair`].
    pub contracts: Option<DistinctBaseContractPair>,
    /// Optional replacement [`ValidatedBasePricingPolicySet`].
    pub pricing_policy_set: Option<ValidatedBasePricingPolicySet>,
    /// Optional replacement [`TlsProfileDescriptor`].
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement [`BaseRetryAndDeadlineSettings`].
    pub retry_and_deadline: Option<BaseRetryAndDeadlineSettings>,
    /// Optional replacement [`BaseGasOracleSettings`].
    pub gas_oracle: Option<BaseGasOracleSettings>,
    /// Optional replacement `prefer_own_node` flag.
    pub prefer_own_node: Option<bool>,
}

/// Builds valid [`BaseChainAdapterSettingsConstructorParams`] reusing upstream builders directly.
#[must_use]
pub fn build_base_chain_adapter_settings_constructor_params(
    overrides: BaseChainAdapterSettingsConstructorParamsOverrides,
) -> BaseChainAdapterSettingsConstructorParams {
    BaseChainAdapterSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(BaseSettingsSchemaVersion::V1),
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
                chain_id: Some(BASE_MAINNET_CHAIN_ID),
            })
        }),
        rpc_endpoints: overrides.rpc_endpoints.unwrap_or_else(|| {
            build_base_rpc_endpoint_list(BaseRpcEndpointListConstructorParamsOverrides::default())
        }),
        archive_endpoints: overrides.archive_endpoints.unwrap_or_else(|| {
            build_base_archive_endpoint_list(
                BaseArchiveEndpointListConstructorParamsOverrides::default(),
            )
        }),
        contracts: overrides.contracts.unwrap_or_else(|| {
            build_distinct_base_contract_pair(DistinctBaseContractPairOverrides::default())
        }),
        pricing_policy_set: overrides
            .pricing_policy_set
            .unwrap_or(ValidatedBasePricingPolicySet::ZeroPricePublicOnly),
        tls_profile: overrides.tls_profile.unwrap_or_else(|| {
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default())
        }),
        retry_and_deadline: overrides
            .retry_and_deadline
            .unwrap_or_else(BaseRetryAndDeadlineSettings::shipped_defaults),
        gas_oracle: overrides
            .gas_oracle
            .unwrap_or_else(BaseGasOracleSettings::shipped_defaults),
        prefer_own_node: overrides.prefer_own_node.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_validated_base_chain_adapter_settings_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedBaseChainAdapterSettingsParamsOverrides {
    /// Optional replacement [`BaseSettingsSchemaVersion`].
    pub schema_version: Option<BaseSettingsSchemaVersion>,
    /// Optional replacement [`Eip155Caip2ChainId`].
    pub caip2_chain_id: Option<Eip155Caip2ChainId>,
    /// Optional replacement [`BaseRpcEndpointList`].
    pub rpc_endpoints: Option<BaseRpcEndpointList>,
    /// Optional replacement [`BaseArchiveEndpointList`].
    pub archive_endpoints: Option<BaseArchiveEndpointList>,
    /// Optional replacement [`DistinctBaseContractPair`].
    pub contracts: Option<DistinctBaseContractPair>,
    /// Optional replacement [`ValidatedBasePricingPolicySet`].
    pub pricing_policy_set: Option<ValidatedBasePricingPolicySet>,
    /// Optional replacement [`TlsProfileDescriptor`].
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement [`BaseRetryAndDeadlineSettings`].
    pub retry_and_deadline: Option<BaseRetryAndDeadlineSettings>,
    /// Optional replacement [`BaseGasOracleSettings`].
    pub gas_oracle: Option<BaseGasOracleSettings>,
    /// Optional replacement `prefer_own_node` flag.
    pub prefer_own_node: Option<bool>,
}

/// Builds valid [`ValidatedBaseChainAdapterSettingsParams`].
#[must_use]
pub fn build_validated_base_chain_adapter_settings_params(
    overrides: ValidatedBaseChainAdapterSettingsParamsOverrides,
) -> ValidatedBaseChainAdapterSettingsParams {
    let params = build_base_chain_adapter_settings_constructor_params(
        BaseChainAdapterSettingsConstructorParamsOverrides {
            schema_version: overrides.schema_version,
            caip2_chain_id: overrides.caip2_chain_id,
            rpc_endpoints: overrides.rpc_endpoints,
            archive_endpoints: overrides.archive_endpoints,
            contracts: overrides.contracts,
            pricing_policy_set: overrides.pricing_policy_set,
            tls_profile: overrides.tls_profile,
            retry_and_deadline: overrides.retry_and_deadline,
            gas_oracle: overrides.gas_oracle,
            prefer_own_node: overrides.prefer_own_node,
        },
    );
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
    }
}

/// Optional field overrides for [`build_base_chain_adapter_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseChainAdapterSettingsOverrides {
    /// Optional replacement [`BaseSettingsSchemaVersion`].
    pub schema_version: Option<BaseSettingsSchemaVersion>,
    /// Optional replacement [`Eip155Caip2ChainId`].
    pub caip2_chain_id: Option<Eip155Caip2ChainId>,
    /// Optional replacement [`BaseRpcEndpointList`].
    pub rpc_endpoints: Option<BaseRpcEndpointList>,
    /// Optional replacement [`BaseArchiveEndpointList`].
    pub archive_endpoints: Option<BaseArchiveEndpointList>,
    /// Optional replacement [`DistinctBaseContractPair`].
    pub contracts: Option<DistinctBaseContractPair>,
    /// Optional replacement [`ValidatedBasePricingPolicySet`].
    pub pricing_policy_set: Option<ValidatedBasePricingPolicySet>,
    /// Optional replacement [`TlsProfileDescriptor`].
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement [`BaseRetryAndDeadlineSettings`].
    pub retry_and_deadline: Option<BaseRetryAndDeadlineSettings>,
    /// Optional replacement [`BaseGasOracleSettings`].
    pub gas_oracle: Option<BaseGasOracleSettings>,
    /// Optional replacement `prefer_own_node` flag.
    pub prefer_own_node: Option<bool>,
}

/// Builds a validated [`BaseChainAdapterSettings`] via [`BaseChainAdapterSettings::try_new`].
#[must_use]
pub fn build_base_chain_adapter_settings(
    overrides: BaseChainAdapterSettingsOverrides,
) -> BaseChainAdapterSettings {
    BaseChainAdapterSettings::try_new(build_base_chain_adapter_settings_constructor_params(
        BaseChainAdapterSettingsConstructorParamsOverrides {
            schema_version: overrides.schema_version,
            caip2_chain_id: overrides.caip2_chain_id,
            rpc_endpoints: overrides.rpc_endpoints,
            archive_endpoints: overrides.archive_endpoints,
            contracts: overrides.contracts,
            pricing_policy_set: overrides.pricing_policy_set,
            tls_profile: overrides.tls_profile,
            retry_and_deadline: overrides.retry_and_deadline,
            gas_oracle: overrides.gas_oracle,
            prefer_own_node: overrides.prefer_own_node,
        },
    ))
    .expect("built BaseChainAdapterSettingsConstructorParams satisfy Base settings invariants")
}

/// Standalone function mock matching [`super::AdmitBaseChainSettingsFn`].
pub fn mock_admit_base_chain_settings(
    _deps: &BaseSettingsAdmissionDeps,
    _params: BaseSettingsAdmissionParams,
    _payload: BaseSettingsAdmissionPayload,
) -> BaseSettingsAdmissionReturn {
    Ok(build_base_chain_adapter_settings(
        BaseChainAdapterSettingsOverrides::default(),
    ))
}

/// Optional field overrides for [`build_base_settings_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseSettingsFuzzRegressionCaseOverrides {
    /// Optional replacement raw regression bytes.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`BaseSettingsFuzzRegressionCase`].
#[must_use]
pub fn build_base_settings_fuzz_regression_case(
    overrides: BaseSettingsFuzzRegressionCaseOverrides,
) -> BaseSettingsFuzzRegressionCase {
    BaseSettingsFuzzRegressionCase {
        raw_input: overrides
            .raw_input
            .unwrap_or_else(|| br#"{"schema_version":"v1","unknown_key":true}"#.to_vec()),
    }
}

/// Persisted fuzz regression cases replayed by unit tests and `fuzz/fuzz_targets/settings.rs` (`XA-01@v2`).
#[must_use]
pub fn base_settings_fuzz_regression_cases() -> Vec<BaseSettingsFuzzRegressionCase> {
    vec![
        build_base_settings_fuzz_regression_case(BaseSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(b"{malformed-json".to_vec()),
        }),
        build_base_settings_fuzz_regression_case(BaseSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(b"[[[[[[[[[0]]]]]]]]]".to_vec()),
        }),
        build_base_settings_fuzz_regression_case(BaseSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(br#"{"schema_version":"v1","chain_id":0}"#.to_vec()),
        }),
        build_base_settings_fuzz_regression_case(BaseSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(
                br#"{"schema_version":"v1","chain_id":8453,"rpc_endpoints":["http://insecure.invalid","https://a.invalid","https://b.invalid"],"archive_endpoints":["https://arch.invalid"],"registry_contract":"0x1111111111111111111111111111111111111111","adapter_registry_contract":"0x2222222222222222222222222222222222222222","tls_profile":{"form":"tls_profile_webpki_browser_endpoint","primary_group":"secp384r1_mlkem1024","fallback_floor_group":"x25519_mlkem768","cipher_suite":"tls_aes_256_gcm_sha384","peer_authentication_mode":"webpki_hybrid_chain","classical_only_ecdhe_enabled":false,"kyber_draft_enabled":false,"fips203_ek_validation_required":true,"hedged_encapsulation_rng_required":true,"zero_rtt_early_data_enabled":true}}"#.to_vec(),
            ),
        }),
        build_base_settings_fuzz_regression_case(BaseSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(
                br#"{"schema_version":"v1","chain_id":8453,"rpc_endpoints":["https://a.invalid","https://b.invalid","https://c.invalid"],"archive_endpoints":["https://arch.invalid"],"registry_contract":"0x0000000000000000000000000000000000000000","adapter_registry_contract":"0x2222222222222222222222222222222222222222","tls_profile":{"form":"tls_profile_webpki_browser_endpoint","primary_group":"secp384r1_mlkem1024","fallback_floor_group":"x25519_mlkem768","cipher_suite":"tls_aes_256_gcm_sha384","peer_authentication_mode":"webpki_hybrid_chain","classical_only_ecdhe_enabled":false,"kyber_draft_enabled":false,"fips203_ek_validation_required":true,"hedged_encapsulation_rng_required":true,"zero_rtt_early_data_enabled":false}}"#.to_vec(),
            ),
        }),
    ]
}
