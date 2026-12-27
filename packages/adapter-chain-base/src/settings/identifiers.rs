//! Closed-set identifier spellings, nonzero `u8` wire codes, and boundary text/wire-code admissions for [`super`].

use super::interface::{
    BaseEndpointRole, BaseEndpointRoleAdmissionReturn, BaseNumericBoundField,
    BaseNumericBoundFieldAdmissionReturn, BaseSettingKey, BaseSettingKeyAdmissionReturn,
    BaseSettingsDomain, BaseSettingsDomainAdmissionReturn, BaseSettingsRefusal,
    BaseSettingsSchemaVersion, BaseSettingsSchemaVersionAdmissionReturn,
};

impl BaseSettingsDomain {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::SchemaVersion,
        Self::SettingKey,
        Self::EndpointRole,
        Self::NumericBoundField,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::SettingKey => "setting_key",
            Self::EndpointRole => "endpoint_role",
            Self::NumericBoundField => "numeric_bound_field",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::SettingKey => 3_u8,
            Self::EndpointRole => 4_u8,
            Self::NumericBoundField => 5_u8,
        }
    }

    /// Boundary text admission failing closed on unrecognized spellings.
    pub fn try_from_name(name: &str) -> BaseSettingsDomainAdmissionReturn {
        match name {
            "domain" => Ok(Self::Domain),
            "schema_version" => Ok(Self::SchemaVersion),
            "setting_key" => Ok(Self::SettingKey),
            "endpoint_role" => Ok(Self::EndpointRole),
            "numeric_bound_field" => Ok(Self::NumericBoundField),
            _ => Err(BaseSettingsRefusal::UnknownIdentifierName {
                domain: Self::Domain,
            }),
        }
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and out-of-range codes.
    pub const fn try_from_wire_code(wire_code: u8) -> BaseSettingsDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::SchemaVersion),
            3_u8 => Ok(Self::SettingKey),
            4_u8 => Ok(Self::EndpointRole),
            5_u8 => Ok(Self::NumericBoundField),
            _ => Err(BaseSettingsRefusal::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseSettingsDomain {
    type Error = BaseSettingsRefusal;

    fn try_from(value: &str) -> BaseSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseSettingsDomain {
    type Error = BaseSettingsRefusal;

    fn try_from(value: u8) -> BaseSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseSettingsSchemaVersion {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order (`1_u8`).
    pub const ALL: [Self; 1] = [Self::V1];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Boundary text admission failing closed on unrecognized schema versions.
    pub fn try_from_name(name: &str) -> BaseSettingsSchemaVersionAdmissionReturn {
        match name {
            "v1" => Ok(Self::V1),
            _ => Err(BaseSettingsRefusal::UnknownIdentifierName {
                domain: BaseSettingsDomain::SchemaVersion,
            }),
        }
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and out-of-range codes.
    pub const fn try_from_wire_code(wire_code: u8) -> BaseSettingsSchemaVersionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::V1),
            _ => Err(BaseSettingsRefusal::UnknownWireCode {
                domain: BaseSettingsDomain::SchemaVersion,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseSettingsSchemaVersion {
    type Error = BaseSettingsRefusal;

    fn try_from(value: &str) -> BaseSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseSettingsSchemaVersion {
    type Error = BaseSettingsRefusal;

    fn try_from(value: u8) -> BaseSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseSettingKey {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order (`1_u8..=14_u8`).
    pub const ALL: [Self; 14] = [
        Self::SchemaVersion,
        Self::ChainId,
        Self::RpcEndpoints,
        Self::ArchiveEndpoints,
        Self::RegistryContract,
        Self::AdapterRegistryContract,
        Self::PricingPolicySet,
        Self::TlsProfile,
        Self::CallDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBaseBackoffMillis,
        Self::RetryMaxBackoffMillis,
        Self::GasOracle,
        Self::PreferOwnNode,
    ];

    /// Canonical lowercase snake-case JSON key spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::ChainId => "chain_id",
            Self::RpcEndpoints => "rpc_endpoints",
            Self::ArchiveEndpoints => "archive_endpoints",
            Self::RegistryContract => "registry_contract",
            Self::AdapterRegistryContract => "adapter_registry_contract",
            Self::PricingPolicySet => "pricing_policy_set",
            Self::TlsProfile => "tls_profile",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryMaxBackoffMillis => "retry_max_backoff_millis",
            Self::GasOracle => "gas_oracle",
            Self::PreferOwnNode => "prefer_own_node",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=14_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::ChainId => 2_u8,
            Self::RpcEndpoints => 3_u8,
            Self::ArchiveEndpoints => 4_u8,
            Self::RegistryContract => 5_u8,
            Self::AdapterRegistryContract => 6_u8,
            Self::PricingPolicySet => 7_u8,
            Self::TlsProfile => 8_u8,
            Self::CallDeadlineMillis => 9_u8,
            Self::MaxRetryAttempts => 10_u8,
            Self::RetryBaseBackoffMillis => 11_u8,
            Self::RetryMaxBackoffMillis => 12_u8,
            Self::GasOracle => 13_u8,
            Self::PreferOwnNode => 14_u8,
        }
    }

    /// Boundary text admission failing closed on unrecognized JSON keys.
    pub fn try_from_name(name: &str) -> BaseSettingKeyAdmissionReturn {
        match name {
            "schema_version" => Ok(Self::SchemaVersion),
            "chain_id" => Ok(Self::ChainId),
            "rpc_endpoints" => Ok(Self::RpcEndpoints),
            "archive_endpoints" => Ok(Self::ArchiveEndpoints),
            "registry_contract" => Ok(Self::RegistryContract),
            "adapter_registry_contract" => Ok(Self::AdapterRegistryContract),
            "pricing_policy_set" => Ok(Self::PricingPolicySet),
            "tls_profile" => Ok(Self::TlsProfile),
            "call_deadline_millis" => Ok(Self::CallDeadlineMillis),
            "max_retry_attempts" => Ok(Self::MaxRetryAttempts),
            "retry_base_backoff_millis" => Ok(Self::RetryBaseBackoffMillis),
            "retry_max_backoff_millis" => Ok(Self::RetryMaxBackoffMillis),
            "gas_oracle" => Ok(Self::GasOracle),
            "prefer_own_node" => Ok(Self::PreferOwnNode),
            _ => Err(BaseSettingsRefusal::UnknownIdentifierName {
                domain: BaseSettingsDomain::SettingKey,
            }),
        }
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and out-of-range codes.
    pub const fn try_from_wire_code(wire_code: u8) -> BaseSettingKeyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::ChainId),
            3_u8 => Ok(Self::RpcEndpoints),
            4_u8 => Ok(Self::ArchiveEndpoints),
            5_u8 => Ok(Self::RegistryContract),
            6_u8 => Ok(Self::AdapterRegistryContract),
            7_u8 => Ok(Self::PricingPolicySet),
            8_u8 => Ok(Self::TlsProfile),
            9_u8 => Ok(Self::CallDeadlineMillis),
            10_u8 => Ok(Self::MaxRetryAttempts),
            11_u8 => Ok(Self::RetryBaseBackoffMillis),
            12_u8 => Ok(Self::RetryMaxBackoffMillis),
            13_u8 => Ok(Self::GasOracle),
            14_u8 => Ok(Self::PreferOwnNode),
            _ => Err(BaseSettingsRefusal::UnknownWireCode {
                domain: BaseSettingsDomain::SettingKey,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseSettingKey {
    type Error = BaseSettingsRefusal;

    fn try_from(value: &str) -> BaseSettingKeyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseSettingKey {
    type Error = BaseSettingsRefusal;

    fn try_from(value: u8) -> BaseSettingKeyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseEndpointRole {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::QuorumRpc, Self::ArchiveHistory];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::QuorumRpc => "quorum_rpc",
            Self::ArchiveHistory => "archive_history",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::QuorumRpc => 1_u8,
            Self::ArchiveHistory => 2_u8,
        }
    }

    /// Boundary text admission failing closed on unrecognized roles.
    pub fn try_from_name(name: &str) -> BaseEndpointRoleAdmissionReturn {
        match name {
            "quorum_rpc" => Ok(Self::QuorumRpc),
            "archive_history" => Ok(Self::ArchiveHistory),
            _ => Err(BaseSettingsRefusal::UnknownIdentifierName {
                domain: BaseSettingsDomain::EndpointRole,
            }),
        }
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and out-of-range codes.
    pub const fn try_from_wire_code(wire_code: u8) -> BaseEndpointRoleAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::QuorumRpc),
            2_u8 => Ok(Self::ArchiveHistory),
            _ => Err(BaseSettingsRefusal::UnknownWireCode {
                domain: BaseSettingsDomain::EndpointRole,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseEndpointRole {
    type Error = BaseSettingsRefusal;

    fn try_from(value: &str) -> BaseEndpointRoleAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseEndpointRole {
    type Error = BaseSettingsRefusal;

    fn try_from(value: u8) -> BaseEndpointRoleAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseNumericBoundField {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order (`1_u8..=9_u8`).
    pub const ALL: [Self; 9] = [
        Self::CallDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBaseBackoffMillis,
        Self::RetryMaxBackoffMillis,
        Self::GasFeeMultiplierBps,
        Self::MaxPriorityFeePerGasWei,
        Self::MaxFeePerGasWei,
        Self::L1DataFeeBufferBps,
        Self::FeeHistoryBlocks,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryMaxBackoffMillis => "retry_max_backoff_millis",
            Self::GasFeeMultiplierBps => "gas_fee_multiplier_bps",
            Self::MaxPriorityFeePerGasWei => "max_priority_fee_per_gas_wei",
            Self::MaxFeePerGasWei => "max_fee_per_gas_wei",
            Self::L1DataFeeBufferBps => "l1_data_fee_buffer_bps",
            Self::FeeHistoryBlocks => "fee_history_blocks",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CallDeadlineMillis => 1_u8,
            Self::MaxRetryAttempts => 2_u8,
            Self::RetryBaseBackoffMillis => 3_u8,
            Self::RetryMaxBackoffMillis => 4_u8,
            Self::GasFeeMultiplierBps => 5_u8,
            Self::MaxPriorityFeePerGasWei => 6_u8,
            Self::MaxFeePerGasWei => 7_u8,
            Self::L1DataFeeBufferBps => 8_u8,
            Self::FeeHistoryBlocks => 9_u8,
        }
    }

    /// Boundary text admission failing closed on unrecognized field spellings.
    pub fn try_from_name(name: &str) -> BaseNumericBoundFieldAdmissionReturn {
        match name {
            "call_deadline_millis" => Ok(Self::CallDeadlineMillis),
            "max_retry_attempts" => Ok(Self::MaxRetryAttempts),
            "retry_base_backoff_millis" => Ok(Self::RetryBaseBackoffMillis),
            "retry_max_backoff_millis" => Ok(Self::RetryMaxBackoffMillis),
            "gas_fee_multiplier_bps" => Ok(Self::GasFeeMultiplierBps),
            "max_priority_fee_per_gas_wei" => Ok(Self::MaxPriorityFeePerGasWei),
            "max_fee_per_gas_wei" => Ok(Self::MaxFeePerGasWei),
            "l1_data_fee_buffer_bps" => Ok(Self::L1DataFeeBufferBps),
            "fee_history_blocks" => Ok(Self::FeeHistoryBlocks),
            _ => Err(BaseSettingsRefusal::UnknownIdentifierName {
                domain: BaseSettingsDomain::NumericBoundField,
            }),
        }
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and out-of-range codes.
    pub const fn try_from_wire_code(wire_code: u8) -> BaseNumericBoundFieldAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::CallDeadlineMillis),
            2_u8 => Ok(Self::MaxRetryAttempts),
            3_u8 => Ok(Self::RetryBaseBackoffMillis),
            4_u8 => Ok(Self::RetryMaxBackoffMillis),
            5_u8 => Ok(Self::GasFeeMultiplierBps),
            6_u8 => Ok(Self::MaxPriorityFeePerGasWei),
            7_u8 => Ok(Self::MaxFeePerGasWei),
            8_u8 => Ok(Self::L1DataFeeBufferBps),
            9_u8 => Ok(Self::FeeHistoryBlocks),
            _ => Err(BaseSettingsRefusal::UnknownWireCode {
                domain: BaseSettingsDomain::NumericBoundField,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseNumericBoundField {
    type Error = BaseSettingsRefusal;

    fn try_from(value: &str) -> BaseNumericBoundFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseNumericBoundField {
    type Error = BaseSettingsRefusal;

    fn try_from(value: u8) -> BaseNumericBoundFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
