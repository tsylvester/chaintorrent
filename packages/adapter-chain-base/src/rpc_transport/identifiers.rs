//! Exhaustive closed-set identifier implementations and secret-free `Display`/`Error` for [`super`].

use std::fmt;

use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::interface::{
    BaseHttpRetryDisposition, BaseHttpRetryDispositionAdmissionReturn, BaseJsonRpcMethod,
    BaseJsonRpcMethodAdmissionReturn, BaseRpcBlockTag, BaseRpcBlockTagAdmissionReturn,
    BaseRpcTransportDomain, BaseRpcTransportDomainAdmissionReturn, BaseRpcTransportDomainError,
    BaseTlsNegotiationVerdict, BaseTlsNegotiationVerdictAdmissionReturn,
};

impl BaseRpcTransportDomain {
    /// All closed variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::RpcMethod,
        Self::BlockTag,
        Self::HttpRetryClass,
        Self::TlsNegotiationOutcome,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::RpcMethod => "rpc_method",
            Self::BlockTag => "block_tag",
            Self::HttpRetryClass => "http_retry_class",
            Self::TlsNegotiationOutcome => "tls_negotiation_outcome",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=5_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::RpcMethod => 2_u8,
            Self::BlockTag => 3_u8,
            Self::HttpRetryClass => 4_u8,
            Self::TlsNegotiationOutcome => 5_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> BaseRpcTransportDomainAdmissionReturn {
        match name {
            "domain" => Ok(Self::Domain),
            "rpc_method" => Ok(Self::RpcMethod),
            "block_tag" => Ok(Self::BlockTag),
            "http_retry_class" => Ok(Self::HttpRetryClass),
            "tls_negotiation_outcome" => Ok(Self::TlsNegotiationOutcome),
            _ => Err(BaseRpcTransportDomainError::UnknownName {
                domain: Self::Domain,
            }),
        }
    }

    /// Boundary wire-code admission failing closed on reserved `0_u8` or unrecognized codes.
    pub fn try_from_wire_code(wire_code: u8) -> BaseRpcTransportDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::RpcMethod),
            3_u8 => Ok(Self::BlockTag),
            4_u8 => Ok(Self::HttpRetryClass),
            5_u8 => Ok(Self::TlsNegotiationOutcome),
            _ => Err(BaseRpcTransportDomainError::UnrecognizedWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseRpcTransportDomain {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseRpcTransportDomain {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl BaseJsonRpcMethod {
    /// All twelve read-only Stage-1 `Base` JSON-RPC methods in strictly ascending `Ord` and `wire_code` order (`1_u8..=12_u8`).
    pub const ALL: [Self; 12] = [
        Self::ChainId,
        Self::BlockNumber,
        Self::GetBlockByNumber,
        Self::GetBlockByHash,
        Self::Call,
        Self::GetLogs,
        Self::GetTransactionByHash,
        Self::GetTransactionReceipt,
        Self::FeeHistory,
        Self::MaxPriorityFeePerGas,
        Self::EstimateGas,
        Self::GetCode,
    ];

    /// Canonical Ethereum JSON-RPC method spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ChainId => "eth_chainId",
            Self::BlockNumber => "eth_blockNumber",
            Self::GetBlockByNumber => "eth_getBlockByNumber",
            Self::GetBlockByHash => "eth_getBlockByHash",
            Self::Call => "eth_call",
            Self::GetLogs => "eth_getLogs",
            Self::GetTransactionByHash => "eth_getTransactionByHash",
            Self::GetTransactionReceipt => "eth_getTransactionReceipt",
            Self::FeeHistory => "eth_feeHistory",
            Self::MaxPriorityFeePerGas => "eth_maxPriorityFeePerGas",
            Self::EstimateGas => "eth_estimateGas",
            Self::GetCode => "eth_getCode",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=12_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ChainId => 1_u8,
            Self::BlockNumber => 2_u8,
            Self::GetBlockByNumber => 3_u8,
            Self::GetBlockByHash => 4_u8,
            Self::Call => 5_u8,
            Self::GetLogs => 6_u8,
            Self::GetTransactionByHash => 7_u8,
            Self::GetTransactionReceipt => 8_u8,
            Self::FeeHistory => 9_u8,
            Self::MaxPriorityFeePerGas => 10_u8,
            Self::EstimateGas => 11_u8,
            Self::GetCode => 12_u8,
        }
    }

    /// Returns `true` for historical log, transaction, receipt, and block-by-hash lookups requiring archive capability.
    #[must_use]
    pub const fn requires_archive_history(self) -> bool {
        match self {
            Self::GetBlockByHash
            | Self::GetLogs
            | Self::GetTransactionByHash
            | Self::GetTransactionReceipt => true,
            Self::ChainId
            | Self::BlockNumber
            | Self::GetBlockByNumber
            | Self::Call
            | Self::FeeHistory
            | Self::MaxPriorityFeePerGas
            | Self::EstimateGas
            | Self::GetCode => false,
        }
    }

    /// Returns `true` across all twelve admitted read-only JSON-RPC methods.
    #[must_use]
    pub const fn is_idempotent_read(self) -> bool {
        match self {
            Self::ChainId
            | Self::BlockNumber
            | Self::GetBlockByNumber
            | Self::GetBlockByHash
            | Self::Call
            | Self::GetLogs
            | Self::GetTransactionByHash
            | Self::GetTransactionReceipt
            | Self::FeeHistory
            | Self::MaxPriorityFeePerGas
            | Self::EstimateGas
            | Self::GetCode => true,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> BaseJsonRpcMethodAdmissionReturn {
        match name {
            "eth_chainId" => Ok(Self::ChainId),
            "eth_blockNumber" => Ok(Self::BlockNumber),
            "eth_getBlockByNumber" => Ok(Self::GetBlockByNumber),
            "eth_getBlockByHash" => Ok(Self::GetBlockByHash),
            "eth_call" => Ok(Self::Call),
            "eth_getLogs" => Ok(Self::GetLogs),
            "eth_getTransactionByHash" => Ok(Self::GetTransactionByHash),
            "eth_getTransactionReceipt" => Ok(Self::GetTransactionReceipt),
            "eth_feeHistory" => Ok(Self::FeeHistory),
            "eth_maxPriorityFeePerGas" => Ok(Self::MaxPriorityFeePerGas),
            "eth_estimateGas" => Ok(Self::EstimateGas),
            "eth_getCode" => Ok(Self::GetCode),
            _ => Err(BaseRpcTransportDomainError::UnknownName {
                domain: BaseRpcTransportDomain::RpcMethod,
            }),
        }
    }

    /// Boundary wire-code admission failing closed on reserved `0_u8` or unrecognized codes.
    pub fn try_from_wire_code(wire_code: u8) -> BaseJsonRpcMethodAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ChainId),
            2_u8 => Ok(Self::BlockNumber),
            3_u8 => Ok(Self::GetBlockByNumber),
            4_u8 => Ok(Self::GetBlockByHash),
            5_u8 => Ok(Self::Call),
            6_u8 => Ok(Self::GetLogs),
            7_u8 => Ok(Self::GetTransactionByHash),
            8_u8 => Ok(Self::GetTransactionReceipt),
            9_u8 => Ok(Self::FeeHistory),
            10_u8 => Ok(Self::MaxPriorityFeePerGas),
            11_u8 => Ok(Self::EstimateGas),
            12_u8 => Ok(Self::GetCode),
            _ => Err(BaseRpcTransportDomainError::UnrecognizedWireCode {
                domain: BaseRpcTransportDomain::RpcMethod,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseJsonRpcMethod {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseJsonRpcMethod {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl BaseRpcBlockTag {
    /// All closed variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Latest, Self::Safe, Self::Finalized];

    /// Canonical lowercase JSON-RPC block tag spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Latest => "latest",
            Self::Safe => "safe",
            Self::Finalized => "finalized",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Latest => 1_u8,
            Self::Safe => 2_u8,
            Self::Finalized => 3_u8,
        }
    }

    /// Total infallible projection from [`SettlementTierIdentifier`] onto `Base` JSON-RPC block tags (`XA-06@v3`).
    #[must_use]
    pub const fn from_settlement_tier(tier: SettlementTierIdentifier) -> Self {
        match tier {
            SettlementTierIdentifier::Included => Self::Latest,
            SettlementTierIdentifier::Soft => Self::Safe,
            SettlementTierIdentifier::Hard | SettlementTierIdentifier::Settled => Self::Finalized,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> BaseRpcBlockTagAdmissionReturn {
        match name {
            "latest" => Ok(Self::Latest),
            "safe" => Ok(Self::Safe),
            "finalized" => Ok(Self::Finalized),
            _ => Err(BaseRpcTransportDomainError::UnknownName {
                domain: BaseRpcTransportDomain::BlockTag,
            }),
        }
    }

    /// Boundary wire-code admission failing closed on reserved `0_u8` or unrecognized codes.
    pub fn try_from_wire_code(wire_code: u8) -> BaseRpcBlockTagAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Latest),
            2_u8 => Ok(Self::Safe),
            3_u8 => Ok(Self::Finalized),
            _ => Err(BaseRpcTransportDomainError::UnrecognizedWireCode {
                domain: BaseRpcTransportDomain::BlockTag,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseRpcBlockTag {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseRpcBlockTag {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl BaseHttpRetryDisposition {
    /// All closed variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::AcceptedSuccess,
        Self::TransientRetryable,
        Self::TerminalClientRejection,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedSuccess => "accepted_success",
            Self::TransientRetryable => "transient_retryable",
            Self::TerminalClientRejection => "terminal_client_rejection",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AcceptedSuccess => 1_u8,
            Self::TransientRetryable => 2_u8,
            Self::TerminalClientRejection => 3_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> BaseHttpRetryDispositionAdmissionReturn {
        match name {
            "accepted_success" => Ok(Self::AcceptedSuccess),
            "transient_retryable" => Ok(Self::TransientRetryable),
            "terminal_client_rejection" => Ok(Self::TerminalClientRejection),
            _ => Err(BaseRpcTransportDomainError::UnknownName {
                domain: BaseRpcTransportDomain::HttpRetryClass,
            }),
        }
    }

    /// Boundary wire-code admission failing closed on reserved `0_u8` or unrecognized codes.
    pub fn try_from_wire_code(wire_code: u8) -> BaseHttpRetryDispositionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::AcceptedSuccess),
            2_u8 => Ok(Self::TransientRetryable),
            3_u8 => Ok(Self::TerminalClientRejection),
            _ => Err(BaseRpcTransportDomainError::UnrecognizedWireCode {
                domain: BaseRpcTransportDomain::HttpRetryClass,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseHttpRetryDisposition {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseHttpRetryDisposition {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl BaseTlsNegotiationVerdict {
    /// All closed variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::AdmittedPqHybrid,
        Self::RejectedZeroRtt,
        Self::RejectedClassicalOnlyGroup,
        Self::RejectedFips203Ek,
        Self::RejectedPeerAuth,
        Self::RejectedProtocolViolation,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdmittedPqHybrid => "admitted_pq_hybrid",
            Self::RejectedZeroRtt => "rejected_zero_rtt",
            Self::RejectedClassicalOnlyGroup => "rejected_classical_only_group",
            Self::RejectedFips203Ek => "rejected_fips203_ek",
            Self::RejectedPeerAuth => "rejected_peer_auth",
            Self::RejectedProtocolViolation => "rejected_protocol_violation",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=6_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AdmittedPqHybrid => 1_u8,
            Self::RejectedZeroRtt => 2_u8,
            Self::RejectedClassicalOnlyGroup => 3_u8,
            Self::RejectedFips203Ek => 4_u8,
            Self::RejectedPeerAuth => 5_u8,
            Self::RejectedProtocolViolation => 6_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> BaseTlsNegotiationVerdictAdmissionReturn {
        match name {
            "admitted_pq_hybrid" => Ok(Self::AdmittedPqHybrid),
            "rejected_zero_rtt" => Ok(Self::RejectedZeroRtt),
            "rejected_classical_only_group" => Ok(Self::RejectedClassicalOnlyGroup),
            "rejected_fips203_ek" => Ok(Self::RejectedFips203Ek),
            "rejected_peer_auth" => Ok(Self::RejectedPeerAuth),
            "rejected_protocol_violation" => Ok(Self::RejectedProtocolViolation),
            _ => Err(BaseRpcTransportDomainError::UnknownName {
                domain: BaseRpcTransportDomain::TlsNegotiationOutcome,
            }),
        }
    }

    /// Boundary wire-code admission failing closed on reserved `0_u8` or unrecognized codes.
    pub fn try_from_wire_code(wire_code: u8) -> BaseTlsNegotiationVerdictAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::AdmittedPqHybrid),
            2_u8 => Ok(Self::RejectedZeroRtt),
            3_u8 => Ok(Self::RejectedClassicalOnlyGroup),
            4_u8 => Ok(Self::RejectedFips203Ek),
            5_u8 => Ok(Self::RejectedPeerAuth),
            6_u8 => Ok(Self::RejectedProtocolViolation),
            _ => Err(BaseRpcTransportDomainError::UnrecognizedWireCode {
                domain: BaseRpcTransportDomain::TlsNegotiationOutcome,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseTlsNegotiationVerdict {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseTlsNegotiationVerdict {
    type Error = BaseRpcTransportDomainError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for BaseRpcTransportDomainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownName { domain } => {
                write!(
                    formatter,
                    "unknown rpc_transport identifier name in domain {}",
                    domain.name()
                )
            }
            Self::UnrecognizedWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized rpc_transport wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::ZeroRequestId => formatter.write_str("JSON-RPC request_id must be non-zero"),
            Self::NonArrayRequestParams => {
                formatter.write_str("JSON-RPC request params_json must be a JSON array")
            }
            Self::RequestParamsExceedMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "JSON-RPC request params_json length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::InvalidResponseByteCeiling {
                actual_bytes,
                max_allowed_bytes,
            } => write!(
                formatter,
                "JSON-RPC response byte ceiling {actual_bytes} lies outside 1..={max_allowed_bytes}"
            ),
            Self::EndpointIndexOutOfBounds {
                role,
                endpoint_index,
                endpoint_count,
            } => write!(
                formatter,
                "endpoint index {endpoint_index} out of bounds for {} (count {endpoint_count})",
                role.name()
            ),
        }
    }
}

impl std::error::Error for BaseRpcTransportDomainError {}
