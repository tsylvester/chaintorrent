//! Closed-set identifier projections, boundary text/wire-code admission, [`BaseErrorDomainAdmissionError`] formatting, and [`BaseHttpStatusCode`] validation for [`super`].

use std::fmt;

use super::interface::{
    BaseAbiDecodeReason, BaseAbiDecodeReasonAdmissionReturn, BaseArchiveRecoveryReason,
    BaseArchiveRecoveryReasonAdmissionReturn, BaseChainErrorKind,
    BaseChainErrorKindAdmissionReturn, BaseErrorDomain, BaseErrorDomainAdmissionError,
    BaseErrorDomainAdmissionReturn, BaseHttpStatusCode, BaseHttpStatusCodeReturn,
    BaseRpcTransportReason, BaseRpcTransportReasonAdmissionReturn, BaseTlsRefusalReason,
    BaseTlsRefusalReasonAdmissionReturn,
};

const MIN_HTTP_STATUS_CODE: u16 = 100_u16;
const MAX_HTTP_STATUS_CODE: u16 = 599_u16;

impl BaseErrorDomain {
    /// All [`BaseErrorDomain`] variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::FailureKind,
        Self::TlsRefusalReason,
        Self::RpcTransportReason,
        Self::AbiDecodeReason,
        Self::ArchiveRecoveryReason,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::FailureKind => "failure_kind",
            Self::TlsRefusalReason => "tls_refusal_reason",
            Self::RpcTransportReason => "rpc_transport_reason",
            Self::AbiDecodeReason => "abi_decode_reason",
            Self::ArchiveRecoveryReason => "archive_recovery_reason",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::FailureKind => 2_u8,
            Self::TlsRefusalReason => 3_u8,
            Self::RpcTransportReason => 4_u8,
            Self::AbiDecodeReason => 5_u8,
            Self::ArchiveRecoveryReason => 6_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`BaseErrorDomain`].
    pub fn try_from_name(name: &str) -> BaseErrorDomainAdmissionReturn {
        match name {
            "domain" => Ok(Self::Domain),
            "failure_kind" => Ok(Self::FailureKind),
            "tls_refusal_reason" => Ok(Self::TlsRefusalReason),
            "rpc_transport_reason" => Ok(Self::RpcTransportReason),
            "abi_decode_reason" => Ok(Self::AbiDecodeReason),
            "archive_recovery_reason" => Ok(Self::ArchiveRecoveryReason),
            _ => Err(BaseErrorDomainAdmissionError::UnknownName {
                domain: Self::Domain,
            }),
        }
    }

    /// Admits a declared nonzero `u8` wire code (`1_u8..=6_u8`) into [`BaseErrorDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> BaseErrorDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::FailureKind),
            3_u8 => Ok(Self::TlsRefusalReason),
            4_u8 => Ok(Self::RpcTransportReason),
            5_u8 => Ok(Self::AbiDecodeReason),
            6_u8 => Ok(Self::ArchiveRecoveryReason),
            _ => Err(BaseErrorDomainAdmissionError::UnrecognizedWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseErrorDomain {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: &str) -> BaseErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseErrorDomain {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: u8) -> BaseErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseChainErrorKind {
    /// All [`BaseChainErrorKind`] variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=12_u8`).
    pub const ALL: [Self; 12] = [
        Self::TlsHandshakeRefused,
        Self::RpcTransportFailed,
        Self::AbiDecodeRefused,
        Self::ArchiveRecoveryRefused,
        Self::AccessScopeOrReceiptRefused,
        Self::RuntimeCapabilityDrift,
        Self::InnerClock,
        Self::InnerHashing,
        Self::InnerSignature,
        Self::InnerEnvelope,
        Self::InnerDeliveryProof,
        Self::InnerChain,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TlsHandshakeRefused => "tls_handshake_refused",
            Self::RpcTransportFailed => "rpc_transport_failed",
            Self::AbiDecodeRefused => "abi_decode_refused",
            Self::ArchiveRecoveryRefused => "archive_recovery_refused",
            Self::AccessScopeOrReceiptRefused => "access_scope_or_receipt_refused",
            Self::RuntimeCapabilityDrift => "runtime_capability_drift",
            Self::InnerClock => "inner_clock",
            Self::InnerHashing => "inner_hashing",
            Self::InnerSignature => "inner_signature",
            Self::InnerEnvelope => "inner_envelope",
            Self::InnerDeliveryProof => "inner_delivery_proof",
            Self::InnerChain => "inner_chain",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=12_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TlsHandshakeRefused => 1_u8,
            Self::RpcTransportFailed => 2_u8,
            Self::AbiDecodeRefused => 3_u8,
            Self::ArchiveRecoveryRefused => 4_u8,
            Self::AccessScopeOrReceiptRefused => 5_u8,
            Self::RuntimeCapabilityDrift => 6_u8,
            Self::InnerClock => 7_u8,
            Self::InnerHashing => 8_u8,
            Self::InnerSignature => 9_u8,
            Self::InnerEnvelope => 10_u8,
            Self::InnerDeliveryProof => 11_u8,
            Self::InnerChain => 12_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`BaseChainErrorKind`].
    pub fn try_from_name(name: &str) -> BaseChainErrorKindAdmissionReturn {
        match name {
            "tls_handshake_refused" => Ok(Self::TlsHandshakeRefused),
            "rpc_transport_failed" => Ok(Self::RpcTransportFailed),
            "abi_decode_refused" => Ok(Self::AbiDecodeRefused),
            "archive_recovery_refused" => Ok(Self::ArchiveRecoveryRefused),
            "access_scope_or_receipt_refused" => Ok(Self::AccessScopeOrReceiptRefused),
            "runtime_capability_drift" => Ok(Self::RuntimeCapabilityDrift),
            "inner_clock" => Ok(Self::InnerClock),
            "inner_hashing" => Ok(Self::InnerHashing),
            "inner_signature" => Ok(Self::InnerSignature),
            "inner_envelope" => Ok(Self::InnerEnvelope),
            "inner_delivery_proof" => Ok(Self::InnerDeliveryProof),
            "inner_chain" => Ok(Self::InnerChain),
            _ => Err(BaseErrorDomainAdmissionError::UnknownName {
                domain: BaseErrorDomain::FailureKind,
            }),
        }
    }

    /// Admits a declared nonzero `u8` wire code (`1_u8..=12_u8`) into [`BaseChainErrorKind`].
    pub fn try_from_wire_code(wire_code: u8) -> BaseChainErrorKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::TlsHandshakeRefused),
            2_u8 => Ok(Self::RpcTransportFailed),
            3_u8 => Ok(Self::AbiDecodeRefused),
            4_u8 => Ok(Self::ArchiveRecoveryRefused),
            5_u8 => Ok(Self::AccessScopeOrReceiptRefused),
            6_u8 => Ok(Self::RuntimeCapabilityDrift),
            7_u8 => Ok(Self::InnerClock),
            8_u8 => Ok(Self::InnerHashing),
            9_u8 => Ok(Self::InnerSignature),
            10_u8 => Ok(Self::InnerEnvelope),
            11_u8 => Ok(Self::InnerDeliveryProof),
            12_u8 => Ok(Self::InnerChain),
            _ => Err(BaseErrorDomainAdmissionError::UnrecognizedWireCode {
                domain: BaseErrorDomain::FailureKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseChainErrorKind {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: &str) -> BaseChainErrorKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseChainErrorKind {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: u8) -> BaseChainErrorKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseTlsRefusalReason {
    /// All [`BaseTlsRefusalReason`] variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::ZeroRttEarlyDataOffered,
        Self::ClassicalOnlyGroupNegotiated,
        Self::Fips203EncapsulationKeyInvalid,
        Self::PeerAuthenticationRejected,
        Self::HandshakeProtocolViolation,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroRttEarlyDataOffered => "zero_rtt_early_data_offered",
            Self::ClassicalOnlyGroupNegotiated => "classical_only_group_negotiated",
            Self::Fips203EncapsulationKeyInvalid => "fips203_encapsulation_key_invalid",
            Self::PeerAuthenticationRejected => "peer_authentication_rejected",
            Self::HandshakeProtocolViolation => "handshake_protocol_violation",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ZeroRttEarlyDataOffered => 1_u8,
            Self::ClassicalOnlyGroupNegotiated => 2_u8,
            Self::Fips203EncapsulationKeyInvalid => 3_u8,
            Self::PeerAuthenticationRejected => 4_u8,
            Self::HandshakeProtocolViolation => 5_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`BaseTlsRefusalReason`].
    pub fn try_from_name(name: &str) -> BaseTlsRefusalReasonAdmissionReturn {
        match name {
            "zero_rtt_early_data_offered" => Ok(Self::ZeroRttEarlyDataOffered),
            "classical_only_group_negotiated" => Ok(Self::ClassicalOnlyGroupNegotiated),
            "fips203_encapsulation_key_invalid" => Ok(Self::Fips203EncapsulationKeyInvalid),
            "peer_authentication_rejected" => Ok(Self::PeerAuthenticationRejected),
            "handshake_protocol_violation" => Ok(Self::HandshakeProtocolViolation),
            _ => Err(BaseErrorDomainAdmissionError::UnknownName {
                domain: BaseErrorDomain::TlsRefusalReason,
            }),
        }
    }

    /// Admits a declared nonzero `u8` wire code (`1_u8..=5_u8`) into [`BaseTlsRefusalReason`].
    pub fn try_from_wire_code(wire_code: u8) -> BaseTlsRefusalReasonAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ZeroRttEarlyDataOffered),
            2_u8 => Ok(Self::ClassicalOnlyGroupNegotiated),
            3_u8 => Ok(Self::Fips203EncapsulationKeyInvalid),
            4_u8 => Ok(Self::PeerAuthenticationRejected),
            5_u8 => Ok(Self::HandshakeProtocolViolation),
            _ => Err(BaseErrorDomainAdmissionError::UnrecognizedWireCode {
                domain: BaseErrorDomain::TlsRefusalReason,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseTlsRefusalReason {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: &str) -> BaseTlsRefusalReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseTlsRefusalReason {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: u8) -> BaseTlsRefusalReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseRpcTransportReason {
    /// All [`BaseRpcTransportReason`] variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::ConnectionRefused,
        Self::CallDeadlineExpired,
        Self::RetryBudgetExhausted,
        Self::HttpStatusRejected,
        Self::JsonRpcProtocolError,
        Self::ResponsePayloadOversized,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConnectionRefused => "connection_refused",
            Self::CallDeadlineExpired => "call_deadline_expired",
            Self::RetryBudgetExhausted => "retry_budget_exhausted",
            Self::HttpStatusRejected => "http_status_rejected",
            Self::JsonRpcProtocolError => "json_rpc_protocol_error",
            Self::ResponsePayloadOversized => "response_payload_oversized",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ConnectionRefused => 1_u8,
            Self::CallDeadlineExpired => 2_u8,
            Self::RetryBudgetExhausted => 3_u8,
            Self::HttpStatusRejected => 4_u8,
            Self::JsonRpcProtocolError => 5_u8,
            Self::ResponsePayloadOversized => 6_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`BaseRpcTransportReason`].
    pub fn try_from_name(name: &str) -> BaseRpcTransportReasonAdmissionReturn {
        match name {
            "connection_refused" => Ok(Self::ConnectionRefused),
            "call_deadline_expired" => Ok(Self::CallDeadlineExpired),
            "retry_budget_exhausted" => Ok(Self::RetryBudgetExhausted),
            "http_status_rejected" => Ok(Self::HttpStatusRejected),
            "json_rpc_protocol_error" => Ok(Self::JsonRpcProtocolError),
            "response_payload_oversized" => Ok(Self::ResponsePayloadOversized),
            _ => Err(BaseErrorDomainAdmissionError::UnknownName {
                domain: BaseErrorDomain::RpcTransportReason,
            }),
        }
    }

    /// Admits a declared nonzero `u8` wire code (`1_u8..=6_u8`) into [`BaseRpcTransportReason`].
    pub fn try_from_wire_code(wire_code: u8) -> BaseRpcTransportReasonAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ConnectionRefused),
            2_u8 => Ok(Self::CallDeadlineExpired),
            3_u8 => Ok(Self::RetryBudgetExhausted),
            4_u8 => Ok(Self::HttpStatusRejected),
            5_u8 => Ok(Self::JsonRpcProtocolError),
            6_u8 => Ok(Self::ResponsePayloadOversized),
            _ => Err(BaseErrorDomainAdmissionError::UnrecognizedWireCode {
                domain: BaseErrorDomain::RpcTransportReason,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseRpcTransportReason {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: &str) -> BaseRpcTransportReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseRpcTransportReason {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: u8) -> BaseRpcTransportReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseAbiDecodeReason {
    /// All [`BaseAbiDecodeReason`] variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::MalformedAbiPayload,
        Self::UnexpectedSelectorOrTuple,
        Self::PairingPrecompileEncodingInvalid,
        Self::OutOfRangeWordValue,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MalformedAbiPayload => "malformed_abi_payload",
            Self::UnexpectedSelectorOrTuple => "unexpected_selector_or_tuple",
            Self::PairingPrecompileEncodingInvalid => "pairing_precompile_encoding_invalid",
            Self::OutOfRangeWordValue => "out_of_range_word_value",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MalformedAbiPayload => 1_u8,
            Self::UnexpectedSelectorOrTuple => 2_u8,
            Self::PairingPrecompileEncodingInvalid => 3_u8,
            Self::OutOfRangeWordValue => 4_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`BaseAbiDecodeReason`].
    pub fn try_from_name(name: &str) -> BaseAbiDecodeReasonAdmissionReturn {
        match name {
            "malformed_abi_payload" => Ok(Self::MalformedAbiPayload),
            "unexpected_selector_or_tuple" => Ok(Self::UnexpectedSelectorOrTuple),
            "pairing_precompile_encoding_invalid" => Ok(Self::PairingPrecompileEncodingInvalid),
            "out_of_range_word_value" => Ok(Self::OutOfRangeWordValue),
            _ => Err(BaseErrorDomainAdmissionError::UnknownName {
                domain: BaseErrorDomain::AbiDecodeReason,
            }),
        }
    }

    /// Admits a declared nonzero `u8` wire code (`1_u8..=4_u8`) into [`BaseAbiDecodeReason`].
    pub fn try_from_wire_code(wire_code: u8) -> BaseAbiDecodeReasonAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::MalformedAbiPayload),
            2_u8 => Ok(Self::UnexpectedSelectorOrTuple),
            3_u8 => Ok(Self::PairingPrecompileEncodingInvalid),
            4_u8 => Ok(Self::OutOfRangeWordValue),
            _ => Err(BaseErrorDomainAdmissionError::UnrecognizedWireCode {
                domain: BaseErrorDomain::AbiDecodeReason,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseAbiDecodeReason {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: &str) -> BaseAbiDecodeReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseAbiDecodeReason {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: u8) -> BaseAbiDecodeReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseArchiveRecoveryReason {
    /// All [`BaseArchiveRecoveryReason`] variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::EnvelopeEventMissing,
        Self::CalldataFrameCorrupted,
        Self::RotationSelfSignatureRejected,
        Self::FreezeSnapshotStateInconsistent,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EnvelopeEventMissing => "envelope_event_missing",
            Self::CalldataFrameCorrupted => "calldata_frame_corrupted",
            Self::RotationSelfSignatureRejected => "rotation_self_signature_rejected",
            Self::FreezeSnapshotStateInconsistent => "freeze_snapshot_state_inconsistent",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EnvelopeEventMissing => 1_u8,
            Self::CalldataFrameCorrupted => 2_u8,
            Self::RotationSelfSignatureRejected => 3_u8,
            Self::FreezeSnapshotStateInconsistent => 4_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`BaseArchiveRecoveryReason`].
    pub fn try_from_name(name: &str) -> BaseArchiveRecoveryReasonAdmissionReturn {
        match name {
            "envelope_event_missing" => Ok(Self::EnvelopeEventMissing),
            "calldata_frame_corrupted" => Ok(Self::CalldataFrameCorrupted),
            "rotation_self_signature_rejected" => Ok(Self::RotationSelfSignatureRejected),
            "freeze_snapshot_state_inconsistent" => Ok(Self::FreezeSnapshotStateInconsistent),
            _ => Err(BaseErrorDomainAdmissionError::UnknownName {
                domain: BaseErrorDomain::ArchiveRecoveryReason,
            }),
        }
    }

    /// Admits a declared nonzero `u8` wire code (`1_u8..=4_u8`) into [`BaseArchiveRecoveryReason`].
    pub fn try_from_wire_code(wire_code: u8) -> BaseArchiveRecoveryReasonAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::EnvelopeEventMissing),
            2_u8 => Ok(Self::CalldataFrameCorrupted),
            3_u8 => Ok(Self::RotationSelfSignatureRejected),
            4_u8 => Ok(Self::FreezeSnapshotStateInconsistent),
            _ => Err(BaseErrorDomainAdmissionError::UnrecognizedWireCode {
                domain: BaseErrorDomain::ArchiveRecoveryReason,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseArchiveRecoveryReason {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: &str) -> BaseArchiveRecoveryReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseArchiveRecoveryReason {
    type Error = BaseErrorDomainAdmissionError;

    fn try_from(value: u8) -> BaseArchiveRecoveryReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for BaseErrorDomainAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownName { domain } => {
                write!(
                    f,
                    "unknown base error identifier name in domain {}",
                    domain.name()
                )
            }
            Self::UnrecognizedWireCode { domain, wire_code } => {
                write!(
                    f,
                    "unrecognized base error wire code {wire_code} in domain {}",
                    domain.name()
                )
            }
            Self::InvalidHttpStatusCode { status_code } => {
                write!(
                    f,
                    "invalid HTTP status code {status_code}: expected {MIN_HTTP_STATUS_CODE}..={MAX_HTTP_STATUS_CODE}"
                )
            }
        }
    }
}

impl std::error::Error for BaseErrorDomainAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

impl BaseHttpStatusCode {
    /// Admits an HTTP status code strictly within `100_u16..=599_u16`.
    pub fn try_new(status_code: u16) -> BaseHttpStatusCodeReturn {
        if !(MIN_HTTP_STATUS_CODE..=MAX_HTTP_STATUS_CODE).contains(&status_code) {
            return Err(BaseErrorDomainAdmissionError::InvalidHttpStatusCode { status_code });
        }
        Ok(Self { status_code })
    }

    /// Returns the validated `u16` HTTP status code (`100_u16..=599_u16`).
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.status_code
    }
}
