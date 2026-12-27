//! Closed-set identifier tables, canonical spellings, nonzero `u8` wire codes, boundary admissions, and [`RelayerErrorIdentifierRefusal`] trait implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{
    RelayerErrorDomain, RelayerErrorDomainAdmissionReturn, RelayerErrorIdentifierRefusal,
    RelayerFailureCategory, RelayerFailureCategoryAdmissionReturn, RelayerInnerPortFamily,
    RelayerInnerPortFamilyAdmissionReturn, RelayerTransportStage,
    RelayerTransportStageAdmissionReturn, RelayerWireResponseRejection,
    RelayerWireResponseRejectionAdmissionReturn,
};

impl RelayerErrorDomain {
    /// All closed [`RelayerErrorDomain`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::FailureCategory,
        Self::TransportStage,
        Self::WireResponseRejection,
        Self::InnerPortFamily,
    ];

    /// Returns the canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::FailureCategory => "failure_category",
            Self::TransportStage => "transport_stage",
            Self::WireResponseRejection => "wire_response_rejection",
            Self::InnerPortFamily => "inner_port_family",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this domain (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::FailureCategory => 2_u8,
            Self::TransportStage => 3_u8,
            Self::WireResponseRejection => 4_u8,
            Self::InnerPortFamily => 5_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling for [`RelayerErrorDomain`].
    pub fn try_from_name(name: &str) -> RelayerErrorDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` boundary wire code for [`RelayerErrorDomain`] (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> RelayerErrorDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl fmt::Display for RelayerErrorDomain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for RelayerErrorDomain {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: &str) -> RelayerErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerErrorDomain {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: u8) -> RelayerErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RelayerFailureCategory {
    /// All closed [`RelayerFailureCategory`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 8] = [
        Self::TlsChannelViolation,
        Self::TransportExchange,
        Self::WireResponseMalformed,
        Self::SponsorshipPolicyRefusal,
        Self::LiabilityCeilingExceeded,
        Self::NonceReplayConflict,
        Self::InnerPortFailure,
        Self::DeclarationMismatch,
    ];

    /// Returns the canonical lowercase snake-case spelling for this failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TlsChannelViolation => "tls_channel_violation",
            Self::TransportExchange => "transport_exchange",
            Self::WireResponseMalformed => "wire_response_malformed",
            Self::SponsorshipPolicyRefusal => "sponsorship_policy_refusal",
            Self::LiabilityCeilingExceeded => "liability_ceiling_exceeded",
            Self::NonceReplayConflict => "nonce_replay_conflict",
            Self::InnerPortFailure => "inner_port_failure",
            Self::DeclarationMismatch => "declaration_mismatch",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this failure category (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TlsChannelViolation => 1_u8,
            Self::TransportExchange => 2_u8,
            Self::WireResponseMalformed => 3_u8,
            Self::SponsorshipPolicyRefusal => 4_u8,
            Self::LiabilityCeilingExceeded => 5_u8,
            Self::NonceReplayConflict => 6_u8,
            Self::InnerPortFailure => 7_u8,
            Self::DeclarationMismatch => 8_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling for [`RelayerFailureCategory`].
    pub fn try_from_name(name: &str) -> RelayerFailureCategoryAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::FailureCategory,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` boundary wire code for [`RelayerFailureCategory`] (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> RelayerFailureCategoryAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::FailureCategory,
            wire_code,
        })
    }
}

impl fmt::Display for RelayerFailureCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for RelayerFailureCategory {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: &str) -> RelayerFailureCategoryAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerFailureCategory {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: u8) -> RelayerFailureCategoryAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RelayerTransportStage {
    /// All closed [`RelayerTransportStage`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::TlsHandshake,
        Self::PinnedMlDsa87Verify,
        Self::ZeroRttProbe,
        Self::HttpRequestWrite,
        Self::HttpResponseRead,
        Self::ResponseBodyCeiling,
        Self::RetryBudgetExhausted,
    ];

    /// Returns the canonical lowercase snake-case spelling for this transport stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TlsHandshake => "tls_handshake",
            Self::PinnedMlDsa87Verify => "pinned_ml_dsa_87_verify",
            Self::ZeroRttProbe => "zero_rtt_probe",
            Self::HttpRequestWrite => "http_request_write",
            Self::HttpResponseRead => "http_response_read",
            Self::ResponseBodyCeiling => "response_body_ceiling",
            Self::RetryBudgetExhausted => "retry_budget_exhausted",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this transport stage (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TlsHandshake => 1_u8,
            Self::PinnedMlDsa87Verify => 2_u8,
            Self::ZeroRttProbe => 3_u8,
            Self::HttpRequestWrite => 4_u8,
            Self::HttpResponseRead => 5_u8,
            Self::ResponseBodyCeiling => 6_u8,
            Self::RetryBudgetExhausted => 7_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling for [`RelayerTransportStage`].
    pub fn try_from_name(name: &str) -> RelayerTransportStageAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::TransportStage,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` boundary wire code for [`RelayerTransportStage`] (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> RelayerTransportStageAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::TransportStage,
            wire_code,
        })
    }
}

impl fmt::Display for RelayerTransportStage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for RelayerTransportStage {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: &str) -> RelayerTransportStageAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerTransportStage {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: u8) -> RelayerTransportStageAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RelayerWireResponseRejection {
    /// All closed [`RelayerWireResponseRejection`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 8] = [
        Self::EmptyBody,
        Self::BodyExceedsLimit,
        Self::InvalidJsonSyntax,
        Self::UnexpectedEnvelopeShape,
        Self::MissingRequiredField,
        Self::UnknownFieldCode,
        Self::ReceiptCommitmentMismatch,
        Self::HttpStatusFailure,
    ];

    /// Returns the canonical lowercase snake-case spelling for this wire-response rejection.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EmptyBody => "empty_body",
            Self::BodyExceedsLimit => "body_exceeds_limit",
            Self::InvalidJsonSyntax => "invalid_json_syntax",
            Self::UnexpectedEnvelopeShape => "unexpected_envelope_shape",
            Self::MissingRequiredField => "missing_required_field",
            Self::UnknownFieldCode => "unknown_field_code",
            Self::ReceiptCommitmentMismatch => "receipt_commitment_mismatch",
            Self::HttpStatusFailure => "http_status_failure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this wire-response rejection (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EmptyBody => 1_u8,
            Self::BodyExceedsLimit => 2_u8,
            Self::InvalidJsonSyntax => 3_u8,
            Self::UnexpectedEnvelopeShape => 4_u8,
            Self::MissingRequiredField => 5_u8,
            Self::UnknownFieldCode => 6_u8,
            Self::ReceiptCommitmentMismatch => 7_u8,
            Self::HttpStatusFailure => 8_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling for [`RelayerWireResponseRejection`].
    pub fn try_from_name(name: &str) -> RelayerWireResponseRejectionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::WireResponseRejection,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` boundary wire code for [`RelayerWireResponseRejection`] (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> RelayerWireResponseRejectionAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::WireResponseRejection,
            wire_code,
        })
    }
}

impl fmt::Display for RelayerWireResponseRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for RelayerWireResponseRejection {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: &str) -> RelayerWireResponseRejectionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerWireResponseRejection {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: u8) -> RelayerWireResponseRejectionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RelayerInnerPortFamily {
    /// All closed [`RelayerInnerPortFamily`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Clock,
        Self::IdempotencyStore,
        Self::Signature,
        Self::ChainForms,
        Self::Chain,
    ];

    /// Returns the canonical lowercase snake-case spelling for this inner port family.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clock => "clock",
            Self::IdempotencyStore => "idempotency_store",
            Self::Signature => "signature",
            Self::ChainForms => "chain_forms",
            Self::Chain => "chain",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this inner port family (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Clock => 1_u8,
            Self::IdempotencyStore => 2_u8,
            Self::Signature => 3_u8,
            Self::ChainForms => 4_u8,
            Self::Chain => 5_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling for [`RelayerInnerPortFamily`].
    pub fn try_from_name(name: &str) -> RelayerInnerPortFamilyAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::InnerPortFamily,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` boundary wire code for [`RelayerInnerPortFamily`] (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> RelayerInnerPortFamilyAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::InnerPortFamily,
            wire_code,
        })
    }
}

impl fmt::Display for RelayerInnerPortFamily {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for RelayerInnerPortFamily {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: &str) -> RelayerInnerPortFamilyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerInnerPortFamily {
    type Error = RelayerErrorIdentifierRefusal;

    fn try_from(value: u8) -> RelayerInnerPortFamilyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for RelayerErrorIdentifierRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unrecognized relayer error identifier `{unrecognized_name}` in domain `{}`",
                domain.name()
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                formatter,
                "invalid relayer error wire code `{wire_code}` in domain `{}`",
                domain.name()
            ),
        }
    }
}

impl Error for RelayerErrorIdentifierRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
