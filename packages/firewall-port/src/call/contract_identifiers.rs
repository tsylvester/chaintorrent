//! `test-support` closed contract-identifier tables, spellings, admission, presence-nonce fixture reconstruction, and secret-free contract error formatting for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{
    FirewallPresenceNonce, FirewallPresenceNonceConstructorParams, FirewallPresenceNonceReturn,
};

use super::interface_contract::{
    FirewallBoundaryProbeKind, FirewallBoundaryProbeKindAdmissionReturn,
    FirewallConsumerContractCheck, FirewallConsumerContractCheckAdmissionReturn,
    FirewallConsumerContractError, FirewallContractDomain, FirewallContractDomainAdmissionReturn,
    FirewallContractIdentifierError, FirewallPresenceNonceSample, FirewallProducerContractCheck,
    FirewallProducerContractCheckAdmissionReturn, FirewallProducerContractError,
    InternalContractIdentifierReturn,
};

fn admit_contract_identifier<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FirewallContractDomain,
    candidate: &str,
) -> InternalContractIdentifierReturn<T> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(FirewallContractIdentifierError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl FirewallContractDomain {
    /// Complete ordered array of all [`FirewallContractDomain`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::ProducerCheck,
        Self::ConsumerCheck,
        Self::BoundaryProbeKind,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ProducerCheck => "producer_check",
            Self::ConsumerCheck => "consumer_check",
            Self::BoundaryProbeKind => "boundary_probe_kind",
        }
    }

    /// Admits a canonical contract-domain spelling into [`FirewallContractDomain`].
    pub fn try_from_name(name: &str) -> FirewallContractDomainAdmissionReturn {
        admit_contract_identifier(&Self::ALL, Self::name, FirewallContractDomain::Domain, name)
    }
}

impl TryFrom<&str> for FirewallContractDomain {
    type Error = FirewallContractIdentifierError;

    fn try_from(name: &str) -> FirewallContractDomainAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallProducerContractCheck {
    /// Complete ordered array of all [`FirewallProducerContractCheck`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::AcceptedFreshConformity,
        Self::OutputPrincipalReceiptDecode,
        Self::OutputKeyedDigestDeterminism,
        Self::SettledResumeByKeyReplay,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFreshConformity => "accepted_fresh_conformity",
            Self::OutputPrincipalReceiptDecode => "output_principal_receipt_decode",
            Self::OutputKeyedDigestDeterminism => "output_keyed_digest_determinism",
            Self::SettledResumeByKeyReplay => "settled_resume_by_key_replay",
        }
    }

    /// Admits a canonical producer-check spelling into [`FirewallProducerContractCheck`].
    pub fn try_from_name(name: &str) -> FirewallProducerContractCheckAdmissionReturn {
        admit_contract_identifier(
            &Self::ALL,
            Self::name,
            FirewallContractDomain::ProducerCheck,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallProducerContractCheck {
    type Error = FirewallContractIdentifierError;

    fn try_from(name: &str) -> FirewallProducerContractCheckAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallConsumerContractCheck {
    /// Complete ordered array of all [`FirewallConsumerContractCheck`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::AcceptedCombinationSucceeds,
        Self::UnselectedIdentifierRefused,
        Self::UnacceptedRuleFormRefused,
        Self::UnacceptedPresenceFormRefused,
        Self::CrossSlotViolationRefused,
        Self::AtDeclaredBoundSucceeds,
        Self::OutsideDeclaredBoundRefused,
        Self::MalformedPrincipalValueRefused,
        Self::InvalidKeyOrEnvelopeRefused,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedCombinationSucceeds => "accepted_combination_succeeds",
            Self::UnselectedIdentifierRefused => "unselected_identifier_refused",
            Self::UnacceptedRuleFormRefused => "unaccepted_rule_form_refused",
            Self::UnacceptedPresenceFormRefused => "unaccepted_presence_form_refused",
            Self::CrossSlotViolationRefused => "cross_slot_violation_refused",
            Self::AtDeclaredBoundSucceeds => "at_declared_bound_succeeds",
            Self::OutsideDeclaredBoundRefused => "outside_declared_bound_refused",
            Self::MalformedPrincipalValueRefused => "malformed_principal_value_refused",
            Self::InvalidKeyOrEnvelopeRefused => "invalid_key_or_envelope_refused",
        }
    }

    /// Admits a canonical consumer-check spelling into [`FirewallConsumerContractCheck`].
    pub fn try_from_name(name: &str) -> FirewallConsumerContractCheckAdmissionReturn {
        admit_contract_identifier(
            &Self::ALL,
            Self::name,
            FirewallContractDomain::ConsumerCheck,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallConsumerContractCheck {
    type Error = FirewallContractIdentifierError;

    fn try_from(name: &str) -> FirewallConsumerContractCheckAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallBoundaryProbeKind {
    /// Complete ordered array of all [`FirewallBoundaryProbeKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 11] = [
        Self::AdmittedEnvelopeStartPort,
        Self::AdmittedEnvelopeEndPort,
        Self::BelowAdmittedEnvelopeStartPort,
        Self::AboveAdmittedEnvelopeEndPort,
        Self::MinUnprivilegedPortAtBound,
        Self::BelowMinUnprivilegedPort,
        Self::ExplicitRangeMinTwoPorts,
        Self::ExplicitRangeMemberMaxPorts,
        Self::AboveExplicitRangeMemberMaxPorts,
        Self::RuleLabelMinLength,
        Self::RuleLabelMaxLength,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdmittedEnvelopeStartPort => "admitted_envelope_start_port",
            Self::AdmittedEnvelopeEndPort => "admitted_envelope_end_port",
            Self::BelowAdmittedEnvelopeStartPort => "below_admitted_envelope_start_port",
            Self::AboveAdmittedEnvelopeEndPort => "above_admitted_envelope_end_port",
            Self::MinUnprivilegedPortAtBound => "min_unprivileged_port_at_bound",
            Self::BelowMinUnprivilegedPort => "below_min_unprivileged_port",
            Self::ExplicitRangeMinTwoPorts => "explicit_range_min_two_ports",
            Self::ExplicitRangeMemberMaxPorts => "explicit_range_member_max_ports",
            Self::AboveExplicitRangeMemberMaxPorts => "above_explicit_range_member_max_ports",
            Self::RuleLabelMinLength => "rule_label_min_length",
            Self::RuleLabelMaxLength => "rule_label_max_length",
        }
    }

    /// Admits a canonical boundary-probe spelling into [`FirewallBoundaryProbeKind`].
    pub fn try_from_name(name: &str) -> FirewallBoundaryProbeKindAdmissionReturn {
        admit_contract_identifier(
            &Self::ALL,
            Self::name,
            FirewallContractDomain::BoundaryProbeKind,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallBoundaryProbeKind {
    type Error = FirewallContractIdentifierError;

    fn try_from(name: &str) -> FirewallBoundaryProbeKindAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl Display for FirewallContractIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized firewall contract identifier '{}' in domain '{}'",
                unrecognized_name,
                domain.name()
            ),
        }
    }
}

impl Error for FirewallContractIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl FirewallPresenceNonceSample {
    /// Reconstructs a fresh move-only [`FirewallPresenceNonce`] from `self.active_form` and `self.nonce_bytes`.
    pub fn rebuild_nonce(&self) -> FirewallPresenceNonceReturn {
        FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
            slot_form: self.active_form.into_slot_form(),
            nonce_bytes: self.nonce_bytes.clone(),
        })
    }
}

impl Debug for FirewallPresenceNonceSample {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPresenceNonceSample")
            .field("active_form", &self.active_form.name())
            .field("byte_length", &self.nonce_bytes.len())
            .finish()
    }
}

impl Display for FirewallProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds { actual, min, max } => write!(
                f,
                "firewall producer contract samples_per_form {actual} outside admitted bounds {min}..={max}"
            ),
            Self::UnregisteredTargetIdentifier { identifier } => write!(
                f,
                "firewall producer contract target identifier '{}' is not registered in call_deps",
                identifier.name()
            ),
            Self::SampleGenerationFailed { detail } => write!(
                f,
                "firewall producer contract sample generation failed: {detail}"
            ),
            Self::CheckFailed(detail) => write!(
                f,
                "firewall producer contract check '{}' failed: {}",
                detail.check.name(),
                detail.diagnostic
            ),
        }
    }
}

impl Error for FirewallProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for FirewallConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds { actual, min, max } => write!(
                f,
                "firewall consumer contract samples_per_form {actual} outside admitted bounds {min}..={max}"
            ),
            Self::UnregisteredTargetIdentifier { identifier } => write!(
                f,
                "firewall consumer contract target identifier '{}' is not registered in call_deps",
                identifier.name()
            ),
            Self::SampleGenerationFailed { detail } => write!(
                f,
                "firewall consumer contract sample generation failed: {detail}"
            ),
            Self::CheckFailed(detail) => match detail.boundary_probe {
                Some(probe) => write!(
                    f,
                    "firewall consumer contract check '{}' (probe '{}') failed: {}",
                    detail.check.name(),
                    probe.name(),
                    detail.diagnostic
                ),
                None => write!(
                    f,
                    "firewall consumer contract check '{}' failed: {}",
                    detail.check.name(),
                    detail.diagnostic
                ),
            },
        }
    }
}

impl Error for FirewallConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
