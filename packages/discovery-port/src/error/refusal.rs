//! Discriminant projection, inner error-source delegation, and secret-free canonical `Display` and `std::error::Error` implementations for [`DiscoveryErrorIdentifierAdmissionError`], [`DiscoverySourceAggregationError`], and [`DiscoveryRefusalDetail`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{
    DiscoveryErrorIdentifierAdmissionError, DiscoveryReceiptSlotFormMismatch,
    DiscoveryRefusalDetail, DiscoveryRefusalKind, DiscoverySourceAggregationError,
};

fn write_merkle_root_summary(f: &mut Formatter<'_>, root: &MerkleRoot) -> std::fmt::Result {
    write!(f, "{}:", root.scheme_id().name())?;
    for byte in root.as_bytes() {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

fn write_slot_form_mismatch(
    f: &mut Formatter<'_>,
    mismatch: DiscoveryReceiptSlotFormMismatch,
) -> std::fmt::Result {
    match mismatch {
        DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
            slot,
            received_form,
        } => write!(
            f,
            "input slot {} rejected locator query form ({}, {}, {}, {})",
            slot.name(),
            received_form.scope().name(),
            received_form.locator_kind().name(),
            received_form.scheme_id().name(),
            received_form.codec_kind().name()
        ),
        DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
            slot,
            expected_form,
            received_form,
        } => write!(
            f,
            "output slot {} expected member batch form ({}, {}, {}, {}) but received ({}, {}, {}, {})",
            slot.name(),
            expected_form.source().name(),
            expected_form.policy().name(),
            expected_form.scheme_id().name(),
            expected_form.codec_kind().name(),
            received_form.source().name(),
            received_form.policy().name(),
            received_form.scheme_id().name(),
            received_form.codec_kind().name()
        ),
        DiscoveryReceiptSlotFormMismatch::StageCandidatePeerSet {
            slot,
            expected_form,
            received_form,
        } => write!(
            f,
            "output slot {} expected stage candidate set form ({}, {}, {}) but received ({}, {}, {})",
            slot.name(),
            expected_form.admitted_policy().name(),
            expected_form.scheme_id().name(),
            expected_form.codec_kind().name(),
            received_form.admitted_policy().name(),
            received_form.scheme_id().name(),
            received_form.codec_kind().name()
        ),
    }
}

impl Display for DiscoveryErrorIdentifierAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name \"{unrecognized_name}\" in discovery error domain {}",
                domain.name()
            ),
            Self::WireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} in discovery error domain {}",
                domain.name()
            ),
        }
    }
}

impl Error for DiscoveryErrorIdentifierAdmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for DiscoverySourceAggregationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptySourceFailures => write!(
                f,
                "exhausted discovery source failure map requires at least one failing configured source"
            ),
            Self::NestedExhaustedSources { member } => write!(
                f,
                "exhausted discovery source failure map refuses nested exhausted-sources entry under {}",
                member.name()
            ),
            Self::MemberKeyMismatch {
                expected_member,
                actual_member,
            } => write!(
                f,
                "discovery source failure member {} does not match expected map key {}",
                actual_member.name(),
                expected_member.name()
            ),
        }
    }
}

impl Error for DiscoverySourceAggregationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl DiscoveryRefusalDetail {
    /// Projects this refusal detail onto its canonical closed [`DiscoveryRefusalKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> DiscoveryRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => DiscoveryRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => DiscoveryRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => DiscoveryRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => DiscoveryRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => DiscoveryRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                DiscoveryRefusalKind::AlreadyClaimedSingleUseOutput
            }
            Self::UnsupportedResumeEnvelope { .. } => {
                DiscoveryRefusalKind::UnsupportedResumeEnvelope
            }
            Self::Declaration(_) => DiscoveryRefusalKind::Declaration,
            Self::SwarmLocators(_) => DiscoveryRefusalKind::SwarmLocators,
            Self::SourceAggregation(_) => DiscoveryRefusalKind::SourceAggregation,
            Self::QueryObjectRootMismatch { .. } => DiscoveryRefusalKind::QueryObjectRootMismatch,
            Self::CandidateObjectRootMismatch { .. } => {
                DiscoveryRefusalKind::CandidateObjectRootMismatch
            }
            Self::CandidateCommitmentSchemeMismatch { .. } => {
                DiscoveryRefusalKind::CandidateCommitmentSchemeMismatch
            }
            Self::CandidateSourceAttributionMismatch { .. } => {
                DiscoveryRefusalKind::CandidateSourceAttributionMismatch
            }
            Self::DisallowedCandidatePeerEndpoint { .. } => {
                DiscoveryRefusalKind::DisallowedCandidatePeerEndpoint
            }
        }
    }

    /// Surfaces the wrapped typed error unchanged on `Declaration`, `SwarmLocators`, and `SourceAggregation`, or `None` on pure data refusals.
    #[must_use]
    pub fn inner_error_source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::SwarmLocators(inner) => Some(inner),
            Self::SourceAggregation(inner) => Some(inner),
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput
            | Self::UnsupportedResumeEnvelope { .. }
            | Self::QueryObjectRootMismatch { .. }
            | Self::CandidateObjectRootMismatch { .. }
            | Self::CandidateCommitmentSchemeMismatch { .. }
            | Self::CandidateSourceAttributionMismatch { .. }
            | Self::DisallowedCandidatePeerEndpoint { .. } => None,
        }
    }
}

impl Display for DiscoveryRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { mismatch } => write_slot_form_mismatch(f, *mismatch),
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "unselected discovery member identifier {}",
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "replayed settled discovery failure outcome (version {}, fact {}, fencing sequence {}, observed_at {} ms, settled_at {} ms)",
                outcome.record_version().name(),
                outcome.observation().fact_kind().name(),
                outcome.fencing_token().sequence(),
                outcome.observation().observed_at_unix_millis(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict => {
                write!(f, "live in-flight lease conflict on discovery stage key")
            }
            Self::KeyPayloadMismatch => write!(
                f,
                "discovery stage idempotency key payload fingerprint mismatch"
            ),
            Self::AlreadyClaimedSingleUseOutput => write!(
                f,
                "discovery stage single-use output was already claimed and erased"
            ),
            Self::UnsupportedResumeEnvelope {
                idempotency_key,
                effect_posture,
            } => write!(
                f,
                "unsupported resume-by-key envelope (scope {}, issued_at {} ms) for posture {}",
                idempotency_key.scope_kind().name(),
                idempotency_key.issued_at_unix_millis(),
                effect_posture.name()
            ),
            Self::Declaration(inner) => write!(f, "discovery declaration refusal: {inner}"),
            Self::SwarmLocators(inner) => write!(f, "swarm locators refusal: {inner}"),
            Self::SourceAggregation(inner) => write!(f, "source aggregation refusal: {inner}"),
            Self::QueryObjectRootMismatch {
                expected_root,
                actual_root,
            } => {
                write!(f, "multi-homed query object root mismatch: expected ")?;
                write_merkle_root_summary(f, expected_root)?;
                write!(f, ", received ")?;
                write_merkle_root_summary(f, actual_root)
            }
            Self::CandidateObjectRootMismatch {
                source,
                expected_root,
                actual_root,
            } => {
                write!(
                    f,
                    "candidate object root mismatch from {}: expected ",
                    source.name()
                )?;
                write_merkle_root_summary(f, expected_root)?;
                write!(f, ", received ")?;
                write_merkle_root_summary(f, actual_root)
            }
            Self::CandidateCommitmentSchemeMismatch {
                source,
                expected_scheme_id,
                actual_scheme_id,
            } => write!(
                f,
                "candidate commitment scheme mismatch from {}: expected {}, received {}",
                source.name(),
                expected_scheme_id.name(),
                actual_scheme_id.name()
            ),
            Self::CandidateSourceAttributionMismatch {
                expected_source,
                actual_source_id,
            } => write!(
                f,
                "candidate source attribution mismatch: expected {}, received {}",
                expected_source.name(),
                actual_source_id.name()
            ),
            Self::DisallowedCandidatePeerEndpoint {
                source,
                required_policy,
                endpoint_kind,
                ip_reachability,
            } => {
                let reachability_label = match ip_reachability {
                    Some(reachability) => reachability.name(),
                    None => "none",
                };
                write!(
                    f,
                    "disallowed candidate peer endpoint from {}: policy {}, kind {}, ip_reachability {}",
                    source.name(),
                    required_policy.name(),
                    endpoint_kind.name(),
                    reachability_label
                )
            }
        }
    }
}
