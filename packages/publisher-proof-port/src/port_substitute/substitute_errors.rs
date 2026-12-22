//! Closed-set `ALL`/`name`/`wire_code` implementations, `Display`/`Error` implementations, and secret-free `Debug` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::error::PublisherProofDisposition;

use super::interface::{
    InMemoryPublisherProofPortSubstitute, PublisherProofOuterEdgeScenario,
    PublisherProofPortContractCheck, PublisherProofPortRefusalScenario,
    PublisherProofSubstituteError, PublisherProofSubstituteMemberError,
    PublisherProofSubstituteOutcomeKind, PublisherProofSubstituteServiceMode,
};
use super::interface_contract::{PublisherProofPortContractDeps, PublisherProofPortContractError};

impl PublisherProofSubstituteServiceMode {
    /// Complete ordered array of all five service modes in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::Healthy,
        Self::UpstreamUnavailable,
        Self::DeadlineExceeded,
        Self::ResponseSizeLimitExceeded,
        Self::AuthoritativeServiceRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this service mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::ResponseSizeLimitExceeded => "response_size_limit_exceeded",
            Self::AuthoritativeServiceRefusal => "authoritative_service_refusal",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=5_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Healthy => 1_u8,
            Self::UpstreamUnavailable => 2_u8,
            Self::DeadlineExceeded => 3_u8,
            Self::ResponseSizeLimitExceeded => 4_u8,
            Self::AuthoritativeServiceRefusal => 5_u8,
        }
    }
}

impl PublisherProofSubstituteOutcomeKind {
    /// Complete ordered array of all three outcome kinds in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Verified, Self::ValueRefused, Self::PreEffectFailed];

    /// Total canonical lowercase snake-case spelling for this outcome kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::ValueRefused => "value_refused",
            Self::PreEffectFailed => "pre_effect_failed",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=3_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Verified => 1_u8,
            Self::ValueRefused => 2_u8,
            Self::PreEffectFailed => 3_u8,
        }
    }
}

impl PublisherProofOuterEdgeScenario {
    /// Complete ordered array of all three outer-edge scenarios in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::UpstreamUnavailable,
        Self::DeadlineExceeded,
        Self::AuthoritativeRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this outer-edge scenario.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::AuthoritativeRefusal => "authoritative_refusal",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=3_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UpstreamUnavailable => 1_u8,
            Self::DeadlineExceeded => 2_u8,
            Self::AuthoritativeRefusal => 3_u8,
        }
    }

    /// Exact expected concrete-independent failure disposition for this outer-edge scenario.
    #[must_use]
    pub const fn expected_disposition(self) -> PublisherProofDisposition {
        match self {
            Self::UpstreamUnavailable | Self::DeadlineExceeded => {
                PublisherProofDisposition::PreEffectFailure
            }
            Self::AuthoritativeRefusal => PublisherProofDisposition::ValueRefusal,
        }
    }
}

impl PublisherProofPortRefusalScenario {
    /// Complete ordered array of all four refusal fixture scenarios in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::RevokedOAuthToken,
        Self::RevokedAuthority,
        Self::ForgedEvidence,
        Self::MalformedEncoding,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal scenario.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RevokedOAuthToken => "revoked_oauth_token",
            Self::RevokedAuthority => "revoked_authority",
            Self::ForgedEvidence => "forged_evidence",
            Self::MalformedEncoding => "malformed_encoding",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=4_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RevokedOAuthToken => 1_u8,
            Self::RevokedAuthority => 2_u8,
            Self::ForgedEvidence => 3_u8,
            Self::MalformedEncoding => 4_u8,
        }
    }
}

impl PublisherProofPortContractCheck {
    /// Complete ordered array of all eight port-contract checks in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=8_u8`).
    pub const ALL: [Self; 8] = [
        Self::ValidVerification,
        Self::IdempotentRepeatability,
        Self::StrengthAndAvailabilityEnforcement,
        Self::AuthorityPostureSeparation,
        Self::RevokedAndInvalidRefusal,
        Self::OuterEdgeScenarioHandling,
        Self::UnselectedIdentifierRefusal,
        Self::CancelSafeDrop,
    ];

    /// Total canonical lowercase snake-case spelling for this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidVerification => "valid_verification",
            Self::IdempotentRepeatability => "idempotent_repeatability",
            Self::StrengthAndAvailabilityEnforcement => "strength_and_availability_enforcement",
            Self::AuthorityPostureSeparation => "authority_posture_separation",
            Self::RevokedAndInvalidRefusal => "revoked_and_invalid_refusal",
            Self::OuterEdgeScenarioHandling => "outer_edge_scenario_handling",
            Self::UnselectedIdentifierRefusal => "unselected_identifier_refusal",
            Self::CancelSafeDrop => "cancel_safe_drop",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=8_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValidVerification => 1_u8,
            Self::IdempotentRepeatability => 2_u8,
            Self::StrengthAndAvailabilityEnforcement => 3_u8,
            Self::AuthorityPostureSeparation => 4_u8,
            Self::RevokedAndInvalidRefusal => 5_u8,
            Self::OuterEdgeScenarioHandling => 6_u8,
            Self::UnselectedIdentifierRefusal => 7_u8,
            Self::CancelSafeDrop => 8_u8,
        }
    }
}

impl PublisherProofSubstituteMemberError {
    /// Complete ordered array of all eleven opaque substitute member errors in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=11_u8`).
    pub const ALL: [Self; 11] = [
        Self::UpstreamServiceUnavailable,
        Self::ServiceDeadlineExceeded,
        Self::ResponseSizeLimitExceeded,
        Self::AuthoritativeServiceRefusal,
        Self::OAuthTokenRevoked,
        Self::RepositoryRevoked,
        Self::ForgedOrRevokedSigstoreBundle,
        Self::PublisherAuthorityRevoked,
        Self::ClaimantPrincipalRevoked,
        Self::UpstreamProvenancePrecedenceRequired,
        Self::StateLockPoisoned,
    ];

    /// Total canonical lowercase snake-case spelling for this opaque member error.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UpstreamServiceUnavailable => "upstream_service_unavailable",
            Self::ServiceDeadlineExceeded => "service_deadline_exceeded",
            Self::ResponseSizeLimitExceeded => "response_size_limit_exceeded",
            Self::AuthoritativeServiceRefusal => "authoritative_service_refusal",
            Self::OAuthTokenRevoked => "oauth_token_revoked",
            Self::RepositoryRevoked => "repository_revoked",
            Self::ForgedOrRevokedSigstoreBundle => "forged_or_revoked_sigstore_bundle",
            Self::PublisherAuthorityRevoked => "publisher_authority_revoked",
            Self::ClaimantPrincipalRevoked => "claimant_principal_revoked",
            Self::UpstreamProvenancePrecedenceRequired => "upstream_provenance_precedence_required",
            Self::StateLockPoisoned => "state_lock_poisoned",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=11_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UpstreamServiceUnavailable => 1_u8,
            Self::ServiceDeadlineExceeded => 2_u8,
            Self::ResponseSizeLimitExceeded => 3_u8,
            Self::AuthoritativeServiceRefusal => 4_u8,
            Self::OAuthTokenRevoked => 5_u8,
            Self::RepositoryRevoked => 6_u8,
            Self::ForgedOrRevokedSigstoreBundle => 7_u8,
            Self::PublisherAuthorityRevoked => 8_u8,
            Self::ClaimantPrincipalRevoked => 9_u8,
            Self::UpstreamProvenancePrecedenceRequired => 10_u8,
            Self::StateLockPoisoned => 11_u8,
        }
    }
}

impl Display for PublisherProofSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "publisher-proof substitute member error: {}",
            self.name()
        )
    }
}

impl Error for PublisherProofSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for PublisherProofSubstituteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFixedTimestamp {
                actual_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "fixed verification timestamp {actual_seconds}s is outside {min_seconds}..={max_seconds}s"
            ),
            Self::ValidityWindowOutOfBounds {
                actual_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "verdict validity window {actual_seconds}s is outside {min_seconds}..={max_seconds}s"
            ),
            Self::InvalidRepositoryUri { byte_length } => write!(
                f,
                "invalid https repository URI (byte length {byte_length})"
            ),
            Self::InvalidPackageNamespace { byte_length } => {
                write!(f, "invalid package namespace (byte length {byte_length})")
            }
            Self::InvalidPackageName { byte_length } => {
                write!(f, "invalid package name (byte length {byte_length})")
            }
            Self::CoveredVersionCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "escrow covered version count {actual_count} is outside {min_count}..={max_count}"
            ),
            Self::EmptySigstoreBundleBytes => {
                f.write_str("sigstore bundle byte slice must not be empty")
            }
            Self::SigstoreBundleLengthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "sigstore bundle length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidOAuthTokenSecretForm { actual_form } => write!(
                f,
                "OAuth token secret form {actual_form} is not verification_secret"
            ),
            Self::OAuthTokenLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "OAuth token length {actual_bytes} bytes is outside {min_bytes}..={max_bytes} bytes"
            ),
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::MerkleCommitment(err) => write!(f, "merkle commitment error: {err}"),
            Self::StateLockPoisoned => {
                f.write_str("publisher-proof substitute state mutex is poisoned")
            }
        }
    }
}

impl Error for PublisherProofSubstituteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::MerkleCommitment(err) => Some(err),
            Self::InvalidFixedTimestamp { .. }
            | Self::ValidityWindowOutOfBounds { .. }
            | Self::InvalidRepositoryUri { .. }
            | Self::InvalidPackageNamespace { .. }
            | Self::InvalidPackageName { .. }
            | Self::CoveredVersionCountOutOfBounds { .. }
            | Self::EmptySigstoreBundleBytes
            | Self::SigstoreBundleLengthExceedsMaximum { .. }
            | Self::InvalidOAuthTokenSecretForm { .. }
            | Self::OAuthTokenLengthOutOfBounds { .. }
            | Self::StateLockPoisoned => None,
        }
    }
}

impl Display for PublisherProofPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberNotRegistered { identifier } => write!(
                f,
                "port contract target member {} is not registered or is miskeyed",
                identifier.name()
            ),
            Self::EmptyValidCases => {
                f.write_str("port contract payload valid_cases must not be empty")
            }
            Self::EmptyRefusalCases => {
                f.write_str("port contract payload revoked_or_invalid_cases must not be empty")
            }
            Self::MissingOuterEdgeScenarioPort { scenario } => write!(
                f,
                "port contract missing outer-edge refusal port for scenario {}",
                scenario.name()
            ),
            Self::ValidCaseRejected {
                check,
                evidence_form,
                disposition,
            } => write!(
                f,
                "port contract check {} rejected valid evidence form {} with disposition {}",
                check.name(),
                evidence_form.variant_name(),
                disposition.name()
            ),
            Self::VerdictDecodeFailed {
                check,
                expected_form,
                error,
            } => write!(
                f,
                "port contract check {} failed decoding expected verdict form {}: {error}",
                check.name(),
                expected_form.variant_name()
            ),
            Self::VerdictInvariantViolation {
                check,
                expected_form,
            } => write!(
                f,
                "port contract check {} detected verdict invariant violation for form {}",
                check.name(),
                expected_form.variant_name()
            ),
            Self::NonDeterministicRepeatVerdict { evidence_form } => write!(
                f,
                "port contract detected non-deterministic repeat verdict for evidence form {}",
                evidence_form.variant_name()
            ),
            Self::SecretMaterialLeakedInDiagnostics { check } => write!(
                f,
                "port contract check {} detected raw or hex secret material leaked in diagnostics",
                check.name()
            ),
            Self::InvalidCaseAdmitted {
                check,
                evidence_form,
            } => write!(
                f,
                "port contract check {} unexpectedly admitted invalid evidence form {}",
                check.name(),
                evidence_form.variant_name()
            ),
            Self::UnexpectedFailureDisposition {
                check,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "port contract check {} expected disposition {}, observed {}",
                check.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::MissingOpaqueMemberSource { scenario } => write!(
                f,
                "port contract outer-edge scenario {} omitted opaque member error source",
                scenario.name()
            ),
            Self::UnexpectedRefusalDetail { check } => write!(
                f,
                "port contract check {} observed unexpected refusal detail",
                check.name()
            ),
        }
    }
}

impl Error for PublisherProofPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::VerdictDecodeFailed { error, .. } => Some(error),
            Self::MemberNotRegistered { .. }
            | Self::EmptyValidCases
            | Self::EmptyRefusalCases
            | Self::MissingOuterEdgeScenarioPort { .. }
            | Self::ValidCaseRejected { .. }
            | Self::VerdictInvariantViolation { .. }
            | Self::NonDeterministicRepeatVerdict { .. }
            | Self::SecretMaterialLeakedInDiagnostics { .. }
            | Self::InvalidCaseAdmitted { .. }
            | Self::UnexpectedFailureDisposition { .. }
            | Self::MissingOpaqueMemberSource { .. }
            | Self::UnexpectedRefusalDetail { .. } => None,
        }
    }
}

impl Debug for InMemoryPublisherProofPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("InMemoryPublisherProofPortSubstitute");
        builder
            .field("identifier", &self.declaration.identifier())
            .field("declaration", &self.declaration);
        match self.state.lock() {
            Ok(state) => {
                builder
                    .field("service_mode", &state.service_mode)
                    .field(
                        "revoked_oauth_token_count",
                        &state.revoked_oauth_token_digests.len(),
                    )
                    .field(
                        "revoked_repository_uri_count",
                        &state.revoked_repository_uris.len(),
                    )
                    .field(
                        "revoked_sigstore_bundle_count",
                        &state.revoked_sigstore_bundle_digests.len(),
                    )
                    .field("revoked_package_count", &state.revoked_packages.len())
                    .field(
                        "revoked_principal_authority_count",
                        &state.revoked_principal_authorities.len(),
                    )
                    .field("revoked_principal_count", &state.revoked_principals.len())
                    .field(
                        "provenance_available_package_count",
                        &state.provenance_available_packages.len(),
                    )
                    .field(
                        "package_claim_set_override_count",
                        &state.package_claim_set_overrides.len(),
                    )
                    .field("total_invocations", &state.total_invocations);
            }
            Err(_) => {
                builder.field("state", &"<poisoned>");
            }
        }
        builder.finish()
    }
}

struct OuterEdgePortsDebug<'a>(
    &'a std::collections::BTreeMap<
        PublisherProofOuterEdgeScenario,
        crate::call::PublisherProofPortHandle,
    >,
);

impl Debug for OuterEdgePortsDebug<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for scenario in self.0.keys() {
            map.entry(scenario, &"<dyn IPublisherProofPort>");
        }
        map.finish()
    }
}

impl Debug for PublisherProofPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublisherProofPortContractDeps")
            .field("call_deps", &self.call_deps)
            .field(
                "outer_edge_refusal_ports",
                &OuterEdgePortsDebug(&self.outer_edge_refusal_ports),
            )
            .finish()
    }
}
