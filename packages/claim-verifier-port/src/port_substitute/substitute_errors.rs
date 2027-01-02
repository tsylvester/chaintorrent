//! Secret-free `Display` and `std::error::Error` implementations for [`ClaimVerifierSubstituteConfigError`], [`ClaimVerifierSubstituteError`], and [`ClaimVerifierPortContractError`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{ClaimVerifierSubstituteConfigError, ClaimVerifierSubstituteError};
use super::interface_contract::ClaimVerifierPortContractError;

impl Display for ClaimVerifierSubstituteConfigError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignatureSchemeMismatch {
                missing_schemes,
                unexpected_schemes,
            } => write!(
                f,
                "claim-verifier substitute signature scheme mismatch (missing={}, unexpected={})",
                missing_schemes.len(),
                unexpected_schemes.len()
            ),
            Self::ZeroInitialVoucherNonce => {
                f.write_str("claim-verifier substitute initial_next_voucher_nonce must be non-zero")
            }
            Self::NamespacePrincipalMismatch {
                namespace,
                principal_form,
            } => write!(
                f,
                "claim-verifier substitute namespace {} disagrees with principal form {}",
                namespace.name(),
                principal_form.name()
            ),
            Self::DuplicateRegisteredKey { .. } => {
                f.write_str("claim-verifier substitute duplicate registered verifier key id")
            }
            Self::CalldataKeyIdMismatch => f.write_str(
                "claim-verifier substitute calldata public key id disagrees with record",
            ),
            Self::CalldataKeySchemeMismatch {
                record_scheme,
                calldata_scheme,
            } => write!(
                f,
                "claim-verifier substitute calldata scheme {} disagrees with record scheme {}",
                calldata_scheme.name(),
                record_scheme.name()
            ),
            Self::InvalidSigningSecretForm { form_descriptor } => write!(
                f,
                "claim-verifier substitute signing secret form {form_descriptor} is invalid"
            ),
            Self::UnregisteredKeyTarget { .. } => {
                f.write_str("claim-verifier substitute target verifier key id is unregistered")
            }
            Self::PredecessorKeyNotActive { status } => write!(
                f,
                "claim-verifier substitute rotation predecessor key is {} instead of active",
                status.name()
            ),
            Self::ReplacementKeyScopeMismatch => f.write_str(
                "claim-verifier substitute rotation replacement key scope disagrees with target",
            ),
            Self::ReplacementKeyNotActive { status } => write!(
                f,
                "claim-verifier substitute rotation replacement key is {} instead of active",
                status.name()
            ),
            Self::ReplacementKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "claim-verifier substitute replacement key form {} disagrees with predecessor form {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::CoveredRecordCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "claim-verifier substitute catalog covered_record_count {actual_count} outside {min_count}..={max_count}"
            ),
            Self::EmptyAdmittedProofClasses => f.write_str(
                "claim-verifier substitute catalog entry must admit at least one proof class",
            ),
            Self::DeclarationEnvelope(_) => {
                f.write_str("claim-verifier substitute declaration envelope validation failed")
            }
            Self::SingleUseWrapper(_) => {
                f.write_str("claim-verifier substitute single-use proof digest failed")
            }
        }
    }
}

impl Error for ClaimVerifierSubstituteConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeclarationEnvelope(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::SignatureSchemeMismatch { .. }
            | Self::ZeroInitialVoucherNonce
            | Self::NamespacePrincipalMismatch { .. }
            | Self::DuplicateRegisteredKey { .. }
            | Self::CalldataKeyIdMismatch
            | Self::CalldataKeySchemeMismatch { .. }
            | Self::InvalidSigningSecretForm { .. }
            | Self::UnregisteredKeyTarget { .. }
            | Self::PredecessorKeyNotActive { .. }
            | Self::ReplacementKeyScopeMismatch
            | Self::ReplacementKeyNotActive { .. }
            | Self::ReplacementKeyFormMismatch { .. }
            | Self::CoveredRecordCountOutOfBounds { .. }
            | Self::EmptyAdmittedProofClasses => None,
        }
    }
}

impl Display for ClaimVerifierSubstituteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TransportTimeout => {
                f.write_str("claim-verifier substitute outer-edge transport_timeout")
            }
            Self::EndpointUnavailable => {
                f.write_str("claim-verifier substitute outer-edge endpoint_unavailable")
            }
            Self::RateLimited => f.write_str("claim-verifier substitute outer-edge rate_limited"),
            Self::TlsHandshakeRefused => {
                f.write_str("claim-verifier substitute outer-edge tls_handshake_refused")
            }
            Self::TlsProfileDecode(_) => {
                f.write_str("claim-verifier substitute XA-11 TLS profile decode refused")
            }
            Self::UpstreamTargetIneligible => {
                f.write_str("claim-verifier substitute upstream target is ineligible")
            }
            Self::CoveredRecordLimitExceeded {
                available_records,
                max_records,
            } => write!(
                f,
                "claim-verifier substitute available covered records {available_records} exceed limit {max_records}"
            ),
            Self::ProofVerificationRejected => {
                f.write_str("claim-verifier substitute raw proof verification rejected")
            }
            Self::NoActiveSigningKey { key_role } => write!(
                f,
                "claim-verifier substitute has no active signing key for role {}",
                key_role.name()
            ),
            Self::VoucherNonceExhausted => {
                f.write_str("claim-verifier substitute monotonic voucher nonce counter exhausted")
            }
            Self::NoMatchingVerifierKeys => {
                f.write_str("claim-verifier substitute matched zero verifier keys for query")
            }
            Self::MatchedVerifierKeysLimitExceeded {
                available_keys,
                max_keys,
            } => write!(
                f,
                "claim-verifier substitute matched {available_keys} verifier keys exceeding query limit {max_keys}"
            ),
            Self::VoucherChainIdMismatch {
                expected_chain_id,
                actual_chain_id,
            } => write!(
                f,
                "claim-verifier substitute voucher chain {} disagrees with plan chain {}",
                actual_chain_id.namespace().name(),
                expected_chain_id.namespace().name()
            ),
            Self::UnadmittedVoucherProofClass { proof_class } => write!(
                f,
                "claim-verifier substitute voucher proof class {} is unadmitted",
                proof_class.name()
            ),
            Self::UnregisteredVerifierKey { key_role, .. } => write!(
                f,
                "claim-verifier substitute verifier key for role {} is unregistered",
                key_role.name()
            ),
            Self::CalldataKeyCommitmentMismatch { key_role, .. } => write!(
                f,
                "claim-verifier substitute calldata key commitment mismatch for role {}",
                key_role.name()
            ),
            Self::SignatureVerificationFailed { key_role } => write!(
                f,
                "claim-verifier substitute signature verification failed for role {}",
                key_role.name()
            ),
            Self::RevokedVerifierKey { key_role, .. } => write!(
                f,
                "claim-verifier substitute verifier key for role {} is revoked",
                key_role.name()
            ),
            Self::RotatedKeyDisallowed { key_role, .. } => write!(
                f,
                "claim-verifier substitute rotated verifier key for role {} is disallowed",
                key_role.name()
            ),
            Self::VoucherWindowOutsideKeyValidity { key_role, .. } => write!(
                f,
                "claim-verifier substitute voucher window lies outside validity of role {} key",
                key_role.name()
            ),
            Self::VerificationTimestampOutsideVoucherWindow {
                call_timestamp_unix_seconds,
                issued_at_unix_seconds,
                expires_at_unix_seconds,
            } => write!(
                f,
                "claim-verifier substitute verification timestamp {call_timestamp_unix_seconds} outside voucher window {issued_at_unix_seconds}..={expires_at_unix_seconds}"
            ),
            Self::VoucherNonceReplayed {
                deduplication_identity,
            } => write!(
                f,
                "claim-verifier substitute voucher nonce {} replayed on namespace {}",
                deduplication_identity.voucher_nonce().nonce(),
                deduplication_identity.chain_id().namespace().name()
            ),
            Self::DeploymentIdentity(_) => {
                f.write_str("claim-verifier substitute deployment identity decode failed")
            }
            Self::DeclarationEnvelope(_) => {
                f.write_str("claim-verifier substitute declaration envelope construction failed")
            }
            Self::VoucherProduct(_) => {
                f.write_str("claim-verifier substitute claim voucher product encoding failed")
            }
            Self::SecretWrapper(_) => {
                f.write_str("claim-verifier substitute signing secret digest failed")
            }
            Self::SingleUseWrapper(_) => {
                f.write_str("claim-verifier substitute single-use proof wrapper operation failed")
            }
        }
    }
}

impl Error for ClaimVerifierSubstituteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::TlsProfileDecode(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::DeclarationEnvelope(err) => Some(err),
            Self::VoucherProduct(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::TransportTimeout
            | Self::EndpointUnavailable
            | Self::RateLimited
            | Self::TlsHandshakeRefused
            | Self::UpstreamTargetIneligible
            | Self::CoveredRecordLimitExceeded { .. }
            | Self::ProofVerificationRejected
            | Self::NoActiveSigningKey { .. }
            | Self::VoucherNonceExhausted
            | Self::NoMatchingVerifierKeys
            | Self::MatchedVerifierKeysLimitExceeded { .. }
            | Self::VoucherChainIdMismatch { .. }
            | Self::UnadmittedVoucherProofClass { .. }
            | Self::UnregisteredVerifierKey { .. }
            | Self::CalldataKeyCommitmentMismatch { .. }
            | Self::SignatureVerificationFailed { .. }
            | Self::RevokedVerifierKey { .. }
            | Self::RotatedKeyDisallowed { .. }
            | Self::VoucherWindowOutsideKeyValidity { .. }
            | Self::VerificationTimestampOutsideVoucherWindow { .. }
            | Self::VoucherNonceReplayed { .. } => None,
        }
    }
}

impl Display for ClaimVerifierPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptySection { section } => write!(
                f,
                "claim-verifier port contract section {} is empty",
                section.name()
            ),
            Self::MissingOuterEdgeRefusalCoverage { refusal_kind } => write!(
                f,
                "claim-verifier port contract missing outer-edge refusal case for {}",
                refusal_kind.name()
            ),
            Self::MissingOuterEdgeRefusalCollaborator { refusal_kind } => write!(
                f,
                "claim-verifier port contract missing outer-edge refusal collaborator for {}",
                refusal_kind.name()
            ),
            Self::PlanMemberMismatch {
                section,
                case_index,
                expected_member,
                actual_member,
            } => write!(
                f,
                "claim-verifier port contract section {} case {case_index} member {} disagrees with {}",
                section.name(),
                actual_member.name(),
                expected_member.name()
            ),
            Self::ConsumerContractFailure(_) => {
                f.write_str("claim-verifier port contract consumer_contract section failed")
            }
            Self::KeyQueryFailed { case_index, .. } => write!(
                f,
                "claim-verifier port contract key_query case {case_index} failed"
            ),
            Self::KeyQueryOutputMismatch { case_index } => write!(
                f,
                "claim-verifier port contract key_query case {case_index} output omitted expected statuses or schemes"
            ),
            Self::RoundTripRequestFailed { case_index, .. } => write!(
                f,
                "claim-verifier port contract round_trip case {case_index} request_voucher failed"
            ),
            Self::RoundTripVerifyFailed { case_index, .. } => write!(
                f,
                "claim-verifier port contract round_trip case {case_index} verify_voucher failed"
            ),
            Self::RoundTripUnexpectedOutput { case_index } => write!(
                f,
                "claim-verifier port contract round_trip case {case_index} returned unexpected output variant"
            ),
            Self::RoundTripVoucherIdentityMismatch { case_index } => write!(
                f,
                "claim-verifier port contract round_trip case {case_index} verified identity or root mismatch"
            ),
            Self::RoundTripReplayUnexpectedSuccess {
                case_index,
                malleated,
            } => write!(
                f,
                "claim-verifier port contract round_trip case {case_index} replay (malleated={malleated}) unexpectedly succeeded"
            ),
            Self::RoundTripReplayUnexpectedError {
                case_index,
                malleated,
                ..
            } => write!(
                f,
                "claim-verifier port contract round_trip case {case_index} replay (malleated={malleated}) returned unexpected error"
            ),
            Self::RoundTripVoucherDecodeFailed { case_index, .. } => write!(
                f,
                "claim-verifier port contract round_trip case {case_index} voucher decode or re-encode failed"
            ),
            Self::RoundTripDeclarationFailed { case_index, .. } => write!(
                f,
                "claim-verifier port contract round_trip case {case_index} verification input construction failed"
            ),
            Self::KeyLifecycleUnexpectedSuccess { case_index } => write!(
                f,
                "claim-verifier port contract key_lifecycle case {case_index} unexpectedly succeeded"
            ),
            Self::KeyLifecycleUnexpectedError { case_index, .. } => write!(
                f,
                "claim-verifier port contract key_lifecycle case {case_index} returned unexpected error"
            ),
            Self::OuterEdgeUnexpectedSuccess {
                case_index,
                refusal_kind,
            } => write!(
                f,
                "claim-verifier port contract outer_edge_refusal case {case_index} ({}) unexpectedly succeeded",
                refusal_kind.name()
            ),
            Self::OuterEdgeUnexpectedError {
                case_index,
                refusal_kind,
                ..
            } => write!(
                f,
                "claim-verifier port contract outer_edge_refusal case {case_index} ({}) returned unexpected error",
                refusal_kind.name()
            ),
            Self::UnconsumedInputNotRecovered {
                section,
                case_index,
                operation_kind,
            } => write!(
                f,
                "claim-verifier port contract section {} case {case_index} failed to recover unconsumed {} input",
                section.name(),
                operation_kind.name()
            ),
        }
    }
}

impl Error for ClaimVerifierPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ConsumerContractFailure(err) => Some(err),
            Self::KeyQueryFailed { error, .. }
            | Self::RoundTripRequestFailed { error, .. }
            | Self::RoundTripVerifyFailed { error, .. }
            | Self::RoundTripReplayUnexpectedError { error, .. }
            | Self::KeyLifecycleUnexpectedError { error, .. }
            | Self::OuterEdgeUnexpectedError { error, .. } => Some(error),
            Self::RoundTripVoucherDecodeFailed { reason, .. } => Some(reason),
            Self::RoundTripDeclarationFailed { reason, .. } => Some(reason),
            Self::EmptySection { .. }
            | Self::MissingOuterEdgeRefusalCoverage { .. }
            | Self::MissingOuterEdgeRefusalCollaborator { .. }
            | Self::PlanMemberMismatch { .. }
            | Self::KeyQueryOutputMismatch { .. }
            | Self::RoundTripUnexpectedOutput { .. }
            | Self::RoundTripVoucherIdentityMismatch { .. }
            | Self::RoundTripReplayUnexpectedSuccess { .. }
            | Self::KeyLifecycleUnexpectedSuccess { .. }
            | Self::OuterEdgeUnexpectedSuccess { .. }
            | Self::UnconsumedInputNotRecovered { .. } => None,
        }
    }
}
