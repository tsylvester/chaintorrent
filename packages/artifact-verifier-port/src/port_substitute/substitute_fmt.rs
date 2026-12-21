//! Secret-free `Debug` for [`InMemoryArtifactVerifierPortSubstitute`] and `Display`/`std::error::Error` implementations for [`ArtifactVerifierSubstituteError`], [`ArtifactVerifierSubstituteMemberError`], and [`ArtifactVerifierPortContractError`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::InMemoryArtifactVerifierPortSubstitute;
use super::interface_contract::ArtifactVerifierPortContractError;
use super::interface_error::{
    ArtifactVerifierSubstituteError, ArtifactVerifierSubstituteMemberError,
    ArtifactVerifierSubstituteMemberReason,
};

fn fmt_optional_ticket_form(
    f: &mut Formatter<'_>,
    form: Option<SingleUseFormDescriptor>,
) -> fmt::Result {
    match form {
        Some(descriptor) => write!(f, "{descriptor}"),
        None => f.write_str("none"),
    }
}

impl Debug for InMemoryArtifactVerifierPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let snapshot = self.snapshot();
        f.debug_struct("InMemoryArtifactVerifierPortSubstitute")
            .field("verifier", &self.declaration.identifier().name())
            .field("authority_secret", &self.authority_secret)
            .field(
                "verification_tick_step_millis",
                &self.verification_tick_step_millis,
            )
            .field(
                "max_tracked_execution_keys",
                &self.max_tracked_execution_keys,
            )
            .field("service_mode", &snapshot.service_mode.name())
            .field("revoked_signer_count", &snapshot.revoked_signers.len())
            .field(
                "revoked_artifact_digest_count",
                &snapshot.revoked_artifact_digests.len(),
            )
            .field(
                "minimum_transparency_sequence",
                &snapshot.minimum_transparency_sequence,
            )
            .field(
                "next_verification_unix_millis",
                &snapshot.next_verification_unix_millis,
            )
            .field(
                "observed_execution_key_count",
                &snapshot.observed_execution_key_count,
            )
            .field("verified_call_count", &snapshot.verified_call_count)
            .field("refused_call_count", &snapshot.refused_call_count)
            .finish()
    }
}

impl Display for ArtifactVerifierSubstituteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretWrapper(err) => {
                write!(
                    f,
                    "artifact verifier substitute secret wrapper failed: {err}"
                )
            }
            Self::Declaration(err) => {
                write!(f, "artifact verifier substitute declaration failed: {err}")
            }
            Self::AuthoritySecretMaterialMismatch { actual_material } => write!(
                f,
                "artifact verifier substitute authority secret must be verification_secret, got {}",
                actual_material.name()
            ),
            Self::ZeroInitialVerificationTimestamp => f.write_str(
                "artifact verifier substitute initial_verification_unix_millis must be nonzero",
            ),
            Self::ZeroVerificationTickStep => f.write_str(
                "artifact verifier substitute verification_tick_step_millis must be nonzero",
            ),
            Self::ZeroMinimumTransparencySequence => f.write_str(
                "artifact verifier substitute minimum_transparency_sequence must be nonzero",
            ),
            Self::TrackedExecutionKeyBoundOutOfRange {
                min_keys,
                max_keys,
                actual_keys,
            } => write!(
                f,
                "artifact verifier substitute max_tracked_execution_keys {actual_keys} is outside {min_keys}..={max_keys}"
            ),
            Self::ZeroArtifactDigestInRevocation => f.write_str(
                "artifact verifier substitute refused all-zero artifact digest revocation",
            ),
            Self::NonMonotonicTransparencySequenceFloor {
                current_minimum,
                attempted_minimum,
            } => write!(
                f,
                "artifact verifier substitute refused backward transparency sequence floor {attempted_minimum} below current {current_minimum}"
            ),
            Self::ZeroMintSignerKeyCommitment => f.write_str(
                "artifact verifier substitute refused zero signer key commitment during minting",
            ),
            Self::SignatureBundleLengthOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "artifact verifier substitute signature_bundle_byte_length {actual_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::ProvenancePayloadLengthOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "artifact verifier substitute provenance_payload_byte_length {actual_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::ZeroDerivedProvenanceSeal => f.write_str(
                "artifact verifier substitute refused all-zero derived KMAC256 provenance seal",
            ),
            Self::MintTranscriptOverflow => {
                f.write_str("artifact verifier substitute KMAC256 transcript sizing overflow")
            }
        }
    }
}

impl Error for ArtifactVerifierSubstituteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::Declaration(err) => Some(err),
            Self::AuthoritySecretMaterialMismatch { .. }
            | Self::ZeroInitialVerificationTimestamp
            | Self::ZeroVerificationTickStep
            | Self::ZeroMinimumTransparencySequence
            | Self::TrackedExecutionKeyBoundOutOfRange { .. }
            | Self::ZeroArtifactDigestInRevocation
            | Self::NonMonotonicTransparencySequenceFloor { .. }
            | Self::ZeroMintSignerKeyCommitment
            | Self::SignatureBundleLengthOutOfRange { .. }
            | Self::ProvenancePayloadLengthOutOfRange { .. }
            | Self::ZeroDerivedProvenanceSeal
            | Self::MintTranscriptOverflow => None,
        }
    }
}

impl Display for ArtifactVerifierSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let verifier = self.verifier.name();
        match &self.reason {
            ArtifactVerifierSubstituteMemberReason::VerifierRuntimeUnavailable => {
                write!(f, "{verifier} verifier runtime is unavailable")
            }
            ArtifactVerifierSubstituteMemberReason::ProcessBoundaryDeadlineElapsed => {
                write!(
                    f,
                    "{verifier} process-boundary verification deadline elapsed"
                )
            }
            ArtifactVerifierSubstituteMemberReason::TrackedExecutionKeyCapacityReached {
                max_tracked_execution_keys,
            } => write!(
                f,
                "{verifier} tracked execution-key capacity {max_tracked_execution_keys} reached"
            ),
            ArtifactVerifierSubstituteMemberReason::SlotReceiptDecode(err) => {
                write!(f, "{verifier} input slot receipt decode failed: {err}")
            }
            ArtifactVerifierSubstituteMemberReason::ArtifactBytesExceedPlanCeiling {
                max_artifact_bytes,
                actual_artifact_bytes,
            } => write!(
                f,
                "{verifier} artifact length {actual_artifact_bytes} exceeds max_artifact_bytes {max_artifact_bytes}"
            ),
            ArtifactVerifierSubstituteMemberReason::SignatureBundleBytesExceedPlanCeiling {
                max_signature_bundle_bytes,
                actual_signature_bundle_bytes,
            } => write!(
                f,
                "{verifier} signature bundle length {actual_signature_bundle_bytes} exceeds max_signature_bundle_bytes {max_signature_bundle_bytes}"
            ),
            ArtifactVerifierSubstituteMemberReason::ProvenancePayloadBytesExceedPlanCeiling {
                max_provenance_payload_bytes,
                actual_provenance_payload_bytes,
            } => write!(
                f,
                "{verifier} provenance payload length {actual_provenance_payload_bytes} exceeds max_provenance_payload_bytes {max_provenance_payload_bytes}"
            ),
            ArtifactVerifierSubstituteMemberReason::TargetMatrixMismatch {
                expected_os,
                actual_os,
                expected_arch,
                actual_arch,
                expected_role,
                actual_role,
                expected_channel,
                actual_channel,
            } => write!(
                f,
                "{verifier} target matrix mismatch: expected ({}, {}, {}, {}), got ({}, {}, {}, {})",
                expected_os.name(),
                expected_arch.name(),
                expected_role.name(),
                expected_channel.name(),
                actual_os.name(),
                actual_arch.name(),
                actual_role.name(),
                actual_channel.name(),
            ),
            ArtifactVerifierSubstituteMemberReason::ReleaseVersionFloorRefused {
                installed_floor,
                candidate_version,
                policy,
            } => write!(
                f,
                "{verifier} release version {}.{}.{}+{} refused against floor {}.{}.{}+{} under {}",
                candidate_version.major(),
                candidate_version.minor(),
                candidate_version.patch(),
                candidate_version.build_sequence(),
                installed_floor.major(),
                installed_floor.minor(),
                installed_floor.patch(),
                installed_floor.build_sequence(),
                policy.name(),
            ),
            ArtifactVerifierSubstituteMemberReason::SignerCommitmentMismatch {
                bundle_scheme,
                commitment_scheme,
            } => write!(
                f,
                "{verifier} signer commitment mismatch between bundle scheme {} and commitment scheme {}",
                bundle_scheme.name(),
                commitment_scheme.name(),
            ),
            ArtifactVerifierSubstituteMemberReason::CompatibilitySuiteDigestMismatch => {
                write!(
                    f,
                    "{verifier} provenance compatibility_suite_digest disagrees with compatibility_suite slot"
                )
            }
            ArtifactVerifierSubstituteMemberReason::UntrustedSignerKey { scheme_id } => write!(
                f,
                "{verifier} refused untrusted signer key for scheme {}",
                scheme_id.name()
            ),
            ArtifactVerifierSubstituteMemberReason::SignerRevokedByAuthority { scheme_id } => {
                write!(
                    f,
                    "{verifier} refused authority-revoked signer key for scheme {}",
                    scheme_id.name()
                )
            }
            ArtifactVerifierSubstituteMemberReason::SignerTimestampRefused {
                decision,
                signed_at_unix_millis,
            } => write!(
                f,
                "{verifier} refused signing timestamp {signed_at_unix_millis} ({})",
                decision.name()
            ),
            ArtifactVerifierSubstituteMemberReason::ArtifactDigestRevokedByAuthority => {
                write!(
                    f,
                    "{verifier} refused authority-revoked artifact SHA-512 digest"
                )
            }
            ArtifactVerifierSubstituteMemberReason::ProvenanceSequenceBelowFloor {
                minimum_sequence,
                actual_sequence,
            } => write!(
                f,
                "{verifier} provenance sequence {actual_sequence} is below minimum {minimum_sequence}"
            ),
            ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle => {
                write!(
                    f,
                    "{verifier} refused forged or tampered signed artifact bundle"
                )
            }
            ArtifactVerifierSubstituteMemberReason::ForgedOrMismatchedProvenanceBundle => {
                write!(
                    f,
                    "{verifier} refused forged or mismatched provenance bundle"
                )
            }
            ArtifactVerifierSubstituteMemberReason::VerificationSealEvaluation(err) => {
                write!(f, "{verifier} verification seal evaluation failed: {err}")
            }
            ArtifactVerifierSubstituteMemberReason::AttestationEncoding(err) => {
                write!(f, "{verifier} verified attestation encoding failed: {err}")
            }
            ArtifactVerifierSubstituteMemberReason::SingleUseTicketCommit(err) => {
                write!(f, "{verifier} single-use ticket commit refused: {err}")
            }
            ArtifactVerifierSubstituteMemberReason::VerificationClockOrCounterOverflow => {
                write!(f, "{verifier} verification clock or counter overflow")
            }
        }
    }
}

impl Error for ArtifactVerifierSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.reason {
            ArtifactVerifierSubstituteMemberReason::SlotReceiptDecode(err) => Some(err),
            ArtifactVerifierSubstituteMemberReason::VerificationSealEvaluation(err) => Some(err),
            ArtifactVerifierSubstituteMemberReason::AttestationEncoding(err) => Some(err),
            ArtifactVerifierSubstituteMemberReason::SingleUseTicketCommit(err) => Some(err),
            ArtifactVerifierSubstituteMemberReason::VerifierRuntimeUnavailable
            | ArtifactVerifierSubstituteMemberReason::ProcessBoundaryDeadlineElapsed
            | ArtifactVerifierSubstituteMemberReason::TrackedExecutionKeyCapacityReached {
                ..
            }
            | ArtifactVerifierSubstituteMemberReason::ArtifactBytesExceedPlanCeiling { .. }
            | ArtifactVerifierSubstituteMemberReason::SignatureBundleBytesExceedPlanCeiling {
                ..
            }
            | ArtifactVerifierSubstituteMemberReason::ProvenancePayloadBytesExceedPlanCeiling {
                ..
            }
            | ArtifactVerifierSubstituteMemberReason::TargetMatrixMismatch { .. }
            | ArtifactVerifierSubstituteMemberReason::ReleaseVersionFloorRefused { .. }
            | ArtifactVerifierSubstituteMemberReason::SignerCommitmentMismatch { .. }
            | ArtifactVerifierSubstituteMemberReason::CompatibilitySuiteDigestMismatch
            | ArtifactVerifierSubstituteMemberReason::UntrustedSignerKey { .. }
            | ArtifactVerifierSubstituteMemberReason::SignerRevokedByAuthority { .. }
            | ArtifactVerifierSubstituteMemberReason::SignerTimestampRefused { .. }
            | ArtifactVerifierSubstituteMemberReason::ArtifactDigestRevokedByAuthority
            | ArtifactVerifierSubstituteMemberReason::ProvenanceSequenceBelowFloor { .. }
            | ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle
            | ArtifactVerifierSubstituteMemberReason::ForgedOrMismatchedProvenanceBundle
            | ArtifactVerifierSubstituteMemberReason::VerificationClockOrCounterOverflow => None,
        }
    }
}

impl Display for ArtifactVerifierPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnregisteredOperationalVerifier { verifier } => write!(
                f,
                "port contract operational verifier {} is not registered",
                verifier.name()
            ),
            Self::UnregisteredPreEffectVerifier { verifier } => write!(
                f,
                "port contract pre-effect verifier {} is not registered",
                verifier.name()
            ),
            Self::EmptyCaseGroup { group } => write!(
                f,
                "port contract received an empty mandatory case group {}",
                group.name()
            ),
            Self::HistoricalFixtureDecode { case_index, detail } => write!(
                f,
                "port contract historical rotated-key fixture {case_index} failed decode: {detail}"
            ),
            Self::HistoricalFixtureNotRetiredHistorical { case_index } => write!(
                f,
                "port contract historical rotated-key fixture {case_index} did not evaluate to historical_window_admitted"
            ),
            Self::MissingConflictingFingerprintCase { case_index } => write!(
                f,
                "port contract idempotent_key_replay case {case_index} requires conflicting_fingerprint_case under tracks_seen_execution_keys"
            ),
            Self::UnexpectedConflictingFingerprintCase { case_index } => write!(
                f,
                "port contract idempotent_key_replay case {case_index} supplied conflicting_fingerprint_case under stateless_across_calls"
            ),
            Self::ReplayKeyMismatchInFixture { case_index } => write!(
                f,
                "port contract idempotent_key_replay case {case_index} has inconsistent execution key or fingerprint arrangement"
            ),
            Self::ConsumerObligation(err) => {
                write!(
                    f,
                    "port contract consumer-contract obligation failed: {err}"
                )
            }
            Self::HistoricalKeyProducerObligation(err) => write!(
                f,
                "port contract historical_rotated_key producer obligation failed: {err}"
            ),
            Self::RefusalCaseUnexpectedlySucceeded {
                group,
                case_index,
                output,
            } => write!(
                f,
                "port contract {} case {case_index} unexpectedly succeeded emitting {}",
                group.name(),
                output.output_forms().attestation_form.name()
            ),
            Self::RefusalCaseWrongError {
                group,
                case_index,
                error,
            } => write!(
                f,
                "port contract {} case {case_index} returned wrong error: {error}",
                group.name()
            ),
            Self::ReplayAcceptedCaseFailed {
                case_index,
                is_replay_call,
                error,
            } => write!(
                f,
                "port contract idempotent_key_replay case {case_index} (is_replay_call={is_replay_call}) failed unexpectedly: {error}"
            ),
            Self::ReplayOutputConformanceViolation {
                case_index,
                is_replay_call,
                violation,
            } => write!(
                f,
                "port contract idempotent_key_replay case {case_index} (is_replay_call={is_replay_call}) violated output conformance: {violation}"
            ),
            Self::SingleUseRecoveryViolation {
                group,
                case_index,
                expected_ticket_form,
                recovered_ticket_form,
            } => {
                write!(
                    f,
                    "port contract {} case {case_index} failed single-use ticket recovery: expected ",
                    group.name()
                )?;
                fmt_optional_ticket_form(f, *expected_ticket_form)?;
                f.write_str(", recovered ")?;
                fmt_optional_ticket_form(f, *recovered_ticket_form)
            }
            Self::CounterOverflow => {
                f.write_str("port contract case or recovered-ticket counter overflow")
            }
        }
    }
}

impl Error for ArtifactVerifierPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ConsumerObligation(err) => Some(err),
            Self::HistoricalKeyProducerObligation(err) => Some(err),
            Self::HistoricalFixtureDecode { detail, .. } => Some(detail),
            Self::RefusalCaseWrongError { error, .. }
            | Self::ReplayAcceptedCaseFailed { error, .. } => Some(error),
            Self::ReplayOutputConformanceViolation { violation, .. } => Some(violation),
            Self::UnregisteredOperationalVerifier { .. }
            | Self::UnregisteredPreEffectVerifier { .. }
            | Self::EmptyCaseGroup { .. }
            | Self::HistoricalFixtureNotRetiredHistorical { .. }
            | Self::MissingConflictingFingerprintCase { .. }
            | Self::UnexpectedConflictingFingerprintCase { .. }
            | Self::ReplayKeyMismatchInFixture { .. }
            | Self::RefusalCaseUnexpectedlySucceeded { .. }
            | Self::SingleUseRecoveryViolation { .. }
            | Self::CounterOverflow => None,
        }
    }
}
