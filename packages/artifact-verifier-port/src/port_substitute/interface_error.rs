//! Public substitute lifecycle/minting error and concrete-independent opaque member-source error types for [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::call::ArtifactVerifierInputDecodeFailure;
use crate::declaration::{
    ArtifactReleaseVersion, ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier, DowngradeComparisonPolicy,
    NativeArtifactRole, SignerTimestampDecision,
};

/// Secret-free owned error returned by [`super::InMemoryArtifactVerifierPortSubstitute`] construction, state transitions, and fixture minting (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactVerifierSubstituteError {
    /// Upstream `SecretWrapper` refusal surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream `ArtifactVerifierDeclarationError` refusal surfaced unchanged.
    Declaration(ArtifactVerifierDeclarationError),
    /// Constructor `authority_secret` carried a [`SecretMaterialKind`] other than `VerificationSecret`.
    AuthoritySecretMaterialMismatch {
        /// Actual [`SecretMaterialKind`] found on `authority_secret`.
        actual_material: SecretMaterialKind,
    },
    /// Constructor `initial_verification_unix_millis` was zero.
    ZeroInitialVerificationTimestamp,
    /// Constructor `verification_tick_step_millis` was zero.
    ZeroVerificationTickStep,
    /// Constructor or transition `minimum_transparency_sequence` was zero.
    ZeroMinimumTransparencySequence,
    /// Constructor `max_tracked_execution_keys` lay outside `MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS..=MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS`.
    TrackedExecutionKeyBoundOutOfRange {
        /// Inclusive lower bound (`MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS`).
        min_keys: usize,
        /// Inclusive upper bound (`MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS`).
        max_keys: usize,
        /// Presented key-table capacity.
        actual_keys: usize,
    },
    /// All-zero `64`-byte artifact digest was supplied for authority revocation.
    ZeroArtifactDigestInRevocation,
    /// Transition attempted to decrease `minimum_transparency_sequence` below `current_minimum`.
    NonMonotonicTransparencySequenceFloor {
        /// Current authoritative minimum transparency sequence.
        current_minimum: u64,
        /// Attempted lower minimum sequence.
        attempted_minimum: u64,
    },
    /// Minting received an all-zero `64`-byte `signer_key_commitment`.
    ZeroMintSignerKeyCommitment,
    /// Minting received a `signature_bundle_byte_length` outside `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`.
    SignatureBundleLengthOutOfRange {
        /// Inclusive lower byte bound.
        min_bytes: usize,
        /// Inclusive upper byte bound.
        max_bytes: usize,
        /// Presented byte length.
        actual_bytes: usize,
    },
    /// Minting received a `provenance_payload_byte_length` outside `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`.
    ProvenancePayloadLengthOutOfRange {
        /// Inclusive lower byte bound.
        min_bytes: usize,
        /// Inclusive upper byte bound.
        max_bytes: usize,
        /// Presented byte length.
        actual_bytes: usize,
    },
    /// Derived `64`-byte `KMAC256` provenance seal equaled `[0_u8; BYTES64_IDENTIFIER_BYTES]`.
    ZeroDerivedProvenanceSeal,
    /// Checked `u32::try_from` or `usize::checked_add` transcript sizing overflowed during minting or verification sealing.
    MintTranscriptOverflow,
}

/// Concrete-independent substitute member refusal reason carried inside [`ArtifactVerifierSubstituteMemberError`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactVerifierSubstituteMemberReason {
    /// Outer-edge refusal: simulated host verifier runtime is unavailable.
    VerifierRuntimeUnavailable,
    /// Outer-edge refusal: simulated process-boundary verification deadline elapsed.
    ProcessBoundaryDeadlineElapsed,
    /// Tracked execution-key table reached `max_tracked_execution_keys` before inserting a new key.
    TrackedExecutionKeyCapacityReached {
        /// Configured tracked execution-key capacity ceiling.
        max_tracked_execution_keys: usize,
    },
    /// Required or present optional input slot failed canonical receipt decoding.
    SlotReceiptDecode(ArtifactVerifierInputDecodeFailure),
    /// Candidate binary byte length exceeded `plan_params.max_artifact_bytes()`.
    ArtifactBytesExceedPlanCeiling {
        /// Stage pre-parse artifact ceiling in bytes.
        max_artifact_bytes: u64,
        /// Presented candidate binary length in bytes.
        actual_artifact_bytes: u64,
    },
    /// Signature bundle payload length exceeded `plan_params.max_signature_bundle_bytes()`.
    SignatureBundleBytesExceedPlanCeiling {
        /// Stage pre-parse signature-bundle ceiling in bytes.
        max_signature_bundle_bytes: usize,
        /// Presented signature-bundle payload length in bytes.
        actual_signature_bundle_bytes: usize,
    },
    /// Provenance payload length exceeded `plan_params.max_provenance_payload_bytes()`.
    ProvenancePayloadBytesExceedPlanCeiling {
        /// Stage pre-parse provenance-payload ceiling in bytes.
        max_provenance_payload_bytes: usize,
        /// Presented provenance payload length in bytes.
        actual_provenance_payload_bytes: usize,
    },
    /// Candidate bundle OS, CPU architecture, role, or update channel disagreed with `plan_params`.
    TargetMatrixMismatch {
        /// Expected host operating system.
        expected_os: ArtifactTargetOs,
        /// Actual bundle host operating system.
        actual_os: ArtifactTargetOs,
        /// Expected host CPU architecture.
        expected_arch: ArtifactTargetArchitecture,
        /// Actual bundle host CPU architecture.
        actual_arch: ArtifactTargetArchitecture,
        /// Expected native artifact role.
        expected_role: NativeArtifactRole,
        /// Actual bundle native artifact role.
        actual_role: NativeArtifactRole,
        /// Expected update channel.
        expected_channel: ArtifactUpdateChannel,
        /// Actual bundle update channel.
        actual_channel: ArtifactUpdateChannel,
    },
    /// Candidate release version violated `installed_floor` under `policy` (`IC-02`).
    ReleaseVersionFloorRefused {
        /// Installed baseline release-version floor.
        installed_floor: ArtifactReleaseVersion,
        /// Refused candidate release version.
        candidate_version: ArtifactReleaseVersion,
        /// Applied downgrade comparison policy.
        policy: DowngradeComparisonPolicy,
    },
    /// Bundle signer scheme or key commitment disagreed with `signer_key_commitment` slot.
    SignerCommitmentMismatch {
        /// Signature scheme decoded from `signed_bundle`.
        bundle_scheme: SignatureSchemeId,
        /// Signature scheme decoded from `signer_key_commitment`.
        commitment_scheme: SignatureSchemeId,
    },
    /// Provenance `compatibility_suite_digest` disagreed with `compatibility_suite` slot bytes.
    CompatibilitySuiteDigestMismatch,
    /// Bundle signer key was absent from `plan_params.trusted_signers()`.
    UntrustedSignerKey {
        /// Signature scheme of the untrusted signer key.
        scheme_id: SignatureSchemeId,
    },
    /// Trusted signer key was revoked at the authority layer (`XA-08`).
    SignerRevokedByAuthority {
        /// Signature scheme of the authority-revoked signer key.
        scheme_id: SignatureSchemeId,
    },
    /// Signer key lifecycle rule refused `signed_at_unix_millis` (`XA-08`).
    SignerTimestampRefused {
        /// Refused lifecycle evaluation decision.
        decision: SignerTimestampDecision,
        /// Candidate signing timestamp in Unix milliseconds.
        signed_at_unix_millis: u64,
    },
    /// Candidate artifact `SHA-512` digest was revoked at the authority layer (`SI-04`, `XA-08`).
    ArtifactDigestRevokedByAuthority,
    /// Provenance transparency-log or ticket sequence fell below `minimum_transparency_sequence`.
    ProvenanceSequenceBelowFloor {
        /// Authoritative minimum transparency sequence floor.
        minimum_sequence: u64,
        /// Presented provenance sequence number.
        actual_sequence: u64,
    },
    /// `KMAC256` signature-bundle seal mismatch indicating forged or tampered bundle (`SI-04`).
    ForgedSignatureBundle,
    /// `KMAC256` provenance-payload or `512`-bit provenance-seal mismatch indicating forged or mismatched provenance (`SI-04`).
    ForgedOrMismatchedProvenanceBundle,
    /// Internal `KMAC256` verification seal evaluation failed prior to emission.
    VerificationSealEvaluation(ArtifactVerifierSubstituteError),
    /// `VerifiedArtifactAttestation::try_new` refused the derived attestation view.
    AttestationEncoding(ArtifactVerifierDeclarationError),
    /// `SingleUseWrapper::commit` refused consumption under `OutputEmission`.
    SingleUseTicketCommit(SingleUseWrapperError),
    /// Checked `u64::checked_add` clock or verified-call counter overflow occurred ahead of emission.
    VerificationClockOrCounterOverflow,
}

/// Constructor parameters for [`ArtifactVerifierSubstituteMemberError::new`] (`S30`, `XA-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierSubstituteMemberErrorParams {
    /// Verifier member identifier owning the refusal.
    pub verifier: ArtifactVerifierIdentifier,
    /// Structured secret-free refusal reason.
    pub reason: ArtifactVerifierSubstituteMemberReason,
}

/// Concrete-independent substitute member error carried as opaque `MemberSource` inside [`crate::error::ArtifactVerifierError`] and recoverable by reference via `downcast_member_source_ref` (`S30`, `XA-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierSubstituteMemberError {
    pub(super) verifier: ArtifactVerifierIdentifier,
    pub(super) reason: ArtifactVerifierSubstituteMemberReason,
}
