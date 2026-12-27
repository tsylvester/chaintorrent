//! Public closed defect identifiers, member error detail enum, constructor and split parameter structs, and uniquely owned thread-safe [`SigstoreVerifierError`] surface for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactReleaseVersion, ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierDeclarationError, NativeArtifactRole, SignerTimestampDecision,
    SigningKeyLifecycleState,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperError,
};

/// Closed vendor-confining parse and structural defect identifier for untrusted `cosign` bundles (`SI-04@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, S30@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-DEFECT-SPELLING-AND-WIRE-CODE
/// // Contract: CosignBundleDefect::ALL is in strictly ascending Ord and nonzero wire_code 1..=5 order with canonical snake-case names.
/// // Arrange: CosignBundleDefect::ALL.
/// // Act: read name() and wire_code() across all variants and collect into a BTreeSet.
/// // Assert: BTreeSet iteration matches ALL, wire codes are 1..=5, and Display matches name().
/// use std::collections::BTreeSet;
/// use adapter_artifact_verifier_sigstore::error::CosignBundleDefect;
///
/// // Arrange
/// let all = CosignBundleDefect::ALL;
///
/// // Act
/// let ordered: Vec<CosignBundleDefect> = all.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let codes: Vec<u8> = all.into_iter().map(CosignBundleDefect::wire_code).collect();
///
/// // Assert
/// assert_eq!(ordered, all);
/// assert_eq!(codes, vec![1, 2, 3, 4, 5]);
/// assert_eq!(CosignBundleDefect::EmptyPayload.name(), "empty_payload");
/// assert_eq!(CosignBundleDefect::InvalidCertificateChain.to_string(), "invalid_certificate_chain");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CosignBundleDefect {
    /// Raw `cosign` bundle payload was empty (`"empty_payload"`, `1_u8`).
    EmptyPayload,
    /// Raw `cosign` bundle JSON was syntactically or structurally invalid (`"invalid_json_structure"`, `2_u8`).
    InvalidJsonStructure,
    /// Parsed `cosign` bundle omitted its required signature field (`"missing_signature_field"`, `3_u8`).
    MissingSignatureField,
    /// Parsed `cosign` bundle declared an unsupported media type (`"unsupported_media_type"`, `4_u8`).
    UnsupportedMediaType,
    /// Parsed `cosign` bundle carried an invalid certificate chain (`"invalid_certificate_chain"`, `5_u8`).
    InvalidCertificateChain,
}

/// Closed vendor-confining parse and Merkle inclusion defect identifier for untrusted Rekor transparency-log attestations (`SI-04@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, S30@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-DEFECT-SPELLING-AND-WIRE-CODE
/// // Contract: RekorAttestationDefect::ALL is in strictly ascending Ord and nonzero wire_code 1..=5 order with canonical snake-case names.
/// // Arrange: RekorAttestationDefect::ALL.
/// // Act: read name() and wire_code() across all variants and collect into a BTreeSet.
/// // Assert: BTreeSet iteration matches ALL, wire codes are 1..=5, and Display matches name().
/// use std::collections::BTreeSet;
/// use adapter_artifact_verifier_sigstore::error::RekorAttestationDefect;
///
/// // Arrange
/// let all = RekorAttestationDefect::ALL;
///
/// // Act
/// let ordered: Vec<RekorAttestationDefect> = all.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let codes: Vec<u8> = all.into_iter().map(RekorAttestationDefect::wire_code).collect();
///
/// // Assert
/// assert_eq!(ordered, all);
/// assert_eq!(codes, vec![1, 2, 3, 4, 5]);
/// assert_eq!(RekorAttestationDefect::EmptyLogProof.name(), "empty_log_proof");
/// assert_eq!(RekorAttestationDefect::LogIndexMismatch.to_string(), "log_index_mismatch");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RekorAttestationDefect {
    /// Raw Rekor transparency-log proof payload was empty (`"empty_log_proof"`, `1_u8`).
    EmptyLogProof,
    /// Rekor signed checkpoint header or body was malformed (`"malformed_checkpoint"`, `2_u8`).
    MalformedCheckpoint,
    /// Rekor Merkle inclusion proof path failed structural or root validation (`"invalid_inclusion_path"`, `3_u8`).
    InvalidInclusionPath,
    /// Rekor checkpoint signature did not verify against the trusted log key (`"checkpoint_signature_mismatch"`, `4_u8`).
    CheckpointSignatureMismatch,
    /// Rekor entry log index disagreed with the declared provenance sequence (`"log_index_mismatch"`, `5_u8`).
    LogIndexMismatch,
}

/// Closed secret-free member error detail enum for `adapter-artifact-verifier-sigstore` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigstoreVerifierErrorKind {
    /// Candidate artifact byte length exceeded the configured pre-parse ceiling (`SI-04@v2`).
    ArtifactSizeCeilingExceeded {
        /// Presented candidate artifact byte length.
        actual_bytes: u64,
        /// Inclusive maximum permitted artifact byte length.
        max_bytes: u64,
    },
    /// Raw `cosign` signature bundle byte length exceeded the configured pre-parse ceiling (`SI-04@v2`).
    BundleSizeCeilingExceeded {
        /// Presented signature bundle byte length.
        actual_bytes: usize,
        /// Inclusive maximum permitted signature bundle byte length.
        max_bytes: usize,
    },
    /// Raw Rekor provenance payload byte length exceeded the configured pre-parse ceiling (`SI-04@v2`).
    ProvenanceSizeCeilingExceeded {
        /// Presented provenance payload byte length.
        actual_bytes: usize,
        /// Inclusive maximum permitted provenance payload byte length.
        max_bytes: usize,
    },
    /// Computed artifact `SHA-512` digest disagreed with the signed bundle digest (`SI-04@v2`).
    ArtifactDigestMismatch,
    /// Computed signed-bundle digest disagreed with the Rekor provenance bundle digest (`SI-04@v2`).
    BundleDigestMismatch,
    /// Compatibility-suite digest disagreed between the provenance bundle and the input slot (`SI-04@v2`).
    CompatibilitySuiteDigestMismatch,
    /// Untrusted `cosign` bundle failed local vendor-confining parse or structure validation (`SI-04@v2`, `S30@v2`).
    MalformedCosignBundle {
        /// Closed `cosign` bundle defect classification.
        detail: CosignBundleDefect,
    },
    /// Untrusted Rekor transparency-log attestation failed local vendor-confining proof validation (`SI-04@v2`, `S30@v2`).
    MalformedRekorAttestation {
        /// Closed Rekor attestation defect classification.
        detail: RekorAttestationDefect,
    },
    /// Cryptographic `cosign` signature verification failed (`SI-04@v2`).
    CosignSignatureVerificationFailed,
    /// Target host operating system was refused by Sigstore verifier policy (`IC-02`).
    UnsupportedTargetOs {
        /// Refused target host operating system.
        target_os: ArtifactTargetOs,
    },
    /// Target host CPU architecture disagreed with the expected architecture (`IC-02`).
    TargetArchitectureMismatch {
        /// Expected host CPU architecture.
        expected_arch: ArtifactTargetArchitecture,
        /// Presented artifact target CPU architecture.
        actual_arch: ArtifactTargetArchitecture,
    },
    /// Native artifact role disagreed with the expected role (`IC-02`).
    ArtifactRoleMismatch {
        /// Expected native artifact role.
        expected_role: NativeArtifactRole,
        /// Presented artifact role.
        actual_role: NativeArtifactRole,
    },
    /// Update channel disagreed with the expected channel (`IC-02`).
    UpdateChannelMismatch {
        /// Expected update channel.
        expected_channel: ArtifactUpdateChannel,
        /// Presented artifact update channel.
        actual_channel: ArtifactUpdateChannel,
    },
    /// Candidate release version violated the monotonic installed release-version floor (`IC-02`).
    ReleaseVersionDowngradeRefused {
        /// Installed minimum release-version floor.
        installed_floor: ArtifactReleaseVersion,
        /// Refused candidate release version.
        candidate_version: ArtifactReleaseVersion,
    },
    /// Signer key commitment was absent from the trusted signer store (`XA-08@v2`).
    UntrustedSignerCommitment,
    /// Signing-key lifecycle state or signature timestamp failed trust-window or revocation rules (`XA-08@v2`).
    SignerLifecycleRefused {
        /// Lifecycle state of the matched signing key.
        lifecycle_state: SigningKeyLifecycleState,
        /// Closed timestamp evaluation decision explaining the refusal.
        timestamp_decision: SignerTimestampDecision,
    },
    /// Optional post-quantum rotation-anchor slot violated the configured rotation-anchor policy (`XA-08@v2`).
    RotationAnchorPolicyRefused,
    /// Optional single-use authorization ticket violated the configured ticket policy (`XA-04`, `S30@v2`).
    SingleUseTicketPolicyRefused {
        /// Observed optional secret-free single-use form descriptor.
        received_form: Option<SingleUseFormDescriptor>,
    },
    /// Upstream `artifact-verifier-port` declaration or receipt refusal surfaced unchanged (`S30@v2`).
    PortDeclarationRefusal(ArtifactVerifierDeclarationError),
    /// Stage plan parameters exceeded validated Sigstore operational bounds (`XA-04`, `S30@v2`).
    PlanBoundsExceeded,
    /// Bounded pre-execution verification call exceeded its configured deadline (`XA-04`, `S30@v2`).
    VerificationDeadlineExceeded {
        /// Configured bounded deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Underlying `SingleUseWrapper` operation failed prior to artifact activation (`XA-04`, `S30@v2`).
    SingleUseWrapperFailure(SingleUseWrapperError),
    /// Underlying `IdempotencyPrimitiveError` failure occurred prior to artifact activation (`XA-04`, `S30@v2`).
    IdempotencyPrimitiveFailure(IdempotencyPrimitiveError),
    /// Underlying `SecretWrapperError` failure occurred prior to artifact activation (`XA-04`, `S30@v2`).
    SecretWrapperFailure(SecretWrapperError),
}

/// Infallible constructor parameters for [`SigstoreVerifierError::from_kind`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SigstoreVerifierErrorParams {
    /// Closed secret-free Sigstore member error detail.
    pub kind: SigstoreVerifierErrorKind,
    /// Optional unconsumed move-only single-use verification ticket recovered prior to irreversible effect.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Result of [`SigstoreVerifierError::split_unconsumed_single_use_ticket`], separating any moved-out [`SingleUseWrapper`] from the intact [`SigstoreVerifierError`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SigstoreVerifierErrorTicketSplit {
    /// Intact [`SigstoreVerifierError`] retaining `kind` with `unconsumed_single_use_ticket: None`.
    pub error_without_ticket: SigstoreVerifierError,
    /// Unconsumed [`SingleUseWrapper`] moved out by value when present.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Uniquely owned thread-safe move-only member error for `adapter-artifact-verifier-sigstore` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, XA-04, S30@v2, BRANCH-KIND-DISPOSITION-VALUE-REFUSAL, BRANCH-FROM-KIND-CONSTRUCT, BRANCH-INSPECT-VALUE-REFUSAL, BRANCH-LIFT-VALUE-REFUSAL-WITH-OR-WITHOUT-TICKET, BRANCH-DIAGNOSTICS-AND-SOURCE-DIRECT-SIGSTORE
/// // Contract: SigstoreVerifierError lifts infallibly into ArtifactVerifierError while preserving by-reference downcasting, secret-free Display, and by-move SingleUseWrapper recovery.
/// // Arrange: a CosignSignatureVerificationFailed kind paired with a VerificationSecret SingleUseWrapper.
/// // Act: construct SigstoreVerifierError::from_kind, format Display, lift into ArtifactVerifierError, downcast the member source, and extract the ticket.
/// // Assert: Display omits secret bytes, downcast recovers &SigstoreVerifierError with CosignSignatureVerificationFailed, recovery_action is FetchAuthenticCompatibleArtifact, and the ticket is recovered by move.
/// use adapter_artifact_verifier_sigstore::declaration::SIGSTORE_VERIFIER_IDENTIFIER;
/// use adapter_artifact_verifier_sigstore::error::{
///     SigstoreVerifierError, SigstoreVerifierErrorKind, SigstoreVerifierErrorParams,
/// };
/// use artifact_verifier_port::error::{
///     ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::VerificationSecret {
///     declared_byte_length: 16,
/// };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: b"SIGSTORE_TICKET!".to_vec(),
/// })?;
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
///     material: SingleUseMaterial::Secret(secret),
/// })?;
/// let member_error = SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
///     kind: SigstoreVerifierErrorKind::CosignSignatureVerificationFailed,
///     unconsumed_single_use_ticket: Some(ticket),
/// });
///
/// // Act
/// let rendered = format!("{member_error}");
/// let lifted: ArtifactVerifierError = member_error.into();
/// let split = lifted.split_unconsumed_single_use_ticket();
/// let downcast = split
///     .error_without_ticket
///     .downcast_member_source_ref::<SigstoreVerifierError>();
///
/// // Assert
/// assert!(!rendered.contains("SIGSTORE_TICKET!"));
/// assert_eq!(
///     split.error_without_ticket.disposition(),
///     ArtifactVerifierDisposition::ValueRefusal
/// );
/// assert_eq!(
///     split.error_without_ticket.verifier(),
///     Some(SIGSTORE_VERIFIER_IDENTIFIER)
/// );
/// assert_eq!(
///     split.error_without_ticket.recovery_action(),
///     ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
/// );
/// assert_eq!(
///     downcast.map(SigstoreVerifierError::kind),
///     Some(&SigstoreVerifierErrorKind::CosignSignatureVerificationFailed)
/// );
/// assert!(split.unconsumed_single_use_ticket.is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SigstoreVerifierError {
    pub(super) kind: SigstoreVerifierErrorKind,
    pub(super) unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}
