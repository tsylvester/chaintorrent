//! Public closed domain, failure-category, `Security.framework` failure-reason, failure-detail, parameter, ticket-split, admission-error, and thread-safe [`AppleNotarizationVerifierError`] surface for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion, ArtifactTargetArchitecture,
    ArtifactTargetOs, ArtifactUpdateChannel, ArtifactVerifierDeclarationError,
    DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement,
    SignedArtifactBundleFormDescriptor, SignerTimestampDecision, SingleUseTicketRequirement,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, SingleUseWrapperError};

/// Internal generic two-arm admission return alias for closed identifiers in [`super`].
pub(super) type InternalErrorAdmissionReturn<T> = Result<T, AppleNotarizationErrorAdmissionError>;

/// Closed domain identifier typing unrecognized-name and invalid-wire-code refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppleNotarizationErrorDomain {
    /// Domain of [`AppleNotarizationErrorDomain`] itself (`"domain"`, `1_u8`).
    Domain,
    /// Domain of [`AppleNotarizationFailureCategory`] (`"failure_category"`, `2_u8`).
    FailureCategory,
    /// Domain of [`SecurityFrameworkFailureReason`] (`"security_framework_failure_reason"`, `3_u8`).
    SecurityFrameworkFailureReason,
}

/// Two-arm boundary admission return type for [`AppleNotarizationErrorDomain`].
pub type AppleNotarizationErrorDomainAdmissionReturn =
    Result<AppleNotarizationErrorDomain, AppleNotarizationErrorAdmissionError>;

/// Closed failure category partitioning all Apple Developer ID and notarization failures into deterministic pre-effect dispositions and safe recovery actions (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-CATEGORY-VALUE-REFUSAL, BRANCH-CATEGORY-PRE-EFFECT-FAILURE
/// // Contract: AppleNotarizationFailureCategory round-trips canonical names and wire codes 1..=6 and maps ValueRefusal vs PreEffectFailure deterministically.
/// // Arrange: AppleNotarizationFailureCategory::NotarizationTrust and AppleNotarizationFailureCategory::HostSecurityFramework.
/// // Act: read name/wire_code, admit via try_from_name/try_from_wire_code, and query pre_effect_disposition, disposition, and recovery_action.
/// // Assert: NotarizationTrust maps to ValueRefusal and FetchAuthenticCompatibleArtifact; HostSecurityFramework maps to PreEffectFailure and VerifyConfigurationAndRetry.
/// use adapter_artifact_verifier_apple_notarization::error::{
///     AppleNotarizationErrorAdmissionError, AppleNotarizationFailureCategory,
/// };
/// use artifact_verifier_port::error::{
///     ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction,
///     PreEffectArtifactVerifierDisposition,
/// };
///
/// // Arrange
/// let trust = AppleNotarizationFailureCategory::NotarizationTrust;
/// let host = AppleNotarizationFailureCategory::HostSecurityFramework;
///
/// // Act
/// let trust_by_name = AppleNotarizationFailureCategory::try_from_name(trust.name())?;
/// let host_by_code = AppleNotarizationFailureCategory::try_from_wire_code(host.wire_code())?;
///
/// // Assert
/// assert_eq!(trust_by_name, trust);
/// assert_eq!(host_by_code, host);
/// assert_eq!(
///     trust.pre_effect_disposition(),
///     PreEffectArtifactVerifierDisposition::ValueRefusal
/// );
/// assert_eq!(trust.disposition(), ArtifactVerifierDisposition::ValueRefusal);
/// assert_eq!(
///     trust.recovery_action(),
///     ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
/// );
/// assert_eq!(
///     host.pre_effect_disposition(),
///     PreEffectArtifactVerifierDisposition::PreEffectFailure
/// );
/// assert_eq!(host.disposition(), ArtifactVerifierDisposition::PreEffectFailure);
/// assert_eq!(
///     host.recovery_action(),
///     ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
/// );
/// # Ok::<(), AppleNotarizationErrorAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppleNotarizationFailureCategory {
    /// Pre-execution digest, ceiling, and malformed-payload refusals (`"artifact_integrity"`, `1_u8`, `SI-04@v2`).
    ArtifactIntegrity,
    /// Host OS, CPU architecture, role, channel, release-floor, and suite compatibility refusals (`"platform_compatibility"`, `2_u8`, `IC-02`).
    PlatformCompatibility,
    /// Signing-key trust, revocation, timestamp, commitment, and rotation-anchor refusals (`"signer_lifecycle"`, `3_u8`, `XA-08@v2`).
    SignerLifecycle,
    /// Apple Developer ID signature, stapled notarization receipt, and ticket-policy refusals (`"notarization_trust"`, `4_u8`, `S30@v2`).
    NotarizationTrust,
    /// Wrapped declaration, idempotency, secret-wrapper, and single-use-wrapper boundary refusals (`"boundary_contract"`, `5_u8`, `XA-04`, `S30@v2`).
    BoundaryContract,
    /// Local macOS `Security.framework` and notarization runtime boundary failures (`"host_security_framework"`, `6_u8`, `XA-04`, `S30@v2`).
    HostSecurityFramework,
}

/// Two-arm boundary admission return type for [`AppleNotarizationFailureCategory`].
pub type AppleNotarizationFailureCategoryAdmissionReturn =
    Result<AppleNotarizationFailureCategory, AppleNotarizationErrorAdmissionError>;

/// Closed repo-owned classification confining macOS `Security.framework` and notarization runtime boundary failures locally (`S30@v2`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecurityFrameworkFailureReason {
    /// macOS `Security.framework` code-signature verification API rejected the call (`"code_signature_api_rejected"`, `1_u8`).
    CodeSignatureApiRejected,
    /// macOS stapled notarization ticket API rejected the call (`"notarization_ticket_api_rejected"`, `2_u8`).
    NotarizationTicketApiRejected,
    /// Host macOS trust evaluation service was unavailable (`"trust_evaluation_unavailable"`, `3_u8`).
    TrustEvaluationUnavailable,
    /// Configured verification deadline elapsed before host evaluation completed (`"verification_deadline_exceeded"`, `4_u8`).
    VerificationDeadlineExceeded,
}

/// Two-arm boundary admission return type for [`SecurityFrameworkFailureReason`].
pub type SecurityFrameworkFailureReasonAdmissionReturn =
    Result<SecurityFrameworkFailureReason, AppleNotarizationErrorAdmissionError>;

/// Closed failure-detail sum confining all Apple Developer ID, stapled notarization, and macOS `Security.framework` errors behind repo-owned types (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppleNotarizationFailureDetail {
    /// Candidate artifact `SHA-512` digest disagreed with the signed bundle (`SI-04@v2`).
    ArtifactSha512DigestMismatch,
    /// Candidate artifact byte length exceeded the admitted ceiling (`SI-04@v2`).
    ArtifactByteLengthExceedsCeiling {
        /// Maximum admitted candidate artifact byte length.
        max_bytes: u64,
        /// Observed candidate artifact byte length.
        actual_bytes: u64,
    },
    /// Raw signature-bundle byte length exceeded the admitted ceiling (`SI-04@v2`).
    SignatureBundleExceedsCeiling {
        /// Maximum admitted signature-bundle byte length.
        max_bytes: usize,
        /// Observed signature-bundle byte length.
        actual_bytes: usize,
    },
    /// Raw stapled notarization ticket byte length exceeded the admitted ceiling (`SI-04@v2`).
    NotarizationTicketExceedsCeiling {
        /// Maximum admitted notarization-ticket byte length.
        max_bytes: usize,
        /// Observed notarization-ticket byte length.
        actual_bytes: usize,
    },
    /// Apple notarized ticket payload failed structural parsing (`SI-04@v2`).
    MalformedAppleNotarizedTicket,
    /// Stapled notarization receipt payload failed structural parsing (`SI-04@v2`).
    MalformedStapledNotarizationReceipt,
    /// Provenance bundle digest disagreed with the signed bundle (`SI-04@v2`).
    ProvenanceBundleDigestMismatch,
    /// Target operating system was not macOS (`IC-02`).
    UnsupportedTargetOs {
        /// Unsupported target operating system observed at verification.
        target_os: ArtifactTargetOs,
    },
    /// Target CPU architecture was not admitted by policy (`IC-02`).
    UnsupportedTargetArchitecture {
        /// Unsupported target CPU architecture observed at verification.
        target_arch: ArtifactTargetArchitecture,
    },
    /// Candidate artifact role disagreed with the plan expectation (`IC-02`).
    ArtifactRoleMismatch {
        /// Expected native artifact role.
        expected_role: NativeArtifactRole,
        /// Observed candidate native artifact role.
        actual_role: NativeArtifactRole,
    },
    /// Candidate update channel disagreed with the plan expectation (`IC-02`).
    UpdateChannelMismatch {
        /// Expected artifact update channel.
        expected_channel: ArtifactUpdateChannel,
        /// Observed candidate artifact update channel.
        actual_channel: ArtifactUpdateChannel,
    },
    /// Candidate release version violated the monotonic downgrade floor (`IC-02`).
    ReleaseVersionDowngradeRefused {
        /// Installed monotonic floor version.
        installed_floor: ArtifactReleaseVersion,
        /// Candidate release version refused by policy.
        candidate_version: ArtifactReleaseVersion,
        /// Downgrade comparison policy enforced.
        policy: DowngradeComparisonPolicy,
    },
    /// Compatibility-suite digest disagreed with the provenance bundle (`IC-02`).
    CompatibilitySuiteDigestMismatch,
    /// Signing key matched no trusted signer rule (`XA-08@v2`).
    UntrustedSignerKey,
    /// Signing key is unconditionally revoked (`XA-08@v2`).
    SignerKeyRevoked,
    /// Signature timestamp failed signing-key lifecycle window evaluation (`XA-08@v2`).
    SignerTimestampRejected {
        /// Closed signing-timestamp refusal decision.
        decision: SignerTimestampDecision,
    },
    /// Bundle signer commitment disagreed with the handshake key-commitment slot (`XA-08@v2`).
    SignerCommitmentMismatch,
    /// Optional post-quantum rotation-anchor requirement was not satisfied (`XA-08@v2`).
    RotationAnchorPolicyUnsatisfied {
        /// Required post-quantum rotation-anchor policy.
        required_policy: RotationAnchorRequirement,
    },
    /// Received signed-artifact bundle form descriptor was not `AppleNotarizedTicket` (`S30@v2`).
    UnexpectedSignedBundleForm {
        /// Observed signed-artifact bundle form descriptor.
        actual_form: SignedArtifactBundleFormDescriptor,
    },
    /// Received provenance form descriptor was not `StapledNotarizationReceipt` (`S30@v2`).
    UnexpectedProvenanceForm {
        /// Observed artifact provenance form descriptor.
        actual_form: ArtifactProvenanceFormDescriptor,
    },
    /// Apple Developer ID cryptographic signature verification failed (`S30@v2`).
    DeveloperIdSignatureInvalid,
    /// Apple stapled notarization ticket verification failed (`S30@v2`).
    StapledNotarizationTicketInvalid,
    /// Optional single-use authorization-ticket policy requirement was not satisfied (`S30@v2`).
    SingleUseTicketPolicyUnsatisfied {
        /// Required single-use authorization-ticket policy.
        required_policy: SingleUseTicketRequirement,
    },
    /// Wrapped declaration boundary error from [`artifact_verifier_port::declaration`] (`XA-04`, `S30@v2`).
    DeclarationBoundary(ArtifactVerifierDeclarationError),
    /// Wrapped idempotency primitive boundary error from [`boundary_wrappers::idempotency_primitives`] (`XA-04`, `S30@v2`).
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Wrapped secret-wrapper boundary error from [`boundary_wrappers::secret_wrapper`] (`XA-04`, `S30@v2`).
    SecretWrapper(SecretWrapperError),
    /// Wrapped single-use-wrapper boundary error from [`boundary_wrappers::single_use_wrapper`] (`XA-04`, `S30@v2`).
    SingleUseWrapper(SingleUseWrapperError),
    /// Local macOS `Security.framework` or notarization runtime boundary failure confined to closed reason and optional numeric `OSStatus` (`XA-04`, `S30@v2`).
    SecurityFrameworkBoundary {
        /// Closed local `Security.framework` runtime failure classification.
        reason: SecurityFrameworkFailureReason,
        /// Optional numeric macOS `OSStatus` error code.
        os_status: Option<i32>,
    },
}

/// Parameter struct accepted infallibly by [`AppleNotarizationVerifierError::from_detail`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct AppleNotarizationVerifierErrorParams {
    /// Closed local failure detail.
    pub detail: AppleNotarizationFailureDetail,
    /// Optional unconsumed move-only single-use authorization ticket recovered prior to effect.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Uniquely owned move-only thread-safe adapter member error for `adapter-artifact-verifier-apple-notarization` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-ERROR-CONSTRUCT-WITH-TICKET, BRANCH-LIFT-TO-FAMILY-ERROR-WITH-TICKET, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-LOCAL-AND-ADMISSION
/// // Contract: AppleNotarizationVerifierError holds a move-only SingleUseWrapper ticket, formats secret-free diagnostics, and lifts infallibly into ArtifactVerifierError with intact reference downcasting and ticket recovery.
/// // Arrange: DeveloperIdSignatureInvalid paired with an Unscoped VerificationSecret SingleUseWrapper carrying ASCII marker "RAW_APPLE_SECRET".
/// // Act: construct via from_detail, format Display, lift via into_artifact_verifier_error, downcast the member source, and recover the unconsumed ticket.
/// // Assert: Display omits raw secret bytes, downcast recovers the ticket-free AppleNotarizationVerifierError, and ticket recovery returns Some(ticket).
/// use adapter_artifact_verifier_apple_notarization::declaration::APPLE_NOTARIZATION_VERIFIER_IDENTIFIER;
/// use adapter_artifact_verifier_apple_notarization::error::{
///     AppleNotarizationFailureDetail, AppleNotarizationVerifierError,
///     AppleNotarizationVerifierErrorParams,
/// };
/// use artifact_verifier_port::error::{
///     ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction,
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
///     secret_bytes: b"RAW_APPLE_SECRET".to_vec(),
/// })?;
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
///     material: SingleUseMaterial::Secret(secret),
/// })?;
///
/// // Act
/// let error = AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
///     detail: AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
///     unconsumed_single_use_ticket: Some(ticket),
/// });
/// let display = format!("{error}");
/// let family_error = error.into_artifact_verifier_error();
/// let split = family_error.split_unconsumed_single_use_ticket();
/// let downcast = split
///     .error_without_ticket
///     .downcast_member_source_ref::<AppleNotarizationVerifierError>();
///
/// // Assert
/// assert!(!display.contains("RAW_APPLE_SECRET"));
/// assert_eq!(
///     split.error_without_ticket.verifier(),
///     Some(APPLE_NOTARIZATION_VERIFIER_IDENTIFIER)
/// );
/// assert_eq!(
///     split.error_without_ticket.disposition(),
///     ArtifactVerifierDisposition::ValueRefusal
/// );
/// assert_eq!(
///     split.error_without_ticket.recovery_action(),
///     ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
/// );
/// assert_eq!(
///     downcast,
///     Some(&AppleNotarizationVerifierError::without_ticket(
///         AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid
///     ))
/// );
/// assert!(split.unconsumed_single_use_ticket.is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AppleNotarizationVerifierError {
    pub(super) detail: AppleNotarizationFailureDetail,
    pub(super) unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Result of [`AppleNotarizationVerifierError::split_unconsumed_single_use_ticket`], separating any moved-out [`SingleUseWrapper`] from the intact ticket-free [`AppleNotarizationVerifierError`].
#[derive(Debug)]
pub struct AppleNotarizationVerifierErrorTicketSplit {
    /// Intact [`AppleNotarizationVerifierError`] retaining `detail` with `unconsumed_single_use_ticket: None`.
    pub error_without_ticket: AppleNotarizationVerifierError,
    /// Unconsumed [`SingleUseWrapper`] moved out by value when present.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Typed boundary admission error refusing unrecognized closed-identifier spellings and invalid `u8` wire codes across [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppleNotarizationErrorAdmissionError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedIdentifierName {
        /// Closed domain whose spelling table rejected `unrecognized_name`.
        domain: AppleNotarizationErrorDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no declared nonzero code in `domain`.
    InvalidWireCode {
        /// Closed domain whose wire-code table rejected `wire_code`.
        domain: AppleNotarizationErrorDomain,
        /// Unrecognized `u8` wire code (including reserved `0_u8`).
        wire_code: u8,
    },
}
