//! Public closed Authenticode diagnostic detail enums, secret-free failure sum, move-only constructor payload, ticket-split envelope, and uniquely owned thread-safe [`AuthenticodeVerifierError`] surface for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactReleaseVersion, ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclarationError, ArtifactVerifierInputSlot,
    DowngradeComparisonPolicy, NativeArtifactRole, SignerTimestampDecision,
    SigningKeyLifecycleState,
};
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, SingleUseWrapperError};

use crate::declaration::AuthenticodeDeclarationPolicyViolation;

/// Closed diagnostic detail classifying PKCS#7 `SignedData` and `SpcIndirectDataContent` cryptographic refusals (`SI-04@v2`, `S30@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthenticodeCryptoDetail {
    /// PKCS#7 `SignedData` or `SpcIndirectDataContent` DER container failed structural parsing (`"malformed_pkcs7_container"`, `1_u8`).
    MalformedPkcs7Container,
    /// PKCS#7 signer info declared an unsupported or disallowed digest algorithm (`"unsupported_digest_algorithm"`, `2_u8`).
    UnsupportedDigestAlgorithm,
    /// Cryptographic signature over `SpcIndirectDataContent` or authenticated attributes failed verification (`"invalid_cryptographic_signature"`, `3_u8`).
    InvalidCryptographicSignature,
    /// Signer certificate chain failed path construction or root trust anchor validation (`"certificate_chain_untrusted"`, `4_u8`).
    CertificateChainUntrusted,
    /// Leaf code-signing certificate lacked the required Authenticode `id-kp-codeSigning` Extended Key Usage (`"code_signing_eku_absent"`, `5_u8`).
    CodeSigningEkuAbsent,
}

/// Closed diagnostic detail classifying RFC 3161 / Authenticode countersignature timestamp refusals (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthenticodeTimestampDetail {
    /// Required RFC 3161 or Authenticode countersignature attribute was absent (`"missing_countersignature"`, `1_u8`).
    MissingCountersignature,
    /// RFC 3161 `TimeStampToken` failed ASN.1/DER structure or signature parsing (`"malformed_rfc3161_token"`, `2_u8`).
    MalformedRfc3161Token,
    /// RFC 3161 `MessageImprint` digest disagreed with the signed Authenticode signature bytes (`"imprint_digest_mismatch"`, `3_u8`).
    ImprintDigestMismatch,
    /// Timestamping authority certificate chain was untrusted or lacked `id-kp-timeStamping` EKU (`"untrusted_timestamp_authority"`, `4_u8`).
    UntrustedTimestampAuthority,
}

/// Closed diagnostic detail classifying definitive `WinVerifyTrust` refusal categories without leaking Win32 vendor types (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthenticodeTrustDetail {
    /// Candidate Windows PE/installer binary carried no Authenticode signature (`"no_signature_present"`, `1_u8`).
    NoSignaturePresent,
    /// `WinVerifyTrust` refused the subject signer as untrusted under host trust policy (`"subject_not_trusted"`, `2_u8`).
    SubjectNotTrusted,
    /// Signer certificate was expired or not yet valid outside an admitted countersigned historical window (`"certificate_expired_or_not_yet_valid"`, `3_u8`).
    CertificateExpiredOrNotYetValid,
    /// Signer or chain certificate was explicitly revoked (`"certificate_revoked"`, `4_u8`).
    CertificateRevoked,
    /// Computed PE Authenticode digest disagreed with the embedded `SpcIndirectDataContent` digest (`"bad_digest"`, `5_u8`).
    BadDigest,
}

/// Secret-free uniquely owned failure cause sum for `adapter-artifact-verifier-authenticode` (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthenticodeVerifierFailure {
    /// Plan parameters violated `AuthenticodeVerifierDeclaration::check_plan_params` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    DeclarationPolicyViolation(AuthenticodeDeclarationPolicyViolation),
    /// Bundle, provenance, attestation, or execution-context receipt decode or framing failed in [`artifact_verifier_port::declaration`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    DeclarationReceiptInvalid(ArtifactVerifierDeclarationError),
    /// Single-use verification ticket failed receipt inspection or commit validation in [`boundary_wrappers::single_use_wrapper`] (`SI-04@v2`, `XA-04`).
    SingleUseTicketRefused(SingleUseWrapperError),
    /// Signed PE/installer target OS or CPU architecture disagreed with `ArtifactVerifierPlanParams` (`IC-02`, `S30@v2`).
    TargetPlatformMismatch {
        /// Expected host target OS from plan parameters.
        expected_os: ArtifactTargetOs,
        /// Actual host target OS carried on the signed bundle.
        actual_os: ArtifactTargetOs,
        /// Expected host CPU architecture from plan parameters.
        expected_arch: ArtifactTargetArchitecture,
        /// Actual host CPU architecture carried on the signed bundle.
        actual_arch: ArtifactTargetArchitecture,
    },
    /// Signed bundle role or update channel disagreed with `ArtifactVerifierPlanParams` (`SI-04@v2`, `IC-02`, `XA-08@v2`).
    ArtifactRoleOrChannelMismatch {
        /// Expected native artifact role from plan parameters.
        expected_role: NativeArtifactRole,
        /// Actual native artifact role carried on the signed bundle.
        actual_role: NativeArtifactRole,
        /// Expected update channel from plan parameters.
        expected_channel: ArtifactUpdateChannel,
        /// Actual update channel carried on the signed bundle.
        actual_channel: ArtifactUpdateChannel,
    },
    /// Candidate release version violated the monotonic downgrade floor under `policy` (`IC-02`).
    DowngradeRefused {
        /// Candidate release version presented by the signed bundle.
        candidate_version: ArtifactReleaseVersion,
        /// Installed minimum version floor required by plan policy.
        floor_version: ArtifactReleaseVersion,
        /// Active downgrade comparison policy refusing `candidate_version`.
        policy: DowngradeComparisonPolicy,
    },
    /// Candidate artifact byte length exceeded the active plan or settings ceiling (`SI-04@v2`).
    ArtifactPayloadCeilingExceeded {
        /// Declared candidate artifact payload length in bytes.
        declared_bytes: u64,
        /// Active maximum permitted artifact payload length in bytes.
        max_allowed_bytes: u64,
    },
    /// PKCS#7 signature bundle or RFC 3161 countersignature payload exceeded its active byte ceiling (`SI-04@v2`).
    SignatureOrProvenanceCeilingExceeded {
        /// Input slot whose raw payload exceeded its active byte ceiling.
        slot: ArtifactVerifierInputSlot,
        /// Presented raw payload length in bytes.
        actual_bytes: usize,
        /// Active maximum permitted raw payload length in bytes.
        max_allowed_bytes: usize,
    },
    /// Computed `SHA-512` digest of the Windows PE/installer payload disagreed with the signed Authenticode bundle digest (`SI-04@v2`).
    ArtifactDigestMismatch,
    /// Cross-slot provenance-to-bundle, signer-commitment, compatibility-suite, or plan-matrix binding failed (`SI-04@v2`, `IC-02`, `XA-08@v2`).
    CrossSlotBindingMismatch {
        /// Closed cross-slot coherence relation that failed verification.
        relation: ArtifactVerifierCrossSlotRelation,
    },
    /// Signer commitment was untrusted, unconditionally `Revoked`, or signed outside its valid active/retired historical window (`XA-08@v2`).
    UntrustedOrRevokedSigner {
        /// Lifecycle state of the matched trust rule, or `None` when the signer key commitment was absent from the trust store.
        lifecycle_state: Option<SigningKeyLifecycleState>,
        /// Timestamp evaluation decision against the matched trust rule, or `None` when the signer was untrusted.
        timestamp_decision: Option<SignerTimestampDecision>,
    },
    /// PKCS#7 / Authenticode `SignedData` structure, digest algorithm, certificate chain, or signature check failed fail-closed (`SI-04@v2`, `S30@v2`).
    Pkcs7StructureInvalid {
        /// Closed PKCS#7 cryptographic refusal detail.
        detail: AuthenticodeCryptoDetail,
    },
    /// RFC 3161 / Authenticode timestamp countersignature failed fail-closed (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
    CountersignatureTimestampInvalid {
        /// Closed RFC 3161 countersignature refusal detail.
        detail: AuthenticodeTimestampDetail,
    },
    /// Win32 `WinVerifyTrust` returned a definitive refusal status code (`u32`) confined without vendor types (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
    WinVerifyTrustRefused {
        /// Confined Win32 `WinVerifyTrust` status code (`u32`).
        trust_status_code: u32,
        /// Closed definitive `WinVerifyTrust` refusal detail.
        detail: AuthenticodeTrustDetail,
    },
    /// Authenticode verification was invoked on a non-Windows host where `WinVerifyTrust` is unavailable (`IC-02`, `S30@v2`).
    HostPlatformNotWindows,
    /// Windows `WinVerifyTrust` / `CryptoAPI` trust provider or store subsystem failed to initialize, confining the OS error code as `u32` (`XA-04`, `S30@v2`).
    TrustProviderUnavailable {
        /// Confined Win32 OS error code (`u32`).
        os_error_code: u32,
    },
    /// Bounded Authenticode verification or revocation call exceeded its configured `call_deadline_millis` budget (`XA-04`, `S30@v2`).
    VerificationDeadlineExceeded {
        /// Configured call deadline ceiling in milliseconds.
        deadline_millis: u64,
    },
    /// Fail-closed certificate revocation check could not query the configured authority within policy bounds (`XA-08@v2`, `XA-04`, `S30@v2`).
    RevocationCheckUnavailable {
        /// Confined Win32/OS revocation-query error code (`u32`).
        os_error_code: u32,
    },
}

/// Move-only constructor payload for [`AuthenticodeVerifierError::new`].
#[derive(Debug)]
pub struct AuthenticodeVerifierErrorParams {
    /// Secret-free member failure cause.
    pub failure: AuthenticodeVerifierFailure,
    /// Optional unconsumed move-only single-use verification ticket recovered prior to irreversible effect.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Uniquely owned move-only member error for `adapter-artifact-verifier-authenticode` carrying secret-free [`AuthenticodeVerifierFailure`] diagnostics and optional pre-effect [`SingleUseWrapper`] ticket recovery (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
pub struct AuthenticodeVerifierError {
    pub(super) failure: AuthenticodeVerifierFailure,
    pub(super) unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Move-only result of [`AuthenticodeVerifierError::split_unconsumed_single_use_ticket`], separating any moved-out [`SingleUseWrapper`] from the intact ticket-free [`AuthenticodeVerifierError`].
#[derive(Debug)]
pub struct AuthenticodeVerifierErrorTicketSplit {
    /// Intact [`AuthenticodeVerifierError`] retaining `failure` with `unconsumed_single_use_ticket: None`.
    pub error_without_ticket: AuthenticodeVerifierError,
    /// Unconsumed [`SingleUseWrapper`] moved out by value when present.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}
