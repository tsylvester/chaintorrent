//! Implementations of `SigstoreVerifierSettings` constructors and accessors, and secret-free `Display`/`Error` for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use artifact_verifier_port::declaration::{
    ArtifactTargetOs, MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES,
    MAX_VERIFIED_ARTIFACT_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES,
    MIN_VERIFIED_ARTIFACT_BYTES,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CLOCK_SKEW_MILLIS, DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH, DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
    DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES, DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
    DEFAULT_REKOR_CHECKPOINT_QUORUM, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_RETRY_JITTER_RATIO_BPS, DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_TRUSTED_ROOT_ID,
    HistoricalSignerPolicy, MAX_CALL_DEADLINE_MILLIS, MAX_CERTIFICATE_CHAIN_DEPTH,
    MAX_CLOCK_SKEW_MILLIS, MAX_REKOR_CHECKPOINT_QUORUM, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_RETRY_JITTER_RATIO_BPS, MAX_RETRY_MAX_BACKOFF_MILLIS,
    MAX_TRUSTED_ROOT_ID_BYTES, MAX_TRUSTED_SIGNER_KEYS_LIMIT, MIN_CALL_DEADLINE_MILLIS,
    MIN_CERTIFICATE_CHAIN_DEPTH, MIN_CLOCK_SKEW_MILLIS, MIN_REKOR_CHECKPOINT_QUORUM,
    MIN_RETRY_ATTEMPTS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_RETRY_JITTER_RATIO_BPS,
    MIN_RETRY_MAX_BACKOFF_MILLIS, MIN_TRUSTED_ROOT_ID_BYTES, MIN_TRUSTED_SIGNER_KEYS,
    RekorInclusionPolicy, SigstoreSettingsField, SigstoreSettingsSchemaVersion,
    SigstoreVerifierSettings, SigstoreVerifierSettingsAdmissionReturn,
    SigstoreVerifierSettingsConstructorParams, SigstoreVerifierSettingsError,
};

const fn check_u64_bounds(
    field: SigstoreSettingsField,
    actual: u64,
    min: u64,
    max: u64,
) -> Result<(), SigstoreVerifierSettingsError> {
    if actual < min || actual > max {
        return Err(SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
            field,
            min_value: min,
            max_value: max,
            actual_value: actual,
        });
    }
    Ok(())
}

fn check_usize_bounds(
    field: SigstoreSettingsField,
    actual: usize,
    min: usize,
    max: usize,
) -> Result<(), SigstoreVerifierSettingsError> {
    if actual < min || actual > max {
        return Err(SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
            field,
            min_value: u64::try_from(min).unwrap_or(u64::MAX),
            max_value: u64::try_from(max).unwrap_or(u64::MAX),
            actual_value: u64::try_from(actual).unwrap_or(u64::MAX),
        });
    }
    Ok(())
}

impl SigstoreVerifierSettings {
    /// Constructs the shipped default Sigstore verifier settings profile infallibly.
    #[must_use]
    pub fn shipped_defaults() -> Self {
        Self {
            schema_version: SigstoreSettingsSchemaVersion::V1,
            trusted_root_id: DEFAULT_TRUSTED_ROOT_ID.to_owned(),
            rekor_inclusion_policy: RekorInclusionPolicy::CheckpointQuorum,
            min_rekor_checkpoint_quorum: DEFAULT_REKOR_CHECKPOINT_QUORUM,
            historical_signer_policy: HistoricalSignerPolicy::ValidityWindow,
            max_trusted_signer_keys: DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
            max_certificate_chain_depth: DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            max_signature_bundle_bytes: DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
            max_provenance_payload_bytes: DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
            max_clock_skew_millis: DEFAULT_CLOCK_SKEW_MILLIS,
            allowed_target_oses: ArtifactTargetOs::ALL.into_iter().collect(),
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            max_retry_attempts: DEFAULT_RETRY_ATTEMPTS,
            retry_initial_backoff_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
            retry_max_backoff_millis: DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
            retry_jitter_ratio_bps: DEFAULT_RETRY_JITTER_RATIO_BPS,
        }
    }

    /// Validates all trusted-root, signer-bound, byte-ceiling, target-OS, call-deadline, retry, and cross-field invariants fail-closed.
    pub fn try_new(
        params: SigstoreVerifierSettingsConstructorParams,
    ) -> SigstoreVerifierSettingsAdmissionReturn {
        let root_len = params.trusted_root_id.len();
        if !(MIN_TRUSTED_ROOT_ID_BYTES..=MAX_TRUSTED_ROOT_ID_BYTES).contains(&root_len) {
            return Err(SigstoreVerifierSettingsError::InvalidTrustedRootIdLength {
                min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
                max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
                actual_bytes: root_len,
            });
        }
        for (byte_index, byte) in params.trusted_root_id.bytes().enumerate() {
            if !matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-') {
                return Err(
                    SigstoreVerifierSettingsError::InvalidTrustedRootIdCharacter { byte_index },
                );
            }
        }

        check_u64_bounds(
            SigstoreSettingsField::CheckpointQuorum,
            u64::from(params.min_rekor_checkpoint_quorum),
            u64::from(MIN_REKOR_CHECKPOINT_QUORUM),
            u64::from(MAX_REKOR_CHECKPOINT_QUORUM),
        )?;
        check_usize_bounds(
            SigstoreSettingsField::TrustedKeyLimit,
            params.max_trusted_signer_keys,
            MIN_TRUSTED_SIGNER_KEYS,
            MAX_TRUSTED_SIGNER_KEYS_LIMIT,
        )?;
        check_u64_bounds(
            SigstoreSettingsField::CertChainDepth,
            u64::from(params.max_certificate_chain_depth),
            u64::from(MIN_CERTIFICATE_CHAIN_DEPTH),
            u64::from(MAX_CERTIFICATE_CHAIN_DEPTH),
        )?;
        check_u64_bounds(
            SigstoreSettingsField::ArtifactByteCeiling,
            params.max_artifact_bytes,
            MIN_VERIFIED_ARTIFACT_BYTES,
            MAX_VERIFIED_ARTIFACT_BYTES,
        )?;
        check_usize_bounds(
            SigstoreSettingsField::BundleByteCeiling,
            params.max_signature_bundle_bytes,
            MIN_SIGNATURE_BUNDLE_BYTES,
            MAX_SIGNATURE_BUNDLE_BYTES,
        )?;
        check_usize_bounds(
            SigstoreSettingsField::ProvenanceByteCeiling,
            params.max_provenance_payload_bytes,
            MIN_PROVENANCE_PAYLOAD_BYTES,
            MAX_PROVENANCE_PAYLOAD_BYTES,
        )?;
        check_u64_bounds(
            SigstoreSettingsField::ClockSkewMillis,
            params.max_clock_skew_millis,
            MIN_CLOCK_SKEW_MILLIS,
            MAX_CLOCK_SKEW_MILLIS,
        )?;

        if params.allowed_target_oses.is_empty() {
            return Err(SigstoreVerifierSettingsError::EmptyAllowedTargetOsSet);
        }

        check_u64_bounds(
            SigstoreSettingsField::CallDeadlineMillis,
            params.call_deadline_millis,
            MIN_CALL_DEADLINE_MILLIS,
            MAX_CALL_DEADLINE_MILLIS,
        )?;
        check_u64_bounds(
            SigstoreSettingsField::RetryAttempts,
            u64::from(params.max_retry_attempts),
            u64::from(MIN_RETRY_ATTEMPTS),
            u64::from(MAX_RETRY_ATTEMPTS),
        )?;
        check_u64_bounds(
            SigstoreSettingsField::InitialBackoffMillis,
            params.retry_initial_backoff_millis,
            MIN_RETRY_INITIAL_BACKOFF_MILLIS,
            MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        )?;
        check_u64_bounds(
            SigstoreSettingsField::MaxBackoffMillis,
            params.retry_max_backoff_millis,
            MIN_RETRY_MAX_BACKOFF_MILLIS,
            MAX_RETRY_MAX_BACKOFF_MILLIS,
        )?;
        check_u64_bounds(
            SigstoreSettingsField::JitterRatioBps,
            u64::from(params.retry_jitter_ratio_bps),
            u64::from(MIN_RETRY_JITTER_RATIO_BPS),
            u64::from(MAX_RETRY_JITTER_RATIO_BPS),
        )?;

        if params.retry_initial_backoff_millis > params.retry_max_backoff_millis {
            return Err(
                SigstoreVerifierSettingsError::InitialBackoffExceedsMaxBackoff {
                    initial_backoff_millis: params.retry_initial_backoff_millis,
                    max_backoff_millis: params.retry_max_backoff_millis,
                },
            );
        }
        if params.retry_max_backoff_millis > params.call_deadline_millis {
            return Err(
                SigstoreVerifierSettingsError::MaxBackoffExceedsCallDeadline {
                    max_backoff_millis: params.retry_max_backoff_millis,
                    call_deadline_millis: params.call_deadline_millis,
                },
            );
        }

        Ok(Self {
            schema_version: params.schema_version,
            trusted_root_id: params.trusted_root_id,
            rekor_inclusion_policy: params.rekor_inclusion_policy,
            min_rekor_checkpoint_quorum: params.min_rekor_checkpoint_quorum,
            historical_signer_policy: params.historical_signer_policy,
            max_trusted_signer_keys: params.max_trusted_signer_keys,
            max_certificate_chain_depth: params.max_certificate_chain_depth,
            max_artifact_bytes: params.max_artifact_bytes,
            max_signature_bundle_bytes: params.max_signature_bundle_bytes,
            max_provenance_payload_bytes: params.max_provenance_payload_bytes,
            max_clock_skew_millis: params.max_clock_skew_millis,
            allowed_target_oses: params.allowed_target_oses,
            call_deadline_millis: params.call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retry_initial_backoff_millis: params.retry_initial_backoff_millis,
            retry_max_backoff_millis: params.retry_max_backoff_millis,
            retry_jitter_ratio_bps: params.retry_jitter_ratio_bps,
        })
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> SigstoreSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the validated Sigstore trusted-root identifier.
    #[must_use]
    pub fn trusted_root_id(&self) -> &str {
        &self.trusted_root_id
    }

    /// Returns the admitted Rekor transparency-log inclusion policy.
    #[must_use]
    pub const fn rekor_inclusion_policy(&self) -> RekorInclusionPolicy {
        self.rekor_inclusion_policy
    }

    /// Returns the minimum Rekor checkpoint witness quorum.
    #[must_use]
    pub const fn min_rekor_checkpoint_quorum(&self) -> u8 {
        self.min_rekor_checkpoint_quorum
    }

    /// Returns the historical rotated signer lifecycle policy.
    #[must_use]
    pub const fn historical_signer_policy(&self) -> HistoricalSignerPolicy {
        self.historical_signer_policy
    }

    /// Returns the maximum number of trusted signer keys admitted per verification plan.
    #[must_use]
    pub const fn max_trusted_signer_keys(&self) -> usize {
        self.max_trusted_signer_keys
    }

    /// Returns the maximum X.509 certificate chain depth.
    #[must_use]
    pub const fn max_certificate_chain_depth(&self) -> u8 {
        self.max_certificate_chain_depth
    }

    /// Returns the maximum verified artifact byte ceiling.
    #[must_use]
    pub const fn max_artifact_bytes(&self) -> u64 {
        self.max_artifact_bytes
    }

    /// Returns the maximum raw signature-bundle byte ceiling.
    #[must_use]
    pub const fn max_signature_bundle_bytes(&self) -> usize {
        self.max_signature_bundle_bytes
    }

    /// Returns the maximum raw provenance-payload byte ceiling.
    #[must_use]
    pub const fn max_provenance_payload_bytes(&self) -> usize {
        self.max_provenance_payload_bytes
    }

    /// Returns the maximum allowed clock skew in milliseconds.
    #[must_use]
    pub const fn max_clock_skew_millis(&self) -> u64 {
        self.max_clock_skew_millis
    }

    /// Returns the non-empty set of admitted host target operating systems.
    #[must_use]
    pub const fn allowed_target_oses(&self) -> &BTreeSet<ArtifactTargetOs> {
        &self.allowed_target_oses
    }

    /// Returns the bounded per-call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the maximum retry attempts on transient faults.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the initial retry backoff in milliseconds.
    #[must_use]
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Returns the maximum retry backoff in milliseconds.
    #[must_use]
    pub const fn retry_max_backoff_millis(&self) -> u64 {
        self.retry_max_backoff_millis
    }

    /// Returns the retry jitter ratio in basis points.
    #[must_use]
    pub const fn retry_jitter_ratio_bps(&self) -> u16 {
        self.retry_jitter_ratio_bps
    }
}

impl Display for SigstoreVerifierSettingsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentTooSmall {
                min_bytes,
                actual_bytes,
            } => write!(
                f,
                "sigstore settings document too small: {actual_bytes} bytes < minimum {min_bytes} bytes"
            ),
            Self::DocumentExceedsMaximumBytes {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "sigstore settings document exceeds maximum: {actual_bytes} bytes > maximum {max_bytes} bytes"
            ),
            Self::InvalidUtf8Document => {
                write!(f, "sigstore settings document is not valid UTF-8")
            }
            Self::MalformedJsonDocument => {
                write!(f, "sigstore settings document is not valid JSON")
            }
            Self::JsonDepthExceedsMaximum {
                max_depth,
                actual_depth,
            } => write!(
                f,
                "sigstore settings JSON nesting depth {actual_depth} exceeds maximum {max_depth}"
            ),
            Self::DuplicateJsonKey { key } => write!(
                f,
                "sigstore settings JSON document contains a duplicate key ({} bytes)",
                key.len()
            ),
            Self::RootNotJsonObject => {
                write!(f, "sigstore settings JSON root must be an object")
            }
            Self::TopLevelKeyCountExceedsMaximum {
                max_keys,
                actual_keys,
            } => write!(
                f,
                "sigstore settings top-level key count {actual_keys} exceeds maximum {max_keys}"
            ),
            Self::UnknownSettingKey { key } => write!(
                f,
                "sigstore settings contains an unknown key ({} bytes)",
                key.len()
            ),
            Self::InvalidFieldType { field } => write!(
                f,
                "sigstore settings field '{}' has invalid JSON value type",
                field.name()
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown sigstore settings identifier for domain '{}' ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown sigstore settings wire code {wire_code} for domain '{}'",
                domain.name()
            ),
            Self::InvalidTrustedRootIdLength {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "sigstore trusted_root_id length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::InvalidTrustedRootIdCharacter { byte_index } => write!(
                f,
                "sigstore trusted_root_id contains disallowed character at byte index {byte_index}"
            ),
            Self::IntegerSettingOutOfBounds {
                field,
                min_value,
                max_value,
                actual_value,
            } => write!(
                f,
                "sigstore settings field '{}' value {actual_value} outside {min_value}..={max_value}",
                field.name()
            ),
            Self::EmptyAllowedTargetOsSet => {
                write!(f, "sigstore settings allowed_target_oses must not be empty")
            }
            Self::DuplicateAllowedTargetOs { target_os } => write!(
                f,
                "sigstore settings allowed_target_oses duplicates target OS '{}'",
                target_os.name()
            ),
            Self::InitialBackoffExceedsMaxBackoff {
                initial_backoff_millis,
                max_backoff_millis,
            } => write!(
                f,
                "sigstore settings retry_initial_backoff_millis ({initial_backoff_millis}) exceeds retry_max_backoff_millis ({max_backoff_millis})"
            ),
            Self::MaxBackoffExceedsCallDeadline {
                max_backoff_millis,
                call_deadline_millis,
            } => write!(
                f,
                "sigstore settings retry_max_backoff_millis ({max_backoff_millis}) exceeds call_deadline_millis ({call_deadline_millis})"
            ),
            Self::ArtifactVerifierDeclaration(inner) => {
                write!(f, "artifact verifier declaration refusal: {inner}")
            }
        }
    }
}

impl Error for SigstoreVerifierSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ArtifactVerifierDeclaration(inner) => Some(inner),
            Self::DocumentTooSmall { .. }
            | Self::DocumentExceedsMaximumBytes { .. }
            | Self::InvalidUtf8Document
            | Self::MalformedJsonDocument
            | Self::JsonDepthExceedsMaximum { .. }
            | Self::DuplicateJsonKey { .. }
            | Self::RootNotJsonObject
            | Self::TopLevelKeyCountExceedsMaximum { .. }
            | Self::UnknownSettingKey { .. }
            | Self::InvalidFieldType { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::InvalidTrustedRootIdLength { .. }
            | Self::InvalidTrustedRootIdCharacter { .. }
            | Self::IntegerSettingOutOfBounds { .. }
            | Self::EmptyAllowedTargetOsSet
            | Self::DuplicateAllowedTargetOs { .. }
            | Self::InitialBackoffExceedsMaxBackoff { .. }
            | Self::MaxBackoffExceedsCallDeadline { .. } => None,
        }
    }
}
