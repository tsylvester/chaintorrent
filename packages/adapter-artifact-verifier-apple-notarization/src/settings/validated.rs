//! Validated [`AppleNotarizationVerifierSettings`] constructor, fail-closed shipped defaults, range guards, and read-only accessors for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs, ArtifactVerifierIdentifier,
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MAX_VERIFIED_ARTIFACT_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES,
    SignedArtifactBundleFormDescriptor,
};

use super::interface::{
    AppleNotarizationSettingsField, AppleNotarizationSettingsSchemaVersion,
    AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsAdmissionReturn,
    AppleNotarizationVerifierSettingsConstructorParams, AppleNotarizationVerifierSettingsError,
    BOUND_PROVENANCE_FORM, BOUND_SIGNED_BUNDLE_FORM, BOUND_TARGET_OS, BOUND_VERIFIER_IDENTIFIER,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CLOCK_SKEW_MILLIS, DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH, DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES,
    DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES, DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
    DEFAULT_MIN_NOTARIZATION_TICKET_VERSION, DEFAULT_RETRY_ATTEMPTS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_RETRY_JITTER_RATIO_BPS,
    DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_TRUSTED_ROOT_ID, HistoricalSignerPolicy,
    MAX_CALL_DEADLINE_MILLIS, MAX_CERTIFICATE_CHAIN_DEPTH, MAX_CLOCK_SKEW_MILLIS,
    MAX_NOTARIZATION_TICKET_VERSION, MAX_RETRY_ATTEMPTS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_RETRY_JITTER_RATIO_BPS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_TRUSTED_ROOT_ID_BYTES,
    MAX_TRUSTED_SIGNER_KEYS_LIMIT, MIN_CALL_DEADLINE_MILLIS, MIN_CERTIFICATE_CHAIN_DEPTH,
    MIN_CLOCK_SKEW_MILLIS, MIN_NOTARIZATION_TICKET_VERSION, MIN_RETRY_ATTEMPTS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_RETRY_JITTER_RATIO_BPS, MIN_RETRY_MAX_BACKOFF_MILLIS,
    MIN_TRUSTED_ROOT_ID_BYTES, MIN_TRUSTED_SIGNER_KEYS, StapledTicketPolicy,
};

pub(super) fn check_u64_range(
    field: AppleNotarizationSettingsField,
    value: u64,
    min_value: u64,
    max_value: u64,
) -> Result<u64, AppleNotarizationVerifierSettingsError> {
    if value < min_value || value > max_value {
        return Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field,
                min_value,
                max_value,
                actual_value: value,
            },
        );
    }
    Ok(value)
}

fn check_usize_range(
    field: AppleNotarizationSettingsField,
    value: usize,
    min_value: usize,
    max_value: usize,
) -> Result<usize, AppleNotarizationVerifierSettingsError> {
    if value < min_value || value > max_value {
        return Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field,
                min_value: u64::try_from(min_value).unwrap_or(u64::MAX),
                max_value: u64::try_from(max_value).unwrap_or(u64::MAX),
                actual_value: u64::try_from(value).unwrap_or(u64::MAX),
            },
        );
    }
    Ok(value)
}

fn check_u8_range(
    field: AppleNotarizationSettingsField,
    value: u8,
    min_value: u8,
    max_value: u8,
) -> Result<u8, AppleNotarizationVerifierSettingsError> {
    if value < min_value || value > max_value {
        return Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field,
                min_value: u64::from(min_value),
                max_value: u64::from(max_value),
                actual_value: u64::from(value),
            },
        );
    }
    Ok(value)
}

fn check_u16_range(
    field: AppleNotarizationSettingsField,
    value: u16,
    min_value: u16,
    max_value: u16,
) -> Result<u16, AppleNotarizationVerifierSettingsError> {
    if value < min_value || value > max_value {
        return Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field,
                min_value: u64::from(min_value),
                max_value: u64::from(max_value),
                actual_value: u64::from(value),
            },
        );
    }
    Ok(value)
}

fn validate_trusted_root_id(root_id: &str) -> Result<(), AppleNotarizationVerifierSettingsError> {
    let actual_bytes = root_id.len();
    if !(MIN_TRUSTED_ROOT_ID_BYTES..=MAX_TRUSTED_ROOT_ID_BYTES).contains(&actual_bytes) {
        return Err(
            AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdLength {
                min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
                max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
                actual_bytes,
            },
        );
    }
    for (byte_index, &byte) in root_id.as_bytes().iter().enumerate() {
        let allowed = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'.' | b'_' | b'-');
        if !allowed {
            return Err(
                AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdCharacter {
                    byte_index,
                },
            );
        }
    }
    Ok(())
}

impl AppleNotarizationVerifierSettings {
    /// Infallibly constructs the fail-closed shipped default Apple Notarization verifier settings profile (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-SHIPPED-DEFAULTS
    /// // Contract: shipped_defaults returns validated fail-closed settings bound to macOS Apple Notarization constants.
    /// // Arrange: expected fail-closed policies and non-configurable macOS bindings.
    /// // Act: call AppleNotarizationVerifierSettings::shipped_defaults.
    /// // Assert: platform bindings and fail-closed policies match declared constants.
    /// use adapter_artifact_verifier_apple_notarization::settings::{
    ///     AppleNotarizationVerifierSettings, BOUND_PROVENANCE_FORM, BOUND_SIGNED_BUNDLE_FORM,
    ///     BOUND_TARGET_OS, BOUND_VERIFIER_IDENTIFIER, HistoricalSignerPolicy, StapledTicketPolicy,
    /// };
    ///
    /// // Arrange
    /// let expected_ticket_policy = StapledTicketPolicy::HardenedRuntime;
    /// let expected_signer_policy = HistoricalSignerPolicy::ValidityWindow;
    ///
    /// // Act
    /// let settings = AppleNotarizationVerifierSettings::shipped_defaults();
    ///
    /// // Assert
    /// assert_eq!(settings.verifier_identifier(), BOUND_VERIFIER_IDENTIFIER);
    /// assert_eq!(settings.target_os(), BOUND_TARGET_OS);
    /// assert_eq!(settings.signed_bundle_form(), BOUND_SIGNED_BUNDLE_FORM);
    /// assert_eq!(settings.provenance_form(), BOUND_PROVENANCE_FORM);
    /// assert_eq!(settings.stapled_ticket_policy(), expected_ticket_policy);
    /// assert_eq!(settings.historical_signer_policy(), expected_signer_policy);
    /// ```
    pub fn shipped_defaults() -> Self {
        Self {
            schema_version: AppleNotarizationSettingsSchemaVersion::V1,
            trusted_root_id: DEFAULT_TRUSTED_ROOT_ID.to_owned(),
            stapled_ticket_policy: StapledTicketPolicy::HardenedRuntime,
            min_notarization_ticket_version: DEFAULT_MIN_NOTARIZATION_TICKET_VERSION,
            historical_signer_policy: HistoricalSignerPolicy::ValidityWindow,
            max_trusted_signer_keys: DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
            max_certificate_chain_depth: DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            max_signature_bundle_bytes: DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
            max_notarization_receipt_bytes: DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES,
            max_clock_skew_millis: DEFAULT_CLOCK_SKEW_MILLIS,
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            max_retry_attempts: DEFAULT_RETRY_ATTEMPTS,
            retry_initial_backoff_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
            retry_max_backoff_millis: DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
            retry_jitter_ratio_bps: DEFAULT_RETRY_JITTER_RATIO_BPS,
        }
    }

    /// Validates all sixteen typed settings and cross-field invariants, sealing them inside private fields (`XA-01`, `SI-04@v2`, `XA-08@v2`, `S30@v2`).
    pub fn try_new(
        params: AppleNotarizationVerifierSettingsConstructorParams,
    ) -> AppleNotarizationVerifierSettingsAdmissionReturn {
        validate_trusted_root_id(&params.trusted_root_id)?;
        let min_notarization_ticket_version = check_u8_range(
            AppleNotarizationSettingsField::MinTicketVersion,
            params.min_notarization_ticket_version,
            MIN_NOTARIZATION_TICKET_VERSION,
            MAX_NOTARIZATION_TICKET_VERSION,
        )?;
        let max_trusted_signer_keys = check_usize_range(
            AppleNotarizationSettingsField::TrustedKeyLimit,
            params.max_trusted_signer_keys,
            MIN_TRUSTED_SIGNER_KEYS,
            MAX_TRUSTED_SIGNER_KEYS_LIMIT,
        )?;
        let max_certificate_chain_depth = check_u8_range(
            AppleNotarizationSettingsField::CertChainDepth,
            params.max_certificate_chain_depth,
            MIN_CERTIFICATE_CHAIN_DEPTH,
            MAX_CERTIFICATE_CHAIN_DEPTH,
        )?;
        let max_artifact_bytes = check_u64_range(
            AppleNotarizationSettingsField::ArtifactByteCeiling,
            params.max_artifact_bytes,
            MIN_VERIFIED_ARTIFACT_BYTES,
            MAX_VERIFIED_ARTIFACT_BYTES,
        )?;
        let max_signature_bundle_bytes = check_usize_range(
            AppleNotarizationSettingsField::BundleByteCeiling,
            params.max_signature_bundle_bytes,
            MIN_SIGNATURE_BUNDLE_BYTES,
            MAX_SIGNATURE_BUNDLE_BYTES,
        )?;
        let max_notarization_receipt_bytes = check_usize_range(
            AppleNotarizationSettingsField::ReceiptByteCeiling,
            params.max_notarization_receipt_bytes,
            MIN_PROVENANCE_PAYLOAD_BYTES,
            MAX_PROVENANCE_PAYLOAD_BYTES,
        )?;
        let max_clock_skew_millis = check_u64_range(
            AppleNotarizationSettingsField::ClockSkewMillis,
            params.max_clock_skew_millis,
            MIN_CLOCK_SKEW_MILLIS,
            MAX_CLOCK_SKEW_MILLIS,
        )?;
        let call_deadline_millis = check_u64_range(
            AppleNotarizationSettingsField::CallDeadlineMillis,
            params.call_deadline_millis,
            MIN_CALL_DEADLINE_MILLIS,
            MAX_CALL_DEADLINE_MILLIS,
        )?;
        let max_retry_attempts = check_u8_range(
            AppleNotarizationSettingsField::RetryAttempts,
            params.max_retry_attempts,
            MIN_RETRY_ATTEMPTS,
            MAX_RETRY_ATTEMPTS,
        )?;
        let retry_initial_backoff_millis = check_u64_range(
            AppleNotarizationSettingsField::InitialBackoffMillis,
            params.retry_initial_backoff_millis,
            MIN_RETRY_INITIAL_BACKOFF_MILLIS,
            MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        )?;
        let retry_max_backoff_millis = check_u64_range(
            AppleNotarizationSettingsField::MaxBackoffMillis,
            params.retry_max_backoff_millis,
            MIN_RETRY_MAX_BACKOFF_MILLIS,
            MAX_RETRY_MAX_BACKOFF_MILLIS,
        )?;
        let retry_jitter_ratio_bps = check_u16_range(
            AppleNotarizationSettingsField::JitterRatioBps,
            params.retry_jitter_ratio_bps,
            MIN_RETRY_JITTER_RATIO_BPS,
            MAX_RETRY_JITTER_RATIO_BPS,
        )?;

        if retry_initial_backoff_millis > retry_max_backoff_millis {
            return Err(
                AppleNotarizationVerifierSettingsError::InitialBackoffExceedsMaxBackoff {
                    initial_backoff_millis: retry_initial_backoff_millis,
                    max_backoff_millis: retry_max_backoff_millis,
                },
            );
        }
        if retry_max_backoff_millis > call_deadline_millis {
            return Err(
                AppleNotarizationVerifierSettingsError::MaxBackoffExceedsCallDeadline {
                    max_backoff_millis: retry_max_backoff_millis,
                    call_deadline_millis,
                },
            );
        }

        Ok(Self {
            schema_version: params.schema_version,
            trusted_root_id: params.trusted_root_id,
            stapled_ticket_policy: params.stapled_ticket_policy,
            min_notarization_ticket_version,
            historical_signer_policy: params.historical_signer_policy,
            max_trusted_signer_keys,
            max_certificate_chain_depth,
            max_artifact_bytes,
            max_signature_bundle_bytes,
            max_notarization_receipt_bytes,
            max_clock_skew_millis,
            call_deadline_millis,
            max_retry_attempts,
            retry_initial_backoff_millis,
            retry_max_backoff_millis,
            retry_jitter_ratio_bps,
        })
    }

    /// Fixed non-configurable family member identifier (`ArtifactVerifierIdentifier::AppleNotarization`).
    pub const fn verifier_identifier(&self) -> ArtifactVerifierIdentifier {
        BOUND_VERIFIER_IDENTIFIER
    }

    /// Fixed non-configurable macOS target operating system (`ArtifactTargetOs::Macos`).
    pub const fn target_os(&self) -> ArtifactTargetOs {
        BOUND_TARGET_OS
    }

    /// Fixed non-configurable signed-artifact bundle form (`SignedArtifactBundleFormDescriptor::AppleNotarizedTicket`).
    pub const fn signed_bundle_form(&self) -> SignedArtifactBundleFormDescriptor {
        BOUND_SIGNED_BUNDLE_FORM
    }

    /// Fixed non-configurable provenance form (`ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt`).
    pub const fn provenance_form(&self) -> ArtifactProvenanceFormDescriptor {
        BOUND_PROVENANCE_FORM
    }

    /// Admitted settings document schema version.
    pub const fn schema_version(&self) -> AppleNotarizationSettingsSchemaVersion {
        self.schema_version
    }

    /// Admitted Apple Developer ID trusted root identifier.
    pub fn trusted_root_id(&self) -> &str {
        &self.trusted_root_id
    }

    /// Admitted stapled notarization ticket enforcement policy.
    pub const fn stapled_ticket_policy(&self) -> StapledTicketPolicy {
        self.stapled_ticket_policy
    }

    /// Admitted minimum notarization ticket version floor.
    pub const fn min_notarization_ticket_version(&self) -> u8 {
        self.min_notarization_ticket_version
    }

    /// Admitted historical rotated signer key lifecycle policy.
    pub const fn historical_signer_policy(&self) -> HistoricalSignerPolicy {
        self.historical_signer_policy
    }

    /// Admitted maximum trusted signer key count.
    pub const fn max_trusted_signer_keys(&self) -> usize {
        self.max_trusted_signer_keys
    }

    /// Admitted maximum Developer ID certificate chain depth.
    pub const fn max_certificate_chain_depth(&self) -> u8 {
        self.max_certificate_chain_depth
    }

    /// Admitted maximum verified artifact payload byte ceiling.
    pub const fn max_artifact_bytes(&self) -> u64 {
        self.max_artifact_bytes
    }

    /// Admitted maximum signed-artifact bundle byte ceiling.
    pub const fn max_signature_bundle_bytes(&self) -> usize {
        self.max_signature_bundle_bytes
    }

    /// Admitted maximum stapled notarization receipt byte ceiling.
    pub const fn max_notarization_receipt_bytes(&self) -> usize {
        self.max_notarization_receipt_bytes
    }

    /// Admitted maximum clock-skew tolerance in milliseconds.
    pub const fn max_clock_skew_millis(&self) -> u64 {
        self.max_clock_skew_millis
    }

    /// Admitted per-call process-boundary deadline in milliseconds.
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Admitted maximum retry attempt count.
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Admitted initial retry backoff in milliseconds.
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Admitted maximum retry backoff in milliseconds.
    pub const fn retry_max_backoff_millis(&self) -> u64 {
        self.retry_max_backoff_millis
    }

    /// Admitted retry jitter ratio in basis points.
    pub const fn retry_jitter_ratio_bps(&self) -> u16 {
        self.retry_jitter_ratio_bps
    }
}
