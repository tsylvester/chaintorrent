//! Closed-set identifier methods and `AuthenticodeVerifierSettings::try_new` and accessors for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierIdentifier, MAX_PROVENANCE_PAYLOAD_BYTES,
    MAX_SIGNATURE_BUNDLE_BYTES, MAX_TRUSTED_SIGNER_KEYS, MAX_VERIFIED_ARTIFACT_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES,
    NativeArtifactRole, SignedArtifactBundleFormDescriptor,
};

use super::interface::{
    AUTHENTICODE_REJECT_REVOKED_SIGNERS, AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU,
    AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE, AUTHENTICODE_SETTINGS_SCHEMA_VERSION,
    AUTHENTICODE_VERIFIER_BUNDLE_FORM, AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER,
    AUTHENTICODE_VERIFIER_PROVENANCE_FORM, AUTHENTICODE_VERIFIER_TARGET_OS,
    AuthenticodeRevocationCheckMode, AuthenticodeRevocationCheckModeAdmissionReturn,
    AuthenticodeSettingsField, AuthenticodeSettingsFieldAdmissionReturn,
    AuthenticodeSettingsSchemaVersion, AuthenticodeSettingsSchemaVersionAdmissionReturn,
    AuthenticodeSettingsValueKind, AuthenticodeVerifierSettings,
    AuthenticodeVerifierSettingsConstructorParams, AuthenticodeVerifierSettingsError,
    AuthenticodeVerifierSettingsReturn, MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS,
    MAX_AUTHENTICODE_CERT_CHAIN_DEPTH, MAX_AUTHENTICODE_RETRY_ATTEMPTS,
    MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS, MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS,
    MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS, MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS,
    MIN_AUTHENTICODE_CERT_CHAIN_DEPTH, MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
    MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS, MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS,
};

impl AuthenticodeSettingsSchemaVersion {
    /// All closed schema-version variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling for this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => AUTHENTICODE_SETTINGS_SCHEMA_VERSION,
        }
    }

    /// Admits a boundary schema-version string fail-closed (`XA-01`).
    pub fn try_from_name(name: &str) -> AuthenticodeSettingsSchemaVersionAdmissionReturn {
        if name == AUTHENTICODE_SETTINGS_SCHEMA_VERSION {
            Ok(Self::V1)
        } else {
            Err(AuthenticodeVerifierSettingsError::UnsupportedSchemaVersion)
        }
    }
}

impl TryFrom<&str> for AuthenticodeSettingsSchemaVersion {
    type Error = AuthenticodeVerifierSettingsError;

    fn try_from(value: &str) -> AuthenticodeSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl AuthenticodeSettingsField {
    /// All 16 closed settings-field variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 16] = [
        Self::SchemaVersion,
        Self::AllowedTargetArchitectures,
        Self::AllowedArtifactRoles,
        Self::AllowedUpdateChannels,
        Self::MaxArtifactBytes,
        Self::MaxSignatureBundleBytes,
        Self::MaxProvenancePayloadBytes,
        Self::MaxTrustedSignerKeys,
        Self::MaxTrustedRootCerts,
        Self::MaxCertificateChainDepth,
        Self::MaxCountersignatureClockSkewSeconds,
        Self::RevocationCheckMode,
        Self::CallDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBaseBackoffMillis,
        Self::RetryMaxBackoffMillis,
    ];

    /// Returns the canonical lowercase snake-case JSON key name for this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::AllowedTargetArchitectures => "allowed_target_architectures",
            Self::AllowedArtifactRoles => "allowed_artifact_roles",
            Self::AllowedUpdateChannels => "allowed_update_channels",
            Self::MaxArtifactBytes => "max_artifact_bytes",
            Self::MaxSignatureBundleBytes => "max_signature_bundle_bytes",
            Self::MaxProvenancePayloadBytes => "max_provenance_payload_bytes",
            Self::MaxTrustedSignerKeys => "max_trusted_signer_keys",
            Self::MaxTrustedRootCerts => "max_trusted_root_certs",
            Self::MaxCertificateChainDepth => "max_certificate_chain_depth",
            Self::MaxCountersignatureClockSkewSeconds => "max_countersignature_clock_skew_seconds",
            Self::RevocationCheckMode => "revocation_check_mode",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryMaxBackoffMillis => "retry_max_backoff_millis",
        }
    }

    /// Admits a boundary JSON object key fail-closed (`XA-01`).
    pub fn try_from_name(name: &str) -> AuthenticodeSettingsFieldAdmissionReturn {
        for field in Self::ALL {
            if field.name() == name {
                return Ok(field);
            }
        }
        Err(AuthenticodeVerifierSettingsError::UnknownSettingsField)
    }
}

impl TryFrom<&str> for AuthenticodeSettingsField {
    type Error = AuthenticodeVerifierSettingsError;

    fn try_from(value: &str) -> AuthenticodeSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl AuthenticodeSettingsValueKind {
    /// All 4 closed JSON value-kind variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Object,
        Self::String,
        Self::UnsignedInteger,
        Self::StringArray,
    ];

    /// Returns the canonical lowercase snake-case spelling for this JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::String => "string",
            Self::UnsignedInteger => "unsigned_integer",
            Self::StringArray => "string_array",
        }
    }
}

impl AuthenticodeRevocationCheckMode {
    /// All 2 closed revocation-check mode variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::OfflineCrlBundleOnly, Self::OnlineOcspOrCrlFailClosed];

    /// Returns the canonical lowercase snake-case spelling for this revocation check mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OfflineCrlBundleOnly => "offline_crl_bundle_only",
            Self::OnlineOcspOrCrlFailClosed => "online_ocsp_or_crl_fail_closed",
        }
    }

    /// Admits a boundary revocation-check mode string fail-closed (`XA-08@v2`, `S30@v2`).
    pub fn try_from_name(name: &str) -> AuthenticodeRevocationCheckModeAdmissionReturn {
        for mode in Self::ALL {
            if mode.name() == name {
                return Ok(mode);
            }
        }
        Err(AuthenticodeVerifierSettingsError::UnsupportedRevocationCheckMode)
    }
}

impl TryFrom<&str> for AuthenticodeRevocationCheckMode {
    type Error = AuthenticodeVerifierSettingsError;

    fn try_from(value: &str) -> AuthenticodeRevocationCheckModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl AuthenticodeVerifierSettings {
    /// Validates and seals [`AuthenticodeVerifierSettingsConstructorParams`] into [`Self`] (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    pub fn try_new(
        params: AuthenticodeVerifierSettingsConstructorParams,
    ) -> AuthenticodeVerifierSettingsReturn {
        validate_allowed_sets(&params)?;
        validate_byte_ceilings(&params)?;
        validate_trust_bounds(&params)?;
        validate_deadline_and_retry(&params)?;

        Ok(Self {
            schema_version: params.schema_version,
            allowed_target_architectures: params.allowed_target_architectures,
            allowed_artifact_roles: params.allowed_artifact_roles,
            allowed_update_channels: params.allowed_update_channels,
            max_artifact_bytes: params.max_artifact_bytes,
            max_signature_bundle_bytes: params.max_signature_bundle_bytes,
            max_provenance_payload_bytes: params.max_provenance_payload_bytes,
            max_trusted_signer_keys: params.max_trusted_signer_keys,
            max_trusted_root_certs: params.max_trusted_root_certs,
            max_certificate_chain_depth: params.max_certificate_chain_depth,
            max_countersignature_clock_skew_seconds: params.max_countersignature_clock_skew_seconds,
            revocation_check_mode: params.revocation_check_mode,
            call_deadline_millis: params.call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retry_base_backoff_millis: params.retry_base_backoff_millis,
            retry_max_backoff_millis: params.retry_max_backoff_millis,
        })
    }

    /// Returns the fixed [`ArtifactVerifierIdentifier::Authenticode`] member identifier.
    #[must_use]
    pub const fn member_id(&self) -> ArtifactVerifierIdentifier {
        AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER
    }

    /// Returns the fixed [`ArtifactTargetOs::Windows`] host target OS binding.
    #[must_use]
    pub const fn target_os(&self) -> ArtifactTargetOs {
        AUTHENTICODE_VERIFIER_TARGET_OS
    }

    /// Returns the fixed [`SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary`] binding.
    #[must_use]
    pub const fn bundle_form(&self) -> SignedArtifactBundleFormDescriptor {
        AUTHENTICODE_VERIFIER_BUNDLE_FORM
    }

    /// Returns the fixed [`ArtifactProvenanceFormDescriptor::TimestampedCounterSignature`] binding.
    #[must_use]
    pub const fn provenance_form(&self) -> ArtifactProvenanceFormDescriptor {
        AUTHENTICODE_VERIFIER_PROVENANCE_FORM
    }

    /// Returns the non-widening fail-closed RFC 3161 countersignature requirement (`true`).
    #[must_use]
    pub const fn require_rfc3161_countersignature(&self) -> bool {
        AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE
    }

    /// Returns the non-widening fail-closed revoked-signer refusal invariant (`true`).
    #[must_use]
    pub const fn reject_revoked_signers(&self) -> bool {
        AUTHENTICODE_REJECT_REVOKED_SIGNERS
    }

    /// Returns the non-widening fail-closed `id-kp-codeSigning` EKU requirement (`true`).
    #[must_use]
    pub const fn require_code_signing_eku(&self) -> bool {
        AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU
    }

    /// Returns the admitted settings document schema version.
    #[must_use]
    pub const fn schema_version(&self) -> AuthenticodeSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the admitted Windows host target CPU architectures.
    #[must_use]
    pub const fn allowed_target_architectures(&self) -> &BTreeSet<ArtifactTargetArchitecture> {
        &self.allowed_target_architectures
    }

    /// Returns the admitted native artifact roles.
    #[must_use]
    pub const fn allowed_artifact_roles(&self) -> &BTreeSet<NativeArtifactRole> {
        &self.allowed_artifact_roles
    }

    /// Returns the admitted update channels.
    #[must_use]
    pub const fn allowed_update_channels(&self) -> &BTreeSet<ArtifactUpdateChannel> {
        &self.allowed_update_channels
    }

    /// Returns the pre-parse maximum candidate artifact byte ceiling.
    #[must_use]
    pub const fn max_artifact_bytes(&self) -> u64 {
        self.max_artifact_bytes
    }

    /// Returns the pre-parse maximum signature-bundle byte ceiling.
    #[must_use]
    pub const fn max_signature_bundle_bytes(&self) -> usize {
        self.max_signature_bundle_bytes
    }

    /// Returns the pre-parse maximum provenance-payload byte ceiling.
    #[must_use]
    pub const fn max_provenance_payload_bytes(&self) -> usize {
        self.max_provenance_payload_bytes
    }

    /// Returns the maximum trusted signer key count.
    #[must_use]
    pub const fn max_trusted_signer_keys(&self) -> usize {
        self.max_trusted_signer_keys
    }

    /// Returns the maximum pinned Authenticode trust-anchor root certificate count.
    #[must_use]
    pub const fn max_trusted_root_certs(&self) -> usize {
        self.max_trusted_root_certs
    }

    /// Returns the maximum X.509 certificate chain depth.
    #[must_use]
    pub const fn max_certificate_chain_depth(&self) -> u8 {
        self.max_certificate_chain_depth
    }

    /// Returns the maximum RFC 3161 countersignature clock-skew tolerance in seconds.
    #[must_use]
    pub const fn max_countersignature_clock_skew_seconds(&self) -> u64 {
        self.max_countersignature_clock_skew_seconds
    }

    /// Returns the fail-closed revocation checking mode.
    #[must_use]
    pub const fn revocation_check_mode(&self) -> AuthenticodeRevocationCheckMode {
        self.revocation_check_mode
    }

    /// Returns the process-boundary call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the maximum bounded retry attempts.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the optional base retry backoff duration in milliseconds (`Some` iff `max_retry_attempts > 0`).
    #[must_use]
    pub const fn retry_base_backoff_millis(&self) -> Option<u64> {
        self.retry_base_backoff_millis
    }

    /// Returns the optional maximum retry backoff duration in milliseconds (`Some` iff `max_retry_attempts > 0`).
    #[must_use]
    pub const fn retry_max_backoff_millis(&self) -> Option<u64> {
        self.retry_max_backoff_millis
    }
}

fn validate_allowed_sets(
    params: &AuthenticodeVerifierSettingsConstructorParams,
) -> Result<(), AuthenticodeVerifierSettingsError> {
    if params.allowed_target_architectures.is_empty() {
        return Err(AuthenticodeVerifierSettingsError::EmptyAllowedSet {
            field: AuthenticodeSettingsField::AllowedTargetArchitectures,
        });
    }
    if params.allowed_artifact_roles.is_empty() {
        return Err(AuthenticodeVerifierSettingsError::EmptyAllowedSet {
            field: AuthenticodeSettingsField::AllowedArtifactRoles,
        });
    }
    if params.allowed_update_channels.is_empty() {
        return Err(AuthenticodeVerifierSettingsError::EmptyAllowedSet {
            field: AuthenticodeSettingsField::AllowedUpdateChannels,
        });
    }
    Ok(())
}

fn validate_byte_ceilings(
    params: &AuthenticodeVerifierSettingsConstructorParams,
) -> Result<(), AuthenticodeVerifierSettingsError> {
    if params.max_artifact_bytes < MIN_VERIFIED_ARTIFACT_BYTES
        || params.max_artifact_bytes > MAX_VERIFIED_ARTIFACT_BYTES
    {
        return Err(
            AuthenticodeVerifierSettingsError::ArtifactByteCeilingOutOfRange {
                actual_bytes: params.max_artifact_bytes,
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
            },
        );
    }
    if params.max_signature_bundle_bytes < MIN_SIGNATURE_BUNDLE_BYTES
        || params.max_signature_bundle_bytes > MAX_SIGNATURE_BUNDLE_BYTES
    {
        return Err(
            AuthenticodeVerifierSettingsError::SignatureBundleByteCeilingOutOfRange {
                actual_bytes: params.max_signature_bundle_bytes,
                min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
                max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
            },
        );
    }
    if params.max_provenance_payload_bytes < MIN_PROVENANCE_PAYLOAD_BYTES
        || params.max_provenance_payload_bytes > MAX_PROVENANCE_PAYLOAD_BYTES
    {
        return Err(
            AuthenticodeVerifierSettingsError::ProvenancePayloadByteCeilingOutOfRange {
                actual_bytes: params.max_provenance_payload_bytes,
                min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
                max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
            },
        );
    }
    Ok(())
}

fn validate_trust_bounds(
    params: &AuthenticodeVerifierSettingsConstructorParams,
) -> Result<(), AuthenticodeVerifierSettingsError> {
    if params.max_trusted_signer_keys < MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS
        || params.max_trusted_signer_keys > MAX_TRUSTED_SIGNER_KEYS
    {
        return Err(
            AuthenticodeVerifierSettingsError::TrustedSignerKeyBoundOutOfRange {
                count: params.max_trusted_signer_keys,
                min_count: MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS,
                max_count: MAX_TRUSTED_SIGNER_KEYS,
            },
        );
    }
    if params.max_trusted_root_certs < MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS
        || params.max_trusted_root_certs > MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS
    {
        return Err(
            AuthenticodeVerifierSettingsError::TrustedRootCertBoundOutOfRange {
                count: params.max_trusted_root_certs,
                min_count: MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS,
                max_count: MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS,
            },
        );
    }
    if params.max_certificate_chain_depth < MIN_AUTHENTICODE_CERT_CHAIN_DEPTH
        || params.max_certificate_chain_depth > MAX_AUTHENTICODE_CERT_CHAIN_DEPTH
    {
        return Err(
            AuthenticodeVerifierSettingsError::CertificateChainDepthOutOfRange {
                depth: params.max_certificate_chain_depth,
                min_depth: MIN_AUTHENTICODE_CERT_CHAIN_DEPTH,
                max_depth: MAX_AUTHENTICODE_CERT_CHAIN_DEPTH,
            },
        );
    }
    if params.max_countersignature_clock_skew_seconds > MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS {
        return Err(
            AuthenticodeVerifierSettingsError::CountersignatureClockSkewOutOfRange {
                seconds: params.max_countersignature_clock_skew_seconds,
                max_seconds: MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
            },
        );
    }
    Ok(())
}

fn validate_deadline_and_retry(
    params: &AuthenticodeVerifierSettingsConstructorParams,
) -> Result<(), AuthenticodeVerifierSettingsError> {
    if params.call_deadline_millis < MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS
        || params.call_deadline_millis > MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS
    {
        return Err(AuthenticodeVerifierSettingsError::CallDeadlineOutOfRange {
            millis: params.call_deadline_millis,
            min_millis: MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS,
            max_millis: MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS,
        });
    }
    if params.max_retry_attempts > MAX_AUTHENTICODE_RETRY_ATTEMPTS {
        return Err(AuthenticodeVerifierSettingsError::RetryAttemptsOutOfRange {
            attempts: params.max_retry_attempts,
            max_attempts: MAX_AUTHENTICODE_RETRY_ATTEMPTS,
        });
    }
    if params.max_retry_attempts == 0 {
        if params.retry_base_backoff_millis.is_some() || params.retry_max_backoff_millis.is_some() {
            return Err(AuthenticodeVerifierSettingsError::UnexpectedRetryBackoffWithoutRetries);
        }
        return Ok(());
    }
    let Some(base_millis) = params.retry_base_backoff_millis else {
        return Err(
            AuthenticodeVerifierSettingsError::MissingRetryBackoffForRetries {
                field: AuthenticodeSettingsField::RetryBaseBackoffMillis,
            },
        );
    };
    let Some(max_millis) = params.retry_max_backoff_millis else {
        return Err(
            AuthenticodeVerifierSettingsError::MissingRetryBackoffForRetries {
                field: AuthenticodeSettingsField::RetryMaxBackoffMillis,
            },
        );
    };
    if !(MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS..=MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS)
        .contains(&base_millis)
    {
        return Err(
            AuthenticodeVerifierSettingsError::RetryBaseBackoffOutOfRange {
                millis: base_millis,
                min_millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
            },
        );
    }
    if !(MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS..=MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS)
        .contains(&max_millis)
    {
        return Err(
            AuthenticodeVerifierSettingsError::RetryMaxBackoffOutOfRange {
                millis: max_millis,
                min_millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
            },
        );
    }
    if max_millis < base_millis {
        return Err(
            AuthenticodeVerifierSettingsError::RetryMaxBackoffPrecedesBase {
                base_millis,
                max_millis,
            },
        );
    }
    if max_millis > params.call_deadline_millis {
        return Err(
            AuthenticodeVerifierSettingsError::RetryMaxBackoffExceedsDeadline {
                max_backoff_millis: max_millis,
                call_deadline_millis: params.call_deadline_millis,
            },
        );
    }
    Ok(())
}
