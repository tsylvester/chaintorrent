//! Implementations for validated value objects in [`super`].

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use package_host_port::declaration::{
    AliasStatementRecord, PackageAliasKey, PackageAliasKeyConstructorParams, PackageIntegrityDigest,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentTryNewReturn,
    HandshakeKeyCommitmentView, KeyCommitmentPreimageReturn, SignatureSchemeId,
};

use super::interface::{
    AdmitTarballBytesParams, AttestationPresenceKind, AttestationStatementConstructorParams,
    AttestationStatementFromPartsParams, AttestationStatementPreimage, AttestationStatementReturn,
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParams,
    IngestCallBudgetReturn, IngestDeclarationError, IngestIdentifier,
    MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES, MAX_INGEST_DEADLINE_MILLIS,
    MAX_INGEST_RETRY_ATTEMPTS, MAX_INGEST_RETRY_BACKOFF_MILLIS, MAX_UPSTREAM_TARBALL_CEILING_BYTES,
    MIN_INGEST_DEADLINE_MILLIS, MIN_INGEST_RETRY_BACKOFF_MILLIS,
    MIN_UPSTREAM_TARBALL_CEILING_BYTES, PublishedSourceKey, PublishedSourceKeyConstructorParams,
    PublishedSourceKeyReturn, TarballBytesAdmissionReturn, UpstreamReleaseAttestation,
    UpstreamTarballSizeCeiling, UpstreamTarballSizeCeilingConstructorParams,
    UpstreamTarballSizeCeilingReturn,
};

impl UpstreamTarballSizeCeiling {
    /// Validates and seals an upstream tarball byte ceiling within `MIN_UPSTREAM_TARBALL_CEILING_BYTES..=MAX_UPSTREAM_TARBALL_CEILING_BYTES`.
    pub fn try_new(
        params: UpstreamTarballSizeCeilingConstructorParams,
    ) -> UpstreamTarballSizeCeilingReturn {
        if !(MIN_UPSTREAM_TARBALL_CEILING_BYTES..=MAX_UPSTREAM_TARBALL_CEILING_BYTES)
            .contains(&params.max_bytes)
        {
            return Err(IngestDeclarationError::TarballCeilingOutOfBounds {
                attempted_bytes: params.max_bytes,
                min_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
                max_bytes: MAX_UPSTREAM_TARBALL_CEILING_BYTES,
            });
        }
        Ok(Self {
            max_bytes: params.max_bytes,
        })
    }

    /// Returns the validated maximum upstream tarball response byte ceiling.
    #[must_use]
    pub const fn max_bytes(self) -> u32 {
        self.max_bytes
    }

    /// Admits a borrowed upstream HTTP tarball slice after enforcing ceiling, `Content-Length` consistency, and non-emptiness (`FF-01`).
    pub fn admit_tarball_bytes<'a>(
        &self,
        params: AdmitTarballBytesParams<'a>,
    ) -> TarballBytesAdmissionReturn<'a> {
        let ceiling_u64 = u64::from(self.max_bytes);
        if let Some(declared) = params.declared_content_length
            && declared > ceiling_u64
        {
            return Err(IngestDeclarationError::TarballExceedsCeiling {
                actual_bytes: declared,
                ceiling_bytes: self.max_bytes,
            });
        }
        let Ok(actual_bytes) = u64::try_from(params.raw_bytes.len()) else {
            return Err(IngestDeclarationError::TarballExceedsCeiling {
                actual_bytes: u64::MAX,
                ceiling_bytes: self.max_bytes,
            });
        };
        if actual_bytes > ceiling_u64 {
            return Err(IngestDeclarationError::TarballExceedsCeiling {
                actual_bytes,
                ceiling_bytes: self.max_bytes,
            });
        }
        if let Some(declared) = params.declared_content_length
            && declared != actual_bytes
        {
            return Err(IngestDeclarationError::TarballContentLengthMismatch {
                declared_content_length: declared,
                actual_bytes,
            });
        }
        if params.raw_bytes.is_empty() {
            return Err(IngestDeclarationError::EmptyTarballPayload);
        }
        Ok(params.raw_bytes)
    }
}

impl IngestCallBudget {
    /// Validates and seals a process-boundary deadline and bounded retry budget (`FF-01`).
    pub fn try_new(params: IngestCallBudgetConstructorParams) -> IngestCallBudgetReturn {
        if !(MIN_INGEST_DEADLINE_MILLIS..=MAX_INGEST_DEADLINE_MILLIS)
            .contains(&params.deadline_millis)
        {
            return Err(IngestDeclarationError::DeadlineOutOfBounds {
                attempted_millis: params.deadline_millis,
                min_millis: MIN_INGEST_DEADLINE_MILLIS,
                max_millis: MAX_INGEST_DEADLINE_MILLIS,
            });
        }
        if params.max_attempts == 0 || params.max_attempts > MAX_INGEST_RETRY_ATTEMPTS {
            return Err(IngestDeclarationError::RetryAttemptsOutOfBounds {
                attempted_count: params.max_attempts,
                max_count: MAX_INGEST_RETRY_ATTEMPTS,
            });
        }
        if !(MIN_INGEST_RETRY_BACKOFF_MILLIS..=MAX_INGEST_RETRY_BACKOFF_MILLIS)
            .contains(&params.base_backoff_millis)
            || (params.max_attempts > 1 && params.base_backoff_millis > params.deadline_millis)
        {
            return Err(IngestDeclarationError::RetryBackoffOutOfBounds {
                attempted_millis: params.base_backoff_millis,
                min_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_INGEST_RETRY_BACKOFF_MILLIS,
                deadline_millis: params.deadline_millis,
            });
        }
        Ok(Self {
            deadline_millis: params.deadline_millis,
            max_attempts: params.max_attempts,
            base_backoff_millis: params.base_backoff_millis,
        })
    }

    /// Returns the validated call deadline in milliseconds.
    #[must_use]
    pub const fn deadline_millis(self) -> u64 {
        self.deadline_millis
    }

    /// Returns the validated total attempt ceiling including the initial try.
    #[must_use]
    pub const fn max_attempts(self) -> u8 {
        self.max_attempts
    }

    /// Returns the validated single-step retry base backoff in milliseconds.
    #[must_use]
    pub const fn base_backoff_millis(self) -> u64 {
        self.base_backoff_millis
    }
}

impl PublishedSourceKey {
    /// Validates and seals a governance-published upstream registry `SourceKey` record (`LC08`, `PC-02`, `S30`).
    pub fn try_new(params: PublishedSourceKeyConstructorParams) -> PublishedSourceKeyReturn {
        if !IngestAttestationSchemePolicy::EcdsaP256OrP384.admits_signature_scheme(params.scheme_id)
        {
            return Err(IngestDeclarationError::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                scheme_id: params.scheme_id,
            });
        }
        if params.key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(IngestDeclarationError::AllZeroSourceKeyId);
        }
        if !params.public_key_bytes.is_empty()
            && params.public_key_bytes.iter().all(|byte| *byte == 0_u8)
        {
            return Err(IngestDeclarationError::AllZeroSourcePublicKey);
        }
        params
            .scheme_id
            .frame_commitment_preimage(&params.public_key_bytes)
            .map_err(IngestDeclarationError::KeyCommitment)?;
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            view: HandshakeKeyCommitmentView {
                scheme_id: params.scheme_id,
                commitment: params.key_id,
            },
        })
        .map_err(IngestDeclarationError::KeyCommitment)?;
        if params.active_from_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IngestDeclarationError::ZeroSourceKeyActivationTimestamp);
        }
        if let Some(revoked_at) = params.revoked_at_unix_millis
            && revoked_at < params.active_from_unix_millis
        {
            return Err(IngestDeclarationError::RevocationPrecedesActivation {
                active_from_unix_millis: params.active_from_unix_millis,
                revoked_at_unix_millis: revoked_at,
            });
        }
        Ok(Self {
            source_id: params.source_id,
            scheme_id: params.scheme_id,
            key_id: params.key_id,
            public_key_bytes: params.public_key_bytes,
            active_from_unix_millis: params.active_from_unix_millis,
            revoked_at_unix_millis: params.revoked_at_unix_millis,
        })
    }

    /// Returns the owning upstream ingest source identifier.
    #[must_use]
    pub const fn source_id(&self) -> IngestIdentifier {
        self.source_id
    }

    /// Returns the external signature scheme (`EcdsaP256` or `EcdsaP384`).
    #[must_use]
    pub const fn scheme_id(&self) -> SignatureSchemeId {
        self.scheme_id
    }

    /// Borrows the fixed non-zero `64`-byte `SourceKey` identifier.
    #[must_use]
    pub const fn key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.key_id
    }

    /// Borrows the canonical `SEC1` compressed or uncompressed elliptic-curve public-key bytes.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Returns the key activation timestamp in Unix milliseconds.
    #[must_use]
    pub const fn active_from_unix_millis(&self) -> u64 {
        self.active_from_unix_millis
    }

    /// Returns the optional key revocation timestamp in Unix milliseconds.
    #[must_use]
    pub const fn revoked_at_unix_millis(&self) -> Option<u64> {
        self.revoked_at_unix_millis
    }

    /// Frames the domain-separated `CT-KEY-COMMIT-V1` commitment preimage over `self.public_key_bytes`.
    pub fn commitment_preimage(&self) -> KeyCommitmentPreimageReturn {
        self.scheme_id
            .frame_commitment_preimage(&self.public_key_bytes)
    }

    /// Encodes `(self.scheme_id, self.key_id)` as a [`HandshakeKeyCommitment`] under [`HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner`].
    pub fn to_handshake_key_commitment(&self) -> HandshakeKeyCommitmentTryNewReturn {
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            view: HandshakeKeyCommitmentView {
                scheme_id: self.scheme_id,
                commitment: self.key_id,
            },
        })
    }

    /// Returns `true` strictly when `observed_at_unix_millis` lies within `[active_from_unix_millis, revoked_at_unix_millis)`.
    #[must_use]
    pub const fn is_active_at(&self, observed_at_unix_millis: u64) -> bool {
        if observed_at_unix_millis < self.active_from_unix_millis {
            return false;
        }
        match self.revoked_at_unix_millis {
            Some(revoked_at) => observed_at_unix_millis < revoked_at,
            None => true,
        }
    }
}

impl AttestationStatementPreimage {
    /// Infallibly formats canonical `"<package_name>@<version>:<sri_integrity>"` from validated inputs (`FF-01`, `LC08`).
    #[must_use]
    pub fn from_alias_and_integrity(params: AttestationStatementFromPartsParams) -> Self {
        let canonical_statement = format!(
            "{}:{}",
            params.alias_key.opaque_key_string(),
            params.covered_integrity.to_sri_string(),
        );
        Self {
            alias_key: params.alias_key,
            covered_integrity: params.covered_integrity,
            canonical_statement,
        }
    }

    /// Validates an untrusted canonical `"<package_name>@<version>:sha512-<88-char-base64>"` release-attestation preimage (`FF-01`).
    pub fn try_new(params: AttestationStatementConstructorParams) -> AttestationStatementReturn {
        let byte_length = params.statement.len();
        if byte_length == 0 || byte_length > MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES {
            return Err(
                IngestDeclarationError::InvalidAttestationStatementPreimage { byte_length },
            );
        }
        let Some((alias_part, sri_part)) = params.statement.split_once(':') else {
            return Err(
                IngestDeclarationError::InvalidAttestationStatementPreimage { byte_length },
            );
        };
        if sri_part.contains(':') {
            return Err(
                IngestDeclarationError::InvalidAttestationStatementPreimage { byte_length },
            );
        }
        let alias_key = PackageAliasKey::try_new(PackageAliasKeyConstructorParams {
            specifier: alias_part.to_owned(),
        })
        .map_err(IngestDeclarationError::PackageHostDeclaration)?;
        let covered_integrity = PackageIntegrityDigest::try_from_sri_str(sri_part)
            .map_err(IngestDeclarationError::PackageHostDeclaration)?;
        let canonical = Self::from_alias_and_integrity(AttestationStatementFromPartsParams {
            alias_key,
            covered_integrity,
        });
        if params.statement != canonical.canonical_statement {
            return Err(
                IngestDeclarationError::InvalidAttestationStatementPreimage { byte_length },
            );
        }
        Ok(canonical)
    }

    /// Borrows the covered [`PackageAliasKey`].
    #[must_use]
    pub const fn alias_key(&self) -> &PackageAliasKey {
        &self.alias_key
    }

    /// Returns the covered [`PackageIntegrityDigest`].
    #[must_use]
    pub const fn covered_integrity(&self) -> PackageIntegrityDigest {
        self.covered_integrity
    }

    /// Borrows the canonical `"<package_name>@<version>:<sri_integrity>"` UTF-8 statement string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical_statement
    }

    /// Borrows the canonical UTF-8 statement bytes signed by upstream registry keys.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.canonical_statement.as_bytes()
    }
}

impl UpstreamReleaseAttestation {
    /// Projects this validated outcome onto its closed [`AttestationPresenceKind`].
    #[must_use]
    pub const fn presence_kind(&self) -> AttestationPresenceKind {
        match self {
            Self::VerifiedSignature { .. } => AttestationPresenceKind::VerifiedSignature,
            Self::RecordedAbsence => AttestationPresenceKind::RecordedAbsence,
        }
    }

    /// Projects this validated outcome onto a [`package_host_port::declaration::AliasStatementRecord`].
    #[must_use]
    pub fn to_alias_statement_record(&self) -> AliasStatementRecord {
        match self {
            Self::VerifiedSignature {
                signed_statement, ..
            } => AliasStatementRecord::SignedStatement(signed_statement.clone()),
            Self::RecordedAbsence => AliasStatementRecord::RecordedAbsence,
        }
    }
}
