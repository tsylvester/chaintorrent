//! Implementations for closed-set admission identifiers, secret key pattern projections, and boundary key classification in [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use pairing_stage_port::declaration::{
    PairingCommitRevealFormDescriptor, PairingSasConfirmationFormDescriptor,
};

use crate::declaration::{
    ForbiddenSettingKind, ProtocolFixedFieldKind, SettingIdentifier, TraceExportTargetIdentifier,
};

use super::interface_identifiers::{
    ActiveTraceExportTarget, LoopbackHostKind, MAX_SETTING_KEY_BYTES, MetricsRetentionPreset,
    PublisherCatalogDisclosureKind, SecretKeyPatternKind, SettingsAdmissionKeyClassification,
    SettingsAdmissionTargetKind, ValidatedPairingAntiGrindingPair,
};

impl SettingsAdmissionTargetKind {
    /// All `6` closed [`SettingsAdmissionTargetKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::DeclaredSetting,
        Self::ProtocolFixedField,
        Self::ForbiddenSetting,
        Self::SecretKeyPattern,
        Self::KeyCeilingExceeded,
        Self::UnknownKey,
    ];

    /// Returns the canonical lowercase snake-case spelling for this target classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclaredSetting => "declared_setting",
            Self::ProtocolFixedField => "protocol_fixed_field",
            Self::ForbiddenSetting => "forbidden_setting",
            Self::SecretKeyPattern => "secret_key_pattern",
            Self::KeyCeilingExceeded => "key_ceiling_exceeded",
            Self::UnknownKey => "unknown_key",
        }
    }
}

impl SecretKeyPatternKind {
    /// All `11` closed [`SecretKeyPatternKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 11] = [
        Self::PrivateKey,
        Self::SecretKey,
        Self::HolderSeed,
        Self::Mnemonic,
        Self::Passphrase,
        Self::AuthToken,
        Self::CredentialMaterial,
        Self::DecryptedCredential,
        Self::PieceGroupKey,
        Self::WrappingKey,
        Self::IssuanceSecret,
    ];

    /// Returns the canonical lowercase snake-case spelling for this secret key pattern.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrivateKey => "private_key",
            Self::SecretKey => "secret_key",
            Self::HolderSeed => "holder_seed",
            Self::Mnemonic => "mnemonic",
            Self::Passphrase => "passphrase",
            Self::AuthToken => "auth_token",
            Self::CredentialMaterial => "credential_material",
            Self::DecryptedCredential => "decrypted_credential",
            Self::PieceGroupKey => "piece_group_key",
            Self::WrappingKey => "wrapping_key",
            Self::IssuanceSecret => "issuance_secret",
        }
    }

    /// Projects this secret key pattern onto its matching [`SecretMaterialKind`] when deterministically known.
    #[must_use]
    pub const fn secret_material_kind(self) -> Option<SecretMaterialKind> {
        match self {
            Self::HolderSeed => Some(SecretMaterialKind::HolderSeed),
            Self::DecryptedCredential => Some(SecretMaterialKind::DecryptedCredential),
            Self::PieceGroupKey => Some(SecretMaterialKind::PieceGroupKey),
            Self::WrappingKey => Some(SecretMaterialKind::WrappingKey),
            Self::IssuanceSecret => Some(SecretMaterialKind::IssuanceSecret),
            Self::PrivateKey
            | Self::SecretKey
            | Self::Mnemonic
            | Self::Passphrase
            | Self::AuthToken
            | Self::CredentialMaterial => None,
        }
    }

    /// Projects this secret key pattern onto its matching [`SecretCustodyClass`] when deterministically known.
    #[must_use]
    pub const fn custody_class(self) -> Option<SecretCustodyClass> {
        match self.secret_material_kind() {
            Some(kind) => Some(kind.custody_class()),
            None => None,
        }
    }

    const fn from_secret_material_kind(kind: SecretMaterialKind) -> Self {
        match kind {
            SecretMaterialKind::IdentitySigningKey
            | SecretMaterialKind::PostQuantumAnchorKey
            | SecretMaterialKind::RecipientEnvelopeSecret => Self::PrivateKey,
            SecretMaterialKind::IssuanceSecret => Self::IssuanceSecret,
            SecretMaterialKind::HolderSeed | SecretMaterialKind::PublisherDerivationSeed => {
                Self::HolderSeed
            }
            SecretMaterialKind::WrappingKey => Self::WrappingKey,
            SecretMaterialKind::DecryptedCredential => Self::DecryptedCredential,
            SecretMaterialKind::PieceGroupKey => Self::PieceGroupKey,
            SecretMaterialKind::VerificationSecret
            | SecretMaterialKind::CipherState
            | SecretMaterialKind::EphemeralPairingSecret
            | SecretMaterialKind::TrapdoorSetupIntermediate
            | SecretMaterialKind::ProtocolWitness
            | SecretMaterialKind::DerivedKeyMaterial
            | SecretMaterialKind::EntropyDraw => Self::SecretKey,
        }
    }
}

impl LoopbackHostKind {
    /// All `3` closed [`LoopbackHostKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Ipv4Loopback, Self::Ipv6Loopback, Self::Localhost];

    /// Returns the canonical spelling for this loopback host literal.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.host_literal()
    }

    /// Returns the exact authority host literal for infallible loopback URL construction.
    #[must_use]
    pub const fn host_literal(self) -> &'static str {
        match self {
            Self::Ipv4Loopback => "127.0.0.1",
            Self::Ipv6Loopback => "[::1]",
            Self::Localhost => "localhost",
        }
    }
}

impl PublisherCatalogDisclosureKind {
    /// All `2` closed [`PublisherCatalogDisclosureKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::PublicPlaintext, Self::ConfidentialEncrypted];

    /// Returns the canonical lowercase snake-case spelling for this disclosure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicPlaintext => "public_plaintext",
            Self::ConfidentialEncrypted => "confidential_encrypted",
        }
    }

    /// Returns `true` solely on [`Self::PublicPlaintext`], enforcing `LC-03` public-plaintext launch on `Base`.
    #[must_use]
    pub const fn is_public_plaintext(self) -> bool {
        match self {
            Self::PublicPlaintext => true,
            Self::ConfidentialEncrypted => false,
        }
    }
}

impl ActiveTraceExportTarget {
    /// All `2` closed [`ActiveTraceExportTarget`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::OtlpGrpcTls13, Self::OtlpHttpTls13];

    /// Returns the canonical lowercase snake-case spelling for this remote trace export target.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OtlpGrpcTls13 => "otlp_grpc_tls13",
            Self::OtlpHttpTls13 => "otlp_http_tls13",
        }
    }

    /// Infallibly widens this active target into [`TraceExportTargetIdentifier`].
    #[must_use]
    pub const fn into_trace_export_target(self) -> TraceExportTargetIdentifier {
        match self {
            Self::OtlpGrpcTls13 => TraceExportTargetIdentifier::OtlpGrpcTls13,
            Self::OtlpHttpTls13 => TraceExportTargetIdentifier::OtlpHttpTls13,
        }
    }
}

impl MetricsRetentionPreset {
    /// All `4` closed [`MetricsRetentionPreset`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::OneDay24h,
        Self::SevenDays168h,
        Self::ThirtyDays720h,
        Self::OneYear8760h,
    ];

    /// Returns the canonical lowercase snake-case spelling for this retention preset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OneDay24h => "one_day_24h",
            Self::SevenDays168h => "seven_days_168h",
            Self::ThirtyDays720h => "thirty_days_720h",
            Self::OneYear8760h => "one_year_8760h",
        }
    }

    /// Returns the exact retention window in hours (`24`, `168`, `720`, or `8_760`).
    #[must_use]
    pub const fn hours(self) -> u32 {
        match self {
            Self::OneDay24h => 24,
            Self::SevenDays168h => 168,
            Self::ThirtyDays720h => 720,
            Self::OneYear8760h => 8_760,
        }
    }
}

impl ValidatedPairingAntiGrindingPair {
    /// All `3` closed [`ValidatedPairingAntiGrindingPair`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::Qr512WithOutOfBandPresence,
        Self::Qr512WithInteractiveSas,
        Self::CommitThenRevealWithInteractiveSas,
    ];

    /// Returns the canonical lowercase snake-case spelling for this anti-grinding pair.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Qr512WithOutOfBandPresence => "qr_512_with_out_of_band_presence",
            Self::Qr512WithInteractiveSas => "qr_512_with_interactive_sas",
            Self::CommitThenRevealWithInteractiveSas => "commit_then_reveal_with_interactive_sas",
        }
    }

    /// Projects this pair onto its [`PairingCommitRevealFormDescriptor`].
    #[must_use]
    pub const fn commit_reveal_form(self) -> PairingCommitRevealFormDescriptor {
        match self {
            Self::Qr512WithOutOfBandPresence | Self::Qr512WithInteractiveSas => {
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment
            }
            Self::CommitThenRevealWithInteractiveSas => {
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
            }
        }
    }

    /// Projects this pair onto its [`PairingSasConfirmationFormDescriptor`].
    #[must_use]
    pub const fn sas_confirmation_form(self) -> PairingSasConfirmationFormDescriptor {
        match self {
            Self::Qr512WithOutOfBandPresence => {
                PairingSasConfirmationFormDescriptor::QrOutOfBandPresence
            }
            Self::Qr512WithInteractiveSas | Self::CommitThenRevealWithInteractiveSas => {
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval
            }
        }
    }
}

impl SettingsAdmissionKeyClassification {
    /// Classifies an untrusted raw setting key ahead of admission, checking [`MAX_SETTING_KEY_BYTES`] first (`XA-01`, `ST-01`, `ST-03`, `ST-08`).
    #[must_use]
    pub fn classify(raw_key: &str) -> Self {
        if raw_key.len() > MAX_SETTING_KEY_BYTES {
            return Self::KeyCeilingExceeded {
                actual_bytes: raw_key.len(),
            };
        }
        if raw_key.is_empty() {
            return Self::UnknownKey;
        }
        if let Ok(kind) = ForbiddenSettingKind::try_from_name(raw_key) {
            return Self::ForbiddenSetting(kind);
        }
        if let Ok(field) = ProtocolFixedFieldKind::try_from_name(raw_key) {
            return Self::ProtocolFixedField(field);
        }
        for material in SecretMaterialKind::ALL {
            if raw_key == material.name() {
                return Self::SecretKeyPattern {
                    pattern: SecretKeyPatternKind::from_secret_material_kind(material),
                    material_kind: Some(material),
                    custody_class: Some(material.custody_class()),
                };
            }
        }
        let lower = raw_key.to_ascii_lowercase();
        for pattern in SecretKeyPatternKind::ALL {
            if lower == pattern.name() {
                return Self::SecretKeyPattern {
                    pattern,
                    material_kind: pattern.secret_material_kind(),
                    custody_class: pattern.custody_class(),
                };
            }
        }
        if let Ok(setting) = SettingIdentifier::try_from_name(raw_key) {
            return Self::DeclaredSetting(setting);
        }
        for pattern in SecretKeyPatternKind::ALL {
            if lower.contains(pattern.name()) {
                return Self::SecretKeyPattern {
                    pattern,
                    material_kind: pattern.secret_material_kind(),
                    custody_class: pattern.custody_class(),
                };
            }
        }
        for material in SecretMaterialKind::ALL {
            if lower.contains(material.name()) {
                return Self::SecretKeyPattern {
                    pattern: SecretKeyPatternKind::from_secret_material_kind(material),
                    material_kind: Some(material),
                    custody_class: Some(material.custody_class()),
                };
            }
        }
        Self::UnknownKey
    }

    /// Bijectively projects this key classification onto its closed [`SettingsAdmissionTargetKind`].
    #[must_use]
    pub const fn target_kind(self) -> SettingsAdmissionTargetKind {
        match self {
            Self::DeclaredSetting(_) => SettingsAdmissionTargetKind::DeclaredSetting,
            Self::ProtocolFixedField(_) => SettingsAdmissionTargetKind::ProtocolFixedField,
            Self::ForbiddenSetting(_) => SettingsAdmissionTargetKind::ForbiddenSetting,
            Self::SecretKeyPattern { .. } => SettingsAdmissionTargetKind::SecretKeyPattern,
            Self::KeyCeilingExceeded { .. } => SettingsAdmissionTargetKind::KeyCeilingExceeded,
            Self::UnknownKey => SettingsAdmissionTargetKind::UnknownKey,
        }
    }
}
