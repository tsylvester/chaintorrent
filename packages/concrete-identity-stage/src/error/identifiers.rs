//! Closed-set `ALL` tables, canonical `name()` spellings, secret-free `Display` implementations for domain-local refusal enums, and form-descriptor-only `Debug` for [`super::IdentityLifecycleProjectionParams`].

use std::fmt::{self, Debug, Display, Formatter};

use identity_stage_port::error::IdentityStageUnconsumedInputForm;

use super::interface::{
    BackupPolicyRefusal, BackupVerificationPhase, IdentityLifecycleErrorKind,
    IdentityLifecycleProjectionParams, LifecycleStageRefusal, OfflineKitRefusal,
    RecoveryBundleRefusal, RestoreFsmRefusal, RestoreFsmState,
};

impl IdentityLifecycleErrorKind {
    /// All `24` closed [`IdentityLifecycleErrorKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 24] = [
        Self::Entropy,
        Self::Clock,
        Self::IdempotencyStore,
        Self::AtRestCipher,
        Self::Hashing,
        Self::Kdf,
        Self::Signature,
        Self::ChainForms,
        Self::Envelope,
        Self::Chain,
        Self::QuorumView,
        Self::Custody,
        Self::PairingStage,
        Self::Wallet,
        Self::Identity,
        Self::Submission,
        Self::DeclarationPolicy,
        Self::StageDeclaration,
        Self::CompositionRefusal,
        Self::RecoveryBundle,
        Self::OfflineKit,
        Self::BackupPolicy,
        Self::RestoreFsm,
        Self::LifecycleStage,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this closed error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Entropy => "entropy",
            Self::Clock => "clock",
            Self::IdempotencyStore => "idempotency_store",
            Self::AtRestCipher => "at_rest_cipher",
            Self::Hashing => "hashing",
            Self::Kdf => "kdf",
            Self::Signature => "signature",
            Self::ChainForms => "chain_forms",
            Self::Envelope => "envelope",
            Self::Chain => "chain",
            Self::QuorumView => "quorum_view",
            Self::Custody => "custody",
            Self::PairingStage => "pairing_stage",
            Self::Wallet => "wallet",
            Self::Identity => "identity",
            Self::Submission => "submission",
            Self::DeclarationPolicy => "declaration_policy",
            Self::StageDeclaration => "stage_declaration",
            Self::CompositionRefusal => "composition_refusal",
            Self::RecoveryBundle => "recovery_bundle",
            Self::OfflineKit => "offline_kit",
            Self::BackupPolicy => "backup_policy",
            Self::RestoreFsm => "restore_fsm",
            Self::LifecycleStage => "lifecycle_stage",
        }
    }
}

impl BackupVerificationPhase {
    /// All `4` closed [`BackupVerificationPhase`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::BundleParseAndAdmit,
        Self::KdfAndKeyCommitment,
        Self::AeadDecryptAndVerify,
        Self::ReceiptPersistence,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this verification phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BundleParseAndAdmit => "bundle_parse_and_admit",
            Self::KdfAndKeyCommitment => "kdf_and_key_commitment",
            Self::AeadDecryptAndVerify => "aead_decrypt_and_verify",
            Self::ReceiptPersistence => "receipt_persistence",
        }
    }
}

impl RestoreFsmState {
    /// All `10` closed [`RestoreFsmState`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::ProfileEntry,
        Self::CacheAndHealthGate,
        Self::CrashResumeAndRoleGate,
        Self::FreshProfileBranch,
        Self::LocalContinuityAndPreBinding,
        Self::QuorumPreflight,
        Self::BindingOrRotation,
        Self::RootSeedRecovery,
        Self::OverflowBackfill,
        Self::ActiveSignerAudit,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this restore-FSM state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProfileEntry => "profile_entry",
            Self::CacheAndHealthGate => "cache_and_health_gate",
            Self::CrashResumeAndRoleGate => "crash_resume_and_role_gate",
            Self::FreshProfileBranch => "fresh_profile_branch",
            Self::LocalContinuityAndPreBinding => "local_continuity_and_pre_binding",
            Self::QuorumPreflight => "quorum_preflight",
            Self::BindingOrRotation => "binding_or_rotation",
            Self::RootSeedRecovery => "root_seed_recovery",
            Self::OverflowBackfill => "overflow_backfill",
            Self::ActiveSignerAudit => "active_signer_audit",
        }
    }
}

impl Display for RecoveryBundleRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::BytesExceedMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "recovery bundle byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::InvalidUtf8 => f.write_str("recovery bundle payload is not valid UTF-8"),
            Self::JsonDepthExceedsMaximum { max_depth } => {
                write!(f, "recovery bundle JSON depth exceeds maximum {max_depth}")
            }
            Self::DuplicateJsonKey { key } => {
                write!(f, "recovery bundle contains duplicate JSON key `{key}`")
            }
            Self::UnknownJsonField { field_name } => {
                write!(
                    f,
                    "recovery bundle contains unknown JSON field `{field_name}`"
                )
            }
            Self::MalformedSyntax => f.write_str("recovery bundle JSON syntax is malformed"),
            Self::UnsupportedBundleVersion { version_text } => {
                write!(f, "unsupported recovery bundle version `{version_text}`")
            }
            Self::UnsupportedKdfProfile { profile_text } => {
                write!(
                    f,
                    "unsupported recovery bundle KDF profile `{profile_text}`"
                )
            }
            Self::Argon2idBoundsRefused => {
                f.write_str("recovery bundle Argon2id parameters refused by configured bounds")
            }
            Self::Argon2idDerivationFailed => {
                f.write_str("recovery bundle Argon2id key derivation failed before custody")
            }
            Self::PassphrasePolicyRefused => {
                f.write_str("recovery bundle passphrase refused by policy")
            }
            Self::InvalidAadOrCiphertextFraming => {
                f.write_str("recovery bundle AAD or ciphertext framing is invalid")
            }
            Self::KeyCommitmentMismatch => {
                f.write_str("recovery bundle key commitment verification failed")
            }
            Self::AeadAuthenticationFailed => {
                f.write_str("recovery bundle AEAD authentication failed")
            }
            Self::ProvenanceSignatureInvalid => {
                f.write_str("recovery bundle ML-DSA-87 provenance signature verification failed")
            }
        }
    }
}

impl Display for OfflineKitRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlaintextHolderSeedForbidden => {
                f.write_str("plaintext holder_seed offline kit export is forbidden")
            }
            Self::QrCapacityExceeded {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "offline kit QR payload length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::InvalidBech32mEncoding => {
                f.write_str("offline kit Bech32m encoding or checksum is invalid")
            }
            Self::Bech32mLineLengthExceeded {
                actual_chars,
                max_chars,
            } => write!(
                f,
                "offline kit Bech32m line length {actual_chars} exceeds maximum {max_chars}"
            ),
            Self::IncompleteBech32mSequence {
                expected_chunks,
                observed_chunks,
            } => write!(
                f,
                "offline kit Bech32m sequence incomplete: observed {observed_chunks} of {expected_chunks} chunks"
            ),
            Self::CompanionSheetRenderFailed => {
                f.write_str("offline kit companion sheet rendering failed")
            }
        }
    }
}

impl Display for BackupPolicyRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tier2GateBlocked { gate_name } => {
                write!(f, "tier 2 backup gate blocked: {gate_name}")
            }
            Self::Tier3RemovalConfirmationRequired => {
                f.write_str("tier 3 explicit backup removal confirmation required")
            }
            Self::RoundTripVerificationFailed { phase } => write!(
                f,
                "setup round-trip backup verification failed in phase {}",
                phase.name()
            ),
            Self::ReceiptPrincipalMismatch => {
                f.write_str("backup verification receipt principal mismatch")
            }
            Self::ReceiptStaleOrMissing => {
                f.write_str("backup verification receipt is stale or missing")
            }
        }
    }
}

impl Display for RestoreFsmRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::CacheOnlyModeForbidden => {
                f.write_str("fresh-profile restore is forbidden in cache-only mode")
            }
            Self::HealthyProfilePreserved => {
                f.write_str("existing healthy profile preserved; restore refused")
            }
            Self::ReaderRoleForbidden => {
                f.write_str("fresh-profile restore is forbidden for reader device role")
            }
            Self::FreshProfileBranchUnselected => {
                f.write_str("fresh-profile restore branch was not explicitly selected")
            }
            Self::LocalContinuityFailed => {
                f.write_str("restore local continuity verification failed")
            }
            Self::QuorumPreflightHalted => {
                f.write_str("restore quorum preflight halted before custody writes")
            }
            Self::PreBindingGateRefused { chain_forms } => write!(
                f,
                "restore pre-binding gate refused for chain forms {}",
                chain_forms.name()
            ),
            Self::ExplicitRotationRequiresOnChainFirst => {
                f.write_str("explicit rotation requires on-chain ML-DSA-87 rotation first")
            }
            Self::OverflowBackfillInterrupted {
                chunk_index,
                total_chunks,
            } => write!(
                f,
                "overflow backfill interrupted at chunk {chunk_index} of {total_chunks}"
            ),
            Self::LastControlBranchProtected => {
                f.write_str("last active control branch is protected against removal")
            }
            Self::InvalidStateTransition {
                from_state,
                to_state,
            } => write!(
                f,
                "invalid restore FSM transition from {} to {}",
                from_state.name(),
                to_state.name()
            ),
        }
    }
}

impl Display for LifecycleStageRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnvelopeKeyOverlapsWalletKey => {
                f.write_str("recipient envelope key overlaps external wallet key")
            }
            Self::PqRotationRequiresExistingAnchor => {
                f.write_str("ML-DSA-87 key commitment rotation requires an existing anchor")
            }
            Self::RevocationViewStale {
                observed_age_seconds,
                max_age_seconds,
            } => write!(
                f,
                "revocation state view age {observed_age_seconds}s exceeds maximum {max_age_seconds}s"
            ),
            Self::CustodyUpgradeVerificationFailed {
                previous_version,
                target_version,
            } => write!(
                f,
                "custody in-place upgrade verification failed from version {previous_version} to {target_version}"
            ),
            Self::AuthorityRotationBindingDrift => {
                f.write_str("authority rotation detected parameter-set or deployment binding drift")
            }
            Self::MissingInFlightCheckpoint => {
                f.write_str("missing in-flight idempotency checkpoint for key-only resume")
            }
        }
    }
}

impl Debug for IdentityLifecycleProjectionParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityLifecycleProjectionParams")
            .field("operation", &self.operation)
            .field(
                "unconsumed_input_form",
                &IdentityStageUnconsumedInputForm::from_unconsumed_inputs(&self.unconsumed_inputs),
            )
            .finish()
    }
}
