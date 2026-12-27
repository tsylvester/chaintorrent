//! Closed error-classification identifier constants, canonical spellings, nonzero `u8` wire codes, boundary admissions, and [`KeyringCustodyErrorIdentifierRefusal`] trait implementations for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    KeyringBackupExportPresenceReason, KeyringBackupExportPresenceReasonAdmissionReturn,
    KeyringBlobFramingReason, KeyringBlobFramingReasonAdmissionReturn, KeyringCustodyErrorDomain,
    KeyringCustodyErrorDomainAdmissionReturn, KeyringCustodyErrorIdentifierRefusal,
    KeyringCustodyFailureCategory, KeyringCustodyFailureCategoryAdmissionReturn,
    KeyringCustodyInnerPortFamily, KeyringCustodyInnerPortFamilyAdmissionReturn,
    KeyringDeadlineTarget, KeyringDeadlineTargetAdmissionReturn, KeyringRecoveryVerificationReason,
    KeyringRecoveryVerificationReasonAdmissionReturn, KeyringUpgradeVerificationReason,
    KeyringUpgradeVerificationReasonAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: KeyringCustodyErrorDomain,
    name: &str,
) -> Result<T, KeyringCustodyErrorIdentifierRefusal> {
    for &variant in all {
        if name_of(variant) == name {
            return Ok(variant);
        }
    }
    Err(KeyringCustodyErrorIdentifierRefusal::UnrecognizedName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: KeyringCustodyErrorDomain,
    wire_code: u8,
) -> Result<T, KeyringCustodyErrorIdentifierRefusal> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(KeyringCustodyErrorIdentifierRefusal::InvalidWireCode { domain, wire_code })
}

macro_rules! impl_closed_error_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending derived `Ord` and nonzero `wire_code` order (`0_u8` reserved).
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the canonical lowercase snake-case spelling of `self`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary canonical text spelling into [`Self`], failing closed on unknown text.
            ///
            /// # Errors
            ///
            /// Returns [`KeyringCustodyErrorIdentifierRefusal::UnrecognizedName`] when `name` matches no variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code into [`Self`], failing closed on `0_u8` or unknown codes.
            ///
            /// # Errors
            ///
            /// Returns [`KeyringCustodyErrorIdentifierRefusal::InvalidWireCode`] when `wire_code` matches no variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = KeyringCustodyErrorIdentifierRefusal;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = KeyringCustodyErrorIdentifierRefusal;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_error_identifier!(
    KeyringCustodyErrorDomain,
    KeyringCustodyErrorDomainAdmissionReturn,
    KeyringCustodyErrorDomain::Domain,
    8,
    [
        (Domain, "domain", 1_u8),
        (FailureCategory, "failure_category", 2_u8),
        (InnerPortFamily, "inner_port_family", 3_u8),
        (BlobFraming, "blob_framing", 4_u8),
        (UpgradeVerification, "upgrade_verification", 5_u8),
        (BackupExportPresence, "backup_export_presence", 6_u8),
        (RecoveryVerification, "recovery_verification", 7_u8),
        (DeadlineTarget, "deadline_target", 8_u8),
    ]
);

impl_closed_error_identifier!(
    KeyringCustodyFailureCategory,
    KeyringCustodyFailureCategoryAdmissionReturn,
    KeyringCustodyErrorDomain::FailureCategory,
    7,
    [
        (DeclarationInvariant, "declaration_invariant", 1_u8),
        (BlobFramingIntegrity, "blob_framing_integrity", 2_u8),
        (UpgradeVerification, "upgrade_verification", 3_u8),
        (BackupExportPresence, "backup_export_presence", 4_u8),
        (RecoveryVerification, "recovery_verification", 5_u8),
        (CallDeadlineExpired, "call_deadline_expired", 6_u8),
        (InnerPortFailure, "inner_port_failure", 7_u8),
    ]
);

impl_closed_error_identifier!(
    KeyringCustodyInnerPortFamily,
    KeyringCustodyInnerPortFamilyAdmissionReturn,
    KeyringCustodyErrorDomain::InnerPortFamily,
    8,
    [
        (CredentialStore, "credential_store", 1_u8),
        (Filesystem, "filesystem", 2_u8),
        (IdempotencyStore, "idempotency_store", 3_u8),
        (AtRestCipher, "at_rest_cipher", 4_u8),
        (Entropy, "entropy", 5_u8),
        (Kdf, "kdf", 6_u8),
        (Signature, "signature", 7_u8),
        (Chain, "chain", 8_u8),
    ]
);

impl_closed_error_identifier!(
    KeyringBlobFramingReason,
    KeyringBlobFramingReasonAdmissionReturn,
    KeyringCustodyErrorDomain::BlobFraming,
    6,
    [
        (TruncatedFrame, "truncated_frame", 1_u8),
        (OversizedPayload, "oversized_payload", 2_u8),
        (VersionHeaderMismatch, "version_header_mismatch", 3_u8),
        (CiphertextLengthInvalid, "ciphertext_length_invalid", 4_u8),
        (
            AuthenticatedDataConflict,
            "authenticated_data_conflict",
            5_u8
        ),
        (CorruptPayloadEncoding, "corrupt_payload_encoding", 6_u8),
    ]
);

impl_closed_error_identifier!(
    KeyringUpgradeVerificationReason,
    KeyringUpgradeVerificationReasonAdmissionReturn,
    KeyringCustodyErrorDomain::UpgradeVerification,
    5,
    [
        (
            RederivedIdentityMismatch,
            "rederived_identity_mismatch",
            1_u8
        ),
        (
            HeldEnvelopeDecryptionFailed,
            "held_envelope_decryption_failed",
            2_u8
        ),
        (StagedBlobUnverified, "staged_blob_unverified", 3_u8),
        (SuiteCeilingExceeded, "suite_ceiling_exceeded", 4_u8),
        (EnvelopeCeilingExceeded, "envelope_ceiling_exceeded", 5_u8),
    ]
);

impl_closed_error_identifier!(
    KeyringBackupExportPresenceReason,
    KeyringBackupExportPresenceReasonAdmissionReturn,
    KeyringCustodyErrorDomain::BackupExportPresence,
    5,
    [
        (RootRoleRequired, "root_role_required", 1_u8),
        (ApprovalMissing, "approval_missing", 2_u8),
        (ApprovalDenied, "approval_denied", 3_u8),
        (NonceExpired, "nonce_expired", 4_u8),
        (PromptTimedOut, "prompt_timed_out", 5_u8),
    ]
);

impl_closed_error_identifier!(
    KeyringRecoveryVerificationReason,
    KeyringRecoveryVerificationReasonAdmissionReturn,
    KeyringCustodyErrorDomain::RecoveryVerification,
    6,
    [
        (PrincipalMismatch, "principal_mismatch", 1_u8),
        (
            HandshakeCommitmentMismatch,
            "handshake_commitment_mismatch",
            2_u8
        ),
        (
            PqAnchorCommitmentMismatch,
            "pq_anchor_commitment_mismatch",
            3_u8
        ),
        (
            ExplicitRotationRequiresMlDsa87,
            "explicit_rotation_requires_ml_dsa_87",
            4_u8
        ),
        (EnvelopeLimitExceeded, "envelope_limit_exceeded", 5_u8),
        (PopulatedProfileConflict, "populated_profile_conflict", 6_u8),
    ]
);

impl_closed_error_identifier!(
    KeyringDeadlineTarget,
    KeyringDeadlineTargetAdmissionReturn,
    KeyringCustodyErrorDomain::DeadlineTarget,
    6,
    [
        (CredentialStore, "credential_store", 1_u8),
        (Filesystem, "filesystem", 2_u8),
        (IdempotencyStore, "idempotency_store", 3_u8),
        (AtRestCipher, "at_rest_cipher", 4_u8),
        (ChainRead, "chain_read", 5_u8),
        (UserPresencePrompt, "user_presence_prompt", 6_u8),
    ]
);

impl Display for KeyringCustodyErrorIdentifierRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name `{unrecognized_name}`",
                domain.name()
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid {} identifier wire code {wire_code}",
                domain.name()
            ),
        }
    }
}

impl Error for KeyringCustodyErrorIdentifierRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
