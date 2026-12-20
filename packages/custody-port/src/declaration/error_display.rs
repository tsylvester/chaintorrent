//! Secret-free `Display` and `std::error::Error` implementations for [`CustodyDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::CustodyDeclarationError;

impl Display for CustodyDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code: {wire_code}", domain.name())
            }
            Self::EmptyBlobHeaderBytes => f.write_str("custody blob header bytes are empty"),
            Self::BlobHeaderExceedsMaxBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "custody blob header length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::UnsupportedBlobVersion { wire_code } => {
                write!(f, "unsupported custody blob version wire code: {wire_code}")
            }
            Self::InvalidBlobHeaderByteLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid custody blob header length: expected {expected_bytes}B, got {actual_bytes}B"
            ),
            Self::ZeroWrappingKeyGeneration => {
                f.write_str("wrapping_key_generation must be at least 1")
            }
            Self::ZeroDerivationGeneration => {
                f.write_str("derivation_generation must be at least 1")
            }
            Self::ZeroWrappingKeyReferenceDigest => {
                f.write_str("wrapping_key_reference_digest must be non-zero")
            }
            Self::ZeroDerivationSaltDigest => {
                f.write_str("derivation_salt_digest must be non-zero")
            }
            Self::MemoryOnlySecretPersistenceForbidden { material_kind } => write!(
                f,
                "memory-only secret material {} cannot enter persistent custody",
                material_kind.name()
            ),
            Self::WrappingKeyManagedByCredentialStore => f.write_str(
                "wrapping_key material is managed by the credential store, not custody blobs",
            ),
            Self::RootOnlyRecordRefusedOnReader { record_kind } => write!(
                f,
                "root-only custody record {} is refused on reader devices",
                record_kind.name()
            ),
            Self::RootOnlyMaterialRefusedOnReader { material_kind } => write!(
                f,
                "root-only secret material {} is refused on reader devices",
                material_kind.name()
            ),
            Self::RootOnlyDerivationBranchRefusedOnReader { branch } => write!(
                f,
                "root-only derivation branch {} is refused on reader devices",
                branch.name()
            ),
            Self::RootOnlyOperationRefusedOnReader { operation } => write!(
                f,
                "root-only custody operation {} is refused on reader devices",
                operation.name()
            ),
            Self::PairwisePairingAlgebraPersistenceForbidden { algebra } => write!(
                f,
                "ephemeral pairwise pairing algebra {} cannot enter persistent custody",
                algebra.name()
            ),
            Self::PairwiseSyncEnvelopeForbiddenInEntitlementRecord { envelope_form } => write!(
                f,
                "transient pairwise sync envelope {} is forbidden in entitlement records",
                envelope_form.name()
            ),
            Self::NonSecretSingleUseIssuanceRefused => {
                f.write_str("non-secret single-use form is refused in issuance-secret custody")
            }
            Self::IssuanceSingleUseScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "issuance single-use scope mismatch: expected {}, got {}",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::NonIssuanceSecretMaterialInIssuanceSlot { actual_kind } => write!(
                f,
                "non-issuance secret material {} is refused in the issuance-secret slot",
                actual_kind.name()
            ),
            Self::SignatureSchemeDisallowedForHandshakeForm {
                handshake_form,
                scheme_id,
            } => write!(
                f,
                "signature scheme {} is disallowed by handshake form {}",
                scheme_id.name(),
                handshake_form.name()
            ),
            Self::MissingRootPqAnchorCommitmentForm => {
                f.write_str("root upgrade verification requires a PQ anchor commitment form")
            }
            Self::UnexpectedReaderPqAnchorCommitmentForm => {
                f.write_str("reader upgrade verification forbids a root PQ anchor commitment form")
            }
            Self::NonMlDsa87ReaderDeviceScheme { actual_scheme } => write!(
                f,
                "reader device verification requires ml_dsa_87, got {}",
                actual_scheme.name()
            ),
            Self::EmptyEnvelopeAlgebraSet => {
                f.write_str("upgrade verification requires at least one recipient envelope algebra")
            }
            Self::HeldEnvelopeSuiteNotCoveredByEnvelopeAlgebras {
                credential_form,
                required_algebra,
            } => write!(
                f,
                "held envelope suite {} requires recipient algebra {}",
                credential_form.name(),
                required_algebra.name()
            ),
            Self::ExplicitRotationRecoveryRequiresRotationGuardedAnchor { actual_anchor_form } => {
                write!(
                    f,
                    "explicit rotation recovery requires rotation-guarded ML-DSA-87 anchor, got {}",
                    actual_anchor_form.name()
                )
            }
            Self::NonMlDsa87ExplicitRotationScheme { actual_scheme } => write!(
                f,
                "explicit rotation recovery requires ml_dsa_87 authority, got {}",
                actual_scheme.name()
            ),
            Self::ReadOnlyOperationForbidsExecutionIdempotencyScope => {
                f.write_str("read-only custody operation forbids an execution idempotency scope")
            }
            Self::IrreversibleOperationRequiresExecutionIdempotencyScope { operation } => write!(
                f,
                "irreversible custody operation {} requires an execution idempotency scope",
                operation.name()
            ),
            Self::CompensableOperationRequiresFinalizerAndCompensation {
                operation,
                has_wired_finalizer,
                has_wired_compensation,
            } => write!(
                f,
                "compensable custody operation {} requires finalizer and compensation wiring (finalizer={has_wired_finalizer}, compensation={has_wired_compensation})",
                operation.name()
            ),
            Self::NonCompensableOperationForbidsFinalizerOrCompensation {
                operation,
                has_wired_finalizer,
                has_wired_compensation,
            } => write!(
                f,
                "non-compensable custody operation {} forbids finalizer or compensation wiring (finalizer={has_wired_finalizer}, compensation={has_wired_compensation})",
                operation.name()
            ),
            Self::EmptyDeclarationCapabilitySet { domain } => {
                write!(
                    f,
                    "custody member declaration {} capability set is empty",
                    domain.name()
                )
            }
            Self::EmptySupportedOutcomeRecordVersions => {
                f.write_str("custody member declaration outcome_record_versions set is empty")
            }
            Self::MultiDeviceModeInconsistentWithRoles { multi_device_mode } => write!(
                f,
                "multi-device mode {} is inconsistent with supported_device_roles",
                multi_device_mode.name()
            ),
            Self::PairedReadersRequireAccountDeviceAdmission => f.write_str(
                "paired reader topology requires account_signer_and_role_delegation admission",
            ),
            Self::PairedReadersRequireMlDsa87SigningSupport => {
                f.write_str("paired reader topology requires ml_dsa_87 signing support")
            }
            Self::RootDeclarationMissingIssuanceForms => {
                f.write_str("root custody declaration requires at least one issuance-secret form")
            }
            Self::ReaderOnlyDeclarationForbidsIssuanceForms => {
                f.write_str("reader-only custody declaration forbids issuance-secret forms")
            }
            Self::RootDeclarationMissingPqAnchorForms => {
                f.write_str("root custody declaration requires at least one PQ anchor form")
            }
            Self::ReaderOnlyDeclarationForbidsPqAnchorForms => {
                f.write_str("reader-only custody declaration forbids PQ anchor forms")
            }
            Self::RootDeclarationMissingRecoveryModes => {
                f.write_str("root custody declaration requires at least one recovery mode")
            }
            Self::ReaderOnlyDeclarationForbidsRecoveryModes => {
                f.write_str("reader-only custody declaration forbids root recovery modes")
            }
            Self::ExplicitRotationCapabilityRequiresRotationGuardedAnchorSupport => f.write_str(
                "explicit_rotation capability requires rotation-guarded ML-DSA-87 anchor and ml_dsa_87 signing support",
            ),
            Self::ReaderOnlyDeclarationForbidsPublisherSeed => {
                f.write_str("reader-only custody declaration forbids root publisher seed support")
            }
            Self::EmptySupportedOperations => {
                f.write_str("custody member declaration supported_operations set is empty")
            }
        }
    }
}

impl Error for CustodyDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
