//! Exhaustive secret-free `Display` and `std::error::Error` implementations for [`ClaimVerifierDeclarationError`].

use std::error::Error;
use std::fmt;

use super::interface_error::ClaimVerifierDeclarationError;

impl fmt::Display for ClaimVerifierDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyCommitment(inner) => write!(f, "key commitment framing failed: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name: {unrecognized_name:?}",
                domain.name()
            ),
            Self::UnknownU8WireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} u8 wire code: {wire_code}",
                domain.name()
            ),
            Self::ZeroValidityWindowStart => {
                write!(
                    f,
                    "verifier key validity window start timestamp must be >= 1"
                )
            }
            Self::InvalidValidityWindowRange {
                valid_from_unix_seconds,
                valid_until_unix_seconds,
            } => write!(
                f,
                "invalid verifier key validity window [{valid_from_unix_seconds}, {valid_until_unix_seconds}]"
            ),
            Self::ZeroVerifierKeyId => write!(f, "verifier_key_id must not be all-zero"),
            Self::ZeroVerifierKeyCommitment => {
                write!(f, "verifier key_commitment must not be all-zero")
            }
            Self::SchemeDisallowedForKeyForm {
                key_form,
                scheme_id,
            } => write!(
                f,
                "signature scheme {} is disallowed for verifier key form {}",
                scheme_id.name(),
                key_form.name()
            ),
            Self::EmptyVerifierKeySet => write!(f, "verifier key set must not be empty"),
            Self::VerifierKeySetExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "verifier key set count {actual_count} exceeds maximum {max_count}"
            ),
            Self::DuplicateVerifierKeyId => write!(f, "duplicate verifier_key_id is disallowed"),
            Self::NamespacePrincipalFormMismatch {
                namespace,
                principal_form,
            } => write!(
                f,
                "CAIP-2 namespace {} disagrees with principal form {}",
                namespace.name(),
                principal_form.name()
            ),
            Self::EmptyUpstreamPackageIdentifier => {
                write!(f, "upstream package_identifier must not be empty")
            }
            Self::UpstreamPackageIdentifierExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "upstream package_identifier length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::InvalidUpstreamPackageIdentifierCharacter { byte_offset } => write!(
                f,
                "invalid non-printable-ASCII byte in upstream package_identifier at offset {byte_offset}"
            ),
            Self::ZeroVersionSpecifierDigest => {
                write!(f, "upstream version_specifier_digest must not be all-zero")
            }
            Self::CoveredRecordCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "covered escrow record count {actual_count} outside [{min_count}, {max_count}]"
            ),
            Self::ZeroCalldataPublicKeyBytes { scheme_id } => write!(
                f,
                "calldata verifier public_key_bytes for {} must be non-empty and non-zero",
                scheme_id.name()
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "call deadline {actual_millis} ms outside [{min_millis}, {max_millis}]"
            ),
            Self::RetryAttemptsExceedMaximum {
                actual_attempts,
                max_attempts,
            } => write!(
                f,
                "retry attempts {actual_attempts} exceed maximum {max_attempts}"
            ),
            Self::VerifierKeyQueryLimitOutOfBounds {
                actual_limit,
                min_limit,
                max_limit,
            } => write!(
                f,
                "verifier key query limit {actual_limit} outside [{min_limit}, {max_limit}]"
            ),
            Self::ProofMaterialByteLimitOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "proof material byte length {actual_bytes} outside [{min_bytes}, {max_bytes}]"
            ),
            Self::UpstreamTargetByteLimitOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "upstream target byte limit {actual_bytes} outside [{min_bytes}, {max_bytes}]"
            ),
            Self::VoucherTtlOutOfBounds {
                actual_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "voucher TTL {actual_seconds}s outside [{min_seconds}, {max_seconds}]"
            ),
            Self::EmptyDeclarationSet { slot } => {
                write!(
                    f,
                    "required declaration set {} must not be empty",
                    slot.name()
                )
            }
            Self::MissingMandatoryMlDsa87KeyForm => {
                write!(
                    f,
                    "mandatory ml_dsa_87_primary verifier key form is missing"
                )
            }
            Self::MissingClassicalDualKeyForm => {
                write!(
                    f,
                    "mandatory base_dual_classical verifier key form is missing"
                )
            }
            Self::VoucherFormNamespaceMismatch {
                voucher_form,
                namespace,
            } => write!(
                f,
                "voucher form {} conflicts with CAIP-2 namespace {}",
                voucher_form.name(),
                namespace.name()
            ),
            Self::VoucherFormPrincipalMismatch {
                voucher_form,
                principal_form,
            } => write!(
                f,
                "voucher form {} conflicts with principal form {}",
                voucher_form.name(),
                principal_form.name()
            ),
            Self::InvalidProofMaterialForm { form_descriptor } => write!(
                f,
                "proof material form {form_descriptor} must be unscoped memory-only verification_secret"
            ),
            Self::MissingMandatoryMlDsa87Scheme => {
                write!(f, "mandatory ml_dsa_87 inner signature scheme is missing")
            }
            Self::MissingClassicalDualScheme => {
                write!(
                    f,
                    "classical dual inner signature scheme is missing for BaseDualSigned"
                )
            }
            Self::IrreversibleSideEffectDisallowed => write!(
                f,
                "claim-verifier-port members must not declare irreversible side effects"
            ),
            Self::RefusalAfterEffectDisallowed => write!(
                f,
                "claim-verifier-port members must not declare post-effect refusals"
            ),
            Self::ZeroCallTimestamp => {
                write!(f, "call_timestamp_unix_seconds must be >= 1")
            }
            Self::Caip2NamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "CAIP-2 namespace mismatch: expected {}, got {}",
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ClaimantMatchesRegistryContract => {
                write!(f, "claimant_identity must differ from registry_contract")
            }
            Self::ZeroClaimantPqCommitment => {
                write!(f, "claimant_pq_commitment must not be all-zero")
            }
            Self::ProofClassMismatch {
                expected_class,
                actual_class,
            } => write!(
                f,
                "proof class mismatch: expected {}, got {}",
                expected_class.name(),
                actual_class.name()
            ),
            Self::TlsProfileFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "TLS profile form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ProofMaterialFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "proof material form mismatch: expected {expected_form}, got {actual_form}"
            ),
            Self::VoucherFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "voucher form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::VerifierKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "verifier key form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ZeroFilterVerifierKeyId => {
                write!(f, "filter_verifier_key_id must not be all-zero")
            }
            Self::UnexpectedClassicalDualKeyForm { actual_form } => write!(
                f,
                "unexpected classical dual key form {} on PqPureMlDsa87",
                actual_form.name()
            ),
            Self::MissingClassicalCalldataPublicKey => {
                write!(
                    f,
                    "classical dual calldata verifier public key is required for BaseDualSigned"
                )
            }
            Self::UnexpectedClassicalCalldataPublicKey => {
                write!(
                    f,
                    "classical dual calldata verifier public key is disallowed for PqPureMlDsa87"
                )
            }
            Self::NonMlDsa87PqCalldataKey { actual_scheme } => write!(
                f,
                "PQ calldata verifier public key must use ml_dsa_87, got {}",
                actual_scheme.name()
            ),
            Self::NonClassicalDualCalldataKey { actual_scheme } => write!(
                f,
                "classical dual calldata verifier public key must use a classical scheme, got {}",
                actual_scheme.name()
            ),
            Self::DuplicateDualCalldataKeyId => {
                write!(
                    f,
                    "classical dual calldata key must use a distinct verifier_key_id"
                )
            }
            Self::DeduplicationVerifierKeyIdMismatch => write!(
                f,
                "deduplication identity verifier_key_id disagrees with PQ verifier key record"
            ),
            Self::RawProofExposureDisallowed => {
                write!(
                    f,
                    "issued voucher output form must not expose raw proof material"
                )
            }
            Self::InvalidProofMaterialCommitMode { actual_mode } => write!(
                f,
                "proof material commit receipt must use output_emission, got {}",
                actual_mode.name()
            ),
            Self::SigningKeyNotActive { status } => write!(
                f,
                "voucher signing verifier key must be active, got {}",
                status.name()
            ),
            Self::VerifiedKeyRevoked => {
                write!(
                    f,
                    "verified claim voucher output must not carry a revoked verifier key"
                )
            }
            Self::MissingDualVerifierKeyRecord => {
                write!(
                    f,
                    "classical dual verifier key record is required for BaseDualSigned"
                )
            }
            Self::UnexpectedDualVerifierKeyRecord => {
                write!(
                    f,
                    "classical dual verifier key record is disallowed for PqPureMlDsa87"
                )
            }
            Self::QueriedKeyCountExceedsFormLimit {
                actual_count,
                max_count,
            } => write!(
                f,
                "queried verifier key count {actual_count} exceeds form limit {max_count}"
            ),
        }
    }
}

impl Error for ClaimVerifierDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyCommitment(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownU8WireCode { .. }
            | Self::ZeroValidityWindowStart
            | Self::InvalidValidityWindowRange { .. }
            | Self::ZeroVerifierKeyId
            | Self::ZeroVerifierKeyCommitment
            | Self::SchemeDisallowedForKeyForm { .. }
            | Self::EmptyVerifierKeySet
            | Self::VerifierKeySetExceedsMaximum { .. }
            | Self::DuplicateVerifierKeyId
            | Self::NamespacePrincipalFormMismatch { .. }
            | Self::EmptyUpstreamPackageIdentifier
            | Self::UpstreamPackageIdentifierExceedsMaximum { .. }
            | Self::InvalidUpstreamPackageIdentifierCharacter { .. }
            | Self::ZeroVersionSpecifierDigest
            | Self::CoveredRecordCountOutOfBounds { .. }
            | Self::ZeroCalldataPublicKeyBytes { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::RetryAttemptsExceedMaximum { .. }
            | Self::VerifierKeyQueryLimitOutOfBounds { .. }
            | Self::ProofMaterialByteLimitOutOfBounds { .. }
            | Self::UpstreamTargetByteLimitOutOfBounds { .. }
            | Self::VoucherTtlOutOfBounds { .. }
            | Self::EmptyDeclarationSet { .. }
            | Self::MissingMandatoryMlDsa87KeyForm
            | Self::MissingClassicalDualKeyForm
            | Self::VoucherFormNamespaceMismatch { .. }
            | Self::VoucherFormPrincipalMismatch { .. }
            | Self::InvalidProofMaterialForm { .. }
            | Self::MissingMandatoryMlDsa87Scheme
            | Self::MissingClassicalDualScheme
            | Self::IrreversibleSideEffectDisallowed
            | Self::RefusalAfterEffectDisallowed
            | Self::ZeroCallTimestamp
            | Self::Caip2NamespaceMismatch { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::ClaimantMatchesRegistryContract
            | Self::ZeroClaimantPqCommitment
            | Self::ProofClassMismatch { .. }
            | Self::TlsProfileFormMismatch { .. }
            | Self::ProofMaterialFormMismatch { .. }
            | Self::VoucherFormMismatch { .. }
            | Self::VerifierKeyFormMismatch { .. }
            | Self::ZeroFilterVerifierKeyId
            | Self::UnexpectedClassicalDualKeyForm { .. }
            | Self::MissingClassicalCalldataPublicKey
            | Self::UnexpectedClassicalCalldataPublicKey
            | Self::NonMlDsa87PqCalldataKey { .. }
            | Self::NonClassicalDualCalldataKey { .. }
            | Self::DuplicateDualCalldataKeyId
            | Self::DeduplicationVerifierKeyIdMismatch
            | Self::RawProofExposureDisallowed
            | Self::InvalidProofMaterialCommitMode { .. }
            | Self::SigningKeyNotActive { .. }
            | Self::VerifiedKeyRevoked
            | Self::MissingDualVerifierKeyRecord
            | Self::UnexpectedDualVerifierKeyRecord
            | Self::QueriedKeyCountExceedsFormLimit { .. } => None,
        }
    }
}
