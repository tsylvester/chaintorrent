//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`IntentAndVoucherFormsError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::IntentAndVoucherFormsError;

impl Display for IntentAndVoucherFormsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(inner) => write!(f, "{inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "{inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "{inner}"),
            Self::MerkleCommitment(inner) => write!(f, "{inner}"),
            Self::KeyCommitment(inner) => write!(f, "{inner}"),
            Self::EmptyProductEncoding => write!(
                f,
                "intent-and-voucher product encoding cannot be empty or carry zero ABI payload bytes"
            ),
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported intent-and-voucher encoding version wire code: {wire_code}"
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownU8WireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} u8 wire code: {wire_code}",
                domain.name()
            ),
            Self::InvalidCaip2ChainIdSyntax { byte_length } => write!(
                f,
                "invalid CAIP-2 chain identifier syntax ({byte_length} bytes)"
            ),
            Self::InvalidCaip2ChainReference {
                namespace,
                byte_length,
            } => write!(
                f,
                "invalid CAIP-2 {} decimal chain reference ({byte_length} bytes)",
                namespace.name()
            ),
            Self::Caip2NamespaceMismatch {
                form_descriptor,
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "signed-intent form {} requires CAIP-2 namespace {}, got {}",
                form_descriptor.name(),
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "intent-and-voucher keyed digest context byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DigestTranscriptLengthOverflow { context_bytes } => write!(
                f,
                "intent-and-voucher keyed digest transcript length overflowed for context_bytes={context_bytes}"
            ),
            Self::InvalidIntentReplayKeyingMode { actual_mode } => write!(
                f,
                "intent nonce requires intent_counter replay-keying mode, got {}",
                actual_mode.name()
            ),
            Self::IntentNonceOverflow => {
                write!(f, "intent nonce checked_next refused u64::MAX wraparound")
            }
            Self::InvalidVoucherReplayKeyingMode { actual_mode } => write!(
                f,
                "voucher nonce requires voucher_identifier replay-keying mode, got {}",
                actual_mode.name()
            ),
            Self::ZeroVoucherNonce => write!(f, "uninitialized zero voucher nonce is refused"),
            Self::NonCanonicalReencoding => write!(
                f,
                "decoded intent or voucher frame failed deterministic canonical re-encoding"
            ),
            Self::SignedIntentFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "signed-intent form {} does not match expected form {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::ZeroChainId => write!(f, "uninitialized zero chain_id is refused"),
            Self::ZeroIntentExpiry => {
                write!(
                    f,
                    "uninitialized zero signed-intent expiration timestamp is refused"
                )
            }
            Self::ZeroEip712DomainSeparator => {
                write!(f, "all-zero EIP-712 domain separator is refused")
            }
            Self::ZeroEip712StructHash => write!(f, "all-zero EIP-712 struct hash is refused"),
            Self::ZeroUnsignedIntentDigest => {
                write!(f, "all-zero bytes64 unsigned intent digest is refused")
            }
            Self::IntentCallPayloadLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "signed-intent call payload length {actual_bytes} lies outside {min_bytes}..={max_bytes}"
            ),
            Self::NonMlDsa87PqIntentSigner { actual_scheme } => write!(
                f,
                "post-quantum signed intent requires ml_dsa_87 authority, got {}",
                actual_scheme.name()
            ),
            Self::ZeroSignerKeyCommitment => {
                write!(
                    f,
                    "all-zero bytes64 signed-intent signer key commitment is refused"
                )
            }
            Self::SignatureLengthOutOfBounds {
                scheme_id,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "{} signature byte length {actual_bytes} lies outside {min_bytes}..={max_bytes}",
                scheme_id.name()
            ),
            Self::ZeroSignatureBytes { scheme_id } => write!(
                f,
                "all-zero {} signature bytes are refused",
                scheme_id.name()
            ),
            Self::ClaimVoucherFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "claim-voucher form {} does not match expected form {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::ZeroVerifierKeyId => {
                write!(
                    f,
                    "all-zero bytes64 claim-voucher verifier_key_id is refused"
                )
            }
            Self::ClaimantMatchesRegistryContract => write!(
                f,
                "claim-voucher claimant_identity cannot equal registry_contract"
            ),
            Self::NonCtMerkle512ClaimSetRoot { actual_scheme_id } => write!(
                f,
                "claim-voucher claim_set_root requires ct_merkle_512_4k_v1, got {}",
                actual_scheme_id.name()
            ),
            Self::InvalidVoucherValidityWindow {
                issued_at_unix_seconds,
                expires_at_unix_seconds,
            } => write!(
                f,
                "invalid claim-voucher validity window: issued_at={issued_at_unix_seconds}, expires_at={expires_at_unix_seconds}"
            ),
            Self::NonMlDsa87VoucherAttestor { actual_scheme } => write!(
                f,
                "claim-voucher primary post-quantum attestor requires ml_dsa_87, got {}",
                actual_scheme.name()
            ),
            Self::ZeroVoucherVerifierKeyCommitment => {
                write!(
                    f,
                    "all-zero bytes64 claim-voucher verifier key commitment is refused"
                )
            }
            Self::NonClassicalDualVoucherScheme { actual_scheme } => write!(
                f,
                "base dual-signed claim voucher secondary slot requires classical scheme, got {}",
                actual_scheme.name()
            ),
            Self::ZeroClassicalVerifierKeyId => write!(
                f,
                "all-zero bytes64 classical_verifier_key_id on base dual-signed voucher is refused"
            ),
            Self::DuplicateDualVoucherKeyCommitment => write!(
                f,
                "base dual-signed claim voucher requires distinct pq and classical verifier key commitments"
            ),
        }
    }
}

impl Error for IntentAndVoucherFormsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownU8WireCode { .. }
            | Self::InvalidCaip2ChainIdSyntax { .. }
            | Self::InvalidCaip2ChainReference { .. }
            | Self::Caip2NamespaceMismatch { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::InvalidIntentReplayKeyingMode { .. }
            | Self::IntentNonceOverflow
            | Self::InvalidVoucherReplayKeyingMode { .. }
            | Self::ZeroVoucherNonce
            | Self::NonCanonicalReencoding
            | Self::SignedIntentFormMismatch { .. }
            | Self::ZeroChainId
            | Self::ZeroIntentExpiry
            | Self::ZeroEip712DomainSeparator
            | Self::ZeroEip712StructHash
            | Self::ZeroUnsignedIntentDigest
            | Self::IntentCallPayloadLengthOutOfBounds { .. }
            | Self::NonMlDsa87PqIntentSigner { .. }
            | Self::ZeroSignerKeyCommitment
            | Self::SignatureLengthOutOfBounds { .. }
            | Self::ZeroSignatureBytes { .. }
            | Self::ClaimVoucherFormMismatch { .. }
            | Self::ZeroVerifierKeyId
            | Self::ClaimantMatchesRegistryContract
            | Self::NonCtMerkle512ClaimSetRoot { .. }
            | Self::InvalidVoucherValidityWindow { .. }
            | Self::NonMlDsa87VoucherAttestor { .. }
            | Self::ZeroVoucherVerifierKeyCommitment
            | Self::NonClassicalDualVoucherScheme { .. }
            | Self::ZeroClassicalVerifierKeyId
            | Self::DuplicateDualVoucherKeyCommitment => None,
        }
    }
}
