//! Secret-free `Display` and `std::error::Error::source` implementations for [`ChainFormsDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::ChainFormsDeclarationError;

impl Display for ChainFormsDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(source) => {
                write!(f, "chain-forms secret wrapper error: {source}")
            }
            Self::SingleUseWrapper(source) => {
                write!(f, "chain-forms single-use wrapper error: {source}")
            }
            Self::DeploymentIdentity(source) => {
                write!(f, "chain-forms deployment identity error: {source}")
            }
            Self::MerkleCommitment(source) => {
                write!(f, "chain-forms merkle commitment error: {source}")
            }
            Self::KeyCommitment(source) => {
                write!(f, "chain-forms key commitment error: {source}")
            }
            Self::CredentialForms(source) => {
                write!(f, "chain-forms credential forms error: {source}")
            }
            Self::EnvelopeForms(source) => {
                write!(f, "chain-forms envelope forms error: {source}")
            }
            Self::DeliveryStatements(source) => {
                write!(f, "chain-forms delivery statements error: {source}")
            }
            Self::IntentAndVoucherForms(source) => {
                write!(f, "chain-forms intent and voucher forms error: {source}")
            }
            Self::CompatibilitySuite(source) => {
                write!(f, "chain-forms compatibility suite error: {source}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} u8 wire code: {wire_code}",
                domain.name()
            ),
            Self::EmptyProductEncoding => {
                f.write_str("chain-forms product encoding buffer is empty")
            }
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported chain-forms encoding-version wire code: {wire_code}"
            ),
            Self::EncodedLengthExceedsCeiling {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "chain-forms product encoding length {actual_bytes}B exceeds ceiling {max_bytes}B"
            ),
            Self::InvalidDomainTagPrefix => {
                f.write_str("chain-forms product encoding lacked expected domain-separation tag")
            }
            Self::TruncatedProductFrame {
                required_bytes,
                remaining_bytes,
            } => write!(
                f,
                "truncated chain-forms product frame: required {required_bytes}B, remaining {remaining_bytes}B"
            ),
            Self::TrailingBytesAfterFrame { trailing_bytes } => write!(
                f,
                "chain-forms product frame left {trailing_bytes} trailing bytes"
            ),
            Self::NonCanonicalReencoding => {
                f.write_str("decoded chain-forms product failed canonical V1 re-encoding equality")
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "chain-forms keyed-digest context {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "chain-forms transcript length overflow (context {context_bytes}B, encoding {encoding_bytes}B)"
            ),
            Self::UnsupportedStatementFormForChain {
                chain_forms,
                statement_form,
            } => write!(
                f,
                "delivery statement form {} is unsupported on chain-forms member {}",
                statement_form.name(),
                chain_forms.name()
            ),
            Self::PairwisePopDisallowedOnChain { pop_form } => write!(
                f,
                "off-chain pairwise PoP form {} is disallowed for on-chain registration",
                pop_form.name()
            ),
            Self::UnsupportedPopFormForChain {
                chain_forms,
                pop_form,
            } => write!(
                f,
                "recipient PoP form {} is unsupported on chain-forms member {}",
                pop_form.name(),
                chain_forms.name()
            ),
            Self::StatementTranscriptFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "statement transcript form mismatch: expected {}, actual {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PurposeDisallowedForStatementForm {
                statement_form,
                purpose,
            } => write!(
                f,
                "delivery purpose {} is disallowed for statement form {}",
                purpose.name(),
                statement_form.name()
            ),
            Self::DeliveryCollaboratorMismatch {
                statement_form,
                verifier_form,
                credential_form,
                identity_scope,
            } => write!(
                f,
                "delivery collaborators ({}, {}, {}) disagree with {}",
                verifier_form.name(),
                credential_form.name(),
                identity_scope.name(),
                statement_form.name()
            ),
            Self::ZeroChainId => f.write_str("chain_id must be non-zero"),
            Self::ZeroSettlementExpiry => {
                f.write_str("delivery settlement expiry_unix_seconds must be non-zero")
            }
            Self::AssetRootSchemeMismatch {
                declared_scheme,
                actual_scheme,
            } => write!(
                f,
                "asset-root commitment scheme mismatch: declared {}, actual {}",
                declared_scheme.name(),
                actual_scheme.name()
            ),
            Self::NonInitialPqAnchorForm { actual_form } => write!(
                f,
                "expected initial ML-DSA-87 post-quantum anchor form, received {}",
                actual_form.name()
            ),
            Self::EntitlementRelationViolation { purpose } => write!(
                f,
                "source/target entitlement equality violated for purpose {}",
                purpose.name()
            ),
            Self::IntervalTransitionViolation {
                purpose,
                old_interval,
                new_interval,
            } => write!(
                f,
                "invalid interval transition ({old_interval} -> {new_interval}) for purpose {}",
                purpose.name()
            ),
            Self::SelfTransferPrincipalRefused { purpose } => write!(
                f,
                "self-transfer author == recipient refused for purpose {}",
                purpose.name()
            ),
            Self::ZeroTranscriptDigest => {
                f.write_str("statement transcript or public-key digest must be non-zero")
            }
            Self::ZeroSharedT3ContextDigest => {
                f.write_str("Alternative D shared_t3_context_digest must be non-zero")
            }
            Self::ZeroCanonicalTranscriptBytes => {
                f.write_str("canonical transcript byte slice must not be all-zero")
            }
            Self::StatementTranscriptWireLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "statement transcript wire length {actual_bytes}B outside {min_bytes}..={max_bytes}B"
            ),
            Self::TranscriptNotWordAligned {
                word_layout,
                word_bytes,
                actual_bytes,
            } => write!(
                f,
                "transcript length {actual_bytes}B is not aligned to {word_bytes}B {} words",
                word_layout.name()
            ),
            Self::IntentTranscriptFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "intent transcript form mismatch: expected {}, actual {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::Caip2NamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "CAIP-2 namespace mismatch: expected {}, actual {}",
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::InvalidIntentReplayKeyingMode { actual_mode } => write!(
                f,
                "invalid intent replay-keying mode {} (expected intent_counter)",
                actual_mode.name()
            ),
            Self::ZeroIntentExpiry => {
                f.write_str("unsigned intent expires_at_unix_seconds must be non-zero")
            }
            Self::IntentCallPayloadLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "intent call_payload length {actual_bytes}B outside {min_bytes}..={max_bytes}B"
            ),
            Self::ZeroIntentDigest => {
                f.write_str("unsigned intent signing digest or unsigned_txid must be non-zero")
            }
            Self::IntentTranscriptWireLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "intent transcript wire length {actual_bytes}B outside {min_bytes}..={max_bytes}B"
            ),
            Self::InvalidPrincipalByteWidth {
                form_descriptor,
                actual_bytes,
            } => write!(
                f,
                "invalid principal width {actual_bytes}B for {}",
                form_descriptor.name()
            ),
            Self::InvalidEntitlementByteWidth {
                form_descriptor,
                actual_bytes,
            } => write!(
                f,
                "invalid entitlement width {actual_bytes}B for {}",
                form_descriptor.name()
            ),
            Self::InconsistentPlanParams { identifier } => write!(
                f,
                "inconsistent chain-forms plan parameters for member {}",
                identifier.name()
            ),
            Self::InconsistentDeclaration { identifier } => write!(
                f,
                "inconsistent static chain-forms declaration for member {}",
                identifier.name()
            ),
        }
    }
}

impl Error for ChainFormsDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(source) => Some(source),
            Self::SingleUseWrapper(source) => Some(source),
            Self::DeploymentIdentity(source) => Some(source),
            Self::MerkleCommitment(source) => Some(source),
            Self::KeyCommitment(source) => Some(source),
            Self::CredentialForms(source) => Some(source),
            Self::EnvelopeForms(source) => Some(source),
            Self::DeliveryStatements(source) => Some(source),
            Self::IntentAndVoucherForms(source) => Some(source),
            Self::CompatibilitySuite(source) => Some(source),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::EncodedLengthExceedsCeiling { .. }
            | Self::InvalidDomainTagPrefix
            | Self::TruncatedProductFrame { .. }
            | Self::TrailingBytesAfterFrame { .. }
            | Self::NonCanonicalReencoding
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::UnsupportedStatementFormForChain { .. }
            | Self::PairwisePopDisallowedOnChain { .. }
            | Self::UnsupportedPopFormForChain { .. }
            | Self::StatementTranscriptFormMismatch { .. }
            | Self::PurposeDisallowedForStatementForm { .. }
            | Self::DeliveryCollaboratorMismatch { .. }
            | Self::ZeroChainId
            | Self::ZeroSettlementExpiry
            | Self::AssetRootSchemeMismatch { .. }
            | Self::NonInitialPqAnchorForm { .. }
            | Self::EntitlementRelationViolation { .. }
            | Self::IntervalTransitionViolation { .. }
            | Self::SelfTransferPrincipalRefused { .. }
            | Self::ZeroTranscriptDigest
            | Self::ZeroSharedT3ContextDigest
            | Self::ZeroCanonicalTranscriptBytes
            | Self::StatementTranscriptWireLengthOutOfBounds { .. }
            | Self::TranscriptNotWordAligned { .. }
            | Self::IntentTranscriptFormMismatch { .. }
            | Self::Caip2NamespaceMismatch { .. }
            | Self::InvalidIntentReplayKeyingMode { .. }
            | Self::ZeroIntentExpiry
            | Self::IntentCallPayloadLengthOutOfBounds { .. }
            | Self::ZeroIntentDigest
            | Self::IntentTranscriptWireLengthOutOfBounds { .. }
            | Self::InvalidPrincipalByteWidth { .. }
            | Self::InvalidEntitlementByteWidth { .. }
            | Self::InconsistentPlanParams { .. }
            | Self::InconsistentDeclaration { .. } => None,
        }
    }
}
