//! Canonical `ALL` tables, exhaustive `const fn name` spellings, single-use recovery-slot projections, and [`super::EvmChainFormsErrorContext::to_port_context`] for [`super`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::error::{
    ChainFormsErrorContext, ChainFormsInputSlot, ChainFormsMemberContext, ChainFormsSingleUseInput,
    ChainFormsSingleUseInputKind,
};

use super::interface::{
    EvmCanonicalFramingDefect, EvmChainFormsErrorContext, EvmChainFormsErrorKind, EvmCodecStage,
    EvmIntentFieldDefect, EvmSingleUseRecoverySlot,
};

impl EvmChainFormsErrorKind {
    /// Strictly ascending `ALL` table matching derived `Ord` order with zero duplicates (`12` variants).
    pub const ALL: [Self; 12] = [
        Self::DeclarationRefusal,
        Self::PortDeclarationFailure,
        Self::ReceiptAcceptanceRefusal,
        Self::SingleUseCustodyFailure,
        Self::SecretDigestFailure,
        Self::WordAlignmentViolation,
        Self::WireLengthViolation,
        Self::PrincipalDerivationViolation,
        Self::StatementTranscriptViolation,
        Self::Eip712IntentViolation,
        Self::SignerAuthorityViolation,
        Self::PrivateCodecRefusal,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclarationRefusal => "declaration_refusal",
            Self::PortDeclarationFailure => "port_declaration_failure",
            Self::ReceiptAcceptanceRefusal => "receipt_acceptance_refusal",
            Self::SingleUseCustodyFailure => "single_use_custody_failure",
            Self::SecretDigestFailure => "secret_digest_failure",
            Self::WordAlignmentViolation => "word_alignment_violation",
            Self::WireLengthViolation => "wire_length_violation",
            Self::PrincipalDerivationViolation => "principal_derivation_violation",
            Self::StatementTranscriptViolation => "statement_transcript_violation",
            Self::Eip712IntentViolation => "eip712_intent_violation",
            Self::SignerAuthorityViolation => "signer_authority_violation",
            Self::PrivateCodecRefusal => "private_codec_refusal",
        }
    }
}

impl EvmCanonicalFramingDefect {
    /// Strictly ascending `ALL` table matching derived `Ord` order with zero duplicates (`4` variants).
    pub const ALL: [Self; 4] = [
        Self::UnalignedWordBoundary,
        Self::NonCanonicalPadding,
        Self::TrailingBytesPresent,
        Self::MalformedDynamicOffset,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this framing defect.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnalignedWordBoundary => "unaligned_word_boundary",
            Self::NonCanonicalPadding => "non_canonical_padding",
            Self::TrailingBytesPresent => "trailing_bytes_present",
            Self::MalformedDynamicOffset => "malformed_dynamic_offset",
        }
    }
}

impl EvmCodecStage {
    /// Strictly ascending `ALL` table matching derived `Ord` order with zero duplicates (`5` variants).
    pub const ALL: [Self; 5] = [
        Self::PrincipalAddressEncoding,
        Self::DeliveryTranscriptEncoding,
        Self::PopTranscriptEncoding,
        Self::Eip712StructDigest,
        Self::SignedIntentAssembly,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this private codec stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrincipalAddressEncoding => "principal_address_encoding",
            Self::DeliveryTranscriptEncoding => "delivery_transcript_encoding",
            Self::PopTranscriptEncoding => "pop_transcript_encoding",
            Self::Eip712StructDigest => "eip712_struct_digest",
            Self::SignedIntentAssembly => "signed_intent_assembly",
        }
    }
}

impl EvmIntentFieldDefect {
    /// Strictly ascending `ALL` table matching derived `Ord` order with zero duplicates (`6` variants).
    pub const ALL: [Self; 6] = [
        Self::InvalidCaip2ChainReference,
        Self::ZeroOrInvalidIntentNonce,
        Self::InvalidExpiryTimestamp,
        Self::SignatureDependentTxidAttempt,
        Self::TranscriptBindingMismatch,
        Self::UnauthorizedRotationSigner,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this `EIP-712` intent defect.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidCaip2ChainReference => "invalid_caip2_chain_reference",
            Self::ZeroOrInvalidIntentNonce => "zero_or_invalid_intent_nonce",
            Self::InvalidExpiryTimestamp => "invalid_expiry_timestamp",
            Self::SignatureDependentTxidAttempt => "signature_dependent_txid_attempt",
            Self::TranscriptBindingMismatch => "transcript_binding_mismatch",
            Self::UnauthorizedRotationSigner => "unauthorized_rotation_signer",
        }
    }
}

impl EvmSingleUseRecoverySlot {
    /// Strictly ascending `ALL` table matching derived `Ord` order with zero duplicates (`3` variants).
    pub const ALL: [Self; 3] = [
        Self::DeploymentAllocation,
        Self::SignedIntent,
        Self::ClaimVoucher,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this recovery slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentAllocation => "deployment_allocation",
            Self::SignedIntent => "signed_intent",
            Self::ClaimVoucher => "claim_voucher",
        }
    }

    /// Projects this recovery slot bijectively onto [`PublicSingleUseMaterialKind`] (`CR-09`, `LC-13`, `X33`).
    #[must_use]
    pub const fn public_material_kind(self) -> PublicSingleUseMaterialKind {
        match self {
            Self::DeploymentAllocation => PublicSingleUseMaterialKind::DeploymentId,
            Self::SignedIntent => PublicSingleUseMaterialKind::SignedIntent,
            Self::ClaimVoucher => PublicSingleUseMaterialKind::ClaimVoucher,
        }
    }

    /// Projects this recovery slot bijectively onto [`ChainFormsInputSlot`] (`CR-09`, `LC-13`, `X33`).
    #[must_use]
    pub const fn input_slot(self) -> ChainFormsInputSlot {
        match self {
            Self::DeploymentAllocation => ChainFormsInputSlot::DeploymentAllocation,
            Self::SignedIntent => ChainFormsInputSlot::SignedIntent,
            Self::ClaimVoucher => ChainFormsInputSlot::ClaimVoucher,
        }
    }

    /// Classifies an unconsumed [`ChainFormsSingleUseInput`] into its Stage-1 `Base` EVM recovery slot without consuming or reading private payload bytes (`CR-09`, `LC-13`, `X33`).
    #[must_use]
    pub fn from_single_use_input(input: &ChainFormsSingleUseInput) -> Option<Self> {
        match input.kind() {
            ChainFormsSingleUseInputKind::BoundaryWrapper => {
                match input.single_use_form_descriptor() {
                    Some(SingleUseFormDescriptor::PublicUnscoped { material_kind, .. }) => {
                        match material_kind {
                            PublicSingleUseMaterialKind::DeploymentId => {
                                Some(Self::DeploymentAllocation)
                            }
                            PublicSingleUseMaterialKind::SignedIntent => Some(Self::SignedIntent),
                            PublicSingleUseMaterialKind::ClaimVoucher => Some(Self::ClaimVoucher),
                            PublicSingleUseMaterialKind::PayloadCipherIv
                            | PublicSingleUseMaterialKind::PresenceConfirmationNonce => None,
                        }
                    }
                    Some(
                        SingleUseFormDescriptor::Unscoped { .. }
                        | SingleUseFormDescriptor::AssetScoped { .. }
                        | SingleUseFormDescriptor::EntitlementScoped { .. },
                    )
                    | None => None,
                }
            }
            ChainFormsSingleUseInputKind::SignedIntent => Some(Self::SignedIntent),
            ChainFormsSingleUseInputKind::ClaimVoucher => Some(Self::ClaimVoucher),
        }
    }
}

impl EvmChainFormsErrorContext {
    /// Projects `self` onto [`ChainFormsErrorContext`] with fixed `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)` attribution (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn to_port_context(self) -> ChainFormsErrorContext {
        ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
            operation: self.operation,
            stage_key: self.stage_key,
        }
    }
}
