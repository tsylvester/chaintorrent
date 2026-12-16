//! Word-layout, statement-transcript-kind, and operation-kind closed identifier implementations for [`super`].

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    ChainFormsDomain, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainFormsOperationKindAdmissionReturn, ChainWordLayout, ChainWordLayoutAdmissionReturn,
    EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES, PQ_QRVM_WORD_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES,
    StatementTranscriptKind, StatementTranscriptKindAdmissionReturn,
};
use super::interface_error::ChainFormsDeclarationError;

impl ChainWordLayout {
    /// Complete ordered array of both closed [`ChainWordLayout`] variants.
    pub const ALL: [Self; 2] = [Self::EvmWords256, Self::PqWords512];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmWords256 => "evm_words_256",
            Self::PqWords512 => "pq_words_512",
        }
    }

    /// Admits boundary text into [`ChainWordLayout`].
    pub fn try_from_name(name: &str) -> ChainWordLayoutAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, ChainFormsDomain::WordLayout, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvmWords256 => 1,
            Self::PqWords512 => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainWordLayout`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainWordLayoutAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::WordLayout,
            wire_code,
        )
    }

    /// Canonical word byte width (`32` on `EvmWords256`, `64` on `PqWords512`, `BS33`).
    #[must_use]
    pub const fn word_bytes(self) -> usize {
        match self {
            Self::EvmWords256 => EVM_WORD_BYTES,
            Self::PqWords512 => PQ_QRVM_WORD_BYTES,
        }
    }

    /// Canonical transcript and `unsigned_txid` digest byte width (`32` vs `64`, `BS33`, `X33`).
    #[must_use]
    pub const fn transcript_digest_bytes(self) -> usize {
        match self {
            Self::EvmWords256 => EVM_TRANSCRIPT_DIGEST_BYTES,
            Self::PqWords512 => PQ_TRANSCRIPT_DIGEST_BYTES,
        }
    }

    /// Projects the owning [`ChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        match self {
            Self::EvmWords256 => ChainFormsIdentifier::Evm,
            Self::PqWords512 => ChainFormsIdentifier::Pq,
        }
    }

    /// Verifies `byte_length >= self.word_bytes()` and `byte_length.checked_rem(self.word_bytes()) == Some(0)` without bare `%` arithmetic (`BS33`).
    #[must_use]
    pub const fn is_word_aligned(self, byte_length: usize) -> bool {
        let word = self.word_bytes();
        if byte_length < word {
            return false;
        }
        matches!(byte_length.checked_rem(word), Some(0))
    }
}

impl TryFrom<&str> for ChainWordLayout {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainWordLayoutAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainWordLayout {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainWordLayoutAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl StatementTranscriptKind {
    /// Complete ordered array of both closed [`StatementTranscriptKind`] variants.
    pub const ALL: [Self; 2] = [Self::DeliverySettlement, Self::RecipientPopRegistration];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeliverySettlement => "delivery_settlement",
            Self::RecipientPopRegistration => "recipient_pop_registration",
        }
    }

    /// Admits boundary text into [`StatementTranscriptKind`].
    pub fn try_from_name(name: &str) -> StatementTranscriptKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsDomain::StatementTranscriptKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeliverySettlement => 1,
            Self::RecipientPopRegistration => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`StatementTranscriptKind`].
    pub fn try_from_wire_code(wire_code: u8) -> StatementTranscriptKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::StatementTranscriptKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for StatementTranscriptKind {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> StatementTranscriptKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StatementTranscriptKind {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> StatementTranscriptKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsOperationKind {
    /// Complete ordered array of all `5` closed [`ChainFormsOperationKind`] variants.
    pub const ALL: [Self; 5] = [
        Self::DerivePrincipal,
        Self::EncodeStatementTranscript,
        Self::EncodeUnsignedIntentTranscript,
        Self::AssembleSignedIntent,
        Self::ExtractSignedIntentTranscript,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DerivePrincipal => "derive_principal",
            Self::EncodeStatementTranscript => "encode_statement_transcript",
            Self::EncodeUnsignedIntentTranscript => "encode_unsigned_intent_transcript",
            Self::AssembleSignedIntent => "assemble_signed_intent",
            Self::ExtractSignedIntentTranscript => "extract_signed_intent_transcript",
        }
    }

    /// Admits boundary text into [`ChainFormsOperationKind`].
    pub fn try_from_name(name: &str) -> ChainFormsOperationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsDomain::OperationKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DerivePrincipal => 1,
            Self::EncodeStatementTranscript => 2,
            Self::EncodeUnsignedIntentTranscript => 3,
            Self::AssembleSignedIntent => 4,
            Self::ExtractSignedIntentTranscript => 5,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsOperationKind`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsOperationKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::OperationKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ChainFormsOperationKind {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainFormsOperationKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsOperationKind {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainFormsOperationKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
