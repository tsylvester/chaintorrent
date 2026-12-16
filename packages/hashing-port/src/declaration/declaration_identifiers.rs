//! Closed slot-inheritance, member-declaration, and refusal-target identifier spellings and nonzero wire codes for
//! [`super`].

use super::interface::{
    HashingBoundedField, HashingCrashRepetition, HashingCrossSlotRelation,
    HashingDeclarationSetField, HashingEffectProfile, HashingIdentifierCategory,
    HashingInheritedProperty, HashingInputSlot, HashingPostAdmissionRefusalBehavior,
};

impl HashingInputSlot {
    /// Complete ordered list of all closed [`HashingInputSlot`] variants.
    pub const ALL: [Self; 11] = [
        Self::PayloadBytes,
        Self::ObjectBytes,
        Self::VerificationSecret,
        Self::Outboard,
        Self::SliceRange,
        Self::ExpectedRoot,
        Self::CandidateSlice,
        Self::ChallengeRequest,
        Self::AuditPacket,
        Self::PublicPrefix,
        Self::DigestSource,
    ];

    /// Returns the total canonical snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PayloadBytes => "payload_bytes",
            Self::ObjectBytes => "object_bytes",
            Self::VerificationSecret => "verification_secret",
            Self::Outboard => "outboard",
            Self::SliceRange => "slice_range",
            Self::ExpectedRoot => "expected_root",
            Self::CandidateSlice => "candidate_slice",
            Self::ChallengeRequest => "challenge_request",
            Self::AuditPacket => "audit_packet",
            Self::PublicPrefix => "public_prefix",
            Self::DigestSource => "digest_source",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=11_u8`) for this input slot.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PayloadBytes => 1_u8,
            Self::ObjectBytes => 2_u8,
            Self::VerificationSecret => 3_u8,
            Self::Outboard => 4_u8,
            Self::SliceRange => 5_u8,
            Self::ExpectedRoot => 6_u8,
            Self::CandidateSlice => 7_u8,
            Self::ChallengeRequest => 8_u8,
            Self::AuditPacket => 9_u8,
            Self::PublicPrefix => 10_u8,
            Self::DigestSource => 11_u8,
        }
    }
}

impl HashingInheritedProperty {
    /// Complete ordered list of all closed [`HashingInheritedProperty`] variants.
    pub const ALL: [Self; 4] = [
        Self::ObjectRole,
        Self::CommitmentScheme,
        Self::DisclosureMode,
        Self::CodecKind,
    ];

    /// Returns the total canonical snake-case spelling for this inherited form property.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ObjectRole => "object_role",
            Self::CommitmentScheme => "commitment_scheme",
            Self::DisclosureMode => "disclosure_mode",
            Self::CodecKind => "codec_kind",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this inherited form property.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ObjectRole => 1_u8,
            Self::CommitmentScheme => 2_u8,
            Self::DisclosureMode => 3_u8,
            Self::CodecKind => 4_u8,
        }
    }
}

impl HashingCrossSlotRelation {
    /// Complete ordered list of all closed [`HashingCrossSlotRelation`] variants.
    pub const ALL: [Self; 4] = [
        Self::KeyedPlaintextRequiresMatchingVerificationSecret,
        Self::ExpectedRootMatchesCandidateSlice,
        Self::CustodyChallengeMatchesScheme,
        Self::ConfidentialSourceRequiresSecretOutput,
    ];

    /// Returns the total canonical snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyedPlaintextRequiresMatchingVerificationSecret => {
                "keyed_plaintext_requires_matching_verification_secret"
            }
            Self::ExpectedRootMatchesCandidateSlice => "expected_root_matches_candidate_slice",
            Self::CustodyChallengeMatchesScheme => "custody_challenge_matches_scheme",
            Self::ConfidentialSourceRequiresSecretOutput => {
                "confidential_source_requires_secret_output"
            }
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this cross-slot relation.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::KeyedPlaintextRequiresMatchingVerificationSecret => 1_u8,
            Self::ExpectedRootMatchesCandidateSlice => 2_u8,
            Self::CustodyChallengeMatchesScheme => 3_u8,
            Self::ConfidentialSourceRequiresSecretOutput => 4_u8,
        }
    }
}

impl HashingEffectProfile {
    /// Complete ordered list of all closed [`HashingEffectProfile`] variants.
    pub const ALL: [Self; 1] = [Self::PureInProcessDeterministic];

    /// Returns the total canonical snake-case spelling for this effect profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PureInProcessDeterministic => "pure_in_process_deterministic",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this effect profile.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PureInProcessDeterministic => 1_u8,
        }
    }
}

impl HashingCrashRepetition {
    /// Complete ordered list of all closed [`HashingCrashRepetition`] variants.
    pub const ALL: [Self; 1] = [Self::SafeDeterministicReplay];

    /// Returns the total canonical snake-case spelling for this crash-repetition behavior.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SafeDeterministicReplay => "safe_deterministic_replay",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this crash-repetition behavior.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SafeDeterministicReplay => 1_u8,
        }
    }
}

impl HashingPostAdmissionRefusalBehavior {
    /// Complete ordered list of all closed [`HashingPostAdmissionRefusalBehavior`] variants.
    pub const ALL: [Self; 1] = [Self::CanRaisePreEffectValueRefusalOnly];

    /// Returns the total canonical snake-case spelling for this post-admission refusal behavior.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CanRaisePreEffectValueRefusalOnly => "can_raise_pre_effect_value_refusal_only",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this post-admission refusal behavior.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CanRaisePreEffectValueRefusalOnly => 1_u8,
        }
    }
}

impl HashingIdentifierCategory {
    /// Complete ordered list of all closed [`HashingIdentifierCategory`] variants.
    pub const ALL: [Self; 5] = [
        Self::Identifier,
        Self::SecurityTier,
        Self::CustomizationMode,
        Self::ByteInputRole,
        Self::OperationKind,
    ];

    /// Returns the total canonical snake-case spelling for this identifier category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identifier => "identifier",
            Self::SecurityTier => "security_tier",
            Self::CustomizationMode => "customization_mode",
            Self::ByteInputRole => "byte_input_role",
            Self::OperationKind => "operation_kind",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this identifier category.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Identifier => 1_u8,
            Self::SecurityTier => 2_u8,
            Self::CustomizationMode => 3_u8,
            Self::ByteInputRole => 4_u8,
            Self::OperationKind => 5_u8,
        }
    }
}

impl HashingDeclarationSetField {
    /// Complete ordered list of all closed [`HashingDeclarationSetField`] variants.
    pub const ALL: [Self; 6] = [
        Self::ObjectRoles,
        Self::DisclosureModes,
        Self::CodecKinds,
        Self::ByteInputRoles,
        Self::CustomizationModes,
        Self::CrossSlotRelations,
    ];

    /// Returns the total canonical snake-case spelling for this declaration set field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ObjectRoles => "object_roles",
            Self::DisclosureModes => "disclosure_modes",
            Self::CodecKinds => "codec_kinds",
            Self::ByteInputRoles => "byte_input_roles",
            Self::CustomizationModes => "customization_modes",
            Self::CrossSlotRelations => "cross_slot_relations",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`) for this declaration set field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ObjectRoles => 1_u8,
            Self::DisclosureModes => 2_u8,
            Self::CodecKinds => 3_u8,
            Self::ByteInputRoles => 4_u8,
            Self::CustomizationModes => 5_u8,
            Self::CrossSlotRelations => 6_u8,
        }
    }
}

impl HashingBoundedField {
    /// Complete ordered list of all closed [`HashingBoundedField`] variants.
    pub const ALL: [Self; 13] = [
        Self::MaxPublicInputBytes,
        Self::MaxSecretInputBytes,
        Self::MaxSingleUseInputBytes,
        Self::MaxVerifiedSliceBytes,
        Self::MaxDomainTagBytes,
        Self::MaxXofOutputBytes,
        Self::MaxSecretXofOutputBytes,
        Self::ByteInputMaxPayloadBytes,
        Self::SliceMaxBytes,
        Self::XofOutputByteLength,
        Self::SecretInputDeclaredBytes,
        Self::SecretXofDeclaredBytes,
        Self::SingleUseDeclaredBytes,
    ];

    /// Returns the total canonical snake-case spelling for this bounded field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MaxPublicInputBytes => "max_public_input_bytes",
            Self::MaxSecretInputBytes => "max_secret_input_bytes",
            Self::MaxSingleUseInputBytes => "max_single_use_input_bytes",
            Self::MaxVerifiedSliceBytes => "max_verified_slice_bytes",
            Self::MaxDomainTagBytes => "max_domain_tag_bytes",
            Self::MaxXofOutputBytes => "max_xof_output_bytes",
            Self::MaxSecretXofOutputBytes => "max_secret_xof_output_bytes",
            Self::ByteInputMaxPayloadBytes => "byte_input_max_payload_bytes",
            Self::SliceMaxBytes => "slice_max_bytes",
            Self::XofOutputByteLength => "xof_output_byte_length",
            Self::SecretInputDeclaredBytes => "secret_input_declared_bytes",
            Self::SecretXofDeclaredBytes => "secret_xof_declared_bytes",
            Self::SingleUseDeclaredBytes => "single_use_declared_bytes",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=13_u8`) for this bounded field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MaxPublicInputBytes => 1_u8,
            Self::MaxSecretInputBytes => 2_u8,
            Self::MaxSingleUseInputBytes => 3_u8,
            Self::MaxVerifiedSliceBytes => 4_u8,
            Self::MaxDomainTagBytes => 5_u8,
            Self::MaxXofOutputBytes => 6_u8,
            Self::MaxSecretXofOutputBytes => 7_u8,
            Self::ByteInputMaxPayloadBytes => 8_u8,
            Self::SliceMaxBytes => 9_u8,
            Self::XofOutputByteLength => 10_u8,
            Self::SecretInputDeclaredBytes => 11_u8,
            Self::SecretXofDeclaredBytes => 12_u8,
            Self::SingleUseDeclaredBytes => 13_u8,
        }
    }
}
