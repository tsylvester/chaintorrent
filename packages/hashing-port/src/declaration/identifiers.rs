//! Closed identifier spellings, nonzero wire codes, and boundary admissions for [`super`].

use super::interface::{
    HashingByteInputRole, HashingByteInputRoleAdmitReturn, HashingCustomizationMode,
    HashingCustomizationModeAdmitReturn, HashingDeclarationError, HashingEncodingVersion,
    HashingEncodingVersionAdmitReturn, HashingIdentifier, HashingIdentifierAdmitReturn,
    HashingIdentifierCategory, HashingOperationKind, HashingOperationKindAdmitReturn,
    HashingSecurityTier, HashingSecurityTierAdmitReturn,
};

impl HashingIdentifier {
    /// Complete ordered list of all closed [`HashingIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::CtMerkle, Self::Blake3Bao];

    /// Returns the total canonical snake-case spelling for this member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CtMerkle => "ct_merkle",
            Self::Blake3Bao => "blake3_bao",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this member identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CtMerkle => 1_u8,
            Self::Blake3Bao => 2_u8,
        }
    }

    /// Admits boundary text into [`HashingIdentifier`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> HashingIdentifierAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierName {
            category: HashingIdentifierCategory::Identifier,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`HashingIdentifier`] by comparing against [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> HashingIdentifierAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
            category: HashingIdentifierCategory::Identifier,
            unrecognized_wire_code: wire_code,
        })
    }
}

impl TryFrom<&str> for HashingIdentifier {
    type Error = HashingDeclarationError;

    fn try_from(value: &str) -> HashingIdentifierAdmitReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HashingIdentifier {
    type Error = HashingDeclarationError;

    fn try_from(value: u8) -> HashingIdentifierAdmitReturn {
        Self::try_from_wire_code(value)
    }
}

impl HashingSecurityTier {
    /// Complete ordered list of all closed [`HashingSecurityTier`] variants.
    pub const ALL: [Self; 2] = [Self::PostQuantumCategory5, Self::Classical128];

    /// Returns the total canonical snake-case spelling for this security tier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PostQuantumCategory5 => "post_quantum_category_5",
            Self::Classical128 => "classical_128",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this security tier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PostQuantumCategory5 => 1_u8,
            Self::Classical128 => 2_u8,
        }
    }

    /// Admits boundary text into [`HashingSecurityTier`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> HashingSecurityTierAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierName {
            category: HashingIdentifierCategory::SecurityTier,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`HashingSecurityTier`] by comparing against [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> HashingSecurityTierAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
            category: HashingIdentifierCategory::SecurityTier,
            unrecognized_wire_code: wire_code,
        })
    }
}

impl TryFrom<&str> for HashingSecurityTier {
    type Error = HashingDeclarationError;

    fn try_from(value: &str) -> HashingSecurityTierAdmitReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HashingSecurityTier {
    type Error = HashingDeclarationError;

    fn try_from(value: u8) -> HashingSecurityTierAdmitReturn {
        Self::try_from_wire_code(value)
    }
}

impl HashingCustomizationMode {
    /// Complete ordered list of all closed [`HashingCustomizationMode`] variants.
    pub const ALL: [Self; 2] = [Self::Uncustomized, Self::DomainSeparated];

    /// Returns the total canonical snake-case spelling for this customization mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Uncustomized => "uncustomized",
            Self::DomainSeparated => "domain_separated",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this customization mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Uncustomized => 1_u8,
            Self::DomainSeparated => 2_u8,
        }
    }

    /// Admits boundary text into [`HashingCustomizationMode`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> HashingCustomizationModeAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierName {
            category: HashingIdentifierCategory::CustomizationMode,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`HashingCustomizationMode`] by comparing against [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> HashingCustomizationModeAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
            category: HashingIdentifierCategory::CustomizationMode,
            unrecognized_wire_code: wire_code,
        })
    }
}

impl TryFrom<&str> for HashingCustomizationMode {
    type Error = HashingDeclarationError;

    fn try_from(value: &str) -> HashingCustomizationModeAdmitReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HashingCustomizationMode {
    type Error = HashingDeclarationError;

    fn try_from(value: u8) -> HashingCustomizationModeAdmitReturn {
        Self::try_from_wire_code(value)
    }
}

impl HashingByteInputRole {
    /// Complete ordered list of all closed [`HashingByteInputRole`] variants.
    pub const ALL: [Self; 5] = [
        Self::AsServedPlaintext,
        Self::EncryptedPayload,
        Self::HeaderSidecar,
        Self::ClaimSetTranscript,
        Self::DomainMessage,
    ];

    /// Returns the total canonical snake-case spelling for this byte-only payload role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AsServedPlaintext => "as_served_plaintext",
            Self::EncryptedPayload => "encrypted_payload",
            Self::HeaderSidecar => "header_sidecar",
            Self::ClaimSetTranscript => "claim_set_transcript",
            Self::DomainMessage => "domain_message",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this byte-only payload role.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AsServedPlaintext => 1_u8,
            Self::EncryptedPayload => 2_u8,
            Self::HeaderSidecar => 3_u8,
            Self::ClaimSetTranscript => 4_u8,
            Self::DomainMessage => 5_u8,
        }
    }

    /// Admits boundary text into [`HashingByteInputRole`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> HashingByteInputRoleAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierName {
            category: HashingIdentifierCategory::ByteInputRole,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`HashingByteInputRole`] by comparing against [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> HashingByteInputRoleAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
            category: HashingIdentifierCategory::ByteInputRole,
            unrecognized_wire_code: wire_code,
        })
    }
}

impl TryFrom<&str> for HashingByteInputRole {
    type Error = HashingDeclarationError;

    fn try_from(value: &str) -> HashingByteInputRoleAdmitReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HashingByteInputRole {
    type Error = HashingDeclarationError;

    fn try_from(value: u8) -> HashingByteInputRoleAdmitReturn {
        Self::try_from_wire_code(value)
    }
}

impl HashingOperationKind {
    /// Complete ordered list of all closed [`HashingOperationKind`] variants.
    pub const ALL: [Self; 7] = [
        Self::CommitMerkle,
        Self::ExtractVerifiedSlice,
        Self::VerifySliceProof,
        Self::AnswerCustodyChallenge,
        Self::AuditCustodyResponse,
        Self::DigestBytes64,
        Self::ExpandXof,
    ];

    /// Returns the total canonical snake-case spelling for this hashing operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommitMerkle => "commit_merkle",
            Self::ExtractVerifiedSlice => "extract_verified_slice",
            Self::VerifySliceProof => "verify_slice_proof",
            Self::AnswerCustodyChallenge => "answer_custody_challenge",
            Self::AuditCustodyResponse => "audit_custody_response",
            Self::DigestBytes64 => "digest_bytes64",
            Self::ExpandXof => "expand_xof",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=7_u8`) for this hashing operation kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CommitMerkle => 1_u8,
            Self::ExtractVerifiedSlice => 2_u8,
            Self::VerifySliceProof => 3_u8,
            Self::AnswerCustodyChallenge => 4_u8,
            Self::AuditCustodyResponse => 5_u8,
            Self::DigestBytes64 => 6_u8,
            Self::ExpandXof => 7_u8,
        }
    }

    /// Admits boundary text into [`HashingOperationKind`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> HashingOperationKindAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierName {
            category: HashingIdentifierCategory::OperationKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`HashingOperationKind`] by comparing against [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> HashingOperationKindAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
            category: HashingIdentifierCategory::OperationKind,
            unrecognized_wire_code: wire_code,
        })
    }
}

impl TryFrom<&str> for HashingOperationKind {
    type Error = HashingDeclarationError;

    fn try_from(value: &str) -> HashingOperationKindAdmitReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HashingOperationKind {
    type Error = HashingDeclarationError;

    fn try_from(value: u8) -> HashingOperationKindAdmitReturn {
        Self::try_from_wire_code(value)
    }
}

impl HashingEncodingVersion {
    /// Complete ordered list of all closed [`HashingEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the total canonical snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire tag (`1_u8`) for this encoding version.
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a leading wire tag into [`HashingEncodingVersion`], refusing `0_u8` and unrecognized tags ahead of frame
    /// decoding.
    pub fn try_from_wire_tag(wire_tag: u8) -> HashingEncodingVersionAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_tag() == wire_tag {
                return Ok(candidate);
            }
        }
        Err(HashingDeclarationError::UnsupportedEncodingVersion {
            unsupported_wire_tag: wire_tag,
        })
    }
}

impl TryFrom<u8> for HashingEncodingVersion {
    type Error = HashingDeclarationError;

    fn try_from(value: u8) -> HashingEncodingVersionAdmitReturn {
        Self::try_from_wire_tag(value)
    }
}
