//! Implementations of [`SignatureByteWidthBounds`] and core closed declaration, version, member, collaborator, isolation, operation, and slot identifiers (`CR-03`, `LC08`, `S40`, `X33`).

use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    InternalAdmissionReturn, SignatureByteWidthBounds, SignatureByteWidthBoundsConstructorParams,
    SignatureByteWidthBoundsTryNewReturn, SignatureCollaboratorSet,
    SignatureCollaboratorSetAdmissionReturn, SignatureDeclarationDomain,
    SignatureDeclarationDomainAdmissionReturn, SignatureEncodingVersion,
    SignatureEncodingVersionAdmissionReturn, SignatureExactByteWidthParams, SignatureIdentifier,
    SignatureIdentifierAdmissionReturn, SignatureInputSlot, SignatureInputSlotAdmissionReturn,
    SignatureKeyUsageIsolation, SignatureKeyUsageIsolationAdmissionReturn, SignatureOperationKind,
    SignatureOperationKindAdmissionReturn,
};
use super::interface_error::SignatureDeclarationError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SignatureDeclarationDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(SignatureDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_u8_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: SignatureDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(SignatureDeclarationError::UnknownU8WireCode { domain, wire_code })
}

impl SignatureByteWidthBounds {
    /// Constructs equal-endpoint [`SignatureByteWidthBounds`] infallibly with zero runtime checks (`CR-03@v2`).
    #[must_use]
    pub const fn exact(params: SignatureExactByteWidthParams) -> Self {
        Self {
            min_bytes: params.exact_bytes,
            max_bytes: params.exact_bytes,
        }
    }

    /// Validates `params.min_bytes <= params.max_bytes` and constructs [`SignatureByteWidthBounds`].
    pub const fn try_new(
        params: SignatureByteWidthBoundsConstructorParams,
    ) -> SignatureByteWidthBoundsTryNewReturn {
        if params.min_bytes > params.max_bytes {
            return Err(SignatureDeclarationError::InvalidByteWidthBounds {
                min_bytes: params.min_bytes,
                max_bytes: params.max_bytes,
            });
        }
        Ok(Self {
            min_bytes: params.min_bytes,
            max_bytes: params.max_bytes,
        })
    }

    /// Returns the inclusive lower byte-length bound.
    #[must_use]
    pub const fn min_bytes(self) -> usize {
        self.min_bytes
    }

    /// Returns the inclusive upper byte-length bound.
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        self.max_bytes
    }

    /// Returns `true` when `byte_length` lies in `[self.min_bytes, self.max_bytes]`.
    #[must_use]
    pub const fn contains(self, byte_length: usize) -> bool {
        byte_length >= self.min_bytes && byte_length <= self.max_bytes
    }
}

impl SignatureDeclarationDomain {
    /// Complete ordered array of all eighteen closed [`SignatureDeclarationDomain`] variants.
    pub const ALL: [Self; 18] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::MemberIdentifier,
        Self::CollaboratorSet,
        Self::KeyUsageIsolation,
        Self::OperationKind,
        Self::InputSlot,
        Self::LayerRole,
        Self::ContextPolicy,
        Self::ReplayBindingKind,
        Self::EffectProfile,
        Self::SlotRelation,
        Self::InheritedProperty,
        Self::SigningKeyForm,
        Self::VerifyingKeyForm,
        Self::MessageTranscriptForm,
        Self::DigitalSignatureForm,
        Self::VerificationReceiptForm,
    ];

    /// Total canonical lowercase snake-case spelling for this declaration domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::MemberIdentifier => "member_identifier",
            Self::CollaboratorSet => "collaborator_set",
            Self::KeyUsageIsolation => "key_usage_isolation",
            Self::OperationKind => "operation_kind",
            Self::InputSlot => "input_slot",
            Self::LayerRole => "layer_role",
            Self::ContextPolicy => "context_policy",
            Self::ReplayBindingKind => "replay_binding_kind",
            Self::EffectProfile => "effect_profile",
            Self::SlotRelation => "slot_relation",
            Self::InheritedProperty => "inherited_property",
            Self::SigningKeyForm => "signing_key_form",
            Self::VerifyingKeyForm => "verifying_key_form",
            Self::MessageTranscriptForm => "message_transcript_form",
            Self::DigitalSignatureForm => "digital_signature_form",
            Self::VerificationReceiptForm => "verification_receipt_form",
        }
    }

    /// Admits boundary text into its owning [`SignatureDeclarationDomain`] variant.
    pub fn try_from_name(name: &str) -> SignatureDeclarationDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=18_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::MemberIdentifier => 3,
            Self::CollaboratorSet => 4,
            Self::KeyUsageIsolation => 5,
            Self::OperationKind => 6,
            Self::InputSlot => 7,
            Self::LayerRole => 8,
            Self::ContextPolicy => 9,
            Self::ReplayBindingKind => 10,
            Self::EffectProfile => 11,
            Self::SlotRelation => 12,
            Self::InheritedProperty => 13,
            Self::SigningKeyForm => 14,
            Self::VerifyingKeyForm => 15,
            Self::MessageTranscriptForm => 16,
            Self::DigitalSignatureForm => 17,
            Self::VerificationReceiptForm => 18,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureDeclarationDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureDeclarationDomainAdmissionReturn {
        admit_by_u8_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

macro_rules! impl_try_from_str_and_u8 {
    ($ty:ty, $ret:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = SignatureDeclarationError;
            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }
        impl TryFrom<u8> for $ty {
            type Error = SignatureDeclarationError;
            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_try_from_str_and_u8!(
    SignatureDeclarationDomain,
    SignatureDeclarationDomainAdmissionReturn
);

impl SignatureEncodingVersion {
    /// Complete ordered array of all closed [`SignatureEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into its owning [`SignatureEncodingVersion`] variant.
    pub fn try_from_name(name: &str) -> SignatureEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureDeclarationDomain::EncodingVersion,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureEncodingVersion`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureEncodingVersionAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureDeclarationDomain::EncodingVersion,
            wire_code,
        )
    }
}

impl_try_from_str_and_u8!(
    SignatureEncodingVersion,
    SignatureEncodingVersionAdmissionReturn
);

impl SignatureIdentifier {
    /// Complete ordered array of all eight closed [`SignatureIdentifier`] variants.
    pub const ALL: [Self; 8] = [
        Self::MlDsa87,
        Self::MlDsa65,
        Self::CompositeMlDsa87P384,
        Self::CompositeMlDsa65P384,
        Self::Ed25519,
        Self::Secp256k1,
        Self::P256,
        Self::P384,
    ];

    /// Total canonical lowercase snake-case plan-intake spelling for this member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ml_dsa_87",
            Self::MlDsa65 => "ml_dsa_65",
            Self::CompositeMlDsa87P384 => "composite_mldsa87_p384",
            Self::CompositeMlDsa65P384 => "composite_mldsa65_p384",
            Self::Ed25519 => "ed25519",
            Self::Secp256k1 => "secp256k1",
            Self::P256 => "p256",
            Self::P384 => "p384",
        }
    }

    /// Admits boundary text into its owning [`SignatureIdentifier`] variant.
    pub fn try_from_name(name: &str) -> SignatureIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureDeclarationDomain::MemberIdentifier,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlDsa87 => 1,
            Self::MlDsa65 => 2,
            Self::CompositeMlDsa87P384 => 3,
            Self::CompositeMlDsa65P384 => 4,
            Self::Ed25519 => 5,
            Self::Secp256k1 => 6,
            Self::P256 => 7,
            Self::P384 => 8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureDeclarationDomain::MemberIdentifier,
            wire_code,
        )
    }
}

impl_try_from_str_and_u8!(SignatureIdentifier, SignatureIdentifierAdmissionReturn);

impl SignatureCollaboratorSet {
    /// Complete ordered array of both closed [`SignatureCollaboratorSet`] variants.
    pub const ALL: [Self; 2] = [Self::None, Self::RandomSource];

    /// Total canonical lowercase snake-case spelling for this collaborator-set profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RandomSource => "random_source",
        }
    }

    /// Admits boundary text into its owning [`SignatureCollaboratorSet`] variant.
    pub fn try_from_name(name: &str) -> SignatureCollaboratorSetAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureDeclarationDomain::CollaboratorSet,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::None => 1,
            Self::RandomSource => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureCollaboratorSet`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureCollaboratorSetAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureDeclarationDomain::CollaboratorSet,
            wire_code,
        )
    }

    /// Maps hedged `FIPS 204` and `RFC 10073` `P-384` composite schemes to [`Self::RandomSource`] and deterministic classical schemes to [`Self::None`] (`CR-03`, `S40`).
    #[must_use]
    pub const fn for_scheme(scheme_id: SignatureSchemeId) -> Self {
        match scheme_id {
            SignatureSchemeId::MlDsa87
            | SignatureSchemeId::MlDsa65
            | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => Self::RandomSource,
            SignatureSchemeId::Ed25519
            | SignatureSchemeId::Secp256k1
            | SignatureSchemeId::EcdsaP256
            | SignatureSchemeId::EcdsaP384 => Self::None,
        }
    }
}

impl_try_from_str_and_u8!(
    SignatureCollaboratorSet,
    SignatureCollaboratorSetAdmissionReturn
);

impl SignatureKeyUsageIsolation {
    /// Complete ordered array of both closed [`SignatureKeyUsageIsolation`] variants.
    pub const ALL: [Self; 2] = [
        Self::SingleSchemeIsolated,
        Self::CompositeExclusiveNoComponentReuse,
    ];

    /// Total canonical lowercase snake-case spelling for this key-usage isolation rule.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SingleSchemeIsolated => "single_scheme_isolated",
            Self::CompositeExclusiveNoComponentReuse => "composite_exclusive_no_component_reuse",
        }
    }

    /// Admits boundary text into its owning [`SignatureKeyUsageIsolation`] variant.
    pub fn try_from_name(name: &str) -> SignatureKeyUsageIsolationAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureDeclarationDomain::KeyUsageIsolation,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SingleSchemeIsolated => 1,
            Self::CompositeExclusiveNoComponentReuse => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureKeyUsageIsolation`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureKeyUsageIsolationAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureDeclarationDomain::KeyUsageIsolation,
            wire_code,
        )
    }

    /// Classifies `RFC 10073` `.49`/`.46` `P-384` composite schemes as [`Self::CompositeExclusiveNoComponentReuse`] and standalone schemes as [`Self::SingleSchemeIsolated`] (`S40`).
    #[must_use]
    pub const fn for_scheme(scheme_id: SignatureSchemeId) -> Self {
        match scheme_id {
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
                Self::CompositeExclusiveNoComponentReuse
            }
            SignatureSchemeId::MlDsa87
            | SignatureSchemeId::MlDsa65
            | SignatureSchemeId::Ed25519
            | SignatureSchemeId::Secp256k1
            | SignatureSchemeId::EcdsaP256
            | SignatureSchemeId::EcdsaP384 => Self::SingleSchemeIsolated,
        }
    }
}

impl_try_from_str_and_u8!(
    SignatureKeyUsageIsolation,
    SignatureKeyUsageIsolationAdmissionReturn
);

impl SignatureOperationKind {
    /// Complete ordered array of both closed [`SignatureOperationKind`] variants.
    pub const ALL: [Self; 2] = [Self::Sign, Self::Verify];

    /// Total canonical lowercase snake-case spelling for this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Verify => "verify",
        }
    }

    /// Admits boundary text into its owning [`SignatureOperationKind`] variant.
    pub fn try_from_name(name: &str) -> SignatureOperationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureDeclarationDomain::OperationKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Sign => 1,
            Self::Verify => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureOperationKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureOperationKindAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureDeclarationDomain::OperationKind,
            wire_code,
        )
    }
}

impl_try_from_str_and_u8!(
    SignatureOperationKind,
    SignatureOperationKindAdmissionReturn
);

impl SignatureInputSlot {
    /// Complete ordered array of all four closed [`SignatureInputSlot`] variants.
    pub const ALL: [Self; 4] = [
        Self::SigningKey,
        Self::VerifyingKey,
        Self::MessageTranscript,
        Self::DigitalSignature,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SigningKey => "signing_key",
            Self::VerifyingKey => "verifying_key",
            Self::MessageTranscript => "message_transcript",
            Self::DigitalSignature => "digital_signature",
        }
    }

    /// Admits boundary text into its owning [`SignatureInputSlot`] variant.
    pub fn try_from_name(name: &str) -> SignatureInputSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureDeclarationDomain::InputSlot,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SigningKey => 1,
            Self::VerifyingKey => 2,
            Self::MessageTranscript => 3,
            Self::DigitalSignature => 4,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureInputSlot`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureInputSlotAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureDeclarationDomain::InputSlot,
            wire_code,
        )
    }
}

impl_try_from_str_and_u8!(SignatureInputSlot, SignatureInputSlotAdmissionReturn);
