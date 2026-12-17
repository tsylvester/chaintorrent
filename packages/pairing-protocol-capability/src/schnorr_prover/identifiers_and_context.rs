//! Closed identifier methods (`ALL`, `name`, `tag`, `try_from_name`, `TryFrom<&str>`) for all eight [`super`] identifier enums.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use pairing_capability::pairing_trait::{SCALAR_CANONICAL_BYTES, WIDE_SCALAR_REDUCTION_BYTES};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    InternalProverReturn, SchnorrAssetRootScheme, SchnorrAssetRootSchemeAdmissionReturn,
    SchnorrCredentialFormResolveReturn, SchnorrIdentityScope, SchnorrIdentityScopeAdmissionReturn,
    SchnorrPqAnchorScheme, SchnorrPqAnchorSchemeAdmissionReturn,
    SchnorrPqAnchorSchemeFromSignatureReturn, SchnorrProverIdentifierDomain,
    SchnorrProverIdentifierDomainAdmissionReturn, SchnorrSecretSlot,
    SchnorrSecretSlotAdmissionReturn,
};
use super::interface_error::SchnorrProverError;

pub(super) fn admit_identifier_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SchnorrProverIdentifierDomain,
    candidate: &str,
) -> InternalProverReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(SchnorrProverError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl SchnorrProverIdentifierDomain {
    /// Complete ordered array of all nine closed [`SchnorrProverIdentifierDomain`] variants.
    pub const ALL: [Self; 9] = [
        Self::Domain,
        Self::IdentityScope,
        Self::AssetRootScheme,
        Self::PqAnchorScheme,
        Self::SecretSlot,
        Self::ContextField,
        Self::MintEquation,
        Self::TransferEquation,
        Self::ConformanceCheck,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IdentityScope => "identity_scope",
            Self::AssetRootScheme => "asset_root_scheme",
            Self::PqAnchorScheme => "pq_anchor_scheme",
            Self::SecretSlot => "secret_slot",
            Self::ContextField => "context_field",
            Self::MintEquation => "mint_equation",
            Self::TransferEquation => "transfer_equation",
            Self::ConformanceCheck => "conformance_check",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=9_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::IdentityScope => 2_u8,
            Self::AssetRootScheme => 3_u8,
            Self::PqAnchorScheme => 4_u8,
            Self::SecretSlot => 5_u8,
            Self::ContextField => 6_u8,
            Self::MintEquation => 7_u8,
            Self::TransferEquation => 8_u8,
            Self::ConformanceCheck => 9_u8,
        }
    }

    /// Admits boundary text into [`SchnorrProverIdentifierDomain`].
    pub fn try_from_name(name: &str) -> SchnorrProverIdentifierDomainAdmissionReturn {
        admit_identifier_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for SchnorrProverIdentifierDomain {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrProverIdentifierDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrIdentityScope {
    /// Complete ordered array of all two closed [`SchnorrIdentityScope`] variants.
    pub const ALL: [Self; 2] = [Self::Asset, Self::Entitlement];

    /// Total canonical lowercase snake-case spelling (`"asset_scope"`, `"entitlement_scope"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Asset => "asset_scope",
            Self::Entitlement => "entitlement_scope",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Asset => 1_u8,
            Self::Entitlement => 2_u8,
        }
    }

    /// Admits boundary text into [`SchnorrIdentityScope`].
    pub fn try_from_name(name: &str) -> SchnorrIdentityScopeAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            SchnorrProverIdentifierDomain::IdentityScope,
            name,
        )
    }

    /// Projects [`IdentityScope`] in [`protocol_products::credential_forms`].
    #[must_use]
    pub const fn to_credential_identity_scope(self) -> IdentityScope {
        match self {
            Self::Asset => IdentityScope::Asset,
            Self::Entitlement => IdentityScope::Entitlement,
        }
    }

    /// Converts [`IdentityScope`] into [`SchnorrIdentityScope`].
    #[must_use]
    pub const fn from_credential_identity_scope(scope: IdentityScope) -> Self {
        match scope {
            IdentityScope::Asset => Self::Asset,
            IdentityScope::Entitlement => Self::Entitlement,
        }
    }

    /// Returns `true` iff holder-assisted zero-price grant authorship is admitted (`CD-08`).
    #[must_use]
    pub const fn admits_holder_assisted_grant(self) -> bool {
        match self {
            Self::Asset => true,
            Self::Entitlement => false,
        }
    }

    /// Resolves `(verifier_form, self)` onto its unique pairing [`CredentialForm`].
    pub fn resolve_credential_form(
        self,
        verifier_form: VerifierForm,
    ) -> SchnorrCredentialFormResolveReturn {
        if !verifier_form.uses_pairing_verifier() {
            return Err(SchnorrProverError::NonPairingVerifierForm { verifier_form });
        }
        match (verifier_form, self) {
            (VerifierForm::SchnorrG2Direct, Self::Asset) => {
                Ok(CredentialForm::BonehBoyenBls12_381Asset)
            }
            (VerifierForm::SchnorrG2Direct, Self::Entitlement) => {
                Ok(CredentialForm::BonehBoyenBls12_381Entitlement)
            }
            (VerifierForm::SchnorrBn254G2FirstMessage, Self::Asset) => {
                Ok(CredentialForm::BonehBoyenBn254Asset)
            }
            (VerifierForm::SchnorrBn254G2FirstMessage, Self::Entitlement) => {
                Ok(CredentialForm::BonehBoyenBn254Entitlement)
            }
            (
                VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA,
                Self::Asset,
            ) => Err(SchnorrProverError::AlternativeDRequiresEntitlementScope {
                verifier_form,
                identity_scope: self,
            }),
            (
                VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA,
                Self::Entitlement,
            ) => Ok(CredentialForm::AlternativeDDualEntitlement),
            (
                VerifierForm::Lnp22VeCat5RegimeB
                | VerifierForm::Lnp22VeCat5RegimeA
                | VerifierForm::Lnp22VeCat3RegimeB
                | VerifierForm::Lnp22VeCat3RegimeA,
                Self::Asset | Self::Entitlement,
            ) => Err(SchnorrProverError::NonPairingVerifierForm { verifier_form }),
        }
    }
}

impl TryFrom<&str> for SchnorrIdentityScope {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrIdentityScopeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrAssetRootScheme {
    /// Complete ordered array of all two closed [`SchnorrAssetRootScheme`] variants.
    pub const ALL: [Self; 2] = [Self::CtMerkle512_4kV1, Self::Blake3Bao1k];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CtMerkle512_4kV1 => "ct_merkle_512_4k_v1",
            Self::Blake3Bao1k => "blake3_bao_1k",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::CtMerkle512_4kV1 => 1_u8,
            Self::Blake3Bao1k => 2_u8,
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        self.tag()
    }

    /// Projects [`CommitmentSchemeId`] in [`protocol_products::merkle_commitment`].
    #[must_use]
    pub const fn to_commitment_scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::CtMerkle512_4kV1 => CommitmentSchemeId::CtMerkle512_4kV1,
            Self::Blake3Bao1k => CommitmentSchemeId::Blake3Bao1k,
        }
    }

    /// Converts [`CommitmentSchemeId`] into [`SchnorrAssetRootScheme`].
    #[must_use]
    pub const fn from_commitment_scheme_id(scheme_id: CommitmentSchemeId) -> Self {
        match scheme_id {
            CommitmentSchemeId::CtMerkle512_4kV1 => Self::CtMerkle512_4kV1,
            CommitmentSchemeId::Blake3Bao1k => Self::Blake3Bao1k,
        }
    }

    /// Admits boundary text into [`SchnorrAssetRootScheme`].
    pub fn try_from_name(name: &str) -> SchnorrAssetRootSchemeAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            SchnorrProverIdentifierDomain::AssetRootScheme,
            name,
        )
    }
}

impl TryFrom<&str> for SchnorrAssetRootScheme {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrAssetRootSchemeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrPqAnchorScheme {
    /// Complete ordered array of all closed [`SchnorrPqAnchorScheme`] variants.
    pub const ALL: [Self; 1] = [Self::MlDsa87];

    /// Total canonical lowercase snake-case spelling (`"ml_dsa_87"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ml_dsa_87",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MlDsa87 => 1_u8,
        }
    }

    /// Distinct nonzero `u16` wire code (`0x0001_u16`).
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::MlDsa87 => 0x0001_u16,
        }
    }

    /// Projects [`SignatureSchemeId::MlDsa87`] in [`protocol_products::key_commitment`].
    #[must_use]
    pub const fn to_signature_scheme_id(self) -> SignatureSchemeId {
        match self {
            Self::MlDsa87 => SignatureSchemeId::MlDsa87,
        }
    }

    /// Admits [`SignatureSchemeId::MlDsa87`] and refuses every non-`ML-DSA-87` signature scheme.
    pub const fn try_from_signature_scheme_id(
        scheme_id: SignatureSchemeId,
    ) -> SchnorrPqAnchorSchemeFromSignatureReturn {
        match scheme_id {
            SignatureSchemeId::MlDsa87 => Ok(Self::MlDsa87),
            SignatureSchemeId::MlDsa65
            | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
            | SignatureSchemeId::Secp256k1
            | SignatureSchemeId::EcdsaP256
            | SignatureSchemeId::EcdsaP384
            | SignatureSchemeId::Ed25519 => Err(SchnorrProverError::NonMlDsa87PqAnchorScheme {
                actual_scheme_wire_code: scheme_id.wire_code(),
            }),
        }
    }

    /// Admits boundary text into [`SchnorrPqAnchorScheme`].
    pub fn try_from_name(name: &str) -> SchnorrPqAnchorSchemeAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            SchnorrProverIdentifierDomain::PqAnchorScheme,
            name,
        )
    }
}

impl TryFrom<&str> for SchnorrPqAnchorScheme {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrPqAnchorSchemeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrSecretSlot {
    /// Complete ordered array of all fourteen closed [`SchnorrSecretSlot`] variants.
    pub const ALL: [Self; 14] = [
        Self::MintMasterAlpha,
        Self::MintIssuanceR,
        Self::TransferAuthorScalarX,
        Self::TransferAuthorScalarY,
        Self::TransferRerandomizationS,
        Self::WrapCoinRho,
        Self::WrapCoinSigma,
        Self::NonceAlpha,
        Self::NonceIssuanceR,
        Self::NonceAuthorX,
        Self::NonceAuthorY,
        Self::NonceRerandomizationS,
        Self::NonceWrapRho,
        Self::NonceWrapSigma,
    ];

    /// Total canonical lowercase snake-case spelling for this secret slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MintMasterAlpha => "mint_master_alpha",
            Self::MintIssuanceR => "mint_issuance_r",
            Self::TransferAuthorScalarX => "transfer_author_scalar_x",
            Self::TransferAuthorScalarY => "transfer_author_scalar_y",
            Self::TransferRerandomizationS => "transfer_rerandomization_s",
            Self::WrapCoinRho => "wrap_coin_rho",
            Self::WrapCoinSigma => "wrap_coin_sigma",
            Self::NonceAlpha => "nonce_alpha",
            Self::NonceIssuanceR => "nonce_issuance_r",
            Self::NonceAuthorX => "nonce_author_x",
            Self::NonceAuthorY => "nonce_author_y",
            Self::NonceRerandomizationS => "nonce_rerandomization_s",
            Self::NonceWrapRho => "nonce_wrap_rho",
            Self::NonceWrapSigma => "nonce_wrap_sigma",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=14_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MintMasterAlpha => 1_u8,
            Self::MintIssuanceR => 2_u8,
            Self::TransferAuthorScalarX => 3_u8,
            Self::TransferAuthorScalarY => 4_u8,
            Self::TransferRerandomizationS => 5_u8,
            Self::WrapCoinRho => 6_u8,
            Self::WrapCoinSigma => 7_u8,
            Self::NonceAlpha => 8_u8,
            Self::NonceIssuanceR => 9_u8,
            Self::NonceAuthorX => 10_u8,
            Self::NonceAuthorY => 11_u8,
            Self::NonceRerandomizationS => 12_u8,
            Self::NonceWrapRho => 13_u8,
            Self::NonceWrapSigma => 14_u8,
        }
    }

    /// Admits boundary text into [`SchnorrSecretSlot`].
    pub fn try_from_name(name: &str) -> SchnorrSecretSlotAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            SchnorrProverIdentifierDomain::SecretSlot,
            name,
        )
    }

    /// Projects the canonical `32`-byte [`SecretFormDescriptor`] governing this secret slot.
    #[must_use]
    pub const fn canonical_secret_form(self) -> SecretFormDescriptor {
        match self {
            Self::MintMasterAlpha => SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
            Self::MintIssuanceR
            | Self::TransferRerandomizationS
            | Self::WrapCoinRho
            | Self::WrapCoinSigma => SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
            Self::TransferAuthorScalarX | Self::TransferAuthorScalarY => {
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: SCALAR_CANONICAL_BYTES,
                }
            }
            Self::NonceAlpha
            | Self::NonceIssuanceR
            | Self::NonceAuthorX
            | Self::NonceAuthorY
            | Self::NonceRerandomizationS
            | Self::NonceWrapRho
            | Self::NonceWrapSigma => SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
        }
    }

    /// Projects the [`SecretMaterialKind`] of [`Self::canonical_secret_form`].
    #[must_use]
    pub fn canonical_material_kind(self) -> SecretMaterialKind {
        self.canonical_secret_form().material_kind()
    }

    /// Projects the expected seed [`SecretFormDescriptor`] (`64`-byte `EntropyDraw` when `is_wide`, else `32`-byte canonical form).
    #[must_use]
    pub const fn expected_seed_secret_form(self, is_wide: bool) -> SecretFormDescriptor {
        if is_wide {
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
            }
        } else {
            self.canonical_secret_form()
        }
    }

    /// Checks whether `actual_form` satisfies width (`64` vs `32` B) and material-kind admission for `(self, is_wide)`.
    #[must_use]
    pub fn admits_seed_secret_form(self, is_wide: bool, actual_form: SecretFormDescriptor) -> bool {
        let expected_width = if is_wide {
            WIDE_SCALAR_REDUCTION_BYTES
        } else {
            SCALAR_CANONICAL_BYTES
        };
        let actual_kind = actual_form.material_kind();
        actual_form.declared_byte_length() == expected_width
            && (actual_kind == self.canonical_material_kind()
                || actual_kind == SecretMaterialKind::EntropyDraw
                || (self == Self::MintMasterAlpha
                    && actual_kind == SecretMaterialKind::ProtocolWitness))
    }
}

impl TryFrom<&str> for SchnorrSecretSlot {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrSecretSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}
