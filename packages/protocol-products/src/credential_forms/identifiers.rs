//! Closed domain, encoding-version, identity-scope, algebraic-capability choice, credential-form, and witness-origin identifier implementations for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};

use super::admit_by_name;
use super::admit_by_wire_code;
use super::interface::{
    AlgebraicCapabilityChoice, AlgebraicCapabilityChoiceAdmissionReturn, CredentialForm,
    CredentialFormAdmissionReturn, CredentialFormResolveReturn, CredentialFormsDomain,
    CredentialFormsDomainAdmissionReturn, CredentialFormsEncodingVersion,
    CredentialFormsEncodingVersionAdmissionReturn, IdentityScope, IdentityScopeAdmissionReturn,
    IdentityScopeFromSingleUseReturn, WitnessOrigin, WitnessOriginAdmissionReturn,
};
use super::interface_witness_and_error::CredentialFormsError;

impl CredentialFormsDomain {
    /// Complete ordered slice of all ten closed [`CredentialFormsDomain`] variants.
    pub const ALL: [Self; 10] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::IdentityScope,
        Self::AlgebraicCapabilityChoice,
        Self::CredentialForm,
        Self::WitnessOrigin,
        Self::ParameterSetForm,
        Self::IssuanceSecretForm,
        Self::CredentialProductForm,
        Self::ReissueWitnessForm,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::IdentityScope => "identity_scope",
            Self::AlgebraicCapabilityChoice => "algebraic_capability_choice",
            Self::CredentialForm => "credential_form",
            Self::WitnessOrigin => "witness_origin",
            Self::ParameterSetForm => "parameter_set_form",
            Self::IssuanceSecretForm => "issuance_secret_form",
            Self::CredentialProductForm => "credential_product_form",
            Self::ReissueWitnessForm => "reissue_witness_form",
        }
    }

    /// Admits boundary text into its owning [`CredentialFormsDomain`] variant.
    pub fn try_from_name(name: &str) -> CredentialFormsDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`) for this domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::IdentityScope => 3,
            Self::AlgebraicCapabilityChoice => 4,
            Self::CredentialForm => 5,
            Self::WitnessOrigin => 6,
            Self::ParameterSetForm => 7,
            Self::IssuanceSecretForm => 8,
            Self::CredentialProductForm => 9,
            Self::ReissueWitnessForm => 10,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CredentialFormsDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CredentialFormsDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for CredentialFormsDomain {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> CredentialFormsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CredentialFormsDomain {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> CredentialFormsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CredentialFormsEncodingVersion {
    /// Complete ordered slice of all closed [`CredentialFormsEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into its owning [`CredentialFormsEncodingVersion`] variant.
    pub fn try_from_name(name: &str) -> CredentialFormsEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::EncodingVersion,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`) for this encoding version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CredentialFormsEncodingVersion`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CredentialFormsEncodingVersionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::EncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CredentialFormsEncodingVersion {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> CredentialFormsEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CredentialFormsEncodingVersion {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> CredentialFormsEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdentityScope {
    /// Complete ordered slice of both closed [`IdentityScope`] variants.
    pub const ALL: [Self; 2] = [Self::Asset, Self::Entitlement];

    /// Total canonical lowercase snake-case spelling for this identity scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Asset => "asset_scope",
            Self::Entitlement => "entitlement_scope",
        }
    }

    /// Admits boundary text into its owning [`IdentityScope`] variant.
    pub fn try_from_name(name: &str) -> IdentityScopeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::IdentityScope,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Asset => 1,
            Self::Entitlement => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IdentityScope`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IdentityScopeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::IdentityScope,
            wire_code,
        )
    }

    /// Admits holder-assisted zero-price grant authorship for [`IdentityScope::Asset`] and refuses [`IdentityScope::Entitlement`] (`CD-08@v2`).
    #[must_use]
    pub const fn admits_holder_assisted_grant(self) -> bool {
        match self {
            Self::Asset => true,
            Self::Entitlement => false,
        }
    }

    /// Projects this explicit credential identity scope onto [`SingleUseScope`].
    #[must_use]
    pub const fn to_single_use_scope(self) -> SingleUseScope {
        match self {
            Self::Asset => SingleUseScope::AssetScope,
            Self::Entitlement => SingleUseScope::EntitlementScope,
        }
    }

    /// Projects this explicit credential identity scope and `secret_form` onto [`SingleUseFormDescriptor`].
    #[must_use]
    pub const fn to_single_use_form_descriptor(
        self,
        secret_form: SecretFormDescriptor,
    ) -> SingleUseFormDescriptor {
        match self {
            Self::Asset => SingleUseFormDescriptor::AssetScoped { secret_form },
            Self::Entitlement => SingleUseFormDescriptor::EntitlementScoped { secret_form },
        }
    }

    /// Admits scoped [`SingleUseScope`] values and refuses [`SingleUseScope::Unscoped`] (`CD-08@v2`).
    pub const fn try_from_single_use_scope(
        scope: SingleUseScope,
    ) -> IdentityScopeFromSingleUseReturn {
        match scope {
            SingleUseScope::AssetScope => Ok(Self::Asset),
            SingleUseScope::EntitlementScope => Ok(Self::Entitlement),
            SingleUseScope::Unscoped => {
                Err(CredentialFormsError::UnscopedSingleUseScopeNotAdmitted)
            }
        }
    }
}

impl TryFrom<&str> for IdentityScope {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> IdentityScopeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdentityScope {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> IdentityScopeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl AlgebraicCapabilityChoice {
    /// Complete ordered slice of all five closed [`AlgebraicCapabilityChoice`] variants.
    pub const ALL: [Self; 5] = [
        Self::ModuleLweCat5,
        Self::Bls12_381,
        Self::Bn254,
        Self::DualModuleLweBls12_381,
        Self::ModuleLweCat3,
    ];

    /// Total canonical lowercase snake-case spelling for this algebraic-capability choice.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModuleLweCat5 => "module_lwe_cat5",
            Self::Bls12_381 => "bls12_381",
            Self::Bn254 => "bn254",
            Self::DualModuleLweBls12_381 => "dual_module_lwe_bls12_381",
            Self::ModuleLweCat3 => "module_lwe_cat3",
        }
    }

    /// Admits boundary text into its owning [`AlgebraicCapabilityChoice`] variant.
    pub fn try_from_name(name: &str) -> AlgebraicCapabilityChoiceAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::AlgebraicCapabilityChoice,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ModuleLweCat5 => 1,
            Self::Bls12_381 => 2,
            Self::Bn254 => 3,
            Self::DualModuleLweBls12_381 => 4,
            Self::ModuleLweCat3 => 5,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`AlgebraicCapabilityChoice`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> AlgebraicCapabilityChoiceAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::AlgebraicCapabilityChoice,
            wire_code,
        )
    }

    /// Reports whether this capability choice incorporates post-quantum `Module-LWE` lattice algebra.
    #[must_use]
    pub const fn uses_lattice_algebra(self) -> bool {
        match self {
            Self::ModuleLweCat5 | Self::ModuleLweCat3 | Self::DualModuleLweBls12_381 => true,
            Self::Bls12_381 | Self::Bn254 => false,
        }
    }

    /// Reports whether this capability choice incorporates bilinear pairing algebra.
    #[must_use]
    pub const fn uses_pairing_algebra(self) -> bool {
        match self {
            Self::Bls12_381 | Self::Bn254 | Self::DualModuleLweBls12_381 => true,
            Self::ModuleLweCat5 | Self::ModuleLweCat3 => false,
        }
    }
}

impl TryFrom<&str> for AlgebraicCapabilityChoice {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> AlgebraicCapabilityChoiceAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for AlgebraicCapabilityChoice {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> AlgebraicCapabilityChoiceAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CredentialForm {
    /// Complete ordered slice of all seven closed [`CredentialForm`] variants.
    pub const ALL: [Self; 7] = [
        Self::C12MpCat5Asset,
        Self::BonehBoyenBls12_381Asset,
        Self::BonehBoyenBls12_381Entitlement,
        Self::BonehBoyenBn254Asset,
        Self::BonehBoyenBn254Entitlement,
        Self::AlternativeDDualEntitlement,
        Self::C12MpCat3Asset,
    ];

    /// Total canonical lowercase snake-case spelling for this credential form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5Asset => "c12_mp_cat5_asset",
            Self::BonehBoyenBls12_381Asset => "boneh_boyen_bls12_381_asset",
            Self::BonehBoyenBls12_381Entitlement => "boneh_boyen_bls12_381_entitlement",
            Self::BonehBoyenBn254Asset => "boneh_boyen_bn254_asset",
            Self::BonehBoyenBn254Entitlement => "boneh_boyen_bn254_entitlement",
            Self::AlternativeDDualEntitlement => "alternative_d_dual_entitlement",
            Self::C12MpCat3Asset => "c12_mp_cat3_asset",
        }
    }

    /// Admits boundary text into its owning [`CredentialForm`] variant.
    pub fn try_from_name(name: &str) -> CredentialFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::CredentialForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpCat5Asset => 1,
            Self::BonehBoyenBls12_381Asset => 2,
            Self::BonehBoyenBls12_381Entitlement => 3,
            Self::BonehBoyenBn254Asset => 4,
            Self::BonehBoyenBn254Entitlement => 5,
            Self::AlternativeDDualEntitlement => 6,
            Self::C12MpCat3Asset => 7,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CredentialForm`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CredentialFormAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::CredentialForm,
            wire_code,
        )
    }

    /// Projects this credential form's [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        match self {
            Self::C12MpCat5Asset => AlgebraicCapabilityChoice::ModuleLweCat5,
            Self::C12MpCat3Asset => AlgebraicCapabilityChoice::ModuleLweCat3,
            Self::BonehBoyenBls12_381Asset | Self::BonehBoyenBls12_381Entitlement => {
                AlgebraicCapabilityChoice::Bls12_381
            }
            Self::BonehBoyenBn254Asset | Self::BonehBoyenBn254Entitlement => {
                AlgebraicCapabilityChoice::Bn254
            }
            Self::AlternativeDDualEntitlement => AlgebraicCapabilityChoice::DualModuleLweBls12_381,
        }
    }

    /// Projects this credential form's [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        match self {
            Self::C12MpCat5Asset
            | Self::C12MpCat3Asset
            | Self::BonehBoyenBls12_381Asset
            | Self::BonehBoyenBn254Asset => IdentityScope::Asset,
            Self::BonehBoyenBls12_381Entitlement
            | Self::BonehBoyenBn254Entitlement
            | Self::AlternativeDDualEntitlement => IdentityScope::Entitlement,
        }
    }

    /// Delegates holder-assisted grant admission to [`IdentityScope::admits_holder_assisted_grant`] (`CD-08@v2`).
    #[must_use]
    pub const fn admits_holder_assisted_grant(self) -> bool {
        self.identity_scope().admits_holder_assisted_grant()
    }

    /// Resolves `(capability_choice, identity_scope)` onto its unique [`CredentialForm`], refusing pure-lattice entitlement pairs and asset-scoped `Alternative D` pairs (`CD-08@v2`, `CR-08@v2`).
    pub const fn resolve(
        capability_choice: AlgebraicCapabilityChoice,
        identity_scope: IdentityScope,
    ) -> CredentialFormResolveReturn {
        match (capability_choice, identity_scope) {
            (AlgebraicCapabilityChoice::ModuleLweCat5, IdentityScope::Asset) => {
                Ok(Self::C12MpCat5Asset)
            }
            (AlgebraicCapabilityChoice::ModuleLweCat3, IdentityScope::Asset) => {
                Ok(Self::C12MpCat3Asset)
            }
            (AlgebraicCapabilityChoice::Bls12_381, IdentityScope::Asset) => {
                Ok(Self::BonehBoyenBls12_381Asset)
            }
            (AlgebraicCapabilityChoice::Bls12_381, IdentityScope::Entitlement) => {
                Ok(Self::BonehBoyenBls12_381Entitlement)
            }
            (AlgebraicCapabilityChoice::Bn254, IdentityScope::Asset) => {
                Ok(Self::BonehBoyenBn254Asset)
            }
            (AlgebraicCapabilityChoice::Bn254, IdentityScope::Entitlement) => {
                Ok(Self::BonehBoyenBn254Entitlement)
            }
            (AlgebraicCapabilityChoice::DualModuleLweBls12_381, IdentityScope::Entitlement) => {
                Ok(Self::AlternativeDDualEntitlement)
            }
            (AlgebraicCapabilityChoice::ModuleLweCat5, IdentityScope::Entitlement)
            | (AlgebraicCapabilityChoice::ModuleLweCat3, IdentityScope::Entitlement)
            | (AlgebraicCapabilityChoice::DualModuleLweBls12_381, IdentityScope::Asset) => Err(
                CredentialFormsError::UnsupportedCapabilityScopeCombination {
                    capability_choice,
                    identity_scope,
                },
            ),
        }
    }
}

impl TryFrom<&str> for CredentialForm {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> CredentialFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CredentialForm {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> CredentialFormAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WitnessOrigin {
    /// Complete ordered slice of both closed [`WitnessOrigin`] variants.
    pub const ALL: [Self; 2] = [Self::MintIssuance, Self::TransferReissue];

    /// Total canonical lowercase snake-case spelling for this witness origin.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MintIssuance => "mint_issuance",
            Self::TransferReissue => "transfer_reissue",
        }
    }

    /// Admits boundary text into its owning [`WitnessOrigin`] variant.
    pub fn try_from_name(name: &str) -> WitnessOriginAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::WitnessOrigin,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MintIssuance => 1,
            Self::TransferReissue => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`WitnessOrigin`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> WitnessOriginAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::WitnessOrigin,
            wire_code,
        )
    }
}

impl TryFrom<&str> for WitnessOrigin {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> WitnessOriginAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WitnessOrigin {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> WitnessOriginAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
