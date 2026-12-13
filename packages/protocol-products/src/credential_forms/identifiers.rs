//! Closed domain, identity-scope, algebraic-capability choice, credential-form, and witness-origin identifier implementations for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseScope;

use super::admit_by_name;
use super::admit_by_wire_code;
use super::interface::{
    AlgebraicCapabilityChoice, AlgebraicCapabilityChoiceAdmissionReturn, CredentialForm,
    CredentialFormAdmissionReturn, CredentialFormResolveReturn, CredentialFormsDomain,
    CredentialFormsDomainAdmissionReturn, IdentityScope, IdentityScopeAdmissionReturn,
    IdentityScopeFromSingleUseReturn, WitnessOrigin, WitnessOriginAdmissionReturn,
};
use super::interface_witness_and_error::CredentialFormsError;

impl CredentialFormsDomain {
    /// Complete ordered slice of all nine closed [`CredentialFormsDomain`] variants.
    pub const ALL: [Self; 9] = [
        Self::Domain,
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

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`) for this domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::IdentityScope => 2,
            Self::AlgebraicCapabilityChoice => 3,
            Self::CredentialForm => 4,
            Self::WitnessOrigin => 5,
            Self::ParameterSetForm => 6,
            Self::IssuanceSecretForm => 7,
            Self::CredentialProductForm => 8,
            Self::ReissueWitnessForm => 9,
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

impl IdentityScope {
    /// Complete ordered slice of both closed [`IdentityScope`] variants.
    pub const ALL: [Self; 2] = [Self::AssetScope, Self::EntitlementScope];

    /// Total canonical lowercase snake-case spelling for this identity scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AssetScope => "asset_scope",
            Self::EntitlementScope => "entitlement_scope",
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
            Self::AssetScope => 1,
            Self::EntitlementScope => 2,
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

    /// Admits holder-assisted zero-price grant authorship for [`IdentityScope::AssetScope`] and refuses [`IdentityScope::EntitlementScope`] (`CD-08`).
    #[must_use]
    pub const fn admits_holder_assisted_grant(self) -> bool {
        match self {
            Self::AssetScope => true,
            Self::EntitlementScope => false,
        }
    }

    /// Projects this explicit credential identity scope onto [`SingleUseScope`].
    #[must_use]
    pub const fn to_single_use_scope(self) -> SingleUseScope {
        match self {
            Self::AssetScope => SingleUseScope::AssetScope,
            Self::EntitlementScope => SingleUseScope::EntitlementScope,
        }
    }

    /// Admits scoped [`SingleUseScope`] values and refuses [`SingleUseScope::Unscoped`] (`CD-08`).
    pub const fn try_from_single_use_scope(
        scope: SingleUseScope,
    ) -> IdentityScopeFromSingleUseReturn {
        match scope {
            SingleUseScope::AssetScope => Ok(Self::AssetScope),
            SingleUseScope::EntitlementScope => Ok(Self::EntitlementScope),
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
    /// Complete ordered slice of all four closed [`AlgebraicCapabilityChoice`] variants.
    pub const ALL: [Self; 4] = [
        Self::ModuleLweCat5,
        Self::Bls12_381,
        Self::Bn254,
        Self::DualModuleLweBls12_381,
    ];

    /// Total canonical lowercase snake-case spelling for this algebraic-capability choice.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModuleLweCat5 => "module_lwe_cat5",
            Self::Bls12_381 => "bls12_381",
            Self::Bn254 => "bn254",
            Self::DualModuleLweBls12_381 => "dual_module_lwe_bls12_381",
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

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ModuleLweCat5 => 1,
            Self::Bls12_381 => 2,
            Self::Bn254 => 3,
            Self::DualModuleLweBls12_381 => 4,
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
            Self::ModuleLweCat5 | Self::DualModuleLweBls12_381 => true,
            Self::Bls12_381 | Self::Bn254 => false,
        }
    }

    /// Reports whether this capability choice incorporates bilinear pairing algebra.
    #[must_use]
    pub const fn uses_pairing_algebra(self) -> bool {
        match self {
            Self::Bls12_381 | Self::Bn254 | Self::DualModuleLweBls12_381 => true,
            Self::ModuleLweCat5 => false,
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
    /// Complete ordered slice of all six closed [`CredentialForm`] variants.
    pub const ALL: [Self; 6] = [
        Self::C12MpAsset,
        Self::BonehBoyenBls12_381Asset,
        Self::BonehBoyenBls12_381Entitlement,
        Self::BonehBoyenBn254Asset,
        Self::BonehBoyenBn254Entitlement,
        Self::AlternativeDDualEntitlement,
    ];

    /// Total canonical lowercase snake-case spelling for this credential form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpAsset => "c12_mp_asset",
            Self::BonehBoyenBls12_381Asset => "boneh_boyen_bls12_381_asset",
            Self::BonehBoyenBls12_381Entitlement => "boneh_boyen_bls12_381_entitlement",
            Self::BonehBoyenBn254Asset => "boneh_boyen_bn254_asset",
            Self::BonehBoyenBn254Entitlement => "boneh_boyen_bn254_entitlement",
            Self::AlternativeDDualEntitlement => "alternative_d_dual_entitlement",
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

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpAsset => 1,
            Self::BonehBoyenBls12_381Asset => 2,
            Self::BonehBoyenBls12_381Entitlement => 3,
            Self::BonehBoyenBn254Asset => 4,
            Self::BonehBoyenBn254Entitlement => 5,
            Self::AlternativeDDualEntitlement => 6,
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
            Self::C12MpAsset => AlgebraicCapabilityChoice::ModuleLweCat5,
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
            Self::C12MpAsset | Self::BonehBoyenBls12_381Asset | Self::BonehBoyenBn254Asset => {
                IdentityScope::AssetScope
            }
            Self::BonehBoyenBls12_381Entitlement
            | Self::BonehBoyenBn254Entitlement
            | Self::AlternativeDDualEntitlement => IdentityScope::EntitlementScope,
        }
    }

    /// Delegates holder-assisted grant admission to [`IdentityScope::admits_holder_assisted_grant`] (`CD-08`).
    #[must_use]
    pub const fn admits_holder_assisted_grant(self) -> bool {
        self.identity_scope().admits_holder_assisted_grant()
    }

    /// Resolves `(capability_choice, identity_scope)` onto its unique [`CredentialForm`], refusing `(ModuleLweCat5, EntitlementScope)` and `(DualModuleLweBls12_381, AssetScope)`.
    pub const fn resolve(
        capability_choice: AlgebraicCapabilityChoice,
        identity_scope: IdentityScope,
    ) -> CredentialFormResolveReturn {
        match (capability_choice, identity_scope) {
            (AlgebraicCapabilityChoice::ModuleLweCat5, IdentityScope::AssetScope) => {
                Ok(Self::C12MpAsset)
            }
            (AlgebraicCapabilityChoice::Bls12_381, IdentityScope::AssetScope) => {
                Ok(Self::BonehBoyenBls12_381Asset)
            }
            (AlgebraicCapabilityChoice::Bls12_381, IdentityScope::EntitlementScope) => {
                Ok(Self::BonehBoyenBls12_381Entitlement)
            }
            (AlgebraicCapabilityChoice::Bn254, IdentityScope::AssetScope) => {
                Ok(Self::BonehBoyenBn254Asset)
            }
            (AlgebraicCapabilityChoice::Bn254, IdentityScope::EntitlementScope) => {
                Ok(Self::BonehBoyenBn254Entitlement)
            }
            (
                AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                IdentityScope::EntitlementScope,
            ) => Ok(Self::AlternativeDDualEntitlement),
            (AlgebraicCapabilityChoice::ModuleLweCat5, IdentityScope::EntitlementScope)
            | (AlgebraicCapabilityChoice::DualModuleLweBls12_381, IdentityScope::AssetScope) => {
                Err(
                    CredentialFormsError::UnsupportedCapabilityScopeCombination {
                        capability_choice,
                        identity_scope,
                    },
                )
            }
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
