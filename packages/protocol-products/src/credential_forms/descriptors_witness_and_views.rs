//! `ReissueWitnessFormDescriptor` implementation and typed `*View` projection methods (`form_descriptor`, `credential_form`, `capability_choice`, `identity_scope`, `witness_origin`, `parameter_set_digest`).

use canonical_codec::field_frame::FieldDescriptor;

use crate::deployment_identity::ParameterSetDigest;

use super::admit_by_name;
use super::admit_by_wire_code;
use super::descriptors::{bounded_bytes_descriptor, build_schema};
use super::interface::{
    AlgebraicCapabilityChoice, BONEH_BOYEN_MINT_WITNESS_ABI_BYTES,
    BONEH_BOYEN_TRANSFER_WITNESS_ABI_BYTES, CredentialForm, CredentialFormsDomain,
    CredentialProductFormDescriptor, FormDescriptorSchemaReturn, IdentityScope,
    IssuanceSecretFormDescriptor, MAX_ALTERNATIVE_D_MINT_WITNESS_ABI_BYTES,
    MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ABI_BYTES, MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MAX_C12_MP_MINT_WITNESS_ABI_BYTES,
    MAX_C12_MP_TRANSFER_WITNESS_ABI_BYTES, MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
    ReissueWitnessFormDescriptorAdmissionReturn, WitnessOrigin,
};
use super::interface_products::{CredentialView, IssuanceSecretView, ParameterSetView};
use super::interface_witness_and_error::{CredentialFormsError, ReissueWitnessView};

impl ReissueWitnessFormDescriptor {
    /// Complete ordered array of all fourteen closed [`ReissueWitnessFormDescriptor`] variants.
    pub const ALL: [Self; 14] = [
        Self::C12MpCat5AssetMint,
        Self::C12MpCat5AssetTransfer,
        Self::BonehBoyenBls12_381AssetMint,
        Self::BonehBoyenBls12_381AssetTransfer,
        Self::BonehBoyenBls12_381EntitlementMint,
        Self::BonehBoyenBls12_381EntitlementTransfer,
        Self::BonehBoyenBn254AssetMint,
        Self::BonehBoyenBn254AssetTransfer,
        Self::BonehBoyenBn254EntitlementMint,
        Self::BonehBoyenBn254EntitlementTransfer,
        Self::AlternativeDDualEntitlementMint,
        Self::AlternativeDDualEntitlementTransfer,
        Self::C12MpCat3AssetMint,
        Self::C12MpCat3AssetTransfer,
    ];

    /// Total canonical lowercase snake-case spelling (`"reissue_witness_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5AssetMint => "reissue_witness_c12_mp_cat5_asset_mint",
            Self::C12MpCat5AssetTransfer => "reissue_witness_c12_mp_cat5_asset_transfer",
            Self::BonehBoyenBls12_381AssetMint => {
                "reissue_witness_boneh_boyen_bls12_381_asset_mint"
            }
            Self::BonehBoyenBls12_381AssetTransfer => {
                "reissue_witness_boneh_boyen_bls12_381_asset_transfer"
            }
            Self::BonehBoyenBls12_381EntitlementMint => {
                "reissue_witness_boneh_boyen_bls12_381_entitlement_mint"
            }
            Self::BonehBoyenBls12_381EntitlementTransfer => {
                "reissue_witness_boneh_boyen_bls12_381_entitlement_transfer"
            }
            Self::BonehBoyenBn254AssetMint => "reissue_witness_boneh_boyen_bn254_asset_mint",
            Self::BonehBoyenBn254AssetTransfer => {
                "reissue_witness_boneh_boyen_bn254_asset_transfer"
            }
            Self::BonehBoyenBn254EntitlementMint => {
                "reissue_witness_boneh_boyen_bn254_entitlement_mint"
            }
            Self::BonehBoyenBn254EntitlementTransfer => {
                "reissue_witness_boneh_boyen_bn254_entitlement_transfer"
            }
            Self::AlternativeDDualEntitlementMint => {
                "reissue_witness_alternative_d_dual_entitlement_mint"
            }
            Self::AlternativeDDualEntitlementTransfer => {
                "reissue_witness_alternative_d_dual_entitlement_transfer"
            }
            Self::C12MpCat3AssetMint => "reissue_witness_c12_mp_cat3_asset_mint",
            Self::C12MpCat3AssetTransfer => "reissue_witness_c12_mp_cat3_asset_transfer",
        }
    }

    /// Admits boundary text into its owning [`ReissueWitnessFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> ReissueWitnessFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::ReissueWitnessForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpCat5AssetMint => 1,
            Self::C12MpCat5AssetTransfer => 2,
            Self::BonehBoyenBls12_381AssetMint => 3,
            Self::BonehBoyenBls12_381AssetTransfer => 4,
            Self::BonehBoyenBls12_381EntitlementMint => 5,
            Self::BonehBoyenBls12_381EntitlementTransfer => 6,
            Self::BonehBoyenBn254AssetMint => 7,
            Self::BonehBoyenBn254AssetTransfer => 8,
            Self::BonehBoyenBn254EntitlementMint => 9,
            Self::BonehBoyenBn254EntitlementTransfer => 10,
            Self::AlternativeDDualEntitlementMint => 11,
            Self::AlternativeDDualEntitlementTransfer => 12,
            Self::C12MpCat3AssetMint => 13,
            Self::C12MpCat3AssetTransfer => 14,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`ReissueWitnessFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> ReissueWitnessFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::ReissueWitnessForm,
            wire_code,
        )
    }

    /// Total resolution of `(credential_form, witness_origin)` onto [`ReissueWitnessFormDescriptor`].
    #[must_use]
    pub const fn resolve(credential_form: CredentialForm, witness_origin: WitnessOrigin) -> Self {
        match (credential_form, witness_origin) {
            (CredentialForm::C12MpCat5Asset, WitnessOrigin::MintIssuance) => {
                Self::C12MpCat5AssetMint
            }
            (CredentialForm::C12MpCat5Asset, WitnessOrigin::TransferReissue) => {
                Self::C12MpCat5AssetTransfer
            }
            (CredentialForm::C12MpCat3Asset, WitnessOrigin::MintIssuance) => {
                Self::C12MpCat3AssetMint
            }
            (CredentialForm::C12MpCat3Asset, WitnessOrigin::TransferReissue) => {
                Self::C12MpCat3AssetTransfer
            }
            (CredentialForm::BonehBoyenBls12_381Asset, WitnessOrigin::MintIssuance) => {
                Self::BonehBoyenBls12_381AssetMint
            }
            (CredentialForm::BonehBoyenBls12_381Asset, WitnessOrigin::TransferReissue) => {
                Self::BonehBoyenBls12_381AssetTransfer
            }
            (CredentialForm::BonehBoyenBls12_381Entitlement, WitnessOrigin::MintIssuance) => {
                Self::BonehBoyenBls12_381EntitlementMint
            }
            (CredentialForm::BonehBoyenBls12_381Entitlement, WitnessOrigin::TransferReissue) => {
                Self::BonehBoyenBls12_381EntitlementTransfer
            }
            (CredentialForm::BonehBoyenBn254Asset, WitnessOrigin::MintIssuance) => {
                Self::BonehBoyenBn254AssetMint
            }
            (CredentialForm::BonehBoyenBn254Asset, WitnessOrigin::TransferReissue) => {
                Self::BonehBoyenBn254AssetTransfer
            }
            (CredentialForm::BonehBoyenBn254Entitlement, WitnessOrigin::MintIssuance) => {
                Self::BonehBoyenBn254EntitlementMint
            }
            (CredentialForm::BonehBoyenBn254Entitlement, WitnessOrigin::TransferReissue) => {
                Self::BonehBoyenBn254EntitlementTransfer
            }
            (CredentialForm::AlternativeDDualEntitlement, WitnessOrigin::MintIssuance) => {
                Self::AlternativeDDualEntitlementMint
            }
            (CredentialForm::AlternativeDDualEntitlement, WitnessOrigin::TransferReissue) => {
                Self::AlternativeDDualEntitlementTransfer
            }
        }
    }

    /// Projects this descriptor's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::C12MpCat5AssetMint | Self::C12MpCat5AssetTransfer => {
                CredentialForm::C12MpCat5Asset
            }
            Self::C12MpCat3AssetMint | Self::C12MpCat3AssetTransfer => {
                CredentialForm::C12MpCat3Asset
            }
            Self::BonehBoyenBls12_381AssetMint | Self::BonehBoyenBls12_381AssetTransfer => {
                CredentialForm::BonehBoyenBls12_381Asset
            }
            Self::BonehBoyenBls12_381EntitlementMint
            | Self::BonehBoyenBls12_381EntitlementTransfer => {
                CredentialForm::BonehBoyenBls12_381Entitlement
            }
            Self::BonehBoyenBn254AssetMint | Self::BonehBoyenBn254AssetTransfer => {
                CredentialForm::BonehBoyenBn254Asset
            }
            Self::BonehBoyenBn254EntitlementMint | Self::BonehBoyenBn254EntitlementTransfer => {
                CredentialForm::BonehBoyenBn254Entitlement
            }
            Self::AlternativeDDualEntitlementMint | Self::AlternativeDDualEntitlementTransfer => {
                CredentialForm::AlternativeDDualEntitlement
            }
        }
    }

    /// Projects this descriptor's [`WitnessOrigin`].
    #[must_use]
    pub const fn witness_origin(self) -> WitnessOrigin {
        match self {
            Self::C12MpCat5AssetMint
            | Self::C12MpCat3AssetMint
            | Self::BonehBoyenBls12_381AssetMint
            | Self::BonehBoyenBls12_381EntitlementMint
            | Self::BonehBoyenBn254AssetMint
            | Self::BonehBoyenBn254EntitlementMint
            | Self::AlternativeDDualEntitlementMint => WitnessOrigin::MintIssuance,
            Self::C12MpCat5AssetTransfer
            | Self::C12MpCat3AssetTransfer
            | Self::BonehBoyenBls12_381AssetTransfer
            | Self::BonehBoyenBls12_381EntitlementTransfer
            | Self::BonehBoyenBn254AssetTransfer
            | Self::BonehBoyenBn254EntitlementTransfer
            | Self::AlternativeDDualEntitlementTransfer => WitnessOrigin::TransferReissue,
        }
    }

    /// Projects this descriptor's [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        self.credential_form().capability_choice()
    }

    /// Projects this descriptor's [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        self.credential_form().identity_scope()
    }

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`canonical_codec::field_frame::FieldFrameSchema`] for this reissue-witness form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::C12MpCat5AssetMint | Self::C12MpCat3AssetMint => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                        MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                    ),
                ],
                MAX_C12_MP_MINT_WITNESS_ABI_BYTES,
            ),
            Self::C12MpCat5AssetTransfer | Self::C12MpCat3AssetTransfer => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                        MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                    ),
                    bounded_bytes_descriptor(
                        MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
                        MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
                    ),
                ],
                MAX_C12_MP_TRANSFER_WITNESS_ABI_BYTES,
            ),
            Self::BonehBoyenBls12_381AssetMint
            | Self::BonehBoyenBls12_381EntitlementMint
            | Self::BonehBoyenBn254AssetMint
            | Self::BonehBoyenBn254EntitlementMint => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                BONEH_BOYEN_MINT_WITNESS_ABI_BYTES,
            ),
            Self::BonehBoyenBls12_381AssetTransfer
            | Self::BonehBoyenBls12_381EntitlementTransfer
            | Self::BonehBoyenBn254AssetTransfer
            | Self::BonehBoyenBn254EntitlementTransfer => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                ],
                BONEH_BOYEN_TRANSFER_WITNESS_ABI_BYTES,
            ),
            Self::AlternativeDDualEntitlementMint => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                        MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                    ),
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                MAX_ALTERNATIVE_D_MINT_WITNESS_ABI_BYTES,
            ),
            Self::AlternativeDDualEntitlementTransfer => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                        MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                    ),
                    bounded_bytes_descriptor(
                        MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
                        MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
                    ),
                    FieldDescriptor::Bytes32,
                ],
                MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for ReissueWitnessFormDescriptor {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> ReissueWitnessFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ReissueWitnessFormDescriptor {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> ReissueWitnessFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

macro_rules! impl_view_form_delegates {
    ($view_ty:ident) => {
        impl $view_ty {
            /// Projects this view's [`CredentialForm`].
            #[must_use]
            pub const fn credential_form(&self) -> CredentialForm {
                self.form_descriptor().credential_form()
            }

            /// Projects this view's [`AlgebraicCapabilityChoice`].
            #[must_use]
            pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
                self.form_descriptor().capability_choice()
            }

            /// Projects this view's [`IdentityScope`].
            #[must_use]
            pub const fn identity_scope(&self) -> IdentityScope {
                self.form_descriptor().identity_scope()
            }
        }
    };
}

impl_view_form_delegates!(ParameterSetView);
impl_view_form_delegates!(IssuanceSecretView);
impl_view_form_delegates!(CredentialView);
impl_view_form_delegates!(ReissueWitnessView);

impl ParameterSetView {
    /// Projects this view's [`ParameterSetFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> ParameterSetFormDescriptor {
        match self {
            Self::C12MpCat5Asset(_) => ParameterSetFormDescriptor::C12MpCat5Asset,
            Self::C12MpCat3Asset(_) => ParameterSetFormDescriptor::C12MpCat3Asset,
            Self::BonehBoyenBls12_381Asset(_) => {
                ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
            }
            Self::BonehBoyenBls12_381Entitlement(_) => {
                ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement
            }
            Self::BonehBoyenBn254Asset(_) => ParameterSetFormDescriptor::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement(_) => {
                ParameterSetFormDescriptor::BonehBoyenBn254Entitlement
            }
            Self::AlternativeDDualEntitlement(_) => {
                ParameterSetFormDescriptor::AlternativeDDualEntitlement
            }
        }
    }

    /// Borrows this view's bound [`ParameterSetDigest`].
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        match self {
            Self::C12MpCat5Asset(m) | Self::C12MpCat3Asset(m) => &m.parameter_set_digest,
            Self::BonehBoyenBls12_381Asset(m) | Self::BonehBoyenBls12_381Entitlement(m) => {
                &m.parameter_set_digest
            }
            Self::BonehBoyenBn254Asset(m) | Self::BonehBoyenBn254Entitlement(m) => {
                &m.parameter_set_digest
            }
            Self::AlternativeDDualEntitlement(m) => &m.parameter_set_digest,
        }
    }
}

impl IssuanceSecretView {
    /// Projects this view's [`IssuanceSecretFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> IssuanceSecretFormDescriptor {
        match self {
            Self::C12MpCat5Asset(_) => IssuanceSecretFormDescriptor::C12MpCat5Asset,
            Self::C12MpCat3Asset(_) => IssuanceSecretFormDescriptor::C12MpCat3Asset,
            Self::BonehBoyenBls12_381Asset(_) => {
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
            }
            Self::BonehBoyenBls12_381Entitlement(_) => {
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
            }
            Self::BonehBoyenBn254Asset(_) => IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement(_) => {
                IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement
            }
            Self::AlternativeDDualEntitlement(_) => {
                IssuanceSecretFormDescriptor::AlternativeDDualEntitlement
            }
        }
    }

    /// Borrows this view's bound [`ParameterSetDigest`].
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        match self {
            Self::C12MpCat5Asset(m) | Self::C12MpCat3Asset(m) => &m.parameter_set_digest,
            Self::BonehBoyenBls12_381Asset(m)
            | Self::BonehBoyenBls12_381Entitlement(m)
            | Self::BonehBoyenBn254Asset(m)
            | Self::BonehBoyenBn254Entitlement(m) => &m.parameter_set_digest,
            Self::AlternativeDDualEntitlement(m) => &m.parameter_set_digest,
        }
    }
}

impl CredentialView {
    /// Projects this view's [`CredentialProductFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> CredentialProductFormDescriptor {
        match self {
            Self::C12MpCat5Asset(_) => CredentialProductFormDescriptor::C12MpCat5Asset,
            Self::C12MpCat3Asset(_) => CredentialProductFormDescriptor::C12MpCat3Asset,
            Self::BonehBoyenBls12_381Asset(_) => {
                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
            }
            Self::BonehBoyenBls12_381Entitlement(_) => {
                CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement
            }
            Self::BonehBoyenBn254Asset(_) => CredentialProductFormDescriptor::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement(_) => {
                CredentialProductFormDescriptor::BonehBoyenBn254Entitlement
            }
            Self::AlternativeDDualEntitlement(_) => {
                CredentialProductFormDescriptor::AlternativeDDualEntitlement
            }
        }
    }

    /// Borrows this view's bound [`ParameterSetDigest`].
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        match self {
            Self::C12MpCat5Asset(m) | Self::C12MpCat3Asset(m) => &m.parameter_set_digest,
            Self::BonehBoyenBls12_381Asset(m) | Self::BonehBoyenBls12_381Entitlement(m) => {
                &m.parameter_set_digest
            }
            Self::BonehBoyenBn254Asset(m) | Self::BonehBoyenBn254Entitlement(m) => {
                &m.parameter_set_digest
            }
            Self::AlternativeDDualEntitlement(m) => &m.parameter_set_digest,
        }
    }
}

impl ReissueWitnessView {
    /// Projects this view's [`ReissueWitnessFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> ReissueWitnessFormDescriptor {
        match self {
            Self::C12MpCat5AssetMint(_) => ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            Self::C12MpCat5AssetTransfer(_) => ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            Self::C12MpCat3AssetMint(_) => ReissueWitnessFormDescriptor::C12MpCat3AssetMint,
            Self::C12MpCat3AssetTransfer(_) => ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer,
            Self::BonehBoyenBls12_381AssetMint(_) => {
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint
            }
            Self::BonehBoyenBls12_381AssetTransfer(_) => {
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer
            }
            Self::BonehBoyenBls12_381EntitlementMint(_) => {
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint
            }
            Self::BonehBoyenBls12_381EntitlementTransfer(_) => {
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer
            }
            Self::BonehBoyenBn254AssetMint(_) => {
                ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint
            }
            Self::BonehBoyenBn254AssetTransfer(_) => {
                ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer
            }
            Self::BonehBoyenBn254EntitlementMint(_) => {
                ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint
            }
            Self::BonehBoyenBn254EntitlementTransfer(_) => {
                ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer
            }
            Self::AlternativeDDualEntitlementMint(_) => {
                ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint
            }
            Self::AlternativeDDualEntitlementTransfer(_) => {
                ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer
            }
        }
    }

    /// Projects this view's [`WitnessOrigin`].
    #[must_use]
    pub const fn witness_origin(&self) -> WitnessOrigin {
        self.form_descriptor().witness_origin()
    }

    /// Borrows this view's bound [`ParameterSetDigest`].
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        match self {
            Self::C12MpCat5AssetMint(m) | Self::C12MpCat3AssetMint(m) => &m.parameter_set_digest,
            Self::C12MpCat5AssetTransfer(m) | Self::C12MpCat3AssetTransfer(m) => {
                &m.parameter_set_digest
            }
            Self::BonehBoyenBls12_381AssetMint(m)
            | Self::BonehBoyenBls12_381EntitlementMint(m)
            | Self::BonehBoyenBn254AssetMint(m)
            | Self::BonehBoyenBn254EntitlementMint(m) => &m.parameter_set_digest,
            Self::BonehBoyenBls12_381AssetTransfer(m)
            | Self::BonehBoyenBls12_381EntitlementTransfer(m)
            | Self::BonehBoyenBn254AssetTransfer(m)
            | Self::BonehBoyenBn254EntitlementTransfer(m) => &m.parameter_set_digest,
            Self::AlternativeDDualEntitlementMint(m) => &m.parameter_set_digest,
            Self::AlternativeDDualEntitlementTransfer(m) => &m.parameter_set_digest,
        }
    }
}
