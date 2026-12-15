//! `WrappedPieceGroupKeyFormDescriptor` and `SidecarEntryFormDescriptor` implementations and typed `*View` projection methods (`CapsuleView`, `EncapsulatedKeyView`, `PieceGroupKeyView`, `WrappedPieceGroupKeyView`, and `SidecarEntryView`).

use canonical_codec::field_frame::FieldDescriptor;

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, IdentityScope};
use crate::deployment_identity::ParameterSetDigest;
use crate::piece_geometry::CounterLayout;

use super::descriptors::{build_schema, capsule_material_descriptors};
use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    BLS12_381_SIDECAR_ENTRY_ABI_BYTES, BN254_SIDECAR_ENTRY_ABI_BYTES, CapsuleAndKeyFormsDomain,
    CapsuleFormDescriptor, FormDescriptorSchemaReturn, MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ABI_BYTES,
    MAX_C12_MP_SIDECAR_ENTRY_ABI_BYTES, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarEntryFormDescriptorAdmissionReturn, SidecarEntryFormResolveReturn,
    SidecarWrapSuiteIdentifier, WRAPPED_PIECE_GROUP_KEY_ABI_BYTES,
    WrappedPieceGroupKeyFormDescriptor, WrappedPieceGroupKeyFormDescriptorAdmissionReturn,
};
use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_keys_and_error::{
    PieceGroupKeyView, SidecarEntryView, WrappedPieceGroupKeyView,
};
use super::interface_products::{CapsuleView, EncapsulatedKeyView};

impl WrappedPieceGroupKeyFormDescriptor {
    /// Complete ordered array of all four closed [`WrappedPieceGroupKeyFormDescriptor`] variants.
    pub const ALL: [Self; 4] = [
        Self::Kmac256SixtyFourIvSixtyFour,
        Self::Kmac256NinetySixIvThirtyTwo,
        Self::Blake3KeyedSixtyFourIvSixtyFour,
        Self::Blake3KeyedNinetySixIvThirtyTwo,
    ];

    /// Total canonical lowercase snake-case spelling (`"wrapped_piece_group_key_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kmac256SixtyFourIvSixtyFour => {
                "wrapped_piece_group_key_kmac256_aes256_ctr_64_iv_64_block"
            }
            Self::Kmac256NinetySixIvThirtyTwo => {
                "wrapped_piece_group_key_kmac256_aes256_ctr_96_iv_32_block"
            }
            Self::Blake3KeyedSixtyFourIvSixtyFour => {
                "wrapped_piece_group_key_blake3_keyed_aes256_ctr_64_iv_64_block"
            }
            Self::Blake3KeyedNinetySixIvThirtyTwo => {
                "wrapped_piece_group_key_blake3_keyed_aes256_ctr_96_iv_32_block"
            }
        }
    }

    /// Admits boundary text into its owning [`WrappedPieceGroupKeyFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> WrappedPieceGroupKeyFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CapsuleAndKeyFormsDomain::WrappedPieceGroupKeyForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Kmac256SixtyFourIvSixtyFour => 1,
            Self::Kmac256NinetySixIvThirtyTwo => 2,
            Self::Blake3KeyedSixtyFourIvSixtyFour => 3,
            Self::Blake3KeyedNinetySixIvThirtyTwo => 4,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`WrappedPieceGroupKeyFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> WrappedPieceGroupKeyFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CapsuleAndKeyFormsDomain::WrappedPieceGroupKeyForm,
            wire_code,
        )
    }

    /// Total resolution of `(wrap_suite, counter_layout)` onto [`WrappedPieceGroupKeyFormDescriptor`].
    #[must_use]
    pub const fn resolve(
        wrap_suite: SidecarWrapSuiteIdentifier,
        counter_layout: CounterLayout,
    ) -> Self {
        match wrap_suite {
            SidecarWrapSuiteIdentifier::Kmac256OptionH1 => match counter_layout {
                CounterLayout::SixtyFourIvSixtyFour => Self::Kmac256SixtyFourIvSixtyFour,
                CounterLayout::NinetySixIvThirtyTwo => Self::Kmac256NinetySixIvThirtyTwo,
            },
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical => match counter_layout {
                CounterLayout::SixtyFourIvSixtyFour => Self::Blake3KeyedSixtyFourIvSixtyFour,
                CounterLayout::NinetySixIvThirtyTwo => Self::Blake3KeyedNinetySixIvThirtyTwo,
            },
        }
    }

    /// Projects this descriptor's [`SidecarWrapSuiteIdentifier`].
    #[must_use]
    pub const fn wrap_suite(self) -> SidecarWrapSuiteIdentifier {
        match self {
            Self::Kmac256SixtyFourIvSixtyFour | Self::Kmac256NinetySixIvThirtyTwo => {
                SidecarWrapSuiteIdentifier::Kmac256OptionH1
            }
            Self::Blake3KeyedSixtyFourIvSixtyFour | Self::Blake3KeyedNinetySixIvThirtyTwo => {
                SidecarWrapSuiteIdentifier::Blake3KeyedClassical
            }
        }
    }

    /// Projects this descriptor's [`CounterLayout`].
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        match self {
            Self::Kmac256SixtyFourIvSixtyFour | Self::Blake3KeyedSixtyFourIvSixtyFour => {
                CounterLayout::SixtyFourIvSixtyFour
            }
            Self::Kmac256NinetySixIvThirtyTwo | Self::Blake3KeyedNinetySixIvThirtyTwo => {
                CounterLayout::NinetySixIvThirtyTwo
            }
        }
    }

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`canonical_codec::field_frame::FieldFrameSchema`] for this wrapped piece-group key form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        build_schema(
            vec![
                FieldDescriptor::Uint8,
                FieldDescriptor::Uint8,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Uint64,
                FieldDescriptor::Bytes32,
            ],
            WRAPPED_PIECE_GROUP_KEY_ABI_BYTES,
        )
    }
}

impl TryFrom<&str> for WrappedPieceGroupKeyFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: &str) -> WrappedPieceGroupKeyFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WrappedPieceGroupKeyFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: u8) -> WrappedPieceGroupKeyFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SidecarEntryFormDescriptor {
    /// Complete ordered array of all eleven closed [`SidecarEntryFormDescriptor`] variants.
    pub const ALL: [Self; 11] = [
        Self::C12MpCat5AssetKmac256,
        Self::BonehBoyenBls12_381AssetKmac256,
        Self::BonehBoyenBls12_381AssetBlake3Keyed,
        Self::BonehBoyenBls12_381EntitlementKmac256,
        Self::BonehBoyenBls12_381EntitlementBlake3Keyed,
        Self::BonehBoyenBn254AssetKmac256,
        Self::BonehBoyenBn254AssetBlake3Keyed,
        Self::BonehBoyenBn254EntitlementKmac256,
        Self::BonehBoyenBn254EntitlementBlake3Keyed,
        Self::AlternativeDDualEntitlementKmac256,
        Self::C12MpCat3AssetKmac256,
    ];

    /// Total canonical lowercase snake-case spelling (`"sidecar_entry_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5AssetKmac256 => "sidecar_entry_c12_mp_cat5_asset_kmac256",
            Self::BonehBoyenBls12_381AssetKmac256 => {
                "sidecar_entry_boneh_boyen_bls12_381_asset_kmac256"
            }
            Self::BonehBoyenBls12_381AssetBlake3Keyed => {
                "sidecar_entry_boneh_boyen_bls12_381_asset_blake3_keyed"
            }
            Self::BonehBoyenBls12_381EntitlementKmac256 => {
                "sidecar_entry_boneh_boyen_bls12_381_entitlement_kmac256"
            }
            Self::BonehBoyenBls12_381EntitlementBlake3Keyed => {
                "sidecar_entry_boneh_boyen_bls12_381_entitlement_blake3_keyed"
            }
            Self::BonehBoyenBn254AssetKmac256 => "sidecar_entry_boneh_boyen_bn254_asset_kmac256",
            Self::BonehBoyenBn254AssetBlake3Keyed => {
                "sidecar_entry_boneh_boyen_bn254_asset_blake3_keyed"
            }
            Self::BonehBoyenBn254EntitlementKmac256 => {
                "sidecar_entry_boneh_boyen_bn254_entitlement_kmac256"
            }
            Self::BonehBoyenBn254EntitlementBlake3Keyed => {
                "sidecar_entry_boneh_boyen_bn254_entitlement_blake3_keyed"
            }
            Self::AlternativeDDualEntitlementKmac256 => {
                "sidecar_entry_alternative_d_dual_entitlement_kmac256"
            }
            Self::C12MpCat3AssetKmac256 => "sidecar_entry_c12_mp_cat3_asset_kmac256",
        }
    }

    /// Admits boundary text into its owning [`SidecarEntryFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> SidecarEntryFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CapsuleAndKeyFormsDomain::SidecarEntryForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=11_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpCat5AssetKmac256 => 1,
            Self::BonehBoyenBls12_381AssetKmac256 => 2,
            Self::BonehBoyenBls12_381AssetBlake3Keyed => 3,
            Self::BonehBoyenBls12_381EntitlementKmac256 => 4,
            Self::BonehBoyenBls12_381EntitlementBlake3Keyed => 5,
            Self::BonehBoyenBn254AssetKmac256 => 6,
            Self::BonehBoyenBn254AssetBlake3Keyed => 7,
            Self::BonehBoyenBn254EntitlementKmac256 => 8,
            Self::BonehBoyenBn254EntitlementBlake3Keyed => 9,
            Self::AlternativeDDualEntitlementKmac256 => 10,
            Self::C12MpCat3AssetKmac256 => 11,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SidecarEntryFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SidecarEntryFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CapsuleAndKeyFormsDomain::SidecarEntryForm,
            wire_code,
        )
    }

    /// Resolves `(credential_form, wrap_suite)` into its unique [`SidecarEntryFormDescriptor`], refusing lattice-bearing credential forms paired with [`SidecarWrapSuiteIdentifier::Blake3KeyedClassical`].
    pub const fn resolve(
        credential_form: CredentialForm,
        wrap_suite: SidecarWrapSuiteIdentifier,
    ) -> SidecarEntryFormResolveReturn {
        if !wrap_suite.admits_credential_form(credential_form) {
            return Err(
                CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
                    credential_form,
                    wrap_suite,
                },
            );
        }
        match wrap_suite {
            SidecarWrapSuiteIdentifier::Kmac256OptionH1 => match credential_form {
                CredentialForm::C12MpCat5Asset => Ok(Self::C12MpCat5AssetKmac256),
                CredentialForm::BonehBoyenBls12_381Asset => {
                    Ok(Self::BonehBoyenBls12_381AssetKmac256)
                }
                CredentialForm::BonehBoyenBls12_381Entitlement => {
                    Ok(Self::BonehBoyenBls12_381EntitlementKmac256)
                }
                CredentialForm::BonehBoyenBn254Asset => Ok(Self::BonehBoyenBn254AssetKmac256),
                CredentialForm::BonehBoyenBn254Entitlement => {
                    Ok(Self::BonehBoyenBn254EntitlementKmac256)
                }
                CredentialForm::AlternativeDDualEntitlement => {
                    Ok(Self::AlternativeDDualEntitlementKmac256)
                }
                CredentialForm::C12MpCat3Asset => Ok(Self::C12MpCat3AssetKmac256),
            },
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical => match credential_form {
                CredentialForm::BonehBoyenBls12_381Asset => {
                    Ok(Self::BonehBoyenBls12_381AssetBlake3Keyed)
                }
                CredentialForm::BonehBoyenBls12_381Entitlement => {
                    Ok(Self::BonehBoyenBls12_381EntitlementBlake3Keyed)
                }
                CredentialForm::BonehBoyenBn254Asset => Ok(Self::BonehBoyenBn254AssetBlake3Keyed),
                CredentialForm::BonehBoyenBn254Entitlement => {
                    Ok(Self::BonehBoyenBn254EntitlementBlake3Keyed)
                }
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::AlternativeDDualEntitlement => Err(
                    CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
                        credential_form,
                        wrap_suite,
                    },
                ),
            },
        }
    }

    /// Projects this descriptor's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::C12MpCat5AssetKmac256 => CredentialForm::C12MpCat5Asset,
            Self::BonehBoyenBls12_381AssetKmac256 | Self::BonehBoyenBls12_381AssetBlake3Keyed => {
                CredentialForm::BonehBoyenBls12_381Asset
            }
            Self::BonehBoyenBls12_381EntitlementKmac256
            | Self::BonehBoyenBls12_381EntitlementBlake3Keyed => {
                CredentialForm::BonehBoyenBls12_381Entitlement
            }
            Self::BonehBoyenBn254AssetKmac256 | Self::BonehBoyenBn254AssetBlake3Keyed => {
                CredentialForm::BonehBoyenBn254Asset
            }
            Self::BonehBoyenBn254EntitlementKmac256
            | Self::BonehBoyenBn254EntitlementBlake3Keyed => {
                CredentialForm::BonehBoyenBn254Entitlement
            }
            Self::AlternativeDDualEntitlementKmac256 => CredentialForm::AlternativeDDualEntitlement,
            Self::C12MpCat3AssetKmac256 => CredentialForm::C12MpCat3Asset,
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

    /// Projects this descriptor's [`SidecarWrapSuiteIdentifier`].
    #[must_use]
    pub const fn wrap_suite(self) -> SidecarWrapSuiteIdentifier {
        match self {
            Self::C12MpCat5AssetKmac256
            | Self::C12MpCat3AssetKmac256
            | Self::BonehBoyenBls12_381AssetKmac256
            | Self::BonehBoyenBls12_381EntitlementKmac256
            | Self::BonehBoyenBn254AssetKmac256
            | Self::BonehBoyenBn254EntitlementKmac256
            | Self::AlternativeDDualEntitlementKmac256 => {
                SidecarWrapSuiteIdentifier::Kmac256OptionH1
            }
            Self::BonehBoyenBls12_381AssetBlake3Keyed
            | Self::BonehBoyenBls12_381EntitlementBlake3Keyed
            | Self::BonehBoyenBn254AssetBlake3Keyed
            | Self::BonehBoyenBn254EntitlementBlake3Keyed => {
                SidecarWrapSuiteIdentifier::Blake3KeyedClassical
            }
        }
    }

    /// Projects this descriptor's [`CapsuleFormDescriptor`].
    #[must_use]
    pub const fn capsule_form(self) -> CapsuleFormDescriptor {
        CapsuleFormDescriptor::from_credential_form(self.credential_form())
    }

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`canonical_codec::field_frame::FieldFrameSchema`] for this header-sidecar entry form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        let mut descriptors = vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes32,
        ];
        descriptors.extend(capsule_material_descriptors(self.capsule_form()));
        let max_encoded_bytes = match self {
            Self::C12MpCat5AssetKmac256 | Self::C12MpCat3AssetKmac256 => {
                MAX_C12_MP_SIDECAR_ENTRY_ABI_BYTES
            }
            Self::BonehBoyenBls12_381AssetKmac256
            | Self::BonehBoyenBls12_381AssetBlake3Keyed
            | Self::BonehBoyenBls12_381EntitlementKmac256
            | Self::BonehBoyenBls12_381EntitlementBlake3Keyed => BLS12_381_SIDECAR_ENTRY_ABI_BYTES,
            Self::BonehBoyenBn254AssetKmac256
            | Self::BonehBoyenBn254AssetBlake3Keyed
            | Self::BonehBoyenBn254EntitlementKmac256
            | Self::BonehBoyenBn254EntitlementBlake3Keyed => BN254_SIDECAR_ENTRY_ABI_BYTES,
            Self::AlternativeDDualEntitlementKmac256 => MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ABI_BYTES,
        };
        build_schema(descriptors, max_encoded_bytes)
    }
}

impl TryFrom<&str> for SidecarEntryFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: &str) -> SidecarEntryFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SidecarEntryFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: u8) -> SidecarEntryFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CapsuleView {
    /// Projects this view's closed [`CapsuleFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> CapsuleFormDescriptor {
        match self {
            Self::C12MpCat5Asset(_) => CapsuleFormDescriptor::C12MpCat5Asset,
            Self::C12MpCat3Asset(_) => CapsuleFormDescriptor::C12MpCat3Asset,
            Self::BonehBoyenBls12_381Asset(_) => CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
            Self::BonehBoyenBls12_381Entitlement(_) => {
                CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement
            }
            Self::BonehBoyenBn254Asset(_) => CapsuleFormDescriptor::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement(_) => {
                CapsuleFormDescriptor::BonehBoyenBn254Entitlement
            }
            Self::AlternativeDDualEntitlement(_) => {
                CapsuleFormDescriptor::AlternativeDDualEntitlement
            }
        }
    }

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

impl EncapsulatedKeyView {
    /// Projects this view's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.form_descriptor.credential_form()
    }

    /// Projects this view's [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.form_descriptor.capability_choice()
    }

    /// Projects this view's [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.form_descriptor.identity_scope()
    }
}

impl PieceGroupKeyView {
    /// Projects this view's closed [`PieceGroupKeyFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> PieceGroupKeyFormDescriptor {
        PieceGroupKeyFormDescriptor::from_counter_layout(self.counter_layout)
    }
}

impl WrappedPieceGroupKeyView {
    /// Projects this view's closed [`WrappedPieceGroupKeyFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> WrappedPieceGroupKeyFormDescriptor {
        WrappedPieceGroupKeyFormDescriptor::resolve(self.wrap_suite, self.counter_layout)
    }
}

impl SidecarEntryView {
    /// Resolves this view's closed [`SidecarEntryFormDescriptor`], refusing lattice-bearing capsules paired with [`SidecarWrapSuiteIdentifier::Blake3KeyedClassical`].
    pub const fn form_descriptor(&self) -> SidecarEntryFormResolveReturn {
        SidecarEntryFormDescriptor::resolve(self.capsule.credential_form(), self.wrap_suite)
    }

    /// Projects this view's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.capsule.credential_form()
    }

    /// Projects this view's [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.capsule.capability_choice()
    }

    /// Projects this view's [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.capsule.identity_scope()
    }

    /// Borrows this view's bound [`ParameterSetDigest`].
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        self.capsule.parameter_set_digest()
    }
}
