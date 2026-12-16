//! `KdfKeyInputFormDescriptor`, `KdfContextFormDescriptor`, and `KdfOutputFormDescriptor` projection, provenance, and validation implementations for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::capsule_and_key_forms::{CapsuleFormDescriptor, SidecarWrapSuiteIdentifier};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{
    KdfContextFormDescriptor, KdfContextFormValidationReturn, KdfContextKind, KdfDeclarationError,
    KdfDomainProfile, KdfInheritedSlotProperty, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfKeyInputFormValidationReturn, KdfKeyInputKind, KdfOutputFormDescriptor,
    KdfOutputFormValidationReturn, KdfOutputKind, KdfOutputSlotInheritance, MAX_KDF_KEY_BYTES,
    MAX_KDF_OUTPUT_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
};

const PIECE_GROUP_KEY_PROVENANCE: &[KdfOutputSlotInheritance] = &[KdfOutputSlotInheritance {
    source_slot: KdfInputSlot::DerivationContext,
    property: KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity,
}];

const SINGLE_USE_SCOPE_PROVENANCE: &[KdfOutputSlotInheritance] = &[KdfOutputSlotInheritance {
    source_slot: KdfInputSlot::PrimaryKey,
    property: KdfInheritedSlotProperty::SingleUseIdentityScope,
}];

const PARAMETER_SET_DIGEST_PROVENANCE: &[KdfOutputSlotInheritance] = &[KdfOutputSlotInheritance {
    source_slot: KdfInputSlot::DerivationContext,
    property: KdfInheritedSlotProperty::ParameterSetDigestBinding,
}];

const DUAL_KEM_PROVENANCE: &[KdfOutputSlotInheritance] = &[
    KdfOutputSlotInheritance {
        source_slot: KdfInputSlot::PrimaryKey,
        property: KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability,
    },
    KdfOutputSlotInheritance {
        source_slot: KdfInputSlot::SecondaryKey,
        property: KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability,
    },
    KdfOutputSlotInheritance {
        source_slot: KdfInputSlot::DerivationContext,
        property: KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability,
    },
];

impl KdfKeyInputFormDescriptor {
    /// Classifies this key input slot form onto [`KdfKeyInputKind`].
    #[must_use]
    pub const fn kind(self) -> KdfKeyInputKind {
        match self {
            Self::MultiUseSecret { .. } => KdfKeyInputKind::MultiUseSecret,
            Self::SingleUseSecret { .. } => KdfKeyInputKind::SingleUseSecret,
            Self::MultiUseEncapsulatedKey { .. } => KdfKeyInputKind::MultiUseEncapsulatedKey,
            Self::SingleUseEncapsulatedKey { .. } => KdfKeyInputKind::SingleUseEncapsulatedKey,
        }
    }

    /// Reports whether this key input slot form wraps move-only single-use material.
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::MultiUseSecret { .. } | Self::MultiUseEncapsulatedKey { .. } => false,
            Self::SingleUseSecret { .. } | Self::SingleUseEncapsulatedKey { .. } => true,
        }
    }

    /// Projects the declared raw key byte length of this key input form without reading runtime payload bytes.
    #[must_use]
    pub fn declared_key_byte_length(self) -> usize {
        match self {
            Self::MultiUseSecret { secret_form } => secret_form.declared_byte_length(),
            Self::SingleUseSecret { single_use_form } => single_use_form.declared_byte_length(),
            Self::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | Self::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => encapsulated_key_form.key_byte_length(),
        }
    }

    /// Projects the associated [`CredentialForm`] for encapsulated-key inputs, or `None` for secret wrappers.
    #[must_use]
    pub const fn credential_form(self) -> Option<CredentialForm> {
        match self {
            Self::MultiUseSecret { .. } | Self::SingleUseSecret { .. } => None,
            Self::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | Self::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => Some(encapsulated_key_form.credential_form()),
        }
    }

    /// Projects the associated [`AlgebraicCapabilityChoice`] for encapsulated-key inputs, or `None` for secret wrappers.
    #[must_use]
    pub const fn capability_choice(self) -> Option<AlgebraicCapabilityChoice> {
        match self {
            Self::MultiUseSecret { .. } | Self::SingleUseSecret { .. } => None,
            Self::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | Self::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => Some(encapsulated_key_form.capability_choice()),
        }
    }

    /// Projects the associated [`IdentityScope`] for scoped single-use or encapsulated-key inputs, or `None` when unscoped.
    #[must_use]
    pub fn identity_scope(self) -> Option<IdentityScope> {
        match self {
            Self::MultiUseSecret { .. } => None,
            Self::SingleUseSecret { single_use_form } => {
                IdentityScope::try_from_single_use_scope(single_use_form.scope()).ok()
            }
            Self::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | Self::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => Some(encapsulated_key_form.identity_scope()),
        }
    }

    /// Validates that this key input form carries secret material within `MIN_KDF_KEY_BYTES..=MAX_KDF_KEY_BYTES`.
    pub fn validate(self) -> KdfKeyInputFormValidationReturn {
        match self {
            Self::SingleUseSecret { single_use_form } => {
                if single_use_form.payload_kind() == SingleUsePayloadKind::Public {
                    return Err(KdfDeclarationError::PublicSingleUseKeyMaterialForbidden {
                        slot_kind: KdfKeyInputKind::SingleUseSecret,
                    });
                }
            }
            Self::MultiUseSecret { .. }
            | Self::MultiUseEncapsulatedKey { .. }
            | Self::SingleUseEncapsulatedKey { .. } => {}
        }
        let actual_bytes = self.declared_key_byte_length();
        if !(MIN_KDF_KEY_BYTES..=MAX_KDF_KEY_BYTES).contains(&actual_bytes) {
            return Err(KdfDeclarationError::KeyLengthOutOfBounds {
                actual_bytes,
                min_bytes: MIN_KDF_KEY_BYTES,
                max_bytes: MAX_KDF_KEY_BYTES,
            });
        }
        Ok(self)
    }
}

impl KdfContextFormDescriptor {
    /// Classifies this derivation-context form onto [`KdfContextKind`].
    #[must_use]
    pub const fn kind(self) -> KdfContextKind {
        match self {
            Self::BoundedPublicTranscript => KdfContextKind::BoundedPublicTranscript,
            Self::DeploymentPieceGroup { .. } => KdfContextKind::DeploymentPieceGroup,
            Self::SidecarParameterSetGroup { .. } => KdfContextKind::SidecarParameterSetGroup,
            Self::DualKemCapsuleTranscript { .. } => KdfContextKind::DualKemCapsuleTranscript,
            Self::PairwiseSessionTranscript => KdfContextKind::PairwiseSessionTranscript,
        }
    }

    /// Reports whether runtime context payloads under this descriptor must be non-empty.
    #[must_use]
    pub const fn requires_non_empty_bytes(self) -> bool {
        match self {
            Self::BoundedPublicTranscript => false,
            Self::DeploymentPieceGroup { .. }
            | Self::SidecarParameterSetGroup { .. }
            | Self::DualKemCapsuleTranscript { .. }
            | Self::PairwiseSessionTranscript => true,
        }
    }

    /// Projects the bound [`CounterLayout`] for piece-group and sidecar context forms, or `None` otherwise.
    #[must_use]
    pub const fn counter_layout(self) -> Option<CounterLayout> {
        match self {
            Self::DeploymentPieceGroup { counter_layout, .. }
            | Self::SidecarParameterSetGroup { counter_layout, .. } => Some(counter_layout),
            Self::BoundedPublicTranscript
            | Self::DualKemCapsuleTranscript { .. }
            | Self::PairwiseSessionTranscript => None,
        }
    }

    /// Projects the bound [`CredentialForm`] for sidecar and dual-KEM capsule context forms, or `None` otherwise.
    #[must_use]
    pub const fn credential_form(self) -> Option<CredentialForm> {
        match self {
            Self::SidecarParameterSetGroup {
                credential_form, ..
            } => Some(credential_form),
            Self::DualKemCapsuleTranscript { capsule_form, .. } => {
                Some(capsule_form.credential_form())
            }
            Self::BoundedPublicTranscript
            | Self::DeploymentPieceGroup { .. }
            | Self::PairwiseSessionTranscript => None,
        }
    }

    /// Projects the bound [`AlgebraicCapabilityChoice`] for sidecar and dual-KEM capsule context forms, or `None` otherwise.
    #[must_use]
    pub const fn capability_choice(self) -> Option<AlgebraicCapabilityChoice> {
        match self {
            Self::SidecarParameterSetGroup {
                credential_form, ..
            } => Some(credential_form.capability_choice()),
            Self::DualKemCapsuleTranscript { capsule_form, .. } => {
                Some(capsule_form.capability_choice())
            }
            Self::BoundedPublicTranscript
            | Self::DeploymentPieceGroup { .. }
            | Self::PairwiseSessionTranscript => None,
        }
    }

    /// Projects the bound [`SidecarWrapSuiteIdentifier`] for sidecar context forms, or `None` otherwise.
    #[must_use]
    pub const fn wrap_suite(self) -> Option<SidecarWrapSuiteIdentifier> {
        match self {
            Self::SidecarParameterSetGroup { wrap_suite, .. } => Some(wrap_suite),
            Self::BoundedPublicTranscript
            | Self::DeploymentPieceGroup { .. }
            | Self::DualKemCapsuleTranscript { .. }
            | Self::PairwiseSessionTranscript => None,
        }
    }

    /// Validates dual-KEM capsule form and sidecar wrap-suite compatibility invariants on this context form.
    pub fn validate(self) -> KdfContextFormValidationReturn {
        match self {
            Self::DualKemCapsuleTranscript { capsule_form, .. } => {
                if capsule_form != CapsuleFormDescriptor::AlternativeDDualEntitlement {
                    return Err(KdfDeclarationError::InvalidDualKemCapsuleForm {
                        actual_form: capsule_form,
                    });
                }
                Ok(self)
            }
            Self::SidecarParameterSetGroup {
                credential_form,
                wrap_suite,
                ..
            } => {
                if !wrap_suite.admits_credential_form(credential_form) {
                    return Err(KdfDeclarationError::IncompatibleSidecarWrapSuite {
                        credential_form,
                        wrap_suite,
                    });
                }
                Ok(self)
            }
            Self::BoundedPublicTranscript
            | Self::DeploymentPieceGroup { .. }
            | Self::PairwiseSessionTranscript => Ok(self),
        }
    }
}

impl KdfOutputFormDescriptor {
    /// Classifies this output product form onto [`KdfOutputKind`].
    #[must_use]
    pub const fn kind(self) -> KdfOutputKind {
        match self {
            Self::MultiUseSecret { .. } => KdfOutputKind::MultiUseSecret,
            Self::SingleUseSecret { .. } => KdfOutputKind::SingleUseSecret,
            Self::MultiUsePieceGroupKey { .. } => KdfOutputKind::MultiUsePieceGroupKey,
            Self::SingleUsePieceGroupKey { .. } => KdfOutputKind::SingleUsePieceGroupKey,
            Self::MultiUseEncapsulatedKey { .. } => KdfOutputKind::MultiUseEncapsulatedKey,
            Self::SingleUseEncapsulatedKey { .. } => KdfOutputKind::SingleUseEncapsulatedKey,
        }
    }

    /// Reports whether this output form wraps move-only single-use material.
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::MultiUseSecret { .. }
            | Self::MultiUsePieceGroupKey { .. }
            | Self::MultiUseEncapsulatedKey { .. } => false,
            Self::SingleUseSecret { .. }
            | Self::SingleUsePieceGroupKey { .. }
            | Self::SingleUseEncapsulatedKey { .. } => true,
        }
    }

    /// Projects the declared output key byte length of this output form without reading runtime payload values.
    #[must_use]
    pub fn declared_output_byte_length(self) -> usize {
        match self {
            Self::MultiUseSecret { secret_form } => secret_form.declared_byte_length(),
            Self::SingleUseSecret { single_use_form } => single_use_form.declared_byte_length(),
            Self::MultiUsePieceGroupKey {
                piece_group_key_form,
            }
            | Self::SingleUsePieceGroupKey {
                piece_group_key_form,
            } => piece_group_key_form.key_byte_length(),
            Self::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | Self::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => encapsulated_key_form.key_byte_length(),
        }
    }

    /// Projects the [`AlgebraicCapabilityChoice`] for encapsulated-key output forms, or `None` otherwise.
    #[must_use]
    pub const fn capability_choice(self) -> Option<AlgebraicCapabilityChoice> {
        match self {
            Self::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | Self::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => Some(encapsulated_key_form.capability_choice()),
            Self::MultiUseSecret { .. }
            | Self::SingleUseSecret { .. }
            | Self::MultiUsePieceGroupKey { .. }
            | Self::SingleUsePieceGroupKey { .. } => None,
        }
    }

    /// Projects the [`IdentityScope`] for scoped single-use or encapsulated-key output forms, or `None` when unscoped.
    #[must_use]
    pub fn identity_scope(self) -> Option<IdentityScope> {
        match self {
            Self::SingleUseSecret { single_use_form } => {
                IdentityScope::try_from_single_use_scope(single_use_form.scope()).ok()
            }
            Self::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | Self::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => Some(encapsulated_key_form.identity_scope()),
            Self::MultiUseSecret { .. }
            | Self::MultiUsePieceGroupKey { .. }
            | Self::SingleUsePieceGroupKey { .. } => None,
        }
    }

    /// Projects the [`CounterLayout`] for piece-group key output forms, or `None` otherwise.
    #[must_use]
    pub const fn counter_layout(self) -> Option<CounterLayout> {
        match self {
            Self::MultiUsePieceGroupKey {
                piece_group_key_form,
            }
            | Self::SingleUsePieceGroupKey {
                piece_group_key_form,
            } => Some(piece_group_key_form.counter_layout()),
            Self::MultiUseSecret { .. }
            | Self::SingleUseSecret { .. }
            | Self::MultiUseEncapsulatedKey { .. }
            | Self::SingleUseEncapsulatedKey { .. } => None,
        }
    }

    /// Returns the strictly ascending static [`KdfOutputSlotInheritance`] provenance slice for `(self, domain_profile)`.
    #[must_use]
    pub fn inherited_slot_provenance(
        self,
        domain_profile: KdfDomainProfile,
    ) -> &'static [KdfOutputSlotInheritance] {
        let _profile_mode = domain_profile.operation_mode();
        match self {
            Self::MultiUsePieceGroupKey {
                piece_group_key_form,
            }
            | Self::SingleUsePieceGroupKey {
                piece_group_key_form,
            } => {
                let _layout = piece_group_key_form.counter_layout();
                PIECE_GROUP_KEY_PROVENANCE
            }
            Self::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | Self::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => {
                let _scope = encapsulated_key_form.identity_scope();
                match encapsulated_key_form.capability_choice() {
                    AlgebraicCapabilityChoice::DualModuleLweBls12_381 => DUAL_KEM_PROVENANCE,
                    AlgebraicCapabilityChoice::ModuleLweCat5
                    | AlgebraicCapabilityChoice::ModuleLweCat3
                    | AlgebraicCapabilityChoice::Bls12_381
                    | AlgebraicCapabilityChoice::Bn254 => PARAMETER_SET_DIGEST_PROVENANCE,
                }
            }
            Self::SingleUseSecret { single_use_form } => match single_use_form.scope() {
                SingleUseScope::AssetScope | SingleUseScope::EntitlementScope => {
                    SINGLE_USE_SCOPE_PROVENANCE
                }
                SingleUseScope::Unscoped => &[],
            },
            Self::MultiUseSecret { .. } => &[],
        }
    }

    /// Validates confidentiality, non-`DecryptedCredential` classification, and `MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES` bounds.
    pub fn validate(self) -> KdfOutputFormValidationReturn {
        match self {
            Self::SingleUseSecret { single_use_form } => {
                if single_use_form.payload_kind() == SingleUsePayloadKind::Public {
                    return Err(KdfDeclarationError::PublicSingleUseOutputForbidden);
                }
                if single_use_form.material_kind() == Some(SecretMaterialKind::DecryptedCredential)
                {
                    return Err(KdfDeclarationError::DecryptedCredentialOutputForbidden);
                }
            }
            Self::MultiUseSecret { secret_form } => {
                if secret_form.material_kind() == SecretMaterialKind::DecryptedCredential {
                    return Err(KdfDeclarationError::DecryptedCredentialOutputForbidden);
                }
            }
            Self::MultiUsePieceGroupKey { .. }
            | Self::SingleUsePieceGroupKey { .. }
            | Self::MultiUseEncapsulatedKey { .. }
            | Self::SingleUseEncapsulatedKey { .. } => {}
        }

        let actual_bytes = self.declared_output_byte_length();
        if !(MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES).contains(&actual_bytes) {
            return Err(KdfDeclarationError::OutputFormByteLengthOutOfBounds {
                actual_bytes,
                min_bytes: MIN_KDF_OUTPUT_BYTES,
                max_bytes: MAX_KDF_OUTPUT_BYTES,
            });
        }

        Ok(self)
    }
}
