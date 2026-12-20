//! Canonical operation effect profiles, accepted/emitted slots, cross-slot relations, and output-inheritance rules for [`CustodyOperationKind`].

use super::interface::{
    CompensableRefusalTiming, CustodyCrossSlotRelation, CustodyFinalityMode,
    CustodyInheritedProperty, CustodyInputSlot, CustodyOperationEffectProfile,
    CustodyOperationKind, CustodyOutputInheritanceRule, CustodyOutputSlot,
};

const PROVISION_ROOT_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::BlobHeader,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::HolderSeedMaterial,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::HandshakeCommitment,
        inherited_property: CustodyInheritedProperty::HandshakeCommitmentForm,
        source_input_slot: CustodyInputSlot::SigningSecretMaterial,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::PqAnchorCommitment,
        inherited_property: CustodyInheritedProperty::PqAnchorCommitmentForm,
        source_input_slot: CustodyInputSlot::SigningSecretMaterial,
    },
];

const PROVISION_DEVICE_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::BlobHeader,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::SigningSecretMaterial,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::HandshakeCommitment,
        inherited_property: CustodyInheritedProperty::HandshakeCommitmentForm,
        source_input_slot: CustodyInputSlot::SigningSecretMaterial,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::RecipientEnvelopePublicKey,
        inherited_property: CustodyInheritedProperty::RecipientEnvelopeAlgebra,
        source_input_slot: CustodyInputSlot::RecipientEnvelopeSecret,
    },
];

const STORE_ISSUANCE_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::BlobHeader,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::ErasedRzIssuanceSecret,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::CredentialSuite,
        source_input_slot: CustodyInputSlot::ErasedRzIssuanceSecret,
    },
];

const PERSIST_ENTITLEMENT_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::BlobHeader,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::EntitlementEnvelope,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::EntitlementRecordForms,
        source_input_slot: CustodyInputSlot::EntitlementEnvelope,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::CredentialSuite,
        source_input_slot: CustodyInputSlot::EntitlementEnvelope,
    },
];

const VERIFY_UPGRADE_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::BlobHeader,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::BlobHeader,
        inherited_property: CustodyInheritedProperty::PrincipalIdForm,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::BlobVersion,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::RecipientEnvelopeAlgebra,
        source_input_slot: CustodyInputSlot::EntitlementEnvelope,
    },
];

const FINALIZE_UPGRADE_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::BlobVersion,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::PrincipalIdForm,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
];

const RECOVER_ROOT_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::BlobHeader,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::HolderSeedMaterial,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::BlobHeader,
        inherited_property: CustodyInheritedProperty::PrincipalIdForm,
        source_input_slot: CustodyInputSlot::OnChainBindingExpectation,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::HandshakeCommitment,
        inherited_property: CustodyInheritedProperty::HandshakeCommitmentForm,
        source_input_slot: CustodyInputSlot::OnChainBindingExpectation,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::PqAnchorCommitment,
        inherited_property: CustodyInheritedProperty::PqAnchorCommitmentForm,
        source_input_slot: CustodyInputSlot::OnChainBindingExpectation,
    },
];

const PURGE_DEVICE_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        inherited_property: CustodyInheritedProperty::PrincipalIdForm,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
];

const READ_CUSTODIED_INHERITANCE: &[CustodyOutputInheritanceRule] = &[
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::CustodiedMaterialView,
        inherited_property: CustodyInheritedProperty::DeviceRole,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::CustodiedMaterialView,
        inherited_property: CustodyInheritedProperty::BlobVersion,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
    CustodyOutputInheritanceRule {
        output_slot: CustodyOutputSlot::CustodiedMaterialView,
        inherited_property: CustodyInheritedProperty::PrincipalIdForm,
        source_input_slot: CustodyInputSlot::BlobHeader,
    },
];

impl CustodyOperationKind {
    /// Projects the canonical [`CustodyOperationEffectProfile`] for `self`.
    #[must_use]
    pub const fn effect_profile(self) -> CustodyOperationEffectProfile {
        match self {
            Self::ProvisionRootAuthority
            | Self::ProvisionDeviceAndEnvelopeSecrets
            | Self::StoreErasedRzIssuanceSecret
            | Self::PersistEntitlementEnvelope => {
                CustodyOperationEffectProfile::IrreversibleCompensable {
                    refusal_timing: CompensableRefusalTiming::PreEffectOnly,
                }
            }
            Self::VerifyAndStageInPlaceUpgrade | Self::RecoverRootFromHolderSeed => {
                CustodyOperationEffectProfile::IrreversibleCompensable {
                    refusal_timing: CompensableRefusalTiming::MayFollowProvisionalEffect,
                }
            }
            Self::FinalizeVerifiedUpgrade | Self::PurgeRevokedDeviceCustody => {
                CustodyOperationEffectProfile::IrreversibleResumable
            }
            Self::ReadCustodiedMaterial => {
                CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect
            }
        }
    }

    /// Returns `true` strictly for `Root`-only custody operations.
    #[must_use]
    pub const fn requires_root_role(self) -> bool {
        match self {
            Self::ProvisionRootAuthority
            | Self::StoreErasedRzIssuanceSecret
            | Self::RecoverRootFromHolderSeed => true,
            Self::ProvisionDeviceAndEnvelopeSecrets
            | Self::PersistEntitlementEnvelope
            | Self::VerifyAndStageInPlaceUpgrade
            | Self::FinalizeVerifiedUpgrade
            | Self::PurgeRevokedDeviceCustody
            | Self::ReadCustodiedMaterial => false,
        }
    }

    /// Projects `Some(CustodyFinalityMode)` for irreversible operations and `None` for read-only operations.
    #[must_use]
    pub const fn finality_mode(self) -> Option<CustodyFinalityMode> {
        match self.effect_profile() {
            CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect => None,
            CustodyOperationEffectProfile::IrreversibleCompensable { .. } => {
                Some(CustodyFinalityMode::Compensable)
            }
            CustodyOperationEffectProfile::IrreversibleResumable => {
                Some(CustodyFinalityMode::Resumable)
            }
        }
    }

    /// Reports whether `self` may raise a post-admission runtime refusal (e.g., locked keyring or decryption failure).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::ProvisionRootAuthority
            | Self::ProvisionDeviceAndEnvelopeSecrets
            | Self::StoreErasedRzIssuanceSecret
            | Self::PersistEntitlementEnvelope
            | Self::VerifyAndStageInPlaceUpgrade
            | Self::FinalizeVerifiedUpgrade
            | Self::RecoverRootFromHolderSeed
            | Self::PurgeRevokedDeviceCustody
            | Self::ReadCustodiedMaterial => true,
        }
    }

    /// Reports whether a runtime refusal on `self` may occur after a provisional staged mutation.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        match self.effect_profile() {
            CustodyOperationEffectProfile::IrreversibleCompensable {
                refusal_timing: CompensableRefusalTiming::MayFollowProvisionalEffect,
            } => true,
            CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect
            | CustodyOperationEffectProfile::IrreversibleCompensable {
                refusal_timing: CompensableRefusalTiming::PreEffectOnly,
            }
            | CustodyOperationEffectProfile::IrreversibleResumable => false,
        }
    }

    /// Returns the static slice of accepted [`CustodyInputSlot`]s for `self`.
    #[must_use]
    pub const fn accepted_input_slots(self) -> &'static [CustodyInputSlot] {
        match self {
            Self::ProvisionRootAuthority => &[
                CustodyInputSlot::HolderSeedMaterial,
                CustodyInputSlot::SigningSecretMaterial,
            ],
            Self::ProvisionDeviceAndEnvelopeSecrets => &[
                CustodyInputSlot::SigningSecretMaterial,
                CustodyInputSlot::RecipientEnvelopeSecret,
            ],
            Self::StoreErasedRzIssuanceSecret => &[CustodyInputSlot::ErasedRzIssuanceSecret],
            Self::PersistEntitlementEnvelope => &[CustodyInputSlot::EntitlementEnvelope],
            Self::VerifyAndStageInPlaceUpgrade => &[
                CustodyInputSlot::BlobHeader,
                CustodyInputSlot::EntitlementEnvelope,
            ],
            Self::FinalizeVerifiedUpgrade
            | Self::PurgeRevokedDeviceCustody
            | Self::ReadCustodiedMaterial => &[CustodyInputSlot::BlobHeader],
            Self::RecoverRootFromHolderSeed => &[
                CustodyInputSlot::HolderSeedMaterial,
                CustodyInputSlot::OnChainBindingExpectation,
            ],
        }
    }

    /// Returns the static slice of emitted [`CustodyOutputSlot`]s for `self`.
    #[must_use]
    pub const fn emitted_output_slots(self) -> &'static [CustodyOutputSlot] {
        match self {
            Self::ProvisionRootAuthority | Self::RecoverRootFromHolderSeed => &[
                CustodyOutputSlot::BlobHeader,
                CustodyOutputSlot::HandshakeCommitment,
                CustodyOutputSlot::PqAnchorCommitment,
            ],
            Self::ProvisionDeviceAndEnvelopeSecrets => &[
                CustodyOutputSlot::BlobHeader,
                CustodyOutputSlot::HandshakeCommitment,
                CustodyOutputSlot::RecipientEnvelopePublicKey,
            ],
            Self::StoreErasedRzIssuanceSecret
            | Self::PersistEntitlementEnvelope
            | Self::VerifyAndStageInPlaceUpgrade => &[
                CustodyOutputSlot::BlobHeader,
                CustodyOutputSlot::UpgradeOrLifecycleReceipt,
            ],
            Self::FinalizeVerifiedUpgrade | Self::PurgeRevokedDeviceCustody => {
                &[CustodyOutputSlot::UpgradeOrLifecycleReceipt]
            }
            Self::ReadCustodiedMaterial => &[CustodyOutputSlot::CustodiedMaterialView],
        }
    }

    /// Returns the static slice of enforced [`CustodyCrossSlotRelation`]s for `self`.
    #[must_use]
    pub const fn cross_slot_relations(self) -> &'static [CustodyCrossSlotRelation] {
        match self {
            Self::ProvisionRootAuthority | Self::ProvisionDeviceAndEnvelopeSecrets => &[
                CustodyCrossSlotRelation::RoleAdmitsRecordAndDerivationBranch,
                CustodyCrossSlotRelation::SigningSchemeAdmittedByHandshakeCommitmentForm,
            ],
            Self::StoreErasedRzIssuanceSecret => &[
                CustodyCrossSlotRelation::RoleAdmitsRecordAndDerivationBranch,
                CustodyCrossSlotRelation::IssuanceSecretMatchesParameterSetDigestSuite,
            ],
            Self::PersistEntitlementEnvelope
            | Self::FinalizeVerifiedUpgrade
            | Self::PurgeRevokedDeviceCustody
            | Self::ReadCustodiedMaterial => {
                &[CustodyCrossSlotRelation::RoleAdmitsRecordAndDerivationBranch]
            }
            Self::VerifyAndStageInPlaceUpgrade => &[
                CustodyCrossSlotRelation::RoleAdmitsRecordAndDerivationBranch,
                CustodyCrossSlotRelation::SigningSchemeAdmittedByHandshakeCommitmentForm,
                CustodyCrossSlotRelation::HeldEnvelopeSuitesCoveredByRecipientEnvelopeAlgebras,
            ],
            Self::RecoverRootFromHolderSeed => &[
                CustodyCrossSlotRelation::RoleAdmitsRecordAndDerivationBranch,
                CustodyCrossSlotRelation::SigningSchemeAdmittedByHandshakeCommitmentForm,
                CustodyCrossSlotRelation::ExplicitRotationRecoveryRequiresRotationGuardedMlDsa87,
            ],
        }
    }

    /// Returns the static slice of [`CustodyOutputInheritanceRule`] mappings for `self`.
    #[must_use]
    pub const fn output_inheritance_rules(self) -> &'static [CustodyOutputInheritanceRule] {
        match self {
            Self::ProvisionRootAuthority => PROVISION_ROOT_INHERITANCE,
            Self::ProvisionDeviceAndEnvelopeSecrets => PROVISION_DEVICE_INHERITANCE,
            Self::StoreErasedRzIssuanceSecret => STORE_ISSUANCE_INHERITANCE,
            Self::PersistEntitlementEnvelope => PERSIST_ENTITLEMENT_INHERITANCE,
            Self::VerifyAndStageInPlaceUpgrade => VERIFY_UPGRADE_INHERITANCE,
            Self::FinalizeVerifiedUpgrade => FINALIZE_UPGRADE_INHERITANCE,
            Self::RecoverRootFromHolderSeed => RECOVER_ROOT_INHERITANCE,
            Self::PurgeRevokedDeviceCustody => PURGE_DEVICE_INHERITANCE,
            Self::ReadCustodiedMaterial => READ_CUSTODIED_INHERITANCE,
        }
    }
}
