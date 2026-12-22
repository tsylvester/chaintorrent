//! Policy enum `ALL`, `name`, admission, and behavioral projection implementations alongside static finality/side-effect projections in [`super`].

use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use super::identifiers::{admit_by_name, impl_closed_name_admission};
use super::interface::{
    CompensableRefusalProfile, IdentityCustodyCapability, IdentityCustodyCapabilityAdmissionReturn,
    IdentityDevicePermission, IdentityDevicePermissionAdmissionReturn, IdentityDeviceRole,
    IdentityDeviceRoleAdmissionReturn, IdentityLocalPurgeTarget,
    IdentityLocalPurgeTargetAdmissionReturn, IdentityRecoveryMode,
    IdentityRecoveryModeAdmissionReturn, IdentitySigningOrigin,
    IdentitySigningOriginAdmissionReturn, IdentityStageCrashRepetitionBehavior,
    IdentityStageDeclarationDomain, IdentityStageDeclarationError,
    IdentityStageFinalityDeclaration, IdentityStageFinalityMode,
    IdentityStageSideEffectDeclaration, IdentitySubmissionMode,
    IdentitySubmissionModeAdmissionReturn, Q17gPairingChannelMode,
    Q17gPairingChannelModeAdmissionReturn,
};

impl IdentityCustodyCapability {
    /// Complete ordered array of all 11 closed [`IdentityCustodyCapability`] variants.
    pub const ALL: [Self; 11] = [
        Self::Signing,
        Self::EnvelopeKey,
        Self::IssuanceMaterial,
        Self::ExternalKeyProtection,
        Self::MultiDevice,
        Self::DeviceRole,
        Self::DeviceAdmission,
        Self::Recovery,
        Self::InPlaceUpgrade,
        Self::UserPresence,
        Self::PublisherSeed,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Signing => "signing",
            Self::EnvelopeKey => "envelope_key",
            Self::IssuanceMaterial => "issuance_material",
            Self::ExternalKeyProtection => "external_key_protection",
            Self::MultiDevice => "multi_device",
            Self::DeviceRole => "device_role",
            Self::DeviceAdmission => "device_admission",
            Self::Recovery => "recovery",
            Self::InPlaceUpgrade => "in_place_upgrade",
            Self::UserPresence => "user_presence",
            Self::PublisherSeed => "publisher_seed",
        }
    }
}

impl_closed_name_admission!(
    IdentityCustodyCapability,
    IdentityCustodyCapabilityAdmissionReturn,
    IdentityStageDeclarationDomain::CustodyCapability
);

impl IdentityDeviceRole {
    /// Complete ordered array of both closed [`IdentityDeviceRole`] variants.
    pub const ALL: [Self; 2] = [Self::Root, Self::Reader];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Reader => "reader",
        }
    }

    /// Returns `true` solely for [`IdentityDeviceRole::Root`], confining `holder_seed` custody off reader devices (`IW-05`).
    #[must_use]
    pub const fn permits_holder_seed_custody(self) -> bool {
        match self {
            Self::Root => true,
            Self::Reader => false,
        }
    }

    /// Returns `true` solely for [`IdentityDeviceRole::Root`], confining `LC-13` account control mutations to root devices.
    #[must_use]
    pub const fn permits_control_branch_mutation(self) -> bool {
        match self {
            Self::Root => true,
            Self::Reader => false,
        }
    }
}

impl_closed_name_admission!(
    IdentityDeviceRole,
    IdentityDeviceRoleAdmissionReturn,
    IdentityStageDeclarationDomain::DeviceRole
);

impl IdentityDevicePermission {
    /// Complete ordered array of all 5 closed [`IdentityDevicePermission`] variants.
    pub const ALL: [Self; 5] = [
        Self::ControlBranch,
        Self::OperationalIntent,
        Self::EnvelopeKeyRegistration,
        Self::GrantAndDelivery,
        Self::ReadAuthorizationAssertion,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ControlBranch => "control_branch",
            Self::OperationalIntent => "operational_intent",
            Self::EnvelopeKeyRegistration => "envelope_key_registration",
            Self::GrantAndDelivery => "grant_and_delivery",
            Self::ReadAuthorizationAssertion => "read_authorization_assertion",
        }
    }

    /// Admits every permission on [`IdentityDeviceRole::Root`] and refuses [`IdentityDevicePermission::ControlBranch`] on [`IdentityDeviceRole::Reader`] (`IW-05`, `LC-13`).
    #[must_use]
    pub const fn is_admitted_for_role(self, role: IdentityDeviceRole) -> bool {
        match role {
            IdentityDeviceRole::Root => true,
            IdentityDeviceRole::Reader => match self {
                Self::ControlBranch => false,
                Self::OperationalIntent
                | Self::EnvelopeKeyRegistration
                | Self::GrantAndDelivery
                | Self::ReadAuthorizationAssertion => true,
            },
        }
    }
}

impl_closed_name_admission!(
    IdentityDevicePermission,
    IdentityDevicePermissionAdmissionReturn,
    IdentityStageDeclarationDomain::DevicePermission
);

impl IdentitySigningOrigin {
    /// Complete ordered array of all 3 closed [`IdentitySigningOrigin`] variants.
    pub const ALL: [Self; 3] = [
        Self::LocalCustodyKey,
        Self::ExternalWalletEip1193,
        Self::ExternalWalletWalletConnect,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalCustodyKey => "local_custody_key",
            Self::ExternalWalletEip1193 => "external_wallet_eip1193",
            Self::ExternalWalletWalletConnect => "external_wallet_wallet_connect",
        }
    }

    /// Returns `true` for external signing-only wallets and `false` for local custody keys (`IW-07`).
    #[must_use]
    pub const fn is_external_wallet(self) -> bool {
        match self {
            Self::LocalCustodyKey => false,
            Self::ExternalWalletEip1193 | Self::ExternalWalletWalletConnect => true,
        }
    }

    /// Confines `ExternalWalletEip1193` strictly to `EvmEip712` while admitting both `EvmEip712` and `PqNativeMlDsa87` on local custody and `WalletConnect` (`IW-07`).
    #[must_use]
    pub const fn admits_signed_intent_form(self, intent_form: SignedIntentFormDescriptor) -> bool {
        match self {
            Self::LocalCustodyKey | Self::ExternalWalletWalletConnect => true,
            Self::ExternalWalletEip1193 => match intent_form {
                SignedIntentFormDescriptor::EvmEip712 => true,
                SignedIntentFormDescriptor::PqNativeMlDsa87 => false,
            },
        }
    }

    /// Returns `true` solely for [`IdentitySigningOrigin::LocalCustodyKey`], ensuring envelope keys are never wallet keys (`IW-01`, `IW-07`).
    #[must_use]
    pub const fn admits_envelope_key_custody(self) -> bool {
        match self {
            Self::LocalCustodyKey => true,
            Self::ExternalWalletEip1193 | Self::ExternalWalletWalletConnect => false,
        }
    }
}

impl_closed_name_admission!(
    IdentitySigningOrigin,
    IdentitySigningOriginAdmissionReturn,
    IdentityStageDeclarationDomain::SigningOrigin
);

impl IdentitySubmissionMode {
    /// Complete ordered array of all 3 closed [`IdentitySubmissionMode`] variants.
    pub const ALL: [Self; 3] = [
        Self::PaymasterSponsored,
        Self::RelayerSubmitted,
        Self::SelfFunded,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PaymasterSponsored => "paymaster_sponsored",
            Self::RelayerSubmitted => "relayer_submitted",
            Self::SelfFunded => "self_funded",
        }
    }
}

impl_closed_name_admission!(
    IdentitySubmissionMode,
    IdentitySubmissionModeAdmissionReturn,
    IdentityStageDeclarationDomain::SubmissionMode
);

impl Q17gPairingChannelMode {
    /// Complete ordered array of both closed [`Q17gPairingChannelMode`] variants.
    pub const ALL: [Self; 2] = [Self::QrCommitment512, Self::CommitThenRevealMlKem1024];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::QrCommitment512 => "qr_commitment_512",
            Self::CommitThenRevealMlKem1024 => "commit_then_reveal_ml_kem_1024",
        }
    }
}

impl_closed_name_admission!(
    Q17gPairingChannelMode,
    Q17gPairingChannelModeAdmissionReturn,
    IdentityStageDeclarationDomain::Q17gPairingChannelMode
);

impl IdentityRecoveryMode {
    /// Complete ordered array of all 3 closed [`IdentityRecoveryMode`] variants.
    pub const ALL: [Self; 3] = [
        Self::PreservePrincipalFromRootSeed,
        Self::ExplicitBindingRotation,
        Self::ChainHistoryEnvelopeRecovery,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreservePrincipalFromRootSeed => "preserve_principal_from_root_seed",
            Self::ExplicitBindingRotation => "explicit_binding_rotation",
            Self::ChainHistoryEnvelopeRecovery => "chain_history_envelope_recovery",
        }
    }

    /// Returns `true` for root-seed preservation and explicit binding rotation, and `false` for chain-history envelope recovery (`IW-05`).
    #[must_use]
    pub const fn requires_root_device_role(self) -> bool {
        match self {
            Self::PreservePrincipalFromRootSeed | Self::ExplicitBindingRotation => true,
            Self::ChainHistoryEnvelopeRecovery => false,
        }
    }
}

impl_closed_name_admission!(
    IdentityRecoveryMode,
    IdentityRecoveryModeAdmissionReturn,
    IdentityStageDeclarationDomain::RecoveryMode
);

impl IdentityLocalPurgeTarget {
    /// Complete ordered array of all 3 closed [`IdentityLocalPurgeTarget`] variants.
    pub const ALL: [Self; 3] = [
        Self::PersistedEnvelopes,
        Self::RecipientEnvelopeSecrets,
        Self::MemoryOnlyTransientMaterial,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PersistedEnvelopes => "persisted_envelopes",
            Self::RecipientEnvelopeSecrets => "recipient_envelope_secrets",
            Self::MemoryOnlyTransientMaterial => "memory_only_transient_material",
        }
    }
}

impl_closed_name_admission!(
    IdentityLocalPurgeTarget,
    IdentityLocalPurgeTargetAdmissionReturn,
    IdentityStageDeclarationDomain::LocalPurgeTarget
);

impl IdentityStageFinalityDeclaration {
    /// Projects the closed [`IdentityStageFinalityMode`] for `self`.
    #[must_use]
    pub const fn finality_mode(self) -> IdentityStageFinalityMode {
        match self {
            Self::Compensable(_) => IdentityStageFinalityMode::Compensable,
            Self::Terminal { .. } => IdentityStageFinalityMode::Terminal,
            Self::Resumable { .. } => IdentityStageFinalityMode::Resumable,
        }
    }

    /// Reports whether refusal may occur after admission.
    #[must_use]
    pub const fn can_refuse_after_admission(self) -> bool {
        match self {
            Self::Compensable(profile) => match profile {
                CompensableRefusalProfile::NoPostAdmissionRefusal => false,
                CompensableRefusalProfile::RefusesBeforeOwnEffectOnly
                | CompensableRefusalProfile::RefusesAfterOwnEffect => true,
            },
            Self::Terminal {
                can_refuse_after_admission,
            }
            | Self::Resumable {
                can_refuse_after_admission,
            } => can_refuse_after_admission,
        }
    }

    /// Reports whether refusal may occur after the operation's own irreversible effect (true solely for `Compensable(RefusesAfterOwnEffect)`).
    #[must_use]
    pub const fn can_refuse_after_own_effect(self) -> bool {
        match self {
            Self::Compensable(profile) => match profile {
                CompensableRefusalProfile::RefusesAfterOwnEffect => true,
                CompensableRefusalProfile::NoPostAdmissionRefusal
                | CompensableRefusalProfile::RefusesBeforeOwnEffectOnly => false,
            },
            Self::Terminal { .. } | Self::Resumable { .. } => false,
        }
    }

    /// Reports whether the orchestrator must wire finalizer and compensation handlers (`true` solely for `Compensable`).
    #[must_use]
    pub const fn requires_finalizer_and_compensation(self) -> bool {
        match self {
            Self::Compensable(_) => true,
            Self::Terminal { .. } | Self::Resumable { .. } => false,
        }
    }
}

impl IdentityStageSideEffectDeclaration {
    /// Reports whether the declared operation executes an irreversible side effect.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::NonIrreversible { .. } => false,
            Self::Irreversible(_) => true,
        }
    }

    /// Returns the static [`IdentityStageFinalityDeclaration`] for irreversible operations, or `None` for non-irreversible operations.
    #[must_use]
    pub const fn finality_declaration(self) -> Option<IdentityStageFinalityDeclaration> {
        match self {
            Self::NonIrreversible { .. } => None,
            Self::Irreversible(decl) => Some(decl.finality),
        }
    }

    /// Returns the static [`IdentityStageCrashRepetitionBehavior`] for irreversible operations, or `None` for non-irreversible operations.
    #[must_use]
    pub const fn crash_repetition(self) -> Option<IdentityStageCrashRepetitionBehavior> {
        match self {
            Self::NonIrreversible { .. } => None,
            Self::Irreversible(decl) => Some(decl.crash_repetition),
        }
    }

    /// Reports whether refusal may occur after admission.
    #[must_use]
    pub const fn can_refuse_after_admission(self) -> bool {
        match self {
            Self::NonIrreversible {
                can_refuse_after_admission,
            } => can_refuse_after_admission,
            Self::Irreversible(decl) => decl.finality.can_refuse_after_admission(),
        }
    }

    /// Reports whether refusal may occur after the operation's own irreversible effect.
    #[must_use]
    pub const fn can_refuse_after_own_effect(self) -> bool {
        match self {
            Self::NonIrreversible { .. } => false,
            Self::Irreversible(decl) => decl.finality.can_refuse_after_own_effect(),
        }
    }
}
